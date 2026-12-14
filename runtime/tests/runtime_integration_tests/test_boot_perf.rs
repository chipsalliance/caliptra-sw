// Licensed under the Apache-2.0 license

use crate::common::{
    image_pk_desc_hash, svn_to_bitmap, CertifyKeyCommandNoRef, CreateCertifyKeyCmdArgs,
};
use caliptra_api::SocManager;
use caliptra_builder::{
    build_and_sign_image, build_firmware_rom,
    firmware::{
        APP_WITH_UART_OCP_LOCK, APP_WITH_UART_OCP_LOCK_FPGA, FMC_FPGA_WITH_UART, FMC_WITH_UART,
        ROM, ROM_FPGA,
    },
    ImageOptions,
};
use caliptra_common::mailbox_api::{
    AxiResponseInfo, CommandId, InvokeDpeMldsa87Flags, InvokeDpeMldsa87Req, InvokeDpeReq,
    MailboxReq, MailboxReqHeader, QuotePcrsEcc384Req, QuotePcrsMldsa87Req, StashMeasurementReq,
};
use caliptra_dpe::commands::{Command, CommandHdr, GetProfileCmd};
use caliptra_hw_model::{
    BootParams, DefaultHwModel, DeviceLifecycle, Fuses, HwModel, InitParams, SecurityState,
};
use caliptra_image_types::FwVerificationPqcKeyType;
use caliptra_runtime::CaliptraDpeProfile;
use std::sync::OnceLock;
use zerocopy::IntoBytes;

const QUOTE_NONCE: [u8; 32] = [0x5au8; 32];
const MAX_WAIT_CYCLES: u64 = 100_000_000;

struct BuiltImages {
    rom: Vec<u8>,
    fw_bytes: Vec<u8>,
    vendor_pk_hash: [u32; 12],
    owner_pk_hash: [u32; 12],
}

fn prod_rom() -> &'static [u8] {
    static PROD_ROM: OnceLock<Vec<u8>> = OnceLock::new();
    PROD_ROM.get_or_init(|| {
        let rom_id = if cfg!(feature = "fpga_realtime") {
            &ROM_FPGA
        } else {
            &ROM
        };
        build_firmware_rom(rom_id).expect("failed to build production ROM")
    })
}

fn prod_bundle(pqc_key_type: FwVerificationPqcKeyType) -> &'static BuiltImages {
    static MLDSA_IMAGES: OnceLock<BuiltImages> = OnceLock::new();
    static LMS_IMAGES: OnceLock<BuiltImages> = OnceLock::new();
    let cell = match pqc_key_type {
        FwVerificationPqcKeyType::MLDSA => &MLDSA_IMAGES,
        FwVerificationPqcKeyType::LMS => &LMS_IMAGES,
    };
    cell.get_or_init(|| {
        let rom = prod_rom().to_vec();
        let (fmc_id, app_id) = if cfg!(feature = "fpga_realtime") {
            (&FMC_FPGA_WITH_UART, &APP_WITH_UART_OCP_LOCK_FPGA)
        } else {
            (&FMC_WITH_UART, &APP_WITH_UART_OCP_LOCK)
        };
        let mut opts = ImageOptions::default();
        opts.vendor_config.pl0_pauser = Some(0x1);
        opts.fmc_version = 3;
        opts.app_version = 5;
        opts.fw_svn = 9;
        opts.pqc_key_type = pqc_key_type;

        let bundle = build_and_sign_image(fmc_id, app_id, opts).expect("failed to build FW bundle");
        let (vendor_pk_hash, owner_pk_hash) = image_pk_desc_hash(&bundle.manifest);
        let fw_bytes = bundle.to_bytes().expect("failed to serialize FW bundle");
        BuiltImages {
            rom,
            fw_bytes,
            vendor_pk_hash,
            owner_pk_hash,
        }
    })
}

fn cycle_delta(start: Option<u64>, end: Option<u64>) -> Option<u64> {
    match (start, end) {
        (Some(s), Some(e)) => {
            if e < s && s <= u64::from(u32::MAX) && e <= u64::from(u32::MAX) {
                Some((e + (1u64 << 32)) - s)
            } else {
                Some(e.saturating_sub(s))
            }
        }
        _ => None,
    }
}

fn step_guarded(
    model: &mut DefaultHwModel,
    phase: &str,
    max_cycles: u64,
    mut pred: impl FnMut(&mut DefaultHwModel) -> bool,
) {
    let mut last_hw = model.hw_cycle_count();
    let mut elapsed_hw = 0u64;
    let mut steps = 0u64;
    while !pred(model) {
        steps += 1;
        // On real-time FPGA hardware, step() drains the UART log FIFO over UIO
        // MMIO rather than advancing a simulated clock. Drain every 64 polls so
        // status registers are sampled with minimal MMIO latency while keeping
        // the 1024-byte log FIFO well below capacity.
        if !cfg!(feature = "fpga_realtime") || steps.is_multiple_of(64) {
            model.step();
        }
        let check_interval = if last_hw.is_some() { 1_024 } else { 50_000 };
        if steps.is_multiple_of(check_interval) {
            let fatal = model.soc_ifc().cptra_fw_error_fatal().read();
            let hw_fatal: u32 = model.soc_ifc().cptra_hw_error_fatal().read().into();
            if fatal != 0 || hw_fatal != 0 {
                let non_fatal = model.soc_ifc().cptra_fw_error_non_fatal().read();
                let bs = model.soc_ifc().cptra_boot_status().read();
                panic!(
                    "[{phase}] fatal fw=0x{fatal:08x} hw=0x{hw_fatal:08x} non_fatal=0x{non_fatal:08x} boot_status=0x{bs:08x}"
                );
            }
            let now_hw = model.hw_cycle_count();
            if let Some(d) = cycle_delta(last_hw, now_hw) {
                elapsed_hw = elapsed_hw.saturating_add(d);
            }
            last_hw = now_hw;
            let elapsed = if now_hw.is_some() { elapsed_hw } else { steps };
            if elapsed > max_cycles {
                let bs = model.soc_ifc().cptra_boot_status().read();
                let fs: u32 = model.soc_ifc().cptra_flow_status().read().into();
                panic!(
                    "[{phase}] timeout after {elapsed} cycles (boot_status=0x{bs:08x}, flow_status=0x{fs:08x})"
                );
            }
        }
    }
}

fn mbox_write_payload(model: &mut DefaultHwModel, payload: &[u8]) {
    model.soc_mbox().dlen().write(|_| payload.len() as u32);
    for chunk in payload.chunks(4) {
        let mut word_bytes = [0u8; 4];
        word_bytes[..chunk.len()].copy_from_slice(chunk);
        model
            .soc_mbox()
            .datain()
            .write(|_| u32::from_le_bytes(word_bytes));
    }
}

fn mbox_read_payload(model: &mut DefaultHwModel) -> Vec<u8> {
    let dlen = model.soc_mbox().dlen().read() as usize;
    let words = dlen.div_ceil(4);
    let mut out = Vec::with_capacity(words * 4);
    for _ in 0..words {
        out.extend_from_slice(&model.soc_mbox().dataout().read().to_le_bytes());
    }
    out.truncate(dlen);
    out
}

fn empty_hdr_bytes(cmd: u32) -> [u8; 4] {
    let hdr = MailboxReqHeader {
        chksum: caliptra_common::checksum::calc_checksum(cmd, &[]),
    };
    let mut out = [0u8; 4];
    out.copy_from_slice(hdr.as_bytes());
    out
}

fn build_invoke_dpe_req(profile: CaliptraDpeProfile, dpe_cmd: &Command) -> (u32, Vec<u8>) {
    let mut cmd_data = [0u8; InvokeDpeMldsa87Req::DATA_MAX_SIZE];
    let cmd_hdr = CommandHdr::new(profile.into(), dpe_cmd.id());
    let cmd_hdr_buf = cmd_hdr.as_bytes();
    cmd_data[..cmd_hdr_buf.len()].copy_from_slice(cmd_hdr_buf);
    let dpe_cmd_buf = dpe_cmd.as_bytes();
    cmd_data[cmd_hdr_buf.len()..cmd_hdr_buf.len() + dpe_cmd_buf.len()].copy_from_slice(dpe_cmd_buf);
    let data_size = cmd_hdr_buf.len() + dpe_cmd_buf.len();

    let (cmd_id, mut mbox_req) = match profile {
        CaliptraDpeProfile::Ecc384 => {
            let mut data = [0u8; InvokeDpeReq::DATA_MAX_SIZE];
            data[..data_size].copy_from_slice(&cmd_data[..data_size]);
            (
                CommandId::INVOKE_DPE_ECC384,
                MailboxReq::InvokeDpeEcc384Command(InvokeDpeReq {
                    hdr: MailboxReqHeader { chksum: 0 },
                    data,
                    data_size: data_size as u32,
                }),
            )
        }
        CaliptraDpeProfile::Mldsa87 => (
            CommandId::INVOKE_DPE_MLDSA87,
            MailboxReq::InvokeDpeMldsa87Command(InvokeDpeMldsa87Req {
                hdr: MailboxReqHeader { chksum: 0 },
                flags: InvokeDpeMldsa87Flags::empty(),
                axi_response: AxiResponseInfo::default(),
                data: cmd_data,
                data_size: data_size as u32,
            }),
        ),
    };
    mbox_req.populate_chksum().unwrap();
    (u32::from(cmd_id), mbox_req.as_bytes().unwrap().to_vec())
}

fn measure_mbox_cmd(
    model: &mut DefaultHwModel,
    label: &str,
    cmd: u32,
    payload: &[u8],
) -> (Option<u64>, Option<u64>) {
    step_guarded(model, &format!("{label}:idle_pre"), MAX_WAIT_CYCLES, |m| {
        m.soc_mbox().status().read().mbox_fsm_ps().mbox_idle()
    });
    assert!(!model.soc_mbox().lock().read().lock());
    assert!(model.soc_mbox().lock().read().lock());

    model.soc_mbox().cmd().write(|_| cmd);
    mbox_write_payload(model, payload);

    let c_exec = model.hw_cycle_count();
    model.soc_mbox().execute().write(|w| w.execute(true));

    step_guarded(model, &format!("{label}:exec"), MAX_WAIT_CYCLES, |m| {
        if !cfg!(feature = "fpga_realtime") {
            for _ in 0..7 {
                m.step();
            }
        }
        !m.soc_mbox().status().read().status().cmd_busy()
    });
    let c_resp = model.hw_cycle_count();

    let status = model.soc_mbox().status().read().status();
    if status.cmd_failure() {
        let nf = model.soc_ifc().cptra_fw_error_non_fatal().read();
        let ft = model.soc_ifc().cptra_fw_error_fatal().read();
        panic!("[{label}] cmd 0x{cmd:08x} failed fatal=0x{ft:08x} non_fatal=0x{nf:08x}");
    }
    if status.data_ready() {
        let _ = mbox_read_payload(model);
    }

    model.soc_mbox().execute().write(|w| w.execute(false));
    step_guarded(model, &format!("{label}:idle_post"), MAX_WAIT_CYCLES, |m| {
        m.soc_mbox().status().read().mbox_fsm_ps().mbox_idle()
    });
    let c_idle = model.hw_cycle_count();
    (cycle_delta(c_exec, c_resp), cycle_delta(c_exec, c_idle))
}

struct ColdBootToM3 {
    model: DefaultHwModel,
    m1_cycles: Option<u64>,
    m2_cycles: Option<u64>,
    m3_upload_cycles: Option<u64>,
    m3_release_cycles: Option<u64>,
    m3_release_stamp: Option<u64>,
}

fn new_prod_boot_to_m3(
    images: &BuiltImages,
    pqc_key_type: FwVerificationPqcKeyType,
) -> ColdBootToM3 {
    let mut sec_state = SecurityState::default();
    sec_state.set_debug_locked(true);
    sec_state.set_device_lifecycle(DeviceLifecycle::Production);

    let fuses = Fuses {
        fuse_pqc_key_type: pqc_key_type as u32,
        vendor_pk_hash: images.vendor_pk_hash,
        owner_pk_hash: images.owner_pk_hash,
        soc_manifest_max_svn: 127,
        fw_svn: svn_to_bitmap(9),
        hek_seed: [0xABDEu32; 8],
        ..Default::default()
    };

    let mut model = DefaultHwModel::new_unbooted(InitParams {
        rom: &images.rom,
        fuses,
        security_state: sec_state,
        random_sram_puf: false,
        ..Default::default()
    })
    .unwrap();

    let m1_cycles = model.ready_for_fuses_cycles();

    let c_before_boot = model.hw_cycle_count();
    model
        .boot(BootParams {
            fw_image: None,
            wdt_timeout_cycles: MAX_WAIT_CYCLES,
            ..Default::default()
        })
        .unwrap();
    let c_go = model.hw_cycle_count().or(c_before_boot);
    step_guarded(&mut model, "M2_ready_for_fw", MAX_WAIT_CYCLES, |m| {
        m.ready_for_fw()
    });
    let c_rfw = model.hw_cycle_count();
    let m2_cycles = cycle_delta(c_go, c_rfw);

    let c_up0 = model.hw_cycle_count();
    assert!(!model.soc_mbox().lock().read().lock());
    assert!(model.soc_mbox().lock().read().lock());
    model
        .soc_mbox()
        .cmd()
        .write(|_| u32::from(CommandId::FIRMWARE_LOAD));
    mbox_write_payload(&mut model, &images.fw_bytes);
    let c_up1 = model.hw_cycle_count();
    let m3_upload_cycles = cycle_delta(c_up0, c_up1);

    model.soc_mbox().execute().write(|w| w.execute(true));
    step_guarded(&mut model, "M3_fw_load_exec", MAX_WAIT_CYCLES, |m| {
        if !cfg!(feature = "fpga_realtime") {
            for _ in 0..15 {
                m.step();
            }
        }
        !m.soc_mbox().status().read().status().cmd_busy()
    });
    assert!(model.soc_mbox().status().read().status().cmd_complete());
    model.soc_mbox().execute().write(|w| w.execute(false));
    step_guarded(&mut model, "M3_mbox_idle", MAX_WAIT_CYCLES, |m| {
        m.soc_mbox().status().read().mbox_fsm_ps().mbox_idle()
    });
    let c_m3_rel = model.hw_cycle_count();
    let m3_release_cycles = cycle_delta(c_up1, c_m3_rel);

    ColdBootToM3 {
        model,
        m1_cycles,
        m2_cycles,
        m3_upload_cycles,
        m3_release_cycles,
        m3_release_stamp: c_m3_rel,
    }
}

fn fmt_row(metric: &str, cycles: Option<u64>) -> String {
    match cycles {
        Some(c) => {
            let ms_300 = (c as f64) / 300_000.0;
            let ms_400 = (c as f64) / 400_000.0;
            format!("| {metric:<48} | {c:>12} | {ms_300:>11.4} ms | {ms_400:>11.4} ms |")
        }
        None => format!(
            "| {metric:<48} | {:>12} | {:>14} | {:>14} |",
            "N/A (emu)", "N/A", "N/A"
        ),
    }
}

fn print_perf_table(title: &str, model_name: &str, rows: &[String]) {
    println!("\n=== Caliptra Boot & Mailbox Performance ({title}, model={model_name}) ===");
    println!(
        "| {:<48} | {:>12} | {:>14} | {:>14} |",
        "Milestone / Command", "Cycles", "Time @ 300 MHz", "Time @ 400 MHz"
    );
    println!("|-{:-<48}-|-{:->12}-|-{:->14}-|-{:->14}-|", "", "", "", "");
    for r in rows {
        println!("{r}");
    }
}

fn run_m4_early_suite(label: &str, pqc_key_type: FwVerificationPqcKeyType) {
    // Standalone core mailbox cold-boot benchmarks target Caliptra Core; subsystem
    // mode boots via MCU ROM and Caliptra Recovery Interface instead.
    if cfg!(feature = "fpga_subsystem") {
        return;
    }
    let images = prod_bundle(pqc_key_type);
    let ColdBootToM3 {
        mut model,
        m1_cycles,
        m2_cycles,
        m3_upload_cycles,
        m3_release_cycles,
        ..
    } = new_prod_boot_to_m3(images, pqc_key_type);

    let fw_info_hdr = empty_hdr_bytes(u32::from(CommandId::FW_INFO));
    let (m4_cycles, _) = measure_mbox_cmd(
        &mut model,
        "M4_FW_INFO_during_RT_init",
        u32::from(CommandId::FW_INFO),
        &fw_info_hdr,
    );

    let rows = vec![
        fmt_row("M1: Ready for Fuses", m1_cycles),
        fmt_row("M2: Ready for Firmware (ROM cold boot)", m2_cycles),
        fmt_row(
            "M3: Mailbox release (instant FW delivery)",
            m3_release_cycles,
        ),
        fmt_row("M3 (aux): AXI FW upload (260,864 B)", m3_upload_cycles),
        fmt_row("M4: First MB cmd (FW_INFO) during RT init", m4_cycles),
    ];
    print_perf_table(
        &format!("{label} - M4 Early Command"),
        model.type_name(),
        &rows,
    );
}

fn run_boot_and_runtime_suite(label: &str, pqc_key_type: FwVerificationPqcKeyType) {
    if cfg!(feature = "fpga_subsystem") {
        return;
    }
    let images = prod_bundle(pqc_key_type);
    let ColdBootToM3 {
        mut model,
        m1_cycles: m1_cyc,
        m2_cycles: m2_cyc,
        m3_upload_cycles: m3_up_cyc,
        m3_release_cycles: m3_rel_cyc,
        m3_release_stamp: c_m3_rel,
    } = new_prod_boot_to_m3(images, pqc_key_type);

    step_guarded(&mut model, "FMC_RT_init", MAX_WAIT_CYCLES, |m| {
        m.soc_ifc().cptra_flow_status().read().ready_for_runtime()
    });
    let c_rt_ready = model.hw_cycle_count();
    let unloaded_rt_init_cyc = cycle_delta(c_m3_rel, c_rt_ready);

    let mut rows = vec![
        fmt_row("M1: Ready for Fuses", m1_cyc),
        fmt_row("M2: Ready for Firmware (ROM cold boot)", m2_cyc),
        fmt_row("M3: Mailbox release (instant FW delivery)", m3_rel_cyc),
        fmt_row("M3 (aux): AXI FW upload (260,864 B)", m3_up_cyc),
        fmt_row(
            "M3->RT: Unloaded FMC + RT background init",
            unloaded_rt_init_cyc,
        ),
    ];

    for (name, cid) in [
        ("M5: VERSION", CommandId::VERSION),
        ("M5: FW_INFO", CommandId::FW_INFO),
        ("M5: CAPABILITIES", CommandId::CAPABILITIES),
        (
            "M5: GET_FMC_ALIAS_ECC384_CERT",
            CommandId::GET_FMC_ALIAS_ECC384_CERT,
        ),
        (
            "M5: GET_FMC_ALIAS_MLDSA87_CERT",
            CommandId::GET_FMC_ALIAS_MLDSA87_CERT,
        ),
        (
            "M5: GET_RT_ALIAS_ECC384_CERT",
            CommandId::GET_RT_ALIAS_ECC384_CERT,
        ),
        (
            "M5: GET_RT_ALIAS_MLDSA87_CERT",
            CommandId::GET_RT_ALIAS_MLDSA87_CERT,
        ),
    ] {
        let cu = u32::from(cid);
        let hdr = empty_hdr_bytes(cu);
        let (rc, _) = measure_mbox_cmd(&mut model, name, cu, &hdr);
        rows.push(fmt_row(name, rc));
    }

    let (gp_cid, gp_bytes) = build_invoke_dpe_req(
        CaliptraDpeProfile::Ecc384,
        &Command::GetProfile(&GetProfileCmd),
    );
    let (gp_rc, _) = measure_mbox_cmd(&mut model, "M5: INVOKE_DPE(GetProfile)", gp_cid, &gp_bytes);
    rows.push(fmt_row("M5: INVOKE_DPE(GetProfile)", gp_rc));

    let mut stash_req = MailboxReq::StashMeasurement(StashMeasurementReq {
        hdr: MailboxReqHeader { chksum: 0 },
        metadata: [0u8; 4],
        measurement: [0x11u8; 48],
        context: [0x22u8; 48],
        svn: 0,
    });
    stash_req.populate_chksum().unwrap();
    let (sm_rc, _) = measure_mbox_cmd(
        &mut model,
        "M5: STASH_MEASUREMENT",
        u32::from(CommandId::STASH_MEASUREMENT),
        stash_req.as_bytes().unwrap(),
    );
    rows.push(fmt_row("M5: STASH_MEASUREMENT", sm_rc));

    let mut q_ecc = MailboxReq::QuotePcrsEcc384(QuotePcrsEcc384Req {
        hdr: MailboxReqHeader { chksum: 0 },
        nonce: QUOTE_NONCE,
    });
    q_ecc.populate_chksum().unwrap();
    let (q_ecc_rc, _) = measure_mbox_cmd(
        &mut model,
        "M6: QUOTE_PCRS_ECC384",
        u32::from(CommandId::QUOTE_PCRS_ECC384),
        q_ecc.as_bytes().unwrap(),
    );
    rows.push(fmt_row("M6: QUOTE_PCRS_ECC384", q_ecc_rc));

    let mut q_pqc = MailboxReq::QuotePcrsMldsa87(QuotePcrsMldsa87Req {
        hdr: MailboxReqHeader { chksum: 0 },
        nonce: QUOTE_NONCE,
    });
    q_pqc.populate_chksum().unwrap();
    let (q_pqc_rc, _) = measure_mbox_cmd(
        &mut model,
        "M6: QUOTE_PCRS_MLDSA87",
        u32::from(CommandId::QUOTE_PCRS_MLDSA87),
        q_pqc.as_bytes().unwrap(),
    );
    rows.push(fmt_row("M6: QUOTE_PCRS_MLDSA87", q_pqc_rc));

    let ck_ecc = CertifyKeyCommandNoRef::new(CreateCertifyKeyCmdArgs {
        profile: CaliptraDpeProfile::Ecc384,
        ..Default::default()
    });
    let (ck_ecc_cid, ck_ecc_bytes) =
        build_invoke_dpe_req(CaliptraDpeProfile::Ecc384, &Command::from(&ck_ecc));
    let (ck_ecc_rc, _) = measure_mbox_cmd(
        &mut model,
        "M6: INVOKE_DPE(CertifyKey P-384 X.509)",
        ck_ecc_cid,
        &ck_ecc_bytes,
    );
    rows.push(fmt_row("M6: INVOKE_DPE(CertifyKey P-384 X.509)", ck_ecc_rc));

    let ck_pqc = CertifyKeyCommandNoRef::new(CreateCertifyKeyCmdArgs {
        profile: CaliptraDpeProfile::Mldsa87,
        ..Default::default()
    });
    let (ck_pqc_cid, ck_pqc_bytes) =
        build_invoke_dpe_req(CaliptraDpeProfile::Mldsa87, &Command::from(&ck_pqc));
    let (ck_pqc_rc, _) = measure_mbox_cmd(
        &mut model,
        "M6: INVOKE_DPE(CertifyKey ML-DSA-87 X.509)",
        ck_pqc_cid,
        &ck_pqc_bytes,
    );
    rows.push(fmt_row(
        "M6: INVOKE_DPE(CertifyKey ML-DSA-87 X.509)",
        ck_pqc_rc,
    ));

    let (hu_rc, _) = measure_mbox_cmd(
        &mut model,
        "M6: FIRMWARE_LOAD (Hitless Update)",
        u32::from(CommandId::FIRMWARE_LOAD),
        &images.fw_bytes,
    );
    rows.push(fmt_row("M6: FIRMWARE_LOAD (Hitless Update)", hu_rc));

    // Issue FW_INFO immediately after Hitless Update releases the mailbox to verify
    // the updated runtime boots cleanly and measure post-update command readiness.
    let fw_info_hdr = empty_hdr_bytes(u32::from(CommandId::FW_INFO));
    let (post_hu_rc, _) = measure_mbox_cmd(
        &mut model,
        "M6 (aux): First MB cmd after Hitless Update",
        u32::from(CommandId::FW_INFO),
        &fw_info_hdr,
    );
    rows.push(fmt_row(
        "M6 (aux): First MB cmd after Hitless Update",
        post_hu_rc,
    ));

    print_perf_table(label, model.type_name(), &rows);
}

#[test]
fn test_boot_perf_mldsa() {
    run_boot_and_runtime_suite("ML-DSA-87 + ECDSA-P384", FwVerificationPqcKeyType::MLDSA);
}

#[test]
fn test_boot_perf_mldsa_m4_early() {
    run_m4_early_suite("ML-DSA-87 + ECDSA-P384", FwVerificationPqcKeyType::MLDSA);
}

#[test]
fn test_boot_perf_lms() {
    run_boot_and_runtime_suite("LMS + ECDSA-P384", FwVerificationPqcKeyType::LMS);
}

#[test]
fn test_boot_perf_lms_m4_early() {
    run_m4_early_suite("LMS + ECDSA-P384", FwVerificationPqcKeyType::LMS);
}
