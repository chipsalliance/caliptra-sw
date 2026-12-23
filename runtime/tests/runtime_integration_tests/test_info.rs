// Licensed under the Apache-2.0 license.
#![allow(unused_imports)]
#![allow(dead_code)]
#![allow(unexpected_cfgs)]
#![allow(clippy::result_large_err)]

use crate::common::{default_soc_manifest_bytes, run_rt_test, RuntimeTestArgs};
use crate::common::{DEFAULT_MCU_FW, PQC_KEY_TYPE};
use caliptra_api::SocManager;
use caliptra_builder::{
    firmware::{APP_WITH_UART, APP_WITH_UART_FPGA, FMC_WITH_UART},
    ImageOptions,
};
use caliptra_common::{
    capabilities::Capabilities,
    mailbox_api::{
        CapabilitiesResp, CommandId, FeProgReq, FwInfoResp, GetIdevEcc384InfoResp,
        GetIdevMldsa87InfoResp, MailboxReq, MailboxReqHeader, MailboxRespHeader,
        MailboxRespHeaderVarSize,
    },
};
use caliptra_hw_model::{
    BootParams, DefaultHwModel, DeviceLifecycle, Fuses, HwModel, InitParams, ModelError,
    SecurityState, SubsystemInitParams,
};
use caliptra_image_crypto::OsslCrypto as Crypto;
use caliptra_image_gen::ImageGenerator;
use caliptra_image_types::RomInfo;
use caliptra_runtime::RtBootStatus;
use core::mem::size_of;
use sha2::{Digest, Sha384};
use x509_parser::prelude::*;
use zerocopy::{FromBytes, IntoBytes};

#[derive(asn1::Asn1Read)]
struct Fwid<'a> {
    _hash_alg: asn1::ObjectIdentifier,
    digest: &'a [u8],
}

#[derive(asn1::Asn1Read)]
struct TcbInfo<'a> {
    #[implicit(0)]
    _vendor: Option<asn1::Utf8String<'a>>,
    #[implicit(1)]
    _model: Option<asn1::Utf8String<'a>>,
    #[implicit(2)]
    _version: Option<asn1::Utf8String<'a>>,
    #[implicit(3)]
    _svn: Option<u64>,
    #[implicit(4)]
    _layer: Option<u64>,
    #[implicit(5)]
    _index: Option<u64>,
    #[implicit(6)]
    fwids: Option<asn1::SequenceOf<'a, Fwid<'a>>>,
    #[implicit(7)]
    _flags: Option<asn1::BitString<'a>>,
    #[implicit(8)]
    _vendor_info: Option<&'a [u8]>,
    #[implicit(9)]
    tcb_type: Option<&'a [u8]>,
    #[implicit(10)]
    _flags_mask: Option<asn1::BitString<'a>>,
}

fn find_rom_info(rom: &[u8]) -> Option<RomInfo> {
    // RomInfo is 64-byte aligned and the last data in the ROM bin
    // Iterate backwards by 64-byte increments (assumes rom size will always be 64 byte aligned)
    for i in (0..rom.len() - 63).rev().step_by(64) {
        let chunk = &rom[i..i + 64];

        // Check if the chunk contains non-zero data
        if chunk.iter().any(|&byte| byte != 0) {
            // Found non-zero data, return RomInfo constructed from the data
            if let Ok(rom_info) = RomInfo::read_from_bytes(&rom[i..i + size_of::<RomInfo>()]) {
                return Some(rom_info);
            }
        }
    }

    // No non-zero data found
    None
}

pub fn get_fwinfo(model: &mut DefaultHwModel) -> FwInfoResp {
    let info = get_fwinfo_allow_attestation_disabled(model);
    assert_eq!(info.attestation_disabled, 0);
    info
}

pub fn get_fwinfo_allow_attestation_disabled(model: &mut DefaultHwModel) -> FwInfoResp {
    let payload = MailboxReqHeader {
        chksum: caliptra_common::checksum::calc_checksum(u32::from(CommandId::FW_INFO), &[]),
    };

    let resp = model
        .mailbox_execute(u32::from(CommandId::FW_INFO), payload.as_bytes())
        .unwrap()
        .unwrap();

    assert_eq!(resp.len(), size_of::<FwInfoResp>());
    let info = FwInfoResp::read_from_bytes(resp.as_slice()).unwrap();

    // Verify checksum and FIPS status
    assert!(caliptra_common::checksum::verify_checksum(
        info.hdr.chksum,
        0x0,
        &resp[core::mem::size_of_val(&info.hdr.chksum)..],
    ));
    assert_eq!(
        info.hdr.fips_status,
        MailboxRespHeader::FIPS_STATUS_APPROVED
    );
    info
}

fn next_fw_info_ext_record<'a>(data: &'a [u8], offset: &mut usize) -> (&'a [u8], &'a [u8]) {
    let header = &data[*offset..*offset + 4];
    let type_len = u16::from_le_bytes(header[..2].try_into().unwrap()) as usize;
    let value_len = u16::from_le_bytes(header[2..].try_into().unwrap()) as usize;
    let type_start = *offset + 4;
    let value_start = type_start + type_len;
    let end = value_start + value_len;
    let record_type = &data[type_start..value_start];
    let value = &data[value_start..end];
    *offset = end;
    (record_type, value)
}

#[test]
fn test_fw_info_ext_matches_fmc_alias_fwids() {
    let mut model = run_rt_test(RuntimeTestArgs::default());
    let fw_info = get_fwinfo(&mut model);
    let mut request = MailboxReq::FwInfoExt(MailboxReqHeader::default());
    request.populate_chksum().unwrap();
    let response = model
        .mailbox_execute(u32::from(request.cmd_code()), request.as_bytes().unwrap())
        .unwrap()
        .unwrap();
    let (header, _) = MailboxRespHeaderVarSize::ref_from_prefix(response.as_slice()).unwrap();
    let data_len = header.data_len as usize;
    assert_eq!(
        response.len(),
        size_of::<MailboxRespHeaderVarSize>() + data_len
    );
    assert!(caliptra_common::checksum::verify_checksum(
        header.hdr.chksum,
        0,
        &response[size_of::<u32>()..],
    ));

    let data = &response[size_of::<MailboxRespHeaderVarSize>()..];
    assert_eq!(data.len(), data_len);
    let mut offset = 0;
    let (record_type, fw_info_value) = next_fw_info_ext_record(data, &mut offset);
    assert_eq!(record_type, b"FW_INFO");
    assert_eq!(
        fw_info_value,
        &fw_info.as_bytes()[size_of::<MailboxRespHeader>()..]
    );
    let (record_type, vendor_value) = next_fw_info_ext_record(data, &mut offset);
    assert_eq!(record_type, b"CALIPTRA_2_X_FUSE_VENDOR_INFO");
    assert!(matches!(vendor_value.len(), 54 | 55));
    let (record_type, owner_value) = next_fw_info_ext_record(data, &mut offset);
    assert_eq!(record_type, b"CALIPTRA_2_X_FUSE_OWNER_INFO");
    assert_eq!(owner_value.len(), 59);
    assert_eq!(offset, data.len());

    let cert_resp = crate::common::get_ecc_fmc_alias_cert(&mut model);
    let cert_der = &cert_resp.data[..cert_resp.data_size as usize];
    let (_, cert) = X509Certificate::from_der(cert_der).unwrap();
    let multi_tcb_info_oid = x509_parser::oid_registry::asn1_rs::oid!(2.23.133 .5 .4 .5);
    let ext = cert
        .get_extension_unique(&multi_tcb_info_oid)
        .unwrap()
        .expect("MultiTcbInfo extension missing");
    let tcb_infos = asn1::parse_single::<asn1::SequenceOf<TcbInfo>>(ext.value).unwrap();
    let mut tcb_infos: Vec<TcbInfo> = tcb_infos.collect();

    for (record_type, value) in [
        (b"CALIPTRA_2_X_FUSE_VENDOR_INFO".as_slice(), vendor_value),
        (b"CALIPTRA_2_X_FUSE_OWNER_INFO".as_slice(), owner_value),
    ] {
        let tcb_info = tcb_infos
            .iter_mut()
            .find(|tcb_info| tcb_info.tcb_type == Some(record_type))
            .expect("TCB info entry missing");
        let fwid = tcb_info.fwids.take().unwrap().next().unwrap();
        assert_eq!(Sha384::digest(value).as_slice(), fwid.digest);
    }
}

fn fw_info_subsystem_model(init_params: InitParams<'_>) -> DefaultHwModel {
    let rom = crate::common::rom_for_fw_integration_tests().unwrap();
    let mut model = run_rt_test(RuntimeTestArgs {
        init_params: Some(InitParams {
            rom: &rom,
            security_state: *SecurityState::default()
                .set_device_lifecycle(DeviceLifecycle::Production),
            subsystem_mode: true,
            ss_init_params: SubsystemInitParams {
                enable_mcu_uart_log: true,
                ..Default::default()
            },
            ..init_params
        }),
        subsystem_mode: true,
        ..Default::default()
    });
    // Normal boot-status updates are suppressed while debug is locked.
    assert!(model
        .soc_ifc()
        .cptra_flow_status()
        .read()
        .ready_for_runtime());
    model
}

#[test]
#[cfg(not(any(
    feature = "verilator",
    feature = "fpga_realtime",
    feature = "fpga_subsystem"
)))]
fn test_fw_info_fe_metadata() {
    let cases = [
        ([0, 0], [0, 0], 0),
        ([0, 1], [0, 0], 1),
        ([u32::MAX; 2], [u32::MAX, 0x03ff_ffff], 2), // 58 marker bits
        ([u32::MAX; 2], [u32::MAX; 2], 2),
        ([0, 0], [u32::MAX, 0x01ff_ffff], 3), // 57 marker bits
        ([0, 0], [0, 1], 3),
    ];
    for granularity_64 in [true, false] {
        let mut model = fw_info_subsystem_model(InitParams {
            uds_fuse_row_granularity_64: granularity_64,
            ..Default::default()
        });
        for (digest, marker, status) in cases {
            for partition in 0..4 {
                let offset = (80 + partition * 24) / 4;
                let bank = model.otp_fuse_bank_mut();
                bank[offset + 2..offset + 4].copy_from_slice(&digest);
                bank[offset + 4..offset + 6].copy_from_slice(&marker);
            }
            assert_eq!(get_fwinfo(&mut model).fe_status, status * 0x55);
        }
        for (partition, (digest, marker, _)) in [cases[0], cases[1], cases[2], cases[4]]
            .into_iter()
            .enumerate()
        {
            let offset = (80 + partition * 24) / 4;
            let bank = model.otp_fuse_bank_mut();
            bank[offset + 2..offset + 4].copy_from_slice(&digest);
            bank[offset + 4..offset + 6].copy_from_slice(&marker);
        }
        assert_eq!(get_fwinfo(&mut model).fe_status, 0xe4);
    }
}

#[test]
#[cfg(not(any(feature = "verilator", feature = "fpga_realtime")))]
fn test_fw_info_fe_live_programming() {
    let granularities: &[bool] = if cfg!(feature = "fpga_subsystem") {
        // The subsystem FPGA uses 64-bit DAI accesses for secret partitions.
        &[true]
    } else {
        &[true, false]
    };
    for &granularity_64 in granularities {
        let mut model = fw_info_subsystem_model(InitParams {
            uds_fuse_row_granularity_64: granularity_64,
            ..Default::default()
        });
        assert_eq!(get_fwinfo(&mut model).fe_status, 0);
        let mut expected = 0;
        for partition in 0..4 {
            let mut req = MailboxReq::FeProg(FeProgReq {
                hdr: MailboxReqHeader { chksum: 0 },
                partition,
            });
            req.populate_chksum().unwrap();
            model
                .mailbox_execute(u32::from(CommandId::FE_PROG), req.as_bytes().unwrap())
                .unwrap()
                .unwrap();
            expected |= 1 << (2 * partition);
            assert_eq!(get_fwinfo(&mut model).fe_status, expected);
        }
    }
}

#[test]
#[cfg(not(any(
    feature = "verilator",
    feature = "fpga_realtime",
    feature = "fpga_subsystem"
)))]
fn test_fw_info_fe_unavailable() {
    let mut model = fw_info_subsystem_model(InitParams::default());
    let original = get_fwinfo(&mut model);
    assert_eq!(original.fe_status, 0);
    model.set_otp_error_injection(true);
    let failed = get_fwinfo(&mut model);
    assert_eq!(failed.fe_status, FwInfoResp::FE_STATUS_ERROR_ALL);
    assert_eq!(failed.fw_svn, original.fw_svn);
    model.set_otp_error_injection(false);
    assert_eq!(get_fwinfo(&mut model).fe_status, 0);
    model.lock_otp_dai();
    assert_eq!(
        get_fwinfo(&mut model).fe_status,
        FwInfoResp::FE_STATUS_ERROR_ALL
    );
}

#[test]
#[cfg(not(any(
    feature = "verilator",
    feature = "fpga_realtime",
    feature = "fpga_subsystem"
)))]
fn test_fw_info_fe_dma_failure_and_dai_timeout() {
    for init_params in [
        InitParams {
            otp_status_reg_offset: 0xfc,
            ..Default::default()
        },
        InitParams {
            otp_dai_idle_bit_offset: 31,
            ..Default::default()
        },
    ] {
        let mut model = fw_info_subsystem_model(init_params);
        assert_eq!(
            get_fwinfo(&mut model).fe_status,
            FwInfoResp::FE_STATUS_ERROR_ALL
        );
    }
}

#[test]
#[cfg(not(any(
    feature = "verilator",
    feature = "fpga_realtime",
    feature = "fpga_subsystem"
)))]
fn test_fw_info_fe_redacted_digests() {
    let hides_digests = caliptra_registers::CALIPTRA_HW_REV_CHOSEN == "latest";
    for debug_intent in [false, true] {
        let mut model = fw_info_subsystem_model(InitParams {
            debug_intent,
            ..Default::default()
        });
        let bank = model.otp_fuse_bank_mut();
        bank[22..24].copy_from_slice(&[0, 1]); // FE0 digest
        bank[36..38].copy_from_slice(&[u32::MAX; 2]); // FE2 marker
        bank[42..44].copy_from_slice(&[0, 1]); // FE3 partial marker

        if !debug_intent {
            assert_eq!(
                get_fwinfo_allow_attestation_disabled(&mut model).fe_status,
                0xe1
            );
            if hides_digests {
                model.lock_otp_secret_digests();
            }
        }
        assert_eq!(
            get_fwinfo_allow_attestation_disabled(&mut model).fe_status,
            if hides_digests { 0xef } else { 0xe1 }
        );
    }
}

#[test]
#[cfg(feature = "slow_tests")]
fn test_fw_info() {
    let fpga = cfg!(feature = "fpga_subsystem");
    let app = if fpga {
        &APP_WITH_UART_FPGA
    } else {
        &APP_WITH_UART
    };
    let mcu_fw_image: Option<&[u8]> = if fpga {
        Some(&DEFAULT_MCU_FW[..])
    } else {
        None
    };

    for pqc_key_type in PQC_KEY_TYPE.iter() {
        let soc_manifest = if fpga {
            Some(default_soc_manifest_bytes(*pqc_key_type, 1))
        } else {
            None
        };
        let mut image_opts = ImageOptions {
            pqc_key_type: *pqc_key_type,
            ..Default::default()
        };
        image_opts.vendor_config.pl0_pauser = Some(0x1);
        image_opts.fmc_version = 0xaaaa;
        image_opts.app_version = 0xbbbbbbbb;

        let mut image_opts10 = image_opts.clone();
        image_opts10.fw_svn = 10;

        let image =
            caliptra_builder::build_and_sign_image(&FMC_WITH_UART, app, image_opts10).unwrap();

        // Set fuses
        let image_generator = ImageGenerator::new(Crypto::default());
        let owner_pub_key_hash = image_generator
            .owner_pubkey_digest(&image.manifest.preamble)
            .unwrap();
        let vendor_pub_key_hash = image_generator
            .vendor_pubkey_info_digest(&image.manifest.preamble)
            .unwrap();

        let fuses = Fuses {
            fuse_pqc_key_type: *pqc_key_type as u32,
            owner_pk_hash: owner_pub_key_hash,
            vendor_pk_hash: vendor_pub_key_hash,
            ..Default::default()
        };

        // Cannot use run_rt_test since we need the rom and image to verify info
        let rom = crate::common::rom_for_fw_integration_tests().unwrap();
        let init_params = InitParams {
            fuses,
            rom: &rom,
            subsystem_mode: fpga,
            ss_init_params: SubsystemInitParams {
                enable_mcu_uart_log: true,
                ..Default::default()
            },
            ..Default::default()
        };

        let mut model = caliptra_hw_model::new(
            init_params,
            BootParams {
                fw_image: Some(&image.to_bytes().unwrap()),
                soc_manifest: soc_manifest.as_deref(),
                mcu_fw_image,
                ..Default::default()
            },
        )
        .unwrap();
        model.step_until(|m| m.soc_ifc().cptra_flow_status().read().ready_for_runtime());

        let rom_info = find_rom_info(&rom).unwrap();

        let get_fwinfo = |model: &mut DefaultHwModel| {
            let payload = MailboxReqHeader {
                chksum: caliptra_common::checksum::calc_checksum(
                    u32::from(CommandId::FW_INFO),
                    &[],
                ),
            };

            let resp = model
                .mailbox_execute(u32::from(CommandId::FW_INFO), payload.as_bytes())
                .unwrap()
                .unwrap();

            assert_eq!(resp.len(), 400);
            let info = FwInfoResp::read_from_bytes(resp.as_slice()).unwrap();
            if !fpga {
                assert_eq!(info.fe_status, FwInfoResp::FE_STATUS_ERROR_ALL);
            }

            // Verify checksum and FIPS status
            assert!(caliptra_common::checksum::verify_checksum(
                info.hdr.chksum,
                0x0,
                &resp[core::mem::size_of_val(&info.hdr.chksum)..],
            ));
            assert_eq!(
                info.hdr.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED
            );
            assert_eq!(info.attestation_disabled, 0);
            info
        };

        let update_to = |model: &mut DefaultHwModel, image: &[u8]| {
            model
                .mailbox_execute(u32::from(CommandId::FIRMWARE_LOAD), image)
                .unwrap();

            model.step_until(|m| m.soc_ifc().cptra_flow_status().read().ready_for_runtime());
        };

        let info = get_fwinfo(&mut model);
        // Verify FW info
        assert_eq!(info.pl0_pauser, 0x1);
        assert_eq!(info.fw_svn, 10);
        assert_eq!(info.min_fw_svn, 10);
        // Verify revision (Commit ID) and digest of each component
        assert_eq!(info.rom_revision, rom_info.revision);
        assert_eq!(info.fmc_revision, image.manifest.fmc.revision);
        assert_eq!(info.runtime_revision, image.manifest.runtime.revision);
        assert_eq!(info.rom_sha256_digest, rom_info.sha256_digest);
        assert_eq!(info.fmc_sha384_digest, image.manifest.fmc.digest);
        assert_eq!(info.runtime_sha384_digest, image.manifest.runtime.digest);
        assert_eq!(info.most_recent_fw_error, 0x0);
        assert_eq!(info.owner_pub_key_hash, owner_pub_key_hash);
        assert_eq!(info.vendor_pub_key_hash, vendor_pub_key_hash);
        assert_eq!(info.image_manifest_pqc_type, *pqc_key_type as u32);
        assert_eq!(
            info.vendor_ecc384_pub_key_index,
            image.manifest.preamble.vendor_ecc_pub_key_idx
        );
        assert_eq!(
            info.vendor_pqc_pub_key_index,
            image.manifest.preamble.vendor_pqc_pub_key_idx
        );

        // Make image with newer SVN.
        let mut image_opts20 = image_opts.clone();
        image_opts20.fw_svn = 20;

        let image20 = caliptra_builder::build_and_sign_image(&FMC_WITH_UART, app, image_opts20)
            .unwrap()
            .to_bytes()
            .unwrap();

        // Trigger an update reset.
        update_to(&mut model, &image20);

        let info = get_fwinfo(&mut model);
        assert_eq!(info.fw_svn, 20);
        assert_eq!(info.min_fw_svn, 10);
        assert_eq!(info.cold_boot_fw_svn, 10);
        assert_eq!(info.image_manifest_pqc_type, *pqc_key_type as u32);
        assert_eq!(
            info.vendor_ecc384_pub_key_index,
            image.manifest.preamble.vendor_ecc_pub_key_idx
        );
        assert_eq!(
            info.vendor_pqc_pub_key_index,
            image.manifest.preamble.vendor_pqc_pub_key_idx
        );

        // Make image with older SVN.
        let mut image_opts5 = image_opts;
        image_opts5.fw_svn = 5;

        let image5 = caliptra_builder::build_and_sign_image(&FMC_WITH_UART, app, image_opts5)
            .unwrap()
            .to_bytes()
            .unwrap();

        update_to(&mut model, &image5);
        let info = get_fwinfo(&mut model);
        assert_eq!(info.fw_svn, 5);
        assert_eq!(info.min_fw_svn, 5);
        assert_eq!(info.cold_boot_fw_svn, 10);
        assert_eq!(info.image_manifest_pqc_type, *pqc_key_type as u32);
        assert_eq!(
            info.vendor_ecc384_pub_key_index,
            image.manifest.preamble.vendor_ecc_pub_key_idx
        );
        assert_eq!(
            info.vendor_pqc_pub_key_index,
            image.manifest.preamble.vendor_pqc_pub_key_idx
        );

        // Go back to SVN 20
        update_to(&mut model, &image20);
        let info = get_fwinfo(&mut model);
        assert_eq!(info.fw_svn, 20);
        assert_eq!(info.min_fw_svn, 5);
        assert_eq!(info.cold_boot_fw_svn, 10);
        assert_eq!(info.image_manifest_pqc_type, *pqc_key_type as u32);
        assert_eq!(
            info.vendor_ecc384_pub_key_index,
            image.manifest.preamble.vendor_ecc_pub_key_idx
        );
        assert_eq!(
            info.vendor_pqc_pub_key_index,
            image.manifest.preamble.vendor_pqc_pub_key_idx
        );
    }
}

#[test]
fn test_fw_most_recent_fw_error() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    model.step_until(|m| {
        m.soc_ifc().cptra_boot_status().read() == u32::from(RtBootStatus::RtReadyForCommands)
    });

    let info = get_fwinfo(&mut model);
    assert_eq!(info.most_recent_fw_error, 0);

    // Inject a non-fatal FW error
    // Generate an INVALID_CHECKSUM error
    let invalid_chksum_err = u32::from(caliptra_drivers::CaliptraError::RUNTIME_INVALID_CHECKSUM);
    // Send a command with an invalid checksum
    let payload = MailboxReqHeader { chksum: 0xABCD };
    let error = model
        .mailbox_execute(u32::from(CommandId::FW_INFO), payload.as_bytes())
        .unwrap_err();

    // Ensure the right non-fatal error was reported
    if let ModelError::MailboxCmdFailed(code) = error {
        assert_eq!(code, invalid_chksum_err);
    } else {
        panic!(
            "Mailbox command should have failed with error {}, instead failed with {} error",
            invalid_chksum_err, error
        )
    }

    // Send another FW_INFO command
    let info = get_fwinfo(&mut model);
    // Fatal error should have been cleared by the new command
    assert_eq!(model.soc_ifc().cptra_fw_error_non_fatal().read(), 0x0);
    // Info should have still reported the old error
    assert_eq!(info.most_recent_fw_error, invalid_chksum_err);

    // Inject a different non-fatal FW error
    // Generate an UNSUPPORTED_COMMAND error
    let rt_unimplemented_cmd =
        u32::from(caliptra_drivers::CaliptraError::RUNTIME_UNIMPLEMENTED_COMMAND);
    // Send a command with an invalid opcode
    let payload = MailboxReqHeader {
        chksum: caliptra_common::checksum::calc_checksum(0xABCD, &[]),
    };
    let error = model
        .mailbox_execute(0xABCD, payload.as_bytes())
        .unwrap_err();

    // Ensure the right non-fatal error was reported
    if let ModelError::MailboxCmdFailed(code) = error {
        assert_eq!(code, rt_unimplemented_cmd);
    } else {
        panic!(
            "Mailbox command should have failed with error {}, instead failed with {} error",
            rt_unimplemented_cmd, error
        )
    }

    // Send another FW_INFO command
    let info = get_fwinfo(&mut model);
    // Fatal error should have been cleared by the new command
    assert_eq!(model.soc_ifc().cptra_fw_error_non_fatal().read(), 0x0);
    // Info should have still reported the old error
    assert_eq!(info.most_recent_fw_error, rt_unimplemented_cmd);
}

#[test]
fn test_idev_id_ecc384_info() {
    let mut model = run_rt_test(RuntimeTestArgs::default());
    let payload = MailboxReqHeader {
        chksum: caliptra_common::checksum::calc_checksum(
            u32::from(CommandId::GET_IDEV_ECC384_INFO),
            &[],
        ),
    };
    let resp = model
        .mailbox_execute(
            u32::from(CommandId::GET_IDEV_ECC384_INFO),
            payload.as_bytes(),
        )
        .unwrap()
        .unwrap();
    GetIdevEcc384InfoResp::read_from_bytes(resp.as_slice()).unwrap();
}

#[test]
fn test_idev_id_mldsa87_info() {
    let mut model = run_rt_test(RuntimeTestArgs::default());
    let payload = MailboxReqHeader {
        chksum: caliptra_common::checksum::calc_checksum(
            u32::from(CommandId::GET_IDEV_MLDSA87_INFO),
            &[],
        ),
    };
    let resp = model
        .mailbox_execute(
            u32::from(CommandId::GET_IDEV_MLDSA87_INFO),
            payload.as_bytes(),
        )
        .unwrap()
        .unwrap();
    GetIdevMldsa87InfoResp::read_from_bytes(resp.as_slice()).unwrap();
}

#[test]
fn test_capabilities() {
    let mut model = run_rt_test(RuntimeTestArgs::default());
    let payload = MailboxReqHeader {
        chksum: caliptra_common::checksum::calc_checksum(u32::from(CommandId::CAPABILITIES), &[]),
    };
    let resp = model
        .mailbox_execute(u32::from(CommandId::CAPABILITIES), payload.as_bytes())
        .unwrap()
        .unwrap();
    let capabilities_resp = CapabilitiesResp::read_from_bytes(resp.as_slice()).unwrap();
    let capabilities = Capabilities::try_from(capabilities_resp.capabilities.as_bytes()).unwrap();
    assert!(capabilities.contains(Capabilities::RT_BASE));
}
