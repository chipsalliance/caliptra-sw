/*++

Licensed under the Apache-2.0 license.

File Name:

    main.rs

Abstract:

    File contains main entry point for Caliptra ROM Test FMC

--*/
#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(not(feature = "std"), no_main)]

use caliptra_common::pcr::PCR_ID_STASH_MEASUREMENT;
use caliptra_common::PcrLogEntry;
use caliptra_common::{mailbox_api, FuseLogEntry, FuseLogEntryId};
use caliptra_drivers::pcr_log::MeasurementLogEntry;
use caliptra_drivers::{
    DataVault, LEArray4x8, Mailbox, PcrBank, PcrId, PersistentDataAccessor, SocIfc,
};
use caliptra_registers::hmac::HmacReg;
use caliptra_registers::pv::PvReg;
use caliptra_registers::soc_ifc::SocIfcReg;
use caliptra_ureg::RealMmioMut;
use caliptra_x509::{
    Ecdsa384CertBuilder, Ecdsa384Signature, FmcAliasCertTbsEcc384, LocalDevIdCertTbsEcc384,
};
use zerocopy::IntoBytes;

#[cfg(not(feature = "std"))]
core::arch::global_asm!(include_str!("start.S"));

mod exception;
mod print;

const FW_LOAD_CMD_OPCODE: u32 = mailbox_api::CommandId::FIRMWARE_LOAD.0;
const INCREASE_FW_SOFT_ARB_SVN_CMD_OPCODE: u32 = mailbox_api::CommandId::INCREASE_FW_SOFT_ARB_SVN.0;
const EXTERNAL_CMD_OPCODE: u32 = mailbox_api::CommandId::EXTERNAL_MAILBOX_CMD.0;

#[cfg(feature = "std")]
pub fn main() {}

const BANNER: &str = r#"
Running Caliptra FMC ...
"#;

#[no_mangle]
pub extern "C" fn fmc_entry() -> ! {
    cprintln!("{}", BANNER);

    if cfg!(not(feature = "fake-fmc")) {
        let persistent_data = unsafe { PersistentDataAccessor::new() };
        assert!(persistent_data.get().rom.fht.is_valid());
    }

    process_mailbox_commands();

    caliptra_drivers::ExitCtrl::exit(0)
}

#[no_mangle]
#[inline(never)]
#[allow(clippy::empty_loop)]
extern "C" fn exception_handler(exception: &exception::ExceptionRecord) {
    cprintln!(
        "FMC EXCEPTION mcause=0x{:08X} mscause=0x{:08X} mepc=0x{:08X}",
        exception.mcause,
        exception.mscause,
        exception.mepc
    );

    {
        let mut soc_ifc = unsafe { SocIfcReg::new() };
        let soc_ifc = soc_ifc.regs_mut();
        let ext_info = soc_ifc.cptra_fw_extended_error_info();
        ext_info.at(0).write(|_| exception.mcause);
        ext_info.at(1).write(|_| exception.mscause);
        ext_info.at(2).write(|_| exception.mepc);
        ext_info.at(3).write(|_| exception.ra);
    }

    loop {
        unsafe { Mailbox::abort_pending_soc_to_uc_transactions() };
    }
}

#[no_mangle]
#[inline(never)]
#[allow(clippy::empty_loop)]
extern "C" fn nmi_handler(exception: &exception::ExceptionRecord) {
    cprintln!(
        "FMC NMI mcause=0x{:08X} mscause=0x{:08X} mepc=0x{:08X}",
        exception.mcause,
        exception.mscause,
        exception.mepc
    );

    {
        let mut soc_ifc = unsafe { SocIfcReg::new() };
        let soc_ifc = soc_ifc.regs_mut();
        let ext_info = soc_ifc.cptra_fw_extended_error_info();
        ext_info.at(0).write(|_| exception.mcause);
        ext_info.at(1).write(|_| exception.mscause);
        ext_info.at(2).write(|_| exception.mepc);
        ext_info.at(3).write(|_| exception.ra);
    }

    loop {
        unsafe { Mailbox::abort_pending_soc_to_uc_transactions() };
    }
}

#[panic_handler]
#[inline(never)]
#[cfg(not(feature = "std"))]
#[allow(clippy::empty_loop)]
fn fmc_panic(_: &core::panic::PanicInfo) -> ! {
    cprintln!("FMC Panic!!");
    loop {}
}

fn create_certs(mbox: &caliptra_registers::mbox::RegisterBlock<RealMmioMut>) {
    //
    // Create LDEVID cert.
    //

    // Retrieve the ECC public key and signature from the data vault.
    let persistent_data = unsafe { PersistentDataAccessor::new() };
    let data_vault = &persistent_data.get().rom.data_vault;

    let ldevid_pub_key = data_vault.ldev_dice_ecc_pub_key();
    let mut _pub_der: [u8; 97] = ldevid_pub_key.to_der();
    cprint_slice!("[fmc] LDEVID PUBLIC KEY DER", _pub_der);

    let sig = data_vault.ldev_dice_ecc_signature();

    let ecdsa_sig = Ecdsa384Signature {
        r: sig.r.into(),
        s: sig.s.into(),
    };
    let mut tbs: [u8; core::mem::size_of::<LocalDevIdCertTbsEcc384>()] =
        [0u8; core::mem::size_of::<LocalDevIdCertTbsEcc384>()];
    copy_tbs(&mut tbs, true);

    let mut cert: [u8; 1024] = [0u8; 1024];
    let builder = Ecdsa384CertBuilder::new(
        &tbs[..core::mem::size_of::<LocalDevIdCertTbsEcc384>()],
        &ecdsa_sig,
    )
    .unwrap();
    let _cert_len = builder.build(&mut cert).unwrap();
    cprint_slice_ref!("[fmc] LDEVID cert", &cert[.._cert_len]);

    //
    // Create FMCALIAS cert.
    //

    // Retrieve the public key and signature from the data vault.
    let fmcalias_pub_key = data_vault.fmc_ecc_pub_key();
    let _pub_der: [u8; 97] = fmcalias_pub_key.to_der();
    cprint_slice!("[fmc] FMCALIAS PUBLIC KEY DER", _pub_der);

    let sig = data_vault.fmc_dice_ecc_signature();
    let ecdsa_sig = Ecdsa384Signature {
        r: sig.r.into(),
        s: sig.s.into(),
    };

    let mut tbs: [u8; core::mem::size_of::<FmcAliasCertTbsEcc384>()] =
        [0u8; core::mem::size_of::<FmcAliasCertTbsEcc384>()];
    copy_tbs(&mut tbs, false);

    let mut cert: [u8; 1536] = [0u8; 1536];
    let builder = Ecdsa384CertBuilder::new(
        &tbs[..core::mem::size_of::<FmcAliasCertTbsEcc384>()],
        &ecdsa_sig,
    )
    .unwrap();
    let _cert_len = builder.build(&mut cert).unwrap();
    cprint_slice_ref!("[fmc] FMCALIAS cert", &cert[.._cert_len]);

    mbox.status().write(|w| w.status(|w| w.cmd_complete()));
}

fn copy_tbs(tbs: &mut [u8], ldevid_tbs: bool) {
    let persistent_data = unsafe { PersistentDataAccessor::new() };
    // Copy the tbs from DCCM
    let src = if ldevid_tbs {
        &persistent_data.get().rom.ecc_ldevid_tbs
    } else {
        &persistent_data.get().rom.ecc_fmcalias_tbs
    };
    tbs.copy_from_slice(&src[..tbs.len()]);
}

fn process_mailbox_command(mbox: &caliptra_registers::mbox::RegisterBlock<RealMmioMut>) {
    if !mbox.status().read().mbox_fsm_ps().mbox_execute_uc() {
        return;
    }
    let mut cmd = mbox.cmd().read();
    cprintln!("[fmc] Received command: 0x{:08X}", cmd);
    if cmd == EXTERNAL_CMD_OPCODE {
        let _header = mbox.dataout().read();
        cmd = mbox.dataout().read();
    }

    match cmd {
        0x1000_0000 => {
            read_pcr_log(mbox);
        }
        0x1000_0001 => {
            create_certs(mbox);
        }
        0x1000_0002 => {
            read_fuse_log(mbox);
        }
        0x1000_0003 => {
            read_fht(mbox);
        }
        0x1000_0004 => {
            mbox.status().write(|w| w.status(|w| w.cmd_complete()));
            // Reset the CPU with no command in the mailbox
            trigger_update_reset();
        }

        0x1000_0005 => {
            read_datavault(mbox);
        }
        0x1000_0006 => {
            read_pcrs(mbox);
        }
        0x1000_0007 => {
            try_to_reset_pcrs(mbox);
        }
        0x1000_0008 => {
            read_rom_info(mbox);
        }
        0x1000_0009 => {
            read_pcr31(mbox);
        }
        0x1000_000A => {
            read_measurement_log(mbox);
        }
        0x1000_000B => {
            // Reset the CPU with an unknown command in the mailbox
            trigger_update_reset();
        }
        FW_LOAD_CMD_OPCODE | INCREASE_FW_SOFT_ARB_SVN_CMD_OPCODE => {
            // Reset the CPU with the firmware-update command in the mailbox
            trigger_update_reset();
        }
        // Exit with success
        0x1000_000C => {
            mbox.status().write(|w| w.status(|w| w.cmd_complete()));
            caliptra_drivers::ExitCtrl::exit(0);
        }
        0x1000_000E => {
            validate_fmc_rt_load_in_iccm(mbox);
        }
        0x1000_0010 => {
            test_datavault_pmp(mbox, true);
        }
        0x1000_0011 => {
            test_datavault_pmp(mbox, false);
        }
        0x1000_0012 => {
            get_cmb_aes_key(mbox);
        }
        0x1000_0013 => {
            test_csr_hmac_key_lock(mbox);
        }
        0x1000_0014 => {
            unsafe { SocIfc::new(SocIfcReg::new()) }.assert_ready_for_runtime();
            mbox.status().write(|w| w.status(|w| w.cmd_complete()));
        }
        _ => {}
    }
}

fn process_mailbox_commands() {
    let mut mbox = unsafe { caliptra_registers::mbox::MboxCsr::new() };
    let mbox = mbox.regs_mut();

    #[cfg(feature = "interactive_test_fmc")]
    loop {
        if mbox.status().read().mbox_fsm_ps().mbox_execute_uc() {
            process_mailbox_command(&mbox);
        }
    }

    #[cfg(not(feature = "interactive_test_fmc"))]
    process_mailbox_command(&mbox);
}

fn test_csr_hmac_key_lock(mbox: &caliptra_registers::mbox::RegisterBlock<RealMmioMut>) {
    const MESSAGE: &[u8] = b"CSR HMAC key lock";

    let mut soc_ifc = unsafe { SocIfcReg::new() };
    let mut response = [0u32; 18];
    response[0] = u32::from(soc_ifc.regs().internal_csr_hmac_key_lock().read().lock());
    soc_ifc
        .regs_mut()
        .internal_csr_hmac_key_lock()
        .write(|w| w.lock(false));
    response[1] = u32::from(soc_ifc.regs().internal_csr_hmac_key_lock().read().lock());

    // Drive this public zero-key test directly to stay within the 16 KiB test FMC.
    let mut hmac = unsafe { HmacReg::new() };
    let hmac = hmac.regs_mut();
    hmac.hmac512_ctrl()
        .write(|w| w.zeroize(true).mode(false).csr_mode(false));
    while !hmac.hmac512_status().read().ready() {}
    hmac.hmac512_lfsr_seed().write(&[1, 2, 3, 4, 5, 6]);

    let mut block = [0u8; 128];
    block[..MESSAGE.len()].copy_from_slice(MESSAGE);
    block[MESSAGE.len()] = 0x80;
    let bit_len = (128u128 + MESSAGE.len() as u128) * 8;
    block[112..].copy_from_slice(&bit_len.to_be_bytes());
    hmac.hmac512_block().write(&core::array::from_fn(|i| {
        u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap())
    }));
    hmac.hmac512_ctrl()
        .write(|w| w.init(true).last(true).mode(true).csr_mode(true));
    while !hmac.hmac512_status().read().ready() {}
    assert!(hmac.hmac512_status().read().valid());
    response[2..].copy_from_slice(&hmac.hmac512_tag().read());
    hmac.hmac512_ctrl()
        .write(|w| w.zeroize(true).mode(false).csr_mode(false));

    send_to_mailbox(mbox, response.as_bytes(), true);
}

fn get_cmb_aes_key(mbox: &caliptra_registers::mbox::RegisterBlock<RealMmioMut>) {
    let persistent_data = unsafe { PersistentDataAccessor::new() };
    let key0 = persistent_data.get().rom.cmb_aes_key_share0;
    let key1 = persistent_data.get().rom.cmb_aes_key_share1;
    let mut key = LEArray4x8::default();
    for (i, element) in key.0.iter_mut().enumerate() {
        *element = key0.0[i] ^ key1.0[i];
    }
    let key: [u8; 32] = key.into();
    send_to_mailbox(mbox, &key, true);
}

fn test_datavault_pmp(mbox: &caliptra_registers::mbox::RegisterBlock<RealMmioMut>, start: bool) {
    let persistent_data = unsafe { PersistentDataAccessor::new() };
    let data_vault = &persistent_data.get().rom.data_vault;

    let dv_bytes: &mut [u8] = unsafe {
        core::slice::from_raw_parts_mut(
            data_vault as *const _ as *mut u8,
            core::mem::size_of_val(data_vault),
        )
    };

    mbox.status().write(|w| w.status(|w| w.cmd_complete()));

    if start {
        dv_bytes[0] = 0xFF;
    } else {
        dv_bytes[dv_bytes.len() - 1] = 0xFF;
    }
}

fn validate_fmc_rt_load_in_iccm(mbox: &caliptra_registers::mbox::RegisterBlock<RealMmioMut>) {
    let persistent_data = unsafe { PersistentDataAccessor::new() };
    let data_vault = &persistent_data.get().rom.data_vault;

    let fmc_load_addr = data_vault.fmc_entry_point();
    let rt_load_addr = data_vault.rt_entry_point();
    let fmc_size = mbox.dataout().read() as usize;
    let rt_size = mbox.dataout().read() as usize;

    let fmc_iccm = unsafe {
        let ptr = fmc_load_addr as *mut u32;
        core::slice::from_raw_parts_mut(ptr, fmc_size / 4)
    };

    let rt_iccm = unsafe {
        let ptr = rt_load_addr as *mut u32;
        core::slice::from_raw_parts_mut(ptr, rt_size / 4)
    };

    let mut mismatch = false;
    // [TODO][CAP2.1] Handle Staging area
    let soc_ifc = unsafe { SocIfc::new(SocIfcReg::new()) };
    if !soc_ifc.subsystem_mode() {
        for (idx, _) in fmc_iccm.iter().enumerate().take(fmc_size / 4) {
            let temp = mbox.dataout().read();
            if temp != fmc_iccm[idx] {
                cprint!(
                    "FMC load mismatch at index {} (0x{:08X} != 0x{:08X})",
                    idx,
                    temp,
                    fmc_iccm[idx]
                );
                mismatch = true;
            }
        }
        for (idx, _) in rt_iccm.iter().enumerate().take(rt_size / 4) {
            let temp = mbox.dataout().read();
            if temp != rt_iccm[idx] {
                cprint!(
                    "RT load mismatch at index {} (0x{:08X} != 0x{:08X})",
                    idx,
                    temp,
                    rt_iccm[idx]
                );
                mismatch = true;
            }
        }
    }

    if mismatch {
        send_to_mailbox(mbox, &[1], false);
    } else {
        send_to_mailbox(mbox, &[0], false);
    }
    mbox.dlen().write(|_| 1.try_into().unwrap());
    mbox.status().write(|w| w.status(|w| w.data_ready()));
}

fn read_pcr31(mbox: &caliptra_registers::mbox::RegisterBlock<RealMmioMut>) {
    let pcr_bank = unsafe { PcrBank::new(PvReg::new()) };
    let pcr31: [u8; 48] = pcr_bank.read_pcr(PCR_ID_STASH_MEASUREMENT).into();
    send_to_mailbox(mbox, &pcr31, true);
}

fn read_datavault(mbox: &caliptra_registers::mbox::RegisterBlock<RealMmioMut>) {
    let persistent_data = unsafe { PersistentDataAccessor::new() };
    let data_vault = &persistent_data.get().rom.data_vault;

    send_to_mailbox(mbox, data_vault.as_bytes(), false);

    mbox.dlen()
        .write(|_| (core::mem::size_of::<DataVault>()).try_into().unwrap());
    mbox.status().write(|w| w.status(|w| w.data_ready()));
}

fn trigger_update_reset() {
    unsafe { SocIfcReg::new() }
        .regs_mut()
        .internal_fw_update_reset()
        .write(|w| w.core_rst(true));
}

fn read_pcr_log(mbox: &caliptra_registers::mbox::RegisterBlock<RealMmioMut>) {
    let persistent_data = unsafe { PersistentDataAccessor::new() };
    let pcr_entry_count = persistent_data.get().rom.fht.pcr_log_index as usize;

    for i in 0..pcr_entry_count {
        let pcr_entry = persistent_data.get().rom.pcr_log[i];
        send_to_mailbox(mbox, pcr_entry.as_bytes(), false);
    }

    mbox.dlen().write(|_| {
        (core::mem::size_of::<PcrLogEntry>() * pcr_entry_count)
            .try_into()
            .unwrap()
    });
    mbox.status().write(|w| w.status(|w| w.data_ready()));
}

fn read_measurement_log(mbox: &caliptra_registers::mbox::RegisterBlock<RealMmioMut>) {
    let persistent_data = unsafe { PersistentDataAccessor::new() };
    let measurement_entry_count = persistent_data.get().rom.fht.meas_log_index as usize;

    for i in 0..measurement_entry_count {
        let meas_entry = persistent_data.get().rom.measurement_log[i];
        send_to_mailbox(mbox, meas_entry.as_bytes(), false);
    }

    mbox.dlen().write(|_| {
        (core::mem::size_of::<MeasurementLogEntry>() * measurement_entry_count)
            .try_into()
            .unwrap()
    });
    mbox.status().write(|w| w.status(|w| w.data_ready()));
}

fn swap_word_bytes_inplace(words: &mut [u32]) {
    for word in words.iter_mut() {
        *word = word.swap_bytes()
    }
}

fn read_pcrs(mbox: &caliptra_registers::mbox::RegisterBlock<RealMmioMut>) {
    let pcr_bank = unsafe { PcrBank::new(PvReg::new()) };
    const PCR_COUNT: usize = 32;
    for i in 0..PCR_COUNT {
        let pcr = pcr_bank.read_pcr(PcrId::try_from(i as u8).unwrap());
        let mut pcr_bytes: [u32; 12] = pcr.into();

        swap_word_bytes_inplace(&mut pcr_bytes);
        send_to_mailbox(mbox, pcr.as_bytes(), false);
    }

    mbox.dlen().write(|_| (48 * PCR_COUNT).try_into().unwrap());
    mbox.status().write(|w| w.status(|w| w.data_ready()));
}

// Returns a list of u8 values, 0 on success, 1 on failure:
//   - Whether PCR0 is locked
//   - Whether PCR1 is locked
//   - Whether PCR2 is unlocked
//   - Whether PCR31 is locked
fn try_to_reset_pcrs(mbox: &caliptra_registers::mbox::RegisterBlock<RealMmioMut>) {
    let mut pcr_bank = unsafe { PcrBank::new(PvReg::new()) };

    let res0 = pcr_bank.erase_pcr(PcrId::PcrId0);
    let res1 = pcr_bank.erase_pcr(PcrId::PcrId1);
    let res2 = pcr_bank.erase_pcr(PcrId::PcrId2);
    let res31 = pcr_bank.erase_pcr(PcrId::PcrId31);

    let ret_vals: [u8; 4] = [
        if res0.is_err() { 0 } else { 1 },
        if res1.is_err() { 0 } else { 1 },
        if res2.is_ok() { 0 } else { 1 },
        if res31.is_err() { 0 } else { 1 },
    ];

    send_to_mailbox(mbox, &ret_vals, false);
    mbox.dlen().write(|_| ret_vals.len().try_into().unwrap());
    mbox.status().write(|w| w.status(|w| w.data_ready()));
}

fn read_rom_info(mbox: &caliptra_registers::mbox::RegisterBlock<RealMmioMut>) {
    let persistent_data = unsafe { PersistentDataAccessor::new() };
    send_to_mailbox(
        mbox,
        persistent_data
            .get()
            .rom
            .fht
            .rom_info_addr
            .get()
            .unwrap()
            .as_bytes(),
        true,
    );
}

fn read_fuse_log(mbox: &caliptra_registers::mbox::RegisterBlock<RealMmioMut>) {
    let mut fuse_entry_count = 0;
    loop {
        let fuse_entry = get_fuse_entry(fuse_entry_count);
        if FuseLogEntryId::from(fuse_entry.entry_id) == FuseLogEntryId::Invalid {
            break;
        }

        fuse_entry_count += 1;
        send_to_mailbox(mbox, fuse_entry.as_bytes(), false);
    }

    mbox.dlen().write(|_| {
        (core::mem::size_of::<FuseLogEntry>() * fuse_entry_count)
            .try_into()
            .unwrap()
    });
    mbox.status().write(|w| w.status(|w| w.data_ready()));
}

fn get_fuse_entry(entry_index: usize) -> FuseLogEntry {
    let persistent_data = unsafe { PersistentDataAccessor::new() };
    persistent_data.get().rom.fuse_log[entry_index]
}

fn read_fht(mbox: &caliptra_registers::mbox::RegisterBlock<RealMmioMut>) {
    let persistent_data = unsafe { PersistentDataAccessor::new() };
    send_to_mailbox(mbox, persistent_data.get().rom.fht.as_bytes(), true);
}

fn send_to_mailbox(
    mbox: &caliptra_registers::mbox::RegisterBlock<RealMmioMut>,
    data: &[u8],
    update_mb_state: bool,
) {
    let data_len = data.len();
    let word_size = core::mem::size_of::<u32>();
    let remainder = data_len % word_size;
    let n = data_len - remainder;
    for idx in (0..n).step_by(word_size) {
        mbox.datain()
            .write(|_| u32::from_le_bytes(data[idx..idx + word_size].try_into().unwrap()));
    }

    if remainder > 0 {
        let mut last_word = data[n] as u32;
        for idx in 1..remainder {
            last_word |= (data[n + idx] as u32) << (idx << 3);
        }
        mbox.datain().write(|_| last_word);
    }

    if update_mb_state {
        mbox.dlen().write(|_| data_len as u32);
        mbox.status().write(|w| w.status(|w| w.data_ready()));
    }
}
