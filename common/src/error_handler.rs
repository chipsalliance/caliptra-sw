// Licensed under the Apache-2.0 license
use caliptra_cfi_lib::cfi_launder;
use caliptra_drivers::{
    cprintln, report_fw_error_fatal, report_fw_error_non_fatal, Aes, Ecc384, Hmac, KeyVault,
    Mailbox, MlKem1024, Mldsa87, Sha256, Sha2_512_384, Sha2_512_384Acc, Sha3, SocIfc,
};
#[cfg(feature = "rom")]
use caliptra_registers::{ecc::EccReg, hmac::HmacReg, sha256::Sha256Reg, sha512::Sha512Reg};
use caliptra_registers::{sha512_acc::Sha512AccCsr, soc_ifc::SocIfcReg};

#[inline(never)]
unsafe fn zeroize_and_lock() {
    // Acquire the SHA Accelerator lock before zeroizing it so uC writes
    // to SHA512_ACC_CSR.CONTROL.ZEROIZE pass valid_user gating.
    Sha2_512_384Acc::lock();

    // Zeroize the crypto blocks.
    Aes::zeroize();
    Ecc384::zeroize();
    Hmac::zeroize();
    Mldsa87::zeroize_no_wait();
    MlKem1024::zeroize_no_wait();
    Sha256::zeroize();
    Sha2_512_384::zeroize();
    Sha2_512_384Acc::zeroize();
    Sha3::zeroize();

    // Zeroize the key vault.
    KeyVault::zeroize();

    // Stop the watchdog timer.
    // Note: This is an idempotent operation.
    SocIfc::stop_wdt1();
}

#[cfg(feature = "rom")]
#[inline(never)]
unsafe fn or_mmio_words(ptr: *const u32, words: usize) -> u32 {
    let mut acc = 0u32;
    let mut i = 0;
    while i < words {
        acc |= core::ptr::read_volatile(ptr.add(i));
        i += 1;
    }
    acc
}

unsafe fn zeroize_readback_residual() -> u32 {
    let sha512_acc_reg = Sha512AccCsr::new();
    let sha512_acc = sha512_acc_reg.regs();
    let soc_ifc_reg = SocIfcReg::new();

    #[allow(unused_mut)]
    let mut residual =
        u32::from(sha512_acc.lock().read().lock() && sha512_acc.status().read().soc_has_lock())
            | u32::from(soc_ifc_reg.regs().cptra_wdt_timer1_en().read().timer1_en());

    #[cfg(feature = "rom")]
    {
        let ecc_reg = EccReg::new();
        let ecc = ecc_reg.regs();
        residual |= or_mmio_words(ecc.pubkey_x().at(0).ptr, 12);
        residual |= or_mmio_words(ecc.pubkey_y().at(0).ptr, 12);
        residual |= or_mmio_words(ecc.sign_r().at(0).ptr, 12);
        residual |= or_mmio_words(ecc.sign_s().at(0).ptr, 12);
        residual |= or_mmio_words(ecc.verify_r().at(0).ptr, 12);

        let hmac_reg = HmacReg::new();
        residual |= or_mmio_words(hmac_reg.regs().hmac512_tag().at(0).ptr, 16);

        let sha256_reg = Sha256Reg::new();
        residual |= or_mmio_words(sha256_reg.regs().digest().at(0).ptr, 8);

        let sha512_reg = Sha512Reg::new();
        residual |= or_mmio_words(sha512_reg.regs().digest().at(0).ptr, 16);

        residual |= or_mmio_words(sha512_acc.digest().at(0).ptr, 16);
    }

    residual
}

#[inline(never)]
fn report_error_codes(code: u32) {
    report_fw_error_fatal(code);
    // Populate the non-fatal error code too; if there was a
    // non-fatal error stored here before we don't want somebody
    // mistakenly thinking that was the reason for their mailbox
    // command failure.
    report_fw_error_non_fatal(code);
}

#[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
#[inline(never)]
unsafe extern "C" fn abort_pending_mbox() {
    Mailbox::abort_pending_soc_to_uc_transactions();
}

#[allow(clippy::empty_loop)]
pub fn handle_fatal_error(code: u32) -> ! {
    cprintln!("Fatal Error: 0x{:08X}", code);

    unsafe {
        zeroize_and_lock();
        let _ = cfi_launder(code);
        zeroize_and_lock();
        if cfi_launder(zeroize_readback_residual()) != 0 {
            zeroize_and_lock();
        }
    }

    report_error_codes(code);
    let _ = cfi_launder(code);
    report_error_codes(code);

    let err_mismatch = unsafe {
        let soc_ifc_reg = SocIfcReg::new();
        let soc = soc_ifc_reg.regs();
        (soc.cptra_fw_error_fatal().read() ^ code) | (soc.cptra_fw_error_non_fatal().read() ^ code)
    };
    if cfi_launder(err_mismatch) != 0 {
        report_error_codes(code);
    }

    // Do not re-write the fatal/non-fatal error registers inside the terminal
    // mailbox-abort loop: FIPS self-tests clear the error registers from the
    // SoC after fatal error entry and verify subsequent mailbox aborts report 0.
    #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
    unsafe {
        let abort_fn = abort_pending_mbox as *const () as usize;
        core::arch::asm!(
            "2:",
            "jalr ra, s2, 0",
            "j 2b",
            "j 2b",
            "unimp",
            in("s2") abort_fn,
            options(noreturn),
        );
    }

    #[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64")))]
    loop {
        // SoC firmware might be stuck waiting for Caliptra to finish
        // executing this pending mailbox transaction. Notify them that
        // we've failed.
        unsafe { Mailbox::abort_pending_soc_to_uc_transactions() };
    }
}
