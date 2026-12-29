// Licensed under the Apache-2.0 license
use caliptra_drivers::{
    cprintln, report_fw_error_fatal, report_fw_error_non_fatal, Aes, Ecc384, Hmac, KeyVault,
    Mailbox, MlKem1024, Mldsa87, Sha256, Sha2_512_384, Sha2_512_384Acc, Sha3, SocIfc,
};

#[allow(clippy::empty_loop)]
pub fn handle_fatal_error(code: u32) -> ! {
    cprintln!("Fatal Error: 0x{:08X}", code);

    unsafe {
        // Serialize monitored clears. An unmasked hardware fatal requests the RTL-wide clear.
        'monitored: {
            if !Aes::zeroize_and_wait() {
                break 'monitored;
            }

            if !Ecc384::zeroize_and_wait() {
                break 'monitored;
            }

            if !Hmac::zeroize_and_wait() {
                break 'monitored;
            }

            Mldsa87::zeroize_no_wait();
            MlKem1024::zeroize_no_wait();
        }
        Sha256::zeroize();
        Sha2_512_384::zeroize();
        Sha2_512_384Acc::zeroize();
        Sha3::zeroize();

        // Zeroize the key vault.
        KeyVault::zeroize();

        // Lock the SHA Accelerator.
        Sha2_512_384Acc::lock();

        // Stop the watchdog timer.
        // Note: This is an idempotent operation.
        SocIfc::stop_wdt1();
    }

    report_fw_error_fatal(code);
    // Populate the non-fatal error code too; if there was a
    // non-fatal error stored here before we don't want somebody
    // mistakenly thinking that was the reason for their mailbox
    // command failure.
    report_fw_error_non_fatal(code);

    loop {
        // SoC firmware might be stuck waiting for Caliptra to finish
        // executing this pending mailbox transaction. Notify them that
        // we've failed.
        unsafe { Mailbox::abort_pending_soc_to_uc_transactions() };
    }
}
