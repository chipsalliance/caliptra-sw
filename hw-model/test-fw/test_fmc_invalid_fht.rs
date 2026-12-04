// Licensed under the Apache-2.0 license

#![no_main]
#![no_std]

use caliptra_drivers::{
    memory_layout::ICCM_ORG, report_boot_status, report_fw_error_non_fatal, CaliptraError,
    EntropyCombiner, EntropyRegs, PersistentDataAccessor, RomPersistentData, SocIfc, Trng,
};
use caliptra_registers::{csrng::CsrngReg, soc_ifc::SocIfcReg, soc_ifc_trng::SocIfcTrngReg};
use caliptra_test_harness::println;

#[no_mangle]
extern "C" fn main() {
    let mut persistent_data = unsafe { PersistentDataAccessor::new() };
    let rom = &mut persistent_data.get_mut().rom;
    rom.marker = RomPersistentData::MAGIC;
    rom.major_version = RomPersistentData::MAJOR_VERSION;
    rom.minor_version = RomPersistentData::MINOR_VERSION;

    // Match the real ROM-to-FMC handoff contract: initialize entropy_src / TRNG
    // and clear DRBG state before jumping to FMC, which uses Trng::new_configured().
    let soc_ifc_reg = unsafe { SocIfcReg::new() };
    let mut entropy = unsafe { EntropyRegs::new() };
    if soc_ifc_reg.regs().cptra_hw_config().read().dual_i_trng_en() {
        EntropyCombiner::new(entropy.combiner_mut())
            .kat_and_lock_if_needed()
            .unwrap();
    }
    let mut trng = Trng::new(
        unsafe { CsrngReg::new() },
        entropy,
        unsafe { SocIfcTrngReg::new() },
        &soc_ifc_reg,
        persistent_data,
    )
    .unwrap();
    trng.clear_for_handoff().unwrap();

    let mut soc_ifc = SocIfc::new(soc_ifc_reg);
    soc_ifc.set_wdt1_timeout(20_000_000);
    soc_ifc.configure_wdt1(true);
    report_fw_error_non_fatal(CaliptraError::FMC_HANDOFF_NOT_READY_FOR_RT.into());
    println!("Launching FMC with invalid FHT");
    report_boot_status(0xf000_0000);

    let entry: extern "C" fn() -> ! = unsafe { core::mem::transmute(ICCM_ORG as usize) };
    entry();
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    caliptra_drivers::ExitCtrl::exit(1)
}

#[no_mangle]
extern "C" fn cfi_panic_handler(code: u32) -> ! {
    caliptra_drivers::report_fw_error_fatal(code);
    caliptra_drivers::ExitCtrl::exit(1)
}
