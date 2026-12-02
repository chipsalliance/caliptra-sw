// Licensed under the Apache-2.0 license

#![no_std]
#![no_main]

use caliptra_drivers::{Csrng, EntropyRegs, PersistentDataAccessor};
use caliptra_registers::{csrng::CsrngReg, soc_ifc::SocIfcReg};
use caliptra_test_harness::test_suite;

fn test_assume_initialized() {
    let csrng_reg = unsafe { CsrngReg::new() };
    let entropy_regs = unsafe { EntropyRegs::new() };
    let soc_ifc_reg = unsafe { SocIfcReg::new() };
    let persistent_data = unsafe { PersistentDataAccessor::new() };

    let mut csrng0 = Csrng::new(csrng_reg, entropy_regs, &soc_ifc_reg, persistent_data)
        .expect("construct CSRNG");

    let first = csrng0.generate12().unwrap();
    assert!(first.iter().any(|&w| w != 0));

    let second = {
        let mut csrng1 = unsafe { Csrng::assume_initialized(CsrngReg::new(), EntropyRegs::new()) };

        csrng1.generate12().unwrap()
    };
    assert!(second.iter().any(|&w| w != 0));
    assert_ne!(first, second);

    let third = csrng0.generate12().unwrap();
    assert!(third.iter().any(|&w| w != 0));
    assert_ne!(second, third);
}

test_suite! {
    test_assume_initialized,
}
