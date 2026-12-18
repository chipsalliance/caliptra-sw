// Licensed under the Apache-2.0 license

#![no_std]
#![no_main]

use caliptra_drivers::dma::BlockMode;
use caliptra_drivers::{
    AxiAddr, Dma, DmaReadTarget, DmaReadTransaction, DmaWriteOrigin, DmaWriteTransaction, SocIfc,
};
use caliptra_error::CaliptraError;
use caliptra_registers::axi_dma::AxiDmaReg;
use caliptra_registers::soc_ifc::SocIfcReg;
use caliptra_test_harness::test_suite;

fn with_regs<T>(
    f: impl FnOnce(caliptra_registers::axi_dma::RegisterBlock<caliptra_ureg::RealMmioMut>) -> T,
) -> T {
    // Safety: the tests are single-threaded and hold no other DMA register handle.
    let mut regs = unsafe { AxiDmaReg::new() };
    f(regs.regs_mut())
}

fn test_checked_words_recover_from_busy_error() {
    let dma = Dma::default();
    let soc_ifc = SocIfc::new(unsafe { SocIfcReg::new() });
    // This address is the emulator's AXI test register.
    let test_addr = AxiAddr::from(0xaa00_u64);
    dma.write_dword(test_addr, 0x1234_5678);

    let enter_busy_error = || {
        // An unmapped AXI read leaves DMA BUSY in its error state.
        // Never waited on: the checked word helpers below must recover from it.
        let _unchecked = dma.setup_dma_read(DmaReadTransaction {
            read_addr: AxiAddr::from(u64::MAX - 3),
            fixed_addr: false,
            length: 4,
            target: DmaReadTarget::AhbFifo,
            aes_mode: false,
            aes_gcm: false,
            block_mode: BlockMode::Other,
        });
        with_regs(|regs| {
            for _ in 0..1000 {
                let status = regs.status0().read();
                if status.error() {
                    assert!(status.busy());
                    return;
                }
            }
            panic!("DMA did not enter the expected busy-error state");
        });
    };

    enter_busy_error();
    assert_eq!(dma.read_dword_checked(test_addr, &soc_ifc), Ok(0x1234_5678));

    enter_busy_error();
    dma.write_dword_checked(test_addr, 0x8765_4321, &soc_ifc)
        .unwrap();
    assert_eq!(dma.read_dword_checked(test_addr, &soc_ifc), Ok(0x8765_4321));
}

fn test_dma_rejects_sticky_axi_write_error() {
    let dma = Dma::default();
    let test_addr = AxiAddr::from(0xaa00_u64);
    let soc_ifc = SocIfc::new(unsafe { SocIfcReg::new() });

    let transfer = dma.setup_dma_write(DmaWriteTransaction {
        write_addr: test_addr,
        fixed_addr: false,
        length: 4,
        origin: DmaWriteOrigin::AhbFifo,
        aes_mode: false,
        aes_gcm: false,
    });
    transfer.write_fifo(0x1234_5678);

    // Set the sticky bit independently of status0.error.
    with_regs(|regs| {
        regs.intr_block_rf()
            .error_intr_trig_r()
            .write(|w| w.error_axi_wr_trig(true));
    });
    assert_eq!(
        transfer.wait(),
        Err(CaliptraError::DRIVER_DMA_TRANSACTION_ERROR)
    );
    with_regs(|regs| {
        assert!(!regs.status0().read().error());
        assert!(regs
            .intr_block_rf()
            .error_internal_intr_r()
            .read()
            .error_axi_wr_sts());
    });
    dma.write_dword_checked(test_addr, 0x8765_4321, &soc_ifc)
        .unwrap();
    assert_eq!(dma.read_dword_checked(test_addr, &soc_ifc), Ok(0x8765_4321));
    with_regs(|regs| {
        assert!(!regs
            .intr_block_rf()
            .error_internal_intr_r()
            .read()
            .error_axi_wr_sts());
    });
}

test_suite! {
    test_checked_words_recover_from_busy_error,
    test_dma_rejects_sticky_axi_write_error,
}
