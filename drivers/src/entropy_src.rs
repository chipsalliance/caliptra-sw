// Licensed under the Apache-2.0 license

use caliptra_registers::entropy_src::RegisterBlock;
use caliptra_ureg::{Mmio, MmioMut};

use crate::csrng::{MULTIBIT_FALSE, MULTIBIT_TRUE};
use crate::{CaliptraError, CaliptraResult};

const KAT_POLL_LIMIT: usize = 4096;
const DIGEST_WORDS: usize = 12;

// OpenTitan's entropy_src_kat_impl.c vector, in little-endian register order:
// https://github.com/lowRISC/opentitan/blob/master/sw/device/tests/entropy_src_kat_impl.c
const KAT_MESSAGE: [u32; DIGEST_WORDS] = [
    0xa52a0da9, 0xcae141b2, 0x6d5bab9d, 0x2c3e5cc0, 0x225afc93, 0x5d31a610, 0x91b7f960, 0x0d566bb3,
    0xef35e170, 0x94ba7d8e, 0x534eb741, 0x6b60b0da,
];
const KAT_DIGEST: [u32; DIGEST_WORDS] = [
    0x1c88164a, 0x5ff456e1, 0x0845dbdf, 0xbe233f8e, 0x7a5a4c1b, 0x5d31356a, 0x751cc536, 0x337375f2,
    0x85a1ac19, 0x1333abd4, 0xf745fe0f, 0xc5bbf151,
];

/// Test the actual source conditioner before programming and locking a source.
/// The caller must not enable production entropy generation until this succeeds.
#[inline(never)]
pub(crate) fn conditioner_kat<M: MmioMut>(regs: &RegisterBlock<M>) -> CaliptraResult<()> {
    if regs.module_enable().read().module_enable() != MULTIBIT_FALSE
        || !regs.me_regwen().read().me_regwen()
        || !regs.sw_regupd().read().sw_regupd()
    {
        return Err(CaliptraError::DRIVER_ENTROPY_SRC_KAT_BAD_STATE);
    }
    wait_until(|| regs.regwen().read().regwen())?;
    // Disabling a source mid-permutation leaves SHA3 state behind and can set
    // the stale-seed flush flag, which drops the next digest. Zeroize clears
    // both and keeps the configuration.
    regs.ctrl().write(|w| w.zeroize(true));
    // Clear stale recoverable alerts from earlier operation (e.g.
    // postht_entropy_drop_alert on debug-unlocked update reset) before checking
    // for persistent or KAT-induced faults.
    regs.recov_alert_sts().write(|_| 0.into());
    if has_fault(regs) {
        return Err(CaliptraError::DRIVER_ENTROPY_SRC_KAT_HW_FAULT);
    }

    let conf = u32::from(regs.conf().read());
    let control = u32::from(regs.entropy_control().read());
    let result = run_kat(regs);
    let result = if has_fault(regs) {
        Err(CaliptraError::DRIVER_ENTROPY_SRC_KAT_HW_FAULT)
    } else {
        result
    };
    let restore = restore_configuration(regs, conf, control);
    result.and(restore)
}

fn has_fault<M: Mmio>(regs: &RegisterBlock<M>) -> bool {
    u32::from(regs.err_code().read()) != 0
        || u32::from(regs.recov_alert_sts().read()) != 0
        || regs.interrupt_state().read().es_fatal_err()
}

#[inline(never)]
fn run_kat<M: MmioMut>(regs: &RegisterBlock<M>) -> CaliptraResult<()> {
    regs.conf().write(|w| {
        w.fips_enable(MULTIBIT_TRUE)
            .fips_flag(MULTIBIT_FALSE)
            .entropy_data_reg_enable(MULTIBIT_TRUE)
    });
    regs.entropy_control()
        .write(|w| w.es_route(MULTIBIT_TRUE).es_type(MULTIBIT_FALSE));
    regs.fw_ov_control().write(|w| {
        w.fw_ov_mode(MULTIBIT_TRUE)
            .fw_ov_entropy_insert(MULTIBIT_TRUE)
    });
    let conf = regs.conf().read();
    let control = regs.entropy_control().read();
    let override_control = regs.fw_ov_control().read();
    if conf.fips_enable() != MULTIBIT_TRUE
        || conf.entropy_data_reg_enable() != MULTIBIT_TRUE
        || control.es_route() != MULTIBIT_TRUE
        || control.es_type() != MULTIBIT_FALSE
        || override_control.fw_ov_mode() != MULTIBIT_TRUE
        || override_control.fw_ov_entropy_insert() != MULTIBIT_TRUE
    {
        return Err(CaliptraError::DRIVER_ENTROPY_SRC_KAT_BAD_STATE);
    }
    regs.module_enable()
        .write(|w| w.module_enable(MULTIBIT_TRUE));
    if regs.module_enable().read().module_enable() != MULTIBIT_TRUE {
        return Err(CaliptraError::DRIVER_ENTROPY_SRC_KAT_BAD_STATE);
    }

    condition(regs, &KAT_MESSAGE)?;
    let mut difference = 0;
    for expected in KAT_DIGEST {
        difference |= read_word(regs)? ^ expected;
    }
    if difference != 0 {
        return Err(CaliptraError::DRIVER_ENTROPY_SRC_KAT_MISMATCH);
    }
    Ok(())
}

fn condition<M: MmioMut>(
    regs: &RegisterBlock<M>,
    message: &[u32; DIGEST_WORDS],
) -> CaliptraResult<()> {
    regs.fw_ov_sha3_start()
        .write(|w| w.fw_ov_insert_start(MULTIBIT_TRUE));
    for word in message {
        wait_until(|| !regs.fw_ov_wr_fifo_full().read().fw_ov_wr_fifo_full())?;
        regs.fw_ov_wr_data().write(|_| *word);
    }
    wait_until(|| !regs.fw_ov_wr_fifo_full().read().fw_ov_wr_fifo_full())?;
    regs.fw_ov_sha3_start()
        .write(|w| w.fw_ov_insert_start(MULTIBIT_FALSE));
    Ok(())
}

fn read_word<M: MmioMut>(regs: &RegisterBlock<M>) -> CaliptraResult<u32> {
    wait_until(|| regs.interrupt_state().read().es_entropy_valid())?;
    let word = regs.entropy_data().read();
    regs.interrupt_state().write(|w| w.es_entropy_valid(true));
    Ok(word)
}

#[inline(never)]
fn restore_configuration<M: MmioMut>(
    regs: &RegisterBlock<M>,
    conf: u32,
    control: u32,
) -> CaliptraResult<()> {
    // Wait for disable to drain the pipeline before changing its route. No
    // deterministic test output may reach the CSRNG hardware interface.
    regs.module_enable()
        .write(|w| w.module_enable(MULTIBIT_FALSE));
    wait_until(|| regs.regwen().read().regwen())?;
    regs.fw_ov_sha3_start()
        .write(|w| w.fw_ov_insert_start(MULTIBIT_FALSE));
    regs.fw_ov_control().write(|w| {
        w.fw_ov_mode(MULTIBIT_FALSE)
            .fw_ov_entropy_insert(MULTIBIT_FALSE)
    });
    regs.conf().write(|_| conf.into());
    regs.entropy_control().write(|_| control.into());
    regs.interrupt_state()
        .write(|w| w.es_entropy_valid(true).es_observe_fifo_ready(true));
    // REGWEN treats an invalid MODULE_ENABLE encoding as disabled, so require
    // exact readback before allowing production configuration.
    let override_control = regs.fw_ov_control().read();
    if regs.module_enable().read().module_enable() != MULTIBIT_FALSE
        || regs.fw_ov_sha3_start().read().fw_ov_insert_start() != MULTIBIT_FALSE
        || override_control.fw_ov_mode() != MULTIBIT_FALSE
        || override_control.fw_ov_entropy_insert() != MULTIBIT_FALSE
        || u32::from(regs.conf().read()) != conf
        || u32::from(regs.entropy_control().read()) != control
    {
        return Err(CaliptraError::DRIVER_ENTROPY_SRC_KAT_BAD_STATE);
    }
    if has_fault(regs) {
        return Err(CaliptraError::DRIVER_ENTROPY_SRC_KAT_HW_FAULT);
    }
    Ok(())
}

fn wait_until(ready: impl Fn() -> bool) -> CaliptraResult<()> {
    for _ in 0..KAT_POLL_LIMIT {
        if ready() {
            return Ok(());
        }
    }
    Err(CaliptraError::DRIVER_ENTROPY_SRC_KAT_TIMEOUT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliptra_registers::entropy_src::EntropySrcReg;
    use caliptra_ureg::Uint;
    use core::cell::{Cell, RefCell};

    struct KatMmio {
        registers: RefCell<[u32; 52]>,
        operations: Cell<usize>,
        output_word: Cell<usize>,
        input_word: Cell<usize>,
        reads: Cell<usize>,
        corrupt_word: Option<usize>,
        input_stalled: bool,
        output_stalled: bool,
        hardware_fault: bool,
        cleanup_stalled: bool,
        /// RTL sha3_flush_q: drops the next digest until zeroize.
        stale_flush: bool,
        /// Store an invalid MODULE_ENABLE encoding when cleanup disables.
        cleanup_invalid_enable: bool,
        /// Raise a recoverable alert when cleanup disables.
        cleanup_alert: bool,
        zeroizes: Cell<usize>,
    }

    impl KatMmio {
        fn new() -> Self {
            let mut registers = [0; 52];
            registers[0x10 / 4] = 1;
            registers[0x14 / 4] = 1;
            registers[0x20 / 4] = MULTIBIT_FALSE;
            registers[0x24 / 4] = 0x999999;
            registers[0x28 / 4] = 0x99;
            registers[0xa0 / 4] = 0x99;
            registers[0xa4 / 4] = MULTIBIT_FALSE;
            Self {
                registers: RefCell::new(registers),
                operations: Cell::new(0),
                output_word: Cell::new(DIGEST_WORDS),
                input_word: Cell::new(0),
                reads: Cell::new(0),
                corrupt_word: None,
                input_stalled: false,
                output_stalled: false,
                hardware_fault: false,
                cleanup_stalled: false,
                stale_flush: false,
                cleanup_invalid_enable: false,
                cleanup_alert: false,
                zeroizes: Cell::new(0),
            }
        }

        fn run(&self) -> CaliptraResult<()> {
            let regs = unsafe { RegisterBlock::new_with_mmio(EntropySrcReg::PTR, self) };
            conditioner_kat(&regs)
        }

        fn assert_restored(&self) {
            let registers = self.registers.borrow();
            assert_eq!(registers[0x20 / 4], MULTIBIT_FALSE);
            assert_eq!(registers[0x24 / 4], 0x999999);
            assert_eq!(registers[0x28 / 4], 0x99);
            assert_eq!(registers[0xa0 / 4], 0x99);
            assert_eq!(registers[0xa4 / 4], MULTIBIT_FALSE);
            assert_eq!(registers[0x14 / 4], 1);
        }
    }

    impl Mmio for KatMmio {
        unsafe fn read_volatile<T: Uint>(&self, src: *const T) -> T {
            let offset = src as usize - EntropySrcReg::PTR as usize;
            let value = match offset {
                0 => u32::from(!self.output_stalled && self.output_word.get() < DIGEST_WORDS),
                // Like RTL, invalid encodings count as disabled.
                0x18 => u32::from(
                    self.registers.borrow()[0x20 / 4] != MULTIBIT_TRUE
                        && !(self.cleanup_stalled && self.operations.get() == 1),
                ),
                0x2c => {
                    let index = self.output_word.get();
                    self.output_word.set(index + 1);
                    self.reads.set(self.reads.get() + 1);
                    if self.operations.get() == 1 {
                        KAT_DIGEST[index] ^ u32::from(self.corrupt_word == Some(index))
                    } else {
                        0
                    }
                }
                0xa8 => u32::from(self.input_stalled),
                0xc8 => u32::from(self.hardware_fault && self.operations.get() > 0),
                _ => self.registers.borrow()[offset / 4],
            };
            T::try_from(value).ok().unwrap()
        }
    }

    impl MmioMut for KatMmio {
        unsafe fn write_volatile<T: Uint>(&self, dst: *mut T, value: T) {
            let offset = dst as usize - EntropySrcReg::PTR as usize;
            let value: u32 = value.try_into().ok().unwrap();
            let mut registers = self.registers.borrow_mut();
            match offset {
                0xa4 if value == MULTIBIT_TRUE => self.input_word.set(0),
                // Restore drops insert-start after disabling; no operation.
                0xa4 if registers[0xa4 / 4] == MULTIBIT_TRUE
                    && registers[0x20 / 4] == MULTIBIT_TRUE =>
                {
                    assert_eq!(self.input_word.get(), KAT_MESSAGE.len());
                    self.operations.set(self.operations.get() + 1);
                    if self.stale_flush && self.zeroizes.get() == 0 {
                        return;
                    }
                    self.output_word.set(0);
                }
                0xb4 => {
                    assert_eq!(self.operations.get(), 0);
                    assert_eq!(value, KAT_MESSAGE[self.input_word.get()]);
                    self.input_word.set(self.input_word.get() + 1);
                }
                0xd4 => {
                    assert_eq!(value, 1);
                    assert_eq!(registers[0x20 / 4], MULTIBIT_FALSE);
                    self.zeroizes.set(self.zeroizes.get() + 1);
                    return;
                }
                0x20 if value == MULTIBIT_FALSE && self.operations.get() > 0 => {
                    if self.cleanup_alert {
                        registers[0xc4 / 4] = 1;
                    }
                    if self.cleanup_invalid_enable {
                        registers[0x20 / 4] = 0x5;
                        return;
                    }
                }
                _ => (),
            }
            registers[offset / 4] = value;
        }
    }

    #[test]
    fn conditioner_kat_zeroizes_then_checks_every_word_and_restores_configuration() {
        // A stale flush left by an earlier disable must not drop the KAT digest.
        for stale_flush in [false, true] {
            let mmio = KatMmio {
                stale_flush,
                ..KatMmio::new()
            };
            assert_eq!(mmio.run(), Ok(()));
            assert_eq!(mmio.zeroizes.get(), 1);
            assert_eq!(mmio.operations.get(), 1);
            assert_eq!(mmio.reads.get(), DIGEST_WORDS);
            mmio.assert_restored();
        }
    }

    #[test]
    fn conditioner_kat_rejects_faulty_cleanup() {
        for (cleanup_invalid_enable, cleanup_alert, error) in [
            (true, false, CaliptraError::DRIVER_ENTROPY_SRC_KAT_BAD_STATE),
            (false, true, CaliptraError::DRIVER_ENTROPY_SRC_KAT_HW_FAULT),
        ] {
            let mmio = KatMmio {
                cleanup_invalid_enable,
                cleanup_alert,
                ..KatMmio::new()
            };
            assert_eq!(mmio.run(), Err(error));
        }
    }

    #[test]
    fn conditioner_kat_detects_each_digest_word_mismatch() {
        for index in 0..DIGEST_WORDS {
            let mmio = KatMmio {
                corrupt_word: Some(index),
                ..KatMmio::new()
            };
            assert_eq!(
                mmio.run(),
                Err(CaliptraError::DRIVER_ENTROPY_SRC_KAT_MISMATCH)
            );
            assert_eq!(mmio.reads.get(), DIGEST_WORDS);
            mmio.assert_restored();
        }
    }

    #[test]
    fn conditioner_kat_timeouts_restore_configuration() {
        for (input_stalled, output_stalled) in [(true, false), (false, true)] {
            let mmio = KatMmio {
                input_stalled,
                output_stalled,
                ..KatMmio::new()
            };
            assert_eq!(
                mmio.run(),
                Err(CaliptraError::DRIVER_ENTROPY_SRC_KAT_TIMEOUT)
            );
            mmio.assert_restored();
        }
    }

    #[test]
    fn conditioner_kat_reports_hardware_fault_and_restores_configuration() {
        let mmio = KatMmio {
            hardware_fault: true,
            ..KatMmio::new()
        };
        assert_eq!(
            mmio.run(),
            Err(CaliptraError::DRIVER_ENTROPY_SRC_KAT_HW_FAULT)
        );
        mmio.assert_restored();
    }

    #[test]
    fn conditioner_kat_does_not_report_success_when_cleanup_times_out() {
        let mmio = KatMmio {
            cleanup_stalled: true,
            ..KatMmio::new()
        };
        assert_eq!(
            mmio.run(),
            Err(CaliptraError::DRIVER_ENTROPY_SRC_KAT_TIMEOUT)
        );
        assert_eq!(mmio.registers.borrow()[0x20 / 4], MULTIBIT_FALSE);
    }

    #[test]
    fn conditioner_kat_rejects_enabled_or_locked_sources_without_changing_them() {
        for (offset, value) in [(0x20, MULTIBIT_TRUE), (0x10, 0), (0x14, 0)] {
            let mmio = KatMmio::new();
            mmio.registers.borrow_mut()[offset / 4] = value;
            let before = *mmio.registers.borrow();
            assert_eq!(
                mmio.run(),
                Err(CaliptraError::DRIVER_ENTROPY_SRC_KAT_BAD_STATE)
            );
            assert_eq!(*mmio.registers.borrow(), before);
        }
    }

    #[test]
    fn conditioner_kat_clears_stale_recoverable_alerts_before_running() {
        let mmio = KatMmio::new();
        mmio.registers.borrow_mut()[0xc4 / 4] = 1 << 31;
        assert_eq!(mmio.run(), Ok(()));
        assert_eq!(mmio.registers.borrow()[0xc4 / 4], 0);
        mmio.assert_restored();
    }
}
