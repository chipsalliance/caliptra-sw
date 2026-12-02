// Licensed under the Apache-2.0 license

use crate::csrng::Seed;
use crate::helpers::MultiBitBool;
use caliptra_emu_bus::{Bus, BusError, Clock, ReadOnlyRegister};
use caliptra_emu_derive::Bus;
use caliptra_emu_types::{RvAddr, RvData, RvSize};
use caliptra_registers::entropy_src::regs::{
    AdaptpHiThresholdReadVal, AdaptpLoThresholdReadVal, ConfReadVal, HealthTestWindowsReadVal,
    RepcntThresholdReadVal, RepcntsThresholdReadVal,
};
use sha3::{Digest, Sha3_384};
use std::{cell::RefCell, collections::VecDeque, mem, rc::Rc};

mod health_test;
use health_test::HealthTester;

const BITS_PER_NIBBLE: usize = 4;
const MODULE_ENABLE: RvAddr = 0x20;
const MAIN_SM_STATE: RvAddr = 0xd0;

pub(crate) type SharedEntropySrc = Rc<RefCell<EntropySrc>>;

/// The ES1 slot faults when the second source isn't wired up.
#[derive(Default)]
pub(crate) struct OptionalEntropySrc(pub(crate) Option<SharedEntropySrc>);

impl Bus for OptionalEntropySrc {
    fn read(&mut self, size: RvSize, addr: RvAddr) -> Result<RvData, BusError> {
        self.0
            .as_ref()
            .ok_or(BusError::LoadAccessFault)?
            .borrow_mut()
            .read(size, addr)
    }

    fn write(&mut self, size: RvSize, addr: RvAddr, val: RvData) -> Result<(), BusError> {
        self.0
            .as_ref()
            .ok_or(BusError::StoreAccessFault)?
            .borrow_mut()
            .write(size, addr, val)
    }

    fn warm_reset(&mut self) {
        if let Some(source) = &self.0 {
            source.borrow_mut().warm_reset();
        }
    }
}

/// Raw conditioner output, in the byte order fed to the entropy combiner.
#[derive(Clone, Copy)]
pub(crate) struct ConditionedSeed {
    pub(crate) bytes: Seed,
    pub(crate) fips: bool,
}

impl ConditionedSeed {
    pub(crate) fn into_csrng_bytes(self) -> Seed {
        let mut bytes = self.bytes;
        bytes.reverse();
        bytes
    }
}

enum SamplingMode {
    /// Preserve legacy single-source consumption: test two windows on enable,
    /// reuse those samples for the first seed, and only run continuous health
    /// tests on state reads after CSRNG instantiates. Clocked sampling would
    /// change the nibble order seen by deterministic DRBG tests.
    Synchronous,
    /// In dual-source mode each source can accumulate or stall independently
    /// while CSRNG waits for both inputs to the combiner.
    Clocked(Rc<Clock>),
}

pub(crate) struct EntropySrc {
    nibbles: Box<dyn Iterator<Item = u8>>,
    sampling: SamplingMode,
    state: EntropySrcState,
}

#[derive(Default)]
struct ClockedProgress {
    last_sample_cycle: u64,
    conditioning_symbols: Vec<u8>,
    previous_failures: u32,
    window_failed: bool,
    consecutive_startup_failures: u32,
    continuous_alert_count: u32,
    startup_complete: bool,
    alert_hang: bool,
    conditioned_seed: Option<Seed>,
}

#[derive(Bus)]
struct EntropySrcState {
    #[register(offset = 0x00, read_fn = interrupt_state_read, write_fn = interrupt_state_write)]
    interrupt_state: u32,

    // ME_REGWEN: Module enable register write enable (W0C - write-0-clear)
    // When cleared (false), MODULE_ENABLE becomes read-only
    #[register(offset = 0x10, write_fn = me_regwen_write)]
    me_regwen: u32,

    // SW_REGUPD: Software update enable (W0C - write-0-clear)
    // When cleared (false), configuration registers become read-only
    #[register(offset = 0x14, write_fn = sw_regupd_write)]
    sw_regupd: u32,

    #[register(offset = 0x18, read_fn = regwen_read)]
    regwen: ReadOnlyRegister<u32>,

    #[register(offset = 0x20)]
    module_enable: u32,

    #[register(offset = 0x24, write_fn = conf_write)]
    conf: u32,

    // ES_TYPE (conditioning bypass) is stored but not modeled.
    #[register(offset = 0x28, write_fn = entropy_control_write)]
    entropy_control: u32,

    #[register(offset = 0x2c, read_fn = entropy_data_read)]
    entropy_data: ReadOnlyRegister<u32>,

    #[register(offset = 0x30, write_fn = health_test_windows_write)]
    health_test_windows: u32,

    #[register(offset = 0x38, write_fn = repcnt_threshold_write)]
    repcnt_threshold: u32,

    #[register(offset = 0x3c, write_fn = repcnts_threshold_write)]
    repcnts_threshold: u32,

    #[register(offset = 0x40, write_fn = adaptp_hi_threshold_write)]
    adaptp_hi_threshold: u32,

    #[register(offset = 0x44, write_fn = adaptp_lo_threshold_write)]
    adaptp_lo_threshold: u32,

    #[register(offset = 0x48, write_fn = adaptps_threshold_write)]
    adaptps_threshold: u32,

    #[register(offset = 0x90)]
    alert_threshold: u32, // TODO: implement this

    #[register(offset = 0x94, read_fn = alert_summary_fail_counts_read)]
    alert_summary_fail_counts: ReadOnlyRegister<u32>,

    #[register(offset = 0x98, read_fn = alert_fail_counts_read)]
    alert_fail_counts: ReadOnlyRegister<u32>,

    #[register(offset = 0xa0, write_fn = fw_ov_control_write)]
    fw_ov_control: u32,

    #[register(offset = 0xa4, write_fn = fw_ov_sha3_start_write)]
    fw_ov_sha3_start: u32,

    #[register(offset = 0xa8)]
    fw_ov_wr_fifo_full: ReadOnlyRegister<u32>,

    #[register(offset = 0xb4, write_fn = fw_ov_wr_data_write)]
    fw_ov_wr_data: u32,

    #[register(offset = 0xc4)]
    recov_alert_sts: ReadOnlyRegister<u32>,

    #[register(offset = 0xc8)]
    err_code: ReadOnlyRegister<u32>,

    fw_conditioner_input: Vec<u8>,
    fw_conditioner_output: VecDeque<u32>,
    fw_conditioner_operations: u64,
    corrupt_fw_conditioner_digest: bool,
    health_tester: HealthTester,
    boot_instantiate_complete: bool,
    clocked: ClockedProgress,
}

impl Default for EntropySrcState {
    fn default() -> Self {
        Self {
            interrupt_state: 0,
            me_regwen: 1, // Reset value: enabled (writable)
            sw_regupd: 1, // Reset value: enabled (writable)
            regwen: ReadOnlyRegister::new(1),
            module_enable: 0x9,
            conf: 0x999999,
            entropy_control: 0x99,
            entropy_data: ReadOnlyRegister::new(0),
            health_test_windows: 0x1800200,
            repcnt_threshold: 0xffff,
            repcnts_threshold: 0xffff,
            adaptp_hi_threshold: 0xffff,
            adaptp_lo_threshold: 0,
            adaptps_threshold: 0xffff,
            alert_threshold: 0xfffd0002,
            alert_summary_fail_counts: ReadOnlyRegister::new(0),
            alert_fail_counts: ReadOnlyRegister::new(0),
            fw_ov_control: 0x99,
            fw_ov_sha3_start: 0x9,
            fw_ov_wr_fifo_full: ReadOnlyRegister::new(0),
            fw_ov_wr_data: 0,
            recov_alert_sts: ReadOnlyRegister::new(0),
            err_code: ReadOnlyRegister::new(0),
            fw_conditioner_input: Vec::new(),
            fw_conditioner_output: VecDeque::new(),
            fw_conditioner_operations: 0,
            corrupt_fw_conditioner_digest: false,
            health_tester: HealthTester::new(),
            boot_instantiate_complete: false,
            clocked: ClockedProgress::default(),
        }
    }
}

impl EntropySrcState {
    fn firmware_override_insert(&self) -> bool {
        self.fw_ov_control & 0xff == 0x66
    }

    fn interrupt_state_read(&mut self, _: RvSize) -> Result<RvData, BusError> {
        if !self.fw_conditioner_output.is_empty() {
            self.interrupt_state |= 1;
        }
        Ok(self.interrupt_state)
    }

    fn interrupt_state_write(&mut self, _: RvSize, data: RvData) -> Result<(), BusError> {
        self.interrupt_state &= !data;
        Ok(())
    }

    fn regwen_read(&mut self, _: RvSize) -> Result<RvData, BusError> {
        Ok(u32::from(
            self.sw_regupd != 0 && self.module_enable == MultiBitBool::False as u32,
        ))
    }

    fn entropy_data_read(&mut self, _: RvSize) -> Result<RvData, BusError> {
        if self.module_enable == MultiBitBool::True as u32
            && self.entropy_control & 0xf == MultiBitBool::True as u32
            && ConfReadVal::from(self.conf).entropy_data_reg_enable() == MultiBitBool::True as u32
        {
            Ok(self.fw_conditioner_output.pop_front().unwrap_or(0))
        } else {
            Ok(0)
        }
    }

    fn fw_ov_control_write(&mut self, _: RvSize, data: RvData) -> Result<(), BusError> {
        if self.sw_regupd != 0 && self.module_enable == MultiBitBool::False as u32 {
            self.fw_ov_control = data & 0xff;
        }
        Ok(())
    }

    fn fw_ov_sha3_start_write(&mut self, _: RvSize, data: RvData) -> Result<(), BusError> {
        let start = data & 0xf;
        if self.module_enable == MultiBitBool::True as u32 && self.firmware_override_insert() {
            if start == MultiBitBool::True as u32 {
                self.fw_conditioner_input.clear();
            } else if start == MultiBitBool::False as u32
                && self.fw_ov_sha3_start == MultiBitBool::True as u32
            {
                self.fw_conditioner_operations += 1;
                let mut digest = Sha3_384::digest(mem::take(&mut self.fw_conditioner_input));
                if self.corrupt_fw_conditioner_digest {
                    digest[0] ^= 1;
                }
                self.fw_conditioner_output.extend(
                    digest
                        .chunks_exact(4)
                        .map(|word| u32::from_le_bytes(word.try_into().unwrap())),
                );
            }
        }
        self.fw_ov_sha3_start = start;
        Ok(())
    }

    fn fw_ov_wr_data_write(&mut self, _: RvSize, data: RvData) -> Result<(), BusError> {
        if self.module_enable == MultiBitBool::True as u32
            && self.firmware_override_insert()
            && self.fw_ov_sha3_start == MultiBitBool::True as u32
        {
            self.fw_conditioner_input.extend(data.to_le_bytes());
        }
        Ok(())
    }

    /// ME_REGWEN write handler - W0C (write-0-clear) behavior.
    /// When cleared to 0, MODULE_ENABLE becomes read-only.
    fn me_regwen_write(&mut self, _: RvSize, data: RvData) -> Result<(), BusError> {
        // W0C: writing 0 clears the bit, writing 1 has no effect
        // Once cleared, cannot be set back to 1 (until reset)
        if data & 1 == 0 {
            self.me_regwen = 0;
        }
        Ok(())
    }

    /// SW_REGUPD write handler - W0C (write-0-clear) behavior.
    /// When cleared to 0, configuration registers become read-only.
    fn sw_regupd_write(&mut self, _: RvSize, data: RvData) -> Result<(), BusError> {
        // W0C: writing 0 clears the bit, writing 1 has no effect
        // Once cleared, cannot be set back to 1 (until reset)
        if data & 1 == 0 {
            self.sw_regupd = 0;
        }
        Ok(())
    }

    fn conf_write(&mut self, _: RvSize, data: RvData) -> Result<(), BusError> {
        // CONF is protected by SW_REGUPD - if cleared, CONF is read-only
        if self.sw_regupd == 0 {
            return Ok(()); // Silently ignore writes when locked
        }
        self.conf = data;

        let conf = ConfReadVal::from(self.conf);
        let threshold_scope = conf.threshold_scope() == MultiBitBool::True as u32;
        self.health_tester
            .adaptp
            .set_threshold_scope(threshold_scope);

        // Single-bit (single-lane) mode: entropy_src samples only the RNG lane
        // selected by RNG_BIT_SEL and runs the health tests on that one bit.
        let rng_bit_enable = conf.rng_bit_enable() == MultiBitBool::True as u32;
        let rng_bit_sel = conf.rng_bit_sel() as usize;
        self.health_tester
            .set_rng_bit_mode(rng_bit_enable, rng_bit_sel);

        Ok(())
    }

    fn entropy_control_write(&mut self, _: RvSize, data: RvData) -> Result<(), BusError> {
        if self.sw_regupd != 0 {
            self.entropy_control = data & 0xff;
        }
        Ok(())
    }

    /// HEALTH_TEST_WINDOWS write handler.
    /// Sets the FIPS health-test window size in samples per RNG lane.
    /// Protected by SW_REGUPD just like the other configuration registers.
    fn health_test_windows_write(&mut self, _: RvSize, data: RvData) -> Result<(), BusError> {
        if self.sw_regupd == 0 {
            return Ok(());
        }
        self.health_test_windows = data;

        let fips_window = HealthTestWindowsReadVal::from(data).fips_window() as usize;
        self.health_tester.set_window_size_samples(fips_window);
        Ok(())
    }

    fn repcnt_threshold_write(&mut self, _: RvSize, data: RvData) -> Result<(), BusError> {
        if self.sw_regupd != 0 {
            self.repcnt_threshold = data & 0xffff;
            self.health_tester
                .repcnt
                .set_threshold(RepcntThresholdReadVal::from(data));
        }
        Ok(())
    }

    fn repcnts_threshold_write(&mut self, _: RvSize, data: RvData) -> Result<(), BusError> {
        if self.sw_regupd != 0 {
            self.repcnts_threshold = data & 0xffff;
            self.health_tester
                .repcnts
                .set_threshold(RepcntsThresholdReadVal::from(data));
        }
        Ok(())
    }

    fn adaptp_hi_threshold_write(&mut self, _: RvSize, data: RvData) -> Result<(), BusError> {
        if self.sw_regupd != 0 {
            self.adaptp_hi_threshold = data & 0xffff;
            self.health_tester
                .adaptp
                .set_hi_threshold(AdaptpHiThresholdReadVal::from(data));
        }
        Ok(())
    }

    fn adaptp_lo_threshold_write(&mut self, _: RvSize, data: RvData) -> Result<(), BusError> {
        if self.sw_regupd != 0 {
            self.adaptp_lo_threshold = data & 0xffff;
            self.health_tester
                .adaptp
                .set_lo_threshold(AdaptpLoThresholdReadVal::from(data));
        }
        Ok(())
    }

    fn adaptps_threshold_write(&mut self, _: RvSize, data: RvData) -> Result<(), BusError> {
        if self.sw_regupd != 0 {
            self.adaptps_threshold = data & 0xffff;
            self.health_tester.symbol_adaptive_threshold = self.adaptps_threshold;
        }
        Ok(())
    }

    fn alert_summary_fail_counts_read(&mut self, _: RvSize) -> Result<RvData, BusError> {
        let failures = self.health_tester.failures();
        self.alert_summary_fail_counts = ReadOnlyRegister::new(failures);
        Ok(failures)
    }

    fn alert_fail_counts_read(&mut self, _: RvSize) -> Result<RvData, BusError> {
        // Don't have a `AlertFailCountsWriteVal` from caliptra_ureg, so let's pack counts manually.
        // Bit positions from entropy_src register definitions:
        // - repcnt_fail_count: bits [3:0]
        // - repcnts_fail_count: bits [7:4]
        // - adaptp_hi_fail_count: bits [11:8]
        // - adaptp_lo_fail_count: bits [15:12]
        let repcnt = self.health_tester.repcnt.failures().min(0xf) & 0xf;
        let repcnts = self.health_tester.repcnts.failures().min(0xf) & 0xf;
        let adapt_hi = self.health_tester.adaptp.hi_failures().min(0xf) & 0xf;
        let adapt_lo = self.health_tester.adaptp.lo_failures().min(0xf) & 0xf;
        let adaptps = self.health_tester.symbol_adaptive_failures.min(0xf);
        let fail_counts =
            (adaptps << 16) | (adapt_lo << 12) | (adapt_hi << 8) | (repcnts << 4) | repcnt;

        self.alert_fail_counts = ReadOnlyRegister::new(fail_counts);
        Ok(fail_counts)
    }
}

impl Bus for EntropySrc {
    fn read(&mut self, size: RvSize, addr: RvAddr) -> Result<RvData, BusError> {
        match addr {
            MAIN_SM_STATE => Ok(self.main_sm_state_read()),
            _ => self.state.read(size, addr),
        }
    }

    fn write(&mut self, size: RvSize, addr: RvAddr, val: RvData) -> Result<(), BusError> {
        match addr {
            MODULE_ENABLE => self.module_enable_write(val),
            _ => self.state.write(size, addr, val),
        }
    }

    fn warm_reset(&mut self) {
        // Reset configuration and health tests, not the input iterator or clock.
        let operations = self.state.fw_conditioner_operations;
        let corrupt = self.state.corrupt_fw_conditioner_digest;
        self.state = EntropySrcState::default();
        // Test instrumentation, like the combiner KAT counter, spans resets.
        self.state.fw_conditioner_operations = operations;
        self.state.corrupt_fw_conditioner_digest = corrupt;
    }
}

impl EntropySrc {
    pub(crate) fn new(nibbles: Box<dyn Iterator<Item = u8>>) -> Self {
        Self {
            nibbles,
            sampling: SamplingMode::Synchronous,
            state: EntropySrcState::default(),
        }
    }

    pub(crate) fn use_clocked_sampling(&mut self, clock: Rc<Clock>) {
        self.sampling = SamplingMode::Clocked(clock);
    }

    pub(crate) fn configuration_locked(&self) -> bool {
        self.state.sw_regupd == 0
    }

    pub(crate) fn conditioner_operations(&self) -> u64 {
        self.state.fw_conditioner_operations
    }

    pub(crate) fn inject_conditioner_error(&mut self) {
        self.state.corrupt_fw_conditioner_digest = true;
    }

    pub(crate) fn complete_boot_instantiate(&mut self) {
        self.state.boot_instantiate_complete = true;
    }

    fn module_enable_write(&mut self, data: RvData) -> Result<(), BusError> {
        // If ME_REGWEN is cleared, MODULE_ENABLE is read-only.
        if self.state.me_regwen == 0 {
            return Ok(());
        }
        if data == MultiBitBool::False as u32 {
            self.state.fw_conditioner_input.clear();
            self.state.fw_conditioner_output.clear();
            self.state.interrupt_state &= !1;
        }
        if self.state.firmware_override_insert() {
            self.state.module_enable = data;
            return Ok(());
        }
        match &self.sampling {
            SamplingMode::Clocked(clock) => {
                if self.state.module_enable != data {
                    self.state.clocked = ClockedProgress {
                        last_sample_cycle: clock.now(),
                        ..Default::default()
                    };
                    self.state.health_tester.clear_progress();
                    self.state.module_enable = data;
                }
            }
            SamplingMode::Synchronous => {
                self.state.module_enable = data;
                if data != MultiBitBool::False as u32 {
                    if ConfReadVal::from(self.state.conf).fips_enable()
                        == MultiBitBool::False as u32
                    {
                        unimplemented!("emulation of non-FIPS mode");
                    }
                    assert!(
                        self.state
                            .health_tester
                            .test_startup_windows(self.nibbles.as_mut()),
                        "iTRNG iterator ended during startup"
                    );
                }
            }
        }
        Ok(())
    }

    fn main_sm_state_read(&mut self) -> RvData {
        // The RTL transitions to AlertHang when the failure count reaches the
        // configured alert threshold (entropy_src_core.sv).
        const ALERT_HANG: u32 = 0x1fb;
        const STARTUP_HT_START: u32 = 0x2c;
        const CONT_HT_RUNNING: u32 = 0x1a2;

        match &self.sampling {
            SamplingMode::Synchronous => {
                self.simulate_continuous_health_testing();
                let alert_threshold = self.state.alert_threshold & 0xffff;
                if self.state.health_tester.failures() >= alert_threshold {
                    ALERT_HANG
                } else {
                    CONT_HT_RUNNING
                }
            }
            SamplingMode::Clocked(clock) => {
                self.progress_clocked(clock.now());
                if self.state.clocked.alert_hang {
                    ALERT_HANG
                } else if !self.state.clocked.startup_complete {
                    STARTUP_HT_START
                } else {
                    CONT_HT_RUNNING
                }
            }
        }
    }

    /// The legacy path models continuous health testing by consuming one test
    /// window per state read, but only after the boot instantiate has used its seed.
    fn simulate_continuous_health_testing(&mut self) {
        if self.state.module_enable != MultiBitBool::True as u32
            || !self.state.boot_instantiate_complete
        {
            return;
        }
        for _ in 0..self.state.health_tester.nibbles_per_window() {
            if self
                .state
                .health_tester
                .next(self.nibbles.as_mut())
                .is_none()
            {
                break;
            }
        }
    }

    pub(crate) fn take_seed(&mut self) -> Option<ConditionedSeed> {
        if self.state.firmware_override_insert()
            || self.state.entropy_control & 0xf == MultiBitBool::True as u32
        {
            return None;
        }
        match &self.sampling {
            SamplingMode::Synchronous => Some(ConditionedSeed {
                bytes: self.condition_synchronously()?,
                fips: false,
            }),
            SamplingMode::Clocked(clock) => {
                self.progress_clocked(clock.now());
                Some(ConditionedSeed {
                    bytes: self.state.clocked.conditioned_seed.take()?,
                    fips: ConfReadVal::from(self.state.conf).fips_flag()
                        == MultiBitBool::True as u32,
                })
            }
        }
    }

    fn progress_clocked(&mut self, now: u64) {
        // In RTL, startup mode enters AlertHang after 2 consecutive failed
        // windows regardless of ALERT_THRESHOLD; continuous mode compares
        // individual failure pulses against ALERT_THRESHOLD and clears the
        // counter after a passing window.
        const STARTUP_FAIL_LIMIT: u32 = 2;

        let progress = &mut self.state.clocked;
        let elapsed = now.saturating_sub(progress.last_sample_cycle);
        progress.last_sample_cycle = now;
        if self.state.module_enable != MultiBitBool::True as u32
            || progress.conditioned_seed.is_some()
        {
            return;
        }
        let window = self.state.health_tester.nibbles_per_window();
        let needed = window * if progress.startup_complete { 1 } else { 2 };
        let alert_threshold = self.state.alert_threshold & 0xffff;
        for _ in 0..elapsed {
            if progress.alert_hang {
                break;
            }
            let Some(symbol) = self.state.health_tester.sample(self.nibbles.as_mut()) else {
                continue;
            };
            let failures = self.state.health_tester.failures();
            let new_failures = failures - progress.previous_failures;
            progress.previous_failures = failures;
            if new_failures > 0 {
                progress.window_failed = true;
                if progress.startup_complete {
                    progress.continuous_alert_count =
                        progress.continuous_alert_count.saturating_add(new_failures);
                    if alert_threshold != 0 && progress.continuous_alert_count >= alert_threshold {
                        progress.alert_hang = true;
                        break;
                    }
                }
            }
            progress.conditioning_symbols.push(symbol);
            if progress.conditioning_symbols.len().is_multiple_of(window) {
                let window_failed = mem::take(&mut progress.window_failed);
                if !progress.startup_complete {
                    if window_failed {
                        progress.consecutive_startup_failures += 1;
                        progress.conditioning_symbols.clear();
                        if progress.consecutive_startup_failures >= STARTUP_FAIL_LIMIT {
                            progress.alert_hang = true;
                            break;
                        }
                        continue;
                    }
                    progress.consecutive_startup_failures = 0;
                } else if window_failed {
                    progress.conditioning_symbols.clear();
                    continue;
                } else {
                    progress.continuous_alert_count = 0;
                }
            }
            if progress.conditioning_symbols.len() == needed {
                // Pack symbols least-significant first, matching the conditioner input.
                let bits = self.state.health_tester.bits_per_symbol();
                let mut bytes = vec![0; (needed * bits).div_ceil(8)];
                for (i, symbol) in progress.conditioning_symbols.drain(..).enumerate() {
                    bytes[i * bits / 8] |= symbol << (i * bits % 8);
                }
                progress.conditioned_seed = Some(Sha3_384::digest(bytes).into());
                progress.startup_complete = true;
                break;
            }
        }
    }

    fn condition_synchronously(&mut self) -> Option<Seed> {
        // Replicate the logic in caliptra-rtl/src/entropy_src/rtl/entropy_src_core.sv.
        const NUM_TEST_WINDOWS: usize = 2;
        const BITS_PER_BLOCK: usize = 8 * mem::size_of::<u64>();

        let window_size_bits = self.state.health_tester.window_size_bits();
        let num_blocks = NUM_TEST_WINDOWS * window_size_bits / BITS_PER_BLOCK;
        let bits_per_symbol = self.state.health_tester.bits_per_symbol();

        let mut hasher = Sha3_384::new();

        for _ in 0..num_blocks {
            // Update the hasher in 64-bit packed entropy blocks.
            let mut packed_entropy = 0u64;
            for i in 0..BITS_PER_BLOCK / bits_per_symbol {
                let symbol = self.state.health_tester.next(self.nibbles.as_mut())?;
                packed_entropy |= u64::from(symbol) << (i * bits_per_symbol);
            }
            hasher.update(packed_entropy.to_le_bytes());
        }

        Some(hasher.finalize().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliptra_emu_bus::Bus;
    use caliptra_registers::entropy_src::regs::{AlertFailCountsReadVal, ConfWriteVal};

    const OFFSET_CONF: caliptra_emu_types::RvAddr = 0x24;

    fn make_itrng_nibbles() -> Box<dyn Iterator<Item = u8>> {
        Box::new(std::iter::repeat_with(|| 0xAu8))
    }

    #[test]
    fn test_firmware_override_conditioner_known_answer_and_cleanup() {
        // Override mode must not consume the analog source or seed CSRNG.
        let mut source = EntropySrc::new(Box::new(std::iter::empty()));
        source.write(RvSize::Word, OFFSET_CONF, 0x699996).unwrap();
        source.write(RvSize::Word, 0x28, 0x96).unwrap();
        source.write(RvSize::Word, 0xa0, 0x66).unwrap();
        source.write(RvSize::Word, MODULE_ENABLE, 6).unwrap();

        // Flush an empty operation before the OpenTitan conditioner KAT.
        source.write(RvSize::Word, 0xa4, 6).unwrap();
        source.write(RvSize::Word, 0xa4, 9).unwrap();
        for _ in 0..12 {
            assert_ne!(source.read(RvSize::Word, 0).unwrap() & 1, 0);
            source.read(RvSize::Word, 0x2c).unwrap();
            source.write(RvSize::Word, 0, 1).unwrap();
        }
        assert_eq!(source.read(RvSize::Word, 0).unwrap() & 1, 0);

        source.write(RvSize::Word, 0xa4, 6).unwrap();
        for word in [
            0xa52a0da9, 0xcae141b2, 0x6d5bab9d, 0x2c3e5cc0, 0x225afc93, 0x5d31a610, 0x91b7f960,
            0x0d566bb3, 0xef35e170, 0x94ba7d8e, 0x534eb741, 0x6b60b0da,
        ] {
            source.write(RvSize::Word, 0xb4, word).unwrap();
        }
        source.write(RvSize::Word, 0xa4, 9).unwrap();
        assert!(source.take_seed().is_none());
        for expected in [
            0x1c88164a, 0x5ff456e1, 0x0845dbdf, 0xbe233f8e, 0x7a5a4c1b, 0x5d31356a, 0x751cc536,
            0x337375f2, 0x85a1ac19, 0x1333abd4, 0xf745fe0f, 0xc5bbf151,
        ] {
            assert_ne!(source.read(RvSize::Word, 0).unwrap() & 1, 0);
            assert_eq!(source.read(RvSize::Word, 0x2c).unwrap(), expected);
            source.write(RvSize::Word, 0, 1).unwrap();
        }
        assert_eq!(source.read(RvSize::Word, 0).unwrap() & 1, 0);

        // Disabling also discards a completed but unread deterministic digest.
        source.write(RvSize::Word, 0xa4, 6).unwrap();
        source.write(RvSize::Word, 0xa4, 9).unwrap();
        source.write(RvSize::Word, MODULE_ENABLE, 9).unwrap();
        source.write(RvSize::Word, 0xa0, 0x99).unwrap();
        assert!(source.state.fw_conditioner_input.is_empty());
        assert!(source.state.fw_conditioner_output.is_empty());
        assert_eq!(source.read(RvSize::Word, 0x2c).unwrap(), 0);
        assert_eq!(source.read(RvSize::Word, 0).unwrap() & 1, 0);

        source.write(RvSize::Word, 0x14, 0).unwrap();
        source.write(RvSize::Word, 0xa0, 0x66).unwrap();
        assert_eq!(source.read(RvSize::Word, 0xa0).unwrap(), 0x99);
    }

    #[test]
    fn test_warm_reset_clears_firmware_conditioner_state() {
        let mut source = EntropySrc::new(make_itrng_nibbles());
        source.state.fw_ov_control = 0x66;
        source.state.fw_ov_sha3_start = 6;
        source.state.fw_conditioner_input.push(1);
        source.state.fw_conditioner_output.push_back(1);
        source.warm_reset();
        assert_eq!(source.state.fw_ov_control, 0x99);
        assert_eq!(source.state.fw_ov_sha3_start, 9);
        assert!(source.state.fw_conditioner_input.is_empty());
        assert!(source.state.fw_conditioner_output.is_empty());
    }

    #[test]
    fn test_entropy_health_register_offsets_and_failure_fields() {
        let mut source = EntropySrc::new(make_itrng_nibbles());
        for (offset, value) in [(0x30, 8), (0x38, 2), (0x3c, 3)] {
            source.write(RvSize::Word, offset, value).unwrap();
        }
        source.write(RvSize::Word, OFFSET_CONF, 0x999996).unwrap();
        source
            .write(RvSize::Word, MODULE_ENABLE, MultiBitBool::True as u32)
            .unwrap();

        let failures = AlertFailCountsReadVal::from(source.read(RvSize::Word, 0x98).unwrap());
        assert_eq!(failures.repcnt_fail_count(), 15);
        assert_eq!(failures.repcnts_fail_count(), 14);
        assert_eq!(failures.adaptp_hi_fail_count(), 0);
        assert_eq!(failures.adaptp_lo_fail_count(), 0);
        assert_eq!(failures.markov_lo_fail_count(), 0);
        assert_eq!(source.read(RvSize::Word, 0x94).unwrap(), 74);
        assert_eq!(source.read(RvSize::Word, 0xd0).unwrap(), 0x1fb);
    }

    #[test]
    fn test_single_bit_seed_uses_selected_lane_and_configured_sample_count() {
        let mut source = EntropySrc::new(Box::new(std::iter::repeat_n(0b1011, 128)));
        let conf = ConfWriteVal::from(0x999999)
            .fips_enable(MultiBitBool::True as u32)
            .rng_bit_enable(MultiBitBool::True as u32)
            .rng_bit_sel(2);
        source
            .write(RvSize::Word, OFFSET_CONF, u32::from(conf))
            .unwrap();
        source.write(RvSize::Word, 0x30, 64).unwrap();
        source
            .write(RvSize::Word, MODULE_ENABLE, MultiBitBool::True as u32)
            .unwrap();

        let mut expected = Sha3_384::digest([0u8; 16]);
        expected.reverse();
        assert_eq!(
            source.take_seed().unwrap().into_csrng_bytes().as_slice(),
            expected.as_slice()
        );
    }

    #[test]
    fn test_warm_reset_sets_module_enable_to_false() {
        let mut source = EntropySrc::new(make_itrng_nibbles());

        // Verify initial state: module_enable should be 0x9 (MultiBitBool::False)
        let initial = source.read(RvSize::Word, MODULE_ENABLE).unwrap();
        assert_eq!(initial, MultiBitBool::False as u32);

        // Configure FIPS mode (fips_enable in bits [3:0] = 6 for TRUE)
        // Use the default conf value but with fips_enable set to TRUE
        let conf_with_fips = 0x999996; // Replace low nibble 9 with 6
        source
            .write(RvSize::Word, OFFSET_CONF, conf_with_fips)
            .unwrap();

        // Enable the module by writing MultiBitBool::True
        source
            .write(RvSize::Word, MODULE_ENABLE, MultiBitBool::True as u32)
            .unwrap();

        // Verify module is enabled
        let enabled = source.read(RvSize::Word, MODULE_ENABLE).unwrap();
        assert_eq!(enabled, MultiBitBool::True as u32);

        // Perform warm reset
        source.warm_reset();

        // After warm reset, module_enable should be back to 0x9 (MultiBitBool::False)
        let after_reset = source.read(RvSize::Word, MODULE_ENABLE).unwrap();
        assert_eq!(
            after_reset,
            MultiBitBool::False as u32,
            "After warm reset, module_enable should be MultiBitBool::False (0x9)"
        );
    }

    #[test]
    fn test_clocked_startup_alert_fails_after_two_windows_regardless_of_threshold() {
        const ALERT_HANG: u32 = 0x1fb;
        const STARTUP_HT_START: u32 = 0x2c;

        let clock = Rc::new(Clock::new());
        let mut source = EntropySrc::new(make_itrng_nibbles());
        source.use_clocked_sampling(clock.clone());
        // Window = 8, REPCNTS = 3, ALERT_THRESHOLD = 4 (with inverse).
        source.write(RvSize::Word, 0x30, 8).unwrap();
        source.write(RvSize::Word, 0x3c, 3).unwrap();
        source.write(RvSize::Word, 0x90, 0xfffb_0004).unwrap();
        source.write(RvSize::Word, OFFSET_CONF, 0x999996).unwrap();
        source
            .write(RvSize::Word, MODULE_ENABLE, MultiBitBool::True as u32)
            .unwrap();

        clock.increment(8);
        assert_eq!(
            source.read(RvSize::Word, MAIN_SM_STATE).unwrap(),
            STARTUP_HT_START
        );

        clock.increment(8);
        assert_eq!(
            source.read(RvSize::Word, MAIN_SM_STATE).unwrap(),
            ALERT_HANG
        );
    }

    #[test]
    fn test_clocked_continuous_alert_counts_individual_failure_pulses() {
        const ALERT_HANG: u32 = 0x1fb;
        const CONT_HT_RUNNING: u32 = 0x1a2;

        let clock = Rc::new(Clock::new());
        // 16 alternating nibbles pass the two 8-sample startup windows; then 5
        // repeated 0xA nibbles trigger 3 REPCNTS failure pulses (at samples 3, 4, 5)
        // within a single continuous window.
        let nibbles = (0..16)
            .map(|i| if i % 2 == 0 { 0xAu8 } else { 0x5u8 })
            .chain(std::iter::repeat_n(0xAu8, 8));
        let mut source = EntropySrc::new(Box::new(nibbles));
        source.use_clocked_sampling(clock.clone());
        source.write(RvSize::Word, 0x30, 8).unwrap();
        source.write(RvSize::Word, 0x3c, 3).unwrap();
        source.write(RvSize::Word, 0x90, 0xfffc_0003).unwrap();
        source.write(RvSize::Word, OFFSET_CONF, 0x999996).unwrap();
        source
            .write(RvSize::Word, MODULE_ENABLE, MultiBitBool::True as u32)
            .unwrap();

        clock.increment(16);
        assert_eq!(
            source.read(RvSize::Word, MAIN_SM_STATE).unwrap(),
            CONT_HT_RUNNING
        );
        assert!(source.take_seed().is_some());

        // 4 repeated nibbles produce 2 failure pulses (< alert_threshold 3).
        clock.increment(4);
        assert_eq!(
            source.read(RvSize::Word, MAIN_SM_STATE).unwrap(),
            CONT_HT_RUNNING
        );

        // 5th repeated nibble produces the 3rd failure pulse -> AlertHang.
        clock.increment(1);
        assert_eq!(
            source.read(RvSize::Word, MAIN_SM_STATE).unwrap(),
            ALERT_HANG
        );
    }
}
