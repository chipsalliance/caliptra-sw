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
const HT_WATERMARK: RvAddr = 0x64;
const MAIN_SM_STATE: RvAddr = 0xd0;
// Write-only; a read faults.
const ENTROPY_SRC_CTRL: RvAddr = 0xd4;
const CTRL_ZEROIZE: u32 = 1;

pub(crate) type SharedEntropySrc = Rc<RefCell<EntropySrc>>;

/// The ES1 slot faults when the second source isn't wired up.
#[derive(Default)]
pub(crate) struct OptionalEntropySrc(pub(crate) Option<SharedEntropySrc>);

impl OptionalEntropySrc {
    pub(crate) fn zeroize_count(&self) -> u64 {
        self.0
            .as_ref()
            .map_or(0, |source| source.borrow().zeroize_count())
    }
}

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
    /// Zeroize pulses since model creation; survives reset.
    zeroize_count: u64,
}

#[derive(Default)]
struct ClockedProgress {
    last_sample_cycle: u64,
    conditioning_symbols: Vec<u8>,
    previous_failures: u32,
    window_failed: bool,
    consecutive_startup_failures: u32,
    continuous_alert_count: u32,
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

    // Selects the health test reported by HT_WATERMARK (0x64).
    #[register(offset = 0x60, write_fn = ht_watermark_num_write)]
    ht_watermark_num: u32,

    #[register(offset = 0x90, write_fn = alert_threshold_write)]
    alert_threshold: u32,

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

    #[register(offset = 0xc4, write_fn = recov_alert_sts_write)]
    recov_alert_sts: u32,

    #[register(offset = 0xc8)]
    err_code: ReadOnlyRegister<u32>,

    fw_conditioner_input: Vec<u8>,
    /// Firmware-inserted digest routed to ENTROPY_DATA.
    fw_conditioner_output: VecDeque<u32>,
    /// Firmware-inserted digest routed to the CSRNG hardware interface.
    fw_conditioner_hw_seed: Option<Seed>,
    /// A hardware-mode disable aborted conditioning and left absorbed input in
    /// the SHA3 core, so the next operation's digest is wrong. On the core FPGA
    /// (RTL 3b1c6546) a debug-unlocked update reset KAT without zeroize failed
    /// with a digest mismatch. Completing any operation or ZEROIZE clears it.
    /// RTL leaves state only when the disable lands mid-seed; the model assumes
    /// the worst case, and clears it on hardware-mode re-enable.
    aborted_conditioning: bool,
    fw_conditioner_operations: u64,
    corrupt_fw_conditioner_digest: bool,
    health_tester: HealthTester,
    boot_instantiate_complete: bool,
    /// The startup health tests have passed since the last enable or zeroize.
    startup_complete: bool,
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
            ht_watermark_num: 0,
            alert_threshold: 0xfffd0002,
            alert_summary_fail_counts: ReadOnlyRegister::new(0),
            alert_fail_counts: ReadOnlyRegister::new(0),
            fw_ov_control: 0x99,
            fw_ov_sha3_start: 0x9,
            fw_ov_wr_fifo_full: ReadOnlyRegister::new(0),
            fw_ov_wr_data: 0,
            recov_alert_sts: 0,
            err_code: ReadOnlyRegister::new(0),
            fw_conditioner_input: Vec::new(),
            fw_conditioner_output: VecDeque::new(),
            fw_conditioner_hw_seed: None,
            aborted_conditioning: false,
            fw_conditioner_operations: 0,
            corrupt_fw_conditioner_digest: false,
            health_tester: HealthTester::new(),
            boot_instantiate_complete: false,
            startup_complete: false,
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
                let mut hasher = Sha3_384::new();
                if mem::take(&mut self.aborted_conditioning) {
                    hasher.update(b"aborted hardware-mode input");
                }
                hasher.update(mem::take(&mut self.fw_conditioner_input));
                let mut digest = hasher.finalize();
                if self.corrupt_fw_conditioner_digest {
                    digest[0] ^= 1;
                }
                // As in RTL, ES_ROUTE selects firmware or the CSRNG
                // hardware interface for every conditioned output.
                if self.entropy_control & 0xf == MultiBitBool::True as u32 {
                    self.fw_conditioner_output.extend(
                        digest
                            .chunks_exact(4)
                            .map(|word| u32::from_le_bytes(word.try_into().unwrap())),
                    );
                } else {
                    self.fw_conditioner_hw_seed = Some(digest.into());
                }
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

    fn ht_watermark_num_write(&mut self, _: RvSize, data: RvData) -> Result<(), BusError> {
        if self.sw_regupd != 0 && self.module_enable != MultiBitBool::True as u32 {
            let num = data & 0xf;
            self.ht_watermark_num = if num <= 9 { num } else { 0 };
        }
        Ok(())
    }

    fn alert_threshold_write(&mut self, _: RvSize, data: RvData) -> Result<(), BusError> {
        if self.sw_regupd != 0 && self.module_enable != MultiBitBool::True as u32 {
            self.alert_threshold = data;
            self.recov_alert_sts |= alert_threshold_mismatch_bit(data);
        }
        Ok(())
    }

    fn recov_alert_sts_write(&mut self, _: RvSize, data: RvData) -> Result<(), BusError> {
        // W0C: writing 0 clears status bits, writing 1 leaves them unchanged.
        // RTL continuously asserts ES_THRESH_CFG_ALERT while ALERT_THRESHOLD is mismatched.
        self.recov_alert_sts =
            (self.recov_alert_sts & data) | alert_threshold_mismatch_bit(self.alert_threshold);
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

fn alert_threshold_mismatch_bit(alert_threshold: u32) -> u32 {
    const ES_THRESH_CFG_ALERT: u32 = 1 << 14;
    if (alert_threshold >> 16) != (!alert_threshold & 0xffff) {
        ES_THRESH_CFG_ALERT
    } else {
        0
    }
}

fn alert_threshold_reached(alert_threshold: u32, count: u32) -> bool {
    let lo = alert_threshold & 0xffff;
    let inv = (!alert_threshold >> 16) & 0xffff;
    (lo != 0 && count >= lo) || (inv != 0 && count >= inv)
}

impl Bus for EntropySrc {
    fn read(&mut self, size: RvSize, addr: RvAddr) -> Result<RvData, BusError> {
        match addr {
            MAIN_SM_STATE => Ok(self.main_sm_state_read()),
            HT_WATERMARK => Ok(self.ht_watermark_read()),
            _ => self.state.read(size, addr),
        }
    }

    fn write(&mut self, size: RvSize, addr: RvAddr, val: RvData) -> Result<(), BusError> {
        match addr {
            MODULE_ENABLE => self.module_enable_write(val),
            ENTROPY_SRC_CTRL => {
                if val & CTRL_ZEROIZE != 0 {
                    self.zeroize();
                }
                Ok(())
            }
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
            zeroize_count: 0,
        }
    }

    pub(crate) fn zeroize_count(&self) -> u64 {
        self.zeroize_count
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
        if self.state.me_regwen == 0 || self.state.module_enable == data {
            return Ok(());
        }
        let was_enabled = self.state.module_enable == MultiBitBool::True as u32;
        let now_enabled = data == MultiBitBool::True as u32;
        if data == MultiBitBool::False as u32 {
            self.state.fw_conditioner_input.clear();
            self.state.fw_conditioner_output.clear();
            self.state.fw_conditioner_hw_seed = None;
            self.state.interrupt_state &= !1;
        }
        if !self.state.firmware_override_insert() {
            if was_enabled && data == MultiBitBool::False as u32 {
                self.state.aborted_conditioning = true;
            } else if now_enabled {
                self.state.aborted_conditioning = false;
            }
        }
        if self.state.firmware_override_insert() {
            self.state.module_enable = data;
            return Ok(());
        }
        match &self.sampling {
            SamplingMode::Clocked(clock) => {
                let progress = &mut self.state.clocked;
                progress.last_sample_cycle = clock.now();
                progress.conditioning_symbols.clear();
                progress.conditioned_seed = None;
                self.state.startup_complete = false;
                // RTL clears health-test watermarks and alert fail counters on
                // enable (0 -> 1) and zeroize, not on disable.
                if now_enabled {
                    self.state.health_tester.clear_progress();
                    *progress = ClockedProgress {
                        last_sample_cycle: clock.now(),
                        ..Default::default()
                    };
                }
                self.state.module_enable = data;
            }
            SamplingMode::Synchronous => {
                self.state.module_enable = data;
                if data == MultiBitBool::False as u32 {
                    self.state.startup_complete = false;
                    return Ok(());
                }
                self.require_fips_mode();
                if !was_enabled {
                    self.state.health_tester.clear_progress();
                }
                assert!(
                    self.state
                        .health_tester
                        .test_startup_windows(self.nibbles.as_mut()),
                    "iTRNG iterator ended during startup"
                );
                self.state.startup_complete = true;
            }
        }
        Ok(())
    }

    fn require_fips_mode(&self) {
        if ConfReadVal::from(self.state.conf).fips_enable() == MultiBitBool::False as u32 {
            unimplemented!("emulation of non-FIPS mode");
        }
    }

    fn ht_watermark_read(&mut self) -> RvData {
        if let SamplingMode::Clocked(clock) = &self.sampling {
            self.progress_clocked(clock.now());
        }
        self.state
            .health_tester
            .watermark(self.state.ht_watermark_num)
    }

    /// Model `ENTROPY_SRC_CTRL.ZEROIZE`: scrub transient state, FIFOs,
    /// health-test watermarks and alert fail counters while retaining
    /// configuration registers and `MODULE_ENABLE`. Enabled sources restart
    /// startup health tests automatically; disabled sources stay disabled.
    fn zeroize(&mut self) {
        self.zeroize_count += 1;
        let state = &mut self.state;
        state.health_tester.clear_progress();
        state.alert_summary_fail_counts = ReadOnlyRegister::new(0);
        state.alert_fail_counts = ReadOnlyRegister::new(0);
        state.fw_conditioner_input.clear();
        state.fw_conditioner_output.clear();
        state.fw_conditioner_hw_seed = None;
        state.aborted_conditioning = false;
        state.interrupt_state &= !1;
        state.startup_complete = false;
        state.boot_instantiate_complete = false;
        match &self.sampling {
            SamplingMode::Clocked(clock) => {
                state.clocked = ClockedProgress {
                    last_sample_cycle: clock.now(),
                    ..Default::default()
                };
            }
            SamplingMode::Synchronous => {
                if self.state.module_enable == MultiBitBool::True as u32 {
                    self.require_fips_mode();
                    // Stay in startup if a finite stream runs out of samples.
                    self.state.startup_complete = self
                        .state
                        .health_tester
                        .test_startup_windows(self.nibbles.as_mut());
                }
            }
        }
    }

    fn main_sm_state_read(&mut self) -> RvData {
        // The RTL transitions to AlertHang when the failure count reaches the
        // configured alert threshold (entropy_src_core.sv).
        const IDLE: u32 = 0x0f5;
        const ALERT_HANG: u32 = 0x1fb;
        const STARTUP_HT_START: u32 = 0x2c;
        const CONT_HT_RUNNING: u32 = 0x1a2;

        if self.state.module_enable != MultiBitBool::True as u32 {
            return IDLE;
        }

        match &self.sampling {
            SamplingMode::Synchronous => {
                self.simulate_continuous_health_testing();
                if alert_threshold_reached(
                    self.state.alert_threshold,
                    self.state.health_tester.failures(),
                ) {
                    ALERT_HANG
                } else if !self.state.startup_complete {
                    STARTUP_HT_START
                } else {
                    CONT_HT_RUNNING
                }
            }
            SamplingMode::Clocked(clock) => {
                self.progress_clocked(clock.now());
                if self.state.clocked.alert_hang {
                    ALERT_HANG
                } else if !self.state.startup_complete {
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
        if let Some(bytes) = self.state.fw_conditioner_hw_seed.take() {
            return Some(ConditionedSeed {
                bytes,
                fips: ConfReadVal::from(self.state.conf).fips_flag() == MultiBitBool::True as u32,
            });
        }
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
        let needed = window * if self.state.startup_complete { 1 } else { 2 };
        let alert_threshold = self.state.alert_threshold;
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
                if self.state.startup_complete {
                    progress.continuous_alert_count =
                        progress.continuous_alert_count.saturating_add(new_failures);
                    if alert_threshold_reached(alert_threshold, progress.continuous_alert_count) {
                        progress.alert_hang = true;
                        break;
                    }
                }
            }
            progress.conditioning_symbols.push(symbol);
            if progress.conditioning_symbols.len().is_multiple_of(window) {
                let window_failed = mem::take(&mut progress.window_failed);
                if !self.state.startup_complete {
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
                self.state.startup_complete = true;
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
    fn test_firmware_override_conditioner_known_answer_routing_and_cleanup() {
        const MESSAGE: [u32; 12] = [
            0xa52a0da9, 0xcae141b2, 0x6d5bab9d, 0x2c3e5cc0, 0x225afc93, 0x5d31a610, 0x91b7f960,
            0x0d566bb3, 0xef35e170, 0x94ba7d8e, 0x534eb741, 0x6b60b0da,
        ];
        const DIGEST: [u32; 12] = [
            0x1c88164a, 0x5ff456e1, 0x0845dbdf, 0xbe233f8e, 0x7a5a4c1b, 0x5d31356a, 0x751cc536,
            0x337375f2, 0x85a1ac19, 0x1333abd4, 0xf745fe0f, 0xc5bbf151,
        ];
        // The same digest goes only to the destination ES_ROUTE selects.
        for route_to_firmware in [true, false] {
            // Override mode must not consume the analog source.
            let mut source = EntropySrc::new(Box::new(std::iter::empty()));
            source.write(RvSize::Word, OFFSET_CONF, 0x699996).unwrap();
            let route = if route_to_firmware { 0x96 } else { 0x99 };
            source.write(RvSize::Word, 0x28, route).unwrap();
            source.write(RvSize::Word, 0xa0, 0x66).unwrap();
            source.write(RvSize::Word, MODULE_ENABLE, 6).unwrap();

            source.write(RvSize::Word, 0xa4, 6).unwrap();
            for word in MESSAGE {
                source.write(RvSize::Word, 0xb4, word).unwrap();
            }
            source.write(RvSize::Word, 0xa4, 9).unwrap();

            if route_to_firmware {
                assert!(source.take_seed().is_none());
                for expected in DIGEST {
                    assert_ne!(source.read(RvSize::Word, 0).unwrap() & 1, 0);
                    assert_eq!(source.read(RvSize::Word, 0x2c).unwrap(), expected);
                    source.write(RvSize::Word, 0, 1).unwrap();
                }
            } else {
                let seed = source.take_seed().unwrap();
                let expected: Vec<u8> = DIGEST.iter().flat_map(|w| w.to_le_bytes()).collect();
                assert_eq!(seed.bytes.as_slice(), expected.as_slice());
                assert_eq!(source.read(RvSize::Word, 0x2c).unwrap(), 0);
                assert!(source.take_seed().is_none());
            }
            assert_eq!(source.read(RvSize::Word, 0).unwrap() & 1, 0);

            // Disabling discards a completed but unconsumed deterministic digest.
            source.write(RvSize::Word, 0xa4, 6).unwrap();
            source.write(RvSize::Word, 0xa4, 9).unwrap();
            source.write(RvSize::Word, MODULE_ENABLE, 9).unwrap();
            source.write(RvSize::Word, 0xa0, 0x99).unwrap();
            assert!(source.state.fw_conditioner_input.is_empty());
            assert!(source.state.fw_conditioner_output.is_empty());
            assert!(source.state.fw_conditioner_hw_seed.is_none());
            assert_eq!(source.read(RvSize::Word, 0x2c).unwrap(), 0);
            assert_eq!(source.read(RvSize::Word, 0).unwrap() & 1, 0);

            source.write(RvSize::Word, 0x14, 0).unwrap();
            source.write(RvSize::Word, 0xa0, 0x66).unwrap();
            assert_eq!(source.read(RvSize::Word, 0xa0).unwrap(), 0x99);
        }
    }

    #[test]
    fn test_hardware_mode_disable_corrupts_next_digest_until_zeroize() {
        const KAT_MESSAGE: [u32; 12] = [
            0xa52a0da9, 0xcae141b2, 0x6d5bab9d, 0x2c3e5cc0, 0x225afc93, 0x5d31a610, 0x91b7f960,
            0x0d566bb3, 0xef35e170, 0x94ba7d8e, 0x534eb741, 0x6b60b0da,
        ];
        const KAT_DIGEST: [u32; 12] = [
            0x1c88164a, 0x5ff456e1, 0x0845dbdf, 0xbe233f8e, 0x7a5a4c1b, 0x5d31356a, 0x751cc536,
            0x337375f2, 0x85a1ac19, 0x1333abd4, 0xf745fe0f, 0xc5bbf151,
        ];
        let disable_in_hardware_mode = |source: &mut EntropySrc| {
            source.write(RvSize::Word, 0xa0, 0x99).unwrap();
            source.write(RvSize::Word, OFFSET_CONF, 0x699996).unwrap();
            source.write(RvSize::Word, MODULE_ENABLE, 6).unwrap();
            source.write(RvSize::Word, MODULE_ENABLE, 9).unwrap();
        };
        // Run the KAT in firmware-override mode, routed to firmware, then disable.
        let kat_digest = |source: &mut EntropySrc| {
            source.write(RvSize::Word, 0x28, 0x96).unwrap();
            source.write(RvSize::Word, 0xa0, 0x66).unwrap();
            source.write(RvSize::Word, MODULE_ENABLE, 6).unwrap();
            source.write(RvSize::Word, 0xa4, 6).unwrap();
            for word in KAT_MESSAGE {
                source.write(RvSize::Word, 0xb4, word).unwrap();
            }
            source.write(RvSize::Word, 0xa4, 9).unwrap();
            let mut words = Vec::new();
            while source.read(RvSize::Word, 0).unwrap() & 1 != 0 {
                words.push(source.read(RvSize::Word, 0x2c).unwrap());
                source.write(RvSize::Word, 0, 1).unwrap();
            }
            source.write(RvSize::Word, MODULE_ENABLE, 9).unwrap();
            words
        };
        let mut source = EntropySrc::new(make_itrng_nibbles());

        // The aborted operation corrupts one digest, which also flushes it.
        disable_in_hardware_mode(&mut source);
        let digest = kat_digest(&mut source);
        assert_eq!(digest.len(), KAT_DIGEST.len());
        assert_ne!(digest, KAT_DIGEST);
        assert_eq!(kat_digest(&mut source), KAT_DIGEST);

        disable_in_hardware_mode(&mut source);
        source
            .write(RvSize::Word, ENTROPY_SRC_CTRL, CTRL_ZEROIZE)
            .unwrap();
        assert_eq!(kat_digest(&mut source), KAT_DIGEST);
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
    fn test_zeroize_clears_firmware_conditioner_state() {
        let mut source = EntropySrc::new(make_itrng_nibbles());
        source.state.fw_conditioner_input.push(1);
        source.state.fw_conditioner_output.push_back(1);
        source.state.fw_conditioner_hw_seed = Some([1; 48]);
        source.state.interrupt_state |= 1;
        source.write(RvSize::Word, 0xd4, 1).unwrap();
        assert!(source.state.fw_conditioner_input.is_empty());
        assert!(source.state.fw_conditioner_output.is_empty());
        assert!(source.state.fw_conditioner_hw_seed.is_none());
        assert_eq!(source.state.interrupt_state & 1, 0);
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

    #[test]
    fn test_watermark_selector_respects_regwen() {
        const HT_WATERMARK_NUM: RvAddr = 0x60;
        let mut source = EntropySrc::new(make_itrng_nibbles());
        source.write(RvSize::Word, HT_WATERMARK_NUM, 1).unwrap();
        source.write(RvSize::Word, OFFSET_CONF, 0x999996).unwrap();
        source
            .write(RvSize::Word, MODULE_ENABLE, MultiBitBool::True as u32)
            .unwrap();
        source.write(RvSize::Word, HT_WATERMARK_NUM, 2).unwrap();
        assert_eq!(source.read(RvSize::Word, HT_WATERMARK_NUM).unwrap(), 1);
        source
            .write(RvSize::Word, MODULE_ENABLE, MultiBitBool::False as u32)
            .unwrap();
        source.write(RvSize::Word, HT_WATERMARK_NUM, 3).unwrap();
        assert_eq!(source.read(RvSize::Word, HT_WATERMARK_NUM).unwrap(), 3);
        source.write(RvSize::Word, 0x14, 0).unwrap(); // SW_REGUPD
        source.write(RvSize::Word, HT_WATERMARK_NUM, 4).unwrap();
        assert_eq!(source.read(RvSize::Word, HT_WATERMARK_NUM).unwrap(), 3);
    }

    #[test]
    fn test_synchronous_repeated_enable_does_not_consume_entropy() {
        let samples = Rc::new(std::cell::Cell::new(0));
        let count = samples.clone();
        let mut source = EntropySrc::new(Box::new(std::iter::repeat_with(move || {
            count.set(count.get() + 1);
            0xA
        })));
        source.write(RvSize::Word, OFFSET_CONF, 0x999996).unwrap();
        source
            .write(RvSize::Word, MODULE_ENABLE, MultiBitBool::True as u32)
            .unwrap();
        let after_first = samples.get();
        assert!(after_first > 0);
        source
            .write(RvSize::Word, MODULE_ENABLE, MultiBitBool::True as u32)
            .unwrap();
        assert_eq!(samples.get(), after_first);
    }

    #[test]
    fn test_entropy_src_ctrl_is_write_only() {
        let mut source = EntropySrc::new(make_itrng_nibbles());
        assert_eq!(
            source.read(RvSize::Word, ENTROPY_SRC_CTRL),
            Err(BusError::LoadAccessFault)
        );
    }

    #[test]
    fn test_entropy_src_zeroize_enabled_clears_state_and_retains_config() {
        // First 16 nibbles are identical (triggering repcnt failures with threshold=2),
        // followed by alternating good nibbles so post-zeroize startup passes.
        let nibbles = std::iter::repeat_n(0xAu8, 16).chain((0u64..).map(|i| {
            if i % 2 == 0 {
                0x5u8
            } else {
                0xAu8
            }
        }));
        let mut source = EntropySrc::new(Box::new(nibbles));
        source.write(RvSize::Word, 0x30, 8).unwrap(); // HEALTH_TEST_WINDOWS
        source.write(RvSize::Word, 0x38, 2).unwrap(); // REPCNT_THRESHOLD
        source.write(RvSize::Word, OFFSET_CONF, 0x999996).unwrap();
        source.write(RvSize::Word, 0x14, 0).unwrap(); // Lock SW_REGUPD
        source
            .write(RvSize::Word, MODULE_ENABLE, MultiBitBool::True as u32)
            .unwrap();

        assert!(source.read(RvSize::Word, 0x94).unwrap() > 0);
        assert!(source.read(RvSize::Word, HT_WATERMARK).unwrap() > 0);
        assert_eq!(source.read(RvSize::Word, MAIN_SM_STATE).unwrap(), 0x1fb); // ALERT_HANG

        // Write 0 is a no-op.
        source.write(RvSize::Word, ENTROPY_SRC_CTRL, 0).unwrap();
        assert_eq!(source.zeroize_count(), 0);
        assert!(source.read(RvSize::Word, 0x94).unwrap() > 0);

        // Pulse ZEROIZE: clears fail counts, leaves ALERT_HANG, retains config
        // and MODULE_ENABLE, and automatically restarts startup health tests.
        source.write(RvSize::Word, ENTROPY_SRC_CTRL, 1).unwrap();
        assert_eq!(source.zeroize_count(), 1);
        assert_eq!(
            source.read(RvSize::Word, MODULE_ENABLE).unwrap(),
            MultiBitBool::True as u32
        );
        assert_eq!(source.read(RvSize::Word, OFFSET_CONF).unwrap(), 0x999996);
        assert_eq!(source.read(RvSize::Word, 0x30).unwrap(), 8);
        assert_eq!(source.read(RvSize::Word, 0x38).unwrap(), 2);
        assert_eq!(source.read(RvSize::Word, 0x14).unwrap(), 0);
        assert_eq!(source.read(RvSize::Word, 0x94).unwrap(), 0);
        assert_eq!(source.read(RvSize::Word, 0x98).unwrap(), 0);
        assert_eq!(source.read(RvSize::Word, MAIN_SM_STATE).unwrap(), 0x1a2); // CONT_HT_RUNNING
        assert!(source.take_seed().is_some());
    }

    #[test]
    fn test_entropy_src_zeroize_disabled_stays_disabled_and_clears_watermark() {
        let nibbles = (0u64..).map(|i| ((i * 5 + 1) & 0xf) as u8);
        let mut source = EntropySrc::new(Box::new(nibbles));
        source.write(RvSize::Word, 0x30, 8).unwrap();
        source.write(RvSize::Word, OFFSET_CONF, 0x999996).unwrap();
        source
            .write(RvSize::Word, MODULE_ENABLE, MultiBitBool::True as u32)
            .unwrap();
        assert!(source.read(RvSize::Word, HT_WATERMARK).unwrap() > 0);

        // Disable retains watermark (RTL only clears on enable or zeroize).
        source
            .write(RvSize::Word, MODULE_ENABLE, MultiBitBool::False as u32)
            .unwrap();
        assert!(source.read(RvSize::Word, HT_WATERMARK).unwrap() > 0);
        assert_eq!(source.read(RvSize::Word, MAIN_SM_STATE).unwrap(), 0x0f5); // Idle

        // Zeroize clears watermark while keeping disabled source disabled.
        source.write(RvSize::Word, ENTROPY_SRC_CTRL, 1).unwrap();
        assert_eq!(source.zeroize_count(), 1);
        assert_eq!(
            source.read(RvSize::Word, MODULE_ENABLE).unwrap(),
            MultiBitBool::False as u32
        );
        assert_eq!(source.read(RvSize::Word, MAIN_SM_STATE).unwrap(), 0x0f5); // Idle
        assert_eq!(source.read(RvSize::Word, HT_WATERMARK).unwrap(), 0);
        assert_eq!(source.read(RvSize::Word, OFFSET_CONF).unwrap(), 0x999996);
        assert_eq!(source.read(RvSize::Word, 0x30).unwrap(), 8);
    }

    #[test]
    fn test_clocked_entropy_src_zeroize() {
        let clock = Rc::new(Clock::new());
        let nibbles = (0u64..).map(|i| ((i * 7 + 3) & 0xf) as u8);
        let mut es1 = EntropySrc::new(Box::new(nibbles));
        es1.use_clocked_sampling(clock.clone());

        es1.write(RvSize::Word, 0x30, 8).unwrap(); // HEALTH_TEST_WINDOWS
        es1.write(RvSize::Word, OFFSET_CONF, 0x999996).unwrap();
        es1.write(RvSize::Word, MODULE_ENABLE, MultiBitBool::True as u32)
            .unwrap();

        clock.increment(32);
        assert_eq!(es1.read(RvSize::Word, MAIN_SM_STATE).unwrap(), 0x1a2); // CONT_HT_RUNNING
        assert!(es1.read(RvSize::Word, HT_WATERMARK).unwrap() > 0);

        // Zeroize while enabled: clears watermark and restarts startup HT.
        es1.write(RvSize::Word, ENTROPY_SRC_CTRL, 1).unwrap();
        assert_eq!(es1.zeroize_count(), 1);
        assert_eq!(
            es1.read(RvSize::Word, MODULE_ENABLE).unwrap(),
            MultiBitBool::True as u32
        );
        assert_eq!(es1.read(RvSize::Word, HT_WATERMARK).unwrap(), 0);
        assert_eq!(es1.read(RvSize::Word, MAIN_SM_STATE).unwrap(), 0x2c); // StartupHTStart

        // Advancing clock automatically completes startup and produces a seed.
        clock.increment(32);
        assert_eq!(es1.read(RvSize::Word, MAIN_SM_STATE).unwrap(), 0x1a2);
        assert!(es1.read(RvSize::Word, HT_WATERMARK).unwrap() > 0);

        // Disable then zeroize: stays disabled and clears watermark.
        es1.write(RvSize::Word, MODULE_ENABLE, MultiBitBool::False as u32)
            .unwrap();
        assert!(es1.read(RvSize::Word, HT_WATERMARK).unwrap() > 0);
        es1.write(RvSize::Word, ENTROPY_SRC_CTRL, 1).unwrap();
        assert_eq!(es1.zeroize_count(), 2);
        assert_eq!(
            es1.read(RvSize::Word, MODULE_ENABLE).unwrap(),
            MultiBitBool::False as u32
        );
        assert_eq!(es1.read(RvSize::Word, MAIN_SM_STATE).unwrap(), 0x0f5);
        assert_eq!(es1.read(RvSize::Word, HT_WATERMARK).unwrap(), 0);
    }

    #[test]
    fn test_entropy_src_zeroize_short_stream_stays_in_startup() {
        // Enough nibbles for initial startup (2 * 8 = 16) plus a partial post-zeroize window.
        let nibbles = (0u64..20).map(|i| ((i * 5 + 1) & 0xf) as u8);
        let mut source = EntropySrc::new(Box::new(nibbles));
        source.write(RvSize::Word, 0x30, 8).unwrap();
        source.write(RvSize::Word, OFFSET_CONF, 0x999996).unwrap();
        source
            .write(RvSize::Word, MODULE_ENABLE, MultiBitBool::True as u32)
            .unwrap();
        assert_eq!(source.read(RvSize::Word, MAIN_SM_STATE).unwrap(), 0x1a2); // CONT_HT_RUNNING

        // Zeroize with insufficient remaining nibbles must not claim startup completed.
        source.write(RvSize::Word, ENTROPY_SRC_CTRL, 1).unwrap();
        assert_eq!(source.zeroize_count(), 1);
        assert_eq!(source.read(RvSize::Word, MAIN_SM_STATE).unwrap(), 0x2c); // StartupHTStart
    }

    #[test]
    fn test_alert_threshold_complement_and_lock() {
        const ALERT_THRESHOLD: RvAddr = 0x90;
        const RECOV_ALERT_STS: RvAddr = 0xc4;
        const ES_THRESH_CFG_ALERT: u32 = 1 << 14;

        let mut source = EntropySrc::new(make_itrng_nibbles());
        assert_eq!(source.read(RvSize::Word, RECOV_ALERT_STS).unwrap(), 0);

        // Valid complement leaves ES_THRESH_CFG_ALERT clear.
        source
            .write(RvSize::Word, ALERT_THRESHOLD, 0xfffc_0003)
            .unwrap();
        assert_eq!(
            source.read(RvSize::Word, ALERT_THRESHOLD).unwrap(),
            0xfffc_0003
        );
        assert_eq!(source.read(RvSize::Word, RECOV_ALERT_STS).unwrap(), 0);

        // Mismatched complement raises ES_THRESH_CFG_ALERT. W0C cannot clear it
        // while the mismatch remains; correcting ALERT_THRESHOLD leaves the
        // sticky bit set until W0C clears it.
        source
            .write(RvSize::Word, ALERT_THRESHOLD, 0x0000_0003)
            .unwrap();
        assert_eq!(
            source.read(RvSize::Word, RECOV_ALERT_STS).unwrap() & ES_THRESH_CFG_ALERT,
            ES_THRESH_CFG_ALERT
        );
        source
            .write(RvSize::Word, RECOV_ALERT_STS, !ES_THRESH_CFG_ALERT)
            .unwrap();
        assert_eq!(
            source.read(RvSize::Word, RECOV_ALERT_STS).unwrap() & ES_THRESH_CFG_ALERT,
            ES_THRESH_CFG_ALERT
        );
        source
            .write(RvSize::Word, ALERT_THRESHOLD, 0xfffc_0003)
            .unwrap();
        assert_eq!(
            source.read(RvSize::Word, RECOV_ALERT_STS).unwrap() & ES_THRESH_CFG_ALERT,
            ES_THRESH_CFG_ALERT
        );
        source
            .write(RvSize::Word, RECOV_ALERT_STS, !ES_THRESH_CFG_ALERT)
            .unwrap();
        assert_eq!(source.read(RvSize::Word, RECOV_ALERT_STS).unwrap(), 0);

        // While enabled, writes are ignored and do not raise ES_THRESH_CFG_ALERT.
        source.write(RvSize::Word, OFFSET_CONF, 0x999996).unwrap();
        source
            .write(RvSize::Word, MODULE_ENABLE, MultiBitBool::True as u32)
            .unwrap();
        source
            .write(RvSize::Word, ALERT_THRESHOLD, 0x0000_0004)
            .unwrap();
        assert_eq!(
            source.read(RvSize::Word, ALERT_THRESHOLD).unwrap(),
            0xfffc_0003
        );
        assert_eq!(source.read(RvSize::Word, RECOV_ALERT_STS).unwrap(), 0);
        source
            .write(RvSize::Word, MODULE_ENABLE, MultiBitBool::False as u32)
            .unwrap();

        // Locking SW_REGUPD blocks further writes even when disabled.
        source.write(RvSize::Word, 0x14, 0).unwrap();
        source
            .write(RvSize::Word, ALERT_THRESHOLD, 0xfffb_0004)
            .unwrap();
        assert_eq!(
            source.read(RvSize::Word, ALERT_THRESHOLD).unwrap(),
            0xfffc_0003
        );

        // Inverse half triggers independently when lower than the direct half
        // (~0xfffd = 2 < 5).
        assert!(!alert_threshold_reached(0xfffd_0005, 1));
        assert!(alert_threshold_reached(0xfffd_0005, 2));
    }
}
