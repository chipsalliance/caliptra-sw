// Licensed under the Apache-2.0 license

#![allow(dead_code)]

use crate::api_types::{DeviceLifecycle, Fuses};
use crate::bmc::Bmc;
use crate::fpga_regs::{
    Control, EntropyCtrl, FifoData, FifoRegs, FifoStatus, FlashControl, FlashCtrlRegs,
    FlashOpStatus, ItrngFifoStatus, SpareI3cControlSts, Status, WrapperRegs,
};
use crate::keys::{DEFAULT_LIFECYCLE_RAW_TOKENS, DEFAULT_MANUF_DEBUG_UNLOCK_RAW_TOKEN};
use crate::mcu_boot_status::McuBootMilestones;
use crate::openocd::openocd_jtag_tap::{JtagParams, JtagTap, OpenOcdJtagTap};
use crate::otp_provision::{
    lc_generate_memory, otp_generate_lifecycle_tokens_mem, otp_generate_linear_majority_vote,
    otp_generate_manuf_debug_unlock_token_mem, otp_generate_secret_partition_mem,
    otp_generate_sw_manuf_partition_mem, LifecycleControllerState, OtpSwManufPartition,
    SECRET_MANUF_KEY_IDX, SECRET_PROD_KEY_IDX,
};
use crate::recovery::{DeviceStatus, ProtCap2};
use crate::xi3c::XI3cError;
use crate::{
    xi3c, BootParams, Error, HwModel, InitParams, ModelCallback, ModelError, Output, TrngMode,
};
use crate::{OcpLockState, ProvisioningStage, SecurityState};
use anyhow::Result;
use caliptra_api::SocManager;
use caliptra_emu_bus::{Bus, BusError, BusMmio, Device, Event, EventData, RecoveryCommandCode};
use caliptra_emu_types::{RvAddr, RvData, RvSize};
use caliptra_hw_model_types::{HexSlice, DEFAULT_FIELD_ENTROPY, DEFAULT_UDS_SEED};
use caliptra_image_types::FwVerificationPqcKeyType;
use sensitive_mmio::{SensitiveMmio, SensitiveMmioArgs};
use std::io::Write;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::thread;
use std::time::{Duration, Instant};
use tock_registers::interfaces::{ReadWriteable, Readable, Writeable};
use tock_registers::registers::ReadWrite;
use uio::{UioDevice, UioError};
use zerocopy::{FromBytes, IntoBytes};

// UIO mapping indices
const FPGA_WRAPPER_MAPPING: (usize, usize) = (0, 0);
const CALIPTRA_MAPPING: (usize, usize) = (0, 1);
const CALIPTRA_ROM_MAPPING: (usize, usize) = (0, 2);
const I3C_CONTROLLER_MAPPING: (usize, usize) = (0, 3);
const OTP_RAM_MAPPING: (usize, usize) = (0, 4);
const LC_MAPPING: (usize, usize) = (1, 0);
const MCU_ROM_MAPPING: (usize, usize) = (1, 1);
const I3C_TARGET_MAPPING: (usize, usize) = (1, 2);
const MCI_MAPPING: (usize, usize) = (1, 3);
const OTP_MAPPING: (usize, usize) = (1, 4);

#[allow(dead_code)]
mod otp_ctrl_mmap {
    include!(concat!(env!("OUT_DIR"), "/otp_ctrl_mmap_offsets.rs"));
}
use otp_ctrl_mmap as otp;

// MCU main-2.1's 2.2 layout places the owner floor after the 32-byte DOT
// counter, three 4-byte component SVN counters, and the 4-byte FE state.
const OTP_OWNER_SOC_MANIFEST_MIN_SVN_OFFSET: usize = otp::VENDOR_TEST_OFFSET + 48;

fn seed_manifest_svn_floors(
    otp_data: &mut [u8],
    soc_svn: u32,
    mcu_svn: u32,
    owner_svn: u32,
) -> Result<()> {
    anyhow::ensure!(
        soc_svn <= 128,
        "SoC manifest SVN exceeds the 128-bit OTP field"
    );
    anyhow::ensure!(
        mcu_svn <= 128,
        "MCU runtime SVN exceeds the 128-bit OTP field"
    );
    anyhow::ensure!(
        owner_svn <= 64,
        "Owner manifest SVN exceeds the 64-bit OTP field"
    );
    let soc_bitmap = 1u128.checked_shl(soc_svn).map_or(u128::MAX, |bit| bit - 1);
    let offset = otp::CPTRA_CORE_SOC_MANIFEST_SVN_OFFSET;
    otp_data[offset..offset + 16].copy_from_slice(&soc_bitmap.to_le_bytes());

    let mcu_bitmap = 1u128.checked_shl(mcu_svn).map_or(u128::MAX, |bit| bit - 1);
    let offset = otp::MCU_RUNTIME_SVN_OFFSET;
    otp_data[offset..offset + 16].copy_from_slice(&mcu_bitmap.to_le_bytes());

    // Keep an explicitly preloaded owner floor when no override is requested.
    if owner_svn != 0 {
        let owner_bitmap = 1u64.checked_shl(owner_svn).map_or(u64::MAX, |bit| bit - 1);
        let offset = OTP_OWNER_SOC_MANIFEST_MIN_SVN_OFFSET;
        otp_data[offset..offset + 8].copy_from_slice(&owner_bitmap.to_le_bytes());
    }
    Ok(())
}

#[test]
fn test_seed_manifest_svn_floors() {
    let soc = otp::CPTRA_CORE_SOC_MANIFEST_SVN_OFFSET;
    let mcu = otp::MCU_RUNTIME_SVN_OFFSET;
    let owner = OTP_OWNER_SOC_MANIFEST_MIN_SVN_OFFSET;
    assert_eq!((soc, mcu, owner), (0x3d8, 0x3b8, 0x420));

    let unchanged = [0xa5; OTP_SIZE];
    let mut image = unchanged;
    assert!(seed_manifest_svn_floors(&mut image, 129, 1, 1).is_err());
    assert!(seed_manifest_svn_floors(&mut image, 1, 129, 1).is_err());
    assert!(seed_manifest_svn_floors(&mut image, 1, 1, 65).is_err());
    assert_eq!(image, unchanged);

    seed_manifest_svn_floors(&mut image, 0, 0, 0).unwrap();
    assert_eq!(image[soc..soc + 16], [0; 16]);
    assert_eq!(image[mcu..mcu + 16], [0; 16]);
    assert_eq!(image[owner..owner + 8], [0xa5; 8]);

    for (soc_svn, mcu_svn, owner_svn) in [(3, 5, 8), (8, 53, 3), (128, 128, 64)] {
        seed_manifest_svn_floors(&mut image, soc_svn, mcu_svn, owner_svn).unwrap();
        let soc_bitmap = u128::from_le_bytes(image[soc..soc + 16].try_into().unwrap());
        let mcu_bitmap = u128::from_le_bytes(image[mcu..mcu + 16].try_into().unwrap());
        let owner_bitmap = u64::from_le_bytes(image[owner..owner + 8].try_into().unwrap());
        assert_eq!(
            (
                soc_bitmap.count_ones(),
                mcu_bitmap.count_ones(),
                owner_bitmap.count_ones(),
            ),
            (soc_svn, mcu_svn, owner_svn)
        );
    }
    image[soc..soc + 16].copy_from_slice(&unchanged[soc..soc + 16]);
    image[mcu..mcu + 16].copy_from_slice(&unchanged[mcu..mcu + 16]);
    image[owner..owner + 8].copy_from_slice(&unchanged[owner..owner + 8]);
    assert_eq!(image, unchanged);
}

pub const VENDOR_NON_SECRET_PROD_PARTITION_BYTE_OFFSET: usize =
    otp::VENDOR_NON_SECRET_PROD_PARTITION_OFFSET;

// These are the default physical addresses for the peripherals. The addresses listed in
// FPGA_MEMORY_MAP are physical addresses specific to the FPGA. These addresses are used over the
// FPGA addresses so similar code can be used between the emulator and the FPGA hardware models.
// These are only used for calculating offsets from the virtual addresses retrieved from UIO.
const EMULATOR_I3C_ADDR: usize = 0x2000_4000;
const EMULATOR_I3C_ADDR_RANGE_SIZE: usize = 0x1000;
const EMULATOR_I3C_END_ADDR: usize = EMULATOR_I3C_ADDR + EMULATOR_I3C_ADDR_RANGE_SIZE - 1;
const EMULATOR_MCI_ADDR: usize = 0x2100_0000;
const EMULATOR_MCI_ADDR_RANGE_SIZE: usize = 0xe0_0000;
const EMULATOR_MCI_END_ADDR: usize = EMULATOR_MCI_ADDR + EMULATOR_MCI_ADDR_RANGE_SIZE - 1;
const EMULATOR_OTP_ADDR: usize = 0x1006_0000;
const EMULATOR_OTP_ADDR_RANGE_SIZE: usize = OTP_FULL_SIZE;
const EMULATOR_OTP_END_ADDR: usize = EMULATOR_OTP_ADDR + EMULATOR_OTP_ADDR_RANGE_SIZE - 1;

// page size of simulated flash
const FLASH_PAGE_SIZE: usize = 256;

pub(crate) fn fmt_uio_error(err: UioError) -> String {
    format!("{err:?}")
}

/// Configures the memory map for the MCU.
/// These are the defaults that can be overridden and provided to the ROM and runtime builds.
#[repr(C)]
pub struct McuMemoryMap {
    pub rom_offset: u32,
    pub rom_size: u32,
    pub rom_stack_size: u32,

    pub sram_offset: u32,
    pub sram_size: u32,

    pub pic_offset: u32,

    pub dccm_offset: u32,
    pub dccm_size: u32,

    pub i3c_offset: u32,
    pub i3c_size: u32,

    pub mci_offset: u32,
    pub mci_size: u32,

    pub mbox_offset: u32,
    pub mbox_size: u32,

    pub soc_offset: u32,
    pub soc_size: u32,

    pub otp_offset: u32,
    pub otp_size: u32,

    pub lc_offset: u32,
    pub lc_size: u32,
}

const FPGA_MEMORY_MAP: McuMemoryMap = McuMemoryMap {
    rom_offset: 0xb004_0000,
    rom_size: 128 * 1024,
    rom_stack_size: 0x3000,

    dccm_offset: 0x5000_0000,
    dccm_size: 16 * 1024,

    sram_offset: 0xa8c0_0000,
    sram_size: 384 * 1024,

    pic_offset: 0x6000_0000,

    i3c_offset: 0xa403_0000,
    i3c_size: 0x1000,

    mci_offset: 0xa800_0000,
    mci_size: 0xa0_0028,

    mbox_offset: 0xa412_0000,
    mbox_size: 0x28,

    soc_offset: 0xa413_0000,
    soc_size: 0x5e0,

    otp_offset: 0xa406_0000,
    otp_size: OTP_FULL_SIZE as u32,

    lc_offset: 0xa404_0000,
    lc_size: 0x8c,
};

// Set to core_clk cycles per ITRNG sample.
const ITRNG_DIVISOR: u32 = 400;
// At least 32 core clocks are required: 1 us is too short at VCK190's ~18 MHz.
const FPGA_WARM_RESET_HOLD_TIME: Duration = Duration::from_micros(10);
const DEFAULT_AXI_PAUSER: u32 = 0x1;
// we split the OTP memory into two parts: the OTP half and a simulated flash half.
const OTP_FULL_SIZE: usize = 16384;
const FLASH_SIZE: usize = 8192;
const OTP_SIZE: usize = 8192;
const _: () = assert!(OTP_SIZE + FLASH_SIZE == OTP_FULL_SIZE);
const _: () = assert!(otp::OTP_CTRL_MMAP_SIZE <= OTP_SIZE);
const _: () = assert!(otp::LIFE_CYCLE_OFFSET + 88 + 8 <= OTP_SIZE);
const AXI_CLK_HZ: u32 = 199_999_000;
const I3C_CLK_HZ: u32 = 12_500_000;

// ITRNG FIFO stores 1024 DW and outputs 4 bits at a time to Caliptra.
const FPGA_ITRNG_FIFO_SIZE: usize = 1024;
const I3C_WRITE_FIFO_SIZE: u16 = 128;

/// Per-FIFO line buffer that prevents mid-line interleaving when Core and MCU
/// UART FIFOs are drained into the same [`crate::output::OutputSink`].
///
/// Lines longer than `MAX_LINE_BUF` flush at the last complete UTF-8 boundary
/// so a multi-byte character is never split across producers (very long lines
/// can still interleave at the cap). An unterminated fragment flushes after
/// `IDLE_FLUSH_TIMEOUT` with no new bytes so callers waiting on prompts without
/// a trailing newline do not hang.
#[derive(Default)]
struct FifoLineBuffer {
    buf: Vec<u8>,
    last_byte_at: Option<Instant>,
}

impl FifoLineBuffer {
    const MAX_LINE_BUF: usize = 512;
    const IDLE_FLUSH_TIMEOUT: Duration = Duration::from_millis(5);

    fn utf8_flush_len(buf: &[u8]) -> usize {
        let mut idx = 0;
        while idx < buf.len() {
            match std::str::from_utf8(&buf[idx..]) {
                Ok(_) => return buf.len(),
                Err(e) => {
                    if let Some(err_len) = e.error_len() {
                        idx += e.valid_up_to() + err_len;
                    } else {
                        return idx + e.valid_up_to();
                    }
                }
            }
        }
        buf.len()
    }

    fn flush_all(&mut self, sink: &crate::output::OutputSink) {
        for b in self.buf.drain(..) {
            sink.push_uart_char(b);
        }
        self.last_byte_at = None;
    }

    fn flush_utf8_prefix(&mut self, sink: &crate::output::OutputSink) {
        let n = Self::utf8_flush_len(&self.buf);
        for b in self.buf.drain(..n) {
            sink.push_uart_char(b);
        }
        if self.buf.is_empty() {
            self.last_byte_at = None;
        }
    }

    fn push(&mut self, other: &mut Self, sink: &crate::output::OutputSink, ch: u8, now: Instant) {
        match ch {
            // Exit markers (0x01, 0xff) and unknown generic-load bytes are
            // forwarded immediately after flushing both pending line tails.
            0x00 | 0x01 | 0xf5..=0xff => {
                self.flush_all(sink);
                other.flush_all(sink);
                sink.push_uart_char(ch);
            }
            _ => {
                self.buf.push(ch);
                self.last_byte_at = Some(now);
                if ch == b'\n' {
                    self.flush_all(sink);
                } else if self.buf.len() >= Self::MAX_LINE_BUF {
                    self.flush_utf8_prefix(sink);
                }
            }
        }
    }

    fn flush_if_idle(&mut self, sink: &crate::output::OutputSink, now: Instant) {
        if !self.buf.is_empty()
            && self
                .last_byte_at
                .is_some_and(|t| now.saturating_duration_since(t) >= Self::IDLE_FLUSH_TIMEOUT)
        {
            self.flush_all(sink);
        }
    }

    fn clear(&mut self) {
        self.buf.clear();
        self.last_byte_at = None;
    }
}

#[cfg(test)]
mod warm_reset_timing_tests {
    use super::{Duration, FifoLineBuffer, Instant, Output, FPGA_WARM_RESET_HOLD_TIME};
    use crate::ExitStatus;

    #[test]
    fn reset_hold_covers_32_core_clocks() {
        const CORE_HZ: u128 = 17_910_431;
        assert!(FPGA_WARM_RESET_HOLD_TIME.as_nanos() * CORE_HZ >= 32 * 1_000_000_000);
    }

    #[test]
    fn line_buffered_fifos_do_not_interleave_mid_line() {
        let mut output = Output::new(std::io::sink());
        let sink = output.sink();
        let mut core_buf = FifoLineBuffer::default();
        let mut mcu_buf = FifoLineBuffer::default();
        let now = Instant::now();

        let core_msg = b"[fwproc] Recv command 0x494d4453\n";
        let mcu_msg = b"[mcu-rom-i3c-svc] Both signatures verified\n";

        // Feed alternating 16-byte chunks, mirroring handle_log()'s MAX_STEPS = 16.
        let mut core_chunks = core_msg.chunks(16);
        let mut mcu_chunks = mcu_msg.chunks(16);
        loop {
            let c = core_chunks.next();
            let m = mcu_chunks.next();
            if c.is_none() && m.is_none() {
                break;
            }
            if let Some(chunk) = c {
                for &b in chunk {
                    core_buf.push(&mut mcu_buf, &sink, b, now);
                }
            }
            if let Some(chunk) = m {
                for &b in chunk {
                    mcu_buf.push(&mut core_buf, &sink, b, now);
                }
            }
        }

        assert_eq!(
            output.take(usize::MAX),
            "[fwproc] Recv command 0x494d4453\n[mcu-rom-i3c-svc] Both signatures verified\n"
        );
    }

    #[test]
    fn unterminated_fragment_flushes_after_idle_timeout() {
        let mut output = Output::new(std::io::sink());
        let mut core_buf = FifoLineBuffer::default();
        let mut mcu_buf = FifoLineBuffer::default();
        let t0 = Instant::now();

        for &b in b"|ready|" {
            core_buf.push(&mut mcu_buf, &output.sink(), b, t0);
        }
        core_buf.flush_if_idle(&output.sink(), t0);
        assert_eq!(output.take(usize::MAX), "");

        core_buf.flush_if_idle(&output.sink(), t0 + FifoLineBuffer::IDLE_FLUSH_TIMEOUT);
        assert_eq!(output.take(usize::MAX), "|ready|");
    }

    #[test]
    fn exit_markers_flush_both_pending_tails() {
        for (marker, expected_status) in [(0xff, ExitStatus::Passed), (0x01, ExitStatus::Failed)] {
            let mut output = Output::new(std::io::sink());
            let sink = output.sink();
            let mut core_buf = FifoLineBuffer::default();
            let mut mcu_buf = FifoLineBuffer::default();
            let now = Instant::now();

            for &b in b"core-tail" {
                core_buf.push(&mut mcu_buf, &sink, b, now);
            }
            for &b in b"mcu-tail" {
                mcu_buf.push(&mut core_buf, &sink, b, now);
            }
            core_buf.push(&mut mcu_buf, &sink, marker, now);

            assert_eq!(output.take(usize::MAX), "core-tailmcu-tail");
            assert_eq!(output.exit_status(), Some(expected_status));
        }
    }

    #[test]
    fn cap_flush_preserves_multibyte_utf8_across_producers() {
        let mut output = Output::new(std::io::sink());
        let sink = output.sink();
        let mut core_buf = FifoLineBuffer::default();
        let mut mcu_buf = FifoLineBuffer::default();
        let now = Instant::now();

        // 511 ASCII bytes + first byte of a 3-byte UTF-8 char ('€' = E2 82 AC)
        // reaches MAX_LINE_BUF = 512 without splitting the UTF-8 sequence.
        let mut core_line = vec![b'a'; FifoLineBuffer::MAX_LINE_BUF - 1];
        core_line.extend_from_slice("€\n".as_bytes());
        for &b in &core_line[..FifoLineBuffer::MAX_LINE_BUF] {
            core_buf.push(&mut mcu_buf, &sink, b, now);
        }
        // Interleave an MCU line while the lead byte 0xE2 is still buffered.
        for &b in b"mcu\n" {
            mcu_buf.push(&mut core_buf, &sink, b, now);
        }
        for &b in &core_line[FifoLineBuffer::MAX_LINE_BUF..] {
            core_buf.push(&mut mcu_buf, &sink, b, now);
        }

        let expected = format!("{}mcu\n€\n", "a".repeat(FifoLineBuffer::MAX_LINE_BUF - 1));
        assert_eq!(output.take(usize::MAX), expected);
        let _ = Duration::from_millis(0);
    }
}

pub struct Wrapper {
    pub ptr: *mut u32,
    axi_lock: RwLock<()>,
}

impl Wrapper {
    pub fn new(ptr: *mut u32) -> Self {
        Self {
            ptr,
            axi_lock: RwLock::new(()),
        }
    }
    pub fn regs(&self) -> &WrapperRegs {
        unsafe { &*(self.ptr as *const WrapperRegs) }
    }
    pub fn fifo_regs(&self) -> &FifoRegs {
        unsafe { &*(self.ptr.offset(0x1000 / 4) as *const FifoRegs) }
    }
    /// Acquires exclusive access to pause background realtime threads during resets.
    pub fn pause_realtime(&self) -> RwLockWriteGuard<'_, ()> {
        self.axi_lock.write().unwrap()
    }
    /// Attempts to acquire shared access for a background realtime thread iteration.
    pub fn try_lock_realtime(&self) -> Option<RwLockReadGuard<'_, ()>> {
        self.axi_lock.try_read().ok()
    }
}
unsafe impl Send for Wrapper {}
unsafe impl Sync for Wrapper {}

#[derive(Clone)]
pub struct Mci {
    pub ptr: *mut u32,
}

impl Mci {
    pub fn regs<'a>(&self) -> caliptra_registers::mci::RegisterBlock<BusMmio<FpgaRealtimeBus<'a>>> {
        unsafe {
            caliptra_registers::mci::RegisterBlock::new_with_mmio(
                EMULATOR_MCI_ADDR as *mut u32,
                BusMmio::new(FpgaRealtimeBus {
                    mmio: self.ptr,
                    phantom: Default::default(),
                }),
            )
        }
    }
}

#[derive(Clone)]
pub struct XI3CWrapper {
    pub controller: Arc<Mutex<xi3c::Controller>>,
    // TODO: remove pub from these once we know all the ways we need to use them.
    // TODO: Possibly use Mutex to protect access as well.
    pub i3c_mmio: *mut u32,
    pub i3c_controller_mmio: *mut u32,
}

// needed to copy pointers
// Safety: the pointers are themselves perfectly thread-safe since they are static, but
// the underlying hardware behavior may not be guaranteed if they are used by multiple threads.
unsafe impl Send for XI3CWrapper {}
unsafe impl Sync for XI3CWrapper {}

impl XI3CWrapper {
    pub unsafe fn i3c_core(
        &self,
    ) -> caliptra_registers::i3ccsr::RegisterBlock<BusMmio<FpgaRealtimeBus<'_>>> {
        caliptra_registers::i3ccsr::RegisterBlock::new_with_mmio(
            EMULATOR_I3C_ADDR as *mut u32,
            BusMmio::new(FpgaRealtimeBus {
                mmio: self.i3c_mmio,
                phantom: Default::default(),
            }),
        )
    }

    pub const unsafe fn regs(&self) -> &xi3c::XI3c {
        &*(self.i3c_controller_mmio as *const xi3c::XI3c)
    }

    pub fn configure(&self) {
        println!("I3C controller initializing");
        // Safety: we are only reading the register
        println!("XI3C HW version = {:x}", unsafe {
            self.regs().version.get()
        });
        const I3C_MODE: u8 = 1;
        self.controller
            .lock()
            .unwrap()
            .set_s_clk(AXI_CLK_HZ, I3C_CLK_HZ, I3C_MODE);
        self.controller.lock().unwrap().cfg_initialize().unwrap();
        println!("I3C controller finished initializing");
    }

    /// Start receiving data (non-blocking).
    pub fn read_start(&self, len: u16) -> Result<(), XI3cError> {
        let target_addr = self.get_primary_addr();
        let cmd = xi3c::Command {
            no_repeated_start: 1,
            pec: 0,
            target_addr,
            ..Default::default()
        };
        self.controller.lock().unwrap().master_recv(&cmd, len)
    }

    /// Finish receiving data (blocking).
    pub fn read_finish(&self, len: u16) -> Result<Vec<u8>, XI3cError> {
        let target_addr = self.get_primary_addr();
        let cmd = xi3c::Command {
            cmd_type: 1,
            no_repeated_start: 1,
            pec: 0,
            target_addr,
            ..Default::default()
        };
        self.controller
            .lock()
            .unwrap()
            .master_recv_finish(None, &cmd, len)
    }

    /// Receive data (blocking).
    pub fn read(&self, len: u16) -> Result<Vec<u8>, XI3cError> {
        let target_addr = self.get_primary_addr();
        let cmd = xi3c::Command {
            no_repeated_start: 1,
            target_addr,
            ..Default::default()
        };
        self.controller
            .lock()
            .unwrap()
            .master_recv_polled(None, &cmd, len)
    }

    pub fn get_primary_addr(&self) -> u8 {
        // Safety: we are only reading the register
        let reg = unsafe {
            self.i3c_core()
                .stdby_ctrl_mode()
                .stby_cr_device_addr()
                .read()
        };
        if reg.dynamic_addr_valid() {
            reg.dynamic_addr() as u8
        } else if reg.static_addr_valid() {
            reg.static_addr() as u8
        } else {
            panic!("I3C target does not have a valid address set");
        }
    }

    fn get_recovery_addr(&self) -> u8 {
        // Safety: we are only reading the register
        let reg = unsafe {
            self.i3c_core()
                .stdby_ctrl_mode()
                .stby_cr_virt_device_addr()
                .read()
        };
        if reg.virt_dynamic_addr_valid() {
            reg.virt_dynamic_addr() as u8
        } else if reg.virt_static_addr_valid() {
            reg.virt_static_addr() as u8
        } else {
            panic!("I3C virtual target does not have a valid address set");
        }
    }

    /// Write data and wait for ACK (blocking).
    pub fn write(&self, payload: &[u8]) -> Result<(), XI3cError> {
        let target_addr = self.get_primary_addr();
        let cmd = xi3c::Command {
            no_repeated_start: 1,
            target_addr,
            ..Default::default()
        };
        self.controller
            .lock()
            .unwrap()
            .master_send_polled(&cmd, payload, payload.len() as u16)
    }

    /// Send data but don't wait for ACK (non-blocking).
    pub fn write_nowait(&self, payload: &[u8]) -> Result<(), XI3cError> {
        let target_addr = self.get_primary_addr();
        let cmd = xi3c::Command {
            no_repeated_start: 1,
            target_addr,
            ..Default::default()
        };
        self.controller
            .lock()
            .unwrap()
            .master_send(&cmd, payload, payload.len() as u16)
    }

    pub fn ibi_ready(&self) -> bool {
        self.controller.lock().unwrap().ibi_ready()
    }

    pub fn ibi_recv(&self, timeout: Option<Duration>) -> Result<Vec<u8>, XI3cError> {
        self.controller
            .lock()
            .unwrap()
            .ibi_recv_polled(timeout.unwrap_or(Duration::from_millis(1))) // 256 bytes only takes ~0.2ms to transmit, so this gives us plenty of time
    }

    /// Available space in CMD_FIFO to write
    pub fn cmd_fifo_level(&self) -> u16 {
        self.controller.lock().unwrap().cmd_fifo_level()
    }

    /// Available space in WR_FIFO to write
    pub fn write_fifo_level(&self) -> u16 {
        self.controller.lock().unwrap().write_fifo_level()
    }

    /// Number of RESP status details are available in RESP_FIFO to read
    pub fn resp_fifo_level(&self) -> u16 {
        self.controller.lock().unwrap().resp_fifo_level()
    }

    /// Number of read data words are available in RD_FIFO to read
    pub fn read_fifo_level(&self) -> u16 {
        self.controller.lock().unwrap().read_fifo_level()
    }

    pub fn write_fifo_empty(&self) -> bool {
        self.write_fifo_level() == I3C_WRITE_FIFO_SIZE
    }
}

/// Byte offset of the lifecycle controller's STATUS register.
const LC_STATUS_OFFSET: usize = 0x4;
/// Byte offset of the lifecycle controller's LC_STATE register.
const LC_STATE_OFFSET: usize = 0x38;

/// Time to stay off the bus after triggering the AXI reset. The interconnect is ready again
/// about 10 us after the trigger.
const AXI_RESET_SETTLE_TIME: Duration = Duration::from_micros(100);

/// Longest wait for the MCU ROM to enable the I3C target after reset. It normally takes less
/// than a second.
const I3C_TARGET_READY_TIMEOUT: Duration = Duration::from_secs(30);

pub struct ModelFpgaSubsystem {
    pub devs: [UioDevice; 2],
    pub wrapper: Arc<Wrapper>,
    pub caliptra_rom_backdoor: *mut u8,
    pub mcu_rom_backdoor: *mut u8,
    otp_mem_backdoor: *mut u8,
    // Reset sensitive MMIO UIO pointers. Accessing these while subsystem is in reset will trigger
    // a kernel panic.
    pub mmio: SensitiveMmio,

    pub realtime_thread: Option<thread::JoinHandle<()>>,
    pub realtime_thread_exit_flag: Arc<AtomicBool>,

    pub fuses: Fuses,
    pub otp_init: Vec<u8>,
    pub output: Output,
    core_log_buf: FifoLineBuffer,
    mcu_log_buf: FifoLineBuffer,
    pub recovery_started: bool,
    pub bmc: Bmc,
    pub from_bmc: mpsc::Receiver<Event>,
    pub to_bmc: mpsc::Sender<Event>,
    pub recovery_fifo_blocks: Vec<Vec<u8>>,
    pub recovery_ctrl_len: usize,
    pub recovery_ctrl_written: bool,
    pub bmc_step_counter: usize,
    pub bmc_ready: bool,
    pub bmc_last_poll: Option<Instant>,
    pub blocks_sent: usize,
    pub enable_mcu_uart_log: bool,
    pub bootfsm_break: bool,
    pub rom_callback: Option<ModelCallback>,
    // Flash storage buffers for the flash controllers
    pub primary_flash: Vec<u8>,
    pub secondary_flash: Vec<u8>,
    // whether or not to attempt flash boot instead of streaming boot
    pub flash_boot: bool,
    // whether or not to use external I3C host instead of soft IP
    pub use_external_i3c_host: bool,
    pub target_provisioning_stage: ProvisioningStage,

    // Saved init params needed for cold_reset re-initialization
    saved_input_wires: [u32; 2],
    saved_cptra_obf_key: [u32; 8],
    saved_csr_hmac_key: [u32; 16],
    saved_raw_unlock_token_hash: [u32; 4],
    saved_rma_or_scrap_ppd: bool,
    saved_debug_intent: bool,
    saved_prod_dbg_unlock_pk_hashes_offset: u32,
    saved_num_prod_dbg_unlock_pk_hashes: u32,
    saved_ocp_lock_en: bool,
    saved_security_state: SecurityState,
    saved_lc_state: Option<LifecycleControllerState>,
    saved_use_strap_secrets: bool,
    // None on images without the selectable ES1 strap.
    saved_itrng1_en: Option<bool>,
}

impl ModelFpgaSubsystem {
    fn set_bootfsm_break(&mut self, val: bool) {
        if val {
            self.wrapper
                .regs()
                .control
                .modify(Control::BootfsmBrkpoint::SET);
        } else {
            self.wrapper
                .regs()
                .control
                .modify(Control::BootfsmBrkpoint::CLEAR);
        }
    }

    fn set_ss_ocp_lock(&mut self, val: bool) {
        if val {
            self.wrapper.regs().control.modify(Control::OcpLockEn::SET);
        } else {
            self.wrapper
                .regs()
                .control
                .modify(Control::OcpLockEn::CLEAR);
        }
    }

    fn set_ss_debug_intent(&mut self, val: bool) {
        if val {
            self.wrapper
                .regs()
                .control
                .modify(Control::SsDebugIntent::SET);
        } else {
            self.wrapper
                .regs()
                .control
                .modify(Control::SsDebugIntent::CLEAR);
        }
    }

    fn set_ss_rma_or_scrap_ppd(&mut self, val: bool) {
        if val {
            self.wrapper
                .regs()
                .control
                .modify(Control::LcAllowRmaOrScrapOnPpd::SET);
        } else {
            self.wrapper
                .regs()
                .control
                .modify(Control::LcAllowRmaOrScrapOnPpd::CLEAR);
        }
    }

    fn set_raw_unlock_token_hash(&mut self, token_hash: &[u32; 4]) {
        for i in 0..token_hash.len() {
            self.wrapper.regs().cptr_ss_raw_unlock_token_hash[i].set(token_hash[i]);
        }
    }

    fn axi_reset(&mut self) {
        self.wrapper.regs().control.modify(Control::AxiReset.val(1));
        // The interconnect drops a bus access that reaches it in the first microseconds of
        // its reset, and the processor core that issued the access then waits forever.
        std::thread::sleep(AXI_RESET_SETTLE_TIME);
    }

    /// Re-programs all FPGA wrapper registers that are cleared by AXI reset and writes the
    /// OTP memory. Leaves the subsystem in reset.
    /// Called from both `new_unbooted()` and `cold_reset()`.
    fn setup_hardware_registers(&mut self) {
        let input_wires = self.saved_input_wires;
        let cptra_obf_key = self.saved_cptra_obf_key;
        let csr_hmac_key = self.saved_csr_hmac_key;
        let raw_unlock_token_hash = self.saved_raw_unlock_token_hash;
        let rma_or_scrap_ppd = self.saved_rma_or_scrap_ppd;
        let debug_intent = self.saved_debug_intent;
        let bootfsm_break = self.bootfsm_break;
        let prod_dbg_offset = self.saved_prod_dbg_unlock_pk_hashes_offset;
        let num_prod_dbg = self.saved_num_prod_dbg_unlock_pk_hashes;
        let ocp_lock_en = self.saved_ocp_lock_en;
        let security_state = self.saved_security_state;
        let lc_state = self.saved_lc_state;

        println!(
            "Setting input wires {:x} {:x}",
            input_wires[0], input_wires[1]
        );
        self.set_generic_input_wires(&input_wires);
        self.set_mci_generic_input_wires(&[0, 0]);

        println!("Set itrng divider");
        self.set_itrng_divider(ITRNG_DIVISOR);

        println!("Set deobf key");
        for i in 0..8 {
            self.wrapper.regs().cptra_obf_key[i].set(cptra_obf_key[i]);
        }
        for i in 0..16 {
            self.wrapper.regs().cptra_csr_hmac_key[i].set(csr_hmac_key[i]);
        }

        // Write UDS seed and field entropy to strap registers so that
        // set_secrets_valid(true) gives DOE deterministic values.
        for (i, &val) in DEFAULT_UDS_SEED.iter().enumerate() {
            self.wrapper.regs().cptra_obf_uds_seed[i].set(val);
        }
        for (i, &val) in DEFAULT_FIELD_ENTROPY.iter().enumerate() {
            self.wrapper.regs().cptra_obf_field_entropy[i].set(val);
        }

        // Use strap UDS and FE for deterministic IDevID on FPGA when requested
        self.set_secrets_valid(self.saved_use_strap_secrets);

        println!("Putting subsystem into reset");
        self.set_subsystem_reset(true);

        if let Some(enable) = self.saved_itrng1_en {
            // Program on every cold boot, including clearing a previous test's dual-source strap.
            self.wrapper
                .regs()
                .entropy_ctrl
                .write(EntropyCtrl::Itrng1En.val(u32::from(enable)));
        }

        self.write_otp_memory(&vec![0u8; OTP_SIZE]);
        self.init_otp_with_lc_override(Some(&security_state), lc_state)
            .expect("Failed to initialize OTP");

        println!("Clearing fifo");
        self.clear_logs();

        self.set_axi_user(DEFAULT_AXI_PAUSER);
        println!("AXI user written {:x}", DEFAULT_AXI_PAUSER);

        self.set_raw_unlock_token_hash(&raw_unlock_token_hash);
        self.set_ss_rma_or_scrap_ppd(rma_or_scrap_ppd);
        self.set_ss_debug_intent(debug_intent);
        self.set_bootfsm_break(bootfsm_break);
        self.wrapper
            .regs()
            .prod_debug_unlock_auth_pk_hash_reg_bank_offset
            .set(prod_dbg_offset);
        self.wrapper
            .regs()
            .num_of_prod_debug_unlock_auth_pk_hashes
            .set(num_prod_dbg);
        self.set_ss_ocp_lock(ocp_lock_en);

        println!("Writing MCU reset vector");
        self.wrapper
            .regs()
            .mcu_reset_vector
            .set(FPGA_MEMORY_MAP.rom_offset);
    }

    pub fn set_subsystem_reset(&mut self, reset: bool) {
        if reset {
            self.mmio.disable();
        }
        self.wrapper.regs().control.modify(
            Control::CptraSsRstB.val((!reset) as u32) + Control::CptraPwrgood.val((!reset) as u32),
        );
        // wait a little bit after resetting or releasing reset
        std::thread::sleep(Duration::from_micros(1));
        if !reset {
            self.mmio.enable();
        }
    }

    /// Check that Core sees the requested iTRNG mode. Images without the
    /// capability bit may still hardwire ES1 on, so the strap readback is the
    /// only reliable indicator.
    ///
    /// `new_unbooted` skips this check when `SubsystemInitParams::hold_in_reset` is set;
    /// the caller then runs it after releasing the reset.
    ///
    /// # Panics
    ///
    /// Panics if the subsystem is in reset, because the check reads a Core register.
    pub fn check_itrng1_mode(&mut self) -> Result<(), String> {
        let actual = self.soc_ifc().cptra_hw_config().read().dual_i_trng_en();
        let expected = self.saved_itrng1_en.unwrap_or(false);
        if actual != expected {
            return Err(format!(
                "CPTRA_HW_CONFIG.dual_iTRNG_en is {} but dual iTRNG was {}requested; \
                 wrong FPGA image for this test",
                u8::from(actual),
                if expected { "" } else { "not " },
            ));
        }
        Ok(())
    }

    pub fn set_cptra_ss_rst_b(&mut self, value: bool) {
        self.wrapper
            .regs()
            .control
            .modify(Control::CptraSsRstB.val(value as u32));
    }

    fn set_secrets_valid(&mut self, value: bool) {
        self.wrapper.regs().control.modify(
            Control::CptraObfUdsSeedVld.val(value as u32)
                + Control::CptraObfFieldEntropyVld.val(value as u32),
        )
    }

    /// Get a reference to the flash controller registers at the specified offset
    pub fn flash_ctrl_regs(&self, is_primary: bool) -> &FlashCtrlRegs {
        let offset = if is_primary { 0x2000 } else { 0x3000 };
        // Safety: These are at fixed, known addresses relative to the wrapper.
        unsafe {
            let wrapper_base = self.wrapper.ptr as *const u8;
            let flash_ctrl_ptr = wrapper_base.add(offset) as *const FlashCtrlRegs;
            &*flash_ctrl_ptr
        }
    }

    /// Implement a pair of simulated flash controllers, backed by data
    /// stored in the host memory.
    pub fn handle_flash(&mut self) {
        self.handle_flash_ctrl(true);
        self.handle_flash_ctrl(false);
    }

    /// Handle operations for a single flash controller
    pub fn handle_flash_ctrl(&mut self, is_primary: bool) {
        // check if we are in reset, in which case we don't need to worry about servicing flash
        if !self.mmio.enabled() {
            return;
        }
        let (page_num, op) = {
            let regs = self.flash_ctrl_regs(is_primary);
            let ctrl = regs.fl_control.extract();
            if !ctrl.is_set(FlashControl::START) {
                return;
            }
            (regs.page_num.get() as usize, ctrl.read(FlashControl::OP))
        };

        let flash = if is_primary {
            &mut self.primary_flash
        } else {
            &mut self.secondary_flash
        };
        let flash_len = flash.len();
        let flash_offset = page_num * FLASH_PAGE_SIZE;

        // Ensure flash buffer is large enough
        let required_size = flash_offset + FLASH_PAGE_SIZE;
        if flash_len < required_size {
            flash.resize(required_size, 0xFF);
        }

        let mut error = 0u32;
        if flash_offset + FLASH_PAGE_SIZE > flash.len() {
            error = 1;
            println!("[flash-ctrl] Flash operation FAILED: Flash offset 0x{:x} + size {} exceeds flash length {}",
                        flash_offset, FLASH_PAGE_SIZE, flash.len());
        } else {
            match op {
                1 => {
                    // Read page: copy from flash buffer to memory at page_addr
                    let mut page_data = [0u8; FLASH_PAGE_SIZE];
                    page_data.copy_from_slice(&flash[flash_offset..flash_offset + FLASH_PAGE_SIZE]);
                    let word_count = FLASH_PAGE_SIZE / 4;
                    let flash_ctrl = self.flash_ctrl_regs(is_primary);
                    for i in 0..word_count {
                        let byte_offset = i * 4;
                        let value = u32::from_le_bytes(
                            page_data[byte_offset..byte_offset + 4].try_into().unwrap(),
                        );
                        flash_ctrl.buffer[i].set(value);
                    }
                }
                2 => {
                    // Write page: copy from memory at page_addr to flash buffer
                    let word_count = FLASH_PAGE_SIZE / 4;

                    let flash_ctrl = self.flash_ctrl_regs(is_primary);
                    let buffer: Vec<u8> = (0..word_count)
                        .into_iter()
                        .flat_map(|i| flash_ctrl.buffer[i].get().to_le_bytes())
                        .collect();

                    // re-borrow to avoid borrow checker conflicts
                    let flash = if is_primary {
                        &mut self.primary_flash
                    } else {
                        &mut self.secondary_flash
                    };
                    flash[flash_offset..flash_offset + FLASH_PAGE_SIZE].copy_from_slice(&buffer);
                }
                3 => {
                    // Erase page: fill with 0xFF
                    flash[flash_offset..flash_offset + FLASH_PAGE_SIZE].fill(0xFF);
                }
                _ => {
                    error = 1; // Treat invalid operation as read error
                    println!("[flash-ctrl] FAILED: Invalid operation code {}", op);
                }
            }
        }

        // Clear START bit and set DONE
        let regs = self.flash_ctrl_regs(is_primary);
        regs.fl_control.modify(FlashControl::START::CLEAR);
        regs.op_status
            .modify(FlashOpStatus::DONE::SET + FlashOpStatus::ERR.val(error));
        regs.fl_interrupt_state.set(2); // event interrupt
    }

    fn clear_logs(&mut self) {
        println!("Clearing Caliptra logs");
        while !self
            .wrapper
            .fifo_regs()
            .log_fifo_status
            .is_set(FifoStatus::Empty)
        {
            self.wrapper.fifo_regs().log_fifo_data.get();
        }

        println!("Clearing MCU logs");
        while !self
            .wrapper
            .fifo_regs()
            .dbg_fifo_status
            .is_set(FifoStatus::Empty)
        {
            self.wrapper.fifo_regs().dbg_fifo_data_pop.get();
        }

        println!("Clearing output and exit status");
        self.core_log_buf.clear();
        self.mcu_log_buf.clear();
        let _ = self.output.sink().flush();
        loop {
            let s = self.output.take(1000);
            if s.is_empty() {
                break;
            }
        }
        self.output.clear_exit_status();
    }

    fn flush_log_buffers(&mut self) {
        let cycle = u64::from(self.wrapper.regs().cycle_count.get());
        let sink = self.output.sink();
        sink.set_now(cycle);
        self.core_log_buf.flush_all(&sink);
        self.mcu_log_buf.flush_all(&sink);
    }

    fn drain_fifo(
        status: &tock_registers::registers::ReadOnly<u32, FifoStatus::Register>,
        data_reg: &tock_registers::registers::ReadOnly<u32, FifoData::Register>,
        max_steps: usize,
        mut on_byte: impl FnMut(u8),
    ) -> bool {
        for _ in 0..max_steps {
            if status.is_set(FifoStatus::Full) {
                panic!("FPGA log FIFO overran");
            }
            if status.is_set(FifoStatus::Empty) {
                return true;
            }
            let data = data_reg.extract();
            if data.is_set(FifoData::CharValid) {
                on_byte(data.read(FifoData::NextChar) as u8);
            }
        }
        status.is_set(FifoStatus::Empty)
    }

    fn handle_log(&mut self) {
        // limit steps so that we don't starve the flash controller and BMC
        const MAX_STEPS: usize = 16;
        let cycle = u64::from(self.wrapper.regs().cycle_count.get());
        let sink = self.output.sink();
        sink.set_now(cycle);
        let fifo = self.wrapper.fifo_regs();

        if !self.enable_mcu_uart_log {
            Self::drain_fifo(&fifo.log_fifo_status, &fifo.log_fifo_data, MAX_STEPS, |b| {
                sink.push_uart_char(b);
            });
            return;
        }

        let now = Instant::now();
        let core_empty =
            Self::drain_fifo(&fifo.log_fifo_status, &fifo.log_fifo_data, MAX_STEPS, |b| {
                self.core_log_buf.push(&mut self.mcu_log_buf, &sink, b, now)
            });
        if core_empty {
            self.core_log_buf.flush_if_idle(&sink, now);
        }

        let mcu_empty = Self::drain_fifo(
            &fifo.dbg_fifo_status,
            &fifo.dbg_fifo_data_pop,
            MAX_STEPS,
            |b| self.mcu_log_buf.push(&mut self.core_log_buf, &sink, b, now),
        );
        if mcu_empty {
            self.mcu_log_buf.flush_if_idle(&sink, now);
        }
    }

    // UIO crate doesn't provide a way to unmap memory.
    fn unmap_mapping(&self, addr: *mut u32, mapping: (usize, usize)) {
        let map_size = self.devs[mapping.0].map_size(mapping.1).unwrap();

        unsafe {
            nix::sys::mman::munmap(addr as *mut libc::c_void, map_size).unwrap();
        }
    }

    /// Push up to one FIFO load of nibbles. Returns false once `nibbles` ends.
    fn fill_itrng_fifo(
        status: &ReadWrite<u32, ItrngFifoStatus::Register>,
        data: &ReadWrite<u32>,
        nibbles: &mut dyn Iterator<Item = u8>,
    ) -> bool {
        // Once TRNG data is requested the FIFO will continously empty. Load at max one FIFO load at a time.
        // FPGA ITRNG FIFO is 1024 DW deep.
        for _ in 0..FPGA_ITRNG_FIFO_SIZE {
            if status.is_set(ItrngFifoStatus::Full) {
                break;
            }
            let mut itrng_dw = 0;
            for i in 0..8 {
                match nibbles.next() {
                    Some(nibble) => itrng_dw += u32::from(nibble) << (4 * i),
                    None => return false,
                }
            }
            data.set(itrng_dw);
        }
        true
    }

    /// Clear stale data from the iTRNG FIFOs. Call before releasing the subsystem
    /// from reset; the ES1 FIFO keeps its contents across subsystem and AXI resets.
    fn flush_itrng_fifos(wrapper: &Wrapper, itrng1: bool) {
        let fifo = wrapper.fifo_regs();
        fifo.itrng_fifo_status.write(ItrngFifoStatus::Reset::SET);
        fifo.itrng_fifo_status.write(ItrngFifoStatus::Reset::CLEAR);
        // The ES1 FIFO only exists on dual-iTRNG lab bitstreams.
        if itrng1 {
            fifo.itrng1_fifo_status.write(ItrngFifoStatus::Reset::SET);
            fifo.itrng1_fifo_status.write(ItrngFifoStatus::Reset::CLEAR);
        }
        // Small delay to allow reset to complete
        thread::sleep(Duration::from_millis(1));
    }

    fn realtime_thread_itrng_fn(
        wrapper: Arc<Wrapper>,
        running: Arc<AtomicBool>,
        itrng_nibbles: Box<dyn Iterator<Item = u8> + Send>,
        mut itrng1_nibbles: Option<Box<dyn Iterator<Item = u8> + Send>>,
    ) {
        // Each stream is retired independently, so withholding one source keeps feeding the other.
        let mut itrng_nibbles = Some(itrng_nibbles);
        while running.load(Ordering::Acquire) {
            if itrng_nibbles.is_none() && itrng1_nibbles.is_none() {
                return;
            }
            if let Some(_guard) = wrapper.try_lock_realtime() {
                let fifo = wrapper.fifo_regs();
                if let Some(es1) = itrng1_nibbles.as_mut() {
                    if !Self::fill_itrng_fifo(
                        &fifo.itrng1_fifo_status,
                        &fifo.itrng1_fifo_data,
                        es1.as_mut(),
                    ) {
                        itrng1_nibbles = None;
                    }
                }
                if let Some(es0) = itrng_nibbles.as_mut() {
                    if !Self::fill_itrng_fifo(
                        &fifo.itrng_fifo_status,
                        &fifo.itrng_fifo_data,
                        es0.as_mut(),
                    ) {
                        itrng_nibbles = None;
                    }
                }
            } else {
                thread::sleep(Duration::from_millis(1));
                continue;
            }
            // At ITRNG_DIVISOR = 400 and ~20 MHz, 8 nibbles/DW drains at ~6250 DW/s,
            // emptying the 1024-DW FIFO in ~164 ms. Refill every 50 ms so entropy_src
            // never stalls waiting for the host thread across handoffs or resets.
            let end_time = Instant::now() + Duration::from_millis(50);
            while running.load(Ordering::Acquire) && Instant::now() < end_time {
                thread::sleep(Duration::from_millis(1));
            }
        }
    }

    pub fn i3c_core(
        &mut self,
    ) -> Option<caliptra_registers::i3ccsr::RegisterBlock<BusMmio<FpgaRealtimeBus<'_>>>> {
        self.mmio.i3c_core()
    }

    pub fn i3c_controller(&self) -> Option<XI3CWrapper> {
        self.mmio.i3c_controller().clone()
    }

    pub fn i3c_target_configured(&mut self) -> bool {
        self.i3c_core()
            .unwrap()
            .i3c_base()
            .hc_control()
            .read()
            .bus_enable()
    }

    /// Steps the model until the MCU ROM has enabled the I3C target.
    ///
    /// Returns `ModelError::ReadyForFirmwareTimeout` if that takes longer than
    /// `I3C_TARGET_READY_TIMEOUT`.
    fn wait_for_i3c_target(&mut self) -> Result<(), ModelError> {
        let deadline = Instant::now() + I3C_TARGET_READY_TIMEOUT;
        while !self.i3c_target_configured() {
            if Instant::now() >= deadline {
                println!(
                    "MCU ROM did not enable the I3C target within {:?}",
                    I3C_TARGET_READY_TIMEOUT
                );
                self.print_boot_state();
                return Err(ModelError::ReadyForFirmwareTimeout {
                    cycles: self.wrapper.regs().cycle_count.get(),
                });
            }
            self.step();
        }
        Ok(())
    }

    /// Prints the reset, boot and error state of the subsystem.
    ///
    /// Reads MCI, OTP and lifecycle controller registers, so the subsystem must be out of
    /// reset. Caliptra's own registers are not read, because Caliptra can still be in reset.
    fn print_boot_state(&mut self) {
        let wrapper = self.wrapper.regs();
        println!(
            "Wrapper: control {:#010x}, status {:#010x}, mci_error {:#x}, mcu_reset_vector {:#010x}",
            wrapper.control.get(),
            wrapper.status.get(),
            wrapper.mci_error.get(),
            wrapper.mcu_reset_vector.get(),
        );
        let Some(mci) = self.mmio.mci() else {
            println!("Subsystem registers are disabled");
            return;
        };
        let mci = mci.regs();
        println!(
            "MCI: hw_flow_status {:#x}, fw_flow_status {:#x}, reset_reason {:#x}, reset_status {:#x}, security_state {:#x}",
            u32::from(mci.hw_flow_status().read()),
            u32::from(mci.fw_flow_status().read()),
            u32::from(mci.reset_reason().read()),
            u32::from(mci.reset_status().read()),
            u32::from(mci.security_state().read()),
        );
        println!(
            "MCI errors: hw_error_fatal {:#x}, agg_error_fatal {:#x}, fw_error_fatal {:#x}, fw_error_non_fatal {:#x}",
            u32::from(mci.hw_error_fatal().read()),
            u32::from(mci.agg_error_fatal().read()),
            u32::from(mci.fw_error_fatal().read()),
            u32::from(mci.fw_error_non_fatal().read()),
        );
        if let Some(otp) = self.mmio.otp() {
            println!("OTP: status {:#x}", u32::from(otp.status().read()));
        }
        if let Some(lc) = self.mmio.lc_mmio() {
            // SAFETY: `lc` maps the lifecycle controller registers, which include these offsets.
            let (status, lc_state) = unsafe {
                (
                    lc.add(LC_STATUS_OFFSET / 4).read_volatile(),
                    lc.add(LC_STATE_OFFSET / 4).read_volatile(),
                )
            };
            println!("Lifecycle controller: status {status:#x}, lc_state {lc_state:#x}");
        }
    }

    pub fn start_recovery_bmc(&mut self) {
        self.recovery_started = true;
    }

    fn bmc_step(&mut self) {
        if !self.recovery_started {
            return;
        }

        self.bmc_step_counter += 1;

        // check if we need to fill the recovey FIFO
        if !self.recovery_fifo_blocks.is_empty() {
            if !self.recovery_ctrl_written {
                let status = self
                    .i3c_core()
                    .unwrap()
                    .sec_fw_recovery_if()
                    .device_status_0()
                    .read()
                    .dev_status();

                if status != DeviceStatus::Status::RecoveryMode.value {
                    if self.bmc_step_counter % 65536 == 0 {
                        println!("Waiting for device status to be 3, currently: {}", status);
                    }
                    return;
                }

                // wait for any other packets to be sent
                if !self.i3c_controller().unwrap().write_fifo_empty() {
                    return;
                }

                let len = ((self.recovery_ctrl_len / 4) as u32).to_le_bytes();
                let mut ctrl = vec![0, 1]; // CMS = 0, reset FIFO
                ctrl.extend_from_slice(&len);

                println!("Writing Indirect fifo ctrl: {:x?}", ctrl);
                self.recovery_block_write_request(RecoveryCommandCode::IndirectFifoCtrl, &ctrl);

                let reported_len = self
                    .i3c_core()
                    .unwrap()
                    .sec_fw_recovery_if()
                    .indirect_fifo_ctrl_1()
                    .read();

                println!("I3C core reported length: {}", reported_len);
                if reported_len as usize != self.recovery_ctrl_len / 4 {
                    println!(
                        "I3C core reported length should have been {}",
                        self.recovery_ctrl_len / 4
                    );

                    self.print_i3c_registers();

                    panic!(
                        "I3C core reported length should have been {}",
                        self.recovery_ctrl_len / 4
                    );
                }
                self.recovery_ctrl_written = true;
            }
            let fifo_status = self
                .i3c_core()
                .unwrap()
                .sec_fw_recovery_if()
                .indirect_fifo_status_0()
                .read();

            // fifo is empty, send a block
            if fifo_status.empty() {
                let chunk = self.recovery_fifo_blocks.pop().unwrap();
                self.blocks_sent += 1;
                self.recovery_block_write_request(RecoveryCommandCode::IndirectFifoData, &chunk);
                return;
            }
        }

        let status = self
            .i3c_core()
            .unwrap()
            .sec_fw_recovery_if()
            .recovery_status()
            .read()
            .dev_rec_status();
        const DEVICE_RECOVERY_STATUS_COMPLETE: u32 = 3;
        if status == DEVICE_RECOVERY_STATUS_COMPLETE {
            println!("Recovery complete; device recovery status: 0x{:x}", status);
            self.recovery_started = false;
            return;
        }

        // The BMC has nothing to do while an image is still being streamed.
        if !self.recovery_fifo_blocks.is_empty() {
            return;
        }

        // Before the first BMC poll, wait for the device to publish its recovery
        // capabilities and enter recovery mode. Fall back to a fixed number of
        // steps if that never happens.
        if !self.bmc_ready {
            const BMC_START_FALLBACK_STEPS: usize = 100_000;
            let i3c_core = self.i3c_core().unwrap();
            let caps = u32::from(i3c_core.sec_fw_recovery_if().prot_cap_2().read());
            let status = i3c_core
                .sec_fw_recovery_if()
                .device_status_0()
                .read()
                .dev_status();
            let ready = ProtCap2::AgentCapabilities::DeviceStatus.any_matching_bits_set(caps)
                && status == DeviceStatus::Status::RecoveryMode.value;
            if !ready && self.bmc_step_counter < BMC_START_FALLBACK_STEPS {
                return;
            }
            self.bmc_ready = true;
        }

        // Don't run the BMC on every step, as each poll is a blocking I3C
        // transfer. Wait 1ms wall clock time.
        const BMC_POLL_INTERVAL: Duration = Duration::from_millis(1);
        if self
            .bmc_last_poll
            .is_some_and(|t| t.elapsed() < BMC_POLL_INTERVAL)
        {
            return;
        }
        self.bmc.step();

        // we need to translate from the BMC events to the I3C controller block reads and writes
        let Ok(event) = self.from_bmc.try_recv() else {
            self.bmc_last_poll = Some(Instant::now());
            return;
        };
        // ignore messages that aren't meant for Caliptra core.
        if !matches!(event.dest, Device::CaliptraCore) {
            self.bmc_last_poll = Some(Instant::now());
            return;
        }
        match event.event {
            EventData::RecoveryBlockReadRequest {
                source_addr,
                target_addr,
                command_code,
            } => {
                // println!("From BMC: Recovery block read request {:?}", command_code);

                if let Some(payload) = self.recovery_block_read_request(command_code) {
                    self.to_bmc
                        .send(Event {
                            src: Device::CaliptraCore,
                            dest: Device::BMC,
                            event: EventData::RecoveryBlockReadResponse {
                                source_addr: target_addr,
                                target_addr: source_addr,
                                command_code,
                                payload,
                            },
                        })
                        .unwrap();
                }
            }
            EventData::RecoveryBlockReadResponse {
                source_addr: _,
                target_addr: _,
                command_code: _,
                payload: _,
            } => todo!(),
            EventData::RecoveryBlockWrite {
                source_addr: _,
                target_addr: _,
                command_code,
                payload,
            } => {
                //println!("Recovery block write request: {:?}", command_code);

                self.recovery_block_write_request(command_code, &payload);
            }
            EventData::RecoveryImageAvailable { image_id: _, image } => {
                // do the indirect fifo thing
                println!("Recovery image available; writing blocks");

                // Store the original image length before padding.
                // The firmware uses this length for DMA transfer and SHA-384 digest,
                // so it must reflect the actual image size, not the padded size.
                self.recovery_ctrl_len = image.len();

                // Recovery images must be padded to a multiple of 256 bytes
                // or the last chunk will not finish.
                let image = if image.len() % 256 == 0 {
                    image
                } else {
                    let mut image = image.clone();
                    image.resize(image.len().next_multiple_of(256), 0);
                    image
                };
                self.recovery_ctrl_written = false;

                self.recovery_fifo_blocks = image.chunks(256).map(|chunk| chunk.to_vec()).collect();
                self.recovery_fifo_blocks.reverse(); // reverse so we can pop from the end
            }
            _ => todo!(),
        }
        self.bmc_last_poll = Some(Instant::now());
    }

    fn command_code_to_u8(command: RecoveryCommandCode) -> u8 {
        match command {
            RecoveryCommandCode::ProtCap => 34,
            RecoveryCommandCode::DeviceId => 35,
            RecoveryCommandCode::DeviceStatus => 36,
            RecoveryCommandCode::DeviceReset => 37,
            RecoveryCommandCode::RecoveryCtrl => 38,
            RecoveryCommandCode::RecoveryStatus => 39,
            RecoveryCommandCode::HwStatus => 40,
            RecoveryCommandCode::IndirectCtrl => 41,
            RecoveryCommandCode::IndirectStatus => 42,
            RecoveryCommandCode::IndirectData => 43,
            RecoveryCommandCode::Vendor => 44,
            RecoveryCommandCode::IndirectFifoCtrl => 45,
            RecoveryCommandCode::IndirectFifoStatus => 46,
            RecoveryCommandCode::IndirectFifoData => 47,
        }
    }

    fn command_code_to_len(command: RecoveryCommandCode) -> (u16, u16) {
        match command {
            RecoveryCommandCode::ProtCap => (15, 15),
            RecoveryCommandCode::DeviceId => (24, 255),
            RecoveryCommandCode::DeviceStatus => (7, 255),
            RecoveryCommandCode::DeviceReset => (3, 3),
            RecoveryCommandCode::RecoveryCtrl => (3, 3),
            RecoveryCommandCode::RecoveryStatus => (2, 2),
            RecoveryCommandCode::HwStatus => (4, 255),
            RecoveryCommandCode::IndirectCtrl => (6, 6),
            RecoveryCommandCode::IndirectStatus => (6, 6),
            RecoveryCommandCode::IndirectData => (1, 252),
            RecoveryCommandCode::Vendor => (1, 255),
            RecoveryCommandCode::IndirectFifoCtrl => (6, 6),
            RecoveryCommandCode::IndirectFifoStatus => (20, 20),
            RecoveryCommandCode::IndirectFifoData => (1, 4095),
        }
    }

    fn print_i3c_registers(&mut self) {
        println!("Dumping registers");
        println!(
            "sec_fw_recovery_if_prot_cap_0: {:08x}",
            self.i3c_core()
                .unwrap()
                .sec_fw_recovery_if()
                .prot_cap_0()
                .read()
                .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_prot_cap_1: {:08x}",
            self.i3c_core()
                .unwrap()
                .sec_fw_recovery_if()
                .prot_cap_1()
                .read()
                .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_prot_cap_2: {:08x}",
            u32::from(
                self.i3c_core()
                    .unwrap()
                    .sec_fw_recovery_if()
                    .prot_cap_2()
                    .read()
            )
            .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_prot_cap_3: {:08x}",
            u32::from(
                self.i3c_core()
                    .unwrap()
                    .sec_fw_recovery_if()
                    .prot_cap_3()
                    .read()
            )
            .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_device_id_0: {:08x}",
            u32::from(
                self.i3c_core()
                    .unwrap()
                    .sec_fw_recovery_if()
                    .device_id_0()
                    .read()
            )
            .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_device_id_1: {:08x}",
            self.i3c_core()
                .unwrap()
                .sec_fw_recovery_if()
                .device_id_1()
                .read()
                .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_device_id_2: {:08x}",
            self.i3c_core()
                .unwrap()
                .sec_fw_recovery_if()
                .device_id_2()
                .read()
                .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_device_id_3: {:08x}",
            self.i3c_core()
                .unwrap()
                .sec_fw_recovery_if()
                .device_id_3()
                .read()
                .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_device_id_4: {:08x}",
            self.i3c_core()
                .unwrap()
                .sec_fw_recovery_if()
                .device_id_4()
                .read()
                .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_device_id_5: {:08x}",
            self.i3c_core()
                .unwrap()
                .sec_fw_recovery_if()
                .device_id_5()
                .read()
                .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_device_id_reserved: {:08x}",
            self.i3c_core()
                .unwrap()
                .sec_fw_recovery_if()
                .device_id_reserved()
                .read()
                .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_device_status_0: {:08x}",
            u32::from(
                self.i3c_core()
                    .unwrap()
                    .sec_fw_recovery_if()
                    .device_status_0()
                    .read()
            )
            .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_device_status_1: {:08x}",
            u32::from(
                self.i3c_core()
                    .unwrap()
                    .sec_fw_recovery_if()
                    .device_status_1()
                    .read()
            )
            .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_device_reset: {:08x}",
            u32::from(
                self.i3c_core()
                    .unwrap()
                    .sec_fw_recovery_if()
                    .device_reset()
                    .read()
            )
            .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_recovery_ctrl: {:08x}",
            u32::from(
                self.i3c_core()
                    .unwrap()
                    .sec_fw_recovery_if()
                    .recovery_ctrl()
                    .read()
            )
            .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_recovery_status: {:08x}",
            u32::from(
                self.i3c_core()
                    .unwrap()
                    .sec_fw_recovery_if()
                    .recovery_status()
                    .read()
            )
            .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_hw_status: {:08x}",
            u32::from(
                self.i3c_core()
                    .unwrap()
                    .sec_fw_recovery_if()
                    .hw_status()
                    .read()
            )
            .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_indirect_fifo_ctrl_0: {:08x}",
            u32::from(
                self.i3c_core()
                    .unwrap()
                    .sec_fw_recovery_if()
                    .indirect_fifo_ctrl_0()
                    .read()
            )
            .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_indirect_fifo_ctrl_1: {:08x}",
            self.i3c_core()
                .unwrap()
                .sec_fw_recovery_if()
                .indirect_fifo_ctrl_1()
                .read()
                .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_indirect_fifo_status_0: {:08x}",
            u32::from(
                self.i3c_core()
                    .unwrap()
                    .sec_fw_recovery_if()
                    .indirect_fifo_status_0()
                    .read()
            )
            .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_indirect_fifo_status_1: {:08x}",
            self.i3c_core()
                .unwrap()
                .sec_fw_recovery_if()
                .indirect_fifo_status_1()
                .read()
                .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_indirect_fifo_status_2: {:08x}",
            self.i3c_core()
                .unwrap()
                .sec_fw_recovery_if()
                .indirect_fifo_status_2()
                .read()
                .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_indirect_fifo_status_3: {:08x}",
            self.i3c_core()
                .unwrap()
                .sec_fw_recovery_if()
                .indirect_fifo_status_3()
                .read()
                .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_indirect_fifo_status_4: {:08x}",
            self.i3c_core()
                .unwrap()
                .sec_fw_recovery_if()
                .indirect_fifo_status_4()
                .read()
                .swap_bytes()
        );
        println!(
            "sec_fw_recovery_if_indirect_fifo_reserved: {:08x}",
            self.i3c_core()
                .unwrap()
                .sec_fw_recovery_if()
                .indirect_fifo_reserved()
                .read()
                .swap_bytes()
        );
    }

    // send a recovery block read request to the I3C target
    fn recovery_block_read_request(&mut self, command: RecoveryCommandCode) -> Option<Vec<u8>> {
        // per the recovery spec, this maps to a private write and private read

        let target_addr = self.i3c_controller().unwrap().get_recovery_addr();

        // First we write the recovery command code for the block we want
        let mut cmd = xi3c::Command {
            no_repeated_start: 0, // we want the next command (read) to be Sr
            pec: 1,
            target_addr,
            ..Default::default()
        };

        let recovery_command_code = Self::command_code_to_u8(command);

        let start = self.cycle_count();
        while !self.i3c_controller().unwrap().write_fifo_empty() {
            if self.cycle_count() - start > 1_000_000 {
                //                panic!("Timeout waiting for I3C write FIFO to be empty");
            }
        }

        if self
            .i3c_controller()
            .unwrap()
            .controller
            .lock()
            .unwrap()
            .master_send_polled(&cmd, &[recovery_command_code], 1)
            .is_err()
        {
            return None;
        }

        // then we send a private read for the minimum length
        let len_range = Self::command_code_to_len(command);
        cmd.pec = 0;

        self.i3c_controller()
            .unwrap()
            .controller
            .lock()
            .unwrap()
            .master_recv(&cmd, len_range.0 + 2)
            .expect("Failed to receive ack from target");

        // read in the length, lsb then msb
        let resp = self
            .i3c_controller()
            .unwrap()
            .controller
            .lock()
            .unwrap()
            .master_recv_finish(
                Some(self.realtime_thread_exit_flag.clone()),
                &cmd,
                len_range.0 + 2,
            )
            .unwrap_or_else(|_| panic!("Expected to read {}+ bytes", len_range.0 + 2));

        if resp.len() < 2 {
            panic!("Expected to read at least 2 bytes from target for recovery block length");
        }
        let len = u16::from_le_bytes([resp[0], resp[1]]);
        if len < len_range.0 || len > len_range.1 {
            self.print_i3c_registers();
            panic!(
                "Reading block {:?} expected to read between {} and {} bytes from target, got {}",
                command, len_range.0, len_range.1, len
            );
        }
        let len = len as usize;
        let left = len - (resp.len() - 2);
        // read the rest of the bytes
        if left > 0 {
            // TODO: if the length is more than the minimum we need to abort and restart with the correct value
            // because the xi3c controller does not support variable reads.
            todo!()
        }
        Some(resp[2..].to_vec())
    }

    // send a recovery block write request to the I3C target
    fn recovery_block_write_request(&mut self, command: RecoveryCommandCode, payload: &[u8]) {
        // per the recovery spec, this maps to a private write

        let target_addr = self.i3c_controller().unwrap().get_recovery_addr();
        let cmd = xi3c::Command {
            no_repeated_start: 1,
            pec: 1,
            target_addr,
            ..Default::default()
        };

        let recovery_command_code = Self::command_code_to_u8(command);

        let mut data = vec![recovery_command_code];
        data.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        data.extend_from_slice(payload);

        let start = self.cycle_count();
        while !self.i3c_controller().unwrap().write_fifo_empty() {
            if self.cycle_count() - start > 1_000_000 {
                //                panic!("Timeout waiting for I3C write FIFO to be empty");
            }
        }

        assert!(
            self.i3c_controller()
                .unwrap()
                .controller
                .lock()
                .unwrap()
                .master_send_polled(&cmd, &data, data.len() as u16)
                .is_ok(),
            "Failed to ack write message sent to target"
        );
    }

    pub fn init_otp(&self, security_state: Option<&SecurityState>) -> Result<(), Box<dyn Error>> {
        self.init_otp_with_lc_override(security_state, None)
    }

    pub fn init_otp_with_lc_override(
        &self,
        security_state: Option<&SecurityState>,
        lc_state_override: Option<LifecycleControllerState>,
    ) -> Result<(), Box<dyn Error>> {
        let mut otp_data = self.read_otp_memory();
        if !self.otp_init.is_empty() {
            // write the initial contents of the OTP memory
            println!("Initializing OTP with initialized data");
            if self.otp_init.len() > otp_data.len() {
                Err(format!(
                    "OTP initialization data is larger than OTP memory {} > {}",
                    self.otp_init.len(),
                    otp_data.len(),
                ))?;
            }
            otp_data[..self.otp_init.len()].copy_from_slice(&self.otp_init);
        }

        // Determine the LC state: explicit override takes priority.
        let lc_state = if let Some(lc) = lc_state_override {
            Some(lc)
        } else if let Some(security_state) = security_state {
            Some(match security_state.device_lifecycle() {
                DeviceLifecycle::Unprovisioned => LifecycleControllerState::TestUnlocked0,
                DeviceLifecycle::Manufacturing => LifecycleControllerState::Dev,
                DeviceLifecycle::Reserved2 => LifecycleControllerState::Raw,
                DeviceLifecycle::Production => LifecycleControllerState::Prod,
            })
        } else {
            None
        };

        if let Some(lc_state) = lc_state {
            println!("Provisioning lifecycle partition (State: {}).", lc_state);
            let mem = lc_generate_memory(lc_state, 1)?;
            let offset = otp::LIFE_CYCLE_OFFSET;
            otp_data[offset..offset + mem.len()].copy_from_slice(&mem);
        }

        // Provision OTP based on target_provisioning_stage
        let stage = self.target_provisioning_stage;

        if stage > ProvisioningStage::Raw {
            println!("Provisioning SECRET_LC_TRANSITION partition.");
            let tokens = &DEFAULT_LIFECYCLE_RAW_TOKENS;
            let mem = otp_generate_lifecycle_tokens_mem(tokens)?;
            let offset = otp::SECRET_LC_TRANSITION_PARTITION_OFFSET;
            otp_data[offset..offset + mem.len()].copy_from_slice(&mem);

            // Provision default SW_TEST_UNLOCK partition (manuf debug unlock token).
            println!("Provisioning SW_TEST_UNLOCK partition.");
            let mem =
                otp_generate_manuf_debug_unlock_token_mem(&DEFAULT_MANUF_DEBUG_UNLOCK_RAW_TOKEN)?;
            let offset = otp::SW_TEST_UNLOCK_PARTITION_OFFSET;
            otp_data[offset..offset + mem.len()].copy_from_slice(&mem);
        }

        if stage > ProvisioningStage::TestUnlocked {
            // Provision default SW_MANUF partition.
            // TODO(timothytrippel): enable provisioning prod debug unlock public key hashes for public
            // keys passed in `prod_dbg_unlock_keypairs` field in InitParams.
            println!("Provisioning SW_MANUF partition.");
            let mem = otp_generate_sw_manuf_partition_mem(&OtpSwManufPartition {
                anti_rollback_disable: u32::from(self.fuses.anti_rollback_disable),
                idevid_cert_attr: self
                    .fuses
                    .idevid_cert_attr
                    .iter()
                    .flat_map(|f| f.to_le_bytes())
                    .collect::<Vec<_>>()
                    .try_into()
                    .unwrap(),
                hsm_id: u128::from_le_bytes(
                    self.fuses
                        .idevid_manuf_hsm_id
                        .iter()
                        .flat_map(|f| f.to_le_bytes())
                        .collect::<Vec<_>>()
                        .try_into()
                        .unwrap(),
                ),
                stepping_id: self.fuses.soc_stepping_id as u32,
                ..Default::default()
            })?;
            let offset = otp::SW_MANUF_PARTITION_OFFSET;
            otp_data[offset..offset + mem.len()].copy_from_slice(&mem);

            // Provision UDS seed in FPGA test vendor non-secret fuse slots.
            // The MCU ROM `core_test` path copies these slots into Caliptra's fuse
            // registers.
            println!("Provisioning UDS seed in FPGA test fuse slots.");
            let uds_seed_bytes: Vec<u8> = self
                .fuses
                .uds_seed
                .iter()
                .flat_map(|&word| word.to_le_bytes())
                .collect();
            println!("Setting UDS seed to {:x?}", HexSlice(&uds_seed_bytes));
            let (uds_lo, uds_hi) = uds_seed_bytes.split_at(32);
            otp_data[otp::FPGA_TEST_UDS_SEED_LO_OFFSET
                ..otp::FPGA_TEST_UDS_SEED_LO_OFFSET + uds_lo.len()]
                .copy_from_slice(uds_lo);
            otp_data[otp::FPGA_TEST_UDS_SEED_HI_OFFSET
                ..otp::FPGA_TEST_UDS_SEED_HI_OFFSET + uds_hi.len()]
                .copy_from_slice(uds_hi);

            // Provision field entropy in FPGA test vendor non-secret fuse slot.
            println!("Provisioning field entropy in FPGA test fuse slot.");
            let field_entropy_bytes: Vec<u8> = self
                .fuses
                .field_entropy
                .iter()
                .flat_map(|&word| word.to_le_bytes())
                .collect();
            println!(
                "Setting field entropy to {:x?}",
                HexSlice(&field_entropy_bytes)
            );
            otp_data[otp::FPGA_TEST_FIELD_ENTROPY_OFFSET
                ..otp::FPGA_TEST_FIELD_ENTROPY_OFFSET + field_entropy_bytes.len()]
                .copy_from_slice(&field_entropy_bytes);

            // On 2.2, Caliptra takes UDS and field entropy from the fuse controller's
            // secret partitions and ignores fuse register writes from the MCU ROM, so
            // also provision the secret partitions through the OTP backdoor.
            println!("Provisioning SECRET_MANUF partition.");
            let mem = otp_generate_secret_partition_mem(&uds_seed_bytes, SECRET_MANUF_KEY_IDX)?;
            assert_eq!(mem.len(), otp::SECRET_MANUF_PARTITION_SIZE);
            let offset = otp::SECRET_MANUF_PARTITION_OFFSET;
            otp_data[offset..offset + mem.len()].copy_from_slice(&mem);

            // An all-zero field entropy chunk leaves its partition unwritten (blank on
            // a fresh OTP image; otp_init contents are kept), so tests can program it
            // at runtime with FE_PROG.
            println!("Provisioning SECRET_PROD partitions.");
            for (i, (chunk, offset)) in field_entropy_bytes
                .chunks_exact(8)
                .zip([
                    otp::SECRET_PROD_PARTITION_0_OFFSET,
                    otp::SECRET_PROD_PARTITION_1_OFFSET,
                    otp::SECRET_PROD_PARTITION_2_OFFSET,
                    otp::SECRET_PROD_PARTITION_3_OFFSET,
                ])
                .enumerate()
                .filter(|(_, (chunk, _))| chunk.iter().any(|&b| b != 0))
            {
                let mem = otp_generate_secret_partition_mem(chunk, SECRET_PROD_KEY_IDX + i)?;
                assert_eq!(mem.len(), otp::SECRET_PROD_PARTITION_0_SIZE);
                otp_data[offset..offset + mem.len()].copy_from_slice(&mem);
            }

            let vendor_pk_hash = self.fuses.vendor_pk_hash.as_bytes();
            println!(
                "Setting vendor public key hash to {:x?}",
                HexSlice(vendor_pk_hash)
            );
            otp_data[otp::CPTRA_CORE_VENDOR_PK_HASH_0_OFFSET
                ..otp::CPTRA_CORE_VENDOR_PK_HASH_0_OFFSET + vendor_pk_hash.len()]
                .copy_from_slice(vendor_pk_hash);

            let vendor_pqc_type =
                FwVerificationPqcKeyType::from_u8(self.fuses.fuse_pqc_key_type as u8)
                    .unwrap_or(FwVerificationPqcKeyType::MLDSA);
            println!(
                "Setting vendor public key pqc type to {:x?}",
                vendor_pqc_type
            );
            let encoded_pqc = otp_generate_linear_majority_vote(2, 3, vendor_pqc_type as u32)?;
            otp_data
                [otp::CPTRA_CORE_PQC_KEY_TYPE_0_OFFSET..otp::CPTRA_CORE_PQC_KEY_TYPE_0_OFFSET + 4]
                .copy_from_slice(&encoded_pqc.to_le_bytes());

            // Owner public key hash (48 bytes) lives in VENDOR_HASHES_PROD partition
            let owner_pk_hash = self.fuses.owner_pk_hash.as_bytes();
            println!(
                "Setting owner public key hash to {:x?}",
                HexSlice(owner_pk_hash)
            );
            otp_data[otp::CPTRA_SS_OWNER_PK_HASH_OFFSET
                ..otp::CPTRA_SS_OWNER_PK_HASH_OFFSET + owner_pk_hash.len()]
                .copy_from_slice(owner_pk_hash);

            // Owner revocation fields (ECC, LMS, MLDSA) in VENDOR_REVOCATIONS_PROD partition
            // Note: ECC revocation in API is a 4-bit value; store in low bits of u32 here.
            let vendor_ecc_revocation: u32 = (u32::from(self.fuses.fuse_ecc_revocation)) & 0xF;
            let vendor_lms_revocation: u32 = self.fuses.fuse_lms_revocation;
            let vendor_mldsa_revocation: u32 = self.fuses.fuse_mldsa_revocation;
            println!(
                "Setting owner revocations ecc={:#x} lms={:#x} mldsa={:#x}",
                vendor_ecc_revocation, vendor_lms_revocation, vendor_mldsa_revocation
            );
            let encoded_ecc = otp_generate_linear_majority_vote(4, 3, vendor_ecc_revocation)?;
            otp_data[otp::CPTRA_CORE_ECC_REVOCATION_0_OFFSET
                ..otp::CPTRA_CORE_ECC_REVOCATION_0_OFFSET + 4]
                .copy_from_slice(&encoded_ecc.to_le_bytes());
            let encoded_lms = otp_generate_linear_majority_vote(16, 2, vendor_lms_revocation)?;
            otp_data[otp::CPTRA_CORE_LMS_REVOCATION_0_OFFSET
                ..otp::CPTRA_CORE_LMS_REVOCATION_0_OFFSET + 4]
                .copy_from_slice(&encoded_lms.to_le_bytes());
            let encoded_mldsa = otp_generate_linear_majority_vote(4, 3, vendor_mldsa_revocation)?;
            otp_data[otp::CPTRA_CORE_MLDSA_REVOCATION_0_OFFSET
                ..otp::CPTRA_CORE_MLDSA_REVOCATION_0_OFFSET + 4]
                .copy_from_slice(&encoded_mldsa.to_le_bytes());

            // Firmware/runtime SVN (16 bytes -> 4 words)
            let fw_svn = self.fuses.fw_svn.as_bytes();
            println!("Setting runtime FW SVN to {:x?}", HexSlice(fw_svn));
            otp_data[otp::CPTRA_CORE_RUNTIME_SVN_OFFSET
                ..otp::CPTRA_CORE_RUNTIME_SVN_OFFSET + fw_svn.len()]
                .copy_from_slice(fw_svn);

            // MCU ROM converts the OTP counters to the numeric SoC/MCU/owner floors.
            let [soc_svn, mcu_svn, owner_svn, _] = self.fuses.soc_manifest_svn;
            seed_manifest_svn_floors(&mut otp_data, soc_svn, mcu_svn, owner_svn)?;

            println!("Provisioning CPTRA_SS_LOCK_HEK_PROD_0 partition.");
            let hek_seed_bytes = self.fuses.hek_seed.as_bytes();
            let offset = otp::CPTRA_SS_LOCK_HEK_PROD_0_OFFSET;
            otp_data[offset..offset + hek_seed_bytes.len()].copy_from_slice(hek_seed_bytes);

            // Max SOC Manifest SVN (1 byte used)
            println!(
                "Burning fuse for SOC MAX SVN {}",
                self.fuses.soc_manifest_max_svn
            );
            otp_data[otp::CPTRA_CORE_SOC_MANIFEST_MAX_SVN_OFFSET] = self.fuses.soc_manifest_max_svn;
        }

        self.write_otp_memory(&otp_data);

        Ok(())
    }

    // The FPGA OTP backdoor only supports 32-bit MMIO accesses. Volatile word operations prevent
    // LLVM from replacing these loops with byte or vectorized memory accesses.
    fn read_otp_memory(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(OTP_SIZE);
        let otp_words = self.otp_mem_backdoor.cast::<u32>();
        for index in 0..OTP_SIZE / core::mem::size_of::<u32>() {
            let word = unsafe { otp_words.add(index).read_volatile() };
            data.extend_from_slice(&word.to_ne_bytes());
        }
        data
    }

    fn write_otp_memory(&self, data: &[u8]) {
        assert_eq!(data.len(), OTP_SIZE);
        let otp_words = self.otp_mem_backdoor.cast::<u32>();
        for (index, chunk) in data.chunks_exact(core::mem::size_of::<u32>()).enumerate() {
            let word = u32::from_ne_bytes(chunk.try_into().unwrap());
            unsafe { otp_words.add(index).write_volatile(word) };
        }
    }

    /// Override the lifecycle controller state that will be provisioned into
    /// OTP on the next `cold_reset()`. Useful for tests that perform JTAG
    /// lifecycle transitions and need the new state to survive a cold reset.
    pub fn set_saved_lc_state(&mut self, lc_state: Option<LifecycleControllerState>) {
        self.saved_lc_state = lc_state;
    }

    /// Replace the OTP initialization bytes used on the next `cold_reset()`.
    /// `setup_hardware_registers()` zeros the OTP slice and then re-provisions
    /// it from `otp_init` (when non-empty) plus the saved init params, so
    /// callers can use this to seed OTP contents that should survive a cold
    /// reset (e.g., to simulate persistent OTP state across boots in tests).
    pub fn set_otp_init(&mut self, otp_init: Vec<u8>) {
        self.otp_init = otp_init;
    }

    pub fn print_otp_memory(&self) {
        let otp = self.read_otp_memory();
        for (i, oi) in otp.into_iter().enumerate() {
            if oi != 0 {
                println!("OTP mem: {:03x}: {:02x}", i, oi);
            }
        }
    }

    pub fn mci_flow_status(&mut self) -> u32 {
        self.mmio.mci().unwrap().regs().fw_flow_status().read()
    }

    pub fn mci_boot_checkpoint(&mut self) -> u16 {
        (self.mci_flow_status() & 0x0000_ffff) as u16
    }

    pub fn mci_boot_milestones(&mut self) -> McuBootMilestones {
        McuBootMilestones::from((self.mci_flow_status() >> 16) as u16)
    }

    fn caliptra_axi_bus(&mut self) -> Option<FpgaRealtimeBus<'_>> {
        self.mmio.caliptra_axi_bus()
    }

    fn set_generic_input_wires(&mut self, value: &[u32; 2]) {
        for (i, wire) in value.iter().copied().enumerate() {
            self.wrapper.regs().generic_input_wires[i].set(wire);
        }
    }

    fn set_mci_generic_input_wires(&mut self, value: &[u32; 2]) {
        for (i, wire) in value.iter().copied().enumerate() {
            self.wrapper.regs().mci_generic_input_wires[i].set(wire);
        }
    }

    fn set_itrng_divider(&mut self, divider: u32) {
        self.wrapper.regs().itrng_divisor.set(divider - 1);
    }

    fn cycle_count(&mut self) -> u64 {
        self.wrapper.regs().cycle_count.get() as u64
    }

    pub fn jtag_tap_connect(
        &mut self,
        params: &JtagParams,
        tap: JtagTap,
    ) -> Result<Box<OpenOcdJtagTap>> {
        Ok(OpenOcdJtagTap::new(params, tap)?)
    }

    fn otp_status(&mut self) -> u32 {
        u32::from(self.mmio.otp().unwrap().status().read())
    }
}

impl HwModel for ModelFpgaSubsystem {
    type TBus<'a> = FpgaRealtimeBus<'a>;

    fn trng_mode(&self) -> TrngMode {
        TrngMode::Internal
    }

    fn apb_bus(&mut self) -> Self::TBus<'_> {
        FpgaRealtimeBus {
            mmio: self.mmio.caliptra_mmio().unwrap(),
            phantom: Default::default(),
        }
    }

    fn mci(&mut self) -> caliptra_registers::mci::RegisterBlock<Self::TMmio<'_>> {
        self.mmio.mci().unwrap().regs()
    }

    fn step(&mut self) {
        self.handle_log();
        self.handle_flash();
        self.bmc_step();
    }

    fn new_unbooted(params: InitParams) -> Result<Self, Box<dyn Error>>
    where
        Self: Sized,
    {
        if let Some(TrngMode::External) = params.trng_mode {
            return Err("External TRNG mode is not supported in ModelFpgaSubsystem".into());
        }
        let mcu_rom =
            match params.ss_init_params.mcu_rom {
                Some(mcu_rom) => mcu_rom,
                None => &std::fs::read(std::env::var("CPTRA_MCU_ROM").expect(
                    "set the ENV VAR CPTRA_MCU_ROM to the absolute path of caliptra-mcu rom",
                ))
                .expect("couldn't read CPTRA_MCU_ROM"),
            };

        let output = Output::new(params.log_writer);
        let dev0 = UioDevice::blocking_new(0)?;
        let dev1 = UioDevice::blocking_new(1)?;
        let devs = [dev0, dev1];

        let wrapper_dev = &devs[FPGA_WRAPPER_MAPPING.0];
        let wrapper_map = FPGA_WRAPPER_MAPPING.1;
        let wrapper = Arc::new(Wrapper::new(
            wrapper_dev
                .map_mapping(wrapper_map)
                .map_err(fmt_uio_error)? as *mut u32,
        ));
        let enable_itrng1 = params.itrng1_nibbles.is_some();
        let supports_itrng1 = wrapper.regs().status.is_set(Status::DualItrngCapable);
        if enable_itrng1 && !supports_itrng1 {
            // Reject before touching the subsystem or any lab-only offsets.
            let map_size = wrapper_dev.map_size(wrapper_map).map_err(fmt_uio_error)?;
            unsafe { nix::sys::mman::munmap(wrapper.ptr.cast(), map_size)? };
            return Err(
                "itrng1_nibbles requires a dual-iTRNG FPGA image with a selectable ES1 strap"
                    .into(),
            );
        }
        let caliptra_rom_backdoor = devs[CALIPTRA_ROM_MAPPING.0]
            .map_mapping(CALIPTRA_ROM_MAPPING.1)
            .map_err(fmt_uio_error)? as *mut u8;
        let caliptra_rom_size = devs[CALIPTRA_ROM_MAPPING.0]
            .map_size(CALIPTRA_ROM_MAPPING.1)
            .map_err(fmt_uio_error)?;
        let otp_mem_backdoor = devs[OTP_RAM_MAPPING.0]
            .map_mapping(OTP_RAM_MAPPING.1)
            .map_err(fmt_uio_error)? as *mut u8;
        let mcu_rom_backdoor = devs[MCU_ROM_MAPPING.0]
            .map_mapping(MCU_ROM_MAPPING.1)
            .map_err(fmt_uio_error)? as *mut u8;
        let mcu_rom_size = devs[MCU_ROM_MAPPING.0]
            .map_size(MCU_ROM_MAPPING.1)
            .map_err(fmt_uio_error)?;
        let mci_ptr = devs[MCI_MAPPING.0]
            .map_mapping(MCI_MAPPING.1)
            .map_err(fmt_uio_error)? as *mut u32;
        let caliptra_mmio = devs[CALIPTRA_MAPPING.0]
            .map_mapping(CALIPTRA_MAPPING.1)
            .map_err(fmt_uio_error)? as *mut u32;
        let i3c_mmio = devs[I3C_TARGET_MAPPING.0]
            .map_mapping(I3C_TARGET_MAPPING.1)
            .map_err(fmt_uio_error)? as *mut u32;
        let i3c_controller_mmio = devs[I3C_CONTROLLER_MAPPING.0]
            .map_mapping(I3C_CONTROLLER_MAPPING.1)
            .map_err(fmt_uio_error)? as *mut u32;
        let lc_mmio = devs[LC_MAPPING.0]
            .map_mapping(LC_MAPPING.1)
            .map_err(fmt_uio_error)? as *mut u32;
        let otp_mmio = devs[OTP_MAPPING.0]
            .map_mapping(OTP_MAPPING.1)
            .map_err(fmt_uio_error)? as *mut u32;

        let realtime_thread_exit_flag = Arc::new(AtomicBool::new(true));
        let realtime_thread_exit_flag2 = realtime_thread_exit_flag.clone();
        let realtime_wrapper = wrapper.clone();

        let xi3c_config = xi3c::Config {
            device_id: 0,
            base_address: i3c_controller_mmio,
            input_clock_hz: AXI_CLK_HZ,
            rw_fifo_depth: 16,
            wr_threshold: 12 * 4, // in bytes
            device_count: 1,
            ibi_capable: true,
            hj_capable: false,
            entdaa_enable: true,
            known_static_addrs: vec![0x3a, 0x3b],
        };
        let i3c_controller = xi3c::Controller::new(xi3c_config);

        let (caliptra_cpu_event_sender, from_bmc) = mpsc::channel();
        let (to_bmc, caliptra_cpu_event_recv) = mpsc::channel();

        // these aren't used
        let (mcu_cpu_event_sender, mcu_cpu_event_recv) = mpsc::channel();

        // This is a fake BMC that runs the recovery flow as a series of events for recovery block reads and writes.
        let bmc = Bmc::new(
            caliptra_cpu_event_sender,
            caliptra_cpu_event_recv,
            mcu_cpu_event_sender,
            mcu_cpu_event_recv,
        );

        let saved_input_wires = [(!params.uds_fuse_row_granularity_64 as u32) << 0, 0];

        let mut m = Self {
            devs,
            wrapper,
            caliptra_rom_backdoor,
            mcu_rom_backdoor,
            otp_mem_backdoor,
            mmio: SensitiveMmio::new(SensitiveMmioArgs {
                caliptra_mmio,
                mci: Mci { ptr: mci_ptr },
                i3c_mmio,
                i3c_controller_mmio,
                i3c_controller: XI3CWrapper {
                    controller: Arc::new(Mutex::new(i3c_controller)),
                    i3c_mmio,
                    i3c_controller_mmio,
                },
                lc_mmio,
                otp_mmio,
            }),

            otp_init: vec![],
            fuses: params.fuses,
            realtime_thread: None,
            realtime_thread_exit_flag,

            output,
            core_log_buf: FifoLineBuffer::default(),
            mcu_log_buf: FifoLineBuffer::default(),
            recovery_started: false,
            bmc,
            from_bmc,
            to_bmc,
            recovery_fifo_blocks: vec![],
            bmc_step_counter: 0,
            bmc_ready: false,
            bmc_last_poll: None,
            blocks_sent: 0,
            recovery_ctrl_written: false,
            recovery_ctrl_len: 0,
            enable_mcu_uart_log: params.ss_init_params.enable_mcu_uart_log,
            bootfsm_break: params.bootfsm_break,
            rom_callback: params.rom_callback,
            primary_flash: params
                .ss_init_params
                .primary_flash_initial_contents
                .map(|c| {
                    let mut flash = c.to_vec();
                    if flash.len() < FLASH_PAGE_SIZE {
                        flash.resize(FLASH_PAGE_SIZE, 0xFF);
                    }
                    flash
                })
                .unwrap_or_else(|| vec![0xFF; FLASH_PAGE_SIZE]),
            secondary_flash: vec![0xFF; FLASH_PAGE_SIZE],
            flash_boot: params
                .ss_init_params
                .primary_flash_initial_contents
                .is_some(),
            use_external_i3c_host: params.ss_init_params.use_external_i3c_host,
            target_provisioning_stage: params.ss_init_params.target_provisioning_stage,

            saved_input_wires,
            saved_cptra_obf_key: params.cptra_obf_key,
            saved_csr_hmac_key: params.csr_hmac_key,
            saved_raw_unlock_token_hash: params.ss_init_params.raw_unlock_token_hash,
            saved_rma_or_scrap_ppd: params.ss_init_params.rma_or_scrap_ppd,
            saved_debug_intent: params.debug_intent,
            saved_prod_dbg_unlock_pk_hashes_offset: params
                .ss_init_params
                .prod_dbg_unlock_pk_hashes_offset,
            saved_num_prod_dbg_unlock_pk_hashes: params
                .ss_init_params
                .num_prod_dbg_unlock_pk_hashes,
            saved_ocp_lock_en: params.ocp_lock_en,
            saved_security_state: params.security_state,
            saved_lc_state: params.ss_init_params.lc_state,
            saved_use_strap_secrets: params.ss_init_params.use_strap_secrets,
            saved_itrng1_en: supports_itrng1.then_some(enable_itrng1),
        };

        if m.flash_boot && m.use_external_i3c_host {
            panic!(
                "Warning: `use_external_i3c_host` does not make sense when flash boot is enabled (`primary_flash_initial_contents` is some). Try the --flash-boot=false flag."
            );
        }

        println!("AXI reset");
        m.axi_reset();

        // Copy the ROM data (only needed on first init; survives AXI reset)

        println!("Writing Caliptra ROM");
        let mut caliptra_rom_data = vec![0; caliptra_rom_size];
        caliptra_rom_data[..params.rom.len()].clone_from_slice(params.rom);

        let caliptra_rom_slice =
            unsafe { core::slice::from_raw_parts_mut(m.caliptra_rom_backdoor, caliptra_rom_size) };
        caliptra_rom_slice.copy_from_slice(&caliptra_rom_data);

        println!("Writing MCU ROM");
        let mut mcu_rom_data = vec![0; mcu_rom_size];
        mcu_rom_data[..mcu_rom.len()].clone_from_slice(mcu_rom);

        let mcu_rom_slice =
            unsafe { core::slice::from_raw_parts_mut(m.mcu_rom_backdoor, mcu_rom_size) };
        mcu_rom_slice.copy_from_slice(&mcu_rom_data);

        println!("new_unbooted");

        // Flush before reset release so Core never sees a previous test's entropy.
        Self::flush_itrng_fifos(&m.wrapper, enable_itrng1);

        // Set up all hardware registers (input wires, keys, OTP, reset vector, etc.)
        m.setup_hardware_registers();
        let hold_in_reset = params.ss_init_params.hold_in_reset;
        if !hold_in_reset {
            println!("Taking subsystem out of reset");
            m.set_subsystem_reset(false);
        }

        // Start realtime thread after AXI reset and initial hardware register setup so the
        // wrapper is not accessed concurrently while reset is happening.
        m.realtime_thread = Some(std::thread::spawn(move || {
            Self::realtime_thread_itrng_fn(
                realtime_wrapper,
                realtime_thread_exit_flag2,
                params.itrng_nibbles,
                params.itrng1_nibbles,
            )
        }));

        // Core's registers cannot be read while the subsystem is in reset.
        if !hold_in_reset {
            m.check_itrng1_mode()?;
        }

        Ok(m)
    }

    fn type_name(&self) -> &'static str {
        "ModelFpgaSubsystem"
    }

    // Fuses are actually written by MCU ROM, but we need to initialize the OTP
    // with the values so that they are forwarded to Caliptra. All OTP
    // initialization code should go in `init_otp()`. This function is required
    // for the HwModel trait, but is only relevant for Caliptra Core specific
    // HwModels.
    fn init_fuses(&mut self) {
        println!("Skip init_fuses(). Caliptra Core fuses are initialized by MCU ROM.");
    }

    fn boot(&mut self, boot_params: BootParams) -> Result<(), Box<dyn Error>>
    where
        Self: Sized,
    {
        // Set soc_ifc settings before MCU ROM sets fuses
        if boot_params.initial_dbg_manuf_service_reg != 0 {
            self.soc_ifc()
                .cptra_dbg_manuf_service_reg()
                .write(|_| boot_params.initial_dbg_manuf_service_reg);
        }

        if let Some(reg) = boot_params.initial_ss_strap_generic_2 {
            self.soc_ifc().ss_strap_generic().at(2).write(|_| reg);
        }
        self.write_initial_entropy_config(&boot_params)?;

        if let Some(reg) = boot_params.initial_ss_strap_generic_3 {
            self.soc_ifc().ss_strap_generic().at(3).write(|_| reg);
        }
        if let Some(reg) = boot_params.initial_ss_fw_feature_cfg {
            self.soc_ifc().ss_fw_feature_cfg().write(|_| reg);
            if u32::from(self.soc_ifc().ss_fw_feature_cfg().read()) != u32::from(reg) {
                return Err("SS_FW_FEATURE_CFG boot override was not applied".into());
            }
        }

        let gpio = &self.wrapper.regs().mci_generic_input_wires[1];
        let current = gpio.extract().get();
        // Notify MCU ROM it can start loading the fuse registers
        let val = current | 1 << 30;
        // Notify MCU ROM whether or not we are going to flash boot
        let val = if self.flash_boot {
            val | 1 << 29
        } else {
            val & !(1 << 29)
        };
        // Set encrypted boot wire on mci_generic_input_wires[1] bit 28.
        // MCU ROM (core_test) checks this bit to decide whether to send
        // RI_DOWNLOAD_ENCRYPTED_FIRMWARE instead of RI_DOWNLOAD_FIRMWARE.
        let val = if boot_params.encrypted_boot {
            val | 1 << 28
        } else {
            val & !(1 << 28)
        };
        gpio.set(val);

        const MAX_WAIT_FOR_CPTRA_BOOT_GO_CYCLES: u64 = 100_000_000;
        let start_cycle = self.cycle_count();

        while !self
            .mci_boot_milestones()
            .contains(McuBootMilestones::CPTRA_BOOT_GO_ASSERTED)
        {
            self.step();
            if self.cycle_count().wrapping_sub(start_cycle) >= MAX_WAIT_FOR_CPTRA_BOOT_GO_CYCLES {
                panic!(
                    "Timeout waiting for CPTRA_BOOT_GO to be asserted after {} cycles; OTP status 0x{:08x}",
                    self.cycle_count(),
                    self.otp_status(),
                );
            }
        }

        // TODO: This isn't needed in the mcu-sw-model. It should be done by MCU ROM. There must be
        // something out of order that makes this necessary. Without it Caliptra ROM gets stuck in
        // the BOOT_WAIT state according to the cptra_flow_status register.
        //
        // We make this dependent on bootfsm_break, which is used to halt boot flows, e.g., for
        // entering debug unlock modes.
        if !self.bootfsm_break {
            println!("writing to cptra_bootfsm_go");
            self.soc_ifc().cptra_bootfsm_go().write(|w| w.go(true));
        }

        // Give the FPGA some time to start. If this returns too quickly some of the tests fail
        // with a kernel panic.
        let start = self.cycle_count();
        while self.cycle_count().wrapping_sub(start) < 20_000_000 {
            self.step();
            let flow_status = self.soc_ifc().cptra_flow_status().read();
            if flow_status.idevid_csr_ready() && boot_params.fw_image.is_some() {
                // If GENERATE_IDEVID_CSR was set then we need to clear cptra_dbg_manuf_service_reg
                // once the CSR is ready to continue making progress.
                //
                // Generally the CSR should be read from the mailbox at this point, but to
                // accommodate test cases that ignore the CSR mailbox, we will ignore it here.
                self.soc_ifc().cptra_dbg_manuf_service_reg().write(|_| 0);
            }
            if flow_status.ready_for_mb_processing() {
                break;
            }
        }

        // Flash boot: MCU ROM reads images from flash and loads them into the
        // recovery interface via AXI bypass. We just need to call the ROM callback
        // and set bit 31 to let MCU ROM proceed.
        if self.flash_boot {
            println!("Flash boot: skipping BMC/I3C recovery, MCU ROM will load from flash");

            // Assert end-of-stash before we boot from flash.
            if !boot_params.skip_assert_end_of_stash {
                self.assert_end_of_stash();
            }

            if let Some(cb) = self.rom_callback.take() {
                cb(self);
            }
            let gpio = &self.wrapper.regs().mci_generic_input_wires[1];
            let current = gpio.extract().get();
            gpio.set(current | 1 << 31);

            // In encrypted boot + flash boot mode, the MCU ROM decrypts
            // firmware autonomously after loading it from flash. Wait for
            // COLD_BOOT_FLOW_COMPLETE so the decrypt finishes before we
            // return control to the test.
            if boot_params.encrypted_boot {
                const MAX_WAIT_DECRYPT_CYCLES: u64 = 1_000_000_000;
                let start = self.cycle_count();
                while !self
                    .mci_boot_milestones()
                    .contains(McuBootMilestones::COLD_BOOT_FLOW_COMPLETE)
                {
                    self.step();
                    if self.cycle_count().wrapping_sub(start) >= MAX_WAIT_DECRYPT_CYCLES {
                        panic!(
                            "Timeout waiting for MCU ROM encrypted boot to complete after {} cycles",
                            self.cycle_count().wrapping_sub(start)
                        );
                    }
                }
            }

            return Ok(());
        }

        // Return here if there isn't any mutable code to load
        if boot_params.fw_image.is_none() {
            println!("Finished booting with no mutable firmware to load");
            return Ok(());
        }

        // Assert end-of-stash before we upload the FW image.
        if !boot_params.skip_assert_end_of_stash {
            self.assert_end_of_stash();
        }

        // This is the binary for:
        // L0: j L0
        // i.e., loop {}
        let mcu_fw_image = match boot_params.mcu_fw_image {
            Some(mcu_fw_image) => mcu_fw_image.to_vec(),
            None => {
                let mut mcu_fw_image = vec![0x00u8, 0x00, 0x00, 0x6f];
                mcu_fw_image.resize(256, 0);
                mcu_fw_image
            }
        };

        // TODO: support passing these into MCU ROM
        // self.soc_ifc()
        //     .cptra_wdt_cfg()
        //     .at(0)
        //     .write(|_| boot_params.wdt_timeout_cycles as u32);

        // self.soc_ifc()
        //     .cptra_wdt_cfg()
        //     .at(1)
        //     .write(|_| (boot_params.wdt_timeout_cycles >> 32) as u32);

        // TODO: support passing these into MCU ROM

        // Set up the PAUSER as valid for the mailbox (using index 0)
        // self.setup_mailbox_users(boot_params.valid_axi_user.as_slice())
        //     .map_err(ModelError::from)?;

        if boot_params.encrypted_boot {
            self.upload_firmware_rri_encrypted(
                boot_params.fw_image.unwrap(),
                boot_params.soc_manifest,
                Some(&mcu_fw_image),
            )
            .unwrap();

            // Wait for the MCU ROM to finish its encrypted boot flow
            // (CM_SHA + CM_IMPORT + CM_AES_GCM_DECRYPT_DMA) before returning.
            // The MCU ROM sets COLD_BOOT_FLOW_COMPLETE after decrypt_firmware().
            const MAX_WAIT_DECRYPT_CYCLES: u64 = 1_000_000_000;
            let start = self.cycle_count();
            while !self
                .mci_boot_milestones()
                .contains(McuBootMilestones::COLD_BOOT_FLOW_COMPLETE)
            {
                self.step();
                if self.cycle_count().wrapping_sub(start) >= MAX_WAIT_DECRYPT_CYCLES {
                    panic!(
                        "Timeout waiting for MCU ROM encrypted boot to complete after {} cycles",
                        self.cycle_count().wrapping_sub(start)
                    );
                }
            }
        } else if self.use_external_i3c_host {
            self.enable_external_i3c_upload_firmware_rri().unwrap();
        } else {
            self.upload_firmware_rri(
                boot_params.fw_image.unwrap(),
                boot_params.soc_manifest,
                Some(&mcu_fw_image),
            )
            .unwrap();
        }

        Ok(())
    }

    fn output(&mut self) -> &mut crate::Output {
        let cycle = self.wrapper.regs().cycle_count.get();
        self.output.sink().set_now(u64::from(cycle));
        &mut self.output
    }

    fn ready_for_fw(&self) -> bool {
        true
    }

    fn step_until_ready_for_runtime(&mut self) {
        self.step_until(|m| {
            m.mci_boot_milestones()
                .contains(McuBootMilestones::FIRMWARE_BOOT_FLOW_COMPLETE)
                || m.soc_ifc().cptra_fw_error_fatal().read() != 0
        });
    }

    fn tracing_hint(&mut self, _enable: bool) {
        // Do nothing; we don't support tracing yet
    }

    fn set_axi_user(&mut self, pauser: u32) {
        self.wrapper.regs().arm_user.set(pauser);
        self.wrapper.regs().lsu_user.set(pauser);
        self.wrapper.regs().ifu_user.set(pauser);
        self.wrapper.regs().dma_axi_user.set(pauser);
        self.wrapper.regs().soc_config_user.set(pauser);
        self.wrapper.regs().sram_config_user.set(pauser);
    }

    fn events_from_caliptra(&mut self) -> Vec<Event> {
        todo!()
    }

    fn events_to_caliptra(&mut self) -> mpsc::Sender<Event> {
        todo!()
    }

    fn put_firmware_in_rri(
        &mut self,
        _firmware: &[u8],
        _soc_manifest: Option<&[u8]>,
        _mcu_firmware: Option<&[u8]>,
    ) -> Result<(), ModelError> {
        // ironically, we don't need to support this
        Ok(())
    }

    fn subsystem_mode(&mut self) -> bool {
        // we only support subsystem mode
        true
    }

    fn enable_external_i3c_upload_firmware_rri(&mut self) -> Result<(), ModelError> {
        println!("Wait for Caliptra I3C controller to come up.");
        self.wait_for_i3c_target()?;
        println!("Set mux to use external I3C host.");
        self.wrapper
            .regs()
            .spare_i3c_control_sts
            .modify(SpareI3cControlSts::UseExtI3cHost::SET);

        // Call ROM callback before informing MCU ROM it can load firmware.
        if let Some(cb) = self.rom_callback.take() {
            cb(self);
        }

        // Notify MCU ROM it can start loading firmware.
        let gpio = &self.wrapper.regs().mci_generic_input_wires[1];
        let current = gpio.extract().get();
        // MCU ROM will wait after reaching the mailbox for this bit before booting RT.
        gpio.set(current | 1 << 31);

        Ok(())
    }

    fn upload_firmware_rri(
        &mut self,
        firmware: &[u8],
        soc_manifest: Option<&[u8]>,
        mcu_firmware: Option<&[u8]>,
    ) -> Result<(), ModelError> {
        println!("Setting recovery images to BMC");
        // First add image to BMC
        self.bmc.push_recovery_image(firmware.to_vec());
        self.bmc
            .push_recovery_image(soc_manifest.unwrap_or_default().to_vec());
        self.bmc
            .push_recovery_image(mcu_firmware.unwrap_or_default().to_vec());

        self.wait_for_i3c_target()?;
        println!("Done starting MCU");

        self.i3c_controller().unwrap().configure();
        println!("Starting recovery flow (BMC)");
        self.start_recovery_bmc();
        self.step();
        println!("Finished booting");

        // Call ROM callback before informing MCU ROM it can load firmware
        if let Some(cb) = self.rom_callback.take() {
            cb(self);
        }

        // Notify MCU ROM it can start loading firmware
        let gpio = &self.wrapper.regs().mci_generic_input_wires[1];
        let current = gpio.extract().get();
        // MCU ROM will wait after reaching the mailbox for this bit before booting RT
        gpio.set(current | 1 << 31);

        // ironically, we don't need to support this
        Ok(())
    }

    fn upload_firmware_rri_encrypted(
        &mut self,
        firmware: &[u8],
        soc_manifest: Option<&[u8]>,
        mcu_firmware: Option<&[u8]>,
    ) -> Result<(), ModelError> {
        println!("Setting recovery images to BMC");
        // First add image to BMC
        self.bmc.push_recovery_image(firmware.to_vec());
        self.bmc
            .push_recovery_image(soc_manifest.unwrap_or_default().to_vec());
        self.bmc
            .push_recovery_image(mcu_firmware.unwrap_or_default().to_vec());

        self.wait_for_i3c_target()?;
        println!("Done starting MCU");

        self.i3c_controller().unwrap().configure();
        println!("Starting recovery flow (BMC)");
        self.start_recovery_bmc();
        self.step();
        println!("Finished booting");

        // Call ROM callback before informing MCU ROM it can load firmware
        if let Some(cb) = self.rom_callback.take() {
            cb(self);
        }

        // MCU ROM checks the encrypted boot wire (mci_generic_input_wires[0] bit 28)
        // and sends RI_DOWNLOAD_ENCRYPTED_FIRMWARE instead of RI_DOWNLOAD_FIRMWARE.
        // We just need to release the gate (bit 31) so MCU ROM proceeds.
        let gpio = &self.wrapper.regs().mci_generic_input_wires[1];
        let current = gpio.extract().get();
        gpio.set(current | 1 << 31);

        Ok(())
    }

    fn upload_firmware(&mut self, _firmware: &[u8]) -> Result<(), ModelError> {
        Ok(())
    }

    /// On FPGA the real MCU ROM handles decryption autonomously after the gate
    /// is released, so the model has nothing to do.
    fn decrypt_encrypted_mcu_firmware(
        &mut self,
        _encrypted_mcu_fw: &[u8],
    ) -> Result<(), ModelError> {
        Ok(())
    }

    fn warm_reset(&mut self) {
        self.flush_log_buffers();
        // Mark I3C as not ready since warm reset clears the dynamic address assignment
        self.i3c_controller()
            .unwrap()
            .controller
            .lock()
            .unwrap()
            .set_i3c_not_ready();

        // Reset recovery-related state since the I3C device is being reset
        // and will no longer have a valid address until re-initialized
        self.recovery_started = false;
        self.recovery_fifo_blocks.clear();
        self.recovery_ctrl_len = 0;
        self.recovery_ctrl_written = false;
        self.bmc_step_counter = 0;
        self.bmc_ready = false;
        self.bmc_last_poll = None;
        self.blocks_sent = 0;

        // If Caliptra has already enabled MCU SRAM execution (FW_EXEC_CTRL[2]),
        // wait for the MCU to finish its boot flow and halt in DEFAULT_MCU_FW
        // before pausing the realtime thread or asserting warm reset.
        // Calling mci().reset_request().write(|w| w.mcu_req(true)) while
        // FW_EXEC_CTRL[2] is set only holds mcu_rst_b low for 16 clock cycles
        // before mci_boot_seqr immediately reboots the MCU, which can leave the
        // MCU mid-fetch when cptra_ss_rst_b is asserted.
        if (self.soc_ifc().ss_generic_fw_exec_ctrl().at(0).read() & (1 << 2)) != 0 {
            while !self
                .wrapper
                .regs()
                .status
                .is_set(crate::fpga_regs::Status::CptraSsMcuHaltStatusO)
                && self.mci().fw_error_fatal().read() == 0
                && self.soc_ifc().cptra_fw_error_fatal().read() == 0
            {
                self.step();
            }
        }

        {
            // Pause the TRNG thread so it doesn't access the AXI bus during reset
            let wrapper = self.wrapper.clone();
            let _pause = wrapper.pause_realtime();

            // If the MCU is not already halted (e.g. warm reset during early boot
            // before FW_EXEC_CTRL[2] is set), trigger an MCU reset request via
            // MCI first so mci_boot_seqr cleanly halts VeeR EL2 and holds it in
            // BOOT_RST_MCU (mcu_rst_b = 0) before asserting cptra_ss_rst_b.
            if !wrapper
                .regs()
                .status
                .is_set(crate::fpga_regs::Status::CptraSsMcuHaltStatusO)
            {
                self.mci().reset_request().write(|w| w.mcu_req(true));
                std::thread::sleep(std::time::Duration::from_micros(10));
            }

            // Toggle reset pin
            self.set_cptra_ss_rst_b(false);
            // Flush the assertion before starting the minimum reset hold.
            assert!(!wrapper.regs().control.is_set(Control::CptraSsRstB));
            std::thread::sleep(FPGA_WARM_RESET_HOLD_TIME);
            self.set_cptra_ss_rst_b(true);
        }

        // Wait for MCU ROM to complete its initial MCI register reads and warm
        // boot configuration before polling S_AXI_MCI from the host, avoiding
        // AXI read collisions on S_AXI_MCI.
        std::thread::sleep(Duration::from_millis(20));
        self.step();

        while !self
            .mci_boot_milestones()
            .contains(McuBootMilestones::CPTRA_FUSES_WRITTEN)
        {
            std::thread::sleep(Duration::from_millis(1));
            self.step();
        }
    }

    fn staging_physical_address(&mut self) -> Result<u64, ModelError> {
        let mci_base_addr: u64 = u64::from(self.soc_ifc().ss_mci_base_addr_l().read())
            | (u64::from(self.soc_ifc().ss_mci_base_addr_h().read()) << 32);
        Ok(mci_base_addr + 0xc00000)
    }

    fn write_payload_to_ss_staging_area(
        &mut self,
        payload: &[u8],
        offset: usize,
    ) -> Result<u64, ModelError> {
        assert!(
            offset % 4 == 0,
            "Staging area offset must be 4-byte aligned"
        );
        assert!(
            payload.len() % 4 == 0,
            "Payload length must be a multiple of 4"
        );
        let staging_offset = (0xc00000_usize + offset) / 4; // Convert to u32 offset since mci.ptr is *mut u32
        let staging_ptr = unsafe { self.mmio.mci().unwrap().ptr.add(staging_offset) };

        // Write complete u32 chunks
        for (i, chunk) in payload.chunks(4).enumerate() {
            let u32_value = u32::from_le_bytes(chunk.try_into().unwrap());
            unsafe {
                staging_ptr.add(i).write_volatile(u32_value);
                let read_back = staging_ptr.add(i).read_volatile();
                assert_eq!(
                    read_back, u32_value,
                    "Write verification failed at offset {}",
                    i
                );
            }
        }

        // Return the physical address of the staging area + offset
        Ok(self.staging_physical_address()? + offset as u64)
    }

    fn read_payload_from_ss_staging_area(
        &mut self,
        len: usize,
        offset: usize,
    ) -> Result<Vec<u8>, ModelError> {
        assert!(
            offset % 4 == 0,
            "Staging area offset must be 4-byte aligned"
        );
        let staging_offset = (0xc00000_usize + offset) / 4; // Convert to u32 offset since mci.ptr is *mut u32
        let staging_ptr = unsafe { self.mmio.mci().unwrap().ptr.add(staging_offset) };

        let mut result = Vec::with_capacity(len);
        let num_words = len.div_ceil(4);

        for i in 0..num_words {
            let u32_value = unsafe { staging_ptr.add(i).read_volatile() };
            let bytes = u32_value.to_le_bytes();
            let remaining = len - result.len();
            let take = remaining.min(4);
            result.extend_from_slice(&bytes[..take]);
        }

        Ok(result)
    }

    /// Trigger a warm reset and advance the boot
    fn warm_reset_flow(&mut self) -> Result<(), Box<dyn Error>>
    where
        Self: Sized,
    {
        // Store non-persistent config regs set at boot
        let _dbg_manuf_service_reg = self.soc_ifc().cptra_dbg_manuf_service_reg().read();
        // Store mbox pausers
        let mut valid_pausers: Vec<u32> = Vec::new();
        for i in 0..caliptra_api::soc_mgr::NUM_PAUSERS {
            // Only store if locked
            if self
                .soc_ifc()
                .cptra_mbox_axi_user_lock()
                .at(i)
                .read()
                .lock()
            {
                valid_pausers.push(self.soc_ifc().cptra_mbox_valid_axi_user().at(i).read());
            }
        }

        // Perform the warm reset
        self.warm_reset();

        self.assert_end_of_stash();

        // TODO: support passing these into MCU ROM

        // self.soc_ifc()
        //     .cptra_dbg_manuf_service_reg()
        //     .write(|_| dbg_manuf_service_reg);

        // // Re-set the valid pausers
        // self.setup_mailbox_users(valid_pausers.as_slice())
        //     .map_err(ModelError::from)?;

        self.step();

        Ok(())
    }

    fn cold_reset(&mut self) {
        self.i3c_controller()
            .unwrap()
            .controller
            .lock()
            .unwrap()
            .set_i3c_not_ready();

        // Reset recovery-related state since the I3C device is being reset
        // and will no longer have a valid address until re-initialized
        self.recovery_started = false;
        self.recovery_fifo_blocks.clear();
        self.recovery_ctrl_len = 0;
        self.recovery_ctrl_written = false;
        self.bmc_step_counter = 0;
        self.bmc_ready = false;
        self.bmc_last_poll = None;
        self.blocks_sent = 0;

        // wait some cycles for MCU to finish setting the fatal error
        std::thread::sleep(Duration::from_millis(10));

        {
            // Pause the TRNG thread so it doesn't access the AXI bus during reset
            let wrapper = self.wrapper.clone();
            let _pause = wrapper.pause_realtime();

            // Full AXI reset to clear all subsystem state including MCU
            println!("AXI reset");
            {
                // Hold the I3C controller lock so that no other thread starts a controller
                // access while the bus is in reset. An access that is in flight when the
                // reset lands gets no response and stalls the processor that issued it.
                let i3c_controller = self.i3c_controller();
                let _i3c_guard = i3c_controller
                    .as_ref()
                    .map(|i3c| i3c.controller.lock().unwrap());
                self.axi_reset();
            }

            // Re-program all hardware registers cleared by AXI reset
            self.setup_hardware_registers();
            println!("Taking subsystem out of reset");
            self.set_subsystem_reset(false);
        }
        self.check_itrng1_mode().unwrap();
    }

    fn fuses(&self) -> &Fuses {
        &self.fuses
    }

    fn set_fuses(&mut self, fuses: Fuses) {
        self.fuses = fuses;
    }

    fn ocp_lock_state(&mut self) -> Option<OcpLockState> {
        let mut mek = [0; 64];
        for (idx, word) in mek.chunks_exact_mut(4).enumerate() {
            let word = u32::mut_from_bytes(word).unwrap();
            *word = self
                .wrapper
                .regs()
                .ocp_lock_key_release_reg
                .get(idx)
                .unwrap()
                .get();
        }
        Some(OcpLockState { mek })
    }

    fn boot_complete_mcu(&mut self) -> bool {
        self.mci_boot_milestones()
            .contains(McuBootMilestones::FIRMWARE_BOOT_FLOW_COMPLETE)
    }
}

pub struct FpgaRealtimeBus<'a> {
    mmio: *mut u32,
    phantom: PhantomData<&'a mut ()>,
}

impl FpgaRealtimeBus<'_> {
    pub fn new(mmio: *mut u32) -> Self {
        Self {
            mmio,
            phantom: Default::default(),
        }
    }

    fn ptr_for_addr(&mut self, addr: RvAddr) -> Option<*mut u32> {
        let addr = addr as usize;
        let offset = match addr {
            EMULATOR_I3C_ADDR..=EMULATOR_I3C_END_ADDR => EMULATOR_I3C_ADDR,
            EMULATOR_MCI_ADDR..=EMULATOR_MCI_END_ADDR => EMULATOR_MCI_ADDR,
            EMULATOR_OTP_ADDR..=EMULATOR_OTP_END_ADDR => EMULATOR_OTP_ADDR,
            0x3002_0000..0x3004_0000 => 0x3000_0000,
            _ => return None,
        };
        Some(unsafe { self.mmio.add((addr - offset) / 4) })
    }
}

impl Bus for FpgaRealtimeBus<'_> {
    fn read(&mut self, _size: RvSize, addr: RvAddr) -> Result<RvData, BusError> {
        if let Some(ptr) = self.ptr_for_addr(addr) {
            Ok(unsafe { ptr.read_volatile() })
        } else {
            println!("Error LoadAccessFault at address 0x{:x}", addr);
            Err(BusError::LoadAccessFault)
        }
    }

    fn write(&mut self, _size: RvSize, addr: RvAddr, val: RvData) -> Result<(), BusError> {
        if let Some(ptr) = self.ptr_for_addr(addr) {
            // TODO: support 16-bit and 8-bit writes
            unsafe { ptr.write_volatile(val) };
            Ok(())
        } else {
            Err(BusError::StoreAccessFault)
        }
    }
}

impl SocManager for ModelFpgaSubsystem {
    const SOC_IFC_ADDR: u32 = 0x3003_0000;
    const SOC_MBOX_ADDR: u32 = 0x3002_0000;

    const MAX_WAIT_CYCLES: u32 = 20_000_000;

    type TMmio<'a>
        = BusMmio<FpgaRealtimeBus<'a>>
    where
        Self: 'a;

    fn mmio_mut(&mut self) -> Self::TMmio<'_> {
        BusMmio::new(self.caliptra_axi_bus().unwrap())
    }

    fn delay(&mut self) {
        self.step();
    }

    fn log_mailbox(&mut self, args: core::fmt::Arguments<'_>) {
        writeln!(self.output().logger(), "{args}").unwrap()
    }
}

impl Drop for ModelFpgaSubsystem {
    fn drop(&mut self) {
        self.flush_log_buffers();
        self.realtime_thread_exit_flag
            .store(false, Ordering::Release);
        self.realtime_thread.take().unwrap().join().unwrap();
        // The controller is out of reach while the subsystem is held in reset, and it has
        // not been started then.
        if let Some(i3c) = self.i3c_controller() {
            i3c.controller.lock().unwrap().off();
        }

        // Reset the AXI bus as we leave. The reset also clears the wrapper's control
        // register, which puts the subsystem in reset together with the interconnect.
        // Asserting the subsystem reset on its own first can stop the MCU in the middle of
        // a bus transaction (for example a UART write to the wrapper). The interconnect
        // never completes that transaction, and the next write to the wrapper hangs.
        self.mmio.disable();
        self.axi_reset();

        // Unmap UIO memory space so that the file lock is released
        self.unmap_mapping(self.wrapper.ptr, FPGA_WRAPPER_MAPPING);
        self.unmap_mapping(self.caliptra_rom_backdoor as *mut u32, CALIPTRA_ROM_MAPPING);
        self.unmap_mapping(self.mcu_rom_backdoor as *mut u32, MCU_ROM_MAPPING);
        self.unmap_mapping(self.otp_mem_backdoor as *mut u32, OTP_RAM_MAPPING);
        self.mmio.unmap(self);
    }
}

mod sensitive_mmio {
    use super::*;
    use caliptra_emu_bus::BusMmio;

    /// These MMIOs can cause a kernel crash if accessed while the subsystem is in reset.
    ///
    /// This is put in a separate module to ensure access is only done within the public functions.
    pub struct SensitiveMmio {
        enabled: bool,
        caliptra_mmio: *mut u32,
        mci: Mci,
        i3c_mmio: *mut u32,
        i3c_controller_mmio: *mut u32,
        i3c_controller: XI3CWrapper,
        otp_mmio: *mut u32,
        lc_mmio: *mut u32,
    }

    impl SensitiveMmio {
        pub fn new(args: SensitiveMmioArgs) -> Self {
            SensitiveMmio {
                enabled: false,
                caliptra_mmio: args.caliptra_mmio,
                mci: args.mci,
                i3c_mmio: args.i3c_mmio,
                i3c_controller_mmio: args.i3c_controller_mmio,
                i3c_controller: args.i3c_controller,
                otp_mmio: args.otp_mmio,
                lc_mmio: args.lc_mmio,
            }
        }

        pub fn enabled(&self) -> bool {
            self.enabled
        }

        pub fn enable(&mut self) {
            self.enabled = true;
        }

        pub fn disable(&mut self) {
            self.enabled = false;
        }

        pub fn unmap(&self, model: &ModelFpgaSubsystem) {
            model.unmap_mapping(self.caliptra_mmio, CALIPTRA_MAPPING);
            model.unmap_mapping(self.mci.ptr, MCI_MAPPING);
            model.unmap_mapping(self.i3c_mmio, I3C_TARGET_MAPPING);
            model.unmap_mapping(self.i3c_controller_mmio, I3C_CONTROLLER_MAPPING);
            model.unmap_mapping(self.otp_mmio, OTP_MAPPING);
            model.unmap_mapping(self.lc_mmio, LC_MAPPING);
        }

        pub fn caliptra_mmio(&self) -> Option<*mut u32> {
            if self.enabled {
                Some(self.caliptra_mmio)
            } else {
                None
            }
        }
        pub fn mci(&self) -> Option<Mci> {
            if self.enabled {
                Some(self.mci.clone())
            } else {
                None
            }
        }
        pub fn i3c_mmio(&self) -> Option<*mut u32> {
            if self.enabled {
                Some(self.i3c_mmio)
            } else {
                None
            }
        }
        pub fn i3c_controller_mmio(&self) -> Option<*mut u32> {
            if self.enabled {
                Some(self.i3c_controller_mmio)
            } else {
                None
            }
        }
        pub fn i3c_controller(&self) -> Option<XI3CWrapper> {
            if self.enabled {
                Some(self.i3c_controller.clone())
            } else {
                None
            }
        }
        pub fn otp_mmio(&self) -> Option<*mut u32> {
            if self.enabled {
                Some(self.otp_mmio)
            } else {
                None
            }
        }
        pub fn lc_mmio(&self) -> Option<*mut u32> {
            if self.enabled {
                Some(self.lc_mmio)
            } else {
                None
            }
        }

        pub fn i3c_core(
            &mut self,
        ) -> Option<caliptra_registers::i3ccsr::RegisterBlock<BusMmio<FpgaRealtimeBus<'_>>>>
        {
            if self.enabled {
                unsafe {
                    Some(caliptra_registers::i3ccsr::RegisterBlock::new_with_mmio(
                        crate::model_fpga_subsystem::EMULATOR_I3C_ADDR as *mut u32,
                        BusMmio::new(FpgaRealtimeBus::new(self.i3c_mmio)),
                    ))
                }
            } else {
                None
            }
        }

        pub fn otp(
            &mut self,
        ) -> Option<caliptra_registers::otp_ctrl::RegisterBlock<BusMmio<FpgaRealtimeBus<'_>>>>
        {
            if self.enabled {
                unsafe {
                    Some(caliptra_registers::otp_ctrl::RegisterBlock::new_with_mmio(
                        crate::model_fpga_subsystem::EMULATOR_OTP_ADDR as *mut u32,
                        BusMmio::new(FpgaRealtimeBus::new(self.otp_mmio)),
                    ))
                }
            } else {
                None
            }
        }

        pub fn caliptra_axi_bus(&mut self) -> Option<FpgaRealtimeBus<'_>> {
            if self.enabled {
                Some(FpgaRealtimeBus::new(self.caliptra_mmio))
            } else {
                None
            }
        }
    }

    pub struct SensitiveMmioArgs {
        pub caliptra_mmio: *mut u32,
        pub mci: Mci,
        pub i3c_mmio: *mut u32,
        pub i3c_controller_mmio: *mut u32,
        pub i3c_controller: XI3CWrapper,
        pub otp_mmio: *mut u32,
        pub lc_mmio: *mut u32,
    }
}
