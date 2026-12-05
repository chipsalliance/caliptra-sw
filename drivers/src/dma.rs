/*++

Licensed under the Apache-2.0 license.

File Name:

    dma.rs

Abstract:

    File contains API for DMA Widget operations

--*/

use crate::{cprintln, Array4x12, Array4x16, Sha2_512_384Acc, ShaAccLockState, SocIfc};
use bitfield::bitfield;
use caliptra_api::mailbox::{
    OCP_LOCK_ENCRYPTION_ENGINE_AUX_SIZE, OCP_LOCK_ENCRYPTION_ENGINE_MAX_MEK_SIZE,
    OCP_LOCK_ENCRYPTION_ENGINE_METADATA_SIZE,
};
use caliptra_error::{CaliptraError, CaliptraResult};
use caliptra_registers::axi_dma::{
    enums::{RdRouteE, WrRouteE},
    AxiDmaReg, RegisterBlock,
};
use caliptra_registers::i3ccsr::RegisterBlock as I3CRegisterBlock;
use caliptra_registers::otp_ctrl::RegisterBlock as FuseCtrlRegisterBlock;
use caliptra_registers::sha512_acc::enums::ShaCmdE;
use caliptra_registers::sha512_acc::RegisterBlock as ShaAccRegisterBlock;
use caliptra_ureg::{Mmio, MmioMut, RealMmioMut};
use core::{cell::Cell, mem::size_of, ops::Add};

const I3C_BLOCK_SIZE: u32 = 64;
#[cfg(feature = "runtime")]
const DMA_SINGLE_DWORD_XFER_SIZE: u32 = size_of::<u32>() as u32;
pub const MCU_SRAM_OFFSET: u64 = 0xc0_0000;
// SHA384 of empty stream
const SHA384_EMPTY: Array4x12 = Array4x12::new([
    0x38b060a7, 0x51ac9638, 0x4cd9327e, 0xb1b1e36a, 0x21fdb711, 0x14be0743, 0x4c0cc7bf, 0x63f6e1da,
    0x274edebf, 0xe76f65fb, 0xd51ad2f1, 0x4898b95b,
]);
// SHA512 of empty stream
#[cfg(feature = "runtime")]
const SHA512_EMPTY: Array4x16 = Array4x16::new([
    0xcf83e135, 0x7eefb8bd, 0xf1542850, 0xd66d8007, 0xd620e405, 0x0b5715dc, 0x83f4a921, 0xd36ce9ce,
    0x47d0d13c, 0x5d85f2b0, 0xff8318d2, 0x877eec2f, 0x63b931bd, 0x47417a81, 0xa538327a, 0xf927da3e,
]);

pub enum DmaReadTarget {
    Mbox(u32),
    AhbFifo,
    AxiWr(AxiAddr, bool),
}

pub enum AesDmaMode {
    None,
    Aes,
    AesGcm,
}

impl AesDmaMode {
    pub fn aes(&self) -> bool {
        matches!(self, AesDmaMode::Aes | AesDmaMode::AesGcm)
    }

    pub fn gcm(&self) -> bool {
        matches!(self, AesDmaMode::AesGcm)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AxiAddr {
    pub lo: u32,
    pub hi: u32,
}

impl AxiAddr {
    /// Return the offset address only if the entire byte range fits in AXI address space.
    /// An empty range checks only the starting address.
    pub fn checked_offset(self, offset: u64, length: u64) -> CaliptraResult<Self> {
        let err = CaliptraError::DRIVER_DMA_AXI_ADDRESS_OVERFLOW;
        let start = u64::from(self).checked_add(offset).ok_or(err)?;
        start.checked_add(length.saturating_sub(1)).ok_or(err)?;
        Ok(Self::from(start))
    }
}

impl Add<u32> for AxiAddr {
    type Output = Self;

    fn add(self, rhs: u32) -> Self {
        AxiAddr::from(u64::from(self) + rhs as u64)
    }
}

impl Add<u64> for AxiAddr {
    type Output = Self;

    fn add(self, rhs: u64) -> Self {
        AxiAddr::from(u64::from(self) + rhs)
    }
}

impl Add<usize> for AxiAddr {
    type Output = Self;

    fn add(self, rhs: usize) -> Self {
        AxiAddr::from(u64::from(self) + rhs as u64)
    }
}

impl From<u32> for AxiAddr {
    fn from(addr: u32) -> Self {
        Self { lo: addr, hi: 0 }
    }
}

impl From<u64> for AxiAddr {
    fn from(addr: u64) -> Self {
        Self {
            lo: addr as u32,
            hi: (addr >> 32) as u32,
        }
    }
}
impl From<AxiAddr> for u64 {
    fn from(addr: AxiAddr) -> Self {
        ((addr.hi as u64) << 32) | (addr.lo as u64)
    }
}

impl Add for AxiAddr {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        let self_u64: u64 = self.into();
        let rhs_u64: u64 = rhs.into();
        let sum = self_u64 + rhs_u64;
        sum.into()
    }
}

/// Used to read from an AXI address and DMA the contents to a variety of targets.
pub struct DmaReadTransaction {
    pub read_addr: AxiAddr,
    pub fixed_addr: bool,
    pub length: u32,
    pub target: DmaReadTarget,
    pub aes_mode: bool,
    pub aes_gcm: bool,
    pub block_mode: BlockMode,
}

/// Specified the kind of block size to be used for the DMA, either I3C (recovery)
/// or anything else. I3C requires a specific block size to be programmed for
/// DMA to work.
#[derive(Clone, Copy)]
pub enum BlockMode {
    /// Reading from the I3C recovery register indirect fifo data
    RecoveryIndirectFifoData,
    /// Reading from anywhere else
    Other,
}

impl DmaReadTransaction {
    fn block_size(&self) -> u32 {
        match self.block_mode {
            BlockMode::RecoveryIndirectFifoData => I3C_BLOCK_SIZE,
            BlockMode::Other => 0,
        }
    }
}

pub enum DmaWriteOrigin {
    Mbox(u32),
    AhbFifo,
    AxiRd(AxiAddr),
    KeyVault,
}

/// Used to write to an AXI address from a variety of origins.
pub struct DmaWriteTransaction {
    pub write_addr: AxiAddr,
    pub fixed_addr: bool,
    pub length: u32,
    pub origin: DmaWriteOrigin,
    pub aes_mode: bool,
    pub aes_gcm: bool,
}

/// Dma Widget
/// Safety: only one instance of the DMA widget should be created.
#[derive(Default)]
pub struct Dma {}

impl Dma {
    /// Safety: This should never be called in a nested manner to avoid
    /// programming conflicts with the underlying DMA registers.
    pub fn with_dma<T>(&self, f: impl FnOnce(RegisterBlock<RealMmioMut>) -> T) -> T {
        // Safety: Caliptra is single-threaded and only one caller to with_dma
        // is allowed at a time, so it is safe to create and consume the
        // zero-sized AxiDmaReg here and create a new one each time.
        // Since the Mmio interface is immutable, we can't generate a
        // around mutable reference to a shared AxiDmaReg without using
        // Cell, which bloats the code.
        let mut dma = unsafe { AxiDmaReg::new() };
        f(dma.regs_mut())
    }

    // This function is used to flush the DMA FIFO and state machine.
    // It does not clear the DMA registers.
    pub fn flush(&self) {
        self.with_dma(|dma| {
            dma.ctrl().write(|c| c.flush(true));

            while {
                let status0 = dma.status0().read();
                status0.busy()
            } {}
        })
    }

    pub fn setup_dma_read(&self, read_transaction: DmaReadTransaction) {
        self.with_dma(|dma| {
            let read_addr = read_transaction.read_addr;
            dma.src_addr_l().write(|_| read_addr.lo);
            dma.src_addr_h().write(|_| read_addr.hi);

            let mut target_addr_lo: u32 = 0;
            let mut target_addr_hi: u32 = 0;
            match read_transaction.target {
                DmaReadTarget::AxiWr(target_addr, _) => {
                    target_addr_lo = target_addr.lo;
                    target_addr_hi = target_addr.hi;
                }
                DmaReadTarget::Mbox(offset) => {
                    target_addr_lo = offset;
                    target_addr_hi = 0;
                }
                _ => {}
            }
            dma.dst_addr_l().write(|_| target_addr_lo);
            dma.dst_addr_h().write(|_| target_addr_hi);

            // Set the number of bytes to read.
            dma.byte_count().write(|_| read_transaction.length);

            // Set the block size.
            let block_size = read_transaction.block_size();
            dma.block_size().write(|f| f.size(block_size));

            dma.ctrl().write(|c| {
                c.aes_mode_en(read_transaction.aes_mode)
                    .aes_gcm_mode(read_transaction.aes_gcm)
                    // AXI read channel is sent where?
                    .rd_route(|_| match read_transaction.target {
                        DmaReadTarget::Mbox(_) => RdRouteE::Mbox,
                        DmaReadTarget::AhbFifo => RdRouteE::AhbFifo,
                        DmaReadTarget::AxiWr(_, _) => RdRouteE::AxiWr,
                    })
                    .rd_fixed(read_transaction.fixed_addr)
                    // AXI write channel comes from where?
                    .wr_route(|_| match read_transaction.target {
                        DmaReadTarget::AxiWr(_, _) => WrRouteE::AxiRd,
                        _ => WrRouteE::Disable,
                    })
                    .wr_fixed(match read_transaction.target {
                        DmaReadTarget::AxiWr(_, fixed) => fixed,
                        _ => false,
                    })
                    .go(true)
            });
        });
    }

    pub fn setup_dma_write(&self, write_transaction: DmaWriteTransaction) {
        self.with_dma(|dma| {
            let write_addr = write_transaction.write_addr;
            dma.dst_addr_l().write(|_| write_addr.lo);
            dma.dst_addr_h().write(|_| write_addr.hi);

            let mut source_addr_lo: u32 = 0;
            let mut source_addr_hi: u32 = 0;
            match write_transaction.origin {
                DmaWriteOrigin::AxiRd(origin_addr) => {
                    source_addr_lo = origin_addr.lo;
                    source_addr_hi = origin_addr.hi;
                }
                DmaWriteOrigin::Mbox(offset) => {
                    source_addr_lo = offset;
                    source_addr_hi = 0;
                }
                _ => {}
            }
            dma.src_addr_l().write(|_| source_addr_lo);
            dma.src_addr_h().write(|_| source_addr_hi);

            // Set the number of bytes to write.
            dma.byte_count().write(|_| write_transaction.length);

            // Set the block size (always 0 for DMA writes).
            dma.block_size().write(|f| f.size(0));

            dma.ctrl().write(|c| {
                c.wr_route(|_| match write_transaction.origin {
                    DmaWriteOrigin::Mbox(_) => WrRouteE::Mbox,
                    DmaWriteOrigin::AhbFifo => WrRouteE::AhbFifo,
                    DmaWriteOrigin::AxiRd(_) => WrRouteE::AxiRd,
                    DmaWriteOrigin::KeyVault => WrRouteE::Keyvault,
                })
                .wr_fixed(write_transaction.fixed_addr)
                .rd_route(|_| match write_transaction.origin {
                    DmaWriteOrigin::AxiRd(_) => RdRouteE::AxiWr,
                    _ => RdRouteE::Disable,
                })
                .rd_fixed(false)
                .go(true)
            });
        })
    }

    /// Wait for the DMA transaction to complete
    ///
    /// This function will block until the DMA transaction is completed successfully.
    /// On a DMA error, this will loop forever.
    pub fn wait_for_dma_complete(&self) {
        self.with_dma(|dma| {
            if dma.status0().read().error() {
                let error_type = dma.intr_block_rf().error_internal_intr_r().read();
                cprintln!("DMA error! ({:?})", u32::from(error_type));
            }
            while dma.status0().read().busy() {}
        });
    }

    /// Read data from the DMA FIFO
    ///
    /// # Arguments
    ///
    /// * `read_data` - Buffer to store the read data
    ///
    pub fn dma_read_fifo(&self, read_data: &mut [u32]) {
        self.with_dma(|dma| {
            for word in read_data.iter_mut() {
                // Wait until the FIFO has data. fifo_depth is in DWORDs.
                while dma.status0().read().fifo_depth() == 0 {}

                let read = dma.read_data().read();
                *word = read;
            }
        });
    }

    pub fn dma_write_fifo(&self, write_data: u32) {
        self.with_dma(|dma| {
            let max_fifo_depth = dma.cap().read().fifo_max_depth();
            while max_fifo_depth == dma.status0().read().fifo_depth() {}

            dma.write_data().write(|_| write_data);
        });
    }

    /// Read a 32-bit word from the specified address
    ///
    /// # Arguments
    ///
    /// * `read_addr` - Address to read from
    ///
    /// # Returns
    ///
    /// * `u32` - Read value
    pub fn read_dword(&self, read_addr: AxiAddr) -> u32 {
        let mut read_val = [0u32; 1];
        self.read_buffer(read_addr, &mut read_val);
        read_val[0]
    }

    /// Read one word, returning an error instead of waiting indefinitely on a failed transfer.
    #[cfg(feature = "runtime")]
    pub fn read_dword_checked(&self, read_addr: AxiAddr, soc_ifc: &SocIfc) -> CaliptraResult<u32> {
        self.flush_checked(soc_ifc)?;
        self.setup_dma_read(DmaReadTransaction {
            read_addr,
            fixed_addr: false,
            length: size_of::<u32>() as u32,
            target: DmaReadTarget::AhbFifo,
            aes_mode: false,
            aes_gcm: false,
            block_mode: BlockMode::Other,
        });
        self.finish_word_transaction(soc_ifc, true)
    }

    /// Write one word with bounded, error-checked completion.
    #[cfg(feature = "runtime")]
    pub fn write_dword_checked(
        &self,
        write_addr: AxiAddr,
        write_val: u32,
        soc_ifc: &SocIfc,
    ) -> CaliptraResult<()> {
        self.flush_checked(soc_ifc)?;
        self.setup_dma_write(DmaWriteTransaction {
            write_addr,
            fixed_addr: false,
            length: size_of::<u32>() as u32,
            origin: DmaWriteOrigin::AhbFifo,
            aes_mode: false,
            aes_gcm: false,
        });
        self.with_dma(|dma| dma.write_data().write(|_| write_val));
        self.finish_word_transaction(soc_ifc, false).map(|_| ())
    }

    #[cfg(feature = "runtime")]
    const WORD_TRANSACTION_TIMEOUT_CYCLES: u64 = 1_000_000;

    #[cfg(feature = "runtime")]
    fn flush_checked(&self, soc_ifc: &SocIfc) -> CaliptraResult<()> {
        let start = soc_ifc.get_timestamp();
        self.with_dma(|dma| {
            dma.ctrl().write(|c| c.flush(true));
            while dma.status0().read().busy() {
                if soc_ifc.get_timestamp().wrapping_sub(start)
                    >= Self::WORD_TRANSACTION_TIMEOUT_CYCLES
                {
                    return Err(CaliptraError::DRIVER_DMA_TRANSACTION_ERROR);
                }
            }
            Ok(())
        })
    }

    #[cfg(feature = "runtime")]
    fn finish_word_transaction(&self, soc_ifc: &SocIfc, read: bool) -> CaliptraResult<u32> {
        let start = soc_ifc.get_timestamp();
        let result = self.with_dma(|dma| {
            let mut word = None;
            loop {
                let status = dma.status0().read();
                if status.error() {
                    return Err(CaliptraError::DRIVER_DMA_TRANSACTION_ERROR);
                }
                if read && word.is_none() && status.fifo_depth() != 0 {
                    word = Some(dma.read_data().read());
                }
                if !status.busy() && (!read || word.is_some()) {
                    return Ok(word.unwrap_or(0));
                }
                if soc_ifc.get_timestamp().wrapping_sub(start)
                    >= Self::WORD_TRANSACTION_TIMEOUT_CYCLES
                {
                    return Err(CaliptraError::DRIVER_DMA_TRANSACTION_ERROR);
                }
            }
        });
        if result.is_err() {
            self.with_dma(|dma| dma.ctrl().write(|c| c.flush(true)));
        }
        result
    }

    /// Read an arbitrary length buffer to fifo and read back the fifo into the provided buffer
    ///
    /// # Arguments
    ///
    /// * `read_addr` - Address to read from
    /// * `buffer`  - Target location to read to
    ///
    pub fn read_buffer(&self, read_addr: AxiAddr, buffer: &mut [u32]) {
        let read_transaction = DmaReadTransaction {
            read_addr,
            fixed_addr: false,
            // Length is in bytes.
            length: buffer.len() as u32 * 4,
            target: DmaReadTarget::AhbFifo,
            aes_mode: false,
            aes_gcm: false,
            block_mode: BlockMode::Other,
        };

        self.flush();
        self.setup_dma_read(read_transaction);
        self.dma_read_fifo(buffer);
        self.wait_for_dma_complete();
    }

    /// Writes an arbitrary length buffer to the given AXI address
    ///
    /// # Arguments
    ///
    /// * `write_addr` - Address to write to
    /// * `buffer`  - Target location to write from
    pub fn write_buffer(&self, write_addr: AxiAddr, buffer: &[u32]) {
        let write_transaction = DmaWriteTransaction {
            write_addr,
            fixed_addr: false,
            // Length is in bytes.
            length: buffer.len() as u32 * 4,
            origin: DmaWriteOrigin::AhbFifo,
            aes_mode: false,
            aes_gcm: false,
        };
        self.flush();
        self.setup_dma_write(write_transaction);
        self.with_dma(|dma| {
            for write_data in buffer.iter() {
                let max_fifo_depth = dma.cap().read().fifo_max_depth();
                while max_fifo_depth == dma.status0().read().fifo_depth() {}

                dma.write_data().write(|_| *write_data);
            }
        });
        self.wait_for_dma_complete();
    }

    /// Write a 32-bit word to the specified address
    ///
    /// # Arguments
    ///
    /// * `write_addr` - Address to write to
    /// * `write_val` - Value to write
    ///
    pub fn write_dword(&self, write_addr: AxiAddr, write_val: u32) {
        let write_transaction = DmaWriteTransaction {
            write_addr,
            fixed_addr: false,
            length: core::mem::size_of::<u32>() as u32,
            origin: DmaWriteOrigin::AhbFifo,
            aes_mode: false,
            aes_gcm: false,
        };
        self.flush();
        self.setup_dma_write(write_transaction);
        self.dma_write_fifo(write_val);
        self.wait_for_dma_complete();
    }

    /// Indicates if payload is available.
    ///
    /// # Returns
    /// true if payload is available, false otherwise
    ///
    pub fn payload_available(&self) -> bool {
        self.with_dma(|dma| dma.status0().read().payload_available())
    }
}

// Implementation of the Mmio and MmioMut traits that uses
// the DMA peripheral to implement the actual reads and writes.
pub struct DmaMmio<'a> {
    base: AxiAddr,
    dma: &'a Dma,
    last_error: Cell<Option<CaliptraError>>,
}

impl<'a> DmaMmio<'a> {
    pub fn new(base: AxiAddr, dma: &'a Dma) -> Self {
        Self {
            base,
            dma,
            last_error: Cell::new(None),
        }
    }

    pub fn check_error<T>(&self, x: T) -> CaliptraResult<T> {
        match self.last_error.take() {
            Some(err) => Err(err),
            None => Ok(x),
        }
    }
}

impl Mmio for &DmaMmio<'_> {
    #[inline(always)]
    unsafe fn read_volatile<T: caliptra_ureg::Uint>(&self, src: *const T) -> T {
        // we only support 32-bit reads
        if T::TYPE != caliptra_ureg::UintType::U32 {
            unreachable!();
        }
        let offset = src as usize;
        let a = self.dma.read_dword(self.base + offset);
        // try_into() will always succeed since we only support u32
        a.try_into().unwrap_or_default()
    }
}

impl MmioMut for &DmaMmio<'_> {
    #[inline(always)]
    unsafe fn write_volatile<T: caliptra_ureg::Uint>(&self, dst: *mut T, src: T) {
        // we only support 32-bit writes
        if T::TYPE != caliptra_ureg::UintType::U32 {
            unreachable!();
        }
        // this will always work because we only support u32
        if let Ok(src) = src.try_into() {
            let offset = dst as usize;
            self.dma.write_dword(self.base + offset, src);
        }
    }
}

// Wrapper around the DMA peripheral that provides access to the I3C recovery interface.
pub struct DmaRecovery<'a> {
    recovery_base: AxiAddr,
    caliptra_base: AxiAddr,
    mci_base: AxiAddr,
    dma: &'a Dma,
}

impl<'a> DmaRecovery<'a> {
    const RECOVERY_REGISTER_OFFSET: usize = 0x100;
    const INDIRECT_FIFO_DATA_OFFSET: u32 = 0x68;

    /// Max bytes per DMA transfer; mirrors `DMA_MAX_XFER_SIZE` in
    /// `axi_dma_ctrl.sv`. A larger `byte_count` is rejected by the HW.
    const DMA_MAX_XFER_SIZE: u32 = 0x10_0000; // 1 MiB
    const PROT_CAP2_DEVICE_ID_SUPPORT: u32 = 0x1; // Bit 0 in agent_caps
    const PROT_CAP2_DEVICE_STATUS_SUPPORT: u32 = 0x10; // Bit 4 in agent_caps
    const PROT_CAP2_RECOVERY_MEMORY_ACCESS_SUPPORT: u32 = 0x20; // Bit 5 in agent_caps
    const PROT_CAP2_PUSH_C_IMAGE_SUPPORT: u32 = 0x80; // Bit 7 in agent_caps
    const PROT_CAP2_HW_STATUS_SUPPORT: u32 = 0x200; // Bit 9 in agent_caps
    const PROT_CAP2_FLASHLESS_BOOT_VALUE: u32 = 0x800; // Bit 11 in agent_caps
    const PROT_CAP2_FIFO_CMS_SUPPORT: u32 = 0x1000; // Bit 12 in agent_caps

    pub const RECOVERY_REASON_CORRUPTED_CRITICAL_DATA: u32 = 0x4;
    pub const RECOVERY_REASON_KEY_MANIFEST_MISSING_OR_CORRUPT: u32 = 0x5;
    pub const RECOVERY_REASON_KEY_MANIFEST_AUTHENTICATION_FAILURE: u32 = 0x6;
    pub const RECOVERY_REASON_KEY_MANIFEST_ANTI_ROLLBACK_FAILURE: u32 = 0x7;
    pub const RECOVERY_REASON_ANTI_ROLLBACK_FAILURE: u32 = 0xA;
    pub const RECOVERY_REASON_MAIN_FIRMWARE_AUTHENTICATION_FAILURE: u32 = 0xC;
    pub const RECOVERY_REASON_FLASHLESS_STREAMING_BOOT: u32 = 0x12;
    // DEVICE_STATUS_0.REC_REASON_CODE reserves 0x80..=0xFF for vendor-unique boot failure codes.
    pub const RECOVERY_REASON_VENDOR_KEY_INVALID: u32 = 0x80;
    pub const RECOVERY_REASON_VENDOR_KEY_REVOKED: u32 = 0x81;
    pub const RECOVERY_REASON_VENDOR_SIGNATURE_INVALID: u32 = 0x82;
    pub const RECOVERY_REASON_OWNER_KEY_INVALID: u32 = 0x83;
    pub const RECOVERY_REASON_OWNER_SIGNATURE_INVALID: u32 = 0x84;
    pub const RECOVERY_REASON_FIRMWARE_IMAGE_DIGEST_MISMATCH: u32 = 0x85;
    pub const RECOVERY_REASON_FIRMWARE_IMAGE_LAYOUT_INVALID: u32 = 0x86;
    pub const RECOVERY_REASON_PQC_CONFIGURATION_INVALID: u32 = 0x87;
    pub const RECOVERY_REASON_FIRMWARE_VERSION_INVALID: u32 = 0x88;
    pub const RECOVERY_REASON_DEBUG_IMAGE_NOT_ALLOWED: u32 = 0x89;

    pub const RECOVERY_STATUS_AWAITING_RECOVERY_IMAGE: u32 = 0x1;
    const RECOVERY_STATUS_BOOTING_RECOVERY_IMAGE: u32 = 0x2;
    pub const RECOVERY_STATUS_FAILED: u32 = 0xC;
    pub const RECOVERY_STATUS_IMAGE_AUTHENTICATION_ERROR: u32 = 0xD;
    pub const RECOVERY_STATUS_SUCCESSFUL: u32 = 0x3;

    pub const DEVICE_STATUS_HEALTHY: u32 = 0x1;
    pub const DEVICE_STATUS_READY_TO_ACCEPT_RECOVERY_IMAGE_VALUE: u32 = 0x3;
    const DEVICE_STATUS_PENDING: u32 = 0x4;
    pub const DEVICE_STATUS_RUNNING_RECOVERY_IMAGE: u32 = 0x5;
    pub const DEVICE_STATUS_BOOT_FAILURE: u32 = 0xE;
    pub const DEVICE_STATUS_FATAL_ERROR: u32 = 0xF;

    const ACTIVATE_RECOVERY_IMAGE_CMD: u32 = 0xF;

    const RESET_VAL: u32 = 0x1;
    // offset from the Caliptra base address of the SHA accelerator regs.
    const SHA_ACC_OFFSET: usize = 0x2_1000;

    #[inline(always)]
    pub fn new(
        recovery_base: AxiAddr,
        caliptra_base: AxiAddr,
        mci_base: AxiAddr,
        dma: &'a Dma,
    ) -> Self {
        Self {
            recovery_base,
            caliptra_base,
            mci_base,
            dma,
        }
    }

    #[cfg(feature = "rom")]
    pub fn recovery_reason_from_firmware_verification_error(err: CaliptraError) -> u32 {
        match err {
            CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_PUB_KEY_DIGEST_INVALID
            | CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_PUB_KEY_DIGEST_FAILURE
            | CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_PUB_KEY_DIGEST_MISMATCH
            | CaliptraError::IMAGE_VERIFIER_ERR_ECC_KEY_DESCRIPTOR_VERSION_MISMATCH
            | CaliptraError::IMAGE_VERIFIER_ERR_ECC_KEY_DESCRIPTOR_INVALID_HASH_COUNT
            | CaliptraError::IMAGE_VERIFIER_ERR_ECC_KEY_DESCRIPTOR_HASH_COUNT_GT_MAX
            | CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_PUB_KEY_INDEX_OUT_OF_BOUNDS
            | CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_PUB_KEY_INDEX_MISMATCH
            | CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_PQC_PUB_KEY_INDEX_MISMATCH
            | CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_PQC_PUB_KEY_INDEX_OUT_OF_BOUNDS
            | CaliptraError::IMAGE_VERIFIER_ERR_LMS_VENDOR_PUB_KEY_INVALID
            | CaliptraError::IMAGE_VERIFIER_ERR_MLDSA_VENDOR_PUB_KEY_READ_FAILED
            | CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_PUB_KEY_DIGEST_MISMATCH
            | CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_PQC_PUB_KEY_DIGEST_MISMATCH => {
                Self::RECOVERY_REASON_VENDOR_KEY_INVALID
            }
            CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_PUB_KEY_REVOKED
            | CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_PQC_PUB_KEY_REVOKED => {
                Self::RECOVERY_REASON_VENDOR_KEY_REVOKED
            }
            CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_VERIFY_FAILURE
            | CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_SIGNATURE_INVALID
            | CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_PUB_KEY_INVALID_ARG
            | CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_SIGNATURE_INVALID_ARG
            | CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_LMS_VERIFY_FAILURE
            | CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_LMS_SIGNATURE_INVALID
            | CaliptraError::IMAGE_VERIFIER_ERR_LMS_VENDOR_SIG_INVALID
            | CaliptraError::IMAGE_VERIFIER_ERR_MLDSA_VENDOR_SIG_READ_FAILED
            | CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_MLDSA_VERIFY_FAILURE
            | CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_MLDSA_SIGNATURE_INVALID => {
                Self::RECOVERY_REASON_VENDOR_SIGNATURE_INVALID
            }
            CaliptraError::IMAGE_VERIFIER_ERR_OWNER_PUB_KEY_DIGEST_FAILURE
            | CaliptraError::IMAGE_VERIFIER_ERR_OWNER_PUB_KEY_DIGEST_MISMATCH
            | CaliptraError::IMAGE_VERIFIER_ERR_OWNER_ECC_PUB_KEY_INVALID_ARG
            | CaliptraError::IMAGE_VERIFIER_ERR_LMS_OWNER_PUB_KEY_INVALID
            | CaliptraError::IMAGE_VERIFIER_ERR_MLDSA_OWNER_PUB_KEY_READ_FAILED
            | CaliptraError::IMAGE_VERIFIER_ERR_DOT_OWNER_PUB_KEY_DIGEST_MISMATCH => {
                Self::RECOVERY_REASON_OWNER_KEY_INVALID
            }
            CaliptraError::IMAGE_VERIFIER_ERR_OWNER_ECC_VERIFY_FAILURE
            | CaliptraError::IMAGE_VERIFIER_ERR_OWNER_ECC_SIGNATURE_INVALID
            | CaliptraError::IMAGE_VERIFIER_ERR_OWNER_ECC_SIGNATURE_INVALID_ARG
            | CaliptraError::IMAGE_VERIFIER_ERR_OWNER_LMS_VERIFY_FAILURE
            | CaliptraError::IMAGE_VERIFIER_ERR_OWNER_LMS_SIGNATURE_INVALID
            | CaliptraError::IMAGE_VERIFIER_ERR_LMS_OWNER_SIG_INVALID
            | CaliptraError::IMAGE_VERIFIER_ERR_MLDSA_OWNER_SIG_READ_FAILED
            | CaliptraError::IMAGE_VERIFIER_ERR_OWNER_MLDSA_VERIFY_FAILURE
            | CaliptraError::IMAGE_VERIFIER_ERR_OWNER_MLDSA_SIGNATURE_INVALID => {
                Self::RECOVERY_REASON_OWNER_SIGNATURE_INVALID
            }
            CaliptraError::IMAGE_VERIFIER_ERR_FMC_DIGEST_FAILURE
            | CaliptraError::IMAGE_VERIFIER_ERR_FMC_DIGEST_MISMATCH
            | CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_DIGEST_FAILURE
            | CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_DIGEST_MISMATCH
            | CaliptraError::IMAGE_VERIFIER_ERR_TOC_DIGEST_FAILURE
            | CaliptraError::IMAGE_VERIFIER_ERR_TOC_DIGEST_MISMATCH
            | CaliptraError::IMAGE_VERIFIER_ERR_HEADER_DIGEST_FAILURE => {
                Self::RECOVERY_REASON_FIRMWARE_IMAGE_DIGEST_MISMATCH
            }
            CaliptraError::IMAGE_VERIFIER_ERR_FIRMWARE_SVN_GREATER_THAN_MAX_SUPPORTED => {
                Self::RECOVERY_REASON_FIRMWARE_VERSION_INVALID
            }
            CaliptraError::IMAGE_VERIFIER_ERR_FIRMWARE_SVN_LESS_THAN_FUSE => {
                Self::RECOVERY_REASON_ANTI_ROLLBACK_FAILURE
            }
            CaliptraError::IMAGE_VERIFIER_ERR_DEBUG_IMAGE_NOT_ALLOWED => {
                Self::RECOVERY_REASON_DEBUG_IMAGE_NOT_ALLOWED
            }
            CaliptraError::IMAGE_VERIFIER_ERR_INVALID_PQC_KEY_TYPE_IN_FUSE
            | CaliptraError::IMAGE_VERIFIER_ERR_PQC_KEY_TYPE_INVALID
            | CaliptraError::IMAGE_VERIFIER_ERR_PQC_KEY_TYPE_MISMATCH
            | CaliptraError::IMAGE_VERIFIER_ERR_PQC_KEY_DESCRIPTOR_VERSION_MISMATCH
            | CaliptraError::IMAGE_VERIFIER_ERR_PQC_KEY_DESCRIPTOR_TYPE_MISMATCH
            | CaliptraError::IMAGE_VERIFIER_ERR_PQC_KEY_DESCRIPTOR_INVALID_HASH_COUNT
            | CaliptraError::IMAGE_VERIFIER_ERR_PQC_KEY_DESCRIPTOR_HASH_COUNT_GT_MAX => {
                Self::RECOVERY_REASON_PQC_CONFIGURATION_INVALID
            }
            CaliptraError::IMAGE_VERIFIER_ERR_TOC_ENTRY_COUNT_INVALID
            | CaliptraError::IMAGE_VERIFIER_ERR_FMC_RUNTIME_OVERLAP
            | CaliptraError::IMAGE_VERIFIER_ERR_FMC_RUNTIME_INCORRECT_ORDER
            | CaliptraError::IMAGE_VERIFIER_ERR_FMC_LOAD_ADDR_INVALID
            | CaliptraError::IMAGE_VERIFIER_ERR_FMC_LOAD_ADDR_UNALIGNED
            | CaliptraError::IMAGE_VERIFIER_ERR_FMC_ENTRY_POINT_INVALID
            | CaliptraError::IMAGE_VERIFIER_ERR_FMC_ENTRY_POINT_UNALIGNED
            | CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_LOAD_ADDR_INVALID
            | CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_LOAD_ADDR_UNALIGNED
            | CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_ENTRY_POINT_INVALID
            | CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_ENTRY_POINT_UNALIGNED
            | CaliptraError::IMAGE_VERIFIER_ERR_IMAGE_LEN_MORE_THAN_BUNDLE_SIZE
            | CaliptraError::IMAGE_VERIFIER_ERR_FMC_RUNTIME_LOAD_ADDR_OVERLAP
            | CaliptraError::IMAGE_VERIFIER_ERR_FMC_SIZE_ZERO
            | CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_SIZE_ZERO
            | CaliptraError::IMAGE_VERIFIER_ERR_FMC_LOAD_ADDRESS_IMAGE_SIZE_ARITHMETIC_OVERFLOW
            | CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_LOAD_ADDRESS_IMAGE_SIZE_ARITHMETIC_OVERFLOW
            | CaliptraError::IMAGE_VERIFIER_ERR_TOC_ENTRY_RANGE_ARITHMETIC_OVERFLOW
            | CaliptraError::IMAGE_VERIFIER_ERR_FMC_OFFSET_INVALID
            | CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_OFFSET_INVALID
            | CaliptraError::IMAGE_VERIFIER_ERR_UPDATE_RESET_FMC_LOAD_ADDR_MISMATCH
            | CaliptraError::IMAGE_VERIFIER_ERR_UPDATE_RESET_FMC_LOAD_ADDR_MISMATCH
            | CaliptraError::IMAGE_VERIFIER_ERR_FMC_ENTRY_POINT_NOT_AT_LOAD_ADDR
            | CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_ENTRY_POINT_NOT_AT_LOAD_ADDR => {
                Self::RECOVERY_REASON_FIRMWARE_IMAGE_LAYOUT_INVALID
            }
            _ => Self::RECOVERY_REASON_CORRUPTED_CRITICAL_DATA,
        }
    }

    #[cfg(feature = "runtime")]
    pub fn recovery_reason_from_auth_manifest_error(err: CaliptraError) -> u32 {
        match err {
            CaliptraError::RUNTIME_INVALID_AUTH_MANIFEST_MARKER
            | CaliptraError::RUNTIME_AUTH_MANIFEST_PREAMBLE_SIZE_MISMATCH
            | CaliptraError::RUNTIME_AUTH_MANIFEST_PREAMBLE_SIZE_LT_MIN
            | CaliptraError::RUNTIME_AUTH_MANIFEST_IMAGE_METADATA_LIST_INVALID_SIZE
            | CaliptraError::RUNTIME_AUTH_MANIFEST_IMAGE_METADATA_LIST_INVALID_ENTRY_COUNT
            | CaliptraError::RUNTIME_AUTH_MANIFEST_IMAGE_METADATA_LIST_DUPLICATE_FIRMWARE_ID => {
                Self::RECOVERY_REASON_KEY_MANIFEST_MISSING_OR_CORRUPT
            }
            CaliptraError::IMAGE_VERIFIER_ERR_FIRMWARE_SVN_LESS_THAN_FUSE => {
                Self::RECOVERY_REASON_KEY_MANIFEST_ANTI_ROLLBACK_FAILURE
            }
            CaliptraError::RUNTIME_AUTH_MANIFEST_DEBUG_IMAGE_NOT_ALLOWED => {
                Self::RECOVERY_REASON_DEBUG_IMAGE_NOT_ALLOWED
            }
            CaliptraError::RUNTIME_AUTH_MANIFEST_VENDOR_ECC_SIGNATURE_INVALID
            | CaliptraError::RUNTIME_AUTH_MANIFEST_VENDOR_LMS_SIGNATURE_INVALID
            | CaliptraError::RUNTIME_AUTH_MANIFEST_OWNER_ECC_SIGNATURE_INVALID
            | CaliptraError::RUNTIME_AUTH_MANIFEST_OWNER_LMS_SIGNATURE_INVALID
            | CaliptraError::RUNTIME_AUTH_MANIFEST_LMS_VENDOR_PUB_KEY_INVALID
            | CaliptraError::RUNTIME_AUTH_MANIFEST_LMS_OWNER_PUB_KEY_INVALID
            | CaliptraError::RUNTIME_AUTH_MANIFEST_MLDSA_VENDOR_PUB_KEY_READ_FAILED
            | CaliptraError::RUNTIME_AUTH_MANIFEST_MLDSA_VENDOR_SIG_READ_FAILED
            | CaliptraError::RUNTIME_AUTH_MANIFEST_MLDSA_VENDOR_SIG_INVALID
            | CaliptraError::RUNTIME_AUTH_MANIFEST_MLDSA_OWNER_PUB_KEY_READ_FAILED
            | CaliptraError::RUNTIME_AUTH_MANIFEST_MLDSA_OWNER_SIG_READ_FAILED
            | CaliptraError::RUNTIME_AUTH_MANIFEST_MLDSA_OWNER_SIG_INVALID
            | CaliptraError::RUNTIME_AUTH_MANIFEST_INVALID_PQC_KEY_TYPE_IN_FUSE
            | CaliptraError::RUNTIME_AUTH_MANIFEST_INVALID_PQC_KEY_TYPE
            | CaliptraError::RUNTIME_AUTH_MANIFEST_PQC_KEY_TYPE_MISMATCH
            | CaliptraError::RUNTIME_AUTH_MANIFEST_UEID_MISMATCH => {
                Self::RECOVERY_REASON_KEY_MANIFEST_AUTHENTICATION_FAILURE
            }
            _ => Self::RECOVERY_REASON_CORRUPTED_CRITICAL_DATA,
        }
    }

    /// Returns a register block that can be used to read
    /// registers from this peripheral, but cannot write.
    #[inline(always)]
    pub fn with_regs<T, F>(&self, f: F) -> CaliptraResult<T>
    where
        F: FnOnce(I3CRegisterBlock<&DmaMmio>) -> T,
    {
        let mmio = DmaMmio::new(self.recovery_base, self.dma);
        // SAFETY: we aren't referencing memory directly
        let regs = unsafe {
            I3CRegisterBlock::new_with_mmio(
                // substract the recovery offset since all recovery registers are relative to 0 but need to be relative to 0x100
                core::ptr::null_mut::<u32>()
                    .wrapping_sub(Self::RECOVERY_REGISTER_OFFSET / core::mem::size_of::<u32>()),
                &mmio,
            )
        };
        let t = f(regs);
        mmio.check_error(t)
    }

    /// Return a register block that can be used to read and
    /// write this peripheral's registers.
    #[inline(always)]
    pub fn with_regs_mut<T, F>(&self, f: F) -> CaliptraResult<T>
    where
        F: FnOnce(I3CRegisterBlock<&DmaMmio>) -> T,
    {
        let mmio = DmaMmio::new(self.recovery_base, self.dma);
        // SAFETY: we aren't referencing memory directly
        let regs = unsafe {
            I3CRegisterBlock::new_with_mmio(
                // substract the recovery offset since all recovery registers are relative to 0 but need to be relative to 0x100
                core::ptr::null_mut::<u32>()
                    .wrapping_sub(Self::RECOVERY_REGISTER_OFFSET / core::mem::size_of::<u32>()),
                &mmio,
            )
        };
        let t = f(regs);
        mmio.check_error(t)
    }

    fn with_sha_acc<T, F>(&self, f: F) -> CaliptraResult<T>
    where
        F: FnOnce(&ShaAccRegisterBlock<&DmaMmio>) -> CaliptraResult<T>,
    {
        let mmio = DmaMmio::new(self.caliptra_base, self.dma);
        // SAFETY: we aren't referencing memory directly
        let regs = unsafe {
            ShaAccRegisterBlock::new_with_mmio(
                // add the accelerator offset since all registers are relative to 0x2100 but need to be relative to 0x0
                core::ptr::null_mut::<u32>()
                    .wrapping_add(Self::SHA_ACC_OFFSET / core::mem::size_of::<u32>()),
                &mmio,
            )
        };
        if regs.lock().read().lock() {
            return Err(CaliptraError::DRIVER_DMA_SHA_ACCELERATOR_NOT_LOCKED);
        }
        let res = f(&regs);
        // Release the SHA accelerator lock over DMA on every exit path (including
        // Err from f), because CPU-side Drop uses the wrong AXI user and cannot release it.
        regs.lock().write(|w| w.lock(true));
        mmio.check_error(res)?
    }

    /// Like [`Self::with_sha_acc`], but neither takes nor releases the SHA
    /// accelerator lock, for a stream that holds it across calls.
    #[cfg(feature = "runtime")]
    fn with_sha_acc_regs<T, F>(&self, f: F) -> CaliptraResult<T>
    where
        F: FnOnce(&ShaAccRegisterBlock<&DmaMmio>) -> CaliptraResult<T>,
    {
        let mmio = DmaMmio::new(self.caliptra_base, self.dma);
        // SAFETY: we aren't referencing memory directly
        let regs = unsafe {
            ShaAccRegisterBlock::new_with_mmio(
                // add the accelerator offset since all registers are relative to 0x2100 but need to be relative to 0x0
                core::ptr::null_mut::<u32>()
                    .wrapping_add(Self::SHA_ACC_OFFSET / core::mem::size_of::<u32>()),
                &mmio,
            )
        };
        let res = f(&regs);
        mmio.check_error(res)?
    }

    /// Returns the appropriate block mode for the given AXI address.
    fn block_mode_for_addr(&self, addr: AxiAddr) -> BlockMode {
        if addr == self.recovery_base + Self::INDIRECT_FIFO_DATA_OFFSET {
            BlockMode::RecoveryIndirectFifoData
        } else {
            BlockMode::Other
        }
    }

    fn transfer_payload_to_mbox(
        &self,
        read_addr: AxiAddr,
        payload_len_bytes: u32,
        fixed_addr: bool,
        offset: u32,
    ) -> CaliptraResult<()> {
        let read_transaction = DmaReadTransaction {
            read_addr,
            fixed_addr,
            length: payload_len_bytes,
            target: DmaReadTarget::Mbox(offset),
            aes_mode: false,
            aes_gcm: false,
            block_mode: self.block_mode_for_addr(read_addr),
        };
        self.exec_dma_read(read_transaction)?;
        Ok(())
    }

    // Downloads an image from the recovery interface to the mailbox SRAM.
    pub fn download_image_to_mbox(&self, fw_image_index: u32) -> CaliptraResult<u32> {
        let image_size_bytes = self.request_image(fw_image_index)?;
        // Transfer the image from the recovery interface to the mailbox SRAM.
        let addr = self.recovery_base + Self::INDIRECT_FIFO_DATA_OFFSET;
        self.transfer_payload_to_mbox(addr, image_size_bytes, true, 0)?;
        cprintln!("[dma-recovery] Waiting for activation");
        self.wait_for_activation()?;
        // Set the RECOVERY_STATUS register 'Device Recovery Status' field to 0x2 ('Booting recovery image').
        self.set_recovery_status(Self::RECOVERY_STATUS_BOOTING_RECOVERY_IMAGE, fw_image_index)?;
        Ok(image_size_bytes)
    }

    pub fn wait_for_activation(&self) -> CaliptraResult<()> {
        self.with_regs_mut(|regs_mut| {
            let recovery = regs_mut.sec_fw_recovery_if();
            // Set device status to 'Recovery Pending (waiting for activation)'.
            recovery
                .device_status_0()
                .modify(|val| val.dev_status(Self::DEVICE_STATUS_PENDING));

            // Read RECOVERY_CTRL register 'Activate Recovery Image' field for 'Activate Recovery Image' (0xF) command.
            while recovery.recovery_ctrl().read().activate_rec_img()
                != Self::ACTIVATE_RECOVERY_IMAGE_CMD
            {}
        })
    }

    // Downloads an image from the recovery interface to the MCU SRAM.
    pub fn download_image_to_mcu(
        &self,
        fw_image_index: u32,
        aes_mode: AesDmaMode,
    ) -> CaliptraResult<u32> {
        let image_size_bytes = self.request_image(fw_image_index)?;
        let addr = self.recovery_base + Self::INDIRECT_FIFO_DATA_OFFSET;
        self.transfer_payload_to_axi(
            addr,
            image_size_bytes,
            self.mci_base + MCU_SRAM_OFFSET,
            true,
            false,
            aes_mode,
        )?;
        self.wait_for_activation()?;
        // Set the RECOVERY_STATUS:Byte0 Bit[3:0] to 0x2 ('Booting recovery image').
        self.set_recovery_status(Self::RECOVERY_STATUS_BOOTING_RECOVERY_IMAGE, fw_image_index)?;
        Ok(image_size_bytes)
    }

    // Downloads an image from the recovery interface to caliptra using FIFO.
    pub fn download_image_to_caliptra(
        &self,
        fw_image_index: u32,
        buffer: &mut [u32],
    ) -> CaliptraResult<u32> {
        let image_size_bytes = self.request_image(fw_image_index)?;
        // Transfer the image from the recovery interface via AHB FIFO.
        let addr = self.recovery_base + Self::INDIRECT_FIFO_DATA_OFFSET;

        #[cfg(any(feature = "fpga_realtime", feature = "fpga_subsystem"))]
        {
            // FPGA implementation: wait payload available and read dword by dword
            let total_words = image_size_bytes as usize / 4;
            let words_to_keep = total_words.min(buffer.len());
            for word in buffer.iter_mut().take(words_to_keep) {
                while !self.dma.payload_available() {}
                *word = self.dma.read_dword(addr);
            }
            // Drain any excess words beyond buffer capacity
            for _ in words_to_keep..total_words {
                while !self.dma.payload_available() {}
                let _ = self.dma.read_dword(addr);
            }
        }

        #[cfg(not(any(feature = "fpga_realtime", feature = "fpga_subsystem")))]
        {
            // Read the full image from the FIFO to avoid leaving it in a bad state
            let read_transaction = DmaReadTransaction {
                read_addr: addr,
                fixed_addr: true,
                length: image_size_bytes,
                target: DmaReadTarget::AhbFifo,
                aes_mode: false,
                aes_gcm: false,
                block_mode: BlockMode::RecoveryIndirectFifoData,
            };

            self.dma.flush();
            self.dma.setup_dma_read(read_transaction);
            // Read into buffer up to its capacity
            let words_to_keep = (image_size_bytes as usize / 4).min(buffer.len());
            self.dma.dma_read_fifo(&mut buffer[..words_to_keep]);
            // Drain any excess words beyond buffer capacity
            let total_words = image_size_bytes as usize / 4;
            if total_words > words_to_keep {
                let mut discard = [0u32; 1];
                for _ in 0..(total_words - words_to_keep) {
                    self.dma.dma_read_fifo(&mut discard);
                }
            }
            self.dma.wait_for_dma_complete();
        }

        cprintln!("[dma-recovery] Waiting for activation");
        self.wait_for_activation()?;
        // Set the RECOVERY_STATUS register 'Device Recovery Status' field to 0x2 ('Booting recovery image').
        self.set_recovery_status(Self::RECOVERY_STATUS_BOOTING_RECOVERY_IMAGE, 0)?;
        Ok(image_size_bytes)
    }

    /// Load data from MCU SRAM to a provided buffer
    ///
    /// # Arguments
    ///
    /// * `offset` - Offset within MCU SRAM to read from
    /// * `buffer` - Buffer to store the read data
    ///
    pub fn load_from_mcu_to_buffer(&self, offset: u64, buffer: &mut [u32]) -> CaliptraResult<()> {
        let source_addr = self
            .mci_base
            .checked_offset(MCU_SRAM_OFFSET, 0)?
            .checked_offset(offset, core::mem::size_of_val(buffer) as u64)?;
        self.dma.read_buffer(source_addr, buffer);
        Ok(())
    }

    // Request the recovery interface load an image.
    pub fn request_image(&self, fw_image_index: u32) -> CaliptraResult<u32> {
        cprintln!(
            "[dma-recovery] Requesting recovery image {}",
            fw_image_index
        );

        self.with_regs_mut(|regs_mut| {
            let recovery = regs_mut.sec_fw_recovery_if();
            // Set PROT_CAP2.AGENT_CAPS
            // - Bit0  to 1 ('Device ID support')
            // - Bit4  to 1 ('Device Status support')
            // - Bit5  to 1 ('Recovery memory access / INDIRECT_CTRL support')
            // - Bit7  to 1 ('Push C-image support')
            // - Bit9  to 1 ('Hardware Status support')
            // - Bit11 to 1 ('Flashless boot')
            // - Bit12 to 1 ('FIFO CMS support')
            // Set PROT_CAP2.REC_PROT_VERSION to 0x101 (1.1).
            recovery.prot_cap_2().modify(|val| {
                val.agent_caps(
                    Self::PROT_CAP2_DEVICE_ID_SUPPORT // mandatory
                        | Self::PROT_CAP2_DEVICE_STATUS_SUPPORT // mandatory
                        | Self::PROT_CAP2_RECOVERY_MEMORY_ACCESS_SUPPORT
                        | Self::PROT_CAP2_FIFO_CMS_SUPPORT
                        | Self::PROT_CAP2_HW_STATUS_SUPPORT
                        | Self::PROT_CAP2_FLASHLESS_BOOT_VALUE
                        | Self::PROT_CAP2_PUSH_C_IMAGE_SUPPORT,
                )
                .rec_prot_version(0x101) // 1.1
            });

            // Set DEVICE_STATUS:Byte0 to 0x3 ('Recovery mode - ready to accept recovery image').
            // Set DEVICE_STATUS:Byte[2:3] to 0x12 ('Recovery Reason Codes' 0x12 - Flashless/Streaming Boot (FSB)).
            cprintln!(
                "[dma-recovery] Set device status {}",
                Self::DEVICE_STATUS_READY_TO_ACCEPT_RECOVERY_IMAGE_VALUE
            );
            recovery.device_status_0().modify(|val| {
                val.rec_reason_code(Self::RECOVERY_REASON_FLASHLESS_STREAMING_BOOT)
                    .dev_status(Self::DEVICE_STATUS_READY_TO_ACCEPT_RECOVERY_IMAGE_VALUE)
            });

            // Set RECOVERY_STATUS register 'Device Recovery Status' field to 0x1 ('Awaiting recovery image')
            // and 'Recovery Image Index' to recovery image index.
            recovery.recovery_status().modify(|recovery_status_val| {
                recovery_status_val
                    .rec_img_index(fw_image_index)
                    .dev_rec_status(Self::RECOVERY_STATUS_AWAITING_RECOVERY_IMAGE)
            });
        })?;

        // Loop on the 'payload_available' signal for the recovery image details to be available.
        while !self.dma.payload_available() {}
        let image_size_bytes = self.with_regs_mut(|regs_mut| {
            let recovery = regs_mut.sec_fw_recovery_if();

            // Read the image size from INDIRECT_FIFO_CTRL1 register. Image size is in DWORDs.
            let image_size_dwords = recovery.indirect_fifo_ctrl_1().read();
            let image_size_bytes = image_size_dwords * size_of::<u32>() as u32;
            cprintln!(
                "[dma-recovery] Payload available, {} bytes",
                image_size_bytes
            );
            Ok::<u32, CaliptraError>(image_size_bytes)
        })??;

        Ok(image_size_bytes)
    }

    pub fn set_recovery_status(&self, status: u32, image_idx: u32) -> CaliptraResult<()> {
        self.with_regs_mut(|regs_mut| {
            let recovery = regs_mut.sec_fw_recovery_if();
            recovery.recovery_status().modify(|recovery_status_val| {
                recovery_status_val
                    .rec_img_index(image_idx)
                    .dev_rec_status(status)
            });
        })
    }

    pub fn set_device_status(&self, status: u32) -> CaliptraResult<()> {
        self.with_regs_mut(|regs_mut| {
            let recovery = regs_mut.sec_fw_recovery_if();
            recovery
                .device_status_0()
                .modify(|device_status_val| device_status_val.dev_status(status));
        })
    }

    pub fn set_device_status_with_recovery_reason(
        &self,
        status: u32,
        recovery_reason: u32,
    ) -> CaliptraResult<()> {
        self.with_regs_mut(|regs_mut| {
            let recovery = regs_mut.sec_fw_recovery_if();
            recovery.device_status_0().modify(|device_status_val| {
                device_status_val
                    .dev_status(status)
                    .rec_reason_code(recovery_reason)
            });
        })
    }

    pub fn set_boot_failure_reason(&self, recovery_reason: u32) -> CaliptraResult<()> {
        self.set_device_status_with_recovery_reason(
            Self::DEVICE_STATUS_BOOT_FAILURE,
            recovery_reason,
        )
    }

    pub fn reset_indirect_fifo_ctrl(&self) -> CaliptraResult<()> {
        self.with_regs_mut(|regs_mut| {
            let recovery = regs_mut.sec_fw_recovery_if();
            recovery
                .indirect_fifo_ctrl_0()
                .modify(|val| val.reset(Self::RESET_VAL));
        })
    }

    /// Wait for the payload_available signal to deassert.
    pub fn wait_for_payload_not_available(&self) {
        while self.dma.payload_available() {}
    }

    pub fn reset_recovery_ctrl_activate_rec_img(&self) -> CaliptraResult<()> {
        self.with_regs_mut(|regs_mut| {
            let recovery = regs_mut.sec_fw_recovery_if();
            recovery
                .recovery_ctrl()
                .modify(|recovery_ctrl_val| recovery_ctrl_val.activate_rec_img(Self::RESET_VAL));
        })
    }

    pub fn transfer_payload_to_axi(
        &self,
        read_addr: AxiAddr,
        payload_len_bytes: u32,
        write_addr: AxiAddr,
        read_fixed_addr: bool,
        write_fixed_addr: bool,
        aes_mode: AesDmaMode,
    ) -> CaliptraResult<()> {
        let read_transaction = DmaReadTransaction {
            read_addr,
            fixed_addr: read_fixed_addr,
            length: payload_len_bytes,
            target: DmaReadTarget::AxiWr(write_addr, write_fixed_addr),
            aes_mode: aes_mode.aes(),
            aes_gcm: aes_mode.gcm(),
            block_mode: self.block_mode_for_addr(read_addr),
        };
        self.exec_dma_read(read_transaction)?;
        Ok(())
    }

    // TODO: remove this when the FPGA can do fixed burst transfers
    #[cfg(any(feature = "fpga_realtime", feature = "fpga_subsystem"))]
    fn exec_dma_read(&self, read_transaction: DmaReadTransaction) -> CaliptraResult<()> {
        // When AES mode is requested, use a single DMA transfer so data flows
        // through the AES engine as one continuous stream.  AES-GCM requires
        // this because the cipher maintains counter and GHASH state across
        // blocks — breaking it into per-dword transfers with flush() in
        // between would reset the pipeline.
        if read_transaction.aes_mode || read_transaction.aes_gcm {
            self.dma.flush();
            self.dma.setup_dma_read(read_transaction);
            self.dma.wait_for_dma_complete();
            return Ok(());
        }

        // On the Xilinx FPGA, multi-dword AXI bursts (AxBURST = FIXED) to or
        // from a fixed AXI address lock up the AXI interconnect unless
        // throttled by the AES engine. Dispatch each (fixed_addr, target)
        // combination to use hardware bursts for incrementing AXI endpoints
        // and single-beat 4-byte transfers for fixed AXI endpoints.
        self.dma.flush();
        match (read_transaction.fixed_addr, &read_transaction.target) {
            (false, &DmaReadTarget::AxiWr(dst_addr, false)) => {
                self.exec_dma_read_burst(&read_transaction, dst_addr);
            }
            (false, &DmaReadTarget::AxiWr(dst_addr, true)) => {
                self.exec_dma_read_to_fixed_axi(&read_transaction, dst_addr);
            }
            (true, &DmaReadTarget::AxiWr(dst_addr, false)) => {
                self.exec_dma_read_from_fixed_axi(&read_transaction, dst_addr);
            }
            (true, &DmaReadTarget::Mbox(mbox_offset)) => {
                self.exec_dma_read_from_fixed_to_mbox(&read_transaction, mbox_offset);
            }
            (true, &DmaReadTarget::AxiWr(dst_addr, true)) => {
                for _ in (0..read_transaction.length).step_by(4) {
                    if matches!(
                        read_transaction.block_mode,
                        BlockMode::RecoveryIndirectFifoData
                    ) {
                        while !self.dma.payload_available() {}
                    }
                    let word = self.dma.read_dword(read_transaction.read_addr);
                    self.dma.write_dword(dst_addr, word);
                }
            }
            (false, &DmaReadTarget::Mbox(mbox_offset)) => {
                for i in (0..read_transaction.length).step_by(4) {
                    let rd_tx = DmaReadTransaction {
                        read_addr: read_transaction.read_addr + i,
                        fixed_addr: false,
                        length: 4,
                        target: DmaReadTarget::Mbox(mbox_offset + i),
                        aes_mode: false,
                        aes_gcm: false,
                        block_mode: read_transaction.block_mode,
                    };
                    self.dma.flush();
                    self.dma.setup_dma_read(rd_tx);
                    self.dma.wait_for_dma_complete();
                }
            }
            (_, &DmaReadTarget::AhbFifo) => {
                return Err(CaliptraError::DRIVER_DMA_SHA_ACCELERATOR_NOT_LOCKED);
            }
        }
        Ok(())
    }

    #[cfg(any(feature = "fpga_realtime", feature = "fpga_subsystem"))]
    fn wait_dma_idle(dma: &RegisterBlock<RealMmioMut>) {
        loop {
            let status = dma.status0().read();
            if status.error() {
                let error_type = dma.intr_block_rf().error_internal_intr_r().read();
                cprintln!("DMA error! ({:?})", u32::from(error_type));
            }
            if !status.busy() {
                break;
            }
        }
    }

    /// FPGA hardware burst path for DMA reads where both source and destination
    /// use incrementing AXI addresses (`!fixed_addr` and `AxiWr(_, false)`).
    ///
    /// Splits transfers larger than [`Self::DMA_MAX_XFER_SIZE`] (1 MiB) into
    /// chunks so callers such as `activate_firmware` are not limited by the
    /// hardware `byte_count` maximum.
    #[cfg(any(feature = "fpga_realtime", feature = "fpga_subsystem"))]
    fn exec_dma_read_burst(&self, read_transaction: &DmaReadTransaction, dst_addr: AxiAddr) {
        for offset in (0..read_transaction.length).step_by(Self::DMA_MAX_XFER_SIZE as usize) {
            let chunk = (read_transaction.length - offset).min(Self::DMA_MAX_XFER_SIZE);
            let tx = DmaReadTransaction {
                read_addr: read_transaction.read_addr + offset,
                fixed_addr: false,
                length: chunk,
                target: DmaReadTarget::AxiWr(dst_addr + offset, false),
                aes_mode: false,
                aes_gcm: false,
                block_mode: read_transaction.block_mode,
            };
            self.dma.flush();
            self.dma.setup_dma_read(tx);
            self.dma.wait_for_dma_complete();
        }
    }

    /// FPGA workaround for DMA reads from a non-fixed AXI source (e.g. MCU SRAM)
    /// to a fixed AXI destination (e.g. SHA accelerator `datain`).
    ///
    /// Burst-reads up to 64 dwords at a time from the incrementing source address
    /// into a stack buffer, then pushes each dword as a single-beat 4-byte DMA
    /// write to `dst_addr` with the DMA address/size registers pre-programmed.
    #[cfg(any(feature = "fpga_realtime", feature = "fpga_subsystem"))]
    fn exec_dma_read_to_fixed_axi(&self, read_transaction: &DmaReadTransaction, dst_addr: AxiAddr) {
        let total_dwords = (read_transaction.length as usize).div_ceil(4);
        let mut dword_offset = 0usize;
        let mut buf = [0u32; 64];
        while dword_offset < total_dwords {
            let max_batch = (total_dwords - dword_offset).min(buf.len());
            let byte_offset = (dword_offset * 4) as u32;
            self.dma.read_buffer(
                read_transaction.read_addr + byte_offset,
                &mut buf[..max_batch],
            );
            self.dma.with_dma(|dma| {
                dma.dst_addr_l().write(|_| dst_addr.lo);
                dma.dst_addr_h().write(|_| dst_addr.hi);
                dma.src_addr_l().write(|_| 0);
                dma.src_addr_h().write(|_| 0);
                dma.byte_count().write(|_| 4);
                // Block size is always 0 for DMA writes (WrRouteE::AhbFifo).
                dma.block_size().write(|f| f.size(0));
                for word in &buf[..max_batch] {
                    dma.ctrl().write(|c| {
                        c.wr_route(|_| WrRouteE::AhbFifo)
                            .rd_route(|_| RdRouteE::Disable)
                            .go(true)
                    });
                    dma.write_data().write(|_| *word);
                    Self::wait_dma_idle(&dma);
                }
            });
            dword_offset += max_batch;
        }
    }

    /// FPGA workaround for DMA reads from a fixed AXI source (e.g. I3C
    /// `INDIRECT_FIFO_DATA`) to a non-fixed AXI destination (e.g. MCU SRAM).
    ///
    /// Reads up to 64 dwords from the fixed source address using single-beat
    /// 4-byte DMA reads with pre-programmed address/size registers, then
    /// burst-writes the batch to `dst_addr + byte_offset`.
    #[cfg(any(feature = "fpga_realtime", feature = "fpga_subsystem"))]
    fn exec_dma_read_from_fixed_axi(
        &self,
        read_transaction: &DmaReadTransaction,
        dst_addr: AxiAddr,
    ) {
        let total_dwords = (read_transaction.length as usize).div_ceil(4);
        let mut dword_offset = 0usize;
        let mut buf = [0u32; 64];
        let wait_payload = matches!(
            read_transaction.block_mode,
            BlockMode::RecoveryIndirectFifoData
        );
        let block_size = read_transaction.block_size();
        while dword_offset < total_dwords {
            let max_batch = (total_dwords - dword_offset).min(buf.len());
            let byte_offset = (dword_offset * 4) as u32;
            self.dma.with_dma(|dma| {
                dma.src_addr_l().write(|_| read_transaction.read_addr.lo);
                dma.src_addr_h().write(|_| read_transaction.read_addr.hi);
                dma.dst_addr_l().write(|_| 0);
                dma.dst_addr_h().write(|_| 0);
                dma.byte_count().write(|_| 4);
                dma.block_size().write(|f| f.size(block_size));
                for item in &mut buf[..max_batch] {
                    if wait_payload {
                        while !dma.status0().read().payload_available() {}
                    }
                    dma.ctrl().write(|c| {
                        c.rd_route(|_| RdRouteE::AhbFifo)
                            .wr_route(|_| WrRouteE::Disable)
                            .go(true)
                    });
                    while dma.status0().read().fifo_depth() == 0 {}
                    *item = dma.read_data().read();
                    Self::wait_dma_idle(&dma);
                }
            });
            self.dma
                .write_buffer(dst_addr + byte_offset, &buf[..max_batch]);
            dword_offset += max_batch;
        }
    }

    /// FPGA workaround for DMA reads from a fixed AXI source (e.g. I3C
    /// `INDIRECT_FIFO_DATA`) to Caliptra mailbox SRAM (`DmaReadTarget::Mbox`).
    ///
    /// Pre-programs the invariant DMA source/size registers once and issues
    /// single-beat 4-byte DMA reads to `mbox_offset + i`.
    #[cfg(any(feature = "fpga_realtime", feature = "fpga_subsystem"))]
    fn exec_dma_read_from_fixed_to_mbox(
        &self,
        read_transaction: &DmaReadTransaction,
        mbox_offset: u32,
    ) {
        let wait_payload = matches!(
            read_transaction.block_mode,
            BlockMode::RecoveryIndirectFifoData
        );
        let block_size = read_transaction.block_size();
        self.dma.with_dma(|dma| {
            dma.src_addr_l().write(|_| read_transaction.read_addr.lo);
            dma.src_addr_h().write(|_| read_transaction.read_addr.hi);
            dma.dst_addr_h().write(|_| 0);
            dma.byte_count().write(|_| 4);
            dma.block_size().write(|f| f.size(block_size));
            for i in (0..read_transaction.length).step_by(4) {
                if wait_payload {
                    while !dma.status0().read().payload_available() {}
                }
                dma.dst_addr_l().write(|_| mbox_offset + i);
                dma.ctrl().write(|c| {
                    c.rd_route(|_| RdRouteE::Mbox)
                        .wr_route(|_| WrRouteE::Disable)
                        .go(true)
                });
                Self::wait_dma_idle(&dma);
            }
        });
    }

    #[cfg(not(any(feature = "fpga_realtime", feature = "fpga_subsystem")))]
    fn exec_dma_read(&self, read_transaction: DmaReadTransaction) -> CaliptraResult<()> {
        self.dma.flush();
        self.dma.setup_dma_read(read_transaction);
        self.dma.wait_for_dma_complete();
        Ok(())
    }

    pub fn sha384_mcu_sram(
        &self,
        sha_acc: &'a mut Sha2_512_384Acc,
        base: u32,
        length: u32,
        aes_mode: AesDmaMode,
    ) -> CaliptraResult<Array4x12> {
        let source = self
            .mci_base
            .checked_offset(MCU_SRAM_OFFSET, 0)?
            .checked_offset(base as u64, length as u64)?;
        self.sha384_image(sha_acc, source, length, aes_mode)
    }

    pub fn sha512_mcu_sram(
        &self,
        sha_acc: &'a mut Sha2_512_384Acc,
        base: u32,
        length: u32,
        aes_mode: AesDmaMode,
    ) -> CaliptraResult<Array4x16> {
        let source = self
            .mci_base
            .checked_offset(MCU_SRAM_OFFSET, 0)?
            .checked_offset(base as u64, length as u64)?;
        self.sha512_image(sha_acc, source, length, aes_mode)
    }

    /// Feed `length` bytes from `source` into the SHA accelerator's `datain`
    /// (`write_addr`) in <= [`DMA_MAX_XFER_SIZE`] chunks; the digest matches a
    /// single transfer. AES cannot be chunked (its cipher context is
    /// per-DMA-command), so an AES payload is sent as a single transfer and is
    /// therefore limited to [`DMA_MAX_XFER_SIZE`]; a larger AES payload is
    /// rejected.
    fn chunked_sha_datain(
        &self,
        source: AxiAddr,
        length: u32,
        write_addr: AxiAddr,
        aes_mode: AesDmaMode,
    ) -> CaliptraResult<()> {
        if aes_mode.aes() {
            if length > Self::DMA_MAX_XFER_SIZE {
                return Err(CaliptraError::DRIVER_DMA_AES_CHUNKING_UNSUPPORTED);
            }
            return self.transfer_payload_to_axi(source, length, write_addr, false, true, aes_mode);
        }

        for offset in (0..length).step_by(Self::DMA_MAX_XFER_SIZE as usize) {
            let chunk = (length - offset).min(Self::DMA_MAX_XFER_SIZE);
            // `source` advances per chunk; `write_addr` (datain) stays fixed.
            self.transfer_payload_to_axi(
                source + offset,
                chunk,
                write_addr,
                false,
                true,
                AesDmaMode::None,
            )?;
        }
        Ok(())
    }

    pub fn sha384_image(
        &self,
        sha_acc: &'a mut Sha2_512_384Acc,
        source: AxiAddr,
        length: u32,
        aes_mode: AesDmaMode,
    ) -> CaliptraResult<Array4x12> {
        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            crate::FipsTestHook::error_if_hook_set(crate::FipsTestHook::SHA384_DIGEST_FAILURE)?
        }

        let source = source.checked_offset(0, length as u64)?;

        // the hardware does not support hashing an empty stream
        if length == 0 {
            return Ok(SHA384_EMPTY);
        }

        // This is tricky, because we need to lock and write to several registers over DMA
        // so that the AXI user is set correctly, but we want the guarantees of the
        // Sha2_512_384Acc without making that too generic.

        // Lock the SHA accelerator to ensure that the AXI user is set to the DMA user.
        self.with_sha_acc(|dma_sha| {
            // we only use the raw SHA accelerator driver to get the digest at the end.
            let mut acc_op = sha_acc
                .try_start_operation(ShaAccLockState::AssumedLocked)?
                .ok_or(CaliptraError::RUNTIME_INTERNAL)?;

            dma_sha.mode().write(|w| {
                w.endian_toggle(false) // false means swap endianness to match SHA engine
                    .mode(|_| ShaCmdE::ShaStream384)
            });

            dma_sha.dlen().write(|_| length);

            // Safety: the dma_sha is relative to 0, so we can use it to get the offset of the data in register.
            let write_addr = self.caliptra_base + (dma_sha.datain().ptr as u32 as u64);

            // feed the data into the SHA accelerator (split into <= 1 MiB
            // DMA transfers; dlen/execute cover the full length).
            self.chunked_sha_datain(source, length, write_addr, aes_mode)?;

            dma_sha.execute().write(|w| w.execute(true));

            let mut digest = Array4x12::default();

            // this is read-only so is safe to do with acc_op
            acc_op.stream_wait_for_done_384(&mut digest)?;
            drop(acc_op);

            #[cfg(feature = "fips-test-hooks")]
            let digest = unsafe {
                crate::FipsTestHook::corrupt_data_if_hook_set(
                    crate::FipsTestHook::SHA384_CORRUPT_DIGEST,
                    &digest,
                )
            };

            Ok(digest)
        })
    }

    /// Hash an image using one four-byte DMA command per source word.
    /// The source range must be four-byte aligned and fit in the AXI address space.
    #[cfg(feature = "runtime")]
    pub fn sha384_image_single_dword(
        &self,
        sha_acc: &'a mut Sha2_512_384Acc,
        source: AxiAddr,
        length: u32,
    ) -> CaliptraResult<Array4x12> {
        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            crate::FipsTestHook::error_if_hook_set(crate::FipsTestHook::SHA384_DIGEST_FAILURE)?
        }

        let source = source.checked_offset(0, length as u64)?;

        if length == 0 {
            return Ok(SHA384_EMPTY);
        }
        if ((source.lo | length) & (DMA_SINGLE_DWORD_XFER_SIZE - 1)) != 0 {
            return Err(CaliptraError::DRIVER_DMA_TRANSACTION_ERROR);
        }

        self.with_sha_acc(|dma_sha| {
            let mut acc_op = sha_acc
                .try_start_operation(ShaAccLockState::AssumedLocked)?
                .ok_or(CaliptraError::RUNTIME_INTERNAL)?;

            dma_sha
                .mode()
                .write(|w| w.endian_toggle(false).mode(|_| ShaCmdE::ShaStream384));
            dma_sha.dlen().write(|_| length);

            // Safety: the dma_sha is relative to 0, so we can use it to get the offset of the data in register.
            let write_addr = self.caliptra_base + (dma_sha.datain().ptr as u32 as u64);

            for offset in (0..length).step_by(DMA_SINGLE_DWORD_XFER_SIZE as usize) {
                self.transfer_payload_to_axi(
                    source + offset,
                    DMA_SINGLE_DWORD_XFER_SIZE,
                    write_addr,
                    false,
                    true,
                    AesDmaMode::None,
                )?;
            }

            dma_sha.execute().write(|w| w.execute(true));

            let mut digest = Array4x12::default();
            acc_op.stream_wait_for_done_384(&mut digest)?;
            drop(acc_op);

            #[cfg(feature = "fips-test-hooks")]
            let digest = unsafe {
                crate::FipsTestHook::corrupt_data_if_hook_set(
                    crate::FipsTestHook::SHA384_CORRUPT_DIGEST,
                    &digest,
                )
            };

            Ok(digest)
        })
    }

    pub fn sha512_image(
        &self,
        sha_acc: &'a mut Sha2_512_384Acc,
        source: AxiAddr,
        length: u32,
        aes_mode: AesDmaMode,
    ) -> CaliptraResult<Array4x16> {
        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            crate::FipsTestHook::error_if_hook_set(
                crate::FipsTestHook::SHA2_512_384_ACC_DIGEST_512_FAILURE,
            )?
        }

        let source = source.checked_offset(0, length as u64)?;

        // This is tricky, because we need to lock and write to several registers over DMA
        // so that the AXI user is set correctly, but we want the guarantees of the
        // Sha2_512_384Acc without making that too generic.

        // Lock the SHA accelerator to ensure that the AXI user is set to the DMA user.
        self.with_sha_acc(|dma_sha| {
            // we only use the raw SHA accelerator driver to get the digest at the end.
            let mut acc_op = sha_acc
                .try_start_operation(ShaAccLockState::AssumedLocked)?
                .ok_or(CaliptraError::RUNTIME_INTERNAL)?;

            dma_sha.mode().write(|w| {
                w.endian_toggle(false) // false means swap endianness to match SHA engine
                    .mode(|_| ShaCmdE::ShaStream512)
            });
            dma_sha.dlen().write(|_| length);
            // Safety: the dma_sha is relative to 0, so we can use it to get the offset of the data in register.
            let write_addr = self.caliptra_base + (dma_sha.datain().ptr as u32 as u64);

            // stream the data in to the SHA accelerator
            cprintln!(
                "[dma-image] SHA512 image digest calculation: source = {:08x}{:08x}, length = {}",
                source.hi,
                source.lo,
                length
            );

            // feed the data into the SHA accelerator (split into <= 1 MiB
            // DMA transfers; dlen/execute cover the full length).
            self.chunked_sha_datain(source, length, write_addr, aes_mode)?;

            dma_sha.execute().write(|w| w.execute(true));

            let mut digest = Array4x16::default();
            acc_op.stream_wait_for_done_512(&mut digest)?;
            drop(acc_op);

            #[cfg(feature = "fips-test-hooks")]
            let digest = unsafe {
                crate::FipsTestHook::corrupt_data_if_hook_set(
                    crate::FipsTestHook::SHA2_512_384_ACC_CORRUPT_DIGEST_512,
                    &digest,
                )
            };

            Ok(digest)
        })
    }

    /// Start a SHA accelerator stream that is fed over several calls.
    ///
    /// Locks the accelerator for Caliptra's DMA, selects the stream mode and
    /// feeds `length` bytes from `source` (`length` may be 0). The returned
    /// [`DmaShaStream`] stands for the lock: only [`Self::sha_stream_finish`]
    /// and [`Self::sha_stream_abort`] consume it, and they release the lock.
    /// The uC cannot release a lock held by the DMA, so the caller must keep
    /// the token until the stream ends. If feeding fails, the lock is released
    /// before the error is returned.
    #[cfg(feature = "runtime")]
    pub fn sha_stream_start(
        &self,
        mode: DmaShaStreamMode,
        source: AxiAddr,
        length: u32,
    ) -> CaliptraResult<DmaShaStream> {
        let cmd = match mode {
            DmaShaStreamMode::Sha384 => ShaCmdE::ShaStream384,
            DmaShaStreamMode::Sha512 => ShaCmdE::ShaStream512,
        };

        // Reading LOCK as 0 acquires it for the DMA AXI user.
        let acquired = self.with_sha_acc_regs(|dma_sha| {
            if dma_sha.lock().read().lock() {
                return Ok(false);
            }
            // false means swap endianness to match SHA engine
            dma_sha
                .mode()
                .write(|w| w.endian_toggle(false).mode(|_| cmd));
            Ok(true)
        });
        let stream = DmaShaStream { mode, total: 0 };
        match acquired {
            Ok(true) => {}
            Ok(false) => return Err(CaliptraError::DRIVER_DMA_SHA_ACCELERATOR_NOT_LOCKED),
            Err(e) => {
                let _ = self.sha_stream_abort(stream);
                return Err(e);
            }
        }

        self.sha_stream_update(stream, source, length)
    }

    /// Feed `length` bytes from `source` into `stream`. DLEN is set to the
    /// new total first, so the accelerator never sees more data than DLEN.
    /// If feeding fails, the lock is released before the error is returned.
    #[cfg(feature = "runtime")]
    pub fn sha_stream_update(
        &self,
        mut stream: DmaShaStream,
        source: AxiAddr,
        length: u32,
    ) -> CaliptraResult<DmaShaStream> {
        let result = stream
            .total
            .checked_add(length)
            .ok_or(CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS)
            .and_then(|total| {
                stream.total = total;
                self.with_sha_acc_regs(|dma_sha| {
                    dma_sha.dlen().write(|_| total);
                    if length == 0 {
                        return Ok(());
                    }
                    // Safety: the dma_sha is relative to 0, so we can use it to get the offset of the data in register.
                    let write_addr = self.caliptra_base + (dma_sha.datain().ptr as u32 as u64);
                    self.chunked_sha_datain(source, length, write_addr, AesDmaMode::None)
                })
            });
        match result {
            Ok(()) => Ok(stream),
            Err(e) => {
                let _ = self.sha_stream_abort(stream);
                Err(e)
            }
        }
    }

    /// Finish `stream` after its last [`Self::sha_stream_update`], and
    /// release the accelerator, also on error. Writes all 16 digest words; a
    /// SHA-384 digest is the first 12.
    ///
    /// An empty stream gives the digest of the empty message without using
    /// the accelerator: in streaming mode it starts on the first DATAIN write,
    /// so EXECUTE without data never sets VALID.
    #[cfg(feature = "runtime")]
    pub fn sha_stream_finish(
        &self,
        stream: DmaShaStream,
        sha_acc: &mut Sha2_512_384Acc,
        digest: &mut Array4x16,
    ) -> CaliptraResult<()> {
        let result = if stream.total == 0 {
            match stream.mode {
                DmaShaStreamMode::Sha384 => digest.0[..12].copy_from_slice(&SHA384_EMPTY.0),
                DmaShaStreamMode::Sha512 => *digest = SHA512_EMPTY,
            }
            Ok(())
        } else {
            // DLEN already holds the total, written by the last update.
            self.with_sha_acc_regs(|dma_sha| {
                dma_sha.execute().write(|w| w.execute(true));
                Ok(())
            })
            .and_then(|_| {
                // Only reads the digest; the lock is held by the DMA AXI user.
                let mut acc_op = sha_acc
                    .try_start_operation(ShaAccLockState::AssumedLocked)?
                    .ok_or(CaliptraError::RUNTIME_INTERNAL)?;
                acc_op.stream_wait_for_done_512(digest)
            })
        };
        let release = self.sha_stream_abort(stream);
        result.and(release)
    }

    /// End `stream` without a digest and release the SHA accelerator lock.
    /// The lock has to be released over DMA for it to take effect.
    #[cfg(feature = "runtime")]
    pub fn sha_stream_abort(&self, stream: DmaShaStream) -> CaliptraResult<()> {
        let _ = stream;
        self.with_sha_acc_regs(|dma_sha| {
            dma_sha.lock().write(|w| w.lock(true));
            Ok(())
        })
    }
}

/// Digest selected by [`DmaRecovery::sha_stream_start`].
#[cfg(feature = "runtime")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaShaStreamMode {
    Sha384,
    Sha512,
}

/// A SHA accelerator stream started by [`DmaRecovery::sha_stream_start`].
///
/// Holding it means Caliptra's DMA holds the accelerator lock. It cannot be
/// copied, and only [`DmaRecovery::sha_stream_finish`] and
/// [`DmaRecovery::sha_stream_abort`] consume it, releasing the lock.
#[cfg(feature = "runtime")]
#[must_use]
pub struct DmaShaStream {
    mode: DmaShaStreamMode,
    // bytes fed so far
    total: u32,
}

#[cfg(feature = "runtime")]
impl DmaShaStream {
    pub fn mode(&self) -> DmaShaStreamMode {
        self.mode
    }

    /// Bytes fed so far.
    pub fn total(&self) -> u32 {
        self.total
    }
}

pub struct DmaOtpCtrl<'a> {
    base: AxiAddr,
    dma: &'a Dma,
}

impl<'a> DmaOtpCtrl<'a> {
    #[inline(always)]
    pub fn new(base: AxiAddr, dma: &'a Dma) -> Self {
        Self { base, dma }
    }

    /// Returns a register block that can be used to read
    /// registers from this peripheral, but cannot write.
    #[inline(always)]
    pub fn with_regs<T, F>(&self, f: F) -> CaliptraResult<T>
    where
        F: FnOnce(FuseCtrlRegisterBlock<&DmaMmio>) -> T,
    {
        let mmio = DmaMmio::new(self.base, self.dma);
        // SAFETY: we aren't referencing memory directly
        let regs =
            unsafe { FuseCtrlRegisterBlock::new_with_mmio(core::ptr::null_mut::<u32>(), &mmio) };
        let t = f(regs);
        mmio.check_error(t)
    }

    /// Return a register block that can be used to read and
    /// write this peripheral's registers.
    #[inline(always)]
    pub fn with_regs_mut<T, F>(&self, f: F) -> CaliptraResult<T>
    where
        F: FnOnce(FuseCtrlRegisterBlock<&DmaMmio>) -> T,
    {
        let mmio = DmaMmio::new(self.base, self.dma);
        // SAFETY: we aren't referencing memory directly
        let regs =
            unsafe { FuseCtrlRegisterBlock::new_with_mmio(core::ptr::null_mut::<u32>(), &mmio) };
        let t = f(regs);
        mmio.check_error(t)
    }
}

// OCP LOCK Encryption engine CTRL command codes
bitfield! {
    struct EncryptionEngineCtrl(u32);
    u8;
    execute_bit, set_execute_bit: 0;
    done_bit, set_done_bit: 1;
    command_code, set_command_code: 5, 2;
    error_code, _: 19, 16;
    ready_bit, _: 31;
}
impl EncryptionEngineCtrl {
    fn clear() -> Self {
        let mut ctrl = Self(0);
        ctrl.set_done_bit(true);
        ctrl
    }

    fn execute(cmd: EncryptionEngineCommandCode) -> Self {
        let mut ctrl = Self(0);
        ctrl.set_command_code(cmd.into());
        ctrl.set_execute_bit(true);
        ctrl
    }
}

// OCP LOCK Encryption engine error result codes
bitfield! {
    struct EncryptionEngineError(u8);
    ready_bit, set_ready_bit: 0;
    error_code, set_error_code: 7, 4;
}

enum EncryptionEngineCommandCode {
    LoadMek = 1,
    UnloadMek = 2,
    Zeroize = 3,
    LoadKatMek = 4,
}
impl From<EncryptionEngineCommandCode> for u8 {
    fn from(val: EncryptionEngineCommandCode) -> Self {
        match val {
            EncryptionEngineCommandCode::LoadMek => 1u8,
            EncryptionEngineCommandCode::UnloadMek => 2u8,
            EncryptionEngineCommandCode::Zeroize => 3u8,
            EncryptionEngineCommandCode::LoadKatMek => 4u8,
        }
    }
}

pub struct DmaEncryptionEngine<'a> {
    key_release_base: AxiAddr, // AxiAddr of MEK register
    dma: &'a Dma,
}

impl<'a> DmaEncryptionEngine<'a> {
    const OCP_LOCK_ENCRYPTION_ENGINE_MEK_OFFSET: usize = 0x0;
    const OCP_LOCK_ENCRYPTION_ENGINE_METD_OFFSET: usize = 0x40;
    const OCP_LOCK_ENCRYPTION_ENGINE_AUX_OFFSET: usize = 0x60;
    const OCP_LOCK_ENCRYPTION_ENGINE_CTRL_OFFSET: usize = 0x80;

    #[inline(always)]
    pub fn new(key_release_base: AxiAddr, dma: &'a Dma) -> Self {
        Self {
            key_release_base,
            dma,
        }
    }

    fn write_array_fifo(&self, transaction: DmaWriteTransaction, data: &[u32]) {
        self.dma.flush();
        self.dma.setup_dma_write(transaction);
        for v in data {
            self.dma.dma_write_fifo(*v);
        }
        self.dma.wait_for_dma_complete();
    }

    pub fn read_ctrl(&self) -> u32 {
        let read_addr = self.key_release_base + Self::OCP_LOCK_ENCRYPTION_ENGINE_CTRL_OFFSET;
        self.dma.read_dword(read_addr)
    }

    fn write_ctrl(&self, ctrl: u32) {
        let write_addr = self.key_release_base + Self::OCP_LOCK_ENCRYPTION_ENGINE_CTRL_OFFSET;
        let write_transaction = DmaWriteTransaction {
            write_addr,
            fixed_addr: false,
            length: core::mem::size_of::<u32>() as u32,
            origin: DmaWriteOrigin::AhbFifo,
            aes_mode: false,
            aes_gcm: false,
        };
        self.write_array_fifo(write_transaction, &[ctrl]);
    }

    pub fn write_metadata(&self, metadata: &[u8; OCP_LOCK_ENCRYPTION_ENGINE_METADATA_SIZE]) {
        let write_addr = self.key_release_base + Self::OCP_LOCK_ENCRYPTION_ENGINE_METD_OFFSET;
        let write_transaction = DmaWriteTransaction {
            write_addr,
            fixed_addr: false,
            length: OCP_LOCK_ENCRYPTION_ENGINE_METADATA_SIZE as u32,
            origin: DmaWriteOrigin::AhbFifo,
            aes_mode: false,
            aes_gcm: false,
        };

        let aligned_metadata = metadata.chunks_exact(size_of::<u32>()).enumerate().fold(
            [0u32; OCP_LOCK_ENCRYPTION_ENGINE_METADATA_SIZE / size_of::<u32>()],
            |mut acc, (idx, chunk)| {
                acc[idx] = u32::from_le_bytes(chunk.try_into().unwrap());
                acc
            },
        );

        self.write_array_fifo(write_transaction, &aligned_metadata);
    }

    pub fn write_aux(&self, aux: &[u8; OCP_LOCK_ENCRYPTION_ENGINE_AUX_SIZE]) {
        let write_addr = self.key_release_base + Self::OCP_LOCK_ENCRYPTION_ENGINE_AUX_OFFSET;
        let write_transaction = DmaWriteTransaction {
            write_addr,
            fixed_addr: false,
            length: OCP_LOCK_ENCRYPTION_ENGINE_AUX_SIZE as u32,
            origin: DmaWriteOrigin::AhbFifo,
            aes_mode: false,
            aes_gcm: false,
        };

        let aligned_aux = aux.chunks_exact(size_of::<u32>()).enumerate().fold(
            [0u32; OCP_LOCK_ENCRYPTION_ENGINE_AUX_SIZE / size_of::<u32>()],
            |mut acc, (idx, chunk)| {
                acc[idx] = u32::from_le_bytes(chunk.try_into().unwrap());
                acc
            },
        );

        self.write_array_fifo(write_transaction, &aligned_aux);
    }

    pub fn write_kat_mek(
        &self,
        mek: &[u32; OCP_LOCK_ENCRYPTION_ENGINE_MAX_MEK_SIZE / size_of::<u32>()],
        mek_size: u32,
    ) -> CaliptraResult<()> {
        if mek_size > OCP_LOCK_ENCRYPTION_ENGINE_MAX_MEK_SIZE as u32 || mek_size & 0x3 != 0 {
            Err(CaliptraError::OCP_LOCK_ENGINE_INVALID_MEK_SIZE)?
        }

        let write_addr = self.key_release_base + Self::OCP_LOCK_ENCRYPTION_ENGINE_MEK_OFFSET;
        let write_transaction = DmaWriteTransaction {
            write_addr,
            fixed_addr: false,
            length: mek_size,
            origin: DmaWriteOrigin::AhbFifo,
            aes_mode: false,
            aes_gcm: false,
        };

        self.write_array_fifo(
            write_transaction,
            &mek[..mek_size as usize / size_of::<u32>()],
        );
        Ok(())
    }

    /// Used by OCP LOCK to release an MEK to the Encryption Engine key vault
    pub fn release_mek_from_key_vault(
        &self,
        mek_size: u32,
        key_vault_clear_callback: impl FnOnce() -> CaliptraResult<()>,
    ) -> CaliptraResult<()> {
        if mek_size > OCP_LOCK_ENCRYPTION_ENGINE_MAX_MEK_SIZE as u32 || mek_size & 0x3 != 0 {
            Err(CaliptraError::OCP_LOCK_ENGINE_INVALID_MEK_SIZE)?
        }

        let write_addr = self.key_release_base + Self::OCP_LOCK_ENCRYPTION_ENGINE_MEK_OFFSET;
        let write_transaction = DmaWriteTransaction {
            write_addr,
            fixed_addr: false,
            length: mek_size,
            origin: DmaWriteOrigin::KeyVault,
            aes_mode: false,
            aes_gcm: false,
        };
        self.dma.setup_dma_write(write_transaction);
        self.dma.wait_for_dma_complete();

        // Clear key vault
        key_vault_clear_callback()?;

        Ok(())
    }

    pub fn clear_ctrl(&self) {
        let ctrl = EncryptionEngineCtrl::clear();
        self.write_ctrl(ctrl.0);
    }

    pub fn execute_unload_command(&self) {
        let ctrl = EncryptionEngineCtrl::execute(EncryptionEngineCommandCode::UnloadMek);
        self.write_ctrl(ctrl.0);
    }

    pub fn execute_zeroization_command(&self) {
        let ctrl = EncryptionEngineCtrl::execute(EncryptionEngineCommandCode::Zeroize);
        self.write_ctrl(ctrl.0);
    }

    pub fn execute_load_command(&self) {
        let ctrl = EncryptionEngineCtrl::execute(EncryptionEngineCommandCode::LoadMek);
        self.write_ctrl(ctrl.0);
    }

    pub fn execute_load_kat_command(&self) {
        let ctrl = EncryptionEngineCtrl::execute(EncryptionEngineCommandCode::LoadKatMek);
        self.write_ctrl(ctrl.0);
    }

    fn check_error(value: u32) -> Option<u8> {
        let ctrl = EncryptionEngineCtrl(value);
        if ctrl.error_code() == 0u8 {
            None
        } else {
            let mut error_byte = EncryptionEngineError(0);

            error_byte.set_ready_bit(ctrl.ready_bit());
            error_byte.set_error_code(ctrl.error_code());

            Some(error_byte.0)
        }
    }

    /// Check if the encryption engine is ready.
    ///
    /// Polls CTRL.RDY for up to `timeout_mtime`
    pub fn check_ready(&self, soc_ifc: &SocIfc, timeout_mtime: u64) -> CaliptraResult<()> {
        let start_mtime = soc_ifc.get_timestamp();
        loop {
            let ctrl = EncryptionEngineCtrl(self.read_ctrl());
            if ctrl.ready_bit() {
                return Ok(());
            }
            let elapsed_mtime = soc_ifc.get_timestamp() - start_mtime;
            if elapsed_mtime > timeout_mtime {
                return Err(CaliptraError::OCP_LOCK_ENGINE_NOT_READY);
            }
        }
    }

    // Wait the execution to be done and return the resulting CTRL register value
    pub fn wait_done(&self, soc_ifc: &SocIfc, timeout_mtime: u64) -> CaliptraResult<Option<u8>> {
        let start_mtime = soc_ifc.get_timestamp();
        loop {
            let current_mtime = soc_ifc.get_timestamp();
            let elapsed_mtime = current_mtime - start_mtime;

            if elapsed_mtime > timeout_mtime {
                Err(CaliptraError::OCP_LOCK_ENGINE_TIMEOUT)?
            }

            let ctrl = EncryptionEngineCtrl(self.read_ctrl());
            if ctrl.done_bit() {
                return Ok(Self::check_error(ctrl.0));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_axi_address_range_carries_into_high_word() {
        assert_eq!(
            AxiAddr::from(0xffff_fffc_u64).checked_offset(8, 4),
            Ok(AxiAddr::from(0x1_0000_0004_u64))
        );
    }

    #[test]
    fn test_axi_address_range_last_byte() {
        let base = AxiAddr::from(u64::MAX - 7);
        assert_eq!(base.checked_offset(4, 4), Ok(AxiAddr::from(u64::MAX - 3)));
        assert_eq!(
            base.checked_offset(4, 5),
            Err(CaliptraError::DRIVER_DMA_AXI_ADDRESS_OVERFLOW)
        );
    }

    #[test]
    fn test_axi_address_range_start_overflow() {
        assert_eq!(
            AxiAddr::from(u64::MAX - 3).checked_offset(4, 4),
            Err(CaliptraError::DRIVER_DMA_AXI_ADDRESS_OVERFLOW)
        );
        assert_eq!(
            AxiAddr::from(u64::MAX).checked_offset(1, 0),
            Err(CaliptraError::DRIVER_DMA_AXI_ADDRESS_OVERFLOW)
        );
    }

    #[test]
    fn test_axi_address_range_empty() {
        let base = AxiAddr::from(u64::MAX);
        assert_eq!(base.checked_offset(0, 0), Ok(base));
        assert_eq!(base.checked_offset(0, 1), Ok(base));
        assert_eq!(
            base.checked_offset(0, 2),
            Err(CaliptraError::DRIVER_DMA_AXI_ADDRESS_OVERFLOW)
        );
    }
}
