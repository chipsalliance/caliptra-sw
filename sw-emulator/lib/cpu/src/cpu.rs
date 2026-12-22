/*++

Licensed under the Apache-2.0 license.

File Name:

    cpu.rs

Abstract:

    File contains the implementation of Caliptra CPU.

--*/

use crate::csr_file::{Csr, CsrFile};
use crate::instr::Instr;
use crate::types::{
    CpuArgs, CpuOrgArgs, RvInstr, RvMEIHAP, RvMStatus, RvMemAccessType, RvMsecCfg, RvPrivMode,
};
use crate::xreg_file::{XReg, XRegFile};
use crate::Pic;
use bit_vec::BitVec;
use caliptra_emu_bus::{Bus, BusError, Clock, Event, TimerAction};
use caliptra_emu_types::{RvAddr, RvData, RvException, RvSize};
use std::cell::Cell;
use std::collections::HashSet;
use std::fs::File;
use std::io::Write;
use std::rc::Rc;
use std::sync::mpsc;

pub type InstrTracer<'a> = dyn FnMut(u32, RvInstr) + 'a;

/// Describes a Caliptra stack memory region
#[allow(dead_code)] // Stack start never checked
pub struct StackRange(u32, u32);
impl StackRange {
    /// **Note:** `stack_start` MUST be greater than `stack_end`. Caliptra's stack grows
    /// to a lower address.
    pub fn new(stack_start: u32, stack_end: u32) -> Self {
        if stack_start < stack_end {
            panic!("Caliptra's stack grows to a lower address");
        }
        Self(stack_start, stack_end)
    }
}

/// Describes a Caliptra code region
pub struct CodeRange(u32, u32);
impl CodeRange {
    pub fn new(code_start: u32, code_end: u32) -> Self {
        if code_start > code_end {
            panic!("code grows to a higher address");
        }
        Self(code_start, code_end)
    }
}

/// Contains metadata describing a Caliptra image
pub struct ImageInfo {
    stack_range: StackRange,
    code_range: CodeRange,
    stack_watermark: u32,
    image_name: Option<String>,
}

impl ImageInfo {
    pub fn new(stack_range: StackRange, code_range: CodeRange) -> Self {
        Self {
            stack_watermark: stack_range.0,
            stack_range,
            code_range,
            image_name: None,
        }
    }

    pub fn with_name(stack_range: StackRange, code_range: CodeRange, image_name: String) -> Self {
        Self {
            stack_watermark: stack_range.0,
            stack_range,
            code_range,
            image_name: Some(image_name),
        }
    }

    /// Checks if the program counter is contained in `self`
    ///
    /// returns `true` if the pc is in the image. `false` otherwise.
    fn contains_pc(&self, pc: u32) -> bool {
        self.code_range.0 <= pc && pc <= self.code_range.1
    }

    /// Checks if the stack pointer has overflowed.
    ///
    /// Returns `Some(u32)` if an overflow has occurred. The `u32` is set
    /// to the overflow amount.
    ///
    /// Returns `None` if no overflow has occurred.
    fn check_overflow(&mut self, sp: u32) -> Option<u32> {
        self.stack_watermark = std::cmp::min(self.stack_watermark, sp);

        let stack_end = self.stack_range.1;

        // Stack grows to a lower address
        if sp < stack_end {
            let current_overflow = stack_end - sp;
            Some(current_overflow)
        } else {
            None
        }
    }
}

/// Describes the shape of Caliptra's stacks.
///
/// Used to monitor stack usage and check for overflows.
pub struct StackInfo {
    images: Vec<ImageInfo>,
    max_stack_overflow: u32,
    has_overflowed: bool,
}

impl StackInfo {
    /// Create a new `StackInfo` by describing the start and end of the stack and code segment for each
    /// Caliptra image.
    pub fn new(images: Vec<ImageInfo>) -> Self {
        Self {
            images,
            max_stack_overflow: 0,
            has_overflowed: false,
        }
    }
}

impl std::fmt::Display for StackInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for image in self.images.iter() {
            if let Some(name) = &image.image_name {
                let _ = writeln!(
                    f,
                    "Image '{}' used {} bytes ({} bytes remaining)",
                    name,
                    image.stack_range.0 - image.stack_watermark,
                    image.stack_watermark - image.stack_range.1
                );
            } else {
                let _ = writeln!(
                    f,
                    "Image [0x{:08x}-0x{:08x}] used {} bytes ({} bytes remaining)",
                    image.code_range.0,
                    image.code_range.1,
                    image.stack_range.0 - image.stack_watermark,
                    image.stack_watermark - image.stack_range.1
                );
            }
        }
        Ok(())
    }
}

impl StackInfo {
    /// Fetch the largest stack overflow.
    ///
    /// If the stack never overflowed, returns `None`.
    fn max_stack_overflow(&self) -> Option<u32> {
        if self.has_overflowed {
            Some(self.max_stack_overflow)
        } else {
            None
        }
    }

    /// Checks if the stack will overflow when pushed to `stack_address`.
    ///
    /// Returns `Some(u32)` if the stack will overflow and by how much, `None` if it will not overflow.
    fn check_overflow(&mut self, pc: u32, stack_address: u32) -> Option<u32> {
        if stack_address == 0 {
            // sp is initialized to 0.
            return None;
        }

        for image in self.images.iter_mut() {
            if image.contains_pc(pc) {
                if let Some(overflow_amount) = image.check_overflow(stack_address) {
                    self.max_stack_overflow = self.max_stack_overflow.max(overflow_amount);
                    self.has_overflowed = true;
                    return Some(overflow_amount);
                }
            }
        }

        None
    }
}

#[derive(Clone)]
pub struct CodeCoverage {
    org: CpuOrgArgs,
    rom_bit_vec: BitVec,
    iccm_bit_vec: BitVec,
}

pub struct CoverageBitmaps<'a> {
    pub rom: &'a bit_vec::BitVec,
    pub iccm: &'a bit_vec::BitVec,
}

impl CodeCoverage {
    pub fn new(org: CpuOrgArgs) -> Self {
        Self {
            org,
            rom_bit_vec: BitVec::from_elem(org.rom_size as usize, false),
            iccm_bit_vec: BitVec::from_elem(org.iccm_size as usize, false),
        }
    }

    pub fn log_execution(&mut self, pc: RvData, instr: &Instr) {
        let num_bytes = match instr {
            Instr::Compressed(_) => 2,
            Instr::General(_) => 4,
        };

        let (bits, start) = if (self.org.rom..(self.org.rom + self.org.rom_size)).contains(&pc) {
            (&mut self.rom_bit_vec, (pc - self.org.rom) as usize)
        } else if (self.org.iccm..(self.org.iccm + self.org.iccm_size)).contains(&pc) {
            (&mut self.iccm_bit_vec, (pc - self.org.iccm) as usize)
        } else {
            return;
        };
        // Most instructions run many times. Instructions are 2-byte aligned,
        // so the first and last bytes tell whether all of them are marked.
        let end = start + num_bytes;
        if bits.get(start) == Some(true) && bits.get(end - 1) == Some(true) {
            return;
        }
        // Mark the bytes corresponding to the executed instruction as true.
        for i in start..end.min(bits.len()) {
            bits.set(i, true);
        }
    }

    pub fn code_coverage_bitmap(&self) -> CoverageBitmaps<'_> {
        CoverageBitmaps {
            rom: &self.rom_bit_vec,
            iccm: &self.iccm_bit_vec,
        }
    }
}

#[derive(PartialEq)]
pub enum WatchPtrKind {
    Read,
    Write,
}

pub struct WatchPtrHit {
    pub addr: u32,
    pub kind: WatchPtrKind,
}

pub struct WatchPtrCfg {
    pub write: Vec<u32>,
    pub read: Vec<u32>,
    pub hit: Option<WatchPtrHit>,
}

impl WatchPtrCfg {
    pub fn new() -> Self {
        Self {
            write: Vec::new(),
            read: Vec::new(),
            hit: None,
        }
    }
}

impl Default for WatchPtrCfg {
    fn default() -> Self {
        Self::new()
    }
}

/// RISCV CPU
pub struct Cpu<TBus: Bus> {
    /// General Purpose register file
    xregs: XRegFile,

    /// Configuration & status registers
    csrs: CsrFile,

    // Program counter
    pc: RvData,

    /// The next program counter after the current instruction is finished executing.
    next_pc: RvData,

    /// The NMI vector. In the real CPU, this is hardwired from the outside.
    nmivec: u32,

    /// The External interrupt vector table.
    ext_int_vec: u32,

    /// Global interrupt enabled
    global_int_en: bool,

    /// Machine External interrupt enabled
    ext_int_en: bool,

    /// Tracks ExtInt events that were deferred while interrupts were masked.
    deferred_ext_int: [bool; 256],

    /// Interrupt actions that fired while they could not be taken. They are
    /// due again on the next step.
    deferred_actions: Vec<TimerAction>,

    /// Halted state
    halted: bool,

    // The bus the CPU uses to talk to memory and peripherals.
    pub bus: TBus,

    pub clock: Rc<Clock>,

    pub pic: Rc<Pic>,

    /// Current privilege mode
    pub priv_mode: RvPrivMode,

    // Track if Execution is in progress
    pub(crate) is_execute_instr: bool,

    // This is used to track watchpointers
    pub(crate) watch_ptr_cfg: WatchPtrCfg,

    pub code_coverage: CodeCoverage,
    pub stack_info: Option<StackInfo>,

    /// CPU arguments
    args: CpuArgs,

    #[cfg(test)]
    internal_timer_local_int_counter: usize,
    #[cfg(test)]
    external_int_counter: usize,

    // incoming communication with other components
    incoming_events: Option<mpsc::Receiver<Event>>,
    // events sent to other components
    outgoing_events: Option<mpsc::Sender<Event>>,
}

impl<TBus: Bus> Drop for Cpu<TBus> {
    fn drop(&mut self) {
        if let Some(stack_info) = &self.stack_info {
            if let Ok(mut file) = File::create("/tmp/caliptra-stack-usage.txt") {
                let _ = writeln!(file, "{}", stack_info);
            }
            if stack_info.has_overflowed {
                panic!(
                    "[EMU] Fatal: Caliptra's stack overflowed by {} bytes!",
                    stack_info.max_stack_overflow().unwrap()
                )
            }
        }
    }
}

/// Cpu instruction step action
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum StepAction {
    /// Continue
    Continue,

    /// Break
    Break,

    /// Fatal
    Fatal,
}

impl<TBus: Bus> Cpu<TBus> {
    /// Create a new RISCV CPU
    pub fn new(
        bus: TBus,
        clock: Rc<Clock>,
        pic: Rc<Pic>,
        args: CpuArgs,
        mrac: Rc<Cell<u32>>,
    ) -> Self {
        Self {
            xregs: XRegFile::new(),
            csrs: CsrFile::new(clock.clone(), pic.clone(), mrac),
            pc: args.org.reset_vector,
            next_pc: args.org.reset_vector,
            bus,
            clock,
            pic,
            priv_mode: RvPrivMode::M,
            is_execute_instr: false,
            watch_ptr_cfg: WatchPtrCfg::new(),
            nmivec: 0,
            ext_int_vec: 0,
            global_int_en: false,
            ext_int_en: false,
            deferred_ext_int: [false; 256],
            deferred_actions: Vec::new(),
            halted: false,
            // TODO: Pass in code_coverage from the outside (as caliptra-emu-cpu
            // isn't supposed to know anything about the caliptra memory map)
            code_coverage: CodeCoverage::new(args.org),
            stack_info: None,
            args,
            #[cfg(test)]
            internal_timer_local_int_counter: 0,
            #[cfg(test)]
            external_int_counter: 0,
            incoming_events: None,
            outgoing_events: None,
        }
    }

    pub fn with_stack_info(&mut self, stack_info: StackInfo) {
        self.stack_info = Some(stack_info);
    }

    /// Read the RISCV CPU Program counter
    ///
    ///  # Return
    ///
    ///  * `RvData` - PC value.
    pub fn read_pc(&self) -> RvData {
        self.pc
    }

    /// Write the RISCV CPU Program counter
    ///
    /// # Arguments
    ///
    /// * `pc` - Program counter value
    pub fn write_pc(&mut self, pc: RvData) {
        self.pc = pc;
    }

    /// Resets program counter to default reset vector
    fn reset_pc(&mut self) {
        self.pc = self.args.org.reset_vector;
    }

    /// Returns the next program counter after the current instruction is finished executing.
    pub fn next_pc(&self) -> RvData {
        self.next_pc
    }

    /// Set the next program counter after the current instruction is finished executing.
    ///
    /// Should only be set by instruction implementations.
    pub fn set_next_pc(&mut self, next_pc: RvData) {
        self.next_pc = next_pc;
    }

    /// Read the specified RISCV General Purpose Register
    ///
    /// # Arguments
    ///
    /// * `reg` - Register to read
    ///
    ///  # Return
    ///
    ///  * `RvData` - Register value if addr is valid; u32::MAX otherwise.
    ///
    /// # Error
    ///
    /// * `RvException` - Exception with cause `RvExceptionCause::IllegalRegister`
    pub fn read_xreg(&self, reg: XReg) -> Result<RvData, RvException> {
        self.xregs.read(reg)
    }

    /// Write the specified RISCV General Purpose Register
    ///
    /// # Arguments
    ///
    /// * `reg` - Register to write
    /// * `val` - Value to write
    ///
    /// # Error
    ///
    /// * `RvException` - Exception with cause `RvExceptionCause::IllegalRegister`
    pub fn write_xreg(&mut self, reg: XReg, val: RvData) -> Result<(), RvException> {
        // XReg::X2 is the sp register.
        if reg == XReg::X2 {
            self.check_stack(val);
        }
        self.xregs.write(reg, val)?;
        Ok(())
    }

    // Check if the stack overflows at the requested address.
    fn check_stack(&mut self, val: RvData) {
        if let Some(stack_info) = &mut self.stack_info {
            if let Some(overflow_amount) = stack_info.check_overflow(self.pc, val) {
                eprintln!(
                    "[EMU] Caliptra's stack overflowed by {} bytes at pc 0x{:x}.",
                    overflow_amount, self.pc
                );
            }
        }
    }

    /// Read the specified configuration status register with the current privilege mode
    ///
    /// # Arguments
    ///
    /// * `csr` - Configuration status register to read
    ///
    ///  # Return
    ///
    ///  * `RvData` - Register value
    ///
    /// # Error
    ///
    /// * `RvException` - Exception with cause `RvExceptionCause::IllegalRegister`
    pub fn read_csr(&self, csr: RvAddr) -> Result<RvData, RvException> {
        self.csrs.read(self.priv_mode, csr)
    }

    /// Read the specified configuration status register as if we were in M mode
    ///
    /// # Arguments
    ///
    /// * `csr` - Configuration status register to read
    ///
    ///  # Return
    ///
    ///  * `RvData` - Register value
    ///
    /// # Error
    ///
    /// * `RvException` - Exception with cause `RvExceptionCause::IllegalRegister`
    pub fn read_csr_machine(&self, csr: RvAddr) -> Result<RvData, RvException> {
        self.csrs.read(RvPrivMode::M, csr)
    }

    /// Write the specified Configuration status register with the current privilege mode
    ///
    /// # Arguments
    ///
    /// * `reg` - Configuration  status register to write
    /// * `val` - Value to write
    ///
    /// # Error
    ///
    /// * `RvException` - Exception with cause `RvExceptionCause::IllegalRegister`
    pub fn write_csr(&mut self, csr: RvAddr, val: RvData) -> Result<(), RvException> {
        self.csrs.write(self.priv_mode, csr, val)
    }

    /// Returns true when the core is halted via the VeeR MPMC low-power CSR
    /// (not the RISC-V `wfi` instruction, which this emulator treats as a
    /// no-op).
    pub fn read_halted(&self) -> bool {
        self.halted
    }

    /// Write the specified Configuration status register as if we were in M mode
    ///
    /// # Arguments
    ///
    /// * `reg` - Configuration  status register to write
    /// * `val` - Value to write
    ///
    /// # Error
    ///
    /// * `RvException` - Exception with cause `RvExceptionCause::IllegalRegister`
    pub fn write_csr_machine(&mut self, csr: RvAddr, val: RvData) -> Result<(), RvException> {
        self.csrs.write(RvPrivMode::M, csr, val)
    }

    /// Check memory privileges of given address
    ///
    /// # Arguments
    ///
    /// * `addr` - Address to check
    /// * `access` - Access type to check
    ///
    /// # Return
    ///
    /// * `RvException` - Exception with cause `RvException::LoadAccessFault`,
    ///   `RvException::store_access_fault`, or `RvException::instr_access_fault`.
    fn check_mem_priv_addr(
        &self,
        addr: RvAddr,
        access: RvMemAccessType,
    ) -> Result<(), RvException> {
        let fault = || match access {
            RvMemAccessType::Read => RvException::load_access_fault(addr),
            RvMemAccessType::Write => RvException::store_access_fault(addr),
            RvMemAccessType::Execute => RvException::instr_access_fault(addr),
            _ => unreachable!(),
        };

        let mseccfg = RvMsecCfg(self.read_csr_machine(Csr::MSECCFG)?);
        let pmpicfg = self.csrs.pmp_match_addr(addr)?;
        if pmpicfg.is_none() && mseccfg.mmwp() == 0 {
            return Ok(());
        }

        let mstatus = RvMStatus(self.read_csr_machine(Csr::MSTATUS)?);
        let priv_mode = if mstatus.mprv() != 0
            && (access == RvMemAccessType::Read || access == RvMemAccessType::Write)
        {
            mstatus.mpp()
        } else {
            self.priv_mode
        };

        if let Some(pmpicfg) = pmpicfg {
            if mseccfg.mml() != 0 {
                // Perform enhanced privilege check
                let check_mask = (pmpicfg.execute() & 0x1)
                    | ((pmpicfg.write() & 0x1) << 1)
                    | ((pmpicfg.read() & 0x1) << 2)
                    | ((pmpicfg.lock() & 0x1) << 3);

                // This matches the spec truth table
                let allowed_mask = match priv_mode {
                    RvPrivMode::M => match check_mask {
                        0 | 1 | 4..=8 => 0,
                        2 | 3 | 14 => RvMemAccessType::Read as u8 | RvMemAccessType::Write as u8,
                        9 | 10 => RvMemAccessType::Execute as u8,
                        11 | 13 => RvMemAccessType::Read as u8 | RvMemAccessType::Execute as u8,
                        12 | 15 => RvMemAccessType::Read as u8,
                        _ => unreachable!(),
                    },
                    RvPrivMode::U => match check_mask {
                        0 | 8 | 9 | 12..=14 => 0,
                        1 | 10 | 11 => RvMemAccessType::Execute as u8,
                        2 | 4 | 15 => RvMemAccessType::Read as u8,
                        3 | 6 => RvMemAccessType::Read as u8 | RvMemAccessType::Write as u8,
                        5 => RvMemAccessType::Read as u8 | RvMemAccessType::Execute as u8,
                        7 => {
                            RvMemAccessType::Read as u8
                                | RvMemAccessType::Write as u8
                                | RvMemAccessType::Execute as u8
                        }
                        _ => unreachable!(),
                    },
                    _ => unreachable!(),
                };

                if (access as u8 & allowed_mask) != access as u8 {
                    return Err(fault());
                }
            } else {
                let check_bit = match access {
                    RvMemAccessType::Read => pmpicfg.read(),
                    RvMemAccessType::Write => pmpicfg.write(),
                    RvMemAccessType::Execute => pmpicfg.execute(),
                    _ => unreachable!(),
                };

                if check_bit == 0 && (priv_mode != RvPrivMode::M || pmpicfg.lock() != 0) {
                    return Err(fault());
                }
            }
        } else if priv_mode == RvPrivMode::M && mseccfg.mmwp() != 0 {
            return Err(fault());
        }

        Ok(())
    }

    /// Check memory privileges of given address
    ///
    /// # Arguments
    ///
    /// * `addr` - Address to check
    /// * `size` - Size of region
    /// * `access` - Access type to check
    ///
    /// # Return
    ///
    /// * `RvException` - Exception with cause `RvException::LoadAccessFault`,
    ///   `RvException::store_access_fault`, or `RvException::instr_access_fault`.
    pub fn check_mem_priv(
        &self,
        addr: RvAddr,
        size: RvSize,
        access: RvMemAccessType,
    ) -> Result<(), RvException> {
        self.check_mem_priv_addr(addr, access)?;
        if size == RvSize::Word && addr & 0x3 != 0 {
            // If unaligned, check permissions of intermediate addresses
            for i in 1..RvSize::Word.into() {
                self.check_mem_priv_addr(addr + i as u32, access)?;
            }
        }
        Ok(())
    }

    /// Read from bus
    ///
    /// # Arguments
    ///
    /// * `size` - Size of the read
    /// * `addr` - Address to read from
    ///
    /// # Error
    ///
    /// * `RvException` - Exception with cause `RvExceptionCause::LoadAccessFault`
    ///   or `RvExceptionCause::LoadAddrMisaligned`
    pub fn read_bus(&mut self, size: RvSize, addr: RvAddr) -> Result<RvData, RvException> {
        // Check if we are in step mode
        if self.is_execute_instr {
            self.watch_ptr_cfg.hit = match self.watch_ptr_cfg.read.contains(&addr) {
                true => Some(WatchPtrHit {
                    addr,
                    kind: WatchPtrKind::Read,
                }),
                false => None,
            }
        }

        self.check_mem_priv(addr, size, RvMemAccessType::Read)?;

        match self.bus.read(size, addr) {
            Ok(val) => Ok(val),
            Err(exception) => match exception {
                BusError::InstrAccessFault => Err(RvException::instr_access_fault(addr)),
                BusError::LoadAccessFault => Err(RvException::load_access_fault(addr)),
                BusError::LoadAddrMisaligned => Err(RvException::load_addr_misaligned(addr)),
                BusError::StoreAccessFault => Err(RvException::store_access_fault(addr)),
                BusError::StoreAddrMisaligned => Err(RvException::store_addr_misaligned(addr)),
            },
        }
    }

    /// Write to bus
    ///
    /// # Arguments
    ///
    /// * `size` - Size of the read
    /// * `addr` - Address to read from
    /// * `val`  - Value to write
    ///
    /// # Error
    ///
    /// * `RvException` - Exception with cause `RvExceptionCause::StoreAccessFault`
    ///   or `RvExceptionCause::StoreAddrMisaligned`
    pub fn write_bus(
        &mut self,
        size: RvSize,
        addr: RvAddr,
        val: RvData,
    ) -> Result<(), RvException> {
        // Check if we are in step mode
        if self.is_execute_instr {
            self.watch_ptr_cfg.hit = match self.watch_ptr_cfg.write.contains(&addr) {
                true => Some(WatchPtrHit {
                    addr,
                    kind: WatchPtrKind::Write,
                }),
                false => None,
            }
        }

        self.check_mem_priv(addr, size, RvMemAccessType::Write)?;

        match self.bus.write(size, addr, val) {
            Ok(val) => Ok(val),
            Err(exception) => match exception {
                BusError::InstrAccessFault => Err(RvException::instr_access_fault(addr)),
                BusError::LoadAccessFault => Err(RvException::load_access_fault(addr)),
                BusError::LoadAddrMisaligned => Err(RvException::load_addr_misaligned(addr)),
                BusError::StoreAccessFault => Err(RvException::store_access_fault(addr)),
                BusError::StoreAddrMisaligned => Err(RvException::store_addr_misaligned(addr)),
            },
        }
    }

    /// Read instruction
    ///
    /// # Arguments
    ///
    /// * `size` - Size of the read
    /// * `addr` - Address to read from
    ///
    /// # Error
    ///
    /// * `RvException` - Exception with cause `RvExceptionCause::LoadAccessFault`
    ///   or `RvExceptionCause::LoadAddrMisaligned`
    pub fn read_instr(&mut self, size: RvSize, addr: RvAddr) -> Result<RvData, RvException> {
        self.check_mem_priv(addr, size, RvMemAccessType::Execute)?;

        // Always issue word-aligned reads to the bus and slice the requested
        // halfword/word out locally.
        let size_bytes = match size {
            RvSize::Byte => return Err(RvException::instr_access_fault(addr)),
            RvSize::HalfWord => 2usize,
            RvSize::Word => 4,
            _ => return Err(RvException::instr_access_fault(addr)),
        };
        let aligned = addr & !0x3;
        let byte_off = (addr - aligned) as usize;
        let lo = self
            .bus
            .read_instr(aligned)
            .map_err(|e| Self::map_ifu_error(e, addr))?;
        let combined: u64 = if byte_off + size_bytes > 4 {
            // Access straddles the next word.
            let hi = self
                .bus
                .read_instr(aligned.wrapping_add(4))
                .map_err(|e| Self::map_ifu_error(e, addr))?;
            (lo as u64) | ((hi as u64) << 32)
        } else {
            lo as u64
        };
        let val = match size {
            RvSize::HalfWord => ((combined >> (byte_off * 8)) & 0xFFFF) as u32,
            RvSize::Word => ((combined >> (byte_off * 8)) & 0xFFFF_FFFF) as u32,
            _ => unreachable!(),
        };
        Ok(val)
    }

    fn map_ifu_error(e: BusError, addr: RvAddr) -> RvException {
        match e {
            BusError::InstrAccessFault => RvException::instr_access_fault(addr),
            BusError::LoadAccessFault => RvException::instr_access_fault(addr),
            BusError::LoadAddrMisaligned => RvException::instr_addr_misaligned(addr),
            BusError::StoreAccessFault => RvException::store_access_fault(addr),
            BusError::StoreAddrMisaligned => RvException::store_addr_misaligned(addr),
        }
    }

    /// Perform a reset of the CPU
    pub fn do_reset(&mut self) {
        self.halted = false;
        self.priv_mode = RvPrivMode::M;
        self.csrs.reset();
        // These cache CSR state, so reset them with the CSRs. Otherwise an
        // interrupt enabled before the reset is taken before the new
        // firmware enables interrupts.
        self.ext_int_vec = 0;
        self.global_int_en = false;
        self.ext_int_en = false;
        self.deferred_ext_int = [false; 256];
        // Disarm internal timers to prevent interrupts scheduled before reset from firing
        self.csrs.internal_timers.disarm(0);
        self.csrs.internal_timers.disarm(1);
        self.reset_pc();
    }

    pub fn warm_reset(&mut self) {
        self.clock
            .timer()
            .schedule_action_in(0, TimerAction::WarmReset);
    }

    /// Step a single instruction
    pub fn step(&mut self, instr_tracer: Option<&mut InstrTracer>) -> StepAction {
        let fired_actions = self
            .clock
            .increment_and_process_timer_actions(1, &mut self.bus);
        if fired_actions.is_some() || !self.deferred_actions.is_empty() {
            if let Some(step_action) = self.handle_timer_actions(fired_actions.unwrap_or_default())
            {
                return step_action;
            }
        }

        // handle incoming events for this CPU that might be necessary even if we are halted,
        // such as writes to our memory
        self.handle_incoming_events();

        // We are in a halted state. Don't continue executing but poll the bus for interrupts
        if self.halted {
            self.set_next_pc(self.pc);
            return StepAction::Continue;
        }

        match self.exec_instr(instr_tracer) {
            Ok(result) => result,
            Err(exception) => self.handle_exception(exception),
        }
    }

    /// Handle the timer actions that fired on this step, and the interrupt
    /// actions deferred by the previous one. Returns the step's result if one
    /// of them took an interrupt.
    #[cold]
    fn handle_timer_actions(&mut self, fired_actions: HashSet<TimerAction>) -> Option<StepAction> {
        let mut fired_action_types: Vec<TimerAction> = std::mem::take(&mut self.deferred_actions);
        // MTIP is a level, so a clear also cancels an assert still waiting for interrupts.
        if fired_actions.contains(&TimerAction::MachineTimerInterruptClear) {
            fired_action_types.retain(|a| *a != TimerAction::MachineTimerInterrupt);
        }
        for action in fired_actions {
            if !fired_action_types.contains(&action) {
                fired_action_types.push(action);
            }
        }
        fired_action_types.sort_by_key(|a| -a.priority());
        let mut step_action = None;
        let mut saved = vec![];
        while let Some(action_type) = fired_action_types.pop() {
            let mut save = false;
            match action_type {
                TimerAction::WarmReset => {
                    self.do_reset();
                    break;
                }
                TimerAction::UpdateReset => {
                    self.do_reset();
                    break;
                }
                TimerAction::Nmi { mcause } => {
                    self.halted = false;
                    step_action = Some(self.handle_nmi(mcause, 0));
                    break;
                }
                TimerAction::SetNmiVec { addr } => self.nmivec = addr,
                TimerAction::ExtInt { irq, can_wake } => {
                    if self.global_int_en && self.ext_int_en && (!self.halted || can_wake) {
                        if self.deferred_ext_int[irq as usize] {
                            self.deferred_ext_int[irq as usize] = false;

                            if let Some(_active_irq) = self.pic.highest_priority_irq_total() {
                                self.halted = false;
                                step_action = Some(self.handle_external_int(_active_irq));
                                break;
                            }
                        } else {
                            self.halted = false;
                            step_action = Some(self.handle_external_int(irq));
                            break;
                        }
                    } else {
                        save = true;
                        self.deferred_ext_int[irq as usize] = true;
                    }
                }
                TimerAction::SetExtIntVec { addr } => self.ext_int_vec = addr,
                TimerAction::SetGlobalIntEn { en } => self.global_int_en = en,
                TimerAction::SetExtIntEn { en } => self.ext_int_en = en,
                TimerAction::InternalTimerLocalInterrupt { timer_id } => {
                    // Reset the timer value to 0 when it reaches its bound.
                    self.csrs.internal_timers.write_mitcnt(timer_id, 0);
                    self.csrs.internal_timers.disarm(timer_id);

                    if self.global_int_en && !self.halted {
                        step_action = Some(self.handle_internal_timer_local_interrupt(timer_id));
                        break;
                    } else {
                        save = true;
                    }
                }
                TimerAction::MachineTimerInterrupt => {
                    self.csrs.set_mtip(true);
                    if self.global_int_en && !self.halted {
                        step_action = Some(self.handle_machine_timer_intteruppt());
                        break;
                    } else {
                        save = true;
                    }
                }
                TimerAction::MachineTimerInterruptClear => self.csrs.set_mtip(false),
                TimerAction::Halt => self.halted = true,
                _ => {}
            }
            if save {
                saved.push(action_type);
            }
        }

        // Interrupt actions that could not be taken are due again on the
        // next step. They need nothing from the clock or the bus, so they
        // are kept here instead of being scheduled on the clock every cycle.
        self.deferred_actions = saved;
        // reschedule actions that were not processed
        for action in fired_action_types {
            self.clock.timer().schedule_action_in(1, action);
        }

        // if we already processed an interrupt, then return immediately
        step_action
    }

    fn handle_internal_timer_local_interrupt(&mut self, timer_id: u8) -> StepAction {
        #[cfg(test)]
        {
            self.internal_timer_local_int_counter += 1;
        }
        let mcause = 0x8000_001D - (timer_id as u32);
        match self.handle_trap(
            self.read_pc(),
            mcause,
            0,
            // Cannot panic; mtvec is a valid CSR
            self.read_csr_machine(Csr::MTVEC).unwrap() & !0b11,
        ) {
            Ok(_) => StepAction::Continue,
            Err(_) => StepAction::Fatal,
        }
    }

    fn handle_machine_timer_intteruppt(&mut self) -> StepAction {
        #[cfg(test)]
        {
            self.internal_timer_local_int_counter += 1;
        }

        let mcause = 0x8000_0007;
        match self.handle_trap(
            self.read_pc(),
            mcause,
            0,
            // Cannot panic; mtvec is a valid CSR
            self.read_csr_machine(Csr::MTVEC).unwrap() & !0b11,
        ) {
            Ok(_) => StepAction::Continue,
            Err(_) => StepAction::Fatal,
        }
    }

    /// Handle synchronous exception
    fn handle_exception(&mut self, exception: RvException) -> StepAction {
        let ret = self.handle_trap(
            self.read_pc(),
            exception.cause().into(),
            exception.info(),
            // Cannot panic; mtvec is a valid CSR
            self.read_csr_machine(Csr::MTVEC).unwrap() & !0b11,
        );
        match ret {
            Ok(_) => StepAction::Continue,
            Err(_) => StepAction::Fatal,
        }
    }

    /// Handle non-maskable interrupt (VeeR-specific)
    fn handle_nmi(&mut self, cause: u32, info: u32) -> StepAction {
        let ret = self.handle_trap(self.read_pc(), cause, info, self.nmivec);
        match ret {
            Ok(_) => StepAction::Continue,
            Err(_) => StepAction::Fatal,
        }
    }

    /// Handle synchronous & asynchronous trap
    ///
    /// # Error
    ///
    /// * `RvException` - Exception
    fn handle_trap(
        &mut self,
        pc: RvAddr,
        cause: u32,
        info: u32,
        next_pc: u32,
    ) -> Result<(), RvException> {
        self.write_csr_machine(Csr::MEPC, pc)?;
        self.write_csr_machine(Csr::MCAUSE, cause)?;
        self.write_csr_machine(Csr::MTVAL, info)?;

        let mut status = RvMStatus(self.read_csr_machine(Csr::MSTATUS)?);

        match self.priv_mode {
            RvPrivMode::U => {
                // All traps are handled in M mode
                self.priv_mode = RvPrivMode::M;
                status.set_mpp(RvPrivMode::U);
            }
            RvPrivMode::M => {
                status.set_mpp(RvPrivMode::M);
            }
            _ => unreachable!(),
        }

        status.set_mpie(status.mie());
        status.set_mie(0);
        self.write_csr_machine(Csr::MSTATUS, status.0)?;
        // Don't rely on write_csr to disable global interrupts as the scheduled action could be
        // after a next interrupt
        self.global_int_en = false;

        self.write_pc(next_pc);
        // println!(
        //     "handle_trap: cause={:x}, mtval={:x}, pc={:x}, next_pc={:x}",
        //     cause, info, pc, next_pc
        // );
        Ok(())
    }

    //// Handle external interrupts
    fn handle_external_int(&mut self, irq: u8) -> StepAction {
        #[cfg(test)]
        {
            self.external_int_counter += 1;
        }
        const REDIRECT_ENTRY_SIZE: u32 = 4;
        const MAX_IRQ: u32 = 32;

        let vec_table = self.ext_int_vec;
        if vec_table < self.args.org.dccm
            || vec_table + MAX_IRQ * REDIRECT_ENTRY_SIZE
                > self.args.org.dccm + self.args.org.dccm_size
        {
            const NON_DCCM_NMI: u32 = 0xF000_1002;
            return self.handle_nmi(NON_DCCM_NMI, 0);
        }

        // Elevate to M Mode before reading the vector table
        let mut status = match self.read_csr_machine(Csr::MSTATUS) {
            Ok(value) => RvMStatus(value),
            Err(_) => return StepAction::Fatal,
        };
        match self.priv_mode {
            RvPrivMode::U => {
                self.priv_mode = RvPrivMode::M;
                status.set_mpp(RvPrivMode::U);
            }
            RvPrivMode::M => {
                status.set_mpp(RvPrivMode::M);
            }
            _ => unreachable!(),
        }

        let next_pc_ptr = vec_table + REDIRECT_ENTRY_SIZE * u32::from(irq);
        let mut meihap = RvMEIHAP(vec_table);
        meihap.set_claimid(irq.into());
        if self.write_csr_machine(Csr::MEIHAP, meihap.0).is_err() {
            return StepAction::Fatal;
        }
        let Ok(next_pc) = self.read_bus(RvSize::Word, next_pc_ptr) else {
            return StepAction::Fatal;
        };
        const MACHINE_EXTERNAL_INT: u32 = 0x8000_000B;
        let ret = self.handle_trap(self.read_pc(), MACHINE_EXTERNAL_INT, 0, next_pc);
        match ret {
            Ok(_) => StepAction::Continue,
            Err(_) => StepAction::Fatal,
        }
    }

    //// Append WatchPointer
    pub fn add_watchptr(&mut self, addr: u32, len: u32, kind: WatchPtrKind) {
        for addr in addr..(addr + len) {
            match kind {
                WatchPtrKind::Read => self.watch_ptr_cfg.read.push(addr),
                WatchPtrKind::Write => self.watch_ptr_cfg.write.push(addr),
            }
        }
    }

    //// Remove WatchPointer
    pub fn remove_watchptr(&mut self, addr: u32, len: u32, kind: WatchPtrKind) {
        let watch_ptr = match kind {
            WatchPtrKind::Read => &mut self.watch_ptr_cfg.read,
            WatchPtrKind::Write => &mut self.watch_ptr_cfg.write,
        };
        watch_ptr.retain(|&x| -> bool { (x < addr) || (x > (addr + len)) });
    }

    //// Get WatchPointer
    pub fn get_watchptr_hit(&self) -> Option<&WatchPtrHit> {
        self.watch_ptr_cfg.hit.as_ref()
    }

    // returns a sender (that sends events to this CPU)
    // and a receiver (that receives events that this CPU sends)
    pub fn register_events(&mut self) -> (mpsc::Sender<Event>, mpsc::Receiver<Event>) {
        let (tx, rx) = mpsc::channel();
        let (tx2, rx2) = mpsc::channel();

        self.incoming_events = Some(rx);
        // let the bus be able to send events
        self.bus.register_outgoing_events(tx2.clone());
        self.outgoing_events = Some(tx2);
        (tx, rx2)
    }

    fn handle_incoming_events(&mut self) {
        if let Some(incoming_events) = &self.incoming_events {
            for event in incoming_events.try_iter() {
                self.bus.incoming_event(Rc::new(event));
            }
        }
    }

    pub fn raise_mtip(&mut self) {
        self.csrs.set_mtip(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use caliptra_emu_bus::{testing::FakeBus, DynamicBus, Ram, Rom, Timer};

    #[test]
    fn test_new() {
        let clock = Rc::new(Clock::new());
        let pic = Rc::new(Pic::new());
        let args = CpuArgs::default();
        let cpu = Cpu::new(DynamicBus::new(), clock, pic, args, Rc::new(Cell::new(0)));
        assert_eq!(cpu.read_pc(), 0);
    }

    #[test]
    fn test_pc() {
        let clock = Rc::new(Clock::new());
        let pic = Rc::new(Pic::new());
        let args = CpuArgs::default();
        let mut cpu = Cpu::new(DynamicBus::new(), clock, pic, args, Rc::new(Cell::new(0)));
        cpu.write_pc(0xFF);
        assert_eq!(cpu.read_pc(), 0xFF);
    }

    #[test]
    fn test_xreg() {
        let clock = Rc::new(Clock::new());
        let pic = Rc::new(Pic::new());
        let args = CpuArgs::default();
        let mut cpu = Cpu::new(DynamicBus::new(), clock, pic, args, Rc::new(Cell::new(0)));
        for reg in 1..32u32 {
            assert_eq!(cpu.write_xreg(reg.into(), 0xFF).ok(), Some(()));
            assert_eq!(cpu.read_xreg(reg.into()).ok(), Some(0xFF));
        }
    }

    #[test]
    fn test_unaligned_fetch_faults_on_second_halfword() {
        let mut bus = DynamicBus::new();
        // The low halfword of a 32-bit instruction, at the end of the RAM
        let ram = Ram::new(vec![0, 0, 0x13, 0]);
        bus.attach_dev("RAM", 0..=3, Box::new(ram)).unwrap();
        let clock = Rc::new(Clock::new());
        let pic = Rc::new(Pic::new());
        let mut cpu = Cpu::new(bus, clock, pic, CpuArgs::default(), Rc::new(Cell::new(0)));
        cpu.write_pc(2);
        assert_eq!(
            cpu.exec_instr(None).err(),
            Some(RvException::instr_access_fault(4))
        );
    }

    fn new_pmp_cpu(fill_val: u32) -> Cpu<DynamicBus> {
        let clock = Rc::new(Clock::new());
        let pic = Rc::new(Pic::new());
        let mut bus = DynamicBus::new();

        let ram = Ram::new(
            std::iter::repeat_n(fill_val, 128)
                .flat_map(u32::to_le_bytes)
                .collect(),
        );
        bus.attach_dev("RAM", 0..=0x200, Box::new(ram)).unwrap();

        let args = CpuArgs::default();

        Cpu::new(bus, clock, pic, args, Rc::new(Cell::new(0)))
    }

    #[test]
    fn test_pmp_napot() {
        let mut cpu = new_pmp_cpu(0xDEAD_BEEF);

        cpu.write_csr_machine(Csr::PMPADDR_START, 0x0000_0010 >> 2)
            .unwrap();
        cpu.write_csr_machine(Csr::PMPCFG_START, 0x0000_0019)
            .unwrap();

        cpu.priv_mode = RvPrivMode::M;

        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0010, 0x1111_1111).ok(),
            Some(()),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0014, 0x1111_1111).ok(),
            Some(()),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0018, 0x1111_1111).ok(),
            Some(()),
        );

        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0010).ok(),
            Some(0x1111_1111),
        );
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0014).ok(),
            Some(0x1111_1111),
        );
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0018).ok(),
            Some(0x1111_1111),
        );

        cpu.priv_mode = RvPrivMode::U;

        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0010, 0x2222_2222).err(),
            Some(RvException::store_access_fault(0x0000_0010)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0014, 0x2222_2222).err(),
            Some(RvException::store_access_fault(0x0000_0014)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0018, 0x2222_2222).ok(),
            Some(()),
        );

        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0010).ok(),
            Some(0x1111_1111),
        );
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0014).ok(),
            Some(0x1111_1111),
        );
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0018).ok(),
            Some(0x2222_2222),
        );
    }

    #[test]
    fn test_pmp_na4() {
        let mut cpu = new_pmp_cpu(0xDEAD_BEEF);

        cpu.write_csr_machine(Csr::PMPADDR_START, 0x0000_0010 >> 2)
            .unwrap();
        cpu.write_csr_machine(Csr::PMPCFG_START, 0x0000_0011)
            .unwrap();

        cpu.priv_mode = RvPrivMode::M;

        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0010, 0x1111_1111).ok(),
            Some(()),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0014, 0x1111_1111).ok(),
            Some(()),
        );

        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0010).ok(),
            Some(0x1111_1111),
        );
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0014).ok(),
            Some(0x1111_1111),
        );

        cpu.priv_mode = RvPrivMode::U;

        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0010, 0x2222_2222).err(),
            Some(RvException::store_access_fault(0x0000_0010)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0014, 0x2222_2222).ok(),
            Some(())
        );

        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0010).ok(),
            Some(0x1111_1111),
        );
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0014).ok(),
            Some(0x2222_2222),
        );
    }

    #[test]
    fn test_pmp_tor() {
        let mut cpu = new_pmp_cpu(0xDEAD_BEEF);

        cpu.write_csr_machine(Csr::PMPADDR_START, 0x0000_0010 >> 2)
            .unwrap();
        cpu.write_csr_machine(Csr::PMPADDR_START + 1, 0x0000_0020 >> 2)
            .unwrap();
        cpu.write_csr_machine(Csr::PMPADDR_START + 2, 0x0000_0040 >> 2)
            .unwrap();

        // Test TOR at PMP0CFG and PMP2CFG
        cpu.write_csr_machine(Csr::PMPCFG_START, 0x0009_0009)
            .unwrap();

        cpu.priv_mode = RvPrivMode::M;

        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0x1111_1111).ok(),
            Some(()),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_000C, 0x1111_1111).ok(),
            Some(()),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0010, 0x1111_1111).ok(),
            Some(()),
        );

        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).ok(),
            Some(0x1111_1111),
        );
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_000C).ok(),
            Some(0x1111_1111),
        );
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0010).ok(),
            Some(0x1111_1111),
        );

        // TOR PMP2CFG tests
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0020, 0x2222_2222).ok(),
            Some(()),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_003C, 0x2222_2222).ok(),
            Some(()),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0040, 0x2222_2222).ok(),
            Some(()),
        );

        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0020).ok(),
            Some(0x2222_2222),
        );
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_003C).ok(),
            Some(0x2222_2222),
        );
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0040).ok(),
            Some(0x2222_2222),
        );

        cpu.priv_mode = RvPrivMode::U;

        // TOR PMP0CFG tests
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0x3333_3333).err(),
            Some(RvException::store_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_000C, 0x3333_3333).err(),
            Some(RvException::store_access_fault(0x0000_000C)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0010, 0x3333_3333).ok(),
            Some(()),
        );

        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).ok(),
            Some(0x1111_1111),
        );
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_000C).ok(),
            Some(0x1111_1111),
        );
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0010).ok(),
            Some(0x3333_3333),
        );

        // TOR PMP2CFG tests
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0020, 0x4444_4444).err(),
            Some(RvException::store_access_fault(0x0000_0020)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_003C, 0x4444_4444).err(),
            Some(RvException::store_access_fault(0x0000_003C)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0040, 0x4444_4444).ok(),
            Some(()),
        );

        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0020).ok(),
            Some(0x2222_2222),
        );
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_003C).ok(),
            Some(0x2222_2222),
        );
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0040).ok(),
            Some(0x4444_4444),
        );
    }

    #[test]
    fn test_pmp_lock() {
        let mut cpu = new_pmp_cpu(0xDEAD_BEEF);

        cpu.write_csr_machine(Csr::PMPADDR_START, 0x0000_0010 >> 2)
            .unwrap();

        // NA4 mode, locked
        cpu.write_csr_machine(Csr::PMPCFG_START, 0x0000_0091)
            .unwrap();

        cpu.priv_mode = RvPrivMode::M;

        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0010, 0x1111_1111).err(),
            Some(RvException::store_access_fault(0x0000_0010)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0014, 0x1111_1111).ok(),
            Some(()),
        );

        assert_ne!(
            cpu.read_bus(RvSize::Word, 0x0000_0010).ok(),
            Some(0x1111_1111),
        );
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0014).ok(),
            Some(0x1111_1111),
        );

        cpu.priv_mode = RvPrivMode::U;

        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0010, 0x2222_2222).err(),
            Some(RvException::store_access_fault(0x0000_0010)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0014, 0x2222_2222).ok(),
            Some(())
        );

        assert_ne!(
            cpu.read_bus(RvSize::Word, 0x0000_0010).ok(),
            Some(0x2222_2222),
        );
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0014).ok(),
            Some(0x2222_2222),
        );
    }

    #[test]
    fn test_pmp_execute() {
        const RV32_NO_OP: u32 = 0x00000013;
        let mut cpu = new_pmp_cpu(RV32_NO_OP);

        cpu.write_csr_machine(Csr::PMPADDR_START, 0x0000_0000)
            .unwrap();

        cpu.priv_mode = RvPrivMode::M;

        // NA4 mode, execute bit set, unlocked
        cpu.write_csr_machine(Csr::PMPCFG_START, 0x0000_0015)
            .unwrap();

        cpu.reset_pc();
        assert_eq!(cpu.exec_instr(None).ok(), Some(StepAction::Continue));

        // NA4 mode, execute bit unset, unlocked (should be ok in M mode)
        cpu.write_csr_machine(Csr::PMPCFG_START, 0x0000_0011)
            .unwrap();

        cpu.reset_pc();
        assert_eq!(cpu.exec_instr(None).ok(), Some(StepAction::Continue));

        cpu.priv_mode = RvPrivMode::U;

        // NA4 mode, execute bit set, unlocked
        cpu.write_csr_machine(Csr::PMPCFG_START, 0x0000_0015)
            .unwrap();

        cpu.reset_pc();
        assert_eq!(cpu.exec_instr(None).ok(), Some(StepAction::Continue));

        // NA4 mode, execute bit unset, unlocked (should fail in U mode)
        cpu.write_csr_machine(Csr::PMPCFG_START, 0x0000_0011)
            .unwrap();
        cpu.reset_pc();
        assert_eq!(
            cpu.exec_instr(None).err(),
            Some(RvException::instr_access_fault(0x0000_0000))
        );

        cpu.priv_mode = RvPrivMode::M;

        // NA4 mode, execute bit unset, locked (should be enforced even in M mode)
        cpu.write_csr_machine(Csr::PMPCFG_START, 0x0000_0091)
            .unwrap();
        cpu.reset_pc();
        assert_eq!(
            cpu.exec_instr(None).err(),
            Some(RvException::instr_access_fault(0x0000_0000))
        );
    }

    #[test]
    fn test_smepmp_mmwp() {
        let mut cpu = new_pmp_cpu(0xDEAD_BEEF);

        // Set MMWP mode
        cpu.write_csr_machine(Csr::MSECCFG, 0x0000_0002).unwrap();

        assert_eq!(cpu.read_csr_machine(Csr::MSECCFG).ok(), Some(0x0000_0002));

        cpu.write_csr_machine(Csr::PMPADDR_START, 0x0000_0000)
            .unwrap();

        // NA4 mode, read/write set, execute bit unset, unlocked
        cpu.write_csr_machine(Csr::PMPCFG_START, 0x0000_0013)
            .unwrap();

        cpu.priv_mode = RvPrivMode::M;

        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).ok(),
            Some(()),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0004, 0xFFFF_FFFF).err(),
            Some(RvException::store_access_fault(0x0000_0004)),
        );

        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).ok(),
            Some(0xFFFF_FFFF),
        );
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0004).err(),
            Some(RvException::load_access_fault(0x0000_0004)),
        );

        cpu.priv_mode = RvPrivMode::U;

        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0x0000_0000).ok(),
            Some(()),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0004, 0xFFFF_FFFF).ok(),
            Some(()),
        );

        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).ok(),
            Some(0x0000_0000),
        );
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0004).ok(),
            Some(0xFFFF_FFFF),
        );
    }

    #[test]
    fn test_smepmp_mml() {
        let mut cpu = new_pmp_cpu(0xDEAD_BEEF);
        let reset_cpu = |cpu: &mut Cpu<DynamicBus>| {
            cpu.do_reset();

            // Clear memory
            cpu.priv_mode = RvPrivMode::M;
            for i in (0..0x200).step_by(4) {
                cpu.write_bus(RvSize::Word, i, 0xDEAD_BEEF).unwrap();
            }

            // Set MML mode
            cpu.write_csr_machine(Csr::MSECCFG, 0x0000_0001).unwrap();
            cpu.write_csr_machine(Csr::PMPADDR_START, 0x0000_0000)
                .unwrap();
        };

        reset_cpu(&mut cpu);
        // NA4 mode, r/w/x unset, unlocked
        cpu.write_csr_machine(Csr::PMPCFG_START, 0x0000_0010)
            .unwrap();

        cpu.priv_mode = RvPrivMode::M;
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::load_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).err(),
            Some(RvException::store_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::instr_access_fault(0x0000_0000)),
        );

        cpu.priv_mode = RvPrivMode::U;
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::load_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).err(),
            Some(RvException::store_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::instr_access_fault(0x0000_0000)),
        );

        // NA4 mode, r/w/x unset, locked
        reset_cpu(&mut cpu);
        cpu.write_csr_machine(Csr::PMPCFG_START, 0x0000_0090)
            .unwrap();

        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::load_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).err(),
            Some(RvException::store_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::instr_access_fault(0x0000_0000)),
        );

        cpu.priv_mode = RvPrivMode::U;
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::load_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).err(),
            Some(RvException::store_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::instr_access_fault(0x0000_0000)),
        );

        reset_cpu(&mut cpu);
        // NA4 mode, r set, w/x unset, unlocked
        cpu.write_csr_machine(Csr::PMPCFG_START, 0x0000_0011)
            .unwrap();

        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::load_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).err(),
            Some(RvException::store_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::instr_access_fault(0x0000_0000)),
        );

        cpu.priv_mode = RvPrivMode::U;
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).ok(),
            Some(0xDEAD_BEEF),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).err(),
            Some(RvException::store_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::instr_access_fault(0x0000_0000)),
        );

        reset_cpu(&mut cpu);
        // NA4 mode, w set, r/x unset, unlocked
        cpu.write_csr_machine(Csr::PMPCFG_START, 0x0000_0012)
            .unwrap();

        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).ok(),
            Some(0xDEAD_BEEF),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).ok(),
            Some(()),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::instr_access_fault(0x0000_0000)),
        );

        cpu.priv_mode = RvPrivMode::U;
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).ok(),
            Some(0xFFFF_FFFF),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).err(),
            Some(RvException::store_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::instr_access_fault(0x0000_0000)),
        );

        reset_cpu(&mut cpu);
        // NA4 mode, w set, r/x unset, locked
        cpu.write_csr_machine(Csr::PMPCFG_START, 0x0000_0092)
            .unwrap();

        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::load_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).err(),
            Some(RvException::store_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).ok(),
            Some(0xDEAD_BEEF),
        );

        cpu.priv_mode = RvPrivMode::U;
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::load_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).err(),
            Some(RvException::store_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).ok(),
            Some(0xDEAD_BEEF),
        );

        reset_cpu(&mut cpu);
        // NA4 mode, x set, r/w unset, unlocked
        cpu.write_csr_machine(Csr::PMPCFG_START, 0x0000_0014)
            .unwrap();

        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::load_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).err(),
            Some(RvException::store_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::instr_access_fault(0x0000_0000)),
        );

        cpu.priv_mode = RvPrivMode::U;
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::load_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).err(),
            Some(RvException::store_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).ok(),
            Some(0xDEAD_BEEF),
        );

        reset_cpu(&mut cpu);
        // NA4 mode, x set, r/w unset, locked
        cpu.write_csr_machine(Csr::PMPCFG_START, 0x0000_0094)
            .unwrap();

        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::load_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).err(),
            Some(RvException::store_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).ok(),
            Some(0xDEAD_BEEF),
        );

        cpu.priv_mode = RvPrivMode::U;
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::load_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).err(),
            Some(RvException::store_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::instr_access_fault(0x0000_0000)),
        );

        reset_cpu(&mut cpu);
        // NA4 mode, r/w/x set, unlocked
        cpu.write_csr_machine(Csr::PMPCFG_START, 0x0000_0017)
            .unwrap();

        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::load_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).err(),
            Some(RvException::store_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::instr_access_fault(0x0000_0000)),
        );

        cpu.priv_mode = RvPrivMode::U;
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).ok(),
            Some(0xDEAD_BEEF),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).ok(),
            Some(()),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).ok(),
            Some(0xFFFF_FFFF),
        );

        reset_cpu(&mut cpu);
        // NA4 mode, r/w/x set, locked
        cpu.write_csr_machine(Csr::PMPCFG_START, 0x0000_0097)
            .unwrap();

        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).ok(),
            Some(0xDEAD_BEEF),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).err(),
            Some(RvException::store_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::instr_access_fault(0x0000_0000)),
        );

        cpu.priv_mode = RvPrivMode::U;
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).ok(),
            Some(0xDEAD_BEEF),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).err(),
            Some(RvException::store_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::instr_access_fault(0x0000_0000)),
        );

        reset_cpu(&mut cpu);
        // NA4 mode, w/x set, r unset, unlocked
        cpu.write_csr_machine(Csr::PMPCFG_START, 0x0000_0016)
            .unwrap();

        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).ok(),
            Some(0xDEAD_BEEF),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).ok(),
            Some(()),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::instr_access_fault(0x0000_0000)),
        );

        cpu.priv_mode = RvPrivMode::U;
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).ok(),
            Some(0xFFFF_FFFF),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).ok(),
            Some(()),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::instr_access_fault(0x0000_0000)),
        );

        reset_cpu(&mut cpu);
        // NA4 mode, w/x set, r unset, locked
        cpu.write_csr_machine(Csr::PMPCFG_START, 0x0000_0096)
            .unwrap();

        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).ok(),
            Some(0xDEAD_BEEF),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).err(),
            Some(RvException::store_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).ok(),
            Some(0xDEAD_BEEF),
        );

        cpu.priv_mode = RvPrivMode::U;
        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::load_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).err(),
            Some(RvException::store_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).ok(),
            Some(0xDEAD_BEEF),
        );
    }

    #[test]
    fn test_pmp_mprv() {
        let mut cpu = new_pmp_cpu(0xDEAD_BEEF);

        cpu.write_csr_machine(Csr::PMPADDR_START, 0x0000_0000)
            .unwrap();

        // NA4 mode, execute only, unlocked
        cpu.write_csr_machine(Csr::PMPCFG_START, 0x0000_0014)
            .unwrap();

        // Set MPRV bit and MPP to M
        let mut mstatus = RvMStatus(cpu.read_csr_machine(Csr::MSTATUS).unwrap());
        mstatus.set_mprv(1);
        mstatus.set_mpp(RvPrivMode::M);
        cpu.write_csr_machine(Csr::MSTATUS, mstatus.0).unwrap();

        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).ok(),
            Some(0xDEAD_BEEF),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).ok(),
            Some(()),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).ok(),
            Some(0xFFFF_FFFF),
        );

        mstatus.set_mpp(RvPrivMode::U);
        cpu.write_csr_machine(Csr::MSTATUS, mstatus.0).unwrap();

        assert_eq!(
            cpu.read_bus(RvSize::Word, 0x0000_0000).err(),
            Some(RvException::load_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.write_bus(RvSize::Word, 0x0000_0000, 0xFFFF_FFFF).err(),
            Some(RvException::store_access_fault(0x0000_0000)),
        );
        assert_eq!(
            cpu.read_instr(RvSize::Word, 0x0000_0000).ok(),
            Some(0xFFFF_FFFF),
        );
    }

    #[test]
    fn test_bus_poll() {
        const RV32_NO_OP: u32 = 0x00000013;

        let clock = Rc::new(Clock::new());
        let timer = Timer::new(&clock);
        let mut bus = DynamicBus::new();

        let rom = Rom::new(
            std::iter::repeat_n(RV32_NO_OP, 256)
                .flat_map(u32::to_le_bytes)
                .collect(),
        );
        bus.attach_dev("ROM", 0..=0x3ff, Box::new(rom)).unwrap();

        let fake_bus = FakeBus::new();
        let fake_bus_log = fake_bus.log.clone();
        bus.attach_dev("FAKE", 0x2000..=0x3000, Box::new(fake_bus))
            .unwrap();

        let mut action0 = Some(timer.schedule_poll_in(31));

        let pic = Rc::new(Pic::new());
        let args = CpuArgs::default();
        let mut cpu = Cpu::new(bus, clock.clone(), pic, args, Rc::new(Cell::new(0)));
        for i in 0..30 {
            assert_eq!(cpu.clock.now(), i);
            assert_eq!(cpu.step(None), StepAction::Continue);
        }
        assert_eq!(fake_bus_log.take(), "");
        assert!(!timer.fired(&mut action0));

        assert_eq!(cpu.step(None), StepAction::Continue);
        assert_eq!(fake_bus_log.take(), "poll()\n");
        assert!(timer.fired(&mut action0));

        assert_eq!(cpu.read_pc(), 31 * 4);
    }

    pub fn count_executed(coverage: &CodeCoverage) -> usize {
        coverage
            .rom_bit_vec
            .iter()
            .filter(|&executed| executed)
            .count()
    }

    #[test]
    fn test_coverage() {
        // represent program as an array of 16-bit and 32-bit instructions
        let instructions = [
            Instr::Compressed(0x1234),
            Instr::Compressed(0xABCD),
            Instr::General(0xDEADBEEF),
        ];

        // Instantiate coverage with a capacity for the mix of instructions above
        let args = CpuOrgArgs::default();
        let mut coverage = CodeCoverage::new(args);

        // Log execution of the instructions above
        coverage.log_execution(0, &instructions[0]);
        coverage.log_execution(2, &instructions[1]);
        coverage.log_execution(4, &instructions[2]);

        // Check for expected values
        assert_eq!(count_executed(&coverage), 8);
    }

    #[test]
    fn test_multiple_events_not_lost() {
        const RV32_NO_OP: u32 = 0x00000013;

        let clock = Rc::new(Clock::new());
        let timer = Timer::new(&clock);
        let mut bus = DynamicBus::new();

        let rom = Rom::new(
            std::iter::repeat_n(RV32_NO_OP, 256)
                .flat_map(u32::to_le_bytes)
                .collect(),
        );
        bus.attach_dev("ROM", 0..=0x3ff, Box::new(rom)).unwrap();

        let mut action0 = Some(timer.schedule_poll_in(31));
        timer.schedule_action_in(31, TimerAction::InternalTimerLocalInterrupt { timer_id: 0 });
        timer.schedule_action_in(
            31,
            TimerAction::ExtInt {
                irq: 1,
                can_wake: true,
            },
        );

        let pic = Rc::new(Pic::new());
        let args = CpuArgs::default();
        let mut cpu = Cpu::new(bus, clock.clone(), pic, args, Rc::new(Cell::new(0)));
        cpu.csrs.internal_timers.write_mitcnt(0, 100);
        cpu.global_int_en = true;
        cpu.ext_int_en = true;

        for i in 0..30 {
            assert_eq!(cpu.clock.now(), i);
            assert_eq!(cpu.step(None), StepAction::Continue);
        }
        assert!(!timer.fired(&mut action0));

        assert_eq!(cpu.internal_timer_local_int_counter, 0);
        assert_eq!(cpu.external_int_counter, 0);

        assert_eq!(cpu.step(None), StepAction::Continue);

        assert!(timer.fired(&mut action0));
        // the external interrupt should be handled first
        assert_eq!(cpu.internal_timer_local_int_counter, 0);
        assert_eq!(cpu.external_int_counter, 1);

        // this will trigger a disabling of the global interrupt enable, which takes priority
        assert_eq!(cpu.step(None), StepAction::Continue);

        // re-allow global interrupts
        cpu.global_int_en = true;
        assert_eq!(cpu.step(None), StepAction::Continue);

        // now the timer interrupt should be processed
        assert_eq!(cpu.internal_timer_local_int_counter, 1);
        assert_eq!(cpu.external_int_counter, 1);
        // the timer value should now be 0
        assert_eq!(cpu.csrs.internal_timers.read_mitcnt0(), 0);
    }

    #[test]
    fn test_warm_reset_disables_interrupts() {
        const RV32_NO_OP: u32 = 0x00000013;

        let clock = Rc::new(Clock::new());
        let timer = Timer::new(&clock);
        let mut bus = DynamicBus::new();
        let rom = Rom::new(
            std::iter::repeat_n(RV32_NO_OP, 256)
                .flat_map(u32::to_le_bytes)
                .collect(),
        );
        bus.attach_dev("ROM", 0..=0x3ff, Box::new(rom)).unwrap();

        let pic = Rc::new(Pic::new());
        let args = CpuArgs::default();
        let mut cpu = Cpu::new(bus, clock.clone(), pic, args, Rc::new(Cell::new(0)));
        cpu.global_int_en = true;
        cpu.ext_int_en = true;

        cpu.warm_reset();
        assert_eq!(cpu.step(None), StepAction::Continue);
        timer.schedule_action_in(
            0,
            TimerAction::ExtInt {
                irq: 1,
                can_wake: true,
            },
        );
        assert_eq!(cpu.step(None), StepAction::Continue);

        assert_eq!(cpu.external_int_counter, 0);
    }

    #[test]
    fn test_masked_interrupt_is_taken_when_unmasked() {
        const RV32_NO_OP: u32 = 0x00000013;

        let clock = Rc::new(Clock::new());
        let timer = Timer::new(&clock);
        let mut bus = DynamicBus::new();
        let rom = Rom::new(
            std::iter::repeat_n(RV32_NO_OP, 256)
                .flat_map(u32::to_le_bytes)
                .collect(),
        );
        bus.attach_dev("ROM", 0..=0x3ff, Box::new(rom)).unwrap();

        let pic = Rc::new(Pic::new());
        let args = CpuArgs::default();
        let mut cpu = Cpu::new(bus, clock.clone(), pic, args, Rc::new(Cell::new(0)));
        cpu.csrs.internal_timers.write_mitcnt(0, 100);
        timer.schedule_action_in(1, TimerAction::InternalTimerLocalInterrupt { timer_id: 0 });

        // Global interrupts are off, so the interrupt stays pending.
        for _ in 0..10 {
            assert_eq!(cpu.step(None), StepAction::Continue);
        }
        assert_eq!(cpu.internal_timer_local_int_counter, 0);
        assert_eq!(cpu.read_pc(), 40);

        cpu.global_int_en = true;
        assert_eq!(cpu.step(None), StepAction::Continue);
        assert_eq!(cpu.internal_timer_local_int_counter, 1);

        // It is taken once.
        cpu.global_int_en = true;
        assert_eq!(cpu.step(None), StepAction::Continue);
        assert_eq!(cpu.internal_timer_local_int_counter, 1);
    }

    #[test]
    fn test_machine_timer_interrupt_clear() {
        const RV32_NO_OP: u32 = 0x00000013;
        const MTIP: u32 = 1 << 7;

        let clock = Rc::new(Clock::new());
        let timer = Timer::new(&clock);
        let mut bus = DynamicBus::new();
        let rom = Rom::new(
            std::iter::repeat_n(RV32_NO_OP, 256)
                .flat_map(u32::to_le_bytes)
                .collect(),
        );
        bus.attach_dev("ROM", 0..=0x3ff, Box::new(rom)).unwrap();

        let pic = Rc::new(Pic::new());
        let mut cpu = Cpu::new(
            bus,
            clock.clone(),
            pic,
            CpuArgs::default(),
            Rc::new(Cell::new(0)),
        );
        // mip reads are masked by mie, so enable MTIE to observe MTIP.
        cpu.csrs.write(RvPrivMode::M, Csr::MIE, MTIP).unwrap();
        cpu.global_int_en = true;

        timer.schedule_action_in(1, TimerAction::MachineTimerInterrupt);
        assert_eq!(cpu.step(None), StepAction::Continue);
        assert_eq!(cpu.csrs.read(RvPrivMode::M, Csr::MIP).unwrap() & MTIP, MTIP);

        timer.schedule_action_in(1, TimerAction::MachineTimerInterruptClear);
        assert_eq!(cpu.step(None), StepAction::Continue);
        assert_eq!(cpu.csrs.read(RvPrivMode::M, Csr::MIP).unwrap() & MTIP, 0);

        // A clear and an assert in the same cycle leave MTIP asserted. Interrupts are still
        // masked by the trap above, so both actions are handled in this step.
        timer.schedule_action_in(1, TimerAction::MachineTimerInterrupt);
        timer.schedule_action_in(1, TimerAction::MachineTimerInterruptClear);
        assert_eq!(cpu.step(None), StepAction::Continue);
        assert_eq!(cpu.csrs.read(RvPrivMode::M, Csr::MIP).unwrap() & MTIP, MTIP);

        // A clear also drops an assert still waiting for interrupts to be enabled.
        timer.schedule_action_in(1, TimerAction::MachineTimerInterruptClear);
        assert_eq!(cpu.step(None), StepAction::Continue);
        timer.schedule_action_in(1, TimerAction::MachineTimerInterrupt);
        assert_eq!(cpu.step(None), StepAction::Continue);
        assert_eq!(cpu.csrs.read(RvPrivMode::M, Csr::MIP).unwrap() & MTIP, MTIP);
        timer.schedule_action_in(1, TimerAction::MachineTimerInterruptClear);
        assert_eq!(cpu.step(None), StepAction::Continue);
        assert_eq!(cpu.csrs.read(RvPrivMode::M, Csr::MIP).unwrap() & MTIP, 0);
        let taken = cpu.internal_timer_local_int_counter;
        cpu.global_int_en = true;
        assert_eq!(cpu.step(None), StepAction::Continue);
        assert_eq!(cpu.csrs.read(RvPrivMode::M, Csr::MIP).unwrap() & MTIP, 0);
        assert_eq!(cpu.internal_timer_local_int_counter, taken);
    }
}
