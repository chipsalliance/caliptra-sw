/*++

Licensed under the Apache-2.0 license.

File Name:

    otp_fc.rs

Abstract:

    File contains the subsystem fuse controller.

--*/

use std::{cell::RefCell, ops::Range, rc::Rc};

use caliptra_emu_bus::{ActionHandle, Bus, BusError, Clock, Timer};
use caliptra_emu_crypto::otp_digest::{otp_digest, otp_scramble, otp_unscramble};
use caliptra_emu_types::{RvAddr, RvData, RvSize};
use caliptra_hw_model_types::CaliptraHwVersion;
use smlang::statemachine;
use tock_registers::register_bitfields;

use crate::SocRegistersInternal;

register_bitfields! {
    u32,

    /// Status Register
    pub Status [
        DAI_ERROR OFFSET(24) NUMBITS(1) [],
        /// Data Access Interface Idle Status
        DAI_IDLE OFFSET(30) NUMBITS(1) [
            Busy = 0,
            Idle = 1
        ]
    ]
}

const STATUS_OFFSET: RvAddr = 0x10;
const DIRECT_ACCESS_REGWEN_OFFSET: RvAddr = 0x7c;
const DIRECT_ACCESS_CMD_OFFSET: RvAddr = 0x80;
const DIRECT_ACCESS_ADDRESS_OFFSET: RvAddr = 0x84;
const DIRECT_ACCESS_WDATA_0_OFFSET: RvAddr = 0x88;
const DIRECT_ACCESS_WDATA_1_OFFSET: RvAddr = 0x8c;
const DIRECT_ACCESS_RDATA_0_OFFSET: RvAddr = 0x90;
const DIRECT_ACCESS_RDATA_1_OFFSET: RvAddr = 0x94;
/// Only exists on 2.2 and later hardware.
const SECRET_DIGEST_READ_LOCK_OFFSET: RvAddr = 0xec;

/// How long the DAI is busy with a command, in Caliptra clock cycles.
///
/// This is not a hardware figure. It only has to be longer than a DMA register
/// access, so that firmware that does not wait for the DAI fails.
const DAI_CMD_TICKS: u64 = 1000;

/// DAI addresses are 12 bits wide.
const DAI_ADDRESS_MASK: u32 = 0xfff;

/// Offsets in the SoC register block.
const SS_UDS_SEED_BASE_ADDR_L_OFFSET: RvAddr = 0x520;
const SS_DEBUG_INTENT_OFFSET: RvAddr = 0x530;

/// Digest parameters from `otp_ctrl_part_pkg.sv`.
const OTP_DIGEST_IV: u64 = 0x90C7F21F6224F027;
const OTP_DIGEST_CONST: u128 = 0xF98C48B1F93772844A22D4B78FE0266F;

const UDS_SIZE_BYTES: usize = 64;
/// Size of a digest or of a zeroization marker.
const METADATA_SIZE_BYTES: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DaiCmd {
    Read = 0x1,
    Write = 0x2,
    Digest = 0x4,
    Zeroize = 0x8,
}

impl TryFrom<u32> for DaiCmd {
    type Error = ();

    fn try_from(val: u32) -> Result<Self, Self::Error> {
        match val {
            0x1 => Ok(DaiCmd::Read),
            0x2 => Ok(DaiCmd::Write),
            0x4 => Ok(DaiCmd::Digest),
            0x8 => Ok(DaiCmd::Zeroize),
            _ => Err(()),
        }
    }
}

// The DAI runs one command at a time. A command takes effect when it completes.
statemachine! {
    transitions: {
        *Idle + Read / start = Reading,
        Idle + Write / start = Writing,
        Idle + Digest / start = Digesting,
        Idle + Zeroize / start = Zeroizing,

        Reading + Complete / finish_read = Idle,
        Writing + Complete / finish_write = Idle,
        Digesting + Complete / finish_digest = Idle,
        Zeroizing + Complete / finish_zeroize = Idle,

        _ + Reset / reset = Idle,
    }
}

/// DAI error codes, as reported by the hardware's `ERR_CODE` register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum DaiError {
    MacroError = 1,
    MacroWriteBlankError = 4,
    AccessError = 5,
}

/// Location and properties of an OTP partition.
///
/// A partition ends with its digest, if any, and then its zeroization marker,
/// if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OtpPartition {
    pub byte_offset: usize,
    /// Size including the digest and the zeroization marker.
    pub byte_size: usize,
    /// Secret partitions are accessed in 64-bit granules.
    pub secret: bool,
    /// The partition can be zeroized, and ends with a zeroization marker.
    pub zeroizable: bool,
    /// The digest is computed by the hardware, not written by software.
    pub hw_digest: bool,
    pub digest_offset: Option<usize>,
    /// Key that scrambles the data. `None` stores it in the clear.
    pub scramble_key: Option<u128>,
}

impl OtpPartition {
    fn range(&self) -> Range<usize> {
        self.byte_offset..self.byte_offset + self.byte_size
    }

    fn is_digest(&self, addr: usize) -> bool {
        self.digest_offset
            .is_some_and(|digest| (digest..digest + METADATA_SIZE_BYTES).contains(&addr))
    }

    fn is_zeroization_marker(&self, addr: usize) -> bool {
        self.zeroizable && addr >= self.range().end - METADATA_SIZE_BYTES
    }

    fn granule_size(&self, addr: usize) -> usize {
        if self.secret || self.is_digest(addr) || self.is_zeroization_marker(addr) {
            8
        } else {
            4
        }
    }

    /// Digests and zeroization markers are never scrambled.
    fn scramble_key_at(&self, addr: usize) -> Option<u128> {
        if self.is_digest(addr) || self.is_zeroization_marker(addr) {
            None
        } else {
            self.scramble_key
        }
    }
}

/// Fuse map used when Caliptra is emulated without the rest of the subsystem.
///
/// It only has the UDS partition followed by the four field entropy
/// partitions, stored in the clear.
pub struct DefaultFuseMap;

impl DefaultFuseMap {
    pub const UDS_OFFSET: usize = 0x800;
    const UDS_PARTITION_SIZE: usize = UDS_SIZE_BYTES + 2 * METADATA_SIZE_BYTES;
    const FE_SIZE: usize = 8;
    const FE_PARTITION_SIZE: usize = Self::FE_SIZE + 2 * METADATA_SIZE_BYTES;
    const FE_PARTITION_COUNT: usize = 4;

    pub fn partitions() -> Vec<OtpPartition> {
        let partition = |byte_offset, data_size| OtpPartition {
            byte_offset,
            byte_size: data_size + 2 * METADATA_SIZE_BYTES,
            secret: true,
            zeroizable: true,
            hw_digest: true,
            digest_offset: Some(byte_offset + data_size),
            scramble_key: None,
        };
        let fe_offset = Self::UDS_OFFSET + Self::UDS_PARTITION_SIZE;
        std::iter::once(partition(Self::UDS_OFFSET, UDS_SIZE_BYTES))
            .chain(
                (0..Self::FE_PARTITION_COUNT)
                    .map(|i| partition(fe_offset + i * Self::FE_PARTITION_SIZE, Self::FE_SIZE)),
            )
            .collect()
    }
}

/// A granule addressed by a DAI command.
struct Granule {
    partition: OtpPartition,
    addr: usize,
    size: usize,
}

impl Granule {
    fn range(&self) -> Range<usize> {
        self.addr..self.addr + self.size
    }
}

struct Context {
    /// The hardware can hide the digests of secret partitions.
    has_secret_digest_read_lock: bool,
    partitions: Vec<OtpPartition>,
    fuses: Rc<RefCell<Vec<u8>>>,
    soc_reg: SocRegistersInternal,
    regwen: bool,
    address: u32,
    wdata: [u32; 2],
    rdata: [u32; 2],
    dai_error: Option<DaiError>,
    secret_digest_read_locked: bool,
    write_locks: Vec<Range<usize>>,
    error_injection: bool,
}

/// Commands report errors in `dai_error`, so no transition fails.
impl StateMachineContext for Context {
    fn start(&mut self) -> Result<(), ()> {
        self.rdata = [0; 2];
        self.dai_error = None;
        Ok(())
    }

    fn finish_read(&mut self) -> Result<(), ()> {
        self.dai_error = self.dai_read().err();
        Ok(())
    }

    fn finish_write(&mut self) -> Result<(), ()> {
        self.dai_error = self.dai_write().err();
        Ok(())
    }

    fn finish_digest(&mut self) -> Result<(), ()> {
        self.dai_error = self.dai_digest().err();
        Ok(())
    }

    fn finish_zeroize(&mut self) -> Result<(), ()> {
        self.dai_error = self.dai_zeroize().err();
        Ok(())
    }

    fn reset(&mut self) -> Result<(), ()> {
        self.regwen = true;
        self.address = 0;
        self.wdata = [0; 2];
        self.rdata = [0; 2];
        self.dai_error = None;
        self.secret_digest_read_locked = false;
        self.write_locks.clear();
        Ok(())
    }
}

impl Context {
    fn granule(&self) -> Result<Granule, DaiError> {
        let addr = self.address as usize;
        let partition = *self
            .partitions
            .iter()
            .find(|partition| partition.range().contains(&addr))
            .ok_or(DaiError::AccessError)?;
        let size = partition.granule_size(addr);
        Ok(Granule {
            partition,
            addr: addr & !(size - 1),
            size,
        })
    }

    fn load(&self, granule: &Granule) -> u64 {
        let mut bytes = [0; 8];
        bytes[..granule.size].copy_from_slice(&self.fuses.borrow()[granule.range()]);
        u64::from_le_bytes(bytes)
    }

    /// Burn fuses. Like the hardware, refuse to clear bits that are already set.
    fn burn(&mut self, granule: &Granule, value: u64) -> Result<(), DaiError> {
        if self
            .write_locks
            .iter()
            .any(|lock| lock.start < granule.range().end && granule.addr < lock.end)
        {
            return Err(DaiError::AccessError);
        }
        let current = self.load(granule);
        if current & value != current {
            return Err(DaiError::MacroWriteBlankError);
        }
        self.fuses.borrow_mut()[granule.range()]
            .copy_from_slice(&value.to_le_bytes()[..granule.size]);
        Ok(())
    }

    fn dai_read(&mut self) -> Result<(), DaiError> {
        let granule = self.granule()?;
        if self.error_injection {
            return Err(DaiError::MacroError);
        }
        if granule.partition.secret
            && granule.partition.is_digest(granule.addr)
            && self.secret_digests_hidden()
        {
            // The hardware returns zero without an error.
            return Ok(());
        }
        let mut value = self.load(&granule);
        if let Some(key) = granule.partition.scramble_key_at(granule.addr) {
            value = otp_unscramble(value, key);
        }
        self.rdata = [value as u32, (value >> 32) as u32];
        Ok(())
    }

    fn secret_digests_hidden(&mut self) -> bool {
        self.has_secret_digest_read_lock
            && (self.secret_digest_read_locked
                || self
                    .soc_reg
                    .read(RvSize::Word, SS_DEBUG_INTENT_OFFSET)
                    .is_ok_and(|debug_intent| debug_intent & 1 != 0))
    }

    fn dai_write(&mut self) -> Result<(), DaiError> {
        let granule = self.granule()?;
        let partition = &granule.partition;
        // Only the hardware writes a hardware digest and what follows it.
        if partition.hw_digest
            && partition
                .digest_offset
                .is_some_and(|digest| granule.addr >= digest)
        {
            return Err(DaiError::AccessError);
        }
        let mut value = u64::from(self.wdata[0]);
        if granule.size == 8 {
            value |= u64::from(self.wdata[1]) << 32;
        }
        if let Some(key) = partition.scramble_key_at(granule.addr) {
            value = otp_scramble(value, key);
        }
        self.burn(&granule, value)
    }

    fn dai_digest(&mut self) -> Result<(), DaiError> {
        let partition = self.granule()?.partition;
        let digest_offset = partition
            .digest_offset
            .filter(|_| partition.hw_digest)
            .ok_or(DaiError::AccessError)?;
        // The digest covers the data as stored, so after scrambling.
        let digest = otp_digest(
            &self.fuses.borrow()[partition.byte_offset..digest_offset],
            OTP_DIGEST_IV,
            OTP_DIGEST_CONST,
        );
        self.burn(
            &Granule {
                partition,
                addr: digest_offset,
                size: METADATA_SIZE_BYTES,
            },
            digest,
        )?;
        self.load_uds(&partition, digest_offset);
        Ok(())
    }

    /// Give Caliptra the UDS seed that was just programmed.
    ///
    /// The hardware does this on the next reset. The emulator does it as soon as
    /// the partition is finalized.
    fn load_uds(&mut self, partition: &OtpPartition, digest_offset: usize) {
        let Ok(uds_base) = self
            .soc_reg
            .read(RvSize::Word, SS_UDS_SEED_BASE_ADDR_L_OFFSET)
        else {
            return;
        };
        if (uds_base & DAI_ADDRESS_MASK) as usize != partition.byte_offset
            || digest_offset - partition.byte_offset != UDS_SIZE_BYTES
        {
            return;
        }
        let mut seed = [0u32; UDS_SIZE_BYTES / 4];
        for (i, words) in seed.chunks_exact_mut(2).enumerate() {
            let mut value = self.load(&Granule {
                partition: *partition,
                addr: partition.byte_offset + i * 8,
                size: 8,
            });
            if let Some(key) = partition.scramble_key {
                value = otp_unscramble(value, key);
            }
            words.copy_from_slice(&[value as u32, (value >> 32) as u32]);
        }
        self.soc_reg.set_uds_seed(&seed);
    }

    fn dai_zeroize(&mut self) -> Result<(), DaiError> {
        let granule = self.granule()?;
        if !granule.partition.zeroizable {
            return Err(DaiError::AccessError);
        }
        let value: u8 = if self.error_injection { 0xee } else { 0xff };
        self.fuses.borrow_mut()[granule.range()].fill(value);
        self.rdata = [u32::from_ne_bytes([value; 4]); 2];
        Ok(())
    }
}

struct FuseControllerImpl {
    state_machine: StateMachine<Context>,
    timer: Timer,
    complete_action: Option<ActionHandle>,
}

impl FuseControllerImpl {
    fn is_idle(&self) -> bool {
        matches!(self.state_machine.state(), States::Idle)
    }

    fn status(&self) -> u32 {
        let mut status = if self.is_idle() {
            Status::DAI_IDLE::Idle.value
        } else {
            Status::DAI_IDLE::Busy.value
        };
        if self.state_machine.context().dai_error.is_some() {
            status |= Status::DAI_ERROR::SET.value;
        }
        status
    }

    /// The hardware locks the DAI registers while a command runs.
    fn regwen(&self) -> bool {
        self.state_machine.context().regwen && self.is_idle()
    }

    fn read(&mut self, addr: RvAddr) -> Result<RvData, BusError> {
        let context = self.state_machine.context();
        match addr {
            STATUS_OFFSET => Ok(self.status()),
            DIRECT_ACCESS_REGWEN_OFFSET => Ok(self.regwen().into()),
            DIRECT_ACCESS_ADDRESS_OFFSET => Ok(context.address),
            DIRECT_ACCESS_WDATA_0_OFFSET => Ok(context.wdata[0]),
            DIRECT_ACCESS_WDATA_1_OFFSET => Ok(context.wdata[1]),
            DIRECT_ACCESS_RDATA_0_OFFSET => Ok(context.rdata[0]),
            DIRECT_ACCESS_RDATA_1_OFFSET => Ok(context.rdata[1]),
            SECRET_DIGEST_READ_LOCK_OFFSET if context.has_secret_digest_read_lock => {
                Ok(context.secret_digest_read_locked.into())
            }
            _ => Err(BusError::LoadAccessFault),
        }
    }

    fn write(&mut self, addr: RvAddr, val: RvData) -> Result<(), BusError> {
        let regwen = self.regwen();
        let context = self.state_machine.context_mut();
        match addr {
            // Software can only clear REGWEN.
            DIRECT_ACCESS_REGWEN_OFFSET => context.regwen &= val & 1 != 0,
            DIRECT_ACCESS_CMD_OFFSET
            | DIRECT_ACCESS_ADDRESS_OFFSET
            | DIRECT_ACCESS_WDATA_0_OFFSET
            | DIRECT_ACCESS_WDATA_1_OFFSET
                if !regwen => {}
            DIRECT_ACCESS_CMD_OFFSET => self.start_cmd(val),
            DIRECT_ACCESS_ADDRESS_OFFSET => context.address = val & DAI_ADDRESS_MASK,
            DIRECT_ACCESS_WDATA_0_OFFSET => context.wdata[0] = val,
            DIRECT_ACCESS_WDATA_1_OFFSET => context.wdata[1] = val,
            SECRET_DIGEST_READ_LOCK_OFFSET if context.has_secret_digest_read_lock => {
                context.secret_digest_read_locked |= val & 1 != 0
            }
            _ => return Err(BusError::StoreAccessFault),
        }
        Ok(())
    }

    fn start_cmd(&mut self, val: u32) {
        let event = match DaiCmd::try_from(val) {
            Ok(DaiCmd::Read) => Events::Read,
            Ok(DaiCmd::Write) => Events::Write,
            Ok(DaiCmd::Digest) => Events::Digest,
            Ok(DaiCmd::Zeroize) => Events::Zeroize,
            // The hardware ignores invalid commands.
            Err(()) => return,
        };
        self.process_event(event);
        self.complete_action = Some(self.timer.schedule_poll_in(DAI_CMD_TICKS));
    }

    fn poll(&mut self) {
        if self.timer.fired(&mut self.complete_action) {
            self.process_event(Events::Complete);
        }
    }

    /// A command that is still running is dropped.
    fn warm_reset(&mut self) {
        if let Some(action) = self.complete_action.take() {
            self.timer.cancel(action);
        }
        self.process_event(Events::Reset);
    }

    fn process_event(&mut self, event: Events) {
        assert!(
            self.state_machine.process_event(event).is_ok(),
            "Invalid fuse controller transition"
        );
    }
}

/// Fuse controller
///
/// This is a handle: clones share the same fuses and registers, so Caliptra and
/// the MCU can use one fuse controller.
///
/// It models the direct access interface (DAI). A subsystem emulator has to
/// provide the registers that Caliptra does not use.
///
/// Commands run on Caliptra's clock, whichever core issues them. They only
/// complete while Caliptra's CPU is being stepped, even if it is halted.
#[derive(Clone)]
pub struct FuseController {
    regs: Rc<RefCell<FuseControllerImpl>>,
}

impl FuseController {
    /// Create a fuse controller with blank fuses.
    pub fn new(
        clock: &Clock,
        soc_reg: SocRegistersInternal,
        hw_version: CaliptraHwVersion,
        partitions: Vec<OtpPartition>,
    ) -> Self {
        let has_secret_digest_read_lock = match hw_version {
            CaliptraHwVersion::V2_0 | CaliptraHwVersion::V2_1 => false,
            CaliptraHwVersion::V2_2 | CaliptraHwVersion::Latest => true,
        };
        let size = partitions
            .iter()
            .map(|partition| partition.range().end)
            .max()
            .unwrap_or(0);
        Self {
            regs: Rc::new(RefCell::new(FuseControllerImpl {
                state_machine: StateMachine::new(Context {
                    has_secret_digest_read_lock,
                    partitions,
                    fuses: Rc::new(RefCell::new(vec![0; size])),
                    soc_reg,
                    regwen: true,
                    address: 0,
                    wdata: [0; 2],
                    rdata: [0; 2],
                    dai_error: None,
                    secret_digest_read_locked: false,
                    write_locks: vec![],
                    error_injection: false,
                }),
                timer: clock.timer(),
                complete_action: None,
            })),
        }
    }

    /// The raw fuses, indexed by DAI address. Secret data is scrambled.
    pub fn fuses(&self) -> Rc<RefCell<Vec<u8>>> {
        self.regs.borrow().state_machine.context().fuses.clone()
    }

    /// Error of the last DAI command that completed.
    pub fn dai_error(&self) -> Option<DaiError> {
        self.regs.borrow().state_machine.context().dai_error
    }

    /// Reject DAI writes to a range of fuses until the next warm reset.
    pub fn lock_writes(&self, range: Range<usize>) {
        self.with_context(|context| context.write_locks.push(range));
    }

    /// Lock the DAI, as firmware does by clearing `DIRECT_ACCESS_REGWEN`.
    pub fn lock_dai(&self) {
        self.with_context(|context| context.regwen = false);
    }

    /// Hide the digests of secret partitions, as firmware does on 2.2 and later
    /// hardware with `SECRET_DIGEST_READ_LOCK`.
    pub fn lock_secret_digests(&self) {
        self.with_context(|context| context.secret_digest_read_locked = true);
    }

    /// Make DAI reads fail and zeroization leave some bits unset.
    pub fn set_error_injection(&self, enable: bool) {
        self.with_context(|context| context.error_injection = enable);
    }

    fn with_context(&self, f: impl FnOnce(&mut Context)) {
        f(self.regs.borrow_mut().state_machine.context_mut());
    }
}

impl Bus for FuseController {
    fn read(&mut self, size: RvSize, addr: RvAddr) -> Result<RvData, BusError> {
        if size != RvSize::Word {
            return Err(BusError::LoadAccessFault);
        }
        self.regs.borrow_mut().read(addr)
    }

    fn write(&mut self, size: RvSize, addr: RvAddr, val: RvData) -> Result<(), BusError> {
        if size != RvSize::Word {
            return Err(BusError::StoreAccessFault);
        }
        self.regs.borrow_mut().write(addr, val)
    }

    fn poll(&mut self) {
        self.regs.borrow_mut().poll();
    }

    fn warm_reset(&mut self) {
        self.regs.borrow_mut().warm_reset();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CaliptraRootBus, CaliptraRootBusArgs};
    use caliptra_api_types::SecurityState;

    const KEY: u128 = 0x3BA121C5E097DDEB7768B4C666E9C3DA;
    const UDS: usize = 0x48;
    const UDS_DIGEST: usize = UDS + UDS_SIZE_BYTES;
    const UDS_MARKER: usize = UDS_DIGEST + METADATA_SIZE_BYTES;
    const SW: usize = 0x98;
    const SW_DIGEST: usize = SW + 0x10;

    /// A scrambled UDS partition, and one whose digest is written by software.
    fn subsystem_partitions() -> Vec<OtpPartition> {
        vec![
            OtpPartition {
                byte_offset: UDS,
                byte_size: 0x50,
                secret: true,
                zeroizable: true,
                hw_digest: true,
                digest_offset: Some(UDS_DIGEST),
                scramble_key: Some(KEY),
            },
            OtpPartition {
                byte_offset: SW,
                byte_size: 0x18,
                secret: false,
                zeroizable: false,
                hw_digest: false,
                digest_offset: Some(SW_DIGEST),
                scramble_key: None,
            },
        ]
    }

    struct Dai {
        clock: Rc<Clock>,
        root_bus: CaliptraRootBus,
        otp: FuseController,
        soc_reg: SocRegistersInternal,
    }

    impl Dai {
        fn new(partitions: Vec<OtpPartition>) -> Self {
            Self::with_args(CaliptraRootBusArgs {
                fuse_partitions: partitions,
                ..Default::default()
            })
        }

        fn with_args(args: CaliptraRootBusArgs) -> Self {
            let clock = args.clock.clone();
            let root_bus = CaliptraRootBus::new(args);
            Self {
                clock,
                otp: root_bus.fuse_controller(),
                soc_reg: root_bus.soc_reg.clone(),
                root_bus,
            }
        }

        fn tick(&mut self, ticks: u64) {
            for _ in 0..ticks {
                self.clock
                    .increment_and_process_timer_actions(1, &mut self.root_bus);
            }
        }

        fn start(&mut self, cmd: DaiCmd, addr: usize) {
            self.set_reg(DIRECT_ACCESS_ADDRESS_OFFSET, addr as u32);
            self.set_reg(DIRECT_ACCESS_CMD_OFFSET, cmd as u32);
        }

        fn reg(&mut self, addr: RvAddr) -> u32 {
            self.otp.read(RvSize::Word, addr).unwrap()
        }

        fn set_reg(&mut self, addr: RvAddr, val: u32) {
            self.otp.write(RvSize::Word, addr, val).unwrap();
        }

        fn run(&mut self, cmd: DaiCmd, addr: usize) -> Option<DaiError> {
            self.start(cmd, addr);
            self.tick(DAI_CMD_TICKS);
            let error = self.otp.dai_error();
            assert_eq!(
                self.reg(STATUS_OFFSET),
                (1 << 30) | (u32::from(error.is_some()) << 24)
            );
            error
        }

        fn write(&mut self, addr: usize, data: [u32; 2]) -> Option<DaiError> {
            self.set_reg(DIRECT_ACCESS_WDATA_0_OFFSET, data[0]);
            self.set_reg(DIRECT_ACCESS_WDATA_1_OFFSET, data[1]);
            self.run(DaiCmd::Write, addr)
        }

        fn rdata(&mut self) -> [u32; 2] {
            [
                self.reg(DIRECT_ACCESS_RDATA_0_OFFSET),
                self.reg(DIRECT_ACCESS_RDATA_1_OFFSET),
            ]
        }

        fn read(&mut self, addr: usize) -> [u32; 2] {
            assert_eq!(self.run(DaiCmd::Read, addr), None);
            self.rdata()
        }

        fn raw(&self, addr: usize) -> u64 {
            let fuses = self.otp.fuses();
            let fuses = fuses.borrow();
            u64::from_le_bytes(fuses[addr..addr + 8].try_into().unwrap())
        }
    }

    #[test]
    fn test_default_fuse_map() {
        // Firmware expects each field entropy partition to follow the previous
        // one, after the UDS partition.
        let layout: Vec<_> = DefaultFuseMap::partitions()
            .iter()
            .map(|p| (p.byte_offset, p.digest_offset.unwrap(), p.range().end))
            .collect();
        assert_eq!(
            layout,
            [
                (0x800, 0x840, 0x850),
                (0x850, 0x858, 0x868),
                (0x868, 0x870, 0x880),
                (0x880, 0x888, 0x898),
                (0x898, 0x8a0, 0x8b0),
            ]
        );

        let mut dai = Dai::with_args(CaliptraRootBusArgs::default());
        let uds_base = dai
            .soc_reg
            .read(RvSize::Word, SS_UDS_SEED_BASE_ADDR_L_OFFSET)
            .unwrap();
        assert_eq!(
            (uds_base & DAI_ADDRESS_MASK) as usize,
            DefaultFuseMap::UDS_OFFSET
        );
    }

    #[test]
    fn test_clones_share_state() {
        let mut dai = Dai::new(subsystem_partitions());
        let mut other = dai.otp.clone();
        assert_eq!(dai.write(SW, [0x1234, 0]), None);
        assert_eq!(other.read(RvSize::Word, STATUS_OFFSET), Ok(1 << 30));
        assert_eq!(other.fuses().borrow()[SW..SW + 2], [0x34, 0x12]);

        other
            .write(RvSize::Word, DIRECT_ACCESS_REGWEN_OFFSET, 0)
            .unwrap();
        assert_eq!(dai.reg(DIRECT_ACCESS_REGWEN_OFFSET), 0);
    }

    #[test]
    fn test_write_and_read_granules() {
        let mut dai = Dai::new(subsystem_partitions());
        // Software partition data is accessed as 32-bit words.
        assert_eq!(dai.write(SW + 4, [0x1111, 0x2222]), None);
        assert_eq!(dai.read(SW + 4), [0x1111, 0]);
        assert_eq!(dai.read(SW), [0, 0]);
        // Its digest is accessed as 64 bits, whichever half is addressed.
        assert_eq!(dai.write(SW_DIGEST + 4, [0x3333, 0x4444]), None);
        assert_eq!(dai.read(SW_DIGEST), [0x3333, 0x4444]);
        assert_eq!(dai.read(SW_DIGEST + 4), [0x3333, 0x4444]);
        // Secret data is accessed as 64 bits.
        assert_eq!(dai.write(UDS + 12, [0x5555, 0x6666]), None);
        assert_eq!(dai.read(UDS + 8), [0x5555, 0x6666]);
    }

    #[test]
    fn test_secret_data_is_scrambled() {
        let mut dai = Dai::new(subsystem_partitions());
        assert_eq!(dai.write(UDS, [0xdead_beef, 0xcafe_babe]), None);
        assert_eq!(dai.raw(UDS), otp_scramble(0xcafe_babe_dead_beef, KEY));
        assert_eq!(dai.read(UDS), [0xdead_beef, 0xcafe_babe]);
    }

    #[test]
    fn test_blank_check() {
        let mut dai = Dai::new(subsystem_partitions());
        assert_eq!(dai.write(SW, [0xf0, 0]), None);
        assert_eq!(dai.write(SW, [0xff, 0]), None);
        assert_eq!(
            dai.write(SW, [0x01, 0]),
            Some(DaiError::MacroWriteBlankError)
        );
        // The next command clears the error, and the fuses did not change.
        assert_eq!(dai.read(SW), [0xff, 0]);

        // The check applies to the scrambled value.
        assert_eq!(dai.write(UDS, [1, 0]), None);
        assert_eq!(dai.write(UDS, [1, 0]), None);
        assert_eq!(dai.write(UDS, [3, 0]), Some(DaiError::MacroWriteBlankError));
        assert_eq!(dai.read(UDS), [1, 0]);
    }

    #[test]
    fn test_access_errors() {
        let mut dai = Dai::new(subsystem_partitions());
        for cmd in [DaiCmd::Read, DaiCmd::Write, DaiCmd::Digest, DaiCmd::Zeroize] {
            // Not in a partition.
            assert_eq!(dai.run(cmd, 0), Some(DaiError::AccessError));
        }
        // Only the hardware can write these.
        assert_eq!(dai.write(UDS_DIGEST, [1, 1]), Some(DaiError::AccessError));
        assert_eq!(dai.write(UDS_MARKER, [1, 1]), Some(DaiError::AccessError));
        // Software has to compute and write this digest.
        assert_eq!(dai.run(DaiCmd::Digest, SW), Some(DaiError::AccessError));
        assert_eq!(dai.run(DaiCmd::Zeroize, SW), Some(DaiError::AccessError));
    }

    #[test]
    fn test_uds_digest() {
        // Caliptra only uses the real UDS when debug is locked.
        let mut dai = Dai::with_args(CaliptraRootBusArgs {
            security_state: *SecurityState::default().set_debug_locked(true),
            fuse_partitions: subsystem_partitions(),
            ..Default::default()
        });
        // The MCU ROM sets the strap to the location of the UDS partition.
        dai.soc_reg
            .write(RvSize::Word, SS_UDS_SEED_BASE_ADDR_L_OFFSET, UDS as u32)
            .unwrap();
        let seed: [u32; 16] = std::array::from_fn(|i| 0x0101_0101 * (i as u32 + 1));
        for (i, words) in seed.chunks_exact(2).enumerate() {
            assert_eq!(dai.write(UDS + i * 8, [words[0], words[1]]), None);
        }
        assert_eq!(dai.raw(UDS_DIGEST), 0);
        assert_eq!(dai.run(DaiCmd::Digest, UDS), None);

        let expected = {
            let fuses = dai.otp.fuses();
            let fuses = fuses.borrow();
            otp_digest(&fuses[UDS..UDS_DIGEST], OTP_DIGEST_IV, OTP_DIGEST_CONST)
        };
        assert_ne!(expected, 0);
        assert_eq!(dai.raw(UDS_DIGEST), expected);
        // The seed stays in the fuses, and Caliptra gets it unscrambled.
        assert_eq!(dai.read(UDS), [seed[0], seed[1]]);
        let uds: Vec<u8> = seed.iter().flat_map(|word| word.to_be_bytes()).collect();
        assert_eq!(dai.soc_reg.uds().to_vec(), uds);
    }

    #[test]
    fn test_zeroize() {
        let mut dai = Dai::new(subsystem_partitions());
        assert_eq!(dai.write(UDS, [1, 2]), None);
        for addr in [UDS, UDS_DIGEST, UDS_MARKER] {
            assert_eq!(dai.run(DaiCmd::Zeroize, addr), None);
            assert_eq!(dai.rdata(), [u32::MAX; 2]);
            assert_eq!(dai.raw(addr), u64::MAX);
        }
        assert_eq!(dai.read(UDS_MARKER), [u32::MAX; 2]);
        // The neighboring granule is untouched.
        assert_eq!(dai.raw(UDS + 8), 0);
    }

    #[test]
    fn test_commands_take_time() {
        let mut dai = Dai::new(subsystem_partitions());
        dai.set_reg(DIRECT_ACCESS_WDATA_0_OFFSET, 0xf);
        dai.start(DaiCmd::Write, SW);
        dai.tick(DAI_CMD_TICKS - 1);
        assert_eq!(dai.reg(STATUS_OFFSET), 0);
        assert_eq!(dai.reg(DIRECT_ACCESS_REGWEN_OFFSET), 0);
        assert_eq!(dai.raw(SW), 0);

        // The DAI ignores accesses until the command completes.
        dai.start(DaiCmd::Digest, UDS);
        assert_eq!(dai.reg(DIRECT_ACCESS_ADDRESS_OFFSET), SW as u32);
        dai.tick(1);
        assert_eq!(dai.reg(STATUS_OFFSET), 1 << 30);
        assert_eq!(dai.reg(DIRECT_ACCESS_REGWEN_OFFSET), 1);
        assert_eq!(dai.raw(SW), 0xf);
        assert_eq!(dai.raw(UDS_DIGEST), 0);

        // Data from a read is only available once it completes.
        dai.start(DaiCmd::Read, SW);
        assert_eq!(dai.rdata(), [0, 0]);
        dai.tick(DAI_CMD_TICKS);
        assert_eq!(dai.rdata(), [0xf, 0]);
    }

    #[test]
    fn test_reset_drops_running_command() {
        let mut dai = Dai::new(subsystem_partitions());
        dai.set_reg(DIRECT_ACCESS_WDATA_0_OFFSET, 0xf);
        dai.start(DaiCmd::Write, SW);
        dai.root_bus.warm_reset();
        assert_eq!(dai.reg(STATUS_OFFSET), 1 << 30);
        dai.tick(DAI_CMD_TICKS);
        assert_eq!(dai.raw(SW), 0);
        assert_eq!(dai.write(SW, [1, 0]), None);
    }

    #[test]
    fn test_error_injection() {
        let mut dai = Dai::new(subsystem_partitions());
        dai.otp.set_error_injection(true);
        assert_eq!(dai.run(DaiCmd::Read, SW), Some(DaiError::MacroError));
        assert_eq!(dai.run(DaiCmd::Zeroize, UDS_MARKER), None);
        assert_eq!(dai.rdata(), [0xeeee_eeee; 2]);
    }

    #[test]
    fn test_regwen_locks_dai_until_reset() {
        let mut dai = Dai::new(subsystem_partitions());
        assert_eq!(dai.write(SW, [0xf, 0]), None);
        assert_eq!(dai.read(SW), [0xf, 0]);
        assert_eq!(dai.reg(DIRECT_ACCESS_REGWEN_OFFSET), 1);

        dai.set_reg(DIRECT_ACCESS_REGWEN_OFFSET, 0);
        dai.set_reg(DIRECT_ACCESS_REGWEN_OFFSET, 1);
        assert_eq!(dai.reg(DIRECT_ACCESS_REGWEN_OFFSET), 0);
        dai.write(SW, [0xff, 0]);
        assert_eq!(dai.raw(SW), 0xf);
        // The dropped command did not clear the result of the previous one.
        assert_eq!(dai.rdata(), [0xf, 0]);

        dai.otp.warm_reset();
        assert_eq!(dai.reg(DIRECT_ACCESS_REGWEN_OFFSET), 1);
        assert_eq!(dai.write(SW, [0xff, 0]), None);
        assert_eq!(dai.raw(SW), 0xff);
    }

    #[test]
    fn test_lock_writes_until_reset() {
        let mut dai = Dai::new(subsystem_partitions());
        dai.otp.lock_writes(SW + 4..SW + 8);
        assert_eq!(dai.write(SW + 4, [1, 0]), Some(DaiError::AccessError));
        assert_eq!(dai.write(SW, [1, 0]), None);
        assert_eq!(dai.write(SW + 8, [1, 0]), None);
        assert_eq!(dai.read(SW + 4), [0, 0]);

        dai.otp.warm_reset();
        assert_eq!(dai.write(SW + 4, [1, 0]), None);
    }

    const SECRET_DIGEST_VERSIONS: [(CaliptraHwVersion, bool); 4] = [
        (CaliptraHwVersion::V2_0, false),
        (CaliptraHwVersion::V2_1, false),
        (CaliptraHwVersion::V2_2, true),
        (CaliptraHwVersion::Latest, true),
    ];

    #[test]
    fn test_secret_digest_read_lock() {
        for (hw_version, has_lock) in SECRET_DIGEST_VERSIONS {
            let mut dai = Dai::with_args(CaliptraRootBusArgs {
                hw_version,
                fuse_partitions: subsystem_partitions(),
                ..Default::default()
            });
            assert_eq!(dai.run(DaiCmd::Digest, UDS), None);
            assert_eq!(dai.write(SW_DIGEST, [1, 2]), None);
            let digest = dai.read(UDS_DIGEST);
            assert_ne!(digest, [0, 0]);

            if !has_lock {
                assert_eq!(
                    dai.otp.read(RvSize::Word, SECRET_DIGEST_READ_LOCK_OFFSET),
                    Err(BusError::LoadAccessFault)
                );
                assert_eq!(
                    dai.otp
                        .write(RvSize::Word, SECRET_DIGEST_READ_LOCK_OFFSET, 1),
                    Err(BusError::StoreAccessFault)
                );
                assert_eq!(dai.read(UDS_DIGEST), digest);
                continue;
            }
            dai.set_reg(SECRET_DIGEST_READ_LOCK_OFFSET, 1);
            dai.set_reg(SECRET_DIGEST_READ_LOCK_OFFSET, 0);
            assert_eq!(dai.reg(SECRET_DIGEST_READ_LOCK_OFFSET), 1);
            assert_eq!(dai.read(UDS_DIGEST), [0, 0]);
            assert_eq!(dai.read(SW_DIGEST), [1, 2]);

            dai.otp.warm_reset();
            assert_eq!(dai.read(UDS_DIGEST), digest);
        }
    }

    #[test]
    fn test_debug_intent_hides_secret_digests() {
        for (hw_version, hidden) in SECRET_DIGEST_VERSIONS {
            let mut dai = Dai::with_args(CaliptraRootBusArgs {
                hw_version,
                debug_intent: true,
                fuse_partitions: subsystem_partitions(),
                ..Default::default()
            });
            assert_eq!(dai.run(DaiCmd::Digest, UDS), None);
            assert_ne!(dai.raw(UDS_DIGEST), 0);
            assert_eq!(dai.read(UDS_DIGEST) == [0, 0], hidden, "{hw_version:?}");
        }
    }
}
