// Licensed under the Apache-2.0 license

use std::cell::Cell;
use std::collections::hash_map::DefaultHasher;
use std::error::Error;
use std::hash::Hasher;
use std::io::Write;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc;

use caliptra_api::soc_mgr::SocManager;
use caliptra_api_types::Fuses;
use caliptra_emu_bus::Clock;
use caliptra_emu_bus::Device;
use caliptra_emu_bus::Event;
use caliptra_emu_bus::EventData;
use caliptra_emu_bus::{Bus, BusMmio, MracBus};
#[cfg(feature = "coverage")]
use caliptra_emu_cpu::CoverageBitmaps;
use caliptra_emu_cpu::{Cpu, CpuArgs, InstrTracer, Pic};
use caliptra_emu_periph::dma::axi_root_bus::AxiRootBus;
use caliptra_emu_periph::dma::recovery::RecoveryControl;
use caliptra_emu_periph::ActionCb;
use caliptra_emu_periph::MailboxExternal;
use caliptra_emu_periph::Mci;
use caliptra_emu_periph::ReadyForFwCb;
use caliptra_emu_periph::{
    CaliptraRootBus, CaliptraRootBusArgs, MailboxRequester, SocToCaliptraBus, TbServicesCb,
};
use caliptra_emu_types::{RvAddr, RvData, RvSize};
use caliptra_hw_model_types::ErrorInjectionMode;
use caliptra_image_types::IMAGE_MANIFEST_BYTE_SIZE;
use caliptra_registers::i3ccsr::regs::DeviceStatus0ReadVal;
use tock_registers::interfaces::{ReadWriteable, Readable};

use crate::bus_logger::BusLogger;
use crate::bus_logger::LogFile;
use crate::trace_path_or_env;
use crate::HwModel;
use crate::InitParams;
use crate::ModelCallback;
use crate::ModelError;
use crate::OcpLockState;
use crate::Output;
use crate::TrngMode;

const EMULATOR_MCI_ADDR: u32 = 0x2100_0000;
const EMULATOR_MCI_ADDR_RANGE_SIZE: u32 = 0xe0_0000;
const EMULATOR_MCI_END_ADDR: u32 = EMULATOR_MCI_ADDR + EMULATOR_MCI_ADDR_RANGE_SIZE - 1;

pub struct EmulatedApbBus<'a> {
    model: &'a mut ModelEmulated,
}

impl Bus for EmulatedApbBus<'_> {
    fn read(&mut self, size: RvSize, addr: RvAddr) -> Result<RvData, caliptra_emu_bus::BusError> {
        let (result, name) = match addr {
            EMULATOR_MCI_ADDR..=EMULATOR_MCI_END_ADDR => {
                (self.model.mci.read(size, addr - EMULATOR_MCI_ADDR), "MCI")
            }
            _ => (self.model.soc_to_caliptra_bus.read(size, addr), "SoC"),
        };
        self.model
            .cpu
            .bus
            .inner_mut()
            .log_read(name, size, addr, result);
        result
    }
    fn write(
        &mut self,
        size: RvSize,
        addr: RvAddr,
        val: RvData,
    ) -> Result<(), caliptra_emu_bus::BusError> {
        let (result, name) = match addr {
            EMULATOR_MCI_ADDR..=EMULATOR_MCI_END_ADDR => (
                self.model.mci.write(size, addr - EMULATOR_MCI_ADDR, val),
                "MCI",
            ),
            _ => (self.model.soc_to_caliptra_bus.write(size, addr, val), "SoC"),
        };
        self.model
            .cpu
            .bus
            .inner_mut()
            .log_write(name, size, addr, val, result);
        result
    }
}

/// Emulated model
pub struct ModelEmulated {
    cpu: Cpu<MracBus<BusLogger<CaliptraRootBus>>>,
    soc_to_caliptra_bus: SocToCaliptraBus,
    output: Output,
    trace_fn: Option<Box<InstrTracer<'static>>>,
    ready_for_fw: Rc<Cell<bool>>,
    cpu_enabled: Rc<Cell<bool>>,
    trace_path: Option<PathBuf>,
    fuses: Fuses,

    // Keep this even when not including the coverage feature to keep the
    // interface consistent
    _rom_image_tag: u64,
    iccm_image_tag: Option<u64>,
    trng_mode: TrngMode,

    events_to_caliptra: mpsc::Sender<Event>,
    events_from_caliptra: mpsc::Receiver<Event>,
    collected_events_from_caliptra: Vec<Event>,

    pub mci: Mci,

    // Things get funky with the `DefaultHwModel`. There is no way to get a generic that works with
    // all models & this model is always enabled. Rather then feature gating the model, feature gate
    // this one feature to prevent compiler errors when using other models.
    #[allow(dead_code)]
    rom_callback: Option<ModelCallback>,
}

impl Drop for ModelEmulated {
    fn drop(&mut self) {
        if let Some(stack_usage) = &self.cpu.stack_info {
            let mut sink = self.output.sink();
            let _ = sink.write_all(
                format!("[EMU] Caliptra Stack Usage Summary:\n{}", stack_usage).as_bytes(),
            );
        }

        #[cfg(feature = "coverage")]
        {
            let cov_path =
                std::env::var(caliptra_coverage::CPTRA_COVERAGE_PATH).unwrap_or_else(|_| "".into());
            if cov_path.is_empty() {
                return;
            }

            let CoverageBitmaps { rom, iccm } = self.code_coverage_bitmap();
            let _ = caliptra_coverage::dump_emu_coverage_to_file(
                cov_path.as_str(),
                self._rom_image_tag,
                rom,
            );

            if let Some(iccm_image_tag) = self.iccm_image_tag {
                let _ = caliptra_coverage::dump_emu_coverage_to_file(
                    cov_path.as_str(),
                    iccm_image_tag,
                    iccm,
                );
            }
        }
    }
}

#[cfg(feature = "coverage")]
impl ModelEmulated {
    pub fn code_coverage_bitmap(&self) -> CoverageBitmaps<'_> {
        self.cpu.code_coverage.code_coverage_bitmap()
    }
}

impl ModelEmulated {
    /// Drive the core's generic input pins without writing the read-only SoC registers.
    pub fn set_generic_input_wires(&mut self, value: &[u32; 2]) {
        self.cpu
            .bus
            .inner_mut()
            .bus
            .soc_reg
            .set_generic_input_wires(value);
    }
}

impl ModelEmulated {
    /// Returns true when the emulated CPU is halted via the VeeR MPMC
    /// low-power CSR (not the RISC-V `wfi` instruction, which this emulator
    /// treats as a no-op).
    ///
    /// This reflects the VeeR EL2 core-halt power-management state tracked by the
    /// CPU (`Cpu::read_halted`), used by external schedulers to drop the core off
    /// their event queue while it is idle.
    pub fn cpu_halted(&self) -> bool {
        self.cpu.read_halted()
    }

    /// Snapshot of the Caliptra Key Vault (keys, PCRs, and control registers).
    /// For tools that display emulator state, such as caliptra-wasm.
    pub fn key_vault_snapshot(&self) -> caliptra_emu_periph::KeyVaultSnapshot {
        self.cpu.bus.inner().bus.key_vault.snapshot()
    }

    /// Write a CPU-bus word for emulator-only fault injection.
    /// The CPU-side bus reaches private KV/DCCM state that the SoC APB interface cannot access.
    pub fn write_cpu_bus_word(
        &mut self,
        addr: u32,
        value: u32,
    ) -> Result<(), caliptra_emu_bus::BusError> {
        self.cpu.bus.write(RvSize::Word, addr, value)
    }
}

fn hash_slice(slice: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    std::hash::Hash::hash_slice(slice, &mut hasher);
    hasher.finish()
}

impl ModelEmulated {
    /// Number of combiner KATs accepted since model creation, across resets.
    pub fn entropy_combiner_kat_starts(&self) -> u64 {
        self.cpu.bus.inner().bus.entropy_combiner_kat_starts()
    }

    /// Number of zeroize pulses issued to `(ES0, ES1, combiner)` since model creation.
    pub fn entropy_zeroize_counts(&self) -> (u64, u64, u64) {
        self.cpu.bus.inner().bus.entropy_zeroize_counts()
    }

    /// Completed firmware-override SHA3 operations on [ES0, ES1].
    pub fn entropy_source_conditioner_operations(&self) -> [u64; 2] {
        self.cpu
            .bus
            .inner()
            .bus
            .entropy_source_conditioner_operations()
    }

    pub fn inject_entropy_source_conditioner_error(&mut self, secondary: bool) {
        self.cpu
            .bus
            .inner_mut()
            .bus
            .inject_entropy_source_conditioner_error(secondary);
    }

    /// Set the modeled combiner's sticky error status through its test register.
    pub fn inject_entropy_combiner_error(&mut self, mask: u32) {
        self.cpu
            .bus
            .inner_mut()
            .bus
            .inject_entropy_combiner_error(mask);
    }

    pub fn set_otp_error_injection(&mut self, enable: bool) {
        self.cpu
            .bus
            .inner_mut()
            .bus
            .dma
            .axi
            .otp_fc
            .set_error_injection(enable);
    }

    /// Read the emulated UDS/FE fuse bank, including digests and zeroization markers.
    pub fn otp_fuse_bank(&self) -> &[u32] {
        self.cpu.bus.inner().bus.dma.axi.otp_fc.fuse_bank()
    }

    pub fn otp_fuse_bank_mut(&mut self) -> &mut [u32] {
        self.cpu.bus.inner_mut().bus.dma.axi.otp_fc.fuse_bank_mut()
    }

    pub fn lock_otp_dai(&mut self) {
        self.cpu
            .bus
            .inner_mut()
            .bus
            .dma
            .axi
            .otp_fc
            .write_regwen(caliptra_emu_types::RvSize::Word, 0)
            .unwrap();
    }

    pub fn lock_otp_secret_digests(&mut self) {
        self.cpu
            .bus
            .inner_mut()
            .bus
            .dma
            .axi
            .otp_fc
            .write_secret_digest_lock(caliptra_emu_types::RvSize::Word, 1)
            .unwrap();
    }
}

impl SocManager for ModelEmulated {
    const SOC_IFC_ADDR: u32 = 0x3003_0000;
    const SOC_MBOX_ADDR: u32 = 0x3002_0000;

    const MAX_WAIT_CYCLES: u32 = 20_000_000;

    type TMmio<'a> = BusMmio<EmulatedApbBus<'a>>;

    fn delay(&mut self) {
        self.step();
    }

    fn mmio_mut(&mut self) -> Self::TMmio<'_> {
        BusMmio::new(self.apb_bus())
    }

    fn log_mailbox(&mut self, args: core::fmt::Arguments<'_>) {
        writeln!(self.output().logger(), "{args}").unwrap()
    }
}

impl HwModel for ModelEmulated {
    type TBus<'a> = EmulatedApbBus<'a>;

    fn new_unbooted(params: InitParams) -> Result<Self, Box<dyn Error>>
    where
        Self: Sized,
    {
        let clock = Rc::new(Clock::new());
        let pic = Rc::new(Pic::new());
        let timer = clock.timer();

        let args = CpuArgs::default();

        let ready_for_fw = Rc::new(Cell::new(false));
        let ready_for_fw_clone = ready_for_fw.clone();

        let cpu_enabled = Rc::new(Cell::new(false));
        let cpu_enabled_cloned = cpu_enabled.clone();

        let output = Output::new(params.log_writer);

        let output_sink = output.sink().clone();

        let bus_args = CaliptraRootBusArgs {
            hw_version: params.hw_version,
            rom: params.rom.into(),
            tb_services_cb: TbServicesCb::new(move |ch| {
                output_sink.set_now(timer.now());
                output_sink.push_uart_char(ch);
            }),
            ready_for_fw_cb: ReadyForFwCb::new(move |_| {
                ready_for_fw_clone.set(true);
            }),
            bootfsm_go_cb: ActionCb::new(move || {
                cpu_enabled_cloned.set(true);
            }),
            security_state: params.security_state,
            dbg_manuf_service_req: params.dbg_manuf_service,
            subsystem_mode: params.subsystem_mode,
            ocp_lock_en: params.ocp_lock_en,
            prod_dbg_unlock_keypairs: params.prod_dbg_unlock_keypairs,
            debug_intent: params.debug_intent,
            cptra_obf_key: params.cptra_obf_key,

            itrng_nibbles: Some(params.itrng_nibbles),
            etrng_responses: params.etrng_responses,
            test_sram: params.test_sram,
            clock: clock.clone(),
            pic: pic.clone(),
            ..CaliptraRootBusArgs::default()
        };
        let mut root_bus = CaliptraRootBus::new(bus_args);

        let trng_mode = TrngMode::resolve(params.trng_mode);
        let dual = if let Some(es1) = params.itrng1_nibbles {
            if !params.subsystem_mode
                || trng_mode != TrngMode::Internal
                || params.hw_version < crate::CaliptraHwVersion::V2_2
            {
                return Err("ES1 requires the 2.2 subsystem internal TRNG".into());
            }
            root_bus.enable_secondary_itrng(es1);
            true
        } else {
            false
        };
        let hw_config = {
            let mut hw_config = 0;
            if matches!(trng_mode, TrngMode::Internal) {
                hw_config |= 1;
            }
            if params.subsystem_mode {
                hw_config |= 1 << 5
            }
            if params.ocp_lock_en {
                hw_config |= 1 << 6
            }
            if dual {
                hw_config |= 1 << 7;
            }
            // 0: 64-bits, 1: 32-bits
            if params.uds_fuse_row_granularity_64 {
                hw_config &= !(1 << 1);
            } else {
                hw_config |= 1 << 1;
            }
            hw_config
        };
        root_bus.soc_reg.set_hw_config(hw_config.into());
        if params.hw_version >= crate::CaliptraHwVersion::V2_1 {
            root_bus.soc_reg.set_hek_seed(&params.fuses.hek_seed);
        }

        root_bus.soc_reg.set_generic_input_wires(&[0, 0]);

        {
            let mut iccm_ram = root_bus.iccm.ram().borrow_mut();
            let Some(iccm_dest) = iccm_ram.data_mut().get_mut(0..params.iccm.len()) else {
                return Err(ModelError::ProvidedIccmTooLarge.into());
            };
            iccm_dest.copy_from_slice(params.iccm);

            let Some(dccm_dest) = root_bus.dccm.data_mut().get_mut(0..params.dccm.len()) else {
                return Err(ModelError::ProvidedDccmTooLarge.into());
            };
            dccm_dest.copy_from_slice(params.dccm);
        }
        let soc_to_caliptra_bus = root_bus.soc_to_caliptra_bus(params.soc_user);
        let (events_to_caliptra, events_from_caliptra, cpu) = {
            let mrac = Rc::new(Cell::new(0u32));
            let mut cpu = Cpu::new(
                MracBus::new(BusLogger::new(root_bus), mrac.clone(), true),
                clock,
                pic,
                args,
                mrac,
            );
            if let Some(stack_info) = params.stack_info {
                cpu.with_stack_info(stack_info);
            }
            let (events_to_caliptra, events_from_caliptra) = cpu.register_events();
            (events_to_caliptra, events_from_caliptra, cpu)
        };

        let mut hasher = DefaultHasher::new();
        std::hash::Hash::hash_slice(params.rom, &mut hasher);
        let image_tag = hasher.finish();
        let mci_regs = cpu.bus.inner().bus.mci_external_regs();

        let mut m = ModelEmulated {
            output,
            cpu,
            soc_to_caliptra_bus,
            trace_fn: None,
            ready_for_fw,
            cpu_enabled,
            trace_path: trace_path_or_env(params.trace_path),
            fuses: params.fuses,
            _rom_image_tag: image_tag,
            iccm_image_tag: None,
            trng_mode,
            events_to_caliptra,
            events_from_caliptra,
            collected_events_from_caliptra: vec![],
            mci: mci_regs,
            rom_callback: params.rom_callback,
        };
        // Turn tracing on if the trace path was set
        m.tracing_hint(true);
        m.soc_ifc().ss_otp_fc_status_cfg().write(|w| {
            w.status_offset(params.otp_status_reg_offset)
                .dai_idle_bit_num(params.otp_dai_idle_bit_offset)
        });
        m.soc_ifc()
            .ss_otp_fc_cmd_cfg()
            .write(|w| w.direct_access_cmd_offset(params.otp_direct_access_cmd_reg_offset));
        m.soc_ifc()
            .ss_fw_feature_cfg()
            .write(|w| w.stable_owner_key_en(params.stable_owner_key_en));

        if params.subsystem_mode {
            // The Core-only model stands in for MCU ROM's SRAM provisioning.
            let mci = m.mci();
            let exec_blocks = mci.hw_config1().read().mcu_sram_size() / 4;
            mci.fw_sram_exec_region_size()
                .write(|w| w.size(exec_blocks - 1));
        }

        Ok(m)
    }

    fn type_name(&self) -> &'static str {
        "ModelEmulated"
    }

    fn trng_mode(&self) -> TrngMode {
        self.trng_mode
    }

    fn ready_for_fw(&self) -> bool {
        self.ready_for_fw.get()
    }
    fn apb_bus(&mut self) -> Self::TBus<'_> {
        EmulatedApbBus { model: self }
    }

    fn mci(&mut self) -> caliptra_registers::mci::RegisterBlock<Self::TMmio<'_>> {
        if !self.subsystem_mode() {
            panic!("Tried to use the MCI interface in Core only mode")
        }
        unsafe {
            caliptra_registers::mci::RegisterBlock::new_with_mmio(
                EMULATOR_MCI_ADDR as *mut u32,
                self.mmio_mut(),
            )
        }
    }

    fn step(&mut self) {
        if self.cpu_enabled.get() {
            self.cpu.step(self.trace_fn.as_deref_mut());
        }

        if self.ready_for_fw.get() {
            // Call ROM callback before informing MCU ROM it can load firmware
            #[cfg(all(
                not(feature = "verilator"),
                not(feature = "fpga_realtime"),
                not(feature = "fpga_subsystem")
            ))]
            if let Some(cb) = self.rom_callback.take() {
                cb(self);
            }
        }

        // do the bare minimum for the recovery flow: activating the recovery image
        const DEVICE_STATUS_PENDING: u32 = 0x4;
        const ACTIVATE_RECOVERY_IMAGE_CMD: u32 = 0xF;
        if DeviceStatus0ReadVal::from(
            self.cpu
                .bus
                .inner_mut()
                .bus
                .dma
                .axi
                .recovery
                .device_status_0
                .reg
                .get(),
        )
        .dev_status()
            == DEVICE_STATUS_PENDING
        {
            self.cpu
                .bus
                .inner_mut()
                .bus
                .dma
                .axi
                .recovery
                .recovery_ctrl
                .reg
                .modify(RecoveryControl::ACTIVATE_RECOVERY_IMAGE.val(ACTIVATE_RECOVERY_IMAGE_CMD));
        }

        for event in self.events_from_caliptra.try_iter() {
            self.collected_events_from_caliptra.push(event.clone());
            // brute force respond to AXI DMA MCU SRAM read
            if let (Device::MCU, EventData::MemoryRead { start_addr, len }) =
                (event.dest, event.event)
            {
                let addr = start_addr as usize;
                let mcu_sram_data = self.cpu.bus.inner_mut().bus.dma.axi.mcu_sram.data_mut();
                let Some(dest) = mcu_sram_data.get_mut(addr..addr + len as usize) else {
                    continue;
                };
                self.events_to_caliptra
                    .send(Event {
                        src: Device::MCU,
                        dest: Device::CaliptraCore,
                        event: EventData::MemoryReadResponse {
                            start_addr,
                            data: dest.to_vec(),
                        },
                    })
                    .unwrap();
            }
        }
    }

    fn output(&mut self) -> &mut Output {
        // In case the caller wants to log something, make sure the log has the
        // correct time.env::
        self.output.sink().set_now(self.cpu.clock.now());
        &mut self.output
    }

    fn cover_fw_image(&mut self, fw_image: &[u8]) {
        let iccm_image = &fw_image[IMAGE_MANIFEST_BYTE_SIZE..];
        self.iccm_image_tag = Some(hash_slice(iccm_image));
    }
    fn tracing_hint(&mut self, enable: bool) {
        if enable == self.trace_fn.is_some() {
            // No change
            return;
        }
        self.trace_fn = None;
        self.cpu.bus.inner_mut().log = None;
        let Some(trace_path) = &self.trace_path else {
            return;
        };

        let mut log = match LogFile::open(trace_path) {
            Ok(file) => file,
            Err(e) => {
                eprintln!("Unable to open file {trace_path:?}: {e}");
                return;
            }
        };
        self.cpu.bus.inner_mut().log = Some(log.clone());
        self.trace_fn = Some(Box::new(move |pc, _instr| {
            writeln!(log, "pc=0x{pc:x}").unwrap();
        }))
    }

    fn dccm_read(&self, offset: u32, len: usize) -> Vec<u8> {
        let offset = offset as usize;
        self.cpu.bus.inner().bus.dccm.data()[offset..offset + len].to_vec()
    }

    fn ecc_error_injection(&mut self, mode: ErrorInjectionMode) {
        match mode {
            ErrorInjectionMode::None => {
                self.cpu
                    .bus
                    .inner_mut()
                    .bus
                    .iccm
                    .ram()
                    .borrow_mut()
                    .error_injection = 0;
                self.cpu.bus.inner_mut().bus.dccm.error_injection = 0;
            }
            ErrorInjectionMode::IccmDoubleBitEcc => {
                self.cpu
                    .bus
                    .inner_mut()
                    .bus
                    .iccm
                    .ram()
                    .borrow_mut()
                    .error_injection = 2;
            }
            ErrorInjectionMode::DccmDoubleBitEcc => {
                self.cpu.bus.inner_mut().bus.dccm.error_injection = 8;
            }
        }
    }

    fn set_axi_user(&mut self, axi_user: u32) {
        self.soc_to_caliptra_bus.mailbox = MailboxExternal {
            soc_user: MailboxRequester::from(axi_user),
            regs: self.soc_to_caliptra_bus.mailbox.regs.clone(),
        };
    }

    fn warm_reset(&mut self) {
        self.cpu.warm_reset();
        self.step();
    }

    // [TODO][CAP2] Should it be statically provisioned?
    fn put_firmware_in_rri(
        &mut self,
        firmware: &[u8],
        soc_manifest: Option<&[u8]>,
        mcu_firmware: Option<&[u8]>,
    ) -> Result<(), ModelError> {
        self.cpu.bus.inner_mut().bus.dma.axi.recovery.cms_data = vec![firmware.to_vec()];
        if let Some(soc_manifest) = soc_manifest {
            self.cpu
                .bus
                .inner_mut()
                .bus
                .dma
                .axi
                .recovery
                .cms_data
                .push(soc_manifest.to_vec());
            if let Some(mcu_fw) = mcu_firmware {
                self.cpu
                    .bus
                    .inner_mut()
                    .bus
                    .dma
                    .axi
                    .recovery
                    .cms_data
                    .push(mcu_fw.to_vec());
            }
        }
        Ok(())
    }

    fn events_from_caliptra(&mut self) -> Vec<Event> {
        self.collected_events_from_caliptra.drain(..).collect()
    }

    fn events_to_caliptra(&mut self) -> mpsc::Sender<Event> {
        self.events_to_caliptra.clone()
    }

    fn staging_physical_address(&mut self) -> Result<u64, ModelError> {
        if !self.subsystem_mode() {
            return Err(ModelError::SubsystemSramError);
        }
        Ok(AxiRootBus::mcu_sram_offset())
    }

    fn write_payload_to_ss_staging_area(
        &mut self,
        payload: &[u8],
        offset: usize,
    ) -> Result<u64, ModelError> {
        if !self.subsystem_mode() {
            return Err(ModelError::SubsystemSramError);
        }
        assert!(
            offset.is_multiple_of(4),
            "Staging area offset must be 4-byte aligned"
        );
        assert!(
            payload.len().is_multiple_of(4),
            "Payload length must be a multiple of 4"
        );

        let payload_len = payload.len();
        self.cpu
            .bus
            .inner_mut()
            .bus
            .dma
            .axi
            .mcu_sram
            .data_mut()
            .get_mut(offset..offset + payload_len)
            .ok_or(ModelError::SubsystemSramError)?
            .copy_from_slice(payload);
        Ok(self.staging_physical_address()? + offset as u64)
    }

    fn read_payload_from_ss_staging_area(
        &mut self,
        length: usize,
        offset: usize,
    ) -> Result<Vec<u8>, ModelError> {
        if !self.subsystem_mode() {
            return Err(ModelError::SubsystemSramError);
        }

        let mcu_sram_data = self.cpu.bus.inner_mut().bus.dma.axi.mcu_sram.data();
        let payload = mcu_sram_data
            .get(offset..offset + length)
            .ok_or(ModelError::SubsystemSramError)?
            .to_vec();
        Ok(payload)
    }

    fn fuses(&self) -> &Fuses {
        &self.fuses
    }

    fn set_fuses(&mut self, fuses: Fuses) {
        self.fuses = fuses;
    }

    /// Get OCP LOCK Info
    fn ocp_lock_state(&mut self) -> Option<OcpLockState> {
        if let Ok(mek) = self.cpu.bus.inner_mut().bus.aes_clp.latest_mek().try_into() {
            Some(OcpLockState { mek })
        } else {
            None
        }
    }
}
