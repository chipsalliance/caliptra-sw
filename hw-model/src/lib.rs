// Licensed under the Apache-2.0 license

use api::CaliptraApiError;
use caliptra_api as api;
use caliptra_api::error::CaliptraError;
use caliptra_api::mailbox::MailboxReq;
use caliptra_api::SocManager;
use caliptra_api_types as api_types;
use caliptra_emu_bus::{Bus, Event};
use core::panic;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::mpsc;
use std::{
    error::Error,
    fmt::Display,
    io::{stdout, Write},
};

use caliptra_drivers::soc_ifc::stash_measurement::DWORDS_PER_SLOT;
use caliptra_hw_model_types::{
    ErrorInjectionMode, EtrngResponse, HexBytes, HexSlice, RandomEtrngResponses, RandomNibbles,
    DEFAULT_CPTRA_OBF_KEY, DEFAULT_CSR_HMAC_KEY,
};
use zerocopy::{FromBytes, FromZeros, IntoBytes};

use caliptra_emu_periph::MailboxRequester;
use caliptra_registers::mbox;
use caliptra_registers::mbox::enums::{MboxFsmE, MboxStatusE};

use rand::{rngs::StdRng, SeedableRng};
use sha2::Digest;

mod bmc;
pub mod flash_image;
mod fpga_regs;
pub mod jtag;
pub mod keys;
pub mod lcc;
pub mod mmio;
mod model_emulated;
#[cfg(target_os = "linux")]
// openocd uses Linux-specific syscalls (prctl PR_SET_PDEATHSIG via rustix) to
// spawn the server process, so gate it to Linux rather than all unix.
pub mod openocd;
pub mod otp_digest;
pub mod otp_provision;
pub use otp_provision::LifecycleControllerState;
mod recovery;
pub mod xi3c;

mod bus_logger;
#[cfg(feature = "verilator")]
mod model_verilated;

#[cfg(feature = "fpga_realtime")]
mod model_fpga_realtime;

#[cfg(feature = "fpga_subsystem")]
mod mcu_boot_status;
#[cfg(feature = "fpga_subsystem")]
mod model_fpga_subsystem;

mod output;
mod rv32_builder;

pub use api::mailbox::{mbox_write_fifo, mbox_write_fifo_with_limit};
pub use api_types::{DbgManufServiceRegReq, DeviceLifecycle, Fuses, SecurityState, U4};
pub use caliptra_emu_bus::BusMmio;
pub use caliptra_emu_cpu::{CodeRange, ImageInfo, StackInfo, StackRange};
pub use caliptra_hw_model_types::CaliptraHwVersion;
pub use output::ExitStatus;
pub use output::Output;

pub use model_emulated::ModelEmulated;

use caliptra_ureg::MmioMut;
#[cfg(feature = "verilator")]
pub use model_verilated::ModelVerilated;

#[cfg(feature = "fpga_realtime")]
pub use model_fpga_realtime::ModelFpgaRealtime;
#[cfg(feature = "fpga_realtime")]
pub use model_fpga_realtime::OpenOcdError;

#[cfg(feature = "fpga_subsystem")]
pub use keys::{DEFAULT_LIFECYCLE_RAW_TOKEN, DEFAULT_MANUF_DEBUG_UNLOCK_RAW_TOKEN};
#[cfg(feature = "fpga_subsystem")]
pub use model_fpga_subsystem::ModelFpgaSubsystem;
#[cfg(feature = "fpga_subsystem")]
pub use model_fpga_subsystem::XI3CWrapper;

/// Ideally, general-purpose functions would return `impl HwModel` instead of
/// `DefaultHwModel` to prevent users from calling functions that aren't
/// available on all HwModel implementations.  Unfortunately, rust-analyzer
/// (used by IDEs) can't fully resolve associated types from `impl Trait`, so
/// such functions should use `DefaultHwModel` until they fix that. Users should
/// treat `DefaultHwModel` as if it were `impl HwModel`.
#[cfg(all(
    not(feature = "verilator"),
    not(feature = "fpga_realtime"),
    not(feature = "fpga_subsystem")
))]
pub type DefaultHwModel = ModelEmulated;

#[cfg(feature = "verilator")]
pub type DefaultHwModel = ModelVerilated;

#[cfg(feature = "fpga_realtime")]
pub type DefaultHwModel = ModelFpgaRealtime;

#[cfg(feature = "fpga_subsystem")]
pub type DefaultHwModel = ModelFpgaSubsystem;

pub const DEFAULT_APB_PAUSER: u32 = 0x01;

pub type ModelCallback = Box<dyn FnOnce(&mut DefaultHwModel)>;

pub struct OcpLockState {
    pub mek: [u8; 64],
}

/// Constructs an HwModel based on the cargo features and environment
/// variables. Most test cases that need to construct a HwModel should use this
/// function over HwModel::new_unbooted().
///
/// The model returned by this function does not have any fuses programmed and
/// is not yet ready to execute code in the microcontroller. Most test cases
/// should use [`new`] instead.
pub fn new_unbooted(params: InitParams) -> Result<DefaultHwModel, Box<dyn Error>> {
    let summary = params.summary();
    DefaultHwModel::new_unbooted(params).inspect(|hw| {
        println!(
            "Using hardware-model {} trng={:?}",
            hw.type_name(),
            hw.trng_mode()
        );
        println!("{summary:#?}");
    })
}

/// Constructs an HwModel based on the cargo features and environment variables,
/// and boot it to the point where CPU execution can occur. This includes
/// programming the fuses, initializing the boot_fsm state machine, and
/// (optionally) uploading firmware. Most test cases that need to construct a
/// HwModel should use this function over [`HwModel::new()`] and
/// [`crate::new_unbooted`].
pub fn new(
    init_params: InitParams,
    boot_params: BootParams,
) -> Result<DefaultHwModel, Box<dyn Error>> {
    DefaultHwModel::new(init_params, boot_params)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrngMode {
    // soc_ifc_reg.CPTRA_HW_CONFIG.iTRNG_en will be true.
    // When running with the verlated hw-model, the itrng compile-time feature
    // must be enabled or initialization will fail.
    Internal,

    // soc_ifc_reg.CPTRA_HW_CONFIG.iTRNG_en will be false.
    // When running with the verlated hw-model, the itrng compile-time feature
    // must be disabled or initialization will fail.
    External,
}
impl TrngMode {
    pub fn resolve(mode: Option<Self>) -> Self {
        if let Some(mode) = mode {
            mode
        } else if cfg!(feature = "itrng") {
            TrngMode::Internal
        } else {
            TrngMode::External
        }
    }
}

// Allow headroom for the added PCR-key derivation and FMC Alias regeneration work.
const EXPECTED_CALIPTRA_BOOT_TIME_IN_CYCLES: u64 = 50_000_000; // 50 million cycles

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum ProvisioningStage {
    /// RAW stage: Blank OTP memory.
    Raw = 0,
    /// TestUnlocked stage: Harness provisions SECRET_LC_TRANSITION & SW_TEST_UNLOCK
    TestUnlocked = 1,
    /// Manuf stage: Harness provisions up to MANUF stage
    Manuf = 2,
    /// Prod stage: Harness provisions all partitions (default for runtime/prod testing).
    #[default]
    Prod = 3,
}

pub struct SubsystemInitParams<'a> {
    // Optionally, provide MCU ROM; otherwise use the pre-built ROM image, if needed
    pub mcu_rom: Option<&'a [u8]>,

    // Consume MCU UART log with Caliptra UART log
    pub enable_mcu_uart_log: bool,

    // Whether or not to set the RMA / scrap Physical Presence Detection signal.
    pub rma_or_scrap_ppd: bool,

    // Raw unlock token cSHAKE128 hash.
    pub raw_unlock_token_hash: [u32; 4],

    // Number of public key hashes for production debug unlock levels.
    // Note: does not have to match number of keypairs in prod_dbg_unlock_keypairs above if default
    // OTP settings are used.
    pub num_prod_dbg_unlock_pk_hashes: u32,

    // Offset of public key hashes in PROD_DEBUG_UNLOCK_PK_HASH_REG register bank for production debug unlock.
    pub prod_dbg_unlock_pk_hashes_offset: u32,

    // Initial contents of the primary flash memory (for flash-based boot testing)
    pub primary_flash_initial_contents: Option<&'a [u8]>,

    // Whether to use external I3C host controller.
    pub use_external_i3c_host: bool,

    // Override the lifecycle state provisioned into OTP. When set, this
    // takes priority over the security_state-derived lifecycle mapping.
    pub lc_state: Option<LifecycleControllerState>,

    // When true, set secrets_valid so DOE reads UDS and field entropy
    // from strap registers instead of OTP. This gives deterministic
    // IDevID on FPGA, required for attestation tests.
    pub use_strap_secrets: bool,

    // Target provisioning stage. The harness will provision OTP up to (but not including) this stage.
    pub target_provisioning_stage: ProvisioningStage,

    // Leave the subsystem in reset when `new_unbooted` returns, so that the caller can change
    // the OTP memory before the first boot. The caller releases the reset with
    // `ModelFpgaSubsystem::set_subsystem_reset(false)` and then calls
    // `ModelFpgaSubsystem::check_itrng1_mode()`, which `new_unbooted` skips while the subsystem
    // is in reset. Only the subsystem FPGA model uses this.
    pub hold_in_reset: bool,
}

impl Default for SubsystemInitParams<'_> {
    fn default() -> Self {
        Self {
            mcu_rom: Default::default(),
            enable_mcu_uart_log: Default::default(),
            rma_or_scrap_ppd: Default::default(),
            raw_unlock_token_hash: [0xf0930a4d, 0xde8a30e6, 0xd1c8cbba, 0x896e4a11],
            num_prod_dbg_unlock_pk_hashes: Default::default(),
            prod_dbg_unlock_pk_hashes_offset: Default::default(),
            primary_flash_initial_contents: None,
            use_external_i3c_host: false,
            lc_state: None,
            use_strap_secrets: false,
            target_provisioning_stage: Default::default(),
            hold_in_reset: false,
        }
    }
}

pub struct InitParams<'a> {
    pub hw_version: CaliptraHwVersion,

    // Fuse settings
    pub fuses: Fuses,

    // The contents of the boot ROM
    pub rom: &'a [u8],

    // The initial contents of the DCCM SRAM
    pub dccm: &'a [u8],

    // The initial contents of the ICCM SRAM
    pub iccm: &'a [u8],

    pub log_writer: Box<dyn std::io::Write>,

    pub security_state: SecurityState,

    pub dbg_manuf_service: DbgManufServiceRegReq,

    pub subsystem_mode: bool,

    pub ocp_lock_en: bool,

    pub stable_owner_key_en: bool,

    pub uds_fuse_row_granularity_64: bool,

    pub otp_dai_idle_bit_offset: u32,

    pub otp_status_reg_offset: u32,

    pub otp_direct_access_cmd_reg_offset: u32,

    // Keypairs for production debug unlock levels, from low to high.
    // These byte slices must match the exact bytes hashed into the production debug unlock
    // public-key-hash fuses and sent in AUTH_DEBUG_UNLOCK_TOKEN.
    // ECC384: 96 bytes in mailbox byte order, i.e. X||Y with each 4-byte group byte-reversed
    // relative to the standard big-endian coordinate bytes. Example: if the raw ECC bytes begin
    // `ab cd ef 01 23 45 67 89`, store them here as `01 ef cd ab 89 67 45 23`.
    // MLDSA87: 2592 raw public-key bytes copied exactly as produced by the MLDSA implementation.
    // Example: if the MLDSA bytes begin `72 c0 f1 3b 7d 93 7e 22`, store them here unchanged.
    pub prod_dbg_unlock_keypairs: Vec<(&'a [u8; 96], &'a [u8; 2592])>,

    // Whether or not to set the debug_intent signal.
    pub debug_intent: bool,

    // Whether or not to set the BootFSM break signal.
    pub bootfsm_break: bool,

    // The silicon obfuscation key passed to caliptra_top.
    pub cptra_obf_key: [u32; 8],

    // The silicon csr hmac key passed to caliptra_top.
    pub csr_hmac_key: [u32; 16],

    // 4-bit nibbles of raw entropy to feed into the internal TRNG (ENTROPY_SRC
    // peripheral).
    pub itrng_nibbles: Box<dyn Iterator<Item = u8> + Send>,

    /// ES1 stimulus for the software emulator. Some enables the subsystem
    /// dual-iTRNG strap; None preserves the existing single-source model.
    pub itrng1_nibbles: Option<Box<dyn Iterator<Item = u8> + Send>>,

    // Pre-conditioned TRNG responses to return over the soc_ifc CPTRA_TRNG_DATA
    // registers in response to requests via CPTRA_TRNG_STATUS
    pub etrng_responses: Box<dyn Iterator<Item = EtrngResponse> + Send>,

    // When None, use the itrng compile-time feature to decide which mode to use.
    pub trng_mode: Option<TrngMode>,

    // If true (and the HwModel supports it), initialize the SRAM with random
    // data. This will likely result in a ECC double-bit error if the CPU
    // attempts to read uninitialized memory.
    pub random_sram_puf: bool,

    // A trace path to use. If None, the CPTRA_TRACE_PATH environment variable
    // will be used
    pub trace_path: Option<PathBuf>,

    // Information about the stack Caliptra is using. When set the emulator will check if the stack
    // overflows.
    pub stack_info: Option<StackInfo>,

    pub soc_user: MailboxRequester,

    // Initial contents of the test SRAM
    pub test_sram: Option<&'a [u8]>,

    // Subsystem initialization parameters.
    pub ss_init_params: SubsystemInitParams<'a>,

    /// ROM Mailbox Handler callback
    /// Some tests need to access the ROM mailbox, and then continue booting to RT
    pub rom_callback: Option<ModelCallback>,
}

impl Default for InitParams<'_> {
    fn default() -> Self {
        let seed = std::env::var("CPTRA_TRNG_SEED")
            .ok()
            .and_then(|s| u64::from_str(&s).ok());
        let itrng_nibbles: Box<dyn Iterator<Item = u8> + Send> = if let Some(seed) = seed {
            Box::new(RandomNibbles(StdRng::seed_from_u64(seed)))
        } else {
            Box::new(RandomNibbles(StdRng::from_entropy()))
        };
        let etrng_responses: Box<dyn Iterator<Item = EtrngResponse> + Send> =
            if let Some(seed) = seed {
                Box::new(RandomEtrngResponses(StdRng::seed_from_u64(seed)))
            } else {
                Box::new(RandomEtrngResponses::new_from_stdrng())
            };
        Self {
            hw_version: CaliptraHwVersion::V2_2,
            fuses: Default::default(),
            rom: Default::default(),
            dccm: Default::default(),
            iccm: Default::default(),
            log_writer: Box::new(stdout()),
            security_state: *SecurityState::default()
                .set_device_lifecycle(DeviceLifecycle::Unprovisioned),
            dbg_manuf_service: Default::default(),
            subsystem_mode: false,
            ocp_lock_en: cfg!(feature = "ocp-lock"),
            stable_owner_key_en: false,
            uds_fuse_row_granularity_64: true,
            otp_dai_idle_bit_offset: 30,
            otp_status_reg_offset: 0x10,
            otp_direct_access_cmd_reg_offset: 0x80,
            prod_dbg_unlock_keypairs: Default::default(),
            debug_intent: false,
            bootfsm_break: false,
            cptra_obf_key: DEFAULT_CPTRA_OBF_KEY,
            csr_hmac_key: DEFAULT_CSR_HMAC_KEY,
            itrng_nibbles,
            itrng1_nibbles: None,
            etrng_responses,
            trng_mode: Some(if cfg!(feature = "itrng") {
                TrngMode::Internal
            } else {
                TrngMode::External
            }),
            random_sram_puf: true,
            trace_path: None,
            stack_info: None,
            soc_user: MailboxRequester::SocUser(1u32),
            test_sram: None,
            ss_init_params: Default::default(),
            rom_callback: None,
        }
    }
}

impl InitParams<'_> {
    fn summary(&self) -> InitParamsSummary {
        InitParamsSummary {
            rom_sha384: sha2::Sha384::digest(self.rom).into(),
            obf_key: self.cptra_obf_key,
            security_state: self.security_state,
            hmac_csr_key: self.csr_hmac_key,
            debug_locked: self.security_state.debug_locked(),
        }
    }
}

pub struct InitParamsSummary {
    rom_sha384: [u8; 48],
    obf_key: [u32; 8],
    hmac_csr_key: [u32; 16],
    security_state: SecurityState,
    debug_locked: bool,
}
impl std::fmt::Debug for InitParamsSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InitParamsSummary")
            .field("rom_sha384", &HexBytes(&self.rom_sha384))
            .field("obf_key", &HexSlice(&self.obf_key))
            .field("hmac_csr_key", &HexSlice(&self.hmac_csr_key))
            .field("security_state", &self.security_state)
            .field("debug_locked", &self.debug_locked)
            .finish()
    }
}

fn trace_path_or_env(trace_path: Option<PathBuf>) -> Option<PathBuf> {
    if let Some(trace_path) = trace_path {
        return Some(trace_path);
    }
    std::env::var("CPTRA_TRACE_PATH").ok().map(PathBuf::from)
}

pub type ItrngEntropyConfig0WriteVal =
    <caliptra_registers::soc_ifc::meta::CptraItrngEntropyConfig0 as caliptra_ureg::WritableReg>::WriteVal;
pub type ItrngEntropyConfig1WriteVal =
    <caliptra_registers::soc_ifc::meta::CptraItrngEntropyConfig1 as caliptra_ureg::WritableReg>::WriteVal;
pub type ItrngEntropyConfig2WriteVal =
    <caliptra_registers::soc_ifc::meta::CptraItrngEntropyConfig2 as caliptra_ureg::WritableReg>::WriteVal;
pub type FwFeatureCfgWriteVal =
    <caliptra_registers::soc_ifc::meta::SsFwFeatureCfg as caliptra_ureg::WritableReg>::WriteVal;

#[derive(Clone)]
pub struct BootParams<'a> {
    pub fw_image: Option<&'a [u8]>,
    pub initial_dbg_manuf_service_reg: u32,
    pub initial_repcnt_thresh_reg: Option<ItrngEntropyConfig1WriteVal>,
    pub initial_adaptp_thresh_reg: Option<ItrngEntropyConfig0WriteVal>,
    /// CPTRA_iTRNG_ENTROPY_CONFIG_2 (window, single-bit mode, bypass) for ES0.
    pub initial_entropy_config_2: Option<ItrngEntropyConfig2WriteVal>,
    pub initial_ss_strap_generic_2: Option<u32>,
    pub initial_ss_strap_generic_3: Option<u32>,
    pub initial_ss_fw_feature_cfg: Option<FwFeatureCfgWriteVal>,
    pub valid_axi_user: Vec<u32>,
    pub wdt_timeout_cycles: u64,
    // SoC manifest passed via the recovery interface
    pub soc_manifest: Option<&'a [u8]>,
    // MCU firmware image passed via the recovery interface
    pub mcu_fw_image: Option<&'a [u8]>,
    /// Use encrypted firmware boot (RI_DOWNLOAD_ENCRYPTED_FIRMWARE instead of RI_DOWNLOAD_FIRMWARE).
    /// This sets BootMode::EncryptedFirmware and skips MCU activation in the recovery flow.
    pub encrypted_boot: bool,
    /// Do not automatically assert end-of-stash when a `fw_image` is provided.
    /// This gives tests the time to submit measurements while runtime waits to
    /// drain them.
    pub skip_assert_end_of_stash: bool,
    /// After an encrypted boot, wait for Caliptra RT and decrypt the MCU
    /// firmware in-place, as MCU ROM does on real hardware. A test that
    /// expects the recovery flow to fail before RT is ready sets
    /// `simulate_mcu_rom_decrypt` to false. Caliptra RT reports
    /// RT_READY_FOR_COMMANDS only after a recovery flow that succeeds. When the
    /// flow fails with `simulate_mcu_rom_decrypt` true, `boot()` panics at the
    /// `step_until_boot_status` cycle limit, and the test reports a boot status
    /// timeout instead of the failure it set up.
    pub simulate_mcu_rom_decrypt: bool,
}

impl Default for BootParams<'_> {
    fn default() -> Self {
        Self {
            fw_image: Default::default(),
            initial_dbg_manuf_service_reg: Default::default(),
            initial_repcnt_thresh_reg: Default::default(),
            initial_adaptp_thresh_reg: Default::default(),
            initial_entropy_config_2: Default::default(),
            initial_ss_strap_generic_2: Default::default(),
            initial_ss_strap_generic_3: Default::default(),
            initial_ss_fw_feature_cfg: None,
            valid_axi_user: vec![0, 1, 2, 3, 4],
            wdt_timeout_cycles: EXPECTED_CALIPTRA_BOOT_TIME_IN_CYCLES,
            soc_manifest: Default::default(),
            mcu_fw_image: Default::default(),
            encrypted_boot: false,
            skip_assert_end_of_stash: false,
            simulate_mcu_rom_decrypt: true,
        }
    }
}

#[derive(Eq, PartialEq)]
pub enum ModelError {
    MailboxCmdFailed(u32),
    UnableToSetPauser,
    UnableToLockMailbox,
    BufferTooLargeForMailbox,
    UploadFirmwareUnexpectedResponse,
    UnknownCommandStatus(u32),
    NotReadyForFwErr,
    ReadyForFirmwareTimeout {
        cycles: u32,
    },
    ProvidedIccmTooLarge,
    ProvidedDccmTooLarge,
    UnexpectedMailboxFsmStatus {
        expected: u32,
        actual: u32,
    },
    UploadMeasurementResponseError,
    UnableToReadMailbox,
    MailboxNoResponseData,
    MailboxReqTypeTooSmall,
    MailboxRespTypeTooSmall,
    MailboxUnexpectedResponseLen {
        expected_min: u32,
        expected_max: u32,
        actual: u32,
    },
    MailboxRespInvalidChecksum {
        expected: u32,
        actual: u32,
    },
    MailboxRespInvalidFipsStatus(u32),
    MailboxTimeout,
    ReadBufferTooSmall,
    FuseDoneNotSet,
    FusesAlreadyInitialized,
    StashMeasurementFailed,
    SubsystemSramError,
}

impl core::fmt::Debug for ModelError {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> ::core::fmt::Result {
        match self {
            ModelError::MailboxCmdFailed(caliptra_error) => {
                if let Ok(err) = CaliptraError::try_from(*caliptra_error) {
                    writeln!(f, "{}", err)
                } else {
                    writeln!(f, "MailboxCmdFailed 0x{:x}", caliptra_error,)
                }
            }
            ModelError::UnableToSetPauser => {
                writeln!(f, "UnableToSetPauser")
            }
            ModelError::UnableToLockMailbox => {
                writeln!(f, "UnableToLockMailbox")
            }
            ModelError::BufferTooLargeForMailbox => {
                writeln!(f, "BufferTooLargeForMailbox")
            }
            ModelError::UploadFirmwareUnexpectedResponse => {
                writeln!(f, "UploadFirmwareUnexpectedResponse")
            }
            ModelError::UnknownCommandStatus(status) => {
                writeln!(f, "UnknownCommandStatus: {}", status,)
            }
            ModelError::NotReadyForFwErr => writeln!(f, "NotReadyForFwErr"),
            ModelError::ReadyForFirmwareTimeout { cycles } => {
                writeln!(f, "ReadyForFirmwareTimeout cycles {}", cycles,)
            }
            ModelError::ProvidedIccmTooLarge => {
                writeln!(f, "ProvidedIccmTooLarge")
            }
            ModelError::ProvidedDccmTooLarge => {
                writeln!(f, "ProvidedDccmTooLarge")
            }
            ModelError::UnexpectedMailboxFsmStatus { expected, actual } => writeln!(
                f,
                "UnexpectedMailboxFsmStatus expected {} actual {}",
                expected, actual,
            ),
            ModelError::UploadMeasurementResponseError => {
                writeln!(f, "UploadMeasurementResponseError")
            }
            ModelError::UnableToReadMailbox => {
                writeln!(f, "UnableToReadMailbox")
            }
            ModelError::MailboxNoResponseData => {
                writeln!(f, "MailboxNoResponseData")
            }
            ModelError::MailboxReqTypeTooSmall => {
                writeln!(f, "MailboxReqTypeTooSmall")
            }
            ModelError::MailboxRespTypeTooSmall => {
                writeln!(f, "MailboxRespTypeTooSmall")
            }
            ModelError::MailboxUnexpectedResponseLen {
                expected_min,
                expected_max,
                actual,
            } => writeln!(
                f,
                "MailboxUnexpectedResponseLen expected_min {} expected_max {} actual {}",
                expected_min, expected_max, actual
            ),
            ModelError::MailboxRespInvalidChecksum { expected, actual } => writeln!(
                f,
                "MailboxRespInvalidChecksum expected {} actual {}",
                expected, actual
            ),
            ModelError::MailboxRespInvalidFipsStatus(status) => {
                writeln!(f, "MailboxRespInvalidFipsStatus {}", status,)
            }
            ModelError::MailboxTimeout => writeln!(f, "MailboxTimeout"),
            ModelError::ReadBufferTooSmall => {
                writeln!(f, "ReadBufferTooSmall")
            }
            ModelError::FuseDoneNotSet => writeln!(f, "FuseDoneNotSet"),
            ModelError::FusesAlreadyInitialized => {
                writeln!(f, "FusesAlreadyInitialized")
            }
            ModelError::StashMeasurementFailed => {
                writeln!(f, "StashMeasurementFailed")
            }
            ModelError::SubsystemSramError => {
                writeln!(f, "SubsystemSramError")
            }
        }
    }
}

impl From<CaliptraApiError> for ModelError {
    fn from(error: CaliptraApiError) -> Self {
        match error {
            CaliptraApiError::UnableToLockMailbox => ModelError::UnableToLockMailbox,
            CaliptraApiError::UnableToReadMailbox => ModelError::UnableToReadMailbox,
            CaliptraApiError::BufferTooLargeForMailbox => ModelError::BufferTooLargeForMailbox,
            CaliptraApiError::UnknownCommandStatus(code) => ModelError::UnknownCommandStatus(code),
            CaliptraApiError::MailboxTimeout => ModelError::MailboxTimeout,
            CaliptraApiError::MailboxCmdFailed(code) => ModelError::MailboxCmdFailed(code),
            CaliptraApiError::UnexpectedMailboxFsmStatus { expected, actual } => {
                ModelError::UnexpectedMailboxFsmStatus { expected, actual }
            }
            CaliptraApiError::MailboxRespInvalidFipsStatus(status) => {
                ModelError::MailboxRespInvalidFipsStatus(status)
            }
            CaliptraApiError::MailboxRespInvalidChecksum { expected, actual } => {
                ModelError::MailboxRespInvalidChecksum { expected, actual }
            }
            CaliptraApiError::MailboxRespTypeTooSmall => ModelError::MailboxRespTypeTooSmall,
            CaliptraApiError::MailboxReqTypeTooSmall => ModelError::MailboxReqTypeTooSmall,
            CaliptraApiError::MailboxNoResponseData => ModelError::MailboxNoResponseData,
            CaliptraApiError::MailboxUnexpectedResponseLen {
                expected_min,
                expected_max,
                actual,
            } => ModelError::MailboxUnexpectedResponseLen {
                expected_min,
                expected_max,
                actual,
            },
            CaliptraApiError::UploadFirmwareUnexpectedResponse => {
                ModelError::UploadFirmwareUnexpectedResponse
            }
            CaliptraApiError::UploadMeasurementResponseError => {
                ModelError::UploadMeasurementResponseError
            }
            caliptra_api::CaliptraApiError::ReadBuffTooSmall => ModelError::ReadBufferTooSmall,
            caliptra_api::CaliptraApiError::FuseDoneNotSet => ModelError::FuseDoneNotSet,
            caliptra_api::CaliptraApiError::FusesAlreadyIniitalized => {
                ModelError::FusesAlreadyInitialized
            }
            caliptra_api::CaliptraApiError::StashMeasurementFailed => {
                ModelError::StashMeasurementFailed
            }
            caliptra_api::CaliptraApiError::UnableToSetPauser => ModelError::UnableToSetPauser,
        }
    }
}
impl Error for ModelError {}
impl Display for ModelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ModelError::MailboxCmdFailed(err) => write!(f, "Mailbox command failed. fw_err={err}"),
            ModelError::UnableToLockMailbox => write!(f, "Unable to lock mailbox"),
            ModelError::BufferTooLargeForMailbox => write!(f, "Buffer too large for mailbox"),
            ModelError::UploadFirmwareUnexpectedResponse => {
                write!(f, "Received unexpected response after uploading firmware")
            }
            ModelError::UnknownCommandStatus(status) => write!(
                f,
                "Received unknown command status from mailbox peripheral: 0x{status:x}"
            ),
            ModelError::NotReadyForFwErr => write!(f, "Not ready for firmware"),
            ModelError::ReadyForFirmwareTimeout { cycles } => write!(
                f,
                "Ready-for-firmware signal not received after {cycles} cycles"
            ),
            ModelError::ProvidedDccmTooLarge => write!(f, "Provided DCCM image too large"),
            ModelError::ProvidedIccmTooLarge => write!(f, "Provided ICCM image too large"),
            ModelError::UnexpectedMailboxFsmStatus { expected, actual } => write!(
                f,
                "Expected mailbox FSM status to be {expected}, was {actual}"
            ),
            ModelError::UploadMeasurementResponseError => {
                write!(f, "Error in response after uploading measurement")
            }
            ModelError::UnableToReadMailbox => write!(f, "Unable to read mailbox regs"),
            ModelError::MailboxNoResponseData => {
                write!(f, "Expected response data but none was found")
            }
            ModelError::MailboxReqTypeTooSmall => {
                write!(f, "Mailbox request type too small to contain header")
            }
            ModelError::MailboxRespTypeTooSmall => {
                write!(f, "Mailbox response type too small to contain header")
            }
            ModelError::MailboxUnexpectedResponseLen {
                expected_min,
                expected_max,
                actual,
            } => {
                write!(
                    f,
                    "Expected mailbox response lenth min={expected_min} max={expected_max}, was {actual}"
                )
            }
            ModelError::MailboxRespInvalidChecksum { expected, actual } => {
                write!(
                    f,
                    "Mailbox response had invalid checksum: expected {expected}, was {actual}"
                )
            }
            ModelError::MailboxRespInvalidFipsStatus(status) => {
                write!(
                    f,
                    "Mailbox response had non-success FIPS status: 0x{status:x}"
                )
            }
            ModelError::MailboxTimeout => {
                write!(f, "Mailbox timed out in busy state")
            }

            ModelError::ReadBufferTooSmall => {
                write!(f, "Cant read mailbox because read buffer too small")
            }

            ModelError::FuseDoneNotSet => {
                write!(f, "Fuse Wr Done bit not set")
            }

            ModelError::FusesAlreadyInitialized => {
                write!(f, "Fuses already initialized")
            }
            ModelError::StashMeasurementFailed => {
                write!(f, "Stash measurement request failed")
            }
            ModelError::UnableToSetPauser => {
                write!(f, "Valid PAUSER locked")
            }
            ModelError::SubsystemSramError => {
                write!(f, "Writing to MCU SRAM failed")
            }
        }
    }
}

pub struct MailboxRequest {
    pub cmd: u32,
    pub data: Vec<u8>,
}

pub struct MailboxRecvTxn<'a, TModel: HwModel> {
    model: &'a mut TModel,
    pub req: MailboxRequest,
}
impl<Model: HwModel> MailboxRecvTxn<'_, Model> {
    pub fn respond_success(self) {
        self.complete(MboxStatusE::CmdComplete);
    }
    pub fn respond_failure(self) {
        self.complete(MboxStatusE::CmdFailure);
    }
    pub fn respond_with_data(self, data: &[u8]) -> Result<(), ModelError> {
        let mbox = self.model.soc_mbox();
        let mbox_fsm_ps = mbox.status().read().mbox_fsm_ps();
        if !mbox_fsm_ps.mbox_execute_soc() {
            return Err(ModelError::UnexpectedMailboxFsmStatus {
                expected: MboxFsmE::MboxExecuteSoc as u32,
                actual: mbox_fsm_ps as u32,
            });
        }
        mbox_write_fifo(&mbox, data)?;
        drop(mbox);
        self.complete(MboxStatusE::DataReady);
        Ok(())
    }

    fn complete(self, status: MboxStatusE) {
        self.model
            .soc_mbox()
            .status()
            .write(|w| w.status(|_| status));
        // mbox_fsm_ps isn't updated immediately after execute is cleared (!?),
        // so step an extra clock cycle to wait for fm_ps to update
        self.model.step();
    }
}

fn mbox_read_fifo(mbox: mbox::RegisterBlock<impl MmioMut>) -> Vec<u8> {
    let dlen = mbox.dlen().read() as usize;

    let mut buf = vec![0; dlen];
    buf.resize(dlen, 0);

    let _ = caliptra_api::mailbox::mbox_read_fifo(mbox, buf.as_mut_slice());

    buf
}

/// Boot status value indicating Runtime is ready for mailbox commands.
const RT_READY_FOR_COMMANDS: u32 = 0x600;

/// Test AES-256 key used for encrypted MCU firmware in sw-emulated models.
/// On real hardware the MCU ROM obtains the key from its own storage.
pub const MCU_TEST_AES_KEY: [u8; 32] = [0xaa; 32];

/// Test AES-GCM IV used for encrypted MCU firmware in sw-emulated models.
pub const MCU_TEST_IV: [u8; 12] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
];

const SUBSYSTEM_MBOX_LOCK_MAX_ATTEMPTS: u32 = 100;
const SUBSYSTEM_MBOX_LOCK_STEPS_PER_ATTEMPT: u32 = 1000;

/// Operations needed by [`retry_acquire_mailbox_lock`], abstracted so the retry
/// policy can be unit-tested without a hardware model.
trait MailboxLockOps {
    /// Returns `true` if the mailbox lock is now held by us.
    fn try_acquire_lock(&mut self) -> bool;
    /// Advance the model so another agent can release the lock.
    fn step(&mut self);
}

/// Acquire the mailbox lock, retrying while another agent holds it. Returns
/// `true` if acquired within `max_attempts`.
fn retry_acquire_mailbox_lock(
    ops: &mut impl MailboxLockOps,
    max_attempts: u32,
    steps_per_attempt: u32,
) -> bool {
    for _ in 0..max_attempts {
        if ops.try_acquire_lock() {
            return true;
        }
        for _ in 0..steps_per_attempt {
            ops.step();
        }
    }
    false
}

/// Step `ctx` until `predicate` is true, calling `step` between checks. Returns
/// `false` if `max_wait_cycles` is reached first. Factored out of
/// [`HwModel::step_until_or_timeout`] so the bound logic is unit-testable.
fn run_step_until_or_timeout<T: ?Sized>(
    ctx: &mut T,
    max_wait_cycles: u32,
    mut predicate: impl FnMut(&mut T) -> bool,
    mut step: impl FnMut(&mut T),
) -> bool {
    let mut cycle_count = 0u32;
    while !predicate(ctx) {
        step(ctx);
        cycle_count += 1;
        if cycle_count >= max_wait_cycles {
            return false;
        }
    }
    true
}

// Represents a emulator or simulation of the caliptra hardware, to be called
// from tests. Typically, test cases should use [`crate::new()`] to create a model
// based on the cargo features (and any model-specific environment variables).
pub trait HwModel: SocManager {
    type TBus<'a>: Bus
    where
        Self: 'a;

    /// Create a model. Most high-level tests should use [`new()`]
    /// instead.
    fn new_unbooted(params: InitParams) -> Result<Self, Box<dyn Error>>
    where
        Self: Sized;

    /// Create a model, and boot it to the point where CPU execution can
    /// occur. This includes programming the fuses, initializing the
    /// boot_fsm state machine, and (optionally) uploading firmware.
    fn new(init_params: InitParams, boot_params: BootParams) -> Result<Self, Box<dyn Error>>
    where
        Self: Sized,
    {
        let init_params_summary = init_params.summary();

        let mut hw: Self = HwModel::new_unbooted(init_params)?;
        let hw_rev_id = hw.soc_ifc().cptra_hw_rev_id().read();
        println!(
            "Using hardware-model {} trng={:?} hw_rev_id={{cptra_generation=0x{:04x}, soc_stepping_id={:04x}}}",
            hw.type_name(), hw.trng_mode(),  hw_rev_id.cptra_generation(), hw_rev_id.soc_stepping_id()
        );
        println!("{init_params_summary:#?}");

        hw.boot(boot_params)?;

        Ok(hw)
    }

    fn boot(&mut self, boot_params: BootParams) -> Result<(), Box<dyn Error>>
    where
        Self: Sized,
    {
        // init_fuses() sets CPTRA_FUSE_WR_DONE, locking the straps, firmware
        // feature configuration, and ITRNG entropy configuration.
        if let Some(reg) = boot_params.initial_ss_strap_generic_2 {
            self.soc_ifc().ss_strap_generic().at(2).write(|_| reg);
        }
        if let Some(reg) = boot_params.initial_ss_strap_generic_3 {
            self.soc_ifc().ss_strap_generic().at(3).write(|_| reg);
        }
        if let Some(reg) = boot_params.initial_ss_fw_feature_cfg {
            self.soc_ifc().ss_fw_feature_cfg().write(|_| reg);
            if u32::from(self.soc_ifc().ss_fw_feature_cfg().read()) != u32::from(reg) {
                return Err("SS_FW_FEATURE_CFG boot override was not applied".into());
            }
        }
        self.write_initial_entropy_config(&boot_params)?;

        HwModel::init_fuses(self);

        self.soc_ifc()
            .cptra_dbg_manuf_service_reg()
            .write(|_| boot_params.initial_dbg_manuf_service_reg);

        self.soc_ifc()
            .cptra_wdt_cfg()
            .at(0)
            .write(|_| boot_params.wdt_timeout_cycles as u32);

        self.soc_ifc()
            .cptra_wdt_cfg()
            .at(1)
            .write(|_| (boot_params.wdt_timeout_cycles >> 32) as u32);

        // Set up the PAUSER as valid for the mailbox (using index 0)
        self.setup_mailbox_users(boot_params.valid_axi_user.as_slice())
            .map_err(ModelError::from)?;

        writeln!(self.output().logger(), "writing to cptra_bootfsm_go")?;
        self.soc_ifc().cptra_bootfsm_go().write(|w| w.go(true));

        self.step();

        if let Some(fw_image) = boot_params.fw_image {
            const MAX_WAIT_CYCLES: u32 = 20_000_000;
            let mut cycles = 0;
            while !self.ready_for_fw() {
                // If GENERATE_IDEVID_CSR was set then we need to clear cptra_dbg_manuf_service_reg
                // once the CSR is ready to continue making progress.
                //
                // Generally the CSR should be read from the mailbox at this point, but to
                // accommodate test cases that ignore the CSR mailbox, we will ignore it here.
                if self.soc_ifc().cptra_flow_status().read().idevid_csr_ready() {
                    self.soc_ifc().cptra_dbg_manuf_service_reg().write(|_| 0);
                }

                self.step();
                cycles += 1;
                if cycles > MAX_WAIT_CYCLES {
                    return Err(ModelError::ReadyForFirmwareTimeout { cycles }.into());
                }
            }
            writeln!(self.output().logger(), "ready_for_fw is high")?;
            self.cover_fw_image(fw_image);
            let subsystem_mode = self.soc_ifc().cptra_hw_config().read().subsystem_mode_en();
            writeln!(
                self.output().logger(),
                "mode {}",
                if subsystem_mode {
                    "subsystem"
                } else {
                    "passive"
                }
            )?;

            if !boot_params.skip_assert_end_of_stash {
                self.assert_end_of_stash();
            }

            if subsystem_mode {
                if boot_params.encrypted_boot {
                    self.upload_firmware_rri_encrypted(
                        fw_image,
                        boot_params.soc_manifest,
                        boot_params.mcu_fw_image,
                    )?;
                    // Simulate what the MCU ROM does on real hardware: wait for
                    // Caliptra RT to be ready, then decrypt the MCU firmware
                    // in-place via CM_IMPORT + CM_AES_GCM_DECRYPT_DMA.
                    if boot_params.simulate_mcu_rom_decrypt {
                        if let Some(mcu_fw) = boot_params.mcu_fw_image {
                            self.step_until_boot_status(RT_READY_FOR_COMMANDS, true);
                            self.decrypt_encrypted_mcu_firmware(mcu_fw)?;
                        }
                    }
                } else {
                    self.upload_firmware_rri(
                        fw_image,
                        boot_params.soc_manifest,
                        boot_params.mcu_fw_image,
                    )?;
                }
            } else {
                self.upload_firmware(fw_image)?;
            }
        }

        Ok(())
    }

    /// The type name of this model
    fn type_name(&self) -> &'static str;

    /// The TRNG mode used by this model.
    fn trng_mode(&self) -> TrngMode;

    /// Provision the ES0 iTRNG entropy configuration requested in `BootParams`.
    /// Must run before CPTRA_FUSE_WR_DONE, which locks these registers until
    /// power-good reset. Fails if a write did not take.
    fn write_initial_entropy_config(
        &mut self,
        boot_params: &BootParams,
    ) -> Result<(), Box<dyn Error>> {
        if let Some(reg) = boot_params.initial_adaptp_thresh_reg {
            let soc_ifc = self.soc_ifc();
            let config = soc_ifc.cptra_i_trng_entropy_config_0();
            config.write(|_| reg);
            if u32::from(config.read()) != u32::from(reg) {
                return Err("CPTRA_I_TRNG_ENTROPY_CONFIG_0 boot override was not applied".into());
            }
        }
        if let Some(reg) = boot_params.initial_repcnt_thresh_reg {
            let soc_ifc = self.soc_ifc();
            let config = soc_ifc.cptra_i_trng_entropy_config_1();
            config.write(|_| reg);
            if u32::from(config.read()) != u32::from(reg) {
                return Err("CPTRA_I_TRNG_ENTROPY_CONFIG_1 boot override was not applied".into());
            }
        }
        if let Some(reg) = boot_params.initial_entropy_config_2 {
            let soc_ifc = self.soc_ifc();
            let config = soc_ifc.cptra_i_trng_entropy_config_2();
            config.write(|_| reg);
            if u32::from(config.read()) != u32::from(reg) {
                return Err("CPTRA_I_TRNG_ENTROPY_CONFIG_2 boot override was not applied".into());
            }
        }
        Ok(())
    }

    /// Trigger a warm reset and advance the boot
    fn warm_reset_flow(&mut self) -> Result<(), Box<dyn Error>>
    where
        Self: Sized,
    {
        // Store non-persistent config regs set at boot
        let dbg_manuf_service_reg = self.soc_ifc().cptra_dbg_manuf_service_reg().read();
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

        // Write back stored values and let boot progress
        // Fuse values will remain, just re-set fuse done
        self.soc_ifc().cptra_fuse_wr_done().write(|w| w.done(true));

        self.soc_ifc()
            .cptra_dbg_manuf_service_reg()
            .write(|_| dbg_manuf_service_reg);

        // Re-set the valid pausers
        self.setup_mailbox_users(valid_pausers.as_slice())
            .map_err(ModelError::from)?;

        self.assert_end_of_stash();

        // Continue boot
        writeln!(self.output().logger(), "writing to cptra_bootfsm_go")?;
        self.soc_ifc().cptra_bootfsm_go().write(|w| w.go(true));

        self.step();

        Ok(())
    }

    /// The APB bus from the SoC to Caliptra
    ///
    /// WARNING: Reading or writing to this bus may involve the Caliptra
    /// microcontroller executing a few instructions
    fn apb_bus(&mut self) -> Self::TBus<'_>;

    /// Step execution ahead one clock cycle.
    fn step(&mut self);

    /// Any UART-ish output written by the microcontroller will be available here.
    fn output(&mut self) -> &mut Output;

    /// Execute until the result of `predicate` becomes true.
    fn step_until(&mut self, mut predicate: impl FnMut(&mut Self) -> bool) {
        while !predicate(self) {
            self.step();
        }
    }

    /// Like [`step_until`](Self::step_until), but panics after `max_wait_cycles`
    /// steps so a hung device fails fast instead of stalling until the test
    /// harness timeout. `description` names the awaited condition for the panic
    /// message.
    fn step_until_or_timeout(
        &mut self,
        description: &str,
        max_wait_cycles: u32,
        mut predicate: impl FnMut(&mut Self) -> bool,
    ) {
        if !run_step_until_or_timeout(self, max_wait_cycles, |s| predicate(s), |s| s.step()) {
            panic!("timed out after {max_wait_cycles} cycles waiting for {description}");
        }
    }

    /// Toggle reset pins and wait for ready_for_fuses
    fn warm_reset(&mut self) {
        // To be overridden by HwModel implementations that support this
        panic!("warm_reset unimplemented");
    }

    /// Toggle reset/pwrgood pins and wait for ready_for_fuses
    fn cold_reset(&mut self) {
        // To be overridden by HwModel implementations that support this
        panic!("cold_reset unimplemented");
    }

    /// Returns true if the microcontroller has signalled that it is ready for
    /// firmware to be written to the mailbox. For RTL implementations, this
    /// should come via a caliptra_top wire rather than an APB register.
    fn ready_for_fw(&self) -> bool;

    // TODO: refactor all uses of ready_for_fw() to use this method,
    // since otherwise resets can be flaky.
    /// Returns true if Caliptra core (and MCU if applicable) have completed
    /// their boot flows.
    fn boot_complete(&mut self) -> bool {
        self.soc_ifc()
            .cptra_flow_status()
            .read()
            .ready_for_runtime()
            && self.boot_complete_mcu()
    }

    /// Returns true if MCU (if present) has complete its firmware boot flow.
    fn boot_complete_mcu(&mut self) -> bool {
        true
    }

    /// Step until the system is ready to receive runtime mailbox commands.
    fn step_until_ready_for_runtime(&mut self) {
        self.step_until(|m| m.soc_ifc().cptra_flow_status().read().ready_for_runtime());
    }

    /// Initializes the fuse values and locks them in until the next reset. This
    /// function can only be called during early boot, shortly after the model
    /// is created with `new_unbooted()`.
    ///
    /// # Panics
    ///
    /// If the cptra_fuse_wr_done has already been written, or the
    /// hardware prevents cptra_fuse_wr_done from being set.
    fn init_fuses(&mut self) {
        println!("Initializing fuses");
        let fuses = self.fuses().clone();
        if let Err(e) = caliptra_api::SocManager::init_fuses(self, &fuses) {
            panic!(
                "{}",
                format!("Fuse initializaton error: {}", ModelError::from(e))
            );
        }
    }

    fn step_until_exit_success(&mut self) -> std::io::Result<()> {
        self.copy_output_until_exit_success(std::io::Sink::default())
    }

    fn copy_output_until_exit_success(
        &mut self,
        mut w: impl std::io::Write,
    ) -> std::io::Result<()> {
        loop {
            if !self.output().peek().is_empty() {
                w.write_all(self.output().take(usize::MAX).as_bytes())?;
            }
            match self.output().exit_status() {
                Some(ExitStatus::Passed) => return Ok(()),
                Some(ExitStatus::Failed) => {
                    return Err(std::io::Error::other("firmware exited with failure"))
                }
                None => {}
            }
            self.step();
        }
    }

    fn step_until_exit_failure(&mut self) -> std::io::Result<()> {
        loop {
            match self.output().exit_status() {
                Some(ExitStatus::Failed) => return Ok(()),
                Some(ExitStatus::Passed) => {
                    return Err(std::io::Error::other(
                        "firmware exited with success when failure was expected",
                    ))
                }
                None => {}
            }
            self.step();
        }
    }

    /// Execute until the output buffer starts with `expected_output`
    fn step_until_output(&mut self, expected_output: &str) -> Result<(), Box<dyn Error>> {
        self.step_until(|m| m.output().peek().len() >= expected_output.len());
        if &self.output().peek()[..expected_output.len()] != expected_output {
            return Err(format!(
                "expected output {:?}, was {:?}",
                expected_output,
                self.output().peek()
            )
            .into());
        }
        Ok(())
    }

    /// Execute until the output buffer starts with `expected_output`, and remove it
    /// from the output buffer.
    fn step_until_output_and_take(&mut self, expected_output: &str) -> Result<(), Box<dyn Error>> {
        self.step_until_output(expected_output)?;
        self.output().take(expected_output.len());
        Ok(())
    }

    // Execute (at least) until the output provided substr is written to the
    // output. Additional data may be present in the output after the provided
    // substr, which often happens with the fpga_realtime hardware model.
    //
    // This function will not match any data in the output that was written
    // before this function was called.
    fn step_until_output_contains(&mut self, substr: &str) -> Result<(), Box<dyn Error>> {
        self.output().set_search_term(substr);
        self.step_until(|m| m.output().search_matched());
        Ok(())
    }

    fn step_until_boot_status(
        &mut self,
        expected_status_u32: u32,
        ignore_intermediate_status: bool,
    ) {
        // Since the boot takes less than 30M cycles, we know something is wrong if
        // we're stuck at the same state for that duration.
        const MAX_WAIT_CYCLES: u32 = 30_000_000;

        let mut cycle_count = 0u32;
        let initial_boot_status_u32 = self.soc_ifc().cptra_boot_status().read();
        loop {
            let actual_status_u32 = self.soc_ifc().cptra_boot_status().read();
            if expected_status_u32 == actual_status_u32 {
                break;
            }

            if !ignore_intermediate_status && actual_status_u32 != initial_boot_status_u32 {
                panic!(
                    "Expected the next boot_status to be  \
                    ({expected_status_u32}), but status changed from \
                    {initial_boot_status_u32} to {actual_status_u32})"
                );
            }
            self.step();
            cycle_count += 1;
            if cycle_count >= MAX_WAIT_CYCLES {
                panic!(
                    "Expected boot_status to be  \
                    ({expected_status_u32}), but was stuck at ({actual_status_u32})"
                );
            }
        }
    }

    fn step_until_fatal_error(&mut self, expected_error: u32, max_wait_cycles: u32) {
        let mut cycle_count = 0u32;
        let initial_error = self.soc_ifc().cptra_fw_error_fatal().read();
        loop {
            let actual_error = self.soc_ifc().cptra_fw_error_fatal().read();
            if actual_error == expected_error {
                break;
            }

            if actual_error != initial_error {
                panic!(
                    "Expected the fatal error to be  \
                    ({expected_error}), but error changed from \
                    {initial_error} to {actual_error})"
                );
            }
            self.step();
            cycle_count += 1;
            if cycle_count >= max_wait_cycles {
                panic!(
                    "Expected fatal error to be  \
                    ({expected_error}), but was stuck at ({initial_error})"
                );
            }
        }
    }

    fn subsystem_mode(&mut self) -> bool {
        self.soc_ifc().cptra_hw_config().read().subsystem_mode_en()
    }

    fn supports_ocp_lock(&mut self) -> bool {
        self.soc_ifc().cptra_hw_config().read().ocp_lock_mode_en()
    }

    fn cover_fw_image(&mut self, _image: &[u8]) {}

    fn tracing_hint(&mut self, enable: bool);

    fn ecc_error_injection(&mut self, _mode: ErrorInjectionMode) {}

    /// Read a region of DCCM (Data Closely Coupled Memory).
    /// `offset` is relative to the DCCM base address and `len` is the number of bytes to read.
    fn dccm_read(&self, _offset: u32, _len: usize) -> Vec<u8> {
        unimplemented!("direct DCCM reads are not supported on this model")
    }

    fn set_axi_user(&mut self, axi_user: u32);

    /// Executes a typed request and (if success), returns the typed response.
    /// The checksum field of the request is calculated, and the checksum of the
    /// response is validated.
    fn mailbox_execute_req<R: api::mailbox::Request>(
        &mut self,
        req: R,
    ) -> std::result::Result<R::Resp, ModelError> {
        // The MCU ROM briefly holds the mailbox after boot in subsystem mode;
        // the lock acquires on read so it can't be peeked. Retry the whole
        // request, stepping the model so the MCU can release it.
        if self.subsystem_mode() {
            let req_bytes = req.as_bytes().to_vec();
            let mut response = R::Resp::new_zeroed();
            for _ in 0..SUBSYSTEM_MBOX_LOCK_MAX_ATTEMPTS {
                let attempt_req = R::read_from_bytes(&req_bytes).expect("request bytes round-trip");
                match self.mailbox_exec_req(attempt_req, response.as_mut_bytes()) {
                    Err(api::CaliptraApiError::UnableToLockMailbox) => {
                        for _ in 0..SUBSYSTEM_MBOX_LOCK_STEPS_PER_ATTEMPT {
                            self.step();
                        }
                    }
                    other => return other.map_err(ModelError::from),
                }
            }
            Err(ModelError::UnableToLockMailbox)
        } else {
            let mut response = R::Resp::new_zeroed();
            self.mailbox_exec_req(req, response.as_mut_bytes())
                .map_err(ModelError::from)
        }
    }

    /// Executes `cmd` with request data `buf`. Returns `Ok(Some(_))` if
    /// the uC responded with data, `Ok(None)` if the uC indicated success
    /// without data, Err(ModelError::MailboxCmdFailed) if the microcontroller
    /// responded with an error, or other model errors if there was a problem
    /// communicating with the mailbox.
    fn mailbox_execute(
        &mut self,
        cmd: u32,
        buf: &[u8],
    ) -> std::result::Result<Option<Vec<u8>>, ModelError> {
        self.start_mailbox_execute(cmd, buf)?;
        self.finish_mailbox_execute()
    }

    /// Send a command to the mailbox but don't wait for the response
    fn start_mailbox_execute(
        &mut self,
        cmd: u32,
        buf: &[u8],
    ) -> std::result::Result<(), ModelError> {
        // In the FPGA subsystem profile the MCU ROM performs post-runtime
        // mailbox activity that briefly races host commands. Retry the lock,
        // stepping the model so the MCU can release it.
        if self.subsystem_mode() {
            struct ModelLock<'a, M: HwModel + ?Sized>(&'a mut M);
            impl<M: HwModel + ?Sized> MailboxLockOps for ModelLock<'_, M> {
                fn try_acquire_lock(&mut self) -> bool {
                    !self.0.soc_mbox().lock().read().lock()
                }
                fn step(&mut self) {
                    self.0.step();
                }
            }
            let acquired = retry_acquire_mailbox_lock(
                &mut ModelLock(&mut *self),
                SUBSYSTEM_MBOX_LOCK_MAX_ATTEMPTS,
                SUBSYSTEM_MBOX_LOCK_STEPS_PER_ATTEMPT,
            );
            if !acquired {
                return Err(ModelError::UnableToLockMailbox);
            }
        } else if self.soc_mbox().lock().read().lock() {
            return Err(ModelError::UnableToLockMailbox);
        }

        // Mailbox lock value should read 1 now
        // If not, the reads are likely being blocked by the AXI_USER check or some other issue
        if !(self.soc_mbox().lock().read().lock()) {
            return Err(ModelError::UnableToReadMailbox);
        }

        writeln!(
            self.output().logger(),
            "<<< Executing mbox cmd 0x{cmd:08x} ({} bytes) from SoC",
            buf.len(),
        )
        .unwrap();

        // Check if we need to use subsystem staging area for large payloads
        let mailbox_size_limit = if self.subsystem_mode() {
            api::mailbox::SUBSYSTEM_MAILBOX_SIZE_LIMIT
        } else {
            api::mailbox::PASSIVE_MAILBOX_SIZE_LIMIT
        };

        if self.subsystem_mode() && buf.len() > api::mailbox::SUBSYSTEM_MAILBOX_SIZE_LIMIT {
            // Write payload to staging area
            let staging_addr = self.write_payload_to_ss_staging_area(buf, 0)?;

            // Create external mailbox command
            let external_cmd = api::mailbox::ExternalMailboxCmdReq {
                hdr: api::mailbox::MailboxReqHeader::default(),
                command_id: cmd,
                command_size: buf.len() as u32,
                axi_address_start_low: staging_addr as u32,
                axi_address_start_high: (staging_addr >> 32) as u32,
            };
            let mut cmd = MailboxReq::ExternalMailboxCmd(external_cmd);
            cmd.populate_chksum().unwrap();

            self.soc_mbox()
                .cmd()
                .write(|_| api::mailbox::CommandId::EXTERNAL_MAILBOX_CMD.0);
            mbox_write_fifo_with_limit(
                &self.soc_mbox(),
                cmd.as_bytes().unwrap(),
                mailbox_size_limit,
            )
            .map_err(ModelError::from)?;
        } else {
            self.soc_mbox().cmd().write(|_| cmd);
            mbox_write_fifo_with_limit(&self.soc_mbox(), buf, mailbox_size_limit)
                .map_err(ModelError::from)?;
        }

        // Ask the microcontroller to execute this command
        self.soc_mbox().execute().write(|w| w.execute(true));

        Ok(())
    }

    /// Wait for the response to a previous call to `start_mailbox_execute()`.
    fn finish_mailbox_execute(&mut self) -> std::result::Result<Option<Vec<u8>>, ModelError> {
        // Wait for the microcontroller to finish executing
        let mut timeout_cycles = 40000000; // 100ms @400MHz
        while self.soc_mbox().status().read().status().cmd_busy() {
            self.step();
            timeout_cycles -= 1;
            if timeout_cycles == 0 {
                return Err(ModelError::MailboxTimeout);
            }
        }
        let status = self.soc_mbox().status().read().status();
        if status.cmd_failure() {
            writeln!(self.output().logger(), ">>> mbox cmd response: failed").unwrap();
            self.soc_mbox().execute().write(|w| w.execute(false));
            let soc_ifc = self.soc_ifc();
            return Err(ModelError::MailboxCmdFailed(
                if soc_ifc.cptra_fw_error_fatal().read() != 0 {
                    soc_ifc.cptra_fw_error_fatal().read()
                } else {
                    soc_ifc.cptra_fw_error_non_fatal().read()
                },
            ));
        }
        if status.cmd_complete() {
            writeln!(self.output().logger(), ">>> mbox cmd response: success").unwrap();
            self.soc_mbox().execute().write(|w| w.execute(false));
            return Ok(None);
        }
        if !status.data_ready() {
            return Err(ModelError::UnknownCommandStatus(status as u32));
        }

        let dlen = self.soc_mbox().dlen().read();
        writeln!(
            self.output().logger(),
            ">>> mbox cmd response data ({dlen} bytes)"
        )
        .unwrap();
        let result = mbox_read_fifo(self.soc_mbox());

        self.soc_mbox().execute().write(|w| w.execute(false));

        if cfg!(not(any(
            feature = "fpga_realtime",
            feature = "fpga_subsystem"
        ))) {
            // Don't check for mbox_idle() unless the hw-model supports
            // fine-grained timing control; the firmware may proceed to lock the
            // mailbox shortly after the mailbox transcation finishes.

            // mbox_fsm_ps isn't updated immediately after execute is cleared (!?),
            // so step an extra clock cycle to wait for fm_ps to update
            self.step();
            assert!(self.soc_mbox().status().read().mbox_fsm_ps().mbox_idle());
        }
        Ok(Some(result))
    }

    /// Get the physical address of the staging area in external MCU SRAM
    fn staging_physical_address(&mut self) -> Result<u64, ModelError> {
        Err(ModelError::SubsystemSramError)
    }

    /// Upload payload to external MCU SRAM
    fn write_payload_to_ss_staging_area(
        &mut self,
        _payload: &[u8],
        _offset: usize,
    ) -> Result<u64, ModelError> {
        Err(ModelError::SubsystemSramError)
    }

    /// Read payload from external MCU SRAM staging area
    fn read_payload_from_ss_staging_area(
        &mut self,
        _length: usize,
        _offset: usize,
    ) -> Result<Vec<u8>, ModelError> {
        Err(ModelError::SubsystemSramError)
    }

    /// Upload firmware to the mailbox.
    fn upload_firmware(&mut self, firmware: &[u8]) -> Result<(), ModelError> {
        self.upload_firmware_to_mbox(firmware)
    }

    fn upload_firmware_to_mbox(&mut self, firmware: &[u8]) -> Result<(), ModelError> {
        let response =
            self.mailbox_execute(api::mailbox::CommandId::FIRMWARE_LOAD.into(), firmware)?;
        if response.is_some() {
            return Err(ModelError::UploadFirmwareUnexpectedResponse);
        }
        Ok(())
    }

    /// HW-model function to place the image in rri
    fn put_firmware_in_rri(
        &mut self,
        firmware: &[u8],
        soc_manifest: Option<&[u8]>,
        mcu_firmware: Option<&[u8]>,
    ) -> Result<(), ModelError>;

    fn enable_external_i3c_upload_firmware_rri(&mut self) -> Result<(), ModelError> {
        unimplemented!(
            "Firmware upload from an external I3C host is only supported with the FPGA setup."
        )
    }

    /// Upload fw image to RRI.
    fn upload_firmware_rri(
        &mut self,
        firmware: &[u8],
        soc_manifest: Option<&[u8]>,
        mcu_firmware: Option<&[u8]>,
    ) -> Result<(), ModelError> {
        self.put_firmware_in_rri(firmware, soc_manifest, mcu_firmware)?;
        let response =
            self.mailbox_execute(api::mailbox::CommandId::RI_DOWNLOAD_FIRMWARE.into(), &[])?;
        if response.is_some() {
            return Err(ModelError::UploadFirmwareUnexpectedResponse);
        }
        Ok(())
    }

    /// Upload encrypted fw image to RRI using RI_DOWNLOAD_ENCRYPTED_FIRMWARE command.
    /// This sets BootMode::EncryptedFirmware and skips MCU activation in the recovery flow.
    fn upload_firmware_rri_encrypted(
        &mut self,
        firmware: &[u8],
        soc_manifest: Option<&[u8]>,
        mcu_firmware: Option<&[u8]>,
    ) -> Result<(), ModelError> {
        self.put_firmware_in_rri(firmware, soc_manifest, mcu_firmware)?;
        let response = self.mailbox_execute(
            api::mailbox::CommandId::RI_DOWNLOAD_ENCRYPTED_FIRMWARE.into(),
            &[],
        )?;
        if response.is_some() {
            return Err(ModelError::UploadFirmwareUnexpectedResponse);
        }
        Ok(())
    }

    /// Simulate the MCU ROM decrypting the encrypted MCU firmware after the
    /// RRI download. On real hardware (FPGA), the MCU ROM performs this
    /// autonomously, so the FPGA model overrides this with a no-op.
    ///
    /// The default (sw-emulator) implementation uses [`MCU_TEST_AES_KEY`] and
    /// [`MCU_TEST_IV`] and performs the mailbox sequence that the MCU ROM would
    /// execute:
    ///   1. Query the firmware size and SHA-384 digest via GET_MCU_FW_SIZE
    ///   2. Import the AES key via CM_IMPORT
    ///   3. Write the ciphertext to the subsystem staging area
    ///   4. Issue CM_AES_GCM_DECRYPT_DMA to decrypt in place
    ///   5. Verify the GCM authentication tag
    ///
    /// `encrypted_mcu_fw` must be formatted as `ciphertext || 16-byte GCM tag`.
    fn decrypt_encrypted_mcu_firmware(
        &mut self,
        encrypted_mcu_fw: &[u8],
    ) -> Result<(), ModelError> {
        use api::mailbox::{
            ActivateFirmwareFlags, ActivateFirmwareReq, CmAesGcmDecryptDmaReq,
            CmAesGcmDecryptDmaResp, CmImportReq, CmImportResp, CmKeyUsage, CommandId,
            GetMcuFwSizeResp, MailboxReqHeader, MailboxRespHeader,
            CM_AES_GCM_DECRYPT_DMA_MAX_AAD_SIZE,
        };
        use zerocopy::transmute;

        assert!(
            encrypted_mcu_fw.len() > 16,
            "encrypted MCU firmware must be at least 17 bytes (ciphertext + 16-byte tag)"
        );

        // Step 1: Query the MCU firmware size via GET_MCU_FW_SIZE (as the
        // real MCU ROM would do to learn the ciphertext length).
        let mut get_size_cmd = MailboxReq::GetMcuFwSize(MailboxReqHeader { chksum: 0 });
        get_size_cmd.populate_chksum().unwrap();

        let resp = self
            .mailbox_execute(
                u32::from(CommandId::GET_MCU_FW_SIZE),
                get_size_cmd.as_bytes().unwrap(),
            )?
            .ok_or(ModelError::MailboxNoResponseData)?;

        let size_resp = GetMcuFwSizeResp::ref_from_bytes(resp.as_slice())
            .map_err(|_| ModelError::MailboxNoResponseData)?;

        let (ciphertext, tag_bytes) = encrypted_mcu_fw.split_at(encrypted_mcu_fw.len() - 16);

        // GET_MCU_FW_SIZE now returns the ciphertext length (excluding the
        // 16-byte GCM tag) and a SHA-384 computed over that ciphertext only,
        // matching what CM_AES_GCM_DECRYPT_DMA will verify.
        assert_eq!(
            size_resp.size as usize,
            ciphertext.len(),
            "GET_MCU_FW_SIZE returned unexpected size"
        );
        // Use the SHA-384 digest returned by Caliptra RT instead of
        // recomputing it (mirrors what the real MCU ROM does).
        let encrypted_sha384 = size_resp.sha384;
        let tag: [u8; 16] = tag_bytes.try_into().unwrap();

        // Step 2: Import the test AES key to get a CMK
        let mut input = [0u8; 64];
        input[..32].copy_from_slice(&MCU_TEST_AES_KEY);

        let mut cm_import_cmd = MailboxReq::CmImport(CmImportReq {
            hdr: MailboxReqHeader { chksum: 0 },
            key_usage: CmKeyUsage::Aes.into(),
            input_size: 32,
            input,
        });
        cm_import_cmd.populate_chksum().unwrap();

        let resp = self
            .mailbox_execute(
                u32::from(CommandId::CM_IMPORT),
                cm_import_cmd.as_bytes().unwrap(),
            )?
            .ok_or(ModelError::MailboxNoResponseData)?;

        let cm_import_resp = CmImportResp::ref_from_bytes(resp.as_slice())
            .map_err(|_| ModelError::MailboxNoResponseData)?;
        if cm_import_resp.hdr.fips_status != MailboxRespHeader::FIPS_STATUS_APPROVED {
            return Err(ModelError::MailboxRespInvalidFipsStatus(
                cm_import_resp.hdr.fips_status,
            ));
        }
        let cmk = cm_import_resp.cmk.clone();

        // Step 3: Write ciphertext to staging area and get the AXI address
        let mcu_sram_addr = self.write_payload_to_ss_staging_area(ciphertext, 0)?;

        // Step 4: Build and send CM_AES_GCM_DECRYPT_DMA request
        let decrypt_req = CmAesGcmDecryptDmaReq {
            hdr: MailboxReqHeader { chksum: 0 },
            cmk,
            iv: transmute!(MCU_TEST_IV),
            tag: transmute!(tag),
            encrypted_data_sha384: encrypted_sha384,
            axi_addr_lo: mcu_sram_addr as u32,
            axi_addr_hi: (mcu_sram_addr >> 32) as u32,
            length: ciphertext.len() as u32,
            aad_length: 0,
            aad: [0u8; CM_AES_GCM_DECRYPT_DMA_MAX_AAD_SIZE],
        };

        let mut decrypt_cmd = MailboxReq::CmAesGcmDecryptDma(decrypt_req);
        decrypt_cmd.populate_chksum().unwrap();

        let resp = self
            .mailbox_execute(
                u32::from(CommandId::CM_AES_GCM_DECRYPT_DMA),
                decrypt_cmd.as_bytes().unwrap(),
            )?
            .ok_or(ModelError::MailboxNoResponseData)?;

        let decrypt_resp = CmAesGcmDecryptDmaResp::ref_from_bytes(resp.as_slice())
            .map_err(|_| ModelError::MailboxNoResponseData)?;
        if decrypt_resp.tag_verified != 1 {
            return Err(ModelError::MailboxCmdFailed(0));
        }

        // Step 5: Publish FW_EXEC_CTRL[MCU] via ACTIVATE_FIRMWARE +
        // INITIAL_ACTIVATE so MCI will release MCU from BOOT_RST_MCU on the
        // next warm reset. This mirrors what the real MCU ROM does at the
        // tail of the encrypted-boot flow before it triggers warm reset.
        let mut activate_cmd = MailboxReq::ActivateFirmware(ActivateFirmwareReq {
            hdr: MailboxReqHeader { chksum: 0 },
            fw_id_count: 1,
            mcu_fw_image_size: ciphertext.len() as u32,
            fw_ids: {
                let mut arr = [0u32; ActivateFirmwareReq::MAX_FW_ID_COUNT];
                arr[0] = ActivateFirmwareReq::MCU_IMAGE_ID;
                arr
            },
            flags: ActivateFirmwareFlags::INITIAL_ACTIVATE.bits(),
        });
        activate_cmd.populate_chksum().unwrap();
        self.mailbox_execute(
            u32::from(CommandId::ACTIVATE_FIRMWARE),
            activate_cmd.as_bytes().unwrap(),
        )?
        .ok_or(ModelError::MailboxNoResponseData)?;

        Ok(())
    }

    fn events_from_caliptra(&mut self) -> Vec<Event>;

    fn events_to_caliptra(&mut self) -> mpsc::Sender<Event>;

    fn wait_for_mailbox_receive(&mut self) -> Result<MailboxRecvTxn<'_, Self>, ModelError>
    where
        Self: Sized,
    {
        loop {
            if let Some(txn) = self.try_mailbox_receive()? {
                let req = txn.req;
                return Ok(MailboxRecvTxn { model: self, req });
            }
        }
    }

    fn try_mailbox_receive(&mut self) -> Result<Option<MailboxRecvTxn<'_, Self>>, ModelError>
    where
        Self: Sized,
    {
        if !self
            .soc_mbox()
            .status()
            .read()
            .mbox_fsm_ps()
            .mbox_execute_soc()
        {
            self.step();
            return Ok(None);
        }
        let cmd = self.soc_mbox().cmd().read();
        let data = mbox_read_fifo(self.soc_mbox());
        Ok(Some(MailboxRecvTxn {
            model: self,
            req: MailboxRequest { cmd, data },
        }))
    }

    fn write_stash_measurement_bank(
        &mut self,
        idx: usize,
        measurement: &[u8],
    ) -> Result<(), ModelError> {
        for (i, chunk) in measurement.chunks_exact(4).enumerate() {
            let bytes = chunk
                .try_into()
                .map_err(|_| ModelError::StashMeasurementFailed)?;
            self.soc_ifc()
                .stash_bank_slot_data()
                .at(idx * DWORDS_PER_SLOT + i)
                .write(|_| u32::from_le_bytes(bytes))
        }
        self.soc_ifc()
            .stash_bank_soc_lock()
            .write(|x| x.lock(1 << idx));
        Ok(())
    }

    fn assert_end_of_stash(&mut self) {
        self.soc_ifc()
            .stash_end_stash()
            .write(|x| x.end_stash(true));
    }

    /// Upload measurement to the mailbox.
    fn upload_measurement(&mut self, measurement: &[u8]) -> Result<(), ModelError> {
        let response = self.mailbox_execute(
            api::mailbox::CommandId::STASH_MEASUREMENT.into(),
            measurement,
        )?;

        // We expect a response
        let response = response.ok_or(ModelError::UploadMeasurementResponseError)?;

        // Get response as a response header struct
        let response = api::mailbox::StashMeasurementResp::ref_from_bytes(response.as_slice())
            .map_err(|_| ModelError::UploadMeasurementResponseError)?;

        // Verify checksum and FIPS status
        if !api::verify_checksum(
            response.hdr.chksum,
            0x0,
            &response.as_bytes()[core::mem::size_of_val(&response.hdr.chksum)..],
        ) {
            return Err(ModelError::UploadMeasurementResponseError);
        }

        if response.hdr.fips_status != api::mailbox::MailboxRespHeader::FIPS_STATUS_APPROVED {
            return Err(ModelError::UploadMeasurementResponseError);
        }

        Ok(())
    }

    /// Get the fuse settings
    fn fuses(&self) -> &Fuses;
    /// Set the fuse settings. A cold boot will need to be done to take affect.
    fn set_fuses(&mut self, fuses: Fuses);

    /// Get OCP LOCK Info
    fn ocp_lock_state(&mut self) -> Option<OcpLockState> {
        None
    }

    /// Get MCI BusMmio
    fn mci(&mut self) -> caliptra_registers::mci::RegisterBlock<Self::TMmio<'_>> {
        panic!("mci unimplemented");
    }
}

#[cfg(test)]
mod tests {
    use crate::{mmio::Rv32GenMmio, BootParams, DefaultHwModel, HwModel, InitParams, ModelError};
    use caliptra_api::calc_checksum;
    use caliptra_api::mailbox::{self, CommandId, MailboxReqHeader, MailboxRespHeader};
    use caliptra_api::soc_mgr::SocManager;
    use caliptra_builder::firmware;
    use caliptra_emu_bus::Bus;
    use caliptra_emu_types::RvSize;
    use caliptra_registers::{
        mbox::enums::{MboxFsmE, MboxStatusE},
        soc_ifc,
    };
    use caliptra_test_harness_types::mailbox_responder::{
        FIXED_RESPONSE_LEN, FIXED_RESPONSE_WORDS, MBOX_CMD_ECHO, MBOX_CMD_EMPTY_RESPONSE,
        MBOX_CMD_FAIL, MBOX_CMD_FIXED_RESPONSE, MBOX_CMD_GET_RESPONSE, MBOX_CMD_NODATA,
        MBOX_CMD_SET_RESPONSE,
    };
    use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

    use crate as caliptra_hw_model;

    const MBOX_ADDR_BASE: u32 = 0x3002_0000;
    const MBOX_ADDR_LOCK: u32 = MBOX_ADDR_BASE;
    const MBOX_ADDR_CMD: u32 = MBOX_ADDR_BASE + 0x0000_0008;

    /// An arbitrary value that the tests write to `MBOX_CMD` and read back.
    const TEST_MBOX_CMD: u32 = 4242;

    /// The AXI user the tests configure as valid for the mailbox.
    const VALID_AXI_USER: u32 = 0x1;

    /// An AXI user that is not configured as valid for the mailbox.
    #[cfg(feature = "verilator")]
    const INVALID_AXI_USER: u32 = 0x2;

    /// A FIPS status that no command reports.
    const INVALID_FIPS_STATUS: u32 = 0x2001;

    /// The response data of `MBOX_CMD_FIXED_RESPONSE`.
    fn fixed_response() -> Vec<u8> {
        FIXED_RESPONSE_WORDS
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .take(FIXED_RESPONSE_LEN as usize)
            .collect()
    }

    /// Request of `MBOX_CMD_GET_RESPONSE`. The responder answers it with the
    /// response that was set with `MBOX_CMD_SET_RESPONSE`.
    #[repr(C)]
    #[derive(IntoBytes, FromBytes, Default, Immutable, KnownLayout)]
    struct TestReq {
        hdr: MailboxReqHeader,
        data: [u8; 4],
    }
    impl mailbox::Request for TestReq {
        const ID: CommandId = CommandId(MBOX_CMD_GET_RESPONSE);
        type Resp = TestResp;
    }

    #[repr(C)]
    #[derive(IntoBytes, Immutable, KnownLayout, Debug, FromBytes, PartialEq, Eq)]
    struct TestResp {
        hdr: MailboxRespHeader,
        data: [u8; 4],
    }
    impl mailbox::Response for TestResp {}

    /// Request of `MBOX_CMD_NODATA`: the responder completes it without
    /// response data, which is an error for a request that expects a `TestResp`.
    #[repr(C)]
    #[derive(IntoBytes, FromBytes, Immutable, KnownLayout, Default)]
    struct TestReqNoData {
        hdr: MailboxReqHeader,
        data: [u8; 4],
    }
    impl mailbox::Request for TestReqNoData {
        const ID: CommandId = CommandId(MBOX_CMD_NODATA);
        type Resp = TestResp;
    }

    /// A `TestResp` as the bytes to store with `MBOX_CMD_SET_RESPONSE`: a
    /// response header with `fips_status` and a valid checksum, followed by
    /// `data`.
    fn canned_response(fips_status: u32, data: &[u8; 4]) -> Vec<u8> {
        let mut resp = MailboxRespHeader {
            chksum: 0,
            fips_status,
        }
        .as_bytes()
        .to_vec();
        resp.extend_from_slice(data);
        mailbox::populate_checksum(&mut resp);
        resp
    }

    /// The line the responder prints on the UART for a `MBOX_CMD_GET_RESPONSE`
    /// request carrying `data`: the bytes of the request in hex.
    fn get_response_uart_line(data: &[u8; 4]) -> String {
        let mut req = TestReq {
            data: *data,
            ..Default::default()
        };
        req.hdr.chksum = calc_checksum(MBOX_CMD_GET_RESPONSE, data);
        let hex: String = req
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        format!("|{hex}|")
    }

    fn gen_image_hi() -> Vec<u8> {
        let rv32_gen = Rv32GenMmio::new();
        let soc_ifc =
            unsafe { soc_ifc::RegisterBlock::new_with_mmio(0x3003_0000 as *mut u32, &rv32_gen) };
        soc_ifc
            .cptra_generic_output_wires()
            .at(0)
            .write(|_| b'h'.into());
        soc_ifc
            .cptra_generic_output_wires()
            .at(0)
            .write(|_| b'i'.into());
        soc_ifc
            .cptra_generic_output_wires()
            .at(0)
            .write(|_| 0x100 | u32::from(b'i'));
        soc_ifc.cptra_generic_output_wires().at(0).write(|_| 0xff);
        rv32_gen.into_inner().empty_loop().build()
    }

    #[test]
    fn test_retry_acquire_mailbox_lock() {
        use crate::{retry_acquire_mailbox_lock, MailboxLockOps};

        // Fake lock held by another agent until `free_after_steps` steps elapse.
        struct FakeLock {
            free_after_steps: u32,
            steps: u32,
        }
        impl MailboxLockOps for FakeLock {
            fn try_acquire_lock(&mut self) -> bool {
                self.steps >= self.free_after_steps
            }
            fn step(&mut self) {
                self.steps += 1;
            }
        }

        // Free immediately: acquired without stepping.
        let mut lock = FakeLock {
            free_after_steps: 0,
            steps: 0,
        };
        assert!(retry_acquire_mailbox_lock(&mut lock, 100, 1000));
        assert_eq!(lock.steps, 0);

        // Released within the retry budget.
        let mut lock = FakeLock {
            free_after_steps: 2500,
            steps: 0,
        };
        assert!(retry_acquire_mailbox_lock(&mut lock, 100, 1000));

        // Never released: fails after exhausting all attempts.
        let mut lock = FakeLock {
            free_after_steps: u32::MAX,
            steps: 0,
        };
        assert!(!retry_acquire_mailbox_lock(&mut lock, 5, 10));
        assert_eq!(lock.steps, 50);
    }

    #[test]
    fn test_run_step_until_or_timeout() {
        use crate::run_step_until_or_timeout;

        // Condition met before the budget: returns true, stops stepping early.
        let mut steps = 0u32;
        assert!(run_step_until_or_timeout(
            &mut steps,
            100,
            |s| *s >= 5,
            |s| *s += 1,
        ));
        assert_eq!(steps, 5);

        // Condition already true: returns true without stepping.
        let mut steps = 10u32;
        assert!(run_step_until_or_timeout(
            &mut steps,
            100,
            |s| *s >= 5,
            |s| *s += 1,
        ));
        assert_eq!(steps, 10);

        // Condition never met: returns false after exactly max_wait_cycles steps.
        let mut steps = 0u32;
        assert!(!run_step_until_or_timeout(
            &mut steps,
            7,
            |_| false,
            |s| *s += 1,
        ));
        assert_eq!(steps, 7);
    }

    #[test]
    fn test_axi() {
        let mut model = caliptra_hw_model::new_unbooted(InitParams {
            rom: &gen_image_hi(),
            ..Default::default()
        })
        .unwrap();

        model.soc_ifc().cptra_fuse_wr_done().write(|w| w.done(true));
        model.soc_ifc().cptra_bootfsm_go().write(|w| w.go(true));

        // Set up the AXI_USER as valid for the mailbox (using index 0)
        model
            .soc_ifc()
            .cptra_mbox_valid_axi_user()
            .at(0)
            .write(|_| VALID_AXI_USER);
        model
            .soc_ifc()
            .cptra_mbox_axi_user_lock()
            .at(0)
            .write(|w| w.lock(true));

        assert_eq!(
            model.apb_bus().read(RvSize::Word, MBOX_ADDR_LOCK).unwrap(),
            0
        );

        assert_eq!(
            model.apb_bus().read(RvSize::Word, MBOX_ADDR_LOCK).unwrap(),
            1
        );

        model
            .apb_bus()
            .write(RvSize::Word, MBOX_ADDR_CMD, TEST_MBOX_CMD)
            .unwrap();
        assert_eq!(
            model.apb_bus().read(RvSize::Word, MBOX_ADDR_CMD).unwrap(),
            TEST_MBOX_CMD
        );
    }

    #[test]
    fn test_mbox() {
        // Same as test_axi, but uses higher-level register interface
        let mut model = caliptra_hw_model::new_unbooted(InitParams {
            rom: &gen_image_hi(),
            ..Default::default()
        })
        .unwrap();

        model.soc_ifc().cptra_fuse_wr_done().write(|w| w.done(true));
        model.soc_ifc().cptra_bootfsm_go().write(|w| w.go(true));

        // Set up the AXI_USER as valid for the mailbox (using index 0)
        model
            .soc_ifc()
            .cptra_mbox_valid_axi_user()
            .at(0)
            .write(|_| VALID_AXI_USER);
        model
            .soc_ifc()
            .cptra_mbox_axi_user_lock()
            .at(0)
            .write(|w| w.lock(true));

        assert!(!model.soc_mbox().lock().read().lock());
        assert!(model.soc_mbox().lock().read().lock());

        model.soc_mbox().cmd().write(|_| TEST_MBOX_CMD);
        assert_eq!(model.soc_mbox().cmd().read(), TEST_MBOX_CMD);
    }

    #[test]
    /// Violate the mailbox protocol by having the sender trying to write to mailbox in execute state.
    fn test_mbox_negative() {
        let mut model = caliptra_hw_model::new_unbooted(InitParams {
            rom: &gen_image_hi(),
            ..Default::default()
        })
        .unwrap();

        model.soc_ifc().cptra_fuse_wr_done().write(|w| w.done(true));
        model.soc_ifc().cptra_bootfsm_go().write(|w| w.go(true));

        // Set up the AXI_USER as valid for the mailbox (using index 0)
        model
            .soc_ifc()
            .cptra_mbox_valid_axi_user()
            .at(0)
            .write(|_| VALID_AXI_USER);
        model
            .soc_ifc()
            .cptra_mbox_axi_user_lock()
            .at(0)
            .write(|w| w.lock(true));

        assert!(!model.soc_mbox().lock().read().lock());
        assert!(model.soc_mbox().lock().read().lock());

        model.soc_mbox().cmd().write(|_| TEST_MBOX_CMD);
        assert_eq!(model.soc_mbox().cmd().read(), TEST_MBOX_CMD);

        model.soc_mbox().execute().write(|w| w.execute(true));
        model.soc_mbox().dlen().write(|_| [1, 2, 3].len() as u32);
        assert_eq!([1, 2, 3].len() as u32, model.soc_mbox().dlen().read());
        let _ = caliptra_hw_model::mbox_write_fifo(&model.soc_mbox(), &[1, 2, 3]);
        let buf = caliptra_hw_model::mbox_read_fifo(model.soc_mbox());
        assert_eq!(buf, &[0, 0, 0]);
    }

    #[test]
    // Currently only possible on verilator
    // SW emulator does not support axi_user
    // For FPGA, test case needs to be reworked to capture SIGBUS from linux environment
    #[cfg(feature = "verilator")]
    fn test_mbox_axi_user() {
        let mut model = caliptra_hw_model::new_unbooted(InitParams {
            rom: &gen_image_hi(),
            ..Default::default()
        })
        .unwrap();

        model.soc_ifc().cptra_fuse_wr_done().write(|w| w.done(true));
        model.soc_ifc().cptra_bootfsm_go().write(|w| w.go(true));

        // Set up the AXI_USER as valid for the mailbox (using index 0)
        model
            .soc_ifc()
            .cptra_mbox_valid_axi_user()
            .at(0)
            .write(|_| VALID_AXI_USER);
        model
            .soc_ifc()
            .cptra_mbox_axi_user_lock()
            .at(0)
            .write(|w| w.lock(true));

        // Set the AXI_USER to something invalid
        model.set_axi_user(INVALID_AXI_USER);

        assert!(!model.soc_mbox().lock().read().lock());
        // Should continue to read 0 because the reads are being blocked by valid AXI_USER
        assert!(!model.soc_mbox().lock().read().lock());

        // Set the AXI_USER back to valid
        model.set_axi_user(VALID_AXI_USER);

        // Should read 0 the first time still for lock available
        assert!(!model.soc_mbox().lock().read().lock());
        // Should read 1 now for lock taken
        assert!(model.soc_mbox().lock().read().lock());

        model.soc_mbox().cmd().write(|_| TEST_MBOX_CMD);
        assert_eq!(model.soc_mbox().cmd().read(), TEST_MBOX_CMD);
    }

    #[test]
    fn test_execution() {
        let mut model = caliptra_hw_model::new(
            InitParams {
                rom: &gen_image_hi(),
                ..Default::default()
            },
            BootParams::default(),
        )
        .unwrap();
        model.step_until_output("hii").unwrap();
    }

    #[test]
    fn test_output_failure() {
        let mut model = caliptra_hw_model::new(
            InitParams {
                rom: &gen_image_hi(),
                ..Default::default()
            },
            BootParams::default(),
        )
        .unwrap();

        if cfg!(any(feature = "fpga_realtime", feature = "fpga_subsystem")) {
            // The fpga_realtime model can't pause execution precisely, so just assert the
            // entire output of the program.
            assert_eq!(
                model.step_until_output("haa").err().unwrap().to_string(),
                "expected output \"haa\", was \"hii\""
            );
        } else {
            assert_eq!(
                model.step_until_output("ha").err().unwrap().to_string(),
                "expected output \"ha\", was \"hi\""
            );
        }
    }

    #[test]
    pub fn test_mailbox_execute() {
        let message: [u8; 10] = [0x90, 0x5e, 0x1f, 0xad, 0x8b, 0x60, 0xb0, 0xbf, 0x1c, 0x7e];

        let rom =
            caliptra_builder::build_firmware_rom(&firmware::hw_model_tests::MAILBOX_RESPONDER)
                .unwrap();

        let mut model = caliptra_hw_model::new(
            InitParams {
                rom: &rom,
                ..Default::default()
            },
            BootParams::default(),
        )
        .unwrap();

        // Send command that echoes the command and input message
        assert_eq!(
            model.mailbox_execute(MBOX_CMD_ECHO, &message),
            Ok(Some(
                [MBOX_CMD_ECHO.to_le_bytes().as_slice(), &message].concat()
            )),
        );

        // Send command that echoes the command and input message
        assert_eq!(
            model.mailbox_execute(MBOX_CMD_ECHO, &message[..8]),
            Ok(Some(
                [MBOX_CMD_ECHO.to_le_bytes().as_slice(), &message[..8]].concat()
            )),
        );

        // Send command that returns 7 bytes of output
        assert_eq!(
            model.mailbox_execute(MBOX_CMD_FIXED_RESPONSE, &[]),
            Ok(Some(fixed_response()))
        );

        // Send command that returns 7 bytes of output, and doesn't consume input
        assert_eq!(
            model.mailbox_execute(MBOX_CMD_FIXED_RESPONSE, &[42]),
            Ok(Some(fixed_response())),
        );

        // Send command that returns 0 bytes of output
        assert_eq!(
            model.mailbox_execute(MBOX_CMD_EMPTY_RESPONSE, &[]),
            Ok(Some(vec![]))
        );

        // Send command that returns success with no output
        assert_eq!(model.mailbox_execute(MBOX_CMD_NODATA, &[]), Ok(None));

        // Send command that returns failure
        assert_eq!(
            model.mailbox_execute(MBOX_CMD_FAIL, &message),
            Err(ModelError::MailboxCmdFailed(0))
        );
    }

    #[test]
    /// Test SocManager maiLbox API.
    fn test_negative_soc_mgr_mbox_users() {
        let mut model = caliptra_hw_model::new_unbooted(InitParams {
            rom: &gen_image_hi(),
            ..Default::default()
        })
        .unwrap();

        model.soc_ifc().cptra_fuse_wr_done().write(|w| w.done(true));
        model.soc_ifc().cptra_bootfsm_go().write(|w| w.go(true));

        // Set up the PAUSER as valid for the mailbox (using index 0)
        model
            .soc_ifc()
            .cptra_mbox_valid_axi_user()
            .at(0)
            .write(|_| VALID_AXI_USER);
        model
            .soc_ifc()
            .cptra_mbox_axi_user_lock()
            .at(0)
            .write(|w| w.lock(true));

        assert_eq!(
            model.setup_mailbox_users(&[VALID_AXI_USER]),
            Err(caliptra_api::CaliptraApiError::UnableToSetPauser)
        );
    }

    #[test]
    #[cfg(not(feature = "fpga_subsystem"))]
    fn test_warm_reset_flow_preserves_valid_axi_users() {
        let mut model = caliptra_hw_model::new(
            InitParams {
                rom: &gen_image_hi(),
                ..Default::default()
            },
            BootParams::default(),
        )
        .unwrap();

        model.warm_reset_flow().unwrap();

        for (i, expected) in BootParams::default().valid_axi_user.iter().enumerate() {
            assert_eq!(
                model.soc_ifc().cptra_mbox_valid_axi_user().at(i).read(),
                *expected
            );
            assert!(model
                .soc_ifc()
                .cptra_mbox_axi_user_lock()
                .at(i)
                .read()
                .lock());
        }
    }

    #[test]
    /// Test SocManager maiLbox API.
    fn test_soc_mgr_mbox_api() {
        use caliptra_api::CaliptraApiError;
        let message: [u8; 10] = [0x90, 0x5e, 0x1f, 0xad, 0x8b, 0x60, 0xb0, 0xbf, 0x1c, 0x7e];

        let rom =
            caliptra_builder::build_firmware_rom(&firmware::hw_model_tests::MAILBOX_RESPONDER)
                .unwrap();

        let mut model = caliptra_hw_model::new(
            InitParams {
                rom: &rom,
                ..Default::default()
            },
            BootParams::default(),
        )
        .unwrap();

        // Send command that echoes the command and input message
        let mut resp_data = [0u8; 128];

        assert_eq!(
            model.mailbox_exec(MBOX_CMD_ECHO, &message, &mut resp_data),
            Ok(Some(
                [MBOX_CMD_ECHO.to_le_bytes().as_slice(), &message]
                    .concat()
                    .as_bytes()
            )),
        );

        // Send command that echoes the command and input message
        let mut resp_data = [0u8; 128];
        assert_eq!(
            model.mailbox_exec(MBOX_CMD_ECHO, &message[..8], resp_data.as_mut_bytes()),
            Ok(Some(
                [MBOX_CMD_ECHO.to_le_bytes().as_slice(), &message[..8]]
                    .concat()
                    .as_bytes()
            )),
        );

        // Send command that returns 7 bytes of output, and doesn't consume input
        // Send command that echoes the command and input message
        let mut resp_data = [0u8; 128];

        assert_eq!(
            model.mailbox_exec(MBOX_CMD_FIXED_RESPONSE, &[42], resp_data.as_mut_bytes()),
            Ok(Some(fixed_response().as_slice())),
        );

        // Send command that returns success with no output
        assert_eq!(
            model.mailbox_exec(MBOX_CMD_NODATA, &[], resp_data.as_mut_bytes()),
            Ok(None)
        );

        // Send command that returns failure
        assert_eq!(
            model.mailbox_exec(MBOX_CMD_FAIL, &message, resp_data.as_mut_bytes()),
            Err(CaliptraApiError::MailboxCmdFailed(0))
        );
    }

    fn new_mailbox_responder_model() -> DefaultHwModel {
        let rom =
            caliptra_builder::build_firmware_rom(&firmware::hw_model_tests::MAILBOX_RESPONDER)
                .unwrap();
        caliptra_hw_model::new(
            InitParams {
                rom: &rom,
                ..Default::default()
            },
            BootParams::default(),
        )
        .unwrap()
    }

    /// Current mailbox FSM state. Steps once first because the model does not
    /// reflect a just-written `execute` in `mbox_fsm_ps` immediately.
    fn mbox_fsm_ps(model: &mut DefaultHwModel) -> MboxFsmE {
        model.step();
        model.soc_mbox().status().read().mbox_fsm_ps()
    }

    /// Clearing `execute` must not hand the lock back before Caliptra has
    /// responded: the FSM is not idle and the lock is still held by us.
    ///
    /// Before the command has been fully written the RTL treats a write to
    /// `execute` as a protocol error and parks the FSM in MBOX_ERROR. The SW
    /// emulator does not model that and just ignores the write, so the
    /// MBOX_ERROR check only applies to the verilated model.
    fn assert_unlock_mailbox_keeps_lock(model: &mut DefaultHwModel) {
        use caliptra_api::CaliptraApiError;
        model.unlock_mailbox();
        assert!(!mbox_fsm_ps(model).mbox_idle());
        if cfg!(feature = "verilator") {
            assert!(mbox_fsm_ps(model).mbox_error());
        }
        assert_eq!(
            model.lock_mailbox(),
            Err(CaliptraApiError::UnableToLockMailbox)
        );
    }

    #[test]
    /// An oversized request must be rejected without leaking the mailbox lock.
    fn test_soc_mgr_mbox_oversized_buf_does_not_leak_lock() {
        use caliptra_api::CaliptraApiError;
        let mut model = new_mailbox_responder_model();
        let mut resp_data = [0u8; 128];

        let oversized = vec![0u8; <DefaultHwModel as SocManager>::MAILBOX_SIZE_LIMIT + 1];
        assert_eq!(
            model.mailbox_exec(MBOX_CMD_ECHO, &oversized, &mut resp_data),
            Err(CaliptraApiError::BufferTooLargeForMailbox)
        );

        // The lock must still be free, so a following command succeeds.
        assert_eq!(
            model.mailbox_exec(MBOX_CMD_NODATA, &[], &mut resp_data),
            Ok(None)
        );
    }

    #[test]
    /// A buffer of exactly the size limit is still accepted.
    fn test_soc_mgr_mbox_buf_at_size_limit_is_accepted() {
        let mut model = new_mailbox_responder_model();
        let mut resp_data = [0u8; 128];

        let max = vec![0u8; <DefaultHwModel as SocManager>::MAILBOX_SIZE_LIMIT];
        assert_eq!(
            model.mailbox_exec(MBOX_CMD_NODATA, &max, &mut resp_data),
            Ok(None)
        );
    }

    /// Minimal state machine modelling
    #[derive(Clone, Copy)]
    enum SocMboxStage {
        /// Lock taken -> `RDY_FOR_CMD`
        Locked,
        /// Command written -> `RDY_FOR_DLEN`
        CmdWritten,
        /// Data length written -> `RDY_FOR_DATA`
        DlenWritten,
    }

    /// The command the SoC writes in order. The responder completes it without response data.
    const SOC_CMD: u32 = MBOX_CMD_NODATA;

    /// The data length in bytes the SoC writes in order: two words.
    const SOC_DLEN: u32 = 8;

    /// A command written out of order. It differs from `SOC_CMD` so that a read-back can tell the two apart.
    const OOO_CMD: u32 = MBOX_CMD_ECHO;

    /// A data length written out of order. It differs from `SOC_DLEN` so that a read-back can tell the two apart.
    const OOO_DLEN: u32 = 16;

    /// A mailbox responder model whose mailbox the SoC has locked and advanced to `stage`.
    fn soc_locked_mailbox_model(stage: SocMboxStage) -> DefaultHwModel {
        let mut model = new_mailbox_responder_model();
        assert!(!model.soc_mbox().lock().read().lock());

        if !matches!(stage, SocMboxStage::Locked) {
            model.soc_mbox().cmd().write(|_| SOC_CMD);
        }
        if matches!(stage, SocMboxStage::DlenWritten) {
            model.soc_mbox().dlen().write(|_| SOC_DLEN);
        }
        model
    }

    /// The most cycles to wait for the mailbox FSM to reach an expected state.
    /// On the SW emulator and on the verilated RTL the first status read after
    /// an access already shows the new state.
    const MBOX_FSM_TIMEOUT_CYCLES: u32 = 1_000;

    /// The most cycles to wait for Caliptra to respond to a mailbox command.
    const MBOX_RESPONSE_TIMEOUT_CYCLES: u32 = 1_000_000;

    /// While the SoC lock owner fills the mailbox the RTL accepts only the access
    /// that advances the protocol. Any other `access` must lead the FSM in `MBOX_ERROR`
    /// and the SoC must not be able to leave that state.
    fn assert_soc_ooo_is_error(stage: SocMboxStage, access: impl FnOnce(&mut DefaultHwModel)) {
        let mut model = soc_locked_mailbox_model(stage);
        access(&mut model);
        model.step_until_or_timeout(
            "the mailbox FSM to enter MBOX_ERROR",
            MBOX_FSM_TIMEOUT_CYCLES,
            |m| m.soc_mbox().status().read().mbox_fsm_ps().mbox_error(),
        );
        assert!(model.soc_mbox().lock().read().lock());

        // Only Caliptra's microcontroller can force an unlock. The SoC can neither
        // release the mailbox nor continue the request. A state that must not change
        //  cannot be waited for, so it is checked right away: the FSM reflects an
        // access on the first read.
        model.soc_mbox().unlock().write(|w| w.unlock(true));
        model.soc_mbox().execute().write(|w| w.execute(false));
        assert!(model.soc_mbox().status().read().mbox_fsm_ps().mbox_error());

        // The RTL also reports the violation to the microcontroller.
        // TODO: the SW emulator does not model CPTRA_HW_ERROR_NON_FATAL.
        if cfg!(feature = "verilator") {
            assert!(model
                .soc_ifc()
                .cptra_hw_error_non_fatal()
                .read()
                .mbox_prot_ooo());
        }
    }

    #[test]
    /// `RDY_FOR_CMD accepts` only a write to `MBOX_CMD`, clearing `execute` here.
    /// The SoC trying to abort a request it just started is a protocol error.
    fn test_soc_mbox_ooo_execute_after_lock() {
        assert_soc_ooo_is_error(SocMboxStage::Locked, |m| {
            m.soc_mbox().execute().write(|w| w.execute(false))
        });
    }

    #[test]
    fn test_soc_mbox_ooo_dlen_after_lock() {
        assert_soc_ooo_is_error(SocMboxStage::Locked, |m| {
            m.soc_mbox().dlen().write(|_| OOO_DLEN)
        });
    }

    #[test]
    fn test_soc_mbox_ooo_dataout_read_after_lock() {
        assert_soc_ooo_is_error(SocMboxStage::Locked, |m| {
            let _ = m.soc_mbox().dataout().read();
        });
    }

    #[test]
    fn test_soc_mbox_ooo_unlock_after_lock() {
        assert_soc_ooo_is_error(SocMboxStage::Locked, |m| {
            m.soc_mbox().unlock().write(|w| w.unlock(true))
        });
    }

    #[test]
    /// RDY_FOR_DLEN accepts only a write to MBOX_DLEN.
    fn test_soc_mbox_ooo_cmd_after_cmd() {
        assert_soc_ooo_is_error(SocMboxStage::CmdWritten, |m| {
            // Returns a success response, doesn't consume input.
            m.soc_mbox().cmd().write(|_| OOO_CMD)
        });
    }

    #[test]
    fn test_soc_mbox_ooo_execute_after_cmd() {
        assert_soc_ooo_is_error(SocMboxStage::CmdWritten, |m| {
            m.soc_mbox().execute().write(|w| w.execute(true))
        });
    }

    #[test]
    /// RDY_FOR_DATA accepts only writes to MBOX_DATAIN and MBOX_EXECUTE.
    fn test_soc_mbox_ooo_cmd_in_data_phase() {
        assert_soc_ooo_is_error(SocMboxStage::DlenWritten, |m| {
            // Returns a success response, doesn't consume input.
            m.soc_mbox().cmd().write(|_| OOO_CMD)
        });
    }

    #[test]
    fn test_soc_mbox_ooo_status_in_data_phase() {
        assert_soc_ooo_is_error(SocMboxStage::DlenWritten, |m| {
            m.soc_mbox()
                .status()
                .write(|w| w.status(|w| w.cmd_complete()))
        });
    }

    #[test]
    fn test_soc_mbox_ooo_dataout_read_in_data_phase() {
        assert_soc_ooo_is_error(SocMboxStage::DlenWritten, |m| {
            let _ = m.soc_mbox().dataout().read();
        });
    }

    #[test]
    /// The RTL stores writes of the SoC lock owner to `MBOX_CMD`, `MBOX_DLEN` and
    /// `MBOX_EXECUTE` whatever the state of the FSM, including `MBOX_ERROR`: their
    /// write enable is `valid_requester`, which does not depend on the FSM state
    /// for a SoC agent (`mbox_csr.rdl`, `mbox.sv`).
    /// Outside `MBOX_EXECUTE_SOC` the SoC is not a valid receiver, so writes to
    /// `MBOX_STATUS` are dropped and reads of `MBOX_DATAOUT` return zero.
    fn test_soc_mbox_ooo_writes_are_stored_in_registers() {
        let mut model = soc_locked_mailbox_model(SocMboxStage::Locked);

        // An out-of-order data length moves the FSM in MBOX_ERROR, but is stored.
        model.soc_mbox().dlen().write(|_| OOO_DLEN);
        model.step_until_or_timeout(
            "the mailbox FSM to enter MBOX_ERROR",
            MBOX_FSM_TIMEOUT_CYCLES,
            |m| m.soc_mbox().status().read().mbox_fsm_ps().mbox_error(),
        );
        assert_eq!(model.soc_mbox().dlen().read(), OOO_DLEN);

        // The registers keep storing writes while the FSM is in MBOX_ERROR
        model.soc_mbox().cmd().write(|_| OOO_CMD);
        assert_eq!(model.soc_mbox().cmd().read(), OOO_CMD);
        model.soc_mbox().execute().write(|w| w.execute(true));
        assert!(model.soc_mbox().execute().read().execute());

        // Except for MBOX_STATUS, and the data cannot be read.
        model
            .soc_mbox()
            .status()
            .write(|w| w.status(|w| w.cmd_failure()));
        assert!(model.soc_mbox().status().read().status().cmd_busy());
        assert_eq!(model.soc_mbox().dataout().read(), 0);
        assert!(model.soc_mbox().status().read().mbox_fsm_ps().mbox_error());
    }

    #[test]
    /// The accesses the RTL accepts do not disturb the protocol. Reads of every
    /// register except `MBOX_DATAOUT`, and clearing `execute` before it was ever
    /// set, which is a no-op.
    fn test_soc_mbox_in_order_accesses_are_not_errors() {
        let mut model = soc_locked_mailbox_model(SocMboxStage::DlenWritten);

        // one correct access chain
        let _ = model.soc_mbox().lock().read();
        let _ = model.soc_mbox().user().read();
        let _ = model.soc_mbox().cmd().read();
        let _ = model.soc_mbox().dlen().read();
        let _ = model.soc_mbox().status().read();
        model.soc_mbox().execute().write(|w| w.execute(false));
        assert!(model
            .soc_mbox()
            .status()
            .read()
            .mbox_fsm_ps()
            .mbox_rdy_for_data());

        // The request is undisturbed and can still be completed.
        model.soc_mbox().datain().write(|_| 1);
        model.soc_mbox().datain().write(|_| 2);
        model.soc_mbox().execute().write(|w| w.execute(true));
        model.step_until_or_timeout("the mailbox response", MBOX_RESPONSE_TIMEOUT_CYCLES, |m| {
            !m.soc_mbox().status().read().status().cmd_busy()
        });
        assert!(model
            .soc_mbox()
            .status()
            .read()
            .mbox_fsm_ps()
            .mbox_execute_soc());
        model.soc_mbox().execute().write(|w| w.execute(false));
        model.step_until_or_timeout(
            "the mailbox FSM to return to idle",
            MBOX_FSM_TIMEOUT_CYCLES,
            |m| m.soc_mbox().status().read().mbox_fsm_ps().mbox_idle(),
        );

        assert!(!model
            .soc_ifc()
            .cptra_hw_error_non_fatal()
            .read()
            .mbox_prot_ooo());
    }

    /// A model whose ROM never services the mailbox, with a request of the SoC
    /// pending for the microcontroller. The mailbox stays in `MBOX_EXECUTE_UC`.
    fn soc_mailbox_model_in_execute_uc() -> DefaultHwModel {
        let mut model = caliptra_hw_model::new(
            InitParams {
                rom: &gen_image_hi(),
                ..Default::default()
            },
            BootParams::default(),
        )
        .unwrap();
        assert!(!model.soc_mbox().lock().read().lock());
        model.soc_mbox().cmd().write(|_| SOC_CMD);
        model.soc_mbox().dlen().write(|_| SOC_DLEN);
        // 0x1111_1111 and 0x2222_222 are arbitrary, non-zero 8 bytes payload.
        model.soc_mbox().datain().write(|_| 0x1111_1111);
        model.soc_mbox().datain().write(|_| 0x2222_2222);
        model.soc_mbox().execute().write(|w| w.execute(true));
        model.step_until_or_timeout(
            "the mailbox FSM to enter MBOX_EXECUTE_UC",
            MBOX_FSM_TIMEOUT_CYCLES,
            |m| m.soc_mbox().status().read().mbox_fsm_ps().mbox_execute_uc(),
        );
        model
    }

    /// Once the request is with the microcontroller the SoC lock owner has to
    /// wait for the response. Any write, and a read of `MBOX_DATAOUT`, is a
    /// protocol error (`arc_MBOX_EXECUTE_UC_MBOX_ERROR` in `mbox.sv`).
    fn assert_soc_access_in_execute_uc_is_error(
        access: impl FnOnce(&mut DefaultHwModel),
    ) -> DefaultHwModel {
        let mut model = soc_mailbox_model_in_execute_uc();
        access(&mut model);
        model.step_until_or_timeout(
            "the mailbox FSM to enter MBOX_ERROR",
            MBOX_FSM_TIMEOUT_CYCLES,
            |m| m.soc_mbox().status().read().mbox_fsm_ps().mbox_error(),
        );
        // The lock is not released and the SoC cannot report a status.
        assert!(model.soc_mbox().lock().read().lock());
        assert!(model.soc_mbox().status().read().status().cmd_busy());
        if cfg!(feature = "verilator") {
            assert!(model
                .soc_ifc()
                .cptra_hw_error_non_fatal()
                .read()
                .mbox_prot_ooo());
        }
        model
    }

    #[test]
    /// A SoC that gives up on a request (e.g. on a timeout) must not clear
    /// `execute`. The lock is not released and the mailbox ends up in `MBOX_ERROR`.
    fn test_soc_mbox_ooo_execute_clear_in_execute_uc() {
        let mut model = assert_soc_access_in_execute_uc_is_error(|m| {
            m.soc_mbox().execute().write(|w| w.execute(false))
        });
        // The register stores the write.
        assert!(!model.soc_mbox().execute().read().execute());
    }

    #[test]
    fn test_soc_mbox_ooo_status_in_execute_uc() {
        let mut model = assert_soc_access_in_execute_uc_is_error(|m| {
            m.soc_mbox()
                .status()
                .write(|w| w.status(|w| w.cmd_complete()))
        });
        assert!(model.soc_mbox().execute().read().execute());
    }

    #[test]
    fn test_soc_mbox_ooo_cmd_in_execute_uc() {
        let mut model =
            assert_soc_access_in_execute_uc_is_error(|m| m.soc_mbox().cmd().write(|_| OOO_CMD));
        assert_eq!(model.soc_mbox().cmd().read(), OOO_CMD);
    }

    #[test]
    fn test_soc_mbox_ooo_dlen_in_execute_uc() {
        let mut model =
            assert_soc_access_in_execute_uc_is_error(|m| m.soc_mbox().dlen().write(|_| OOO_DLEN));
        assert_eq!(model.soc_mbox().dlen().read(), OOO_DLEN);
    }

    #[test]
    fn test_soc_mbox_ooo_datain_in_execute_uc() {
        assert_soc_access_in_execute_uc_is_error(|m| m.soc_mbox().datain().write(|_| 1));
    }

    #[test]
    fn test_soc_mbox_ooo_dataout_read_in_execute_uc() {
        assert_soc_access_in_execute_uc_is_error(|m| {
            // The request data is for the microcontroller, so the SoC reads zero.
            assert_eq!(m.soc_mbox().dataout().read(), 0);
        });
    }

    #[test]
    fn test_soc_mbox_ooo_unlock_in_execute_uc() {
        assert_soc_access_in_execute_uc_is_error(|m| {
            m.soc_mbox().unlock().write(|w| w.unlock(true))
        });
    }

    #[test]
    /// Reads of the other registers are no protocol error in `MBOX_EXECUTE_UC`.
    fn test_soc_mbox_reads_in_execute_uc_are_not_errors() {
        let mut model = soc_mailbox_model_in_execute_uc();
        assert!(model.soc_mbox().lock().read().lock());
        let _ = model.soc_mbox().user().read();
        assert_eq!(model.soc_mbox().cmd().read(), SOC_CMD);
        assert_eq!(model.soc_mbox().dlen().read(), SOC_DLEN);
        assert!(model.soc_mbox().execute().read().execute());
        assert!(model
            .soc_mbox()
            .status()
            .read()
            .mbox_fsm_ps()
            .mbox_execute_uc());
    }

    #[test]
    /// A SoC agent that does not hold the lock is not a valid receiver, so the
    /// RTL drops its write to `MBOX_STATUS` (`swwe = valid_receiver`). It is not a
    /// protocol error of the lock owner either.
    fn test_soc_mbox_status_write_without_lock_is_dropped() {
        let mut model = soc_locked_mailbox_model(SocMboxStage::Locked);
        let owner = model.soc_mbox().user().read();
        let other = if owner == 2 { 3 } else { 2 };

        model.set_axi_user(other);
        model
            .soc_mbox()
            .status()
            .write(|w| w.status(|w| w.cmd_failure()));
        model.soc_mbox().cmd().write(|_| OOO_CMD);
        model.soc_mbox().dlen().write(|_| OOO_DLEN);
        model.soc_mbox().execute().write(|w| w.execute(true));
        model.set_axi_user(owner);

        let status = model.soc_mbox().status().read();
        assert!(status.status().cmd_busy());
        assert!(status.mbox_fsm_ps().mbox_rdy_for_cmd());
        assert_eq!(model.soc_mbox().cmd().read(), 0);
        assert_eq!(model.soc_mbox().dlen().read(), 0);
        assert!(!model.soc_mbox().execute().read().execute());
    }

    #[test]
    /// `lock_mailbox` takes the lock once; a second attempt reports it busy.
    fn test_soc_mgr_lock_mailbox_busy() {
        use caliptra_api::CaliptraApiError;
        let mut model = new_mailbox_responder_model();

        assert_eq!(model.lock_mailbox(), Ok(()));
        assert!(mbox_fsm_ps(&mut model).mbox_rdy_for_cmd());

        assert_eq!(
            model.lock_mailbox(),
            Err(CaliptraApiError::UnableToLockMailbox)
        );
        assert!(mbox_fsm_ps(&mut model).mbox_rdy_for_cmd());
    }

    #[test]
    /// The SoC cannot abort a request it has locked but not yet executed: in
    /// RDY_FOR_CMD the lock is not released (and the RTL goes to MBOX_ERROR).
    fn test_soc_mgr_unlock_mailbox_after_lock_keeps_lock() {
        let mut model = new_mailbox_responder_model();
        model.lock_mailbox().unwrap();
        assert_unlock_mailbox_keeps_lock(&mut model);
    }

    #[test]
    /// Same as above once the command has been written (RDY_FOR_DLEN).
    fn test_soc_mgr_unlock_mailbox_after_cmd_keeps_lock() {
        let mut model = new_mailbox_responder_model();
        model.lock_mailbox().unwrap();
        model.soc_mbox().cmd().write(|_| 0x2000_0000);
        assert!(mbox_fsm_ps(&mut model).mbox_rdy_for_dlen());
        assert_unlock_mailbox_keeps_lock(&mut model);
    }

    #[test]
    /// During the data phase (RDY_FOR_DATA) clearing `execute` is accepted but
    /// there is no transition back to idle: the lock stays held, the request is
    /// undisturbed, and it can still be completed.
    fn test_soc_mgr_unlock_mailbox_in_data_phase_is_noop() {
        use caliptra_api::CaliptraApiError;
        let mut model = new_mailbox_responder_model();
        model.lock_mailbox().unwrap();
        model.soc_mbox().cmd().write(|_| 0x2000_0000);
        model.soc_mbox().dlen().write(|_| 8);
        model.soc_mbox().datain().write(|_| 0x1122_3344);
        assert!(mbox_fsm_ps(&mut model).mbox_rdy_for_data());

        model.unlock_mailbox();
        assert!(mbox_fsm_ps(&mut model).mbox_rdy_for_data());
        assert_eq!(
            model.lock_mailbox(),
            Err(CaliptraApiError::UnableToLockMailbox)
        );

        // The request was not aborted: send the rest of it and execute.
        model.soc_mbox().datain().write(|_| 0x5566_7788);
        model.soc_mbox().execute().write(|w| w.execute(true));
        let mut resp_data = [0u8; 128];
        assert_eq!(model.finish_mailbox_exec(&mut resp_data), Ok(None));

        // ...and the mailbox is usable again afterwards.
        assert_eq!(
            model.mailbox_exec(0x2000_0000, &[], &mut resp_data),
            Ok(None)
        );
    }

    #[test]
    /// Once Caliptra has responded (MBOX_EXECUTE_SOC) clearing `execute`
    /// releases the mailbox. `is_mailbox_busy` only tests for the CMD_BUSY
    /// status, which is also the reset value, so it is true whenever no
    /// response is pending (including idle), not only while Caliptra executes.
    fn test_soc_mgr_unlock_mailbox_after_response_releases() {
        let mut model = new_mailbox_responder_model();
        assert!(mbox_fsm_ps(&mut model).mbox_idle());
        assert!(model.is_mailbox_busy());

        model.start_mailbox_exec(0x2000_0000, &[]).unwrap();
        model.step_until_or_timeout("mailbox response", 1_000_000, |m| !m.is_mailbox_busy());
        assert!(mbox_fsm_ps(&mut model).mbox_execute_soc());

        model.unlock_mailbox();
        assert!(mbox_fsm_ps(&mut model).mbox_idle());
        assert!(model.is_mailbox_busy());

        // The lock is free again.
        let mut resp_data = [0u8; 128];
        assert_eq!(
            model.mailbox_exec(0x2000_0000, &[], &mut resp_data),
            Ok(None)
        );
    }

    #[test]
    pub fn test_mailbox_receive() {
        let rom = caliptra_builder::build_firmware_rom(&firmware::hw_model_tests::MAILBOX_SENDER)
            .unwrap();

        let mut model = caliptra_hw_model::new(
            InitParams {
                rom: &rom,
                ..Default::default()
            },
            BootParams::default(),
        )
        .unwrap();

        // Test 8-byte request, respond-with-success
        let txn = model.wait_for_mailbox_receive().unwrap();
        // HOLD_COMMAND_BUSY
        assert_eq!(txn.req.cmd, 0xe000_0000);
        assert_eq!(
            txn.req.data,
            [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
        );
        txn.respond_success();
        model.step_until(|m| m.soc_ifc().cptra_fw_extended_error_info().at(0).read() != 0);
        assert_eq!(
            &model.soc_ifc().cptra_fw_extended_error_info().read()[..2],
            &[MboxStatusE::CmdComplete as u32, 8]
        );
        // Signal that we're ready to move on...
        model.soc_ifc().cptra_rsvd_reg().at(0).write(|_| 1);

        // Test 3-byte request, respond with failure
        let txn = model.wait_for_mailbox_receive().unwrap();
        assert_eq!(txn.req.cmd, 0xe000_1000);
        assert_eq!(txn.req.data, [0xdd, 0xcc, 0xbb]);
        txn.respond_failure();
        model.step_until(|m| m.soc_ifc().cptra_fw_extended_error_info().at(0).read() != 0);
        assert_eq!(
            &model.soc_ifc().cptra_fw_extended_error_info().read()[..2],
            &[MboxStatusE::CmdFailure as u32, 3]
        );

        // TODO: Add test for txn.respond_with_data (this doesn't work yet due
        // to https://github.com/chipsalliance/caliptra-rtl/issues/78)
    }

    #[test]
    pub fn test_soc_mgr_exec_req() {
        fn set_response(model: &mut DefaultHwModel, response: &[u8]) {
            model
                .mailbox_execute(MBOX_CMD_SET_RESPONSE, response)
                .unwrap();
        }

        let rom =
            caliptra_builder::build_firmware_rom(&firmware::hw_model_tests::MAILBOX_RESPONDER)
                .unwrap();
        let mut model = caliptra_hw_model::new(
            InitParams {
                rom: &rom,
                ..Default::default()
            },
            BootParams::default(),
        )
        .unwrap();

        let good_response = canned_response(0, b"HI!!");
        let good_chksum = u32::from_le_bytes(good_response[..4].try_into().unwrap());

        // Success
        set_response(&mut model, &good_response);

        let mut packet = [0u8; 256];
        let resp = model
            .mailbox_exec_req(
                TestReq {
                    data: *b"Hi!!",
                    ..Default::default()
                },
                &mut packet,
            )
            .unwrap();
        model
            .step_until_output_and_take(&get_response_uart_line(b"Hi!!"))
            .unwrap();
        assert_eq!(
            resp,
            TestResp {
                hdr: MailboxRespHeader {
                    chksum: good_chksum,
                    fips_status: 0
                },
                data: *b"HI!!",
            },
        );

        // Set wrong length in response
        set_response(&mut model, &good_response[..good_response.len() - 1]);
        let resp = model
            .mailbox_exec_req(
                TestReq {
                    data: *b"Hi!!",
                    ..Default::default()
                },
                &mut packet,
            )
            .map_err(ModelError::from);
        assert_eq!(
            resp,
            Err(ModelError::MailboxUnexpectedResponseLen {
                expected_min: size_of::<TestResp>() as u32,
                expected_max: size_of::<TestResp>() as u32,
                actual: size_of::<TestResp>() as u32 - 1,
            })
        );

        // Set bad checksum in response
        let bad_chksum = good_chksum.wrapping_add(1);
        let mut bad_chksum_response = good_response.clone();
        bad_chksum_response[..4].copy_from_slice(&bad_chksum.to_le_bytes());
        set_response(&mut model, &bad_chksum_response);
        let resp = model
            .mailbox_exec_req(
                TestReq {
                    data: *b"Hi!!",
                    ..Default::default()
                },
                packet.as_mut_bytes(),
            )
            .map_err(ModelError::from);
        assert_eq!(
            resp,
            Err(ModelError::MailboxRespInvalidChecksum {
                expected: bad_chksum,
                actual: good_chksum,
            })
        );

        // Set bad FIPS status in response
        set_response(&mut model, &canned_response(INVALID_FIPS_STATUS, b"HI!!"));
        let mut packet = [0u8; size_of::<TestResp>()];
        let resp = model
            .mailbox_exec_req(
                TestReq {
                    data: *b"Hi!!",
                    ..Default::default()
                },
                &mut packet,
            )
            .map_err(ModelError::from);
        assert_eq!(
            resp,
            Err(ModelError::MailboxRespInvalidFipsStatus(
                INVALID_FIPS_STATUS
            ))
        );

        // Set no data in response
        let resp = model
            .mailbox_exec_req(
                TestReqNoData {
                    data: *b"Hi!!",
                    ..Default::default()
                },
                &mut packet,
            )
            .map_err(ModelError::from);
        assert_eq!(resp, Err(ModelError::MailboxNoResponseData));
    }

    #[test]
    pub fn test_mailbox_execute_req() {
        fn set_response(model: &mut DefaultHwModel, response: &[u8]) {
            model
                .mailbox_execute(MBOX_CMD_SET_RESPONSE, response)
                .unwrap();
        }

        let rom =
            caliptra_builder::build_firmware_rom(&firmware::hw_model_tests::MAILBOX_RESPONDER)
                .unwrap();
        let mut model = caliptra_hw_model::new(
            InitParams {
                rom: &rom,
                ..Default::default()
            },
            BootParams::default(),
        )
        .unwrap();

        let good_response = canned_response(0, b"HI!!");
        let good_chksum = u32::from_le_bytes(good_response[..4].try_into().unwrap());

        // Success
        set_response(&mut model, &good_response);
        let resp = model
            .mailbox_execute_req(TestReq {
                data: *b"Hi!!",
                ..Default::default()
            })
            .unwrap();
        model
            .step_until_output_and_take(&get_response_uart_line(b"Hi!!"))
            .unwrap();
        assert_eq!(
            resp,
            TestResp {
                hdr: MailboxRespHeader {
                    chksum: good_chksum,
                    fips_status: 0
                },
                data: *b"HI!!",
            },
        );

        // Set wrong length in response
        set_response(&mut model, &good_response[..good_response.len() - 1]);
        let resp = model.mailbox_execute_req(TestReq {
            data: *b"Hi!!",
            ..Default::default()
        });
        assert_eq!(
            resp,
            Err(ModelError::MailboxUnexpectedResponseLen {
                expected_min: size_of::<TestResp>() as u32,
                expected_max: size_of::<TestResp>() as u32,
                actual: size_of::<TestResp>() as u32 - 1,
            })
        );

        // Set bad checksum in response
        let bad_chksum = good_chksum.wrapping_add(1);
        let mut bad_chksum_response = good_response.clone();
        bad_chksum_response[..4].copy_from_slice(&bad_chksum.to_le_bytes());
        set_response(&mut model, &bad_chksum_response);
        let resp = model.mailbox_execute_req(TestReq {
            data: *b"Hi!!",
            ..Default::default()
        });
        assert_eq!(
            resp,
            Err(ModelError::MailboxRespInvalidChecksum {
                expected: bad_chksum,
                actual: good_chksum,
            })
        );

        // Set bad FIPS status in response
        set_response(&mut model, &canned_response(INVALID_FIPS_STATUS, b"HI!!"));
        let resp = model.mailbox_execute_req(TestReq {
            data: *b"Hi!!",
            ..Default::default()
        });
        assert_eq!(
            resp,
            Err(ModelError::MailboxRespInvalidFipsStatus(
                INVALID_FIPS_STATUS
            ))
        );

        // Set no data in response
        let resp = model.mailbox_execute_req(TestReqNoData {
            data: *b"Hi!!",
            ..Default::default()
        });
        assert_eq!(resp, Err(ModelError::MailboxNoResponseData));
    }

    #[test]
    #[cfg(any(
        feature = "verilator",
        feature = "fpga_realtime",
        feature = "fpga_subsystem"
    ))]
    pub fn test_cold_reset() {
        let init_params = InitParams {
            rom: &gen_image_hi(),
            ..Default::default()
        };
        let init_params_summary = init_params.summary();
        let mut model = DefaultHwModel::new_unbooted(init_params).unwrap();
        let hw_rev_id = model.soc_ifc().cptra_hw_rev_id().read();
        println!(
            "Using hardware-model {} trng={:?} hw_rev_id={{cptra_generation=0x{:04x}, soc_stepping_id={:04x}}}",
            model.type_name(), model.trng_mode(),  hw_rev_id.cptra_generation(), hw_rev_id.soc_stepping_id()
        );
        println!("{init_params_summary:#?}");

        // While in boot(), sometimes the test Caliptra ROM has written to the output before we can set the search term in step_until_output().
        // So set the search term manually before calling boot().
        model.output().set_search_term("hii");
        model.boot(BootParams::default()).unwrap();

        model.step_until_output("hii").unwrap();

        model.cold_reset();

        model.boot(BootParams::default()).unwrap();

        model.step_until_output("hii").unwrap();
    }
}
