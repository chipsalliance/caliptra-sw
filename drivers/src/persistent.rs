// Licensed under the Apache-2.0 license

use core::{
    marker::PhantomData,
    mem::{offset_of, size_of},
    ptr::addr_of,
};

#[cfg(feature = "runtime")]
use caliptra_auth_man_types::{
    AuthManifestImageMetadata, AuthManifestImageMetadataCollection,
    OwnerAuthManifestImageMetadataCollection, AUTH_MANIFEST_IMAGE_METADATA_MAX_COUNT,
};
#[cfg(feature = "runtime")]
use caliptra_dpe::{ExportedCdiHandle, U8Bool, MAX_HANDLES};
use caliptra_error::{CaliptraError, CaliptraResult};
#[cfg(any(feature = "fmc", feature = "runtime"))]
use caliptra_image_types::ZeroizeWithByteScrub;
use caliptra_image_types::{ImageManifest, SHA512_DIGEST_BYTE_SIZE};
use zerocopy::{FromBytes, FromZeros, Immutable, IntoBytes, KnownLayout, TryFromBytes};
use zeroize::Zeroize;

#[cfg(feature = "runtime")]
use crate::sha2_512_384::SHA384_HASH_SIZE;
use crate::{
    fuse_log::FuseLogEntry,
    memory_layout,
    pcr_log::{MeasurementLogEntry, PcrLogEntry},
    DataVault, Ecc384PubKey, FirmwareHandoffTable, LEArray4x8, Mldsa87PubKey,
};
#[cfg(any(feature = "fmc", feature = "runtime"))]
use crate::{FmcAliasCsrs, Mldsa87Signature};

#[cfg(feature = "runtime")]
use crate::{pcr_reset::PcrResetCounter, KeyId};

#[cfg(any(feature = "fmc", feature = "runtime"))]
pub use fw::*;

pub const ECC384_MAX_IDEVID_CSR_SIZE: usize = 512;
pub const ECC384_MAX_FMC_ALIAS_CSR_SIZE: usize = 896;
pub const MAN1_SIZE: u32 = 17 * 1024;
pub const MAN2_SIZE: u32 = 17 * 1024;
pub const DATAVAULT_MAX_SIZE: u32 = 15 * 1024;
pub const FHT_SIZE: u32 = 2 * 1024;
pub const IDEVID_MLDSA_PUB_KEY_MAX_SIZE: u32 = 3 * 1024;
pub const ECC_LDEVID_TBS_SIZE: u32 = 1024;
pub const ECC_FMCALIAS_TBS_SIZE: u32 = 1024;
pub const MLDSA_LDEVID_TBS_SIZE: u32 = 4 * 1024;
pub const MLDSA_FMCALIAS_TBS_SIZE: u32 = 4 * 1024;
pub const PCR_LOG_SIZE: u32 = 1024;
pub const MEASUREMENT_LOG_SIZE: u32 = 1024;
pub const FUSE_LOG_SIZE: u32 = 1024;
pub const IDEVID_CSR_ENVELOP_SIZE: u32 = 9 * 1024;
pub const MLDSA87_MAX_CSR_SIZE: usize = 8192;
pub const PCR_LOG_MAX_COUNT: usize = 17;
pub const FUSE_LOG_MAX_COUNT: usize = 62;
pub const MEASUREMENT_MAX_COUNT: usize = 8;
pub const CMB_AES_KEY_SHARE_SIZE: u32 = 32;
const ROM_RESERVED7_SIZE: u32 = 52;
pub const ROM_OCP_LOCK_METADATA_SIZE: u32 = 8;
pub const ROM_ENTROPY_CFG_SIZE: u32 = 24;
pub const CLEARED_NON_FATAL_FW_ERROR_SIZE: u32 = 4;
pub const BOOT_MODE_SIZE: u32 = 4;

/// Boot mode indicating how the firmware was loaded by ROM.
/// This is used by runtime to determine appropriate behavior during recovery flow.
#[derive(
    Debug,
    Copy,
    Clone,
    PartialEq,
    Eq,
    FromZeros,
    IntoBytes,
    KnownLayout,
    Immutable,
    Zeroize,
    Default,
)]
#[repr(u32)]
pub enum BootMode {
    /// Normal boot mode (firmware loaded unencrypted)
    #[default]
    Normal = 0,
    /// Encrypted firmware boot mode (firmware loaded via RI_DOWNLOAD_ENCRYPTED_FIRMWARE)
    /// In this mode, runtime should not activate MCU firmware after downloading,
    /// allowing MCU ROM to decrypt the firmware first.
    EncryptedFirmware = 1,
}

impl From<BootMode> for u32 {
    fn from(mode: BootMode) -> Self {
        mode as u32
    }
}

#[cfg(any(feature = "fmc", feature = "runtime"))]
mod fw {
    pub const ECC_RTALIAS_TBS_SIZE: u32 = 1024;
    pub const MLDSA_RTALIAS_TBS_SIZE: u32 = 4 * 1024;
    pub const DPE_SIZE: u32 = 10 * 1024;
    pub const PCR_RESET_COUNTER_SIZE: u32 = 1024;
    /// Aggregate allocation for both authorization-manifest collections.
    /// Keep this size stable so all following persistent fields retain their
    /// existing offsets.
    pub const AUTH_MAN_PERSISTENT_DATA_SIZE: u32 = 10 * 1024;
    #[cfg(feature = "runtime")]
    pub const AUTH_MAN_IMAGE_METADATA_MAX_SIZE: u32 = 6 * 1024 + 512; // 6.5 KiB
    /// Reserved DCCM region for the owner-only IME collection (loaded
    /// via `SET_OWNER_AUTH_MANIFEST`). Sized to fit the owner-only
    /// IMC cap (`OWNER_AUTH_MANIFEST_IMAGE_METADATA_MAX_COUNT = 32`)
    /// plus the owner-manifest digest, with small slack.
    #[cfg(feature = "runtime")]
    pub const OWNER_AUTH_MAN_IMAGE_METADATA_MAX_SIZE: u32 = 3 * 1024;
    pub const FMC_ALIAS_CSR_SIZE: u32 = 9 * 1024;
    pub const MLDSA_SIGNATURE_SIZE: u32 = 4628;
    pub const FIRMWARE_OCP_LOCK_METADATA_SIZE: u32 = 4;
}

#[cfg(feature = "runtime")]
// Currently only can export CDI once, but in the future we may want to support multiple exported
// CDI handles at the cost of using more KeyVault slots.
pub const EXPORTED_HANDLES_NUM: usize = 1;
#[cfg(feature = "runtime")]
#[derive(Clone, FromZeros, IntoBytes, KnownLayout)]
pub struct ExportedCdiEntry {
    pub key: KeyId,
    pub handle: ExportedCdiHandle,
    pub active: U8Bool,
}

#[cfg(feature = "runtime")]
impl ZeroizeWithByteScrub for ExportedCdiEntry {}
#[cfg(feature = "runtime")]
impl Zeroize for ExportedCdiEntry {
    fn zeroize(&mut self) {
        self.zeroize_scrub();
    }
}

#[cfg(feature = "runtime")]
#[derive(Clone, FromZeros, IntoBytes, KnownLayout)]
pub struct ExportedCdiHandles {
    pub entries: [ExportedCdiEntry; EXPORTED_HANDLES_NUM],
}

#[cfg(feature = "runtime")]
impl ZeroizeWithByteScrub for ExportedCdiHandles {}
#[cfg(feature = "runtime")]
impl Zeroize for ExportedCdiHandles {
    fn zeroize(&mut self) {
        self.zeroize_scrub();
    }
}

pub type PcrLogArray = [PcrLogEntry; PCR_LOG_MAX_COUNT];
pub type FuseLogArray = [FuseLogEntry; FUSE_LOG_MAX_COUNT];
pub type StashMeasurementArray = [MeasurementLogEntry; MEASUREMENT_MAX_COUNT];
#[cfg(feature = "runtime")]
pub type AuthManifestImageMetadataList =
    [AuthManifestImageMetadata; AUTH_MANIFEST_IMAGE_METADATA_MAX_COUNT];

#[cfg(feature = "runtime")]
#[derive(Clone, Copy, FromZeros, Immutable, IntoBytes, KnownLayout, Zeroize)]
#[repr(C)]
pub struct CaliptraManagedDpeContextIndices {
    pub initialized: U8Bool,
    pub cciv: u8,
    pub mcu_rt: u8,
    pub somv: u8,
    pub somo: u8,
    pub reserved: [u8; 3],
}

#[cfg(feature = "runtime")]
impl CaliptraManagedDpeContextIndices {
    pub const INVALID_INDEX: u8 = 0xff;

    pub fn invalidate(&mut self) {
        *self = Self::default();
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized.get()
    }

    pub fn set_cciv(&mut self, idx: u8) {
        self.initialized = U8Bool::new(true);
        self.cciv = idx;
    }

    pub fn set_mcu_rt(&mut self, idx: u8) {
        self.initialized = U8Bool::new(true);
        self.mcu_rt = idx;
    }

    pub fn set_somv(&mut self, idx: u8) {
        self.initialized = U8Bool::new(true);
        self.somv = idx;
    }

    pub fn set_somo(&mut self, idx: u8) {
        self.initialized = U8Bool::new(true);
        self.somo = idx;
    }
}

#[cfg(feature = "runtime")]
impl Default for CaliptraManagedDpeContextIndices {
    fn default() -> Self {
        Self {
            initialized: U8Bool::new(false),
            cciv: Self::INVALID_INDEX,
            mcu_rt: Self::INVALID_INDEX,
            somv: Self::INVALID_INDEX,
            somo: Self::INVALID_INDEX,
            reserved: [Self::INVALID_INDEX; 3],
        }
    }
}

#[derive(Clone, FromZeros, Immutable, IntoBytes, KnownLayout, Zeroize)]
#[repr(C)]
pub struct Ecc384IdevIdCsr {
    pub csr_len: u32,
    pub csr: [u8; ECC384_MAX_IDEVID_CSR_SIZE],
}

#[derive(Clone, FromBytes, Immutable, IntoBytes, KnownLayout, Zeroize)]
#[repr(C)]
pub struct Mldsa87IdevIdCsr {
    pub csr_len: u32,
    pub csr: [u8; MLDSA87_MAX_CSR_SIZE],
}

impl Default for Ecc384IdevIdCsr {
    fn default() -> Self {
        Self {
            csr_len: Self::UNPROVISIONED_CSR,
            csr: [0; ECC384_MAX_IDEVID_CSR_SIZE],
        }
    }
}

impl Default for Mldsa87IdevIdCsr {
    fn default() -> Self {
        Self {
            csr_len: Self::UNPROVISIONED_CSR,
            csr: [0; MLDSA87_MAX_CSR_SIZE],
        }
    }
}

macro_rules! impl_idevid_csr {
    ($type:ty, $size:expr) => {
        impl $type {
            /// The `csr_len` field is set to this constant when a ROM image supports CSR generation but
            /// the CSR generation flag was not enabled.
            ///
            /// This is used by the runtime to distinguish ROM images that support CSR generation from
            /// ones that do not.
            ///
            /// u32::MAX is too large to be a valid CSR, so we use it to encode this state.
            pub const UNPROVISIONED_CSR: u32 = u32::MAX;

            /// Get the CSR buffer
            pub fn get(&self) -> Option<&[u8]> {
                self.csr.get(..self.csr_len as usize)
            }

            /// Create `Self` from a csr slice. `csr_len` MUST be the actual length of the csr.
            pub fn new(csr_buf: &[u8], csr_len: usize) -> CaliptraResult<Self> {
                if csr_len >= $size {
                    return Err(CaliptraError::ROM_IDEVID_INVALID_CSR);
                }

                let mut _self = Self {
                    csr_len: csr_len as u32,
                    csr: [0; $size],
                };
                _self.csr[..csr_len].copy_from_slice(&csr_buf[..csr_len]);

                Ok(_self)
            }

            /// Get the length of the CSR in bytes.
            pub fn get_csr_len(&self) -> u32 {
                self.csr_len
            }

            /// Check if the CSR was unprovisioned
            pub fn is_unprovisioned(&self) -> bool {
                self.csr_len == Self::UNPROVISIONED_CSR
            }
        }
    };
}

impl_idevid_csr!(Ecc384IdevIdCsr, ECC384_MAX_IDEVID_CSR_SIZE);
impl_idevid_csr!(Mldsa87IdevIdCsr, MLDSA87_MAX_CSR_SIZE);

pub type Hmac512Tag = [u8; SHA512_DIGEST_BYTE_SIZE];

pub const IDEVID_CSR_ENVELOP_MARKER: u32 = 0x43_5352;

/// Calipatra IDEVID CSR Envelope
#[repr(C)]
#[derive(Clone, FromZeros, IntoBytes, Immutable, KnownLayout, Zeroize)]
pub struct InitDevIdCsrEnvelope {
    /// Marker
    pub marker: u32,

    /// Size of the CSR Envelope
    pub size: u32,

    /// ECC CSR
    pub ecc_csr: Ecc384IdevIdCsr,

    /// MLDSA CSR
    pub mldsa_csr: Mldsa87IdevIdCsr,

    /// CSR MAC
    pub csr_mac: Hmac512Tag,
}

impl Default for InitDevIdCsrEnvelope {
    fn default() -> Self {
        InitDevIdCsrEnvelope {
            marker: IDEVID_CSR_ENVELOP_MARKER,
            size: size_of::<InitDevIdCsrEnvelope>() as u32,
            ecc_csr: Ecc384IdevIdCsr::default(),
            mldsa_csr: Mldsa87IdevIdCsr::default(),
            csr_mac: [0u8; SHA512_DIGEST_BYTE_SIZE],
        }
    }
}

pub mod fmc_alias_csr {
    use super::*;

    #[derive(Clone, FromZeros, IntoBytes, KnownLayout, Zeroize)]
    #[repr(C)]
    pub struct FmcAliasCsrs {
        pub ecc_csr_len: u32,
        pub ecc_csr: [u8; ECC384_MAX_FMC_ALIAS_CSR_SIZE],
        pub mldsa_csr_len: u32,
        pub mldsa_csr: [u8; MLDSA87_MAX_CSR_SIZE],
    }

    impl Default for FmcAliasCsrs {
        fn default() -> Self {
            Self {
                ecc_csr_len: Self::UNPROVISIONED_CSR,
                ecc_csr: [0; ECC384_MAX_FMC_ALIAS_CSR_SIZE],
                mldsa_csr_len: Self::UNPROVISIONED_CSR,
                mldsa_csr: [0; MLDSA87_MAX_CSR_SIZE],
            }
        }
    }

    impl FmcAliasCsrs {
        /// The `csr_len` field is set to this constant when a ROM image supports CSR generation but
        /// the CSR generation flag was not enabled.
        ///
        /// This is used by the runtime to distinguish ROM images that support CSR generation from
        /// ones that do not.
        ///
        /// u32::MAX is too large to be a valid CSR, so we use it to encode this state.
        pub const UNPROVISIONED_CSR: u32 = u32::MAX;

        /// Get the ECC CSR
        pub fn get_ecc_csr(&self) -> Option<&[u8]> {
            self.ecc_csr.get(..self.ecc_csr_len as usize)
        }

        /// Get the MLDSA CSR
        pub fn get_mldsa_csr(&self) -> Option<&[u8]> {
            self.mldsa_csr.get(..self.mldsa_csr_len as usize)
        }

        /// Get the length of the ECC CSR in bytes.
        pub fn get_ecc_csr_len(&self) -> u32 {
            self.ecc_csr_len
        }

        /// Get the length of the MLDSA CSR in bytes.
        pub fn get_mldsa_csr_len(&self) -> u32 {
            self.mldsa_csr_len
        }

        /// Check if the ECC CSR was unprovisioned
        pub fn is_ecc_csr_unprovisioned(&self) -> bool {
            self.ecc_csr_len == Self::UNPROVISIONED_CSR
        }

        /// Check if the MLDSA CSR was unprovisioned
        pub fn is_mldsa_csr_unprovisioned(&self) -> bool {
            self.mldsa_csr_len == Self::UNPROVISIONED_CSR
        }
    }
}

#[derive(FromZeros, IntoBytes, KnownLayout, Zeroize)]
#[repr(C)]
pub struct OcpLockMetadataRom {
    pub total_hek_seed_slots: u16,
    pub active_hek_seed_slots: u16,
    pub hek_seed_state: u16,
    pub hek_available: bool,
    reserved: [u8; 1],
}

#[derive(Default, FromZeros, IntoBytes, KnownLayout, Zeroize)]
pub struct OcpLockFlags(u32);

bitflags::bitflags! {
    impl OcpLockFlags : u32 {
        const VEK_AVAILABLE = 0b1 << 0;
    }
}

#[derive(FromZeros, IntoBytes, KnownLayout, Zeroize)]
#[repr(C)]
#[cfg_attr(not(any(feature = "fmc", feature = "runtime")), allow(dead_code))]
pub struct OcpLockMetadataFirmware {
    pub flags: OcpLockFlags,
}

#[derive(Clone, FromZeros, IntoBytes, KnownLayout, Zeroize)]
#[repr(C)]
pub struct EntropyConfiguration {
    pub configured: u32, // true if non-zero
    pub alert_threshold: u32,
    pub health_test_window: u32,
    pub repcnt_threshold: u32,
    pub adaptp_hi_threshold: u32,
    pub adaptp_lo_threshold: u32,
}

bitfield::bitfield! {
    /// Packed entropy-source mode configuration cached from
    /// CPTRA_iTRNG{,1}_ENTROPY_CONFIG_2 so that it can be reapplied across warm resets.
    #[derive(Clone, Copy, Default, FromZeros, IntoBytes, KnownLayout, Zeroize)]
    #[repr(C)]
    pub struct EntropyConfigurationExtension(u32);
    impl Debug;
    /// True when entropy_src should run in single-bit (RNG bit) mode.
    pub rng_bit_enable, set_rng_bit_enable: 0;
    /// Which of the 4 RNG bus lanes to sample when single-bit mode is enabled.
    pub u32, rng_bit_sel, set_rng_bit_sel: 2, 1;
    /// True when the SoC requested conditioning bypass (`es_type`) for characterization.
    pub bypass, set_bypass: 3;
}

#[derive(FromZeros, IntoBytes, KnownLayout, Zeroize)]
#[repr(C)]
pub struct PersistentData {
    #[cfg(any(feature = "fmc", feature = "runtime"))]
    pub fw: FwPersistentData,
    pub rom: RomPersistentData,
}

impl PersistentData {
    pub fn assert_matches_layout() {
        RomPersistentData::assert_matches_layout();
        #[cfg(any(feature = "fmc", feature = "runtime"))]
        FwPersistentData::assert_matches_layout();
    }
}

#[derive(FromZeros, IntoBytes, KnownLayout)]
#[repr(C)]
pub struct RomPersistentData {
    // NOTE: Add all new fields to the top of the struct because it is at the bottom of DCCM and
    // needs to grow upwards
    pub manifest1: ImageManifest,
    reserved0: [u8; MAN1_SIZE as usize - size_of::<ImageManifest>()],

    // Intentionally retained across `Zeroize::zeroize`.
    pub data_vault: DataVault,
    reserved1_1: [u8; DATAVAULT_MAX_SIZE as usize - size_of::<DataVault>()],

    pub fht: FirmwareHandoffTable,
    reserved2: [u8; FHT_SIZE as usize - size_of::<FirmwareHandoffTable>()],

    // Keep the PCR ECC public key in the existing IDevID public-key allocation
    // so all subsequent persistent-data offsets remain unchanged.
    pub idevid_mldsa_pub_key: Mldsa87PubKey,
    /// Cached quote public key because ECC PCR_SIGN returns only the signature.
    pub pcr_signing_ecc_pub_key: Ecc384PubKey,
    reserved2_1: [u8; IDEVID_MLDSA_PUB_KEY_MAX_SIZE as usize
        - size_of::<Mldsa87PubKey>()
        - size_of::<Ecc384PubKey>()],

    pub ecc_ldevid_tbs: [u8; ECC_LDEVID_TBS_SIZE as usize],
    pub ecc_fmcalias_tbs: [u8; ECC_FMCALIAS_TBS_SIZE as usize],
    pub mldsa_ldevid_tbs: [u8; MLDSA_LDEVID_TBS_SIZE as usize],
    pub mldsa_fmcalias_tbs: [u8; MLDSA_FMCALIAS_TBS_SIZE as usize],

    pub pcr_log: PcrLogArray,
    reserved3: [u8; PCR_LOG_SIZE as usize - size_of::<PcrLogArray>()],

    pub measurement_log: StashMeasurementArray,
    reserved4: [u8; MEASUREMENT_LOG_SIZE as usize - size_of::<StashMeasurementArray>()],

    pub fuse_log: FuseLogArray,
    reserved5: [u8; FUSE_LOG_SIZE as usize - size_of::<FuseLogArray>()],

    pub idevid_csr_envelop: InitDevIdCsrEnvelope,
    pub entropy_cfg_extension: EntropyConfigurationExtension,
    reserved6: [u8; IDEVID_CSR_ENVELOP_SIZE as usize
        - size_of::<InitDevIdCsrEnvelope>()
        - size_of::<EntropyConfigurationExtension>()],

    pub cmb_aes_key_share0: LEArray4x8,
    pub cmb_aes_key_share1: LEArray4x8,

    // Preserve the ROM/FMC/runtime persistent-data layout.
    reserved7: [u8; ROM_RESERVED7_SIZE as usize
        - size_of::<EntropyConfiguration>()
        - size_of::<EntropyConfigurationExtension>()],
    pub es1_entropy_cfg: EntropyConfiguration,
    pub es1_entropy_cfg_extension: EntropyConfigurationExtension,

    pub cleared_non_fatal_fw_error: u32,

    pub ocp_lock_metadata: OcpLockMetadataRom,

    pub entropy_cfg: EntropyConfiguration,

    /// Boot mode indicating how firmware was loaded by ROM.
    /// Used by runtime to determine behavior during recovery flow.
    pub boot_mode: BootMode,

    /// Major version.
    pub major_version: u16,
    /// Minor version. Initially written by ROM but may be changed to a higher version by FMC.
    pub minor_version: u16,
    /// Keep this as the bottom of the struct
    pub marker: u32,
}

impl Zeroize for RomPersistentData {
    fn zeroize(&mut self) {
        // Scrub all fields except `data_vault`, which is intentionally retained across shutdown.
        // SAFETY: `RomPersistentData` implements `FromZeros + IntoBytes`, so there is no
        // uninitialized padding and all-zeros is a valid bit pattern for every field.
        let vault_start = offset_of!(Self, data_vault);
        let vault_end = vault_start + size_of::<DataVault>();
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(self as *mut Self as *mut u8, size_of::<Self>())
        };
        bytes[..vault_start].zeroize();
        bytes[vault_end..].zeroize();
    }
}

impl RomPersistentData {
    pub const MAGIC: u32 = u32::from_be_bytes(*b"ROMP");
    pub const MAJOR_VERSION: u16 = 1;
    // Version 2 adds the PCR ECC public-key cache and DataVault::warm_reset_entries
    // (`fw_soft_arb_svn`, `pl0_pauser`) without shifting existing fields.
    pub const MINOR_VERSION: u16 = 2;

    pub fn supports_current_minor_version(&self) -> bool {
        self.minor_version <= Self::MINOR_VERSION
    }

    pub fn assert_matches_layout() {
        const P: *const PersistentData =
            memory_layout::PERSISTENT_DATA_ORG as *const PersistentData;
        unsafe {
            #[cfg(any(feature = "fmc", feature = "runtime"))]
            let mut persistent_data_offset = size_of::<FwPersistentData>() as u32;
            #[cfg(not(any(feature = "fmc", feature = "runtime")))]
            let mut persistent_data_offset = 0;

            assert_eq!(
                addr_of!((*P).rom.manifest1) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += MAN2_SIZE;
            assert_eq!(
                addr_of!((*P).rom.data_vault) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += DATAVAULT_MAX_SIZE;
            assert_eq!(
                addr_of!((*P).rom.fht) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += FHT_SIZE;
            assert_eq!(
                addr_of!((*P).rom.idevid_mldsa_pub_key) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += size_of::<Mldsa87PubKey>() as u32;
            assert_eq!(
                addr_of!((*P).rom.pcr_signing_ecc_pub_key) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset +=
                IDEVID_MLDSA_PUB_KEY_MAX_SIZE - size_of::<Mldsa87PubKey>() as u32;
            assert_eq!(
                addr_of!((*P).rom.ecc_ldevid_tbs) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += ECC_LDEVID_TBS_SIZE;
            assert_eq!(
                addr_of!((*P).rom.ecc_fmcalias_tbs) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += ECC_FMCALIAS_TBS_SIZE;
            assert_eq!(
                addr_of!((*P).rom.mldsa_ldevid_tbs) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += MLDSA_LDEVID_TBS_SIZE;
            assert_eq!(
                addr_of!((*P).rom.mldsa_fmcalias_tbs) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += MLDSA_FMCALIAS_TBS_SIZE;
            assert_eq!(
                addr_of!((*P).rom.pcr_log) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += PCR_LOG_SIZE;
            assert_eq!(
                addr_of!((*P).rom.measurement_log) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += MEASUREMENT_LOG_SIZE;
            assert_eq!(
                addr_of!((*P).rom.fuse_log) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += FUSE_LOG_SIZE;
            assert_eq!(
                addr_of!((*P).rom.idevid_csr_envelop) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += size_of::<InitDevIdCsrEnvelope>() as u32;
            assert_eq!(
                addr_of!((*P).rom.entropy_cfg_extension) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset +=
                IDEVID_CSR_ENVELOP_SIZE - size_of::<InitDevIdCsrEnvelope>() as u32;
            assert_eq!(
                addr_of!((*P).rom.cmb_aes_key_share0) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += CMB_AES_KEY_SHARE_SIZE;
            assert_eq!(
                addr_of!((*P).rom.cmb_aes_key_share1) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += CMB_AES_KEY_SHARE_SIZE;
            assert_eq!(
                addr_of!((*P).rom.reserved7) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += ROM_RESERVED7_SIZE;
            assert_eq!(
                addr_of!((*P).rom.cleared_non_fatal_fw_error) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += CLEARED_NON_FATAL_FW_ERROR_SIZE;
            assert_eq!(
                addr_of!((*P).rom.ocp_lock_metadata) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += ROM_OCP_LOCK_METADATA_SIZE;
            assert_eq!(
                addr_of!((*P).rom.entropy_cfg) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += ROM_ENTROPY_CFG_SIZE;
            assert_eq!(
                addr_of!((*P).rom.boot_mode) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += BOOT_MODE_SIZE;
            assert_eq!(
                addr_of!((*P).rom.major_version) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += 2;
            assert_eq!(
                addr_of!((*P).rom.minor_version) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += 2;
            assert_eq!(
                addr_of!((*P).rom.marker) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            assert_eq!(P.add(1) as u32, memory_layout::ROM_DATA_ORG);
        }
    }
}

#[cfg(any(feature = "fmc", feature = "runtime"))]
#[derive(FromZeros, IntoBytes, KnownLayout)]
#[repr(C)]
pub struct FwPersistentData {
    // NOTE: Add all new fields to the top of the struct because it is at the bottom of DCCM and
    // needs to grow upwards
    #[cfg(feature = "runtime")]
    pub dpe: DpePersistentData,
    #[cfg(feature = "runtime")]
    reserved6: [u8; DPE_SIZE as usize - size_of::<DpePersistentData>()],
    #[cfg(not(feature = "runtime"))]
    dpe: [u8; DPE_SIZE as usize],

    pub ecc_rtalias_tbs: [u8; ECC_RTALIAS_TBS_SIZE as usize],
    pub mldsa_rtalias_tbs: [u8; MLDSA_RTALIAS_TBS_SIZE as usize],

    pub rtalias_mldsa_tbs_size: u16,
    reserved1: [u8; 2],
    pub rt_dice_mldsa_sign: Mldsa87Signature,

    #[cfg(feature = "runtime")]
    pub pcr_reset: PcrResetCounter,
    #[cfg(feature = "runtime")]
    reserved7: [u8; PCR_RESET_COUNTER_SIZE as usize - size_of::<PcrResetCounter>()],

    #[cfg(not(feature = "runtime"))]
    pcr_reset: [u8; PCR_RESET_COUNTER_SIZE as usize],

    #[cfg(feature = "runtime")]
    pub auth_manifest_image_metadata_col: AuthManifestImageMetadataCollection,
    #[cfg(feature = "runtime")]
    pub auth_manifest_digest: [u32; SHA384_HASH_SIZE / 4],
    #[cfg(feature = "runtime")]
    // Survives warm and update resets and is cleared on cold reset with the manifest metadata.
    pub auth_manifest_svn: u32,
    #[cfg(feature = "runtime")]
    pub auth_manifest_is_debug: U8Bool,
    #[cfg(feature = "runtime")]
    reserved9: [u8; AUTH_MAN_IMAGE_METADATA_MAX_SIZE as usize
        - (SHA384_HASH_SIZE
            + size_of::<AuthManifestImageMetadataCollection>()
            + size_of::<u32>()
            + size_of::<U8Bool>())],

    #[cfg(not(feature = "runtime"))]
    pub auth_manifest_image_metadata_col: [u8; AUTH_MAN_PERSISTENT_DATA_SIZE as usize],

    // Owner-only IME collection, loaded via `SET_OWNER_AUTH_MANIFEST`.
    // Stored separately from `auth_manifest_image_metadata_col` (the
    // vendor + owner collection populated by `SET_AUTH_MANIFEST`); the
    // two collections are never mixed. Survives warm and update resets,
    // cleared on cold reset.
    #[cfg(feature = "runtime")]
    pub owner_auth_manifest_image_metadata_col: OwnerAuthManifestImageMetadataCollection,
    #[cfg(feature = "runtime")]
    pub owner_auth_manifest_digest: [u32; SHA384_HASH_SIZE / 4],
    #[cfg(feature = "runtime")]
    pub owner_auth_manifest_svn: u32,
    #[cfg(feature = "runtime")]
    reserved10: [u8; OWNER_AUTH_MAN_IMAGE_METADATA_MAX_SIZE as usize
        - (SHA384_HASH_SIZE
            + size_of::<OwnerAuthManifestImageMetadataCollection>()
            + size_of::<u32>())],

    #[cfg(feature = "runtime")]
    reserved11: [u8; (AUTH_MAN_PERSISTENT_DATA_SIZE
        - AUTH_MAN_IMAGE_METADATA_MAX_SIZE
        - OWNER_AUTH_MAN_IMAGE_METADATA_MAX_SIZE) as usize],

    pub fmc_alias_csr: FmcAliasCsrs,
    reserved4: [u8; FMC_ALIAS_CSR_SIZE as usize - size_of::<FmcAliasCsrs>()],

    pub mcu_firmware_loaded: u32,

    pub ocp_lock_metadata: OcpLockMetadataFirmware,

    pub version: u32,
    /// Keep this as the bottom of the struct
    pub marker: u32,
}

#[cfg(any(feature = "fmc", feature = "runtime"))]
impl ZeroizeWithByteScrub for FwPersistentData {}

#[cfg(any(feature = "fmc", feature = "runtime"))]
impl Zeroize for FwPersistentData {
    fn zeroize(&mut self) {
        self.zeroize_scrub();
    }
}

#[cfg(any(feature = "fmc", feature = "runtime"))]
impl FwPersistentData {
    pub const MAGIC: u32 = u32::from_be_bytes(*b"FWPD");
    pub const VERSION: u32 = 2;

    pub fn assert_matches_layout() {
        const P: *const PersistentData =
            memory_layout::PERSISTENT_DATA_ORG as *const PersistentData;
        unsafe {
            let mut persistent_data_offset = 0;
            assert_eq!(
                addr_of!((*P).fw.dpe) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += DPE_SIZE;
            assert_eq!(
                addr_of!((*P).fw.ecc_rtalias_tbs) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += ECC_RTALIAS_TBS_SIZE;
            assert_eq!(
                addr_of!((*P).fw.mldsa_rtalias_tbs) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += MLDSA_RTALIAS_TBS_SIZE;
            assert_eq!(
                addr_of!((*P).fw.rtalias_mldsa_tbs_size) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += 4;
            assert_eq!(
                addr_of!((*P).fw.rt_dice_mldsa_sign) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += MLDSA_SIGNATURE_SIZE;

            assert_eq!(
                addr_of!((*P).fw.pcr_reset) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += PCR_RESET_COUNTER_SIZE;
            assert_eq!(
                addr_of!((*P).fw.auth_manifest_image_metadata_col) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            #[cfg(feature = "runtime")]
            {
                persistent_data_offset += AUTH_MAN_IMAGE_METADATA_MAX_SIZE;
                assert_eq!(
                    addr_of!((*P).fw.owner_auth_manifest_image_metadata_col) as u32,
                    memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
                );

                persistent_data_offset += OWNER_AUTH_MAN_IMAGE_METADATA_MAX_SIZE;
                persistent_data_offset += AUTH_MAN_PERSISTENT_DATA_SIZE
                    - AUTH_MAN_IMAGE_METADATA_MAX_SIZE
                    - OWNER_AUTH_MAN_IMAGE_METADATA_MAX_SIZE;
            }
            #[cfg(not(feature = "runtime"))]
            {
                persistent_data_offset += AUTH_MAN_PERSISTENT_DATA_SIZE;
            }
            assert_eq!(
                addr_of!((*P).fw.fmc_alias_csr) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += FMC_ALIAS_CSR_SIZE;
            assert_eq!(
                addr_of!((*P).fw.mcu_firmware_loaded) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );
            persistent_data_offset += 4;
            assert_eq!(
                addr_of!((*P).fw.ocp_lock_metadata) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += FIRMWARE_OCP_LOCK_METADATA_SIZE;
            assert_eq!(
                addr_of!((*P).fw.version) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );

            persistent_data_offset += 4;
            assert_eq!(
                addr_of!((*P).fw.marker) as u32,
                memory_layout::PERSISTENT_DATA_ORG + persistent_data_offset
            );
        }
    }
}

pub struct PersistentDataAccessor {
    // This field is here to ensure that Self::new() is the only way
    // to create this type.
    _phantom: PhantomData<()>,
}
impl PersistentDataAccessor {
    /// # Safety
    ///
    /// It is unsound for more than one of these objects to exist simultaneously.
    /// DO NOT CALL FROM RANDOM APPLICATION CODE!
    pub unsafe fn new() -> Self {
        Self {
            _phantom: Default::default(),
        }
    }

    /// # Safety
    ///
    /// DO NOT use unsafe code to modify any of this persistent memory
    /// as long as there exists any copies of the returned reference.
    #[inline(always)]
    pub fn get(&self) -> &PersistentData {
        // WARNING: The returned lifetime elided from `self` is critical for
        // safety. Do not change this API without review by a Rust expert.
        unsafe { ref_from_addr(memory_layout::PERSISTENT_DATA_ORG) }
    }

    /// # Safety
    ///
    /// During the lifetime of the returned reference, it is unsound to use any
    /// unsafe mechanism to read or write to this memory.
    #[inline(always)]
    pub fn get_mut(&mut self) -> &mut PersistentData {
        // WARNING: The returned lifetime elided from `self` is critical for
        // safety. Do not change this API without review by a Rust expert.
        unsafe { ref_mut_from_addr(memory_layout::PERSISTENT_DATA_ORG) }
    }
}

#[cfg(feature = "runtime")]
#[repr(C)]
#[derive(IntoBytes, FromZeros, KnownLayout, Zeroize)]
pub struct DpePersistentData {
    pub state: caliptra_dpe::State,
    pub context_tags: [u32; MAX_HANDLES],
    pub context_has_tag: [U8Bool; MAX_HANDLES],
    pub attestation_disabled: U8Bool,
    pub runtime_cmd_active: U8Bool,
    // to satisfy explicit padding
    reserved0: [u8; 2],
    pub exported_cdi_slots: ExportedCdiHandles,
    pub pl0_context_limit: u8,
    pub pl1_context_limit: u8,
    pub soc_manifest_svn: u32,
    pub caliptra_managed_dpe_context_indices: CaliptraManagedDpeContextIndices,
}

#[cfg(feature = "runtime")]
const _: () = assert!(size_of::<DpePersistentData>() <= DPE_SIZE as usize);

#[inline(always)]
unsafe fn ref_from_addr<'a, T: TryFromBytes>(addr: u32) -> &'a T {
    // LTO should be able to optimize out the assertions to maintain panic_is_missing

    // dereferencing zero is undefined behavior
    assert!(addr != 0);
    assert!((addr as usize).is_multiple_of(core::mem::align_of::<T>()));
    assert!(core::mem::size_of::<u32>() == core::mem::size_of::<*const T>());
    &*(addr as *const T)
}

#[inline(always)]
unsafe fn ref_mut_from_addr<'a, T: TryFromBytes>(addr: u32) -> &'a mut T {
    // LTO should be able to optimize out the assertions to maintain panic_is_missing

    // dereferencing zero is undefined behavior
    assert!(addr != 0);
    assert!((addr as usize).is_multiple_of(core::mem::align_of::<T>()));
    assert!(core::mem::size_of::<u32>() == core::mem::size_of::<*const T>());
    &mut *(addr as *mut T)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::offset_of;

    #[test]
    fn test_layout() {
        // NOTE: It's not good enough to test this from the host; we also need
        // to call assert_matches_layout() in a risc-v test.
        PersistentData::assert_matches_layout();
    }

    #[test]
    fn test_entropy_configuration_extension() {
        // The packed extension must stay 4 bytes so it fits inside the reserved
        // region after idevid_csr_envelop without moving any later fields.
        assert_eq!(size_of::<EntropyConfigurationExtension>(), 4);

        let mut ext = EntropyConfigurationExtension::default();
        assert!(!ext.rng_bit_enable());
        assert_eq!(ext.rng_bit_sel(), 0);

        ext.set_rng_bit_enable(true);
        ext.set_rng_bit_sel(2);
        assert!(ext.rng_bit_enable());
        assert_eq!(ext.rng_bit_sel(), 2);

        // rng_bit_sel is 2 bits wide (lanes 0..=3) and packs above rng_bit_enable.
        assert_eq!(ext.0, 0b1 | (2 << 1));
    }

    #[test]
    fn test_rom_persistent_data_size() {
        let expected_size = 60580;
        if size_of::<RomPersistentData>() != expected_size {
            panic!(
                "RomPersistentData size has changed from {} to {}. If this is intentional, update \
                the expected_size in this test and CONSIDER BUMPING THE VERSION NUMBER",
                expected_size,
                size_of::<RomPersistentData>()
            );
        }
    }

    #[test]
    #[cfg(any(feature = "fmc", feature = "runtime"))]
    fn test_fw_persistent_data_size() {
        let expected_size = 40488;
        if size_of::<FwPersistentData>() != expected_size {
            panic!(
                "FwPersistentData size has changed from {} to {}. If this is intentional, update \
                the expected_size in this test and CONSIDER BUMPING THE VERSION NUMBER",
                expected_size,
                size_of::<FwPersistentData>()
            );
        }
    }

    #[test]
    fn test_rom_persistent_data_address() {
        let p = memory_layout::PERSISTENT_DATA_ORG as *const PersistentData;
        let rom_persistent_data_addr = unsafe { addr_of!((*p).rom) as u32 };
        let expected_addr = 1342377820;
        if rom_persistent_data_addr != expected_addr {
            panic!(
                "RomPersistentData address has changed from {} to {}. If this is \
                intentional, update the expected_addr in this test and CONSIDER BUMPING THE \
                VERSION NUMBER",
                expected_addr, rom_persistent_data_addr
            );
        }
    }

    #[test]
    #[cfg(any(feature = "fmc", feature = "runtime"))]
    fn test_fw_persistent_data_address() {
        let p = memory_layout::PERSISTENT_DATA_ORG as *const PersistentData;
        let fw_persistent_data_addr = unsafe { addr_of!((*p).fw) as u32 };
        let expected_addr = 1342337332;
        if fw_persistent_data_addr != expected_addr {
            panic!(
                "FwPersistentData address has changed from {} to {}. If this is \
                intentional, update the expected_addr in this test and CONSIDER BUMPING THE \
                VERSION NUMBER",
                expected_addr, fw_persistent_data_addr
            );
        }
    }

    #[test]
    #[rustfmt::skip]
    fn test_rom_persistent_data_offsets() {
        let actual_expected = [
            (offset_of!(RomPersistentData, manifest1), 0, "manifest1"),
            (offset_of!(RomPersistentData, data_vault), 17408, "data_vault"),
            (offset_of!(RomPersistentData, fht), 32768, "fht"),
            (offset_of!(RomPersistentData, idevid_mldsa_pub_key), 34816, "idevid_mldsa_pub_key"),
            (offset_of!(RomPersistentData, pcr_signing_ecc_pub_key), 37408, "pcr_signing_ecc_pub_key"),
            (offset_of!(RomPersistentData, ecc_ldevid_tbs), 37888, "ecc_ldevid_tbs"),
            (offset_of!(RomPersistentData, ecc_fmcalias_tbs), 38912, "ecc_fmcalias_tbs"),
            (offset_of!(RomPersistentData, mldsa_ldevid_tbs), 39936, "mldsa_ldevid_tbs"),
            (offset_of!(RomPersistentData, mldsa_fmcalias_tbs), 44032, "mldsa_fmcalias_tbs"),
            (offset_of!(RomPersistentData, pcr_log), 48128, "pcr_log"),
            (offset_of!(RomPersistentData, measurement_log), 49152, "measurement_log"),
            (offset_of!(RomPersistentData, fuse_log), 50176, "fuse_log"),
            (offset_of!(RomPersistentData, idevid_csr_envelop), 51200, "idevid_csr_envelop"),
            (offset_of!(RomPersistentData, entropy_cfg_extension), 59984, "entropy_cfg_extension"),
            (offset_of!(RomPersistentData, cmb_aes_key_share0), 60416, "cmb_aes_key_share0"),
            (offset_of!(RomPersistentData, cmb_aes_key_share1), 60448, "cmb_aes_key_share1"),
            (offset_of!(RomPersistentData, reserved7), 60480, "reserved7"),
            (offset_of!(RomPersistentData, cleared_non_fatal_fw_error), 60532, "cleared_non_fatal_fw_error"),
            (offset_of!(RomPersistentData, ocp_lock_metadata), 60536, "ocp_lock_metadata"),
            (offset_of!(RomPersistentData, entropy_cfg), 60544, "entropy_cfg"),
            (offset_of!(RomPersistentData, boot_mode), 60568, "boot_mode"),
            (offset_of!(RomPersistentData, major_version), 60572, "major_version"),
            (offset_of!(RomPersistentData, minor_version), 60574, "minor_version"),
            (offset_of!(RomPersistentData, marker), 60576, "marker"),
        ];

        for (actual, expected, name) in actual_expected {
            if actual != expected {
                panic!(
                    "RomPersistentData offset for {} has changed from {} to {}.  If this is \
                    intentional, update the expected values in this test and CONSIDER BUMPING THE \
                    VERSION NUMBER",
                    name, expected, actual
                );
            }
        }
    }

    #[test]
    #[rustfmt::skip]
    #[cfg(any(feature = "fmc", feature = "runtime"))]
    fn test_fw_persistent_data_offsets() {
        let actual_expected = [
            (offset_of!(FwPersistentData, dpe), 0, "dpe"),
            (offset_of!(FwPersistentData, ecc_rtalias_tbs), 10240, "ecc_rtalias_tbs"),
            (offset_of!(FwPersistentData, mldsa_rtalias_tbs), 11264, "mldsa_rtalias_tbs"),
            (offset_of!(FwPersistentData, rtalias_mldsa_tbs_size), 15360, "rtalias_mldsa_tbs_size"),
            (offset_of!(FwPersistentData, rt_dice_mldsa_sign), 15364, "rt_dice_mldsa_sign"),
            (offset_of!(FwPersistentData, pcr_reset), 19992, "pcr_reset"),
            (offset_of!(FwPersistentData, auth_manifest_image_metadata_col), 21016, "auth_manifest_image_metadata_col"),
            #[cfg(feature = "runtime")]
            (offset_of!(FwPersistentData, auth_manifest_svn), 27468, "auth_manifest_svn"),
            #[cfg(feature = "runtime")]
            (offset_of!(FwPersistentData, auth_manifest_is_debug), 27472, "auth_manifest_is_debug"),
            #[cfg(feature = "runtime")]
            (offset_of!(FwPersistentData, owner_auth_manifest_image_metadata_col), 27672, "owner_auth_manifest_image_metadata_col"),
            #[cfg(feature = "runtime")]
            (offset_of!(FwPersistentData, owner_auth_manifest_svn), 30284, "owner_auth_manifest_svn"),
            (offset_of!(FwPersistentData, fmc_alias_csr), 31256, "fmc_alias_csr"),
            (offset_of!(FwPersistentData, mcu_firmware_loaded), 40472, "mcu_firmware_loaded"),
            (offset_of!(FwPersistentData, ocp_lock_metadata), 40476, "ocp_lock_metadata"),
            (offset_of!(FwPersistentData, version), 40480, "version"),
            (offset_of!(FwPersistentData, marker), 40484, "marker"),
        ];

        for (actual, expected, name) in actual_expected {
            if actual != expected {
                panic!(
                    "FwPersistentData offset for {} has changed from {} to {}. If this is \
                    intentional, update the expected values in this test and CONSIDER BUMPING THE \
                    VERSION NUMBER",
                    name, expected, actual
                );
            }
        }
    }
}
