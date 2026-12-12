// Licensed under the Apache-2.0 license.

use crate::bounded_address::RomAddr;
use crate::{persistent, soc_ifc};
use crate::{Ecc384PubKey, Ecc384Signature, KeyId, ResetReason};
use bitfield::{bitfield_bitrange, bitfield_fields};
use caliptra_error::CaliptraError;
use caliptra_image_types::RomInfo;
use core::mem::{offset_of, size_of};
use zerocopy::{FromBytes, FromZeros, Immutable, IntoBytes, KnownLayout};
use zeroize::Zeroize;

pub const FHT_MARKER: u32 = 0x54484643;
pub const FHT_INVALID_ADDRESS: u32 = u32::MAX;
pub const FHT_MAJOR_VERSION: u16 = 1;
pub const FHT_MINOR_VERSION_ROM_CAPABILITIES: u16 = 1;
pub const FHT_MINOR_VERSION: u16 = FHT_MINOR_VERSION_ROM_CAPABILITIES;

/// Dedicated PCR keys in KV7/KV8 with certificate bindings and a cached ECC public key.
/// FMC Alias private material in KV13/KV14 is erased before ROM handoff and must be
/// regenerated from retained FMC CDI. This bit advertises the complete contract.
pub const ROM_CAP_DEDICATED_PCR_KEYS: u32 = 1 << 0;
/// ROM initializes and enforces firmware soft anti-rollback SVN in DataVault::warm_reset_entries
/// and accepts INCREASE_FW_SOFT_ARB_SVN on Update Reset (Caliptra 2.2+).
pub const ROM_CAP_SOFT_ARB_SVN: u32 = 1 << 1;

#[repr(C)]
#[derive(IntoBytes, Immutable, KnownLayout, Copy, Clone, Debug, FromBytes, PartialEq, Zeroize)]
pub struct HandOffDataHandle(pub u32);
pub const FHT_INVALID_HANDLE: HandOffDataHandle = HandOffDataHandle(u32::MAX);

bitfield_bitrange! {struct HandOffDataHandle(u32)}
impl HandOffDataHandle {
    bitfield_fields! {
       u32;
       reg_num, set_reg_num: 7, 0;
       reg_type, set_reg_type: 11, 8;
       vault, set_vault : 15, 12;
       reserved, _: 31, 16;
    }
    pub fn is_valid(&self) -> bool {
        self.0 != u32::MAX
    }
}

#[repr(u32)]
pub enum Vault {
    KeyVault = 1,
    PcrBank = 2,
    DataVault = 3,
}

impl From<Vault> for u32 {
    fn from(val: Vault) -> u32 {
        match val {
            Vault::KeyVault => 1,
            Vault::PcrBank => 2,
            Vault::DataVault => 3,
        }
    }
}

impl TryFrom<u32> for Vault {
    type Error = ();
    fn try_from(val: u32) -> Result<Self, Self::Error> {
        match val {
            1_u32 => Ok(Vault::KeyVault),
            2_u32 => Ok(Vault::PcrBank),
            3_u32 => Ok(Vault::DataVault),
            _ => Err(()),
        }
    }
}

pub enum DataStore {
    KeyVaultSlot(KeyId),
    //PlatformConfigRegister(PcrId),
    Invalid,
}

impl From<HandOffDataHandle> for u32 {
    fn from(value: HandOffDataHandle) -> u32 {
        value.0
    }
}
#[allow(non_snake_case)]
pub enum DataVaultRegister {
    Sticky32BitReg = 1,
    Sticky384BitReg = 2,
    NonSticky32BitReg = 3,
    NonSticky384BitReg = 4,
}

impl TryInto<DataStore> for HandOffDataHandle {
    type Error = CaliptraError;
    fn try_into(self) -> Result<DataStore, Self::Error> {
        let vault = Vault::try_from(self.vault())
            .map_err(|_| CaliptraError::DRIVER_HANDOFF_INVALID_VAULT)?;
        match vault {
            Vault::KeyVault => Ok(DataStore::KeyVaultSlot(
                KeyId::try_from(self.reg_num() as u8)
                    .map_err(|_| CaliptraError::DRIVER_HANDOFF_INVALID_KEY_ID)?,
            )),
            _ => Err(CaliptraError::DRIVER_BAD_DATASTORE_VAULT_TYPE),
        }
    }
}

impl From<DataStore> for HandOffDataHandle {
    fn from(val: DataStore) -> HandOffDataHandle {
        match val {
            DataStore::KeyVaultSlot(key_id) => {
                let mut me = Self(0);
                me.set_vault(u32::from(Vault::KeyVault));
                me.set_reg_num(key_id.into());
                me
            }
            _ => {
                let mut me = Self(0);
                me.set_vault(0);
                me.set_reg_type(0);
                me.set_reg_num(0);
                me
            }
        }
    }
}

const FHT_RESERVED_SIZE: usize = 1656;

/// The Firmware Handoff Table is a data structure that is resident at a well-known
/// location in DCCM. It is initially populated by ROM and modified by FMC as a way
/// to pass parameters and configuration information from one firmware layer to the next.
const _: () = {
    assert!(size_of::<FirmwareHandoffTable>() == persistent::FHT_SIZE as usize);
    assert!(offset_of!(FirmwareHandoffTable, rom_capabilities) == 388);
    assert!(offset_of!(FirmwareHandoffTable, reserved) == 392);
};
#[repr(C)]
#[derive(Clone, Debug, IntoBytes, FromZeros, Immutable, KnownLayout, Zeroize)]
pub struct FirmwareHandoffTable {
    /// Magic Number marking start of table. Value must be 0x54484643
    /// (‘CFHT’ when viewed as little-endian ASCII).
    pub fht_marker: u32,

    /// Major version of FHT.
    pub fht_major_ver: u16,

    /// Minor version of FHT. Initially written by ROM but may be changed to
    /// a higher version by FMC.
    pub fht_minor_ver: u16,

    /// Physical base address of Manifest in DCCM SRAM.
    pub manifest_load_addr: u32,

    /// Physical base address of FIPS Module in ROM or ICCM SRAM.
    /// May be NULL if there is no discrete module.
    pub fips_fw_load_addr_hdl: HandOffDataHandle,

    /// Index of FMC CDI value in the Key Vault. Value of 0xFF indicates not present.
    pub fmc_cdi_kv_hdl: HandOffDataHandle,

    /// Index of FMC Private Alias Key in the Key Vault.
    pub fmc_ecc_priv_key_kv_hdl: HandOffDataHandle,

    /// Index of FMC Alias MLDSA key pair generation seed in the Key Vault.
    pub fmc_mldsa_keypair_seed_kv_hdl: HandOffDataHandle,

    /// Index of RT CDI value in the Key Vault.
    pub rt_cdi_kv_hdl: HandOffDataHandle,

    /// Index of RT ECC Private Alias Key in the Key Vault.
    pub rt_ecc_priv_key_kv_hdl: HandOffDataHandle,

    /// Index of RT Alias MLDSA key pair generation seed in the Key Vault.
    pub rt_mldsa_keypair_seed_kv_hdl: HandOffDataHandle,

    /// ECC LdevId TBS Address
    pub ecc_ldevid_tbs_addr: u32,

    /// ECC FmcAlias TBS Address
    pub ecc_fmcalias_tbs_addr: u32,

    /// ECC LdevId TBS Size
    pub ecc_ldevid_tbs_size: u16,

    /// ECC FmcAlias TBS Size
    pub ecc_fmcalias_tbs_size: u16,

    /// MLDSA LdevId TBS Address
    pub mldsa_ldevid_tbs_addr: u32,

    /// MLDSA FmcAlias TBS Address
    pub mldsa_fmcalias_tbs_addr: u32,

    /// MLDSA LdevId TBS Size
    pub mldsa_ldevid_tbs_size: u16,

    /// MLDSA FmcAlias TBS Size
    pub mldsa_fmcalias_tbs_size: u16,

    /// PCR log Address
    pub pcr_log_addr: u32,

    /// Last empty PCR log entry slot index
    pub pcr_log_index: u32,

    /// Measurement log Address
    pub meas_log_addr: u32,

    // Last empty measurement log entry slot index
    pub meas_log_index: u32,

    /// Fuse log Address
    pub fuse_log_addr: u32,

    /// RtAlias public key.
    pub rt_dice_ecc_pub_key: Ecc384PubKey,

    /// RtAlias certificate signature.
    pub rt_dice_ecc_sign: Ecc384Signature,

    /// IDevID ECDSA public key
    pub idev_dice_ecdsa_pub_key: Ecc384PubKey,

    /// IDevID MLDSA public key address in DCCM
    pub idev_dice_mldsa_pub_key_load_addr: u32,

    /// Address of RomInfo struct
    pub rom_info_addr: RomAddr<RomInfo>,

    /// ECC RtAlias TBS Size
    pub rtalias_ecc_tbs_size: u16,

    /// Maximum value FW SVN can take.
    pub fw_key_ladder_max_svn: u16,

    /// Index of FW key ladder value in the Key Vault.
    pub fw_key_ladder_kv_hdl: HandOffDataHandle,

    /// ROM-owned capabilities, introduced in FHT 1.1 and preserved by FMC/Runtime.
    /// An all-ones word is uninitialized, not a valid capability bitmap.
    pub rom_capabilities: u32,

    /// Reserved for future use.
    pub reserved: [u8; FHT_RESERVED_SIZE],
}

impl Default for FirmwareHandoffTable {
    fn default() -> Self {
        Self {
            fht_marker: 0,
            fht_major_ver: 0,
            fht_minor_ver: 0,
            manifest_load_addr: FHT_INVALID_ADDRESS,
            fips_fw_load_addr_hdl: FHT_INVALID_HANDLE,
            fmc_cdi_kv_hdl: FHT_INVALID_HANDLE,
            fmc_ecc_priv_key_kv_hdl: FHT_INVALID_HANDLE,
            fmc_mldsa_keypair_seed_kv_hdl: FHT_INVALID_HANDLE,
            rt_cdi_kv_hdl: FHT_INVALID_HANDLE,
            rt_ecc_priv_key_kv_hdl: FHT_INVALID_HANDLE,
            rt_mldsa_keypair_seed_kv_hdl: FHT_INVALID_HANDLE,
            ecc_ldevid_tbs_addr: 0,
            ecc_fmcalias_tbs_addr: 0,
            ecc_ldevid_tbs_size: 0,
            ecc_fmcalias_tbs_size: 0,
            mldsa_ldevid_tbs_addr: 0,
            mldsa_fmcalias_tbs_addr: 0,
            mldsa_ldevid_tbs_size: 0,
            mldsa_fmcalias_tbs_size: 0,
            pcr_log_addr: 0,
            pcr_log_index: 0,
            meas_log_addr: 0,
            meas_log_index: 0,
            fuse_log_addr: 0,
            rt_dice_ecc_pub_key: Ecc384PubKey::default(),
            rt_dice_ecc_sign: Ecc384Signature::default(),
            idev_dice_ecdsa_pub_key: Ecc384PubKey::default(),
            idev_dice_mldsa_pub_key_load_addr: 0,
            rom_info_addr: RomAddr::new(FHT_INVALID_ADDRESS),
            rtalias_ecc_tbs_size: 0,
            fw_key_ladder_max_svn: 0,
            fw_key_ladder_kv_hdl: HandOffDataHandle(0),
            rom_capabilities: 0,
            reserved: [0u8; FHT_RESERVED_SIZE],
        }
    }
}

/// Print the Firmware Handoff Table.
pub fn print_fht(fht: &FirmwareHandoffTable) {
    crate::cprintln!("Firmware Handoff Table");
    crate::cprintln!("----------------------");
    crate::cprintln!("FHT Marker: 0x{:08x}", fht.fht_marker);
    crate::cprintln!("FHT Major Version: {}", fht.fht_major_ver);
    crate::cprintln!("FHT Minor Version: {}", fht.fht_minor_ver);
    crate::cprintln!("ROM Capabilities: 0x{:08x}", fht.rom_capabilities);
    crate::cprintln!("Manifest Load Address: 0x{:08x}", fht.manifest_load_addr);
    crate::cprintln!(
        "FIPS FW Load Address: 0x{:08x}",
        fht.fips_fw_load_addr_hdl.0
    );
    crate::cprintln!("FMC CDI KV Handle: 0x{:08x}", fht.fmc_cdi_kv_hdl.0);
    crate::cprintln!(
        "FMC ECC Private Key KV Handle: 0x{:08x}",
        fht.fmc_ecc_priv_key_kv_hdl.0
    );
    crate::cprintln!(
        "FMC MLDSA Key Pair Generation Seed KV Handle: 0x{:08x}",
        fht.fmc_mldsa_keypair_seed_kv_hdl.0
    );
    crate::cprintln!("RT CDI KV Handle: 0x{:08x}", fht.rt_cdi_kv_hdl.0);
    crate::cprintln!(
        "RT ECC Private Key KV Handle: 0x{:08x}",
        fht.rt_ecc_priv_key_kv_hdl.0
    );
    crate::cprintln!(
        "RT MLDSA Key Pair Generation Seed KV Handle: 0x{:08x}",
        fht.rt_mldsa_keypair_seed_kv_hdl.0
    );

    crate::cprintln!(
        "IdevId MLDSA Public Key Address: 0x{:08x}",
        fht.idev_dice_mldsa_pub_key_load_addr
    );
    crate::cprintln!("LdevId TBS Address: 0x{:08x}", fht.ecc_ldevid_tbs_addr);
    crate::cprintln!("LdevId TBS Size: {} bytes", fht.ecc_ldevid_tbs_size);
    crate::cprintln!("FmcAlias TBS Address: 0x{:08x}", fht.ecc_fmcalias_tbs_addr);
    crate::cprintln!("FmcAlias TBS Size: {} bytes", fht.ecc_fmcalias_tbs_size);
    crate::cprintln!("RtAlias TBS Size: {} bytes", fht.rtalias_ecc_tbs_size);
    crate::cprintln!("PCR log Address: 0x{:08x}", fht.pcr_log_addr);
    crate::cprintln!("PCR log Index: {}", fht.pcr_log_index);
    crate::cprintln!("Measurement log Address: {}", fht.meas_log_addr);
    crate::cprintln!("Measurement log Index: {}", fht.meas_log_index);
    crate::cprintln!("Fuse log Address: 0x{:08x}", fht.fuse_log_addr);
}

impl FirmwareHandoffTable {
    /// Check a ROM capability only when its field is present and initialized.
    #[inline(never)]
    pub fn has_rom_capability(&self, capability: u32) -> bool {
        self.fht_major_ver == FHT_MAJOR_VERSION
            && self.fht_minor_ver >= FHT_MINOR_VERSION_ROM_CAPABILITIES
            && self.fht_minor_ver != u16::MAX
            && self.rom_capabilities != u32::MAX
            && self.rom_capabilities & capability == capability
    }

    /// Perform validity check of the table's data.
    /// The fields below should have been populated by ROM with
    /// valid data before it transfers control to mutable code.
    /// This function can only be called from non test case environment
    /// as this function accesses the registers to get the reset_reason.
    pub fn is_valid(&self) -> bool {
        let reset_reason = soc_ifc::reset_reason();

        let mut valid = self.fht_marker == FHT_MARKER
            && self.fmc_cdi_kv_hdl != FHT_INVALID_HANDLE
            && self.manifest_load_addr != FHT_INVALID_ADDRESS
            // This is for Gen1 POR.
            && self.fips_fw_load_addr_hdl == FHT_INVALID_HANDLE
            && self.ecc_ldevid_tbs_addr != 0
            && self.ecc_fmcalias_tbs_addr != 0
            && self.pcr_log_addr != 0
            && self.meas_log_addr != 0
            && self.fuse_log_addr != 0
            && self.rom_info_addr.is_valid();

        if valid
            && reset_reason == ResetReason::ColdReset
            && (self.ecc_ldevid_tbs_size == 0 || self.ecc_fmcalias_tbs_size == 0)
        {
            valid = false;
        }

        valid
    }
}

#[cfg(all(test, target_family = "unix"))]
mod tests {
    use super::*;
    use core::mem;
    const FHT_SIZE: usize = 2048;
    // FMC Alias handles must name temporary slots, not the hardware-fixed PCR slots.
    const KEY_ID_FMC_ECDSA_PRIV_KEY: KeyId = KeyId::KeyId13;
    const KEY_ID_FMC_MLDSA_KEYPAIR_SEED: KeyId = KeyId::KeyId14;

    fn fmc_ecc_priv_key_store() -> HandOffDataHandle {
        HandOffDataHandle(((Vault::KeyVault as u32) << 12) | KEY_ID_FMC_ECDSA_PRIV_KEY as u32)
    }

    fn fmc_ecc_priv_key(fht: &FirmwareHandoffTable) -> KeyId {
        let ds: DataStore = fht.fmc_ecc_priv_key_kv_hdl.try_into().unwrap();

        match ds {
            DataStore::KeyVaultSlot(key_id) => key_id,
            _ => panic!("Invalid FMC ECC private key store"),
        }
    }

    fn fmc_mldsa_keypair_seed_store() -> HandOffDataHandle {
        HandOffDataHandle(((Vault::KeyVault as u32) << 12) | KEY_ID_FMC_MLDSA_KEYPAIR_SEED as u32)
    }

    fn fmc_mldsa_keypair_seed_key(fht: &FirmwareHandoffTable) -> KeyId {
        let ds: DataStore = fht.fmc_mldsa_keypair_seed_kv_hdl.try_into().unwrap();

        match ds {
            DataStore::KeyVaultSlot(key_id) => key_id,
            _ => panic!("Invalid FMC key pair generation seed store"),
        }
    }

    #[test]
    fn test_fht_is_valid() {
        let fht = crate::hand_off::FirmwareHandoffTable::default();

        let valid = fht.fht_marker == FHT_MARKER
            && fht.fmc_cdi_kv_hdl != FHT_INVALID_HANDLE
            && fht.manifest_load_addr != FHT_INVALID_ADDRESS
            // This is for Gen1 POR.
            && fht.fips_fw_load_addr_hdl == FHT_INVALID_HANDLE
            && fht.ecc_ldevid_tbs_size == 0
            && fht.ecc_fmcalias_tbs_size == 0
            && fht.rtalias_ecc_tbs_size == 0
            && fht.ecc_ldevid_tbs_addr != 0
            && fht.ecc_fmcalias_tbs_addr != 0
            && fht.pcr_log_addr != 0
            && fht.meas_log_addr != 0
            && fht.fuse_log_addr != 0;

        assert!(!valid);
        assert_eq!(FHT_SIZE, mem::size_of::<FirmwareHandoffTable>());
        assert_eq!(fht.rom_capabilities, 0);
    }

    #[test]
    fn test_fht_layout() {
        assert_eq!(mem::size_of::<FirmwareHandoffTable>(), FHT_SIZE);
        assert_eq!(mem::offset_of!(FirmwareHandoffTable, fmc_cdi_kv_hdl), 16);
        assert_eq!(
            mem::offset_of!(FirmwareHandoffTable, fmc_ecc_priv_key_kv_hdl),
            20
        );
        assert_eq!(
            mem::offset_of!(FirmwareHandoffTable, fmc_mldsa_keypair_seed_kv_hdl),
            24
        );
        assert_eq!(
            mem::offset_of!(FirmwareHandoffTable, fw_key_ladder_kv_hdl),
            384
        );
        assert_eq!(mem::offset_of!(FirmwareHandoffTable, rom_capabilities), 388);
        assert_eq!(mem::offset_of!(FirmwareHandoffTable, reserved), 392);
    }

    #[test]
    fn test_fht_rom_capabilities() {
        for (major, minor, capabilities, supported) in [
            (1, 0, 0, false),
            (1, 0, ROM_CAP_DEDICATED_PCR_KEYS, false),
            (1, 1, 0, false),
            (1, 1, ROM_CAP_DEDICATED_PCR_KEYS, true),
            (1, 1, ROM_CAP_DEDICATED_PCR_KEYS | (1 << 31), true),
            (1, 1, ROM_CAP_SOFT_ARB_SVN, false),
            (1, 1, u32::MAX, false),
            (1, 2, ROM_CAP_DEDICATED_PCR_KEYS, true),
            (1, u16::MAX, ROM_CAP_DEDICATED_PCR_KEYS, false),
            (2, 1, ROM_CAP_DEDICATED_PCR_KEYS, false),
        ] {
            let fht = FirmwareHandoffTable {
                fht_major_ver: major,
                fht_minor_ver: minor,
                rom_capabilities: capabilities,
                ..Default::default()
            };
            assert_eq!(
                fht.has_rom_capability(ROM_CAP_DEDICATED_PCR_KEYS),
                supported,
                "FHT {major}.{minor} capabilities {capabilities:#010x}"
            );
        }

        let fht_soft_arb = FirmwareHandoffTable {
            fht_major_ver: FHT_MAJOR_VERSION,
            fht_minor_ver: FHT_MINOR_VERSION,
            rom_capabilities: ROM_CAP_DEDICATED_PCR_KEYS | ROM_CAP_SOFT_ARB_SVN,
            ..Default::default()
        };
        assert!(fht_soft_arb.has_rom_capability(ROM_CAP_DEDICATED_PCR_KEYS));
        assert!(fht_soft_arb.has_rom_capability(ROM_CAP_SOFT_ARB_SVN));
    }

    #[test]
    fn test_fmc_ecc_priv_key_store() {
        let fht = crate::hand_off::FirmwareHandoffTable {
            fmc_ecc_priv_key_kv_hdl: fmc_ecc_priv_key_store(),
            ..Default::default()
        };
        // Check that the key is stored in the KeyVault.
        assert_eq!(fht.fmc_ecc_priv_key_kv_hdl.vault(), Vault::KeyVault as u32);
        // Check the key slot is correct
        assert_eq!(
            fht.fmc_ecc_priv_key_kv_hdl.reg_num(),
            KEY_ID_FMC_ECDSA_PRIV_KEY.into()
        );

        assert_eq!(fmc_ecc_priv_key(&fht), KEY_ID_FMC_ECDSA_PRIV_KEY);
    }

    #[test]
    fn test_fmc_mldsa_keypair_seed_store() {
        let fht = crate::hand_off::FirmwareHandoffTable {
            fmc_mldsa_keypair_seed_kv_hdl: fmc_mldsa_keypair_seed_store(),
            ..Default::default()
        };
        // Check that the key is stored in the KeyVault.
        assert_eq!(
            fht.fmc_mldsa_keypair_seed_kv_hdl.vault(),
            Vault::KeyVault as u32
        );
        // Check the key slot is correct
        assert_eq!(
            fht.fmc_mldsa_keypair_seed_kv_hdl.reg_num(),
            KEY_ID_FMC_MLDSA_KEYPAIR_SEED.into()
        );

        assert_eq!(
            fmc_mldsa_keypair_seed_key(&fht),
            KEY_ID_FMC_MLDSA_KEYPAIR_SEED
        );
    }
}
