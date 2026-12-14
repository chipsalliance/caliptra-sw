/*++
Licensed under the Apache-2.0 license.

File Name:

    pcr.rs

Abstract:

    PCR-related types.

--*/

use crate::PcrId;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};
use zeroize::Zeroize;

pub const PCR_ID_FMC_CURRENT: PcrId = PcrId::PcrId0;
pub const PCR_ID_FMC_JOURNEY: PcrId = PcrId::PcrId1;
pub const PCR_ID_STASH_MEASUREMENT: PcrId = PcrId::PcrId31;

// PcrLogEntryId identifies the PCR entry and, for pre-2.2 ROMs whose
// `PcrLogEntry::data_len` bytes were `reserved0`, the legacy byte length of
// `PcrLogEntry::pcr_data`.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcrLogEntryId {
    Invalid = 0,
    DeviceStatus = 1,         // data size = 9 (<2.0), 17 (2.0..=2.1.2), 18 (2.1.3+)
    VendorPubKeyInfoHash = 2, // data size = 48 bytes
    OwnerPubKeyHash = 3,      // data size = 48 bytes
    FmcTci = 4,               // data size = 48 bytes
    StashMeasurement = 5,     // data size = 48 bytes
    RtTci = 6,                // data size = 48 bytes
    FwImageManifest = 7,      // data size = 48 bytes
}

// Encoded `CPTRA_FW_REV_ID[0][15:0]` ROM revisions:
// `(major << 11) | (minor << 6) | patch`.
pub const ROM_VERSION_2_0_0: u16 = 0x1000;
pub const ROM_VERSION_2_1_2: u16 = 0x1042;
pub const ROM_VERSION_2_2_0: u16 = 0x1080;

impl From<u16> for PcrLogEntryId {
    /// Converts to this type from the input type.
    fn from(id: u16) -> PcrLogEntryId {
        match id {
            1 => PcrLogEntryId::DeviceStatus,
            2 => PcrLogEntryId::VendorPubKeyInfoHash,
            3 => PcrLogEntryId::OwnerPubKeyHash,
            4 => PcrLogEntryId::FmcTci,
            5 => PcrLogEntryId::StashMeasurement,
            6 => PcrLogEntryId::RtTci,
            7 => PcrLogEntryId::FwImageManifest,
            _ => PcrLogEntryId::Invalid,
        }
    }
}

/// PCR log entry
#[repr(C)]
#[derive(IntoBytes, Clone, Copy, Debug, Default, FromBytes, Immutable, KnownLayout, Zeroize)]
pub struct PcrLogEntry {
    /// Entry identifier
    pub id: u16,

    /// Measured data length in bytes (populated on Caliptra 2.2+; `reserved0` on pre-2.2 ROMs).
    pub data_len: u16,

    /// Bitmask indicating the PCRs to which the data is being extended to.
    pub pcr_ids: u32,

    // PCR data
    pub pcr_data: [u32; 12],
}

impl PcrLogEntry {
    /// Returns the measured byte slice for this entry under the Caliptra 2.2+ contract
    /// (explicit `data_len` in `1..=48` for valid entries, `0` for `Invalid`).
    ///
    /// Use [`Self::measured_data_for_rom`] when replaying logs produced by pre-2.2 ROMs.
    pub fn measured_data(&self) -> Option<&[u8]> {
        self.measured_data_for_rom(ROM_VERSION_2_2_0)
    }

    /// Returns the measured byte slice for this entry given the producing ROM's
    /// `CPTRA_FW_REV_ID[0][15:0]` revision.
    ///
    /// - ROM >= 2.2.0 (`0x1080`): uses `self.data_len` strictly (`1..=48` for non-`Invalid`,
    ///   `0` for `Invalid`); returns `None` if zero or out of range.
    /// - ROM < 2.2.0: ignores `self.data_len` (which was `reserved0`) and derives the length
    ///   from `self.id` and `rom_fw_rev_id`.
    pub fn measured_data_for_rom(&self, rom_fw_rev_id: u16) -> Option<&[u8]> {
        let bytes = self.pcr_data.as_bytes();
        if rom_fw_rev_id >= ROM_VERSION_2_2_0 {
            if self.id == PcrLogEntryId::Invalid as u16 {
                return if self.data_len == 0 { Some(&[]) } else { None };
            }
            let data_len = self.data_len as usize;
            if data_len == 0 || data_len > bytes.len() {
                return None;
            }
            return Some(&bytes[..data_len]);
        }

        if self.id == PcrLogEntryId::Invalid as u16 {
            return Some(&[]);
        }
        let data_len = match PcrLogEntryId::from(self.id) {
            PcrLogEntryId::Invalid => return None,
            PcrLogEntryId::DeviceStatus => {
                if rom_fw_rev_id < ROM_VERSION_2_0_0 {
                    9
                } else if rom_fw_rev_id <= ROM_VERSION_2_1_2 {
                    17
                } else {
                    18
                }
            }
            PcrLogEntryId::VendorPubKeyInfoHash
            | PcrLogEntryId::OwnerPubKeyHash
            | PcrLogEntryId::FmcTci
            | PcrLogEntryId::StashMeasurement
            | PcrLogEntryId::RtTci
            | PcrLogEntryId::FwImageManifest => 48,
        };

        Some(&bytes[..data_len])
    }
}

/// Measurement log entry
#[repr(C)]
#[derive(IntoBytes, Clone, Copy, Debug, Default, FromBytes, Immutable, KnownLayout, Zeroize)]
pub struct MeasurementLogEntry {
    pub pcr_entry: PcrLogEntry,
    pub metadata: [u8; 4],
    pub context: [u32; 12],
    pub svn: u32,
    pub reserved0: [u8; 4],
}

pub const RT_FW_CURRENT_PCR: PcrId = PcrId::PcrId2;
pub const RT_FW_JOURNEY_PCR: PcrId = PcrId::PcrId3;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pcr_log_entry_measured_data() {
        let mut entry = PcrLogEntry {
            id: PcrLogEntryId::DeviceStatus as u16,
            data_len: 18,
            pcr_ids: 0x3,
            pcr_data: [0xAABB_0055; 12],
        };
        assert_eq!(entry.measured_data().map(<[u8]>::len), Some(18));
        assert_eq!(
            entry
                .measured_data_for_rom(ROM_VERSION_2_2_0)
                .map(<[u8]>::len),
            Some(18)
        );

        // 2.2+ rejects missing (zero) or oversized data_len without fallback/clamping.
        entry.data_len = 0;
        assert_eq!(entry.measured_data(), None);
        entry.data_len = 49;
        assert_eq!(entry.measured_data(), None);

        // Forward-compatible unknown ID on 2.2+ uses explicit data_len, rejects 0/oversized.
        entry.id = 99;
        entry.data_len = 6;
        assert_eq!(entry.measured_data().map(<[u8]>::len), Some(6));
        entry.data_len = 0;
        assert_eq!(entry.measured_data(), None);
        entry.data_len = 49;
        assert_eq!(entry.measured_data(), None);

        // Invalid ID on 2.2+ yields empty slice when data_len == 0, rejects nonzero data_len.
        entry.id = PcrLogEntryId::Invalid as u16;
        entry.data_len = 0;
        assert_eq!(entry.measured_data(), Some(&[][..]));
        entry.data_len = 4;
        assert_eq!(entry.measured_data(), None);

        // Pre-2.2 ROMs ignore `data_len` (which was `reserved0`) and derive length by ROM rev.
        entry.id = PcrLogEntryId::DeviceStatus as u16;
        entry.data_len = 0x1234;
        assert_eq!(
            entry.measured_data_for_rom(0x0800).map(<[u8]>::len),
            Some(9)
        );
        assert_eq!(
            entry
                .measured_data_for_rom(ROM_VERSION_2_0_0)
                .map(<[u8]>::len),
            Some(17)
        );
        assert_eq!(
            entry
                .measured_data_for_rom(ROM_VERSION_2_1_2)
                .map(<[u8]>::len),
            Some(17)
        );
        assert_eq!(
            entry
                .measured_data_for_rom(ROM_VERSION_2_1_2 + 1)
                .map(<[u8]>::len),
            Some(18)
        );

        // Pre-2.2 hash entries are 48 bytes regardless of reserved0; unknown IDs return None.
        entry.id = PcrLogEntryId::StashMeasurement as u16;
        assert_eq!(
            entry
                .measured_data_for_rom(ROM_VERSION_2_1_2 + 1)
                .map(<[u8]>::len),
            Some(48)
        );
        entry.id = 99;
        assert_eq!(entry.measured_data_for_rom(ROM_VERSION_2_1_2 + 1), None);
        entry.id = PcrLogEntryId::Invalid as u16;
        assert_eq!(
            entry.measured_data_for_rom(ROM_VERSION_2_1_2 + 1),
            Some(&[][..])
        );
    }
}
