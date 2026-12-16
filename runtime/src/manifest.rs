/*++

Licensed under the Apache-2.0 license.

File Name:

    manifest.rs

Abstract:

    File contains utilities related to the auth manifest.

--*/

use caliptra_auth_man_types::{
    AuthManifestImageMetadata, AuthManifestImageMetadataCollection, ImageMetadataFlags,
    OwnerAuthManifestImageMetadataCollection, AUTH_MANIFEST_UEID_FW_ID, MCU_RUNTIME_SVN_MAX,
};
use caliptra_cfi_derive::cfi_mod_fn;
use caliptra_cfi_lib::{
    cfi_assert, cfi_assert_bool, cfi_assert_eq, cfi_assert_ge, cfi_assert_le, cfi_launder,
};
use caliptra_common::mailbox_api::{ActivateFirmwareReq, AuthManifestSource};
use caliptra_drivers::{CaliptraError, CaliptraResult, Lifecycle, SocIfc};

#[cfg_attr(feature = "cfi", cfi_mod_fn)]
#[inline(never)]
pub(crate) fn verify_mcu_runtime_svn(
    soc_ifc: &SocIfc,
    metadata: &AuthManifestImageMetadata,
) -> CaliptraResult<()> {
    if metadata.fw_id != ActivateFirmwareReq::MCU_IMAGE_ID {
        return Ok(());
    }

    let svn = ImageMetadataFlags(metadata.flags).mcu_runtime_svn();
    if cfi_launder(svn) > MCU_RUNTIME_SVN_MAX {
        return Err(CaliptraError::RUNTIME_MCU_RUNTIME_SVN_GREATER_THAN_MAX);
    }
    cfi_assert_le(svn, MCU_RUNTIME_SVN_MAX);

    if cfi_launder(soc_ifc.lifecycle() as u32) == Lifecycle::Unprovisioned as u32 {
        cfi_assert_eq(soc_ifc.lifecycle() as u32, Lifecycle::Unprovisioned as u32);
        return Ok(());
    }
    if cfi_launder(soc_ifc.fuse_bank().anti_rollback_disable()) {
        cfi_assert!(soc_ifc.fuse_bank().anti_rollback_disable());
        return Ok(());
    }

    if cfi_launder(svn) < soc_ifc.fuse_bank().mcu_runtime_fuse_svn() {
        return Err(CaliptraError::RUNTIME_MCU_RUNTIME_SVN_LESS_THAN_MIN);
    }
    cfi_assert_ge(svn, soc_ifc.fuse_bank().mcu_runtime_fuse_svn());
    Ok(())
}

#[inline(never)]
pub(crate) fn verify_mcu_runtime_svn_in_list(
    soc_ifc: &SocIfc,
    slice: &[AuthManifestImageMetadata],
) -> CaliptraResult<()> {
    for metadata in slice {
        if metadata.fw_id == ActivateFirmwareReq::MCU_IMAGE_ID {
            return verify_mcu_runtime_svn(soc_ifc, metadata);
        }
    }
    Ok(())
}

/// Search for an active metadata entry in the sorted `AuthManifestImageMetadataCollection` that matches the firmware ID.
///
/// This function performs a binary search on the active entries in the `image_metadata_list` of the provided `AuthManifestImageMetadataCollection`.
/// It compares the firmware ID (`fw_id`) of each metadata entry with the provided `cmd_fw_id`.
///
/// # Arguments
///
/// * `auth_manifest_image_metadata_col` - A reference to the `AuthManifestImageMetadataCollection` containing the metadata entries.
/// * `cmd_fw_id` - The firmware ID from the command to search for.
///
/// # Returns
///
/// * `Option<&AuthManifestImageMetadata>` - Returns `Some(&AuthManifestImageMetadata)` if a matching entry is found,
///   otherwise returns `None`.
///
#[inline(never)]
pub fn find_metadata_entry(
    auth_manifest_image_metadata_col: &AuthManifestImageMetadataCollection,
    cmd_fw_id: u32,
) -> Option<&AuthManifestImageMetadata> {
    if cmd_fw_id == AUTH_MANIFEST_UEID_FW_ID {
        return None;
    }

    let image_metadata_list = auth_manifest_image_metadata_col
        .image_metadata_list
        .get(..auth_manifest_image_metadata_col.entry_count as usize)?;

    image_metadata_list
        .binary_search_by(|metadata| metadata.fw_id.cmp(&cmd_fw_id))
        .ok()
        .and_then(|index| image_metadata_list.get(index))
}

/// Search for a metadata entry in the sorted owner-only
/// `OwnerAuthManifestImageMetadataCollection` that matches the
/// firmware ID. Mirrors [`find_metadata_entry`] but operates on the
/// owner-only IMC populated by `SET_OWNER_AUTH_MANIFEST`.
///
/// Restricted to the `entry_count` prefix to avoid matching
/// zero-initialized tail entries (the owner-only collection uses a
/// distinct lookup path so this stricter behavior cannot regress
/// callers of the legacy [`find_metadata_entry`]).
#[inline(never)]
pub fn find_owner_metadata_entry(
    owner_auth_manifest_image_metadata_col: &OwnerAuthManifestImageMetadataCollection,
    cmd_fw_id: u32,
) -> Option<&AuthManifestImageMetadata> {
    let count = owner_auth_manifest_image_metadata_col.entry_count as usize;
    let list = owner_auth_manifest_image_metadata_col
        .image_metadata_list
        .get(..count)?;
    list.binary_search_by(|metadata| metadata.fw_id.cmp(&cmd_fw_id))
        .ok()
        .map(|index| &list[index])
}

/// Search the metadata collection selected by the manifest-source flag bits.
pub fn find_metadata_entry_by_type<'a>(
    auth_manifest_image_metadata_col: &'a AuthManifestImageMetadataCollection,
    owner_auth_manifest_image_metadata_col: &'a OwnerAuthManifestImageMetadataCollection,
    cmd_fw_id: u32,
    manifest_source: AuthManifestSource,
) -> Option<&'a AuthManifestImageMetadata> {
    match manifest_source {
        AuthManifestSource::VendorOwner => {
            find_metadata_entry(auth_manifest_image_metadata_col, cmd_fw_id)
        }
        AuthManifestSource::Owner => {
            find_owner_metadata_entry(owner_auth_manifest_image_metadata_col, cmd_fw_id)
        }
    }
}

/// Return whether two firmware-ID-sorted metadata lists contain the same ID.
pub fn sorted_metadata_lists_overlap(
    first: &[AuthManifestImageMetadata],
    second: &[AuthManifestImageMetadata],
) -> bool {
    let (mut first_index, mut second_index) = (0, 0);

    while first_index < first.len() && second_index < second.len() {
        match first[first_index].fw_id.cmp(&second[second_index].fw_id) {
            core::cmp::Ordering::Less => first_index += 1,
            core::cmp::Ordering::Greater => second_index += 1,
            core::cmp::Ordering::Equal => return true,
        }
    }

    false
}

#[cfg(test)]
mod test {
    use super::*;

    fn entry(fw_id: u32) -> AuthManifestImageMetadata {
        AuthManifestImageMetadata {
            fw_id,
            ..Default::default()
        }
    }

    #[test]
    fn find_owner_metadata_entry_hit_and_miss() {
        let mut col = OwnerAuthManifestImageMetadataCollection {
            entry_count: 3,
            ..Default::default()
        };
        col.image_metadata_list[0] = entry(2);
        col.image_metadata_list[1] = entry(5);
        col.image_metadata_list[2] = entry(9);
        // populated entries
        assert_eq!(find_owner_metadata_entry(&col, 2).unwrap().fw_id, 2);
        assert_eq!(find_owner_metadata_entry(&col, 5).unwrap().fw_id, 5);
        assert_eq!(find_owner_metadata_entry(&col, 9).unwrap().fw_id, 9);
        // miss
        assert!(find_owner_metadata_entry(&col, 7).is_none());
    }

    #[test]
    fn find_owner_metadata_entry_ignores_tail_zero_entries() {
        // entry_count=1 means the tail (all-zero `fw_id == 0`) must
        // not be matched even though the search key is 0.
        let mut col = OwnerAuthManifestImageMetadataCollection {
            entry_count: 1,
            ..Default::default()
        };
        col.image_metadata_list[0] = entry(42);
        assert!(find_owner_metadata_entry(&col, 0).is_none());
        assert_eq!(find_owner_metadata_entry(&col, 42).unwrap().fw_id, 42);
    }

    #[test]
    fn find_owner_metadata_entry_empty_collection() {
        let col = OwnerAuthManifestImageMetadataCollection::default();
        assert!(find_owner_metadata_entry(&col, 0).is_none());
        assert!(find_owner_metadata_entry(&col, 100).is_none());
    }

    #[test]
    fn find_metadata_entry_by_type_selects_manifest() {
        let mut auth_col = AuthManifestImageMetadataCollection {
            entry_count: 1,
            ..Default::default()
        };
        auth_col.image_metadata_list[0] = entry(5);
        let mut owner_col = OwnerAuthManifestImageMetadataCollection {
            entry_count: 1,
            ..Default::default()
        };
        owner_col.image_metadata_list[0] = entry(9);

        let vendor_entry =
            find_metadata_entry_by_type(&auth_col, &owner_col, 5, AuthManifestSource::VendorOwner)
                .unwrap();
        assert_eq!(vendor_entry.fw_id, 5);
        assert!(find_metadata_entry_by_type(
            &auth_col,
            &owner_col,
            9,
            AuthManifestSource::VendorOwner,
        )
        .is_none());

        let owner_entry =
            find_metadata_entry_by_type(&auth_col, &owner_col, 9, AuthManifestSource::Owner)
                .unwrap();
        assert_eq!(owner_entry.fw_id, 9);
        assert!(
            find_metadata_entry_by_type(&auth_col, &owner_col, 5, AuthManifestSource::Owner,)
                .is_none()
        );
    }

    #[test]
    fn sorted_metadata_lists_overlap_detects_collision() {
        let first = [entry(1), entry(5), entry(9)];
        let second = [entry(2), entry(5), entry(10)];
        assert!(sorted_metadata_lists_overlap(&first, &second));
    }

    #[test]
    fn sorted_metadata_lists_overlap_accepts_disjoint_lists() {
        let first = [entry(1), entry(5), entry(9)];
        let second = [entry(2), entry(6), entry(10)];
        assert!(!sorted_metadata_lists_overlap(&first, &second));
        assert!(!sorted_metadata_lists_overlap(&first, &[]));
    }

    #[test]
    fn original_manifest_lookup_ignores_ueid_entry() {
        let mut col = AuthManifestImageMetadataCollection {
            entry_count: 1,
            ..Default::default()
        };
        col.image_metadata_list[0] = entry(AUTH_MANIFEST_UEID_FW_ID);

        assert!(find_metadata_entry(&col, AUTH_MANIFEST_UEID_FW_ID).is_none());
    }

    #[test]
    fn owner_manifest_lookup_does_not_interpret_ueid_id() {
        let mut col = OwnerAuthManifestImageMetadataCollection {
            entry_count: 1,
            ..Default::default()
        };
        col.image_metadata_list[0] = entry(AUTH_MANIFEST_UEID_FW_ID);

        assert_eq!(
            find_owner_metadata_entry(&col, AUTH_MANIFEST_UEID_FW_ID)
                .unwrap()
                .fw_id,
            AUTH_MANIFEST_UEID_FW_ID
        );
    }
}
