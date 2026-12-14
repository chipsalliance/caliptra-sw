/*++

Licensed under the Apache-2.0 license.

File Name:

    authorize_and_stash.rs

Abstract:

    File contains AUTHORIZE_AND_STASH mailbox command.

--*/

use crate::manifest::{find_metadata_entry_by_type, verify_mcu_runtime_svn};
use crate::stash_measurement::CaliptraManagedContextAccess;
use crate::{mutrefbytes, Drivers, PauserPrivileges, StashMeasurementCmd};
use caliptra_auth_man_types::ImageMetadataFlags;
use caliptra_cfi_derive::cfi_impl_fn;
use caliptra_cfi_lib::{cfi_assert, cfi_assert_bool, cfi_launder};
use caliptra_common::mailbox_api::{
    ActivateFirmwareReq, AuthAndStashFlags, AuthManifestSource, AuthorizeAndStashReq,
    AuthorizeAndStashResp, AuthorizeAndStashResult, ImageHashSource, MailboxRespHeader,
};
use caliptra_dpe::error::DpeErrorCode;
use caliptra_drivers::{cprintln, AesDmaMode, DmaRecovery};
use caliptra_drivers::{Array4x12, AxiAddr, CaliptraError, CaliptraResult};
use zerocopy::FromBytes;

pub const IMAGE_AUTHORIZED: u32 = AuthorizeAndStashResult::AuthorizedVendorOwner as u32; // Either FW ID and image digest matched or 'ignore_auth_check' is set for the FW ID.
pub const IMAGE_NOT_AUTHORIZED: u32 = AuthorizeAndStashResult::NotAuthorized as u32; // FW ID not found in the image metadata entry collection.
pub const IMAGE_HASH_MISMATCH: u32 = AuthorizeAndStashResult::HashMismatch as u32; // FW ID matched, but image digest mismatched.

// Provenance-tagged authorization result codes.
//
// `IMAGE_AUTHORIZED` is preserved (value `0xDEADC0DE`) for backwards
// compatibility and is aliased as `IMAGE_AUTHORIZED_VENDOR_OWNER` to
// indicate that the matching IME came from the vendor + owner
// collection (loaded via `SET_AUTH_MANIFEST`).
//
// `IMAGE_AUTHORIZED_OWNER_ONLY` is a new value returned when the
// matching IME came from the owner-only collection (loaded via
// `SET_OWNER_AUTH_MANIFEST`). It allows downstream attestation
// consumers to distinguish the two trust models without out-of-band
// context. The `auth_req_result` field of `AuthorizeAndStashResp` is
// unchanged in width; only the value space is extended.
pub const IMAGE_AUTHORIZED_VENDOR_OWNER: u32 = IMAGE_AUTHORIZED;
pub const IMAGE_AUTHORIZED_OWNER_ONLY: u32 = AuthorizeAndStashResult::AuthorizedOwnerOnly as u32;

pub struct AuthorizeAndStashCmd;
impl AuthorizeAndStashCmd {
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    #[inline(never)]
    pub(crate) fn execute(
        drivers: &mut Drivers,
        cmd_args: &[u8],
        resp: &mut [u8],
    ) -> CaliptraResult<usize> {
        let caller_privilege_level = drivers.caller_privilege_level();
        let locality = drivers.mbox.id();

        if let Ok(cmd) = AuthorizeAndStashReq::ref_from_bytes(cmd_args) {
            let auth_and_stash_flags: AuthAndStashFlags = cmd.flags.into();
            // PL1 callers may only use AUTHORIZE_AND_STASH with SKIP_STASH set;
            // stashing into DPE requires PL0.
            if caller_privilege_level == PauserPrivileges::PL1
                && !auth_and_stash_flags.contains(AuthAndStashFlags::SKIP_STASH)
            {
                return Err(CaliptraError::RUNTIME_INCORRECT_PAUSER_PRIVILEGE_LEVEL);
            }
            let resp = mutrefbytes::<AuthorizeAndStashResp>(resp)?;
            resp.hdr = MailboxRespHeader::default();
            resp.auth_req_result = Self::authorize_and_stash(drivers, cmd, locality)?;
            Ok(core::mem::size_of::<AuthorizeAndStashResp>())
        } else {
            Err(CaliptraError::RUNTIME_INSUFFICIENT_MEMORY)
        }
    }

    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    #[inline(never)]
    pub(crate) fn authorize_and_stash(
        drivers: &mut Drivers,
        cmd: &AuthorizeAndStashReq,
        locality: u32,
    ) -> CaliptraResult<u32> {
        let mut stash_measurement = [0u8; 48];
        let (auth_result, svn) = Self::authorize_image(drivers, cmd, &mut stash_measurement)?;

        // Stash the measurement if the image is authorized (vendor+owner
        // or owner-only).
        let flags: AuthAndStashFlags = cmd.flags.into();
        if (auth_result == IMAGE_AUTHORIZED_VENDOR_OWNER
            || auth_result == IMAGE_AUTHORIZED_OWNER_ONLY)
            && !flags.contains(AuthAndStashFlags::SKIP_STASH)
        {
            let dpe_result = StashMeasurementCmd::stash_measurement(
                drivers,
                &cmd.fw_id,
                &stash_measurement,
                svn,
                drivers.caller_privilege_level(),
                locality,
                // Only reachable once `authorize_image` matched this image
                // against the signed SoC manifest, so the measurement is
                // verified even when the request came from the mailbox.
                CaliptraManagedContextAccess::Allowed,
            )?;
            if dpe_result != DpeErrorCode::NoError {
                drivers
                    .soc_ifc
                    .set_fw_extended_error(dpe_result.get_error_code());

                Err(CaliptraError::RUNTIME_AUTH_AND_STASH_MEASUREMENT_DPE_ERROR)?;
            }
        }

        Ok(auth_result)
    }

    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    #[inline(never)]
    pub(crate) fn authorize_image(
        drivers: &mut Drivers,
        cmd: &AuthorizeAndStashReq,
        stash_measurement: &mut [u8; 48],
    ) -> CaliptraResult<(u32, u32)> {
        let source = ImageHashSource::from(cmd.source);
        if source == ImageHashSource::Invalid {
            Err(CaliptraError::RUNTIME_AUTH_AND_STASH_UNSUPPORTED_IMAGE_SOURCE)?;
        }

        let persistent_data = drivers.persistent_data.get();
        let dma_image = DmaRecovery::new(
            drivers.soc_ifc.recovery_interface_base_addr().into(),
            drivers.soc_ifc.caliptra_base_axi_addr().into(),
            drivers.soc_ifc.mci_base_addr().into(),
            &drivers.dma,
        );
        let auth_manifest_image_metadata_col = &persistent_data.fw.auth_manifest_image_metadata_col;
        let owner_auth_manifest_image_metadata_col =
            &persistent_data.fw.owner_auth_manifest_image_metadata_col;

        let cmd_fw_id = u32::from_le_bytes(cmd.fw_id);
        *stash_measurement = cmd.measurement;
        let manifest_source = AuthManifestSource::from_flags(cmd.flags)
            .map_err(|_| CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS)?;
        let metadata_entry = find_metadata_entry_by_type(
            auth_manifest_image_metadata_col,
            owner_auth_manifest_image_metadata_col,
            cmd_fw_id,
            manifest_source,
        );
        let Some(metadata_entry) = metadata_entry else {
            return Ok((IMAGE_NOT_AUTHORIZED, cmd.svn));
        };
        verify_mcu_runtime_svn(&drivers.soc_ifc, metadata_entry)?;
        let success_code = match manifest_source {
            AuthManifestSource::VendorOwner => IMAGE_AUTHORIZED_VENDOR_OWNER,
            AuthManifestSource::Owner => IMAGE_AUTHORIZED_OWNER_ONLY,
        };

        let metadata_flags = ImageMetadataFlags(metadata_entry.flags);
        let svn = if cmd_fw_id == ActivateFirmwareReq::MCU_IMAGE_ID {
            metadata_flags.mcu_runtime_svn()
        } else {
            cmd.svn
        };
        // If 'ignore_auth_check' is set, then skip the image digest comparison and authorize the image.
        let auth_result = if metadata_flags.ignore_auth_check() {
            cfi_assert!(cfi_launder(metadata_flags.ignore_auth_check()));
            success_code
        } else if source == ImageHashSource::InRequest {
            if cfi_launder(metadata_entry.digest) == cmd.measurement {
                caliptra_cfi_lib::cfi_assert_eq_12_words(
                    &Array4x12::from(metadata_entry.digest).0,
                    &Array4x12::from(cmd.measurement).0,
                );
                success_code
            } else {
                IMAGE_HASH_MISMATCH
            }
        } else if source == ImageHashSource::LoadAddress
            || source == ImageHashSource::StagingAddress
        {
            let single_dword_dma = metadata_flags.dma_single_dword_read();
            let image_source = if source == ImageHashSource::LoadAddress {
                metadata_entry.image_load_address
            } else {
                metadata_entry.image_staging_address
            };
            let image_source = AxiAddr {
                hi: image_source.hi,
                lo: image_source.lo,
            };

            if single_dword_dma
                && cmd.image_size != 0
                && ((image_source.lo | cmd.image_size) & 0x3) != 0
            {
                Err(CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS)?;
            }

            if single_dword_dma {
                cprintln!(
                    "[auth-and-stash] FW ID 0x{:08x}: single-dword DMA hash addr=0x{:08x}{:08x} size={}",
                    cmd_fw_id,
                    image_source.hi,
                    image_source.lo,
                    cmd.image_size
                );
            }

            let measurement = if single_dword_dma {
                dma_image.sha384_image_single_dword(
                    &mut drivers.sha2_512_384_acc,
                    image_source,
                    cmd.image_size,
                )
            } else {
                dma_image.sha384_image(
                    &mut drivers.sha2_512_384_acc,
                    image_source,
                    cmd.image_size,
                    AesDmaMode::None,
                )
            };
            let measurement: [u8; 48] = measurement
                .map_err(|_| CaliptraError::RUNTIME_INTERNAL)?
                .into();
            if single_dword_dma {
                cprintln!(
                    "[auth-and-stash] FW ID 0x{:08x}: single-dword DMA hash complete",
                    cmd_fw_id
                );
            }
            if cfi_launder(metadata_entry.digest) == measurement {
                *stash_measurement = measurement;
                caliptra_cfi_lib::cfi_assert_eq_12_words(
                    &Array4x12::from(metadata_entry.digest).0,
                    &Array4x12::from(measurement).0,
                );
                success_code
            } else {
                IMAGE_HASH_MISMATCH
            }
        } else {
            IMAGE_NOT_AUTHORIZED
        };

        Ok((auth_result, svn))
    }
}
