/*++

Licensed under the Apache-2.0 license.

File Name:

    set_auth_manifest.rs

Abstract:

    File contains AuthManifest mailbox command.

--*/

use core::cmp::min;
use core::mem::size_of;

use crate::{drivers::CaliptraManagedDpeContext, manifest::sorted_metadata_lists_overlap, Drivers};
use caliptra_auth_man_types::{
    AuthManifestFlags, AuthManifestImageMetadata, AuthManifestImageMetadataCollection,
    AuthManifestPreamble, OwnerAuthManifestImageMetadataCollection,
    AUTH_MANIFEST_IMAGE_METADATA_MAX_COUNT, AUTH_MANIFEST_MARKER, AUTH_MANIFEST_UEID_FW_ID,
    AUTH_MANIFEST_UEID_LEN,
};
use caliptra_cfi_derive::cfi_impl_fn;
use caliptra_cfi_lib::{
    cfi_assert, cfi_assert_bool, cfi_assert_eq, cfi_assert_ge, cfi_assert_le, cfi_launder,
};
use caliptra_common::mailbox_api::SetAuthManifestReq;
use caliptra_dpe::U8Bool;
use caliptra_drivers::{
    sha2_512_384::Sha2DigestOpTrait, Array4x12, Array4xN, CaliptraError, CaliptraResult, Ecc384,
    Ecc384PubKey, Ecc384Signature, HashValue, Lifecycle, Lms, Mldsa87, Mldsa87Mu, Mldsa87PubKey,
    Mldsa87Result, Mldsa87Signature, Sha256, Sha2_512_384, Sha3, SocIfc,
};
use caliptra_image_types::{
    FwVerificationPqcKeyType, ImageDigest384, ImageEccPubKey, ImageEccSignature, ImageLmsPublicKey,
    ImageLmsSignature, ImagePreamble, SHA192_DIGEST_WORD_SIZE, SHA384_DIGEST_BYTE_SIZE,
};
use memoffset::offset_of;
use zerocopy::{FromBytes, FromZeros, IntoBytes};

#[derive(Clone, Copy)]
pub(crate) enum AuthManifestUpdateMode {
    UpdateExisting,
    CreateMissingDpeContexts,
}

pub struct SetAuthManifestCmd;
impl SetAuthManifestCmd {
    pub(crate) fn sha384_digest(
        sha2: &mut Sha2_512_384,
        buf: &[u8],
        offset: u32,
        len: u32,
    ) -> CaliptraResult<ImageDigest384> {
        let err = CaliptraError::IMAGE_VERIFIER_ERR_DIGEST_OUT_OF_BOUNDS;
        let data = buf
            .get(offset as usize..)
            .ok_or(err)?
            .get(..len as usize)
            .ok_or(err)?;
        Ok(sha2.sha384_digest(data)?.0)
    }

    pub(crate) fn offset_data(buf: &[u8], offset: u32, len: u32) -> CaliptraResult<&[u8]> {
        let err = CaliptraError::IMAGE_VERIFIER_ERR_DIGEST_OUT_OF_BOUNDS;
        buf.get(offset as usize..)
            .ok_or(err)?
            .get(..len as usize)
            .ok_or(err)
    }

    fn digest_to_measurement(digest: &ImageDigest384) -> [u8; SHA384_DIGEST_BYTE_SIZE] {
        Array4x12::from(digest).into()
    }

    /// SHA2-384 digest of a signed message given as ordered chunks
    /// (see `AuthManifestPreamble::{vendor,owner}_signed_data_chunks`).
    fn chunks_digest<'a>(
        sha2: &mut Sha2_512_384,
        chunks: impl IntoIterator<Item = &'a [u8]>,
    ) -> CaliptraResult<ImageDigest384> {
        let mut digest_op = sha2.sha384_digest_init()?;
        for chunk in chunks {
            digest_op.update(chunk)?;
        }
        let mut digest = Array4x12::default();
        digest_op.finalize(&mut digest)?;
        Ok(digest.into())
    }

    /// Pure ML-DSA-87 verification (empty context) of a message given as
    /// ordered chunks: mu = SHAKE256(tr || 0x00 || 0x00 || M).
    fn mldsa87_verify_chunks<'a>(
        sha3: &mut Sha3,
        mldsa: &mut Mldsa87<'_>,
        pub_key: &Mldsa87PubKey,
        sig: &Mldsa87Signature,
        chunks: impl IntoIterator<Item = &'a [u8]>,
    ) -> CaliptraResult<Mldsa87Result> {
        let mut mu_op = sha3.mldsa_external_mu_init(pub_key.as_bytes())?;
        for chunk in chunks {
            mu_op.update(chunk)?;
        }
        let mut mu = Mldsa87Mu::default();
        mu_op.finalize(&mut mu)?;
        mldsa.verify_external_mu(pub_key, &mu, sig)
    }

    fn update_soc_manifest_dpe_contexts(
        drivers: &mut Drivers,
        auth_manifest_preamble: &AuthManifestPreamble,
        ueid: Option<&[u8; AUTH_MANIFEST_UEID_LEN]>,
        update_mode: AuthManifestUpdateMode,
    ) -> CaliptraResult<()> {
        if drivers
            .persistent_data
            .get()
            .fw
            .dpe
            .attestation_disabled
            .get()
        {
            return Ok(());
        }

        let create_if_missing = matches!(
            update_mode,
            AuthManifestUpdateMode::CreateMissingDpeContexts
        );
        // SOMV / SOMO measure exactly what the FW vendor / FW owner signed.
        // For a UEID_BOUND_PREAMBLE manifest this includes the device UEID.
        let vendor_measurement = Self::digest_to_measurement(&Self::chunks_digest(
            &mut drivers.sha2_512_384,
            auth_manifest_preamble.vendor_signed_data_chunks(ueid),
        )?);
        let owner_measurement = Self::digest_to_measurement(&Self::chunks_digest(
            &mut drivers.sha2_512_384,
            auth_manifest_preamble.owner_signed_data_chunks(ueid),
        )?);
        let pl0_pauser_locality = drivers
            .persistent_data
            .get()
            .rom
            .manifest1
            .header
            .pl0_pauser;

        drivers.create_or_update_caliptra_managed_measurement(
            CaliptraManagedDpeContext::Somv,
            &vendor_measurement,
            auth_manifest_preamble.svn,
            pl0_pauser_locality,
            create_if_missing,
        )?;
        drivers.create_or_update_caliptra_managed_measurement(
            CaliptraManagedDpeContext::Somo,
            &owner_measurement,
            0,
            pl0_pauser_locality,
            create_if_missing,
        )
    }

    pub(crate) fn ecc384_verify(
        ecc384: &mut Ecc384,
        digest: &ImageDigest384,
        pub_key: &ImageEccPubKey,
        sig: &ImageEccSignature,
    ) -> CaliptraResult<Array4xN<12, 48>> {
        let pub_key = Ecc384PubKey {
            x: pub_key.x.into(),
            y: pub_key.y.into(),
        };

        let digest: Array4x12 = digest.into();

        let sig = Ecc384Signature {
            r: sig.r.into(),
            s: sig.s.into(),
        };

        ecc384.verify_r(&pub_key, &digest, &sig)
    }

    pub(crate) fn lms_verify(
        sha256: &mut Sha256,
        digest: &ImageDigest384,
        pub_key: &ImageLmsPublicKey,
        sig: &ImageLmsSignature,
    ) -> CaliptraResult<HashValue<SHA192_DIGEST_WORD_SIZE>> {
        let mut message = [0u8; SHA384_DIGEST_BYTE_SIZE];
        for i in 0..digest.len() {
            message[i * 4..][..4].copy_from_slice(&digest[i].to_be_bytes());
        }
        Lms::default().verify_lms_signature_cfi(sha256, &message, pub_key, sig)
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_vendor_signed_data(
        auth_manifest_preamble: &AuthManifestPreamble,
        ueid: Option<&[u8; AUTH_MANIFEST_UEID_LEN]>,
        fw_preamble: &ImagePreamble,
        sha2: &mut Sha2_512_384,
        ecc384: &mut Ecc384,
        sha256: &mut Sha256,
        sha3: &mut Sha3,
        mldsa: &mut Mldsa87<'_>,
        pqc_key_type: FwVerificationPqcKeyType,
    ) -> CaliptraResult<()> {
        // The vendor signs version, svn, flags, vendor_pub_keys and, only if
        // UEID_BOUND_PREAMBLE, the device UEID.
        let vendor_chunks = auth_manifest_preamble.vendor_signed_data_chunks(ueid);
        let digest_vendor = Self::chunks_digest(sha2, vendor_chunks.clone())?;

        // Verify the vendor ECC signature.
        let verify_r = Self::ecc384_verify(
            ecc384,
            &digest_vendor,
            &fw_preamble.vendor_ecc_active_pub_key,
            &auth_manifest_preamble.vendor_pub_keys_signatures.ecc_sig,
        )
        .map_err(|_| CaliptraError::RUNTIME_AUTH_MANIFEST_VENDOR_ECC_SIGNATURE_INVALID)?;
        if cfi_launder(verify_r)
            != caliptra_drivers::Array4xN(
                auth_manifest_preamble.vendor_pub_keys_signatures.ecc_sig.r,
            )
        {
            Err(CaliptraError::RUNTIME_AUTH_MANIFEST_VENDOR_ECC_SIGNATURE_INVALID)?;
        } else {
            caliptra_cfi_lib::cfi_assert_eq_12_words(
                &verify_r.0,
                &auth_manifest_preamble.vendor_pub_keys_signatures.ecc_sig.r,
            );
        }

        // Verify vendor PQC signature.
        if pqc_key_type == FwVerificationPqcKeyType::LMS {
            let (vendor_fw_lms_key, _) = ImageLmsPublicKey::ref_from_prefix(
                fw_preamble.vendor_pqc_active_pub_key.0.as_bytes(),
            )
            .or(Err(
                CaliptraError::RUNTIME_AUTH_MANIFEST_LMS_VENDOR_PUB_KEY_INVALID,
            ))?;

            let (lms_sig, _) = ImageLmsSignature::ref_from_prefix(
                auth_manifest_preamble
                    .vendor_pub_keys_signatures
                    .pqc_sig
                    .0
                    .as_bytes(),
            )
            .or(Err(
                CaliptraError::RUNTIME_AUTH_MANIFEST_VENDOR_LMS_SIGNATURE_INVALID,
            ))?;

            let candidate_key =
                Self::lms_verify(sha256, &digest_vendor, vendor_fw_lms_key, lms_sig).map_err(
                    |_| CaliptraError::RUNTIME_AUTH_MANIFEST_VENDOR_LMS_SIGNATURE_INVALID,
                )?;

            let pub_key_digest = HashValue::from(vendor_fw_lms_key.digest);
            if candidate_key != pub_key_digest {
                Err(CaliptraError::RUNTIME_AUTH_MANIFEST_VENDOR_LMS_SIGNATURE_INVALID)?;
            } else {
                caliptra_cfi_lib::cfi_assert_eq_6_words(&candidate_key.0, &pub_key_digest.0);
            }
        } else {
            let (vendor_fw_mldsa_key, _) =
                Mldsa87PubKey::ref_from_prefix(fw_preamble.vendor_pqc_active_pub_key.0.as_bytes())
                    .or(Err(
                        CaliptraError::RUNTIME_AUTH_MANIFEST_MLDSA_VENDOR_PUB_KEY_READ_FAILED,
                    ))?;

            let (mldsa_sig, _) = Mldsa87Signature::ref_from_prefix(
                auth_manifest_preamble
                    .vendor_pub_keys_signatures
                    .pqc_sig
                    .0
                    .as_bytes(),
            )
            .or(Err(
                CaliptraError::RUNTIME_AUTH_MANIFEST_MLDSA_VENDOR_SIG_READ_FAILED,
            ))?;

            let result = Self::mldsa87_verify_chunks(
                sha3,
                mldsa,
                vendor_fw_mldsa_key,
                mldsa_sig,
                vendor_chunks,
            )?;
            if cfi_launder(result) != Mldsa87Result::Success {
                Err(CaliptraError::RUNTIME_AUTH_MANIFEST_MLDSA_VENDOR_SIG_INVALID)?;
            }
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_owner_signed_data(
        auth_manifest_preamble: &AuthManifestPreamble,
        ueid: Option<&[u8; AUTH_MANIFEST_UEID_LEN]>,
        fw_preamble: &ImagePreamble,
        sha2: &mut Sha2_512_384,
        ecc384: &mut Ecc384,
        sha256: &mut Sha256,
        sha3: &mut Sha3,
        mldsa: &mut Mldsa87<'_>,
        pqc_key_type: FwVerificationPqcKeyType,
    ) -> CaliptraResult<()> {
        // The owner signs version, svn, flags, owner_pub_keys and, only if
        // UEID_BOUND_PREAMBLE, the device UEID. The message is not contiguous
        // in the preamble, so stream each chunk into the hash / ML-DSA mu.
        let owner_chunks = auth_manifest_preamble.owner_signed_data_chunks(ueid);
        let digest_owner = Self::chunks_digest(sha2, owner_chunks.clone())?;

        // Verify the owner ECC signature.
        let owner_fw_ecc_key = &fw_preamble.owner_pub_keys.ecc_pub_key;
        let verify_r = Self::ecc384_verify(
            ecc384,
            &digest_owner,
            owner_fw_ecc_key,
            &auth_manifest_preamble.owner_pub_keys_signatures.ecc_sig,
        )
        .map_err(|_| CaliptraError::RUNTIME_AUTH_MANIFEST_OWNER_ECC_SIGNATURE_INVALID)?;
        if cfi_launder(verify_r)
            != caliptra_drivers::Array4xN(
                auth_manifest_preamble.owner_pub_keys_signatures.ecc_sig.r,
            )
        {
            Err(CaliptraError::RUNTIME_AUTH_MANIFEST_OWNER_ECC_SIGNATURE_INVALID)?;
        } else {
            caliptra_cfi_lib::cfi_assert_eq_12_words(
                &verify_r.0,
                &auth_manifest_preamble.owner_pub_keys_signatures.ecc_sig.r,
            );
        }

        // Verify owner LMS signature.
        if pqc_key_type == FwVerificationPqcKeyType::LMS {
            let (owner_fw_lms_key, _) = ImageLmsPublicKey::ref_from_prefix(
                fw_preamble.owner_pub_keys.pqc_pub_key.0.as_bytes(),
            )
            .or(Err(
                CaliptraError::RUNTIME_AUTH_MANIFEST_LMS_OWNER_PUB_KEY_INVALID,
            ))?;

            let (lms_sig, _) = ImageLmsSignature::ref_from_prefix(
                auth_manifest_preamble
                    .owner_pub_keys_signatures
                    .pqc_sig
                    .0
                    .as_bytes(),
            )
            .or(Err(
                CaliptraError::RUNTIME_AUTH_MANIFEST_OWNER_LMS_SIGNATURE_INVALID,
            ))?;

            let candidate_key = Self::lms_verify(sha256, &digest_owner, owner_fw_lms_key, lms_sig)
                .map_err(|_| CaliptraError::RUNTIME_AUTH_MANIFEST_OWNER_LMS_SIGNATURE_INVALID)?;
            let pub_key_digest = HashValue::from(owner_fw_lms_key.digest);
            if candidate_key != pub_key_digest {
                Err(CaliptraError::RUNTIME_AUTH_MANIFEST_OWNER_LMS_SIGNATURE_INVALID)?;
            } else {
                caliptra_cfi_lib::cfi_assert_eq_6_words(&candidate_key.0, &pub_key_digest.0);
            }
        } else {
            let (owner_fw_mldsa_key, _) =
                Mldsa87PubKey::ref_from_prefix(fw_preamble.owner_pub_keys.pqc_pub_key.0.as_bytes())
                    .or(Err(
                        CaliptraError::RUNTIME_AUTH_MANIFEST_MLDSA_OWNER_PUB_KEY_READ_FAILED,
                    ))?;

            let (mldsa_sig, _) = Mldsa87Signature::ref_from_prefix(
                auth_manifest_preamble
                    .owner_pub_keys_signatures
                    .pqc_sig
                    .0
                    .as_bytes(),
            )
            .or(Err(
                CaliptraError::RUNTIME_AUTH_MANIFEST_MLDSA_OWNER_SIG_READ_FAILED,
            ))?;

            let result = Self::mldsa87_verify_chunks(
                sha3,
                mldsa,
                owner_fw_mldsa_key,
                mldsa_sig,
                owner_chunks,
            )?;
            if cfi_launder(result) != Mldsa87Result::Success {
                Err(CaliptraError::RUNTIME_AUTH_MANIFEST_MLDSA_OWNER_SIG_INVALID)?;
            }
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_vendor_image_metadata_col(
        auth_manifest_preamble: &AuthManifestPreamble,
        image_metadata_col_digest: &ImageDigest384,
        ecc384: &mut Ecc384,
        sha256: &mut Sha256,
        mldsa: &mut Mldsa87<'_>,
        _sha2: &mut Sha2_512_384,
        pqc_key_type: FwVerificationPqcKeyType,
        metadata_col: &[u8],
    ) -> CaliptraResult<()> {
        let flags = AuthManifestFlags::from(auth_manifest_preamble.flags);
        if !flags.contains(AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED) {
            return Ok(());
        }
        // Verify the vendor ECC signature over the image metadata collection.
        let verify_r = Self::ecc384_verify(
            ecc384,
            image_metadata_col_digest,
            &auth_manifest_preamble.vendor_pub_keys.ecc_pub_key,
            &auth_manifest_preamble
                .vendor_image_metdata_signatures
                .ecc_sig,
        )
        .map_err(|_| CaliptraError::RUNTIME_AUTH_MANIFEST_VENDOR_ECC_SIGNATURE_INVALID)?;
        if cfi_launder(verify_r)
            != caliptra_drivers::Array4xN(
                auth_manifest_preamble
                    .vendor_image_metdata_signatures
                    .ecc_sig
                    .r,
            )
        {
            Err(CaliptraError::RUNTIME_AUTH_MANIFEST_VENDOR_ECC_SIGNATURE_INVALID)?;
        } else {
            caliptra_cfi_lib::cfi_assert_eq_12_words(
                &verify_r.0,
                &auth_manifest_preamble
                    .vendor_image_metdata_signatures
                    .ecc_sig
                    .r,
            );
        }

        // Verify vendor PQC signature over the image metadata collection.
        if pqc_key_type == FwVerificationPqcKeyType::LMS {
            let (lms_pub_key, _) = ImageLmsPublicKey::ref_from_prefix(
                auth_manifest_preamble
                    .vendor_pub_keys
                    .pqc_pub_key
                    .0
                    .as_bytes(),
            )
            .or(Err(
                CaliptraError::RUNTIME_AUTH_MANIFEST_LMS_VENDOR_PUB_KEY_INVALID,
            ))?;

            let (lms_sig, _) = ImageLmsSignature::ref_from_prefix(
                auth_manifest_preamble
                    .vendor_image_metdata_signatures
                    .pqc_sig
                    .0
                    .as_bytes(),
            )
            .or(Err(
                CaliptraError::RUNTIME_AUTH_MANIFEST_VENDOR_LMS_SIGNATURE_INVALID,
            ))?;

            let candidate_key =
                Self::lms_verify(sha256, image_metadata_col_digest, lms_pub_key, lms_sig).map_err(
                    |_| CaliptraError::RUNTIME_AUTH_MANIFEST_VENDOR_LMS_SIGNATURE_INVALID,
                )?;
            let pub_key_digest = HashValue::from(lms_pub_key.digest);
            if candidate_key != pub_key_digest {
                Err(CaliptraError::RUNTIME_AUTH_MANIFEST_VENDOR_LMS_SIGNATURE_INVALID)?;
            } else {
                caliptra_cfi_lib::cfi_assert_eq_6_words(&candidate_key.0, &pub_key_digest.0);
            }
        } else {
            let metadata_col_data = Self::offset_data(metadata_col, 0, metadata_col.len() as u32)?;

            let (mldsa_pub_key, _) = Mldsa87PubKey::ref_from_prefix(
                auth_manifest_preamble
                    .vendor_pub_keys
                    .pqc_pub_key
                    .0
                    .as_bytes(),
            )
            .or(Err(
                CaliptraError::RUNTIME_AUTH_MANIFEST_MLDSA_VENDOR_PUB_KEY_READ_FAILED,
            ))?;

            let (mldsa_sig, _) = Mldsa87Signature::ref_from_prefix(
                auth_manifest_preamble
                    .vendor_image_metdata_signatures
                    .pqc_sig
                    .0
                    .as_bytes(),
            )
            .or(Err(
                CaliptraError::RUNTIME_AUTH_MANIFEST_MLDSA_VENDOR_SIG_READ_FAILED,
            ))?;

            let result = mldsa.verify_var(mldsa_pub_key, metadata_col_data, mldsa_sig)?;
            if cfi_launder(result) != Mldsa87Result::Success {
                Err(CaliptraError::RUNTIME_AUTH_MANIFEST_MLDSA_VENDOR_SIG_INVALID)?;
            }
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_owner_image_metadata_col(
        auth_manifest_preamble: &AuthManifestPreamble,
        image_metadata_col_digest: &ImageDigest384,
        ecc384: &mut Ecc384,
        sha256: &mut Sha256,
        mldsa: &mut Mldsa87<'_>,
        _sha2: &mut Sha2_512_384,
        pqc_key_type: FwVerificationPqcKeyType,
        metadata_col: &[u8],
    ) -> CaliptraResult<()> {
        // Verify the owner ECC signature.
        let verify_r = Self::ecc384_verify(
            ecc384,
            image_metadata_col_digest,
            &auth_manifest_preamble.owner_pub_keys.ecc_pub_key,
            &auth_manifest_preamble
                .owner_image_metdata_signatures
                .ecc_sig,
        )
        .map_err(|_| CaliptraError::RUNTIME_AUTH_MANIFEST_OWNER_ECC_SIGNATURE_INVALID)?;
        if cfi_launder(verify_r)
            != caliptra_drivers::Array4xN(
                auth_manifest_preamble
                    .owner_image_metdata_signatures
                    .ecc_sig
                    .r,
            )
        {
            Err(CaliptraError::RUNTIME_AUTH_MANIFEST_OWNER_ECC_SIGNATURE_INVALID)?;
        } else {
            caliptra_cfi_lib::cfi_assert_eq_12_words(
                &verify_r.0,
                &auth_manifest_preamble
                    .owner_image_metdata_signatures
                    .ecc_sig
                    .r,
            );
        }

        // Verify owner PQC signature.
        if pqc_key_type == FwVerificationPqcKeyType::LMS {
            let (lms_pub_key, _) = ImageLmsPublicKey::ref_from_prefix(
                auth_manifest_preamble
                    .owner_pub_keys
                    .pqc_pub_key
                    .0
                    .as_bytes(),
            )
            .or(Err(
                CaliptraError::RUNTIME_AUTH_MANIFEST_LMS_OWNER_PUB_KEY_INVALID,
            ))?;

            let (lms_sig, _) = ImageLmsSignature::ref_from_prefix(
                auth_manifest_preamble
                    .owner_image_metdata_signatures
                    .pqc_sig
                    .0
                    .as_bytes(),
            )
            .or(Err(
                CaliptraError::RUNTIME_AUTH_MANIFEST_OWNER_LMS_SIGNATURE_INVALID,
            ))?;

            let candidate_key =
                Self::lms_verify(sha256, image_metadata_col_digest, lms_pub_key, lms_sig).map_err(
                    |_| CaliptraError::RUNTIME_AUTH_MANIFEST_OWNER_LMS_SIGNATURE_INVALID,
                )?;
            let pub_key_digest = HashValue::from(lms_pub_key.digest);
            if candidate_key != pub_key_digest {
                Err(CaliptraError::RUNTIME_AUTH_MANIFEST_OWNER_LMS_SIGNATURE_INVALID)?;
            } else {
                caliptra_cfi_lib::cfi_assert_eq_6_words(&candidate_key.0, &pub_key_digest.0);
            }
        } else {
            let metadata_col_data = Self::offset_data(metadata_col, 0, metadata_col.len() as u32)?;

            let (mldsa_pub_key, _) = Mldsa87PubKey::ref_from_prefix(
                auth_manifest_preamble
                    .owner_pub_keys
                    .pqc_pub_key
                    .0
                    .as_bytes(),
            )
            .or(Err(
                CaliptraError::RUNTIME_AUTH_MANIFEST_MLDSA_OWNER_PUB_KEY_READ_FAILED,
            ))?;

            let (mldsa_sig, _) = Mldsa87Signature::ref_from_prefix(
                auth_manifest_preamble
                    .owner_image_metdata_signatures
                    .pqc_sig
                    .0
                    .as_bytes(),
            )
            .or(Err(
                CaliptraError::RUNTIME_AUTH_MANIFEST_MLDSA_OWNER_SIG_READ_FAILED,
            ))?;

            let result = mldsa.verify_var(mldsa_pub_key, metadata_col_data, mldsa_sig)?;
            if cfi_launder(result) != Mldsa87Result::Success {
                Err(CaliptraError::RUNTIME_AUTH_MANIFEST_MLDSA_OWNER_SIG_INVALID)?;
            }
        }

        Ok(())
    }

    pub fn verify_svn(soc_ifc: &SocIfc, svn: u32) -> CaliptraResult<()> {
        let svn_check_required =
            if cfi_launder(soc_ifc.lifecycle() as u32) == Lifecycle::Unprovisioned as u32 {
                cfi_assert_eq(soc_ifc.lifecycle() as u32, Lifecycle::Unprovisioned as u32);
                false
            } else if cfi_launder(soc_ifc.fuse_bank().anti_rollback_disable()) {
                cfi_assert!(soc_ifc.fuse_bank().anti_rollback_disable());
                false
            } else {
                true
            };

        if svn_check_required {
            if (cfi_launder(svn) > 128)
                || (cfi_launder(svn) > soc_ifc.fuse_bank().max_soc_manifest_fuse_svn())
            {
                Err(CaliptraError::IMAGE_VERIFIER_ERR_FIRMWARE_SVN_GREATER_THAN_MAX_SUPPORTED)?;
            } else {
                cfi_assert_le(svn, 128);
                cfi_assert_le(svn, soc_ifc.fuse_bank().max_soc_manifest_fuse_svn());
            }

            if cfi_launder(svn) < soc_ifc.fuse_bank().soc_manifest_fuse_svn() {
                Err(CaliptraError::IMAGE_VERIFIER_ERR_FIRMWARE_SVN_LESS_THAN_FUSE)?;
            } else {
                cfi_assert_ge(svn, soc_ifc.fuse_bank().soc_manifest_fuse_svn());
            }
        }

        Ok(())
    }

    fn verify_ueid(
        image_metadata_list: &[AuthManifestImageMetadata],
        device_ueid: &[u8; AUTH_MANIFEST_UEID_LEN],
        required: bool,
    ) -> CaliptraResult<()> {
        let Some(ueid_metadata) = image_metadata_list
            .iter()
            .find(|metadata| metadata.fw_id == AUTH_MANIFEST_UEID_FW_ID)
        else {
            if required {
                Err(CaliptraError::RUNTIME_AUTH_MANIFEST_UEID_REQUIRED)?;
            }
            return Ok(());
        };

        let expected_digest = AuthManifestImageMetadata::new_ueid(device_ueid).digest;
        if cfi_launder(ueid_metadata.digest) != expected_digest {
            Err(CaliptraError::RUNTIME_AUTH_MANIFEST_UEID_MISMATCH)?;
        } else {
            caliptra_cfi_lib::cfi_assert_eq_12_words(
                &Array4x12::from(ueid_metadata.digest).0,
                &Array4x12::from(expected_digest).0,
            );
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn process_image_metadata_col(
        cmd_buf: &[u8],
        auth_manifest_preamble: &AuthManifestPreamble,
        metadata_persistent: &mut AuthManifestImageMetadataCollection,
        owner_metadata_persistent: &OwnerAuthManifestImageMetadataCollection,
        device_ueid: &[u8; AUTH_MANIFEST_UEID_LEN],
        ueid_required: bool,
        sha2: &mut Sha2_512_384,
        ecc384: &mut Ecc384,
        sha256: &mut Sha256,
        mldsa: &mut Mldsa87<'_>,
        pqc_key_type: FwVerificationPqcKeyType,
        verify_only: bool,
    ) -> CaliptraResult<()> {
        if cmd_buf.len() < size_of::<u32>() {
            Err(CaliptraError::RUNTIME_AUTH_MANIFEST_IMAGE_METADATA_LIST_INVALID_SIZE)?;
        }

        let metadata_size = min(
            cmd_buf.len(),
            size_of::<AuthManifestImageMetadataCollection>(),
        );

        // Resize the buffer to the metadata size.
        let buf = cmd_buf
            .get(..metadata_size)
            .ok_or(CaliptraError::RUNTIME_AUTH_MANIFEST_IMAGE_METADATA_LIST_INVALID_SIZE)?;

        let entry_count = u32::from_le_bytes(
            buf.get(..size_of::<u32>())
                .ok_or(CaliptraError::RUNTIME_AUTH_MANIFEST_IMAGE_METADATA_LIST_INVALID_SIZE)?
                .try_into()
                .map_err(|_| {
                    CaliptraError::RUNTIME_AUTH_MANIFEST_IMAGE_METADATA_LIST_INVALID_SIZE
                })?,
        );

        if entry_count == 0 || entry_count > AUTH_MANIFEST_IMAGE_METADATA_MAX_COUNT as u32 {
            Err(CaliptraError::RUNTIME_AUTH_MANIFEST_IMAGE_METADATA_LIST_INVALID_ENTRY_COUNT)?;
        }

        // Check if the buffer contains the entry count and all the image metadata entries specified by the entry count.
        if buf.len()
            < (size_of::<u32>() + entry_count as usize * size_of::<AuthManifestImageMetadata>())
        {
            Err(CaliptraError::RUNTIME_AUTH_MANIFEST_IMAGE_METADATA_LIST_INVALID_SIZE)?;
        }

        // Calculate the digest of the image metadata collection.
        let digest_metadata_col = Self::sha384_digest(sha2, buf, 0, metadata_size as u32)?;

        Self::verify_vendor_image_metadata_col(
            auth_manifest_preamble,
            &digest_metadata_col,
            ecc384,
            sha256,
            mldsa,
            sha2,
            pqc_key_type,
            buf,
        )?;

        Self::verify_owner_image_metadata_col(
            auth_manifest_preamble,
            &digest_metadata_col,
            ecc384,
            sha256,
            mldsa,
            sha2,
            pqc_key_type,
            buf,
        )?;

        // Copy into an owned buffer before sorting so the shared input slice is
        // never mutated (avoiding UB and preserving the original manifest bytes
        // for digest calculation).
        let mut metadata_candidate = AuthManifestImageMetadataCollection::new_zeroed();
        metadata_candidate.as_mut_bytes()[..buf.len()].copy_from_slice(buf);

        // Sort the image metadata list by firmware ID in place. Also check for duplicate firmware IDs.
        let slice = &mut metadata_candidate.image_metadata_list[..entry_count as usize];

        Self::sort_and_check_duplicate_fwid(slice)?;
        Self::verify_ueid(slice, device_ueid, ueid_required)?;

        let owner_slice = owner_metadata_persistent
            .image_metadata_list
            .get(..owner_metadata_persistent.entry_count as usize)
            .ok_or(CaliptraError::RUNTIME_INTERNAL)?;
        if sorted_metadata_lists_overlap(slice, owner_slice) {
            Err(CaliptraError::RUNTIME_AUTH_MANIFEST_IMAGE_METADATA_LIST_DUPLICATE_FIRMWARE_ID)?;
        }

        if !verify_only {
            // Copy the validated, sorted image metadata collection to persistent data.
            *metadata_persistent = metadata_candidate;
        }

        Ok(())
    }

    pub(crate) fn sort_and_check_duplicate_fwid(
        slice: &mut [AuthManifestImageMetadata],
    ) -> CaliptraResult<()> {
        for i in 1..slice.len() {
            let mut j = i;
            while j > 0 {
                if j >= slice.len() {
                    break;
                }

                match slice[j - 1].fw_id.cmp(&slice[j].fw_id) {
                    core::cmp::Ordering::Greater => {
                        slice.swap(j - 1, j);
                        j -= 1;
                    }
                    core::cmp::Ordering::Equal => {
                        Err(CaliptraError::RUNTIME_AUTH_MANIFEST_IMAGE_METADATA_LIST_DUPLICATE_FIRMWARE_ID)?;
                    }
                    _ => {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    #[inline(never)]
    pub(crate) fn execute(
        drivers: &mut Drivers,
        cmd_args: &[u8],
        verify_only: bool,
    ) -> CaliptraResult<usize> {
        // Restrict to PL0
        drivers.ensure_pl0()?;

        // Validate cmd length
        let manifest_size: usize = {
            let err = CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS;
            let offset = offset_of!(SetAuthManifestReq, manifest_size);
            u32::from_le_bytes(
                cmd_args
                    .get(offset..offset + 4)
                    .ok_or(err)?
                    .try_into()
                    .map_err(|_| err)?,
            )
            .try_into()
            .unwrap()
        };

        if manifest_size > SetAuthManifestReq::MAX_MAN_SIZE {
            Err(CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS)?;
        }

        let manifest_buf = {
            let offset = offset_of!(SetAuthManifestReq, manifest);
            cmd_args
                .get(offset..offset + manifest_size)
                .ok_or(CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS)?
        };

        Self::set_auth_manifest(
            drivers,
            manifest_buf,
            verify_only,
            AuthManifestUpdateMode::UpdateExisting,
        )?;
        Ok(0)
    }

    pub(crate) fn set_auth_manifest(
        drivers: &mut Drivers,
        manifest_buf: &[u8],
        verify_only: bool,
        update_mode: AuthManifestUpdateMode,
    ) -> CaliptraResult<()> {
        let preamble_size = size_of::<AuthManifestPreamble>();
        let auth_manifest_preamble = {
            let err = CaliptraError::RUNTIME_AUTH_MANIFEST_PREAMBLE_SIZE_LT_MIN;
            let bytes = manifest_buf.get(..preamble_size).ok_or(err)?;
            AuthManifestPreamble::ref_from_bytes(bytes).map_err(|_| err)?
        };

        // Check if the preamble has the required marker.
        if auth_manifest_preamble.marker != AUTH_MANIFEST_MARKER {
            Err(CaliptraError::RUNTIME_INVALID_AUTH_MANIFEST_MARKER)?;
        }

        // Check if the manifest size is valid.
        if auth_manifest_preamble.size as usize != size_of::<AuthManifestPreamble>() {
            Err(CaliptraError::RUNTIME_AUTH_MANIFEST_PREAMBLE_SIZE_MISMATCH)?;
        }

        // Verify SVN
        Self::verify_svn(&drivers.soc_ifc, auth_manifest_preamble.svn)?;

        // ---------------------------------------------------------------------
        // 1. Determine PQC key type
        //
        // Rule:
        //  - Unprovisioned  -> trust the auth manifest (image bundle)
        //  - Provisioned    -> trust the fuse
        // ---------------------------------------------------------------------

        let manifest_pqc_key_type = FwVerificationPqcKeyType::from_u8(
            drivers.persistent_data.get().rom.manifest1.pqc_key_type,
        )
        .ok_or(CaliptraError::RUNTIME_AUTH_MANIFEST_INVALID_PQC_KEY_TYPE)?;

        let pqc_key_type = if drivers.soc_ifc.lifecycle() == Lifecycle::Unprovisioned {
            manifest_pqc_key_type
        } else {
            let fuse_pqc_key_type =
                FwVerificationPqcKeyType::from_u8(drivers.soc_ifc.fuse_bank().pqc_key_type() as u8)
                    .ok_or(CaliptraError::RUNTIME_AUTH_MANIFEST_INVALID_PQC_KEY_TYPE_IN_FUSE)?;

            if fuse_pqc_key_type != manifest_pqc_key_type {
                return Err(CaliptraError::RUNTIME_AUTH_MANIFEST_PQC_KEY_TYPE_MISMATCH);
            }

            fuse_pqc_key_type
        };

        let device_ueid = drivers.soc_ifc.fuse_bank().ueid();
        let imc_buf = manifest_buf
            .get(preamble_size..)
            .ok_or(CaliptraError::RUNTIME_AUTH_MANIFEST_IMAGE_METADATA_LIST_INVALID_SIZE)?;

        // For a UEID-bound preamble, the fuse UEID is part of both preamble
        // signed messages. The flags are not authenticated yet: if they are
        // forged (set or cleared), or the preamble was signed for another
        // device, the signed message differs and the signature checks fail.
        let flags = AuthManifestFlags::from(auth_manifest_preamble.flags);
        let ueid_bound = flags.contains(AuthManifestFlags::UEID_BOUND_PREAMBLE);
        let bound_ueid = ueid_bound.then_some(&device_ueid);

        {
            let persistent_data = drivers.persistent_data.get_mut();
            drivers.abr.with_mldsa87(|mut mldsa87| {
                // Verify the vendor signed data (policy fields + vendor public keys [+ UEID]).
                Self::verify_vendor_signed_data(
                    auth_manifest_preamble,
                    bound_ueid,
                    &persistent_data.rom.manifest1.preamble,
                    &mut drivers.sha2_512_384,
                    &mut drivers.ecc384,
                    &mut drivers.sha256,
                    &mut drivers.sha3,
                    &mut mldsa87,
                    pqc_key_type,
                )?;

                if flags.contains(AuthManifestFlags::DEBUG_IMAGE) {
                    if !flags.contains(AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED) {
                        Err(CaliptraError::RUNTIME_AUTH_MANIFEST_INVALID_FLAGS)?;
                    }
                    if !drivers.soc_ifc.vendor_debug_image_allowed() {
                        Err(CaliptraError::RUNTIME_AUTH_MANIFEST_DEBUG_IMAGE_NOT_ALLOWED)?;
                    }
                }
                if flags.contains(AuthManifestFlags::UEID_BOUND_PREAMBLE)
                    && !flags.contains(AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED)
                {
                    Err(CaliptraError::RUNTIME_AUTH_MANIFEST_INVALID_FLAGS)?;
                }

                // Verify the owner signature over the policy fields, owner public keys [+ UEID].
                Self::verify_owner_signed_data(
                    auth_manifest_preamble,
                    bound_ueid,
                    &persistent_data.rom.manifest1.preamble,
                    &mut drivers.sha2_512_384,
                    &mut drivers.ecc384,
                    &mut drivers.sha256,
                    &mut drivers.sha3,
                    &mut mldsa87,
                    pqc_key_type,
                )?;

                Self::process_image_metadata_col(
                    imc_buf,
                    auth_manifest_preamble,
                    &mut persistent_data.fw.auth_manifest_image_metadata_col,
                    &persistent_data.fw.owner_auth_manifest_image_metadata_col,
                    &device_ueid,
                    ueid_bound,
                    &mut drivers.sha2_512_384,
                    &mut drivers.ecc384,
                    &mut drivers.sha256,
                    &mut mldsa87,
                    pqc_key_type,
                    verify_only,
                )
            })?;
        }

        if !verify_only {
            let auth_manifest_digest = drivers.sha2_512_384.sha384_digest(manifest_buf)?.0;
            {
                let persistent_data = drivers.persistent_data.get_mut();
                persistent_data.fw.auth_manifest_digest = auth_manifest_digest;
                persistent_data.fw.auth_manifest_svn = auth_manifest_preamble.svn;
                persistent_data.fw.dpe.soc_manifest_svn = auth_manifest_preamble.svn;
            }
            // Store the SoC manifest SVN for use as the MCU RT current_svn
            // when creating the MCU RT DPE context during recovery boot or
            // hitless update.
            Self::update_soc_manifest_dpe_contexts(
                drivers,
                auth_manifest_preamble,
                bound_ueid,
                update_mode,
            )?;

            let fw = &mut drivers.persistent_data.get_mut().fw;
            fw.auth_manifest_is_debug = U8Bool::new(flags.contains(AuthManifestFlags::DEBUG_IMAGE));
            fw.auth_manifest_is_ueid_bound = U8Bool::new(ueid_bound);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_sorted(slice: &[AuthManifestImageMetadata]) -> bool {
        for i in 0..slice.len() - 1 {
            if slice[i].fw_id > slice[i + 1].fw_id {
                return false;
            }
        }

        true
    }

    #[test]
    fn test_sort_and_duplicate_empty() {
        let resp = SetAuthManifestCmd::sort_and_check_duplicate_fwid(&mut []);
        assert!(resp.is_ok());
    }

    #[test]
    fn test_sort_and_duplicate_sort() {
        let mut list = [
            AuthManifestImageMetadata {
                fw_id: 5,
                flags: 0,
                digest: [0u8; 48],
                ..Default::default()
            },
            AuthManifestImageMetadata {
                fw_id: 127,
                flags: 0,
                digest: [0u8; 48],
                ..Default::default()
            },
            AuthManifestImageMetadata {
                fw_id: 48,
                flags: 0,
                digest: [0u8; 48],
                ..Default::default()
            },
        ];
        let resp = SetAuthManifestCmd::sort_and_check_duplicate_fwid(&mut list);
        assert!(resp.is_ok());
        assert!(is_sorted(&list));
    }

    #[test]
    fn test_sort_and_duplicate_dupe() {
        let mut list = [
            AuthManifestImageMetadata {
                fw_id: 127,
                flags: 0,
                digest: [0u8; 48],
                ..Default::default()
            },
            AuthManifestImageMetadata {
                fw_id: 5,
                flags: 0,
                digest: [0u8; 48],
                ..Default::default()
            },
            AuthManifestImageMetadata {
                fw_id: 127,
                flags: 0,
                digest: [0u8; 48],
                ..Default::default()
            },
        ];
        let resp = SetAuthManifestCmd::sort_and_check_duplicate_fwid(&mut list);
        assert_eq!(
            resp.unwrap_err(),
            CaliptraError::RUNTIME_AUTH_MANIFEST_IMAGE_METADATA_LIST_DUPLICATE_FIRMWARE_ID
        );
    }
}
