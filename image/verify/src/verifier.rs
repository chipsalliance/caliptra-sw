/*++

Licensed under the Apache-2.0 license.

File Name:

    verifier.rs

Abstract:

    This file is the main implementation of Caliptra Image Verifier.

--*/

use core::num::NonZeroU32;

use crate::*;
#[cfg(all(not(test), feature = "cfi"))]
use caliptra_cfi_derive::cfi_impl_fn;
use caliptra_cfi_lib::{
    cfi_assert, cfi_assert_bool, cfi_assert_eq, cfi_assert_ge, cfi_assert_le, cfi_assert_lt,
    cfi_assert_ne, cfi_launder,
};
use caliptra_drivers::*;
use caliptra_image_types::*;
use memoffset::{offset_of, span_of};
use zerocopy::{FromBytes, IntoBytes};

const ZERO_DIGEST: &ImageDigest384 = &[0u32; SHA384_DIGEST_WORD_SIZE];
const CFI_12W_EQ_OK: u32 = 0x6a95_c33c;
const CFI_12W_NZ_OK: u32 = 0x956a_3cc3;

#[inline(never)]
fn cfi_check_non_zero_12_words_inner(val: &ImageDigest384) -> u32 {
    if cfi_launder(val) == ZERO_DIGEST {
        return 0;
    }
    cfi_assert_ne(val, ZERO_DIGEST);
    let mut any_nz = 0u32;
    let mut i = 0;
    while i < SHA384_DIGEST_WORD_SIZE {
        any_nz |= cfi_launder(val[i]);
        i += 1;
    }
    if any_nz != 0 {
        cfi_launder(CFI_12W_NZ_OK)
    } else {
        0
    }
}

#[inline(always)]
fn cfi_require_non_zero_12_words(val: &ImageDigest384, err: CaliptraError) -> CaliptraResult<()> {
    let token = cfi_check_non_zero_12_words_inner(val);
    if token == 0 {
        return Err(err);
    }
    cfi_assert_eq(token, CFI_12W_NZ_OK);
    Ok(())
}

#[inline(never)]
fn cfi_check_eq_12_words_inner(lhs: &ImageDigest384, rhs: &ImageDigest384) -> u32 {
    if cfi_launder(lhs) != rhs {
        return 0;
    }
    caliptra_cfi_lib::cfi_assert_eq_12_words(lhs, rhs);
    let mut diff = 0u32;
    let mut i = 0;
    while i < SHA384_DIGEST_WORD_SIZE {
        diff |= cfi_launder(lhs[i] ^ rhs[i]);
        i += 1;
    }
    CFI_12W_EQ_OK ^ diff
}

#[inline(always)]
fn cfi_require_eq_12_words(
    lhs: &ImageDigest384,
    rhs: &ImageDigest384,
    err: CaliptraError,
) -> CaliptraResult<()> {
    let token = cfi_check_eq_12_words_inner(lhs, rhs);
    if token == 0 {
        return Err(err);
    }
    cfi_assert_eq(token, CFI_12W_EQ_OK);
    Ok(())
}

/// PQC public key and signature
enum PqcKeyInfo<'a> {
    Lms(&'a ImageLmsPublicKey, &'a ImageLmsSignature),
    Mldsa(&'a ImageMldsaPubKey, &'a ImageMldsaSignature),
}

/// Header Info
struct HeaderInfo<'a> {
    vendor_ecc_pub_key_idx: u32,
    vendor_pqc_pub_key_idx: u32,
    vendor_ecc_pub_key_revocation: VendorEccPubKeyRevocation,
    vendor_ecc_info: (&'a ImageEccPubKey, &'a ImageEccSignature),
    vendor_pqc_info: PqcKeyInfo<'a>,
    vendor_pqc_pub_key_revocation: u32,
    owner_ecc_info: (&'a ImageEccPubKey, &'a ImageEccSignature),
    owner_pqc_info: PqcKeyInfo<'a>,
    owner_pub_keys_digest: ImageDigest384,
    owner_pub_keys_digest_in_fuses: bool,
}

/// TOC Info
struct TocInfo<'a> {
    len: u32,
    digest: &'a ImageDigest384,
}

/// Image Info
struct ImageInfo<'a> {
    fmc: &'a ImageTocEntry,
    runtime: &'a ImageTocEntry,
}

/// Image Verifier
pub struct ImageVerifier<Env: ImageVerificationEnv> {
    /// Verification Environment
    env: Env,
}

impl<Env: ImageVerificationEnv> ImageVerifier<Env> {
    /// Create a new instance `ImageVerifier`
    ///
    /// # Arguments
    ///
    /// * `env` - Environment
    pub fn new(env: Env) -> Self {
        Self { env }
    }

    /// Verify Caliptra image
    ///
    /// # Arguments
    ///
    /// * `manifest` - Image Manifest
    /// * `image`    - Image to verify
    /// * `reason`   - Reset Reason
    ///
    /// # Returns
    ///
    /// * `ImageVerificationInfo` - Image verification information success
    #[cfg_attr(all(not(test), feature = "cfi"), cfi_impl_fn)]
    #[inline(never)]
    pub fn verify(
        &mut self,
        manifest: &ImageManifest,
        img_bundle_sz: u32,
        reason: ResetReason,
    ) -> CaliptraResult<ImageVerificationInfo> {
        // Check if manifest has required marker
        if manifest.marker != MANIFEST_MARKER {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_MANIFEST_MARKER_MISMATCH)?;
        }

        // Check if manifest size is valid
        if manifest.size as usize != core::mem::size_of::<ImageManifest>() {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_MANIFEST_SIZE_MISMATCH)?;
        }

        // Check if the PQC key type is valid.
        let pqc_key_type = FwVerificationPqcKeyType::from_u8(manifest.pqc_key_type)
            .ok_or(CaliptraError::IMAGE_VERIFIER_ERR_PQC_KEY_TYPE_INVALID)?;

        // Check if the PQC key type matches the fuse value. Skip this check if unprovisioned.
        if self.env.dev_lifecycle() != Lifecycle::Unprovisioned {
            let pqc_key_type_fuse = self.env.pqc_key_type_fuse()?;
            if pqc_key_type != pqc_key_type_fuse {
                Err(CaliptraError::IMAGE_VERIFIER_ERR_PQC_KEY_TYPE_MISMATCH)?;
            }
        }

        // Verify the preamble
        let preamble = &manifest.preamble;
        let header_info = self.verify_preamble(preamble, reason, pqc_key_type);
        let header_info = okref(&header_info)?;

        // Verify Header
        let header = &manifest.header;
        let toc_info = self.verify_header(header, header_info);
        let toc_info = okref(&toc_info)?;

        // Verify TOC
        let image_info = self.verify_toc(manifest, toc_info, img_bundle_sz);
        let image_info = okref(&image_info)?;

        // Verify FMC
        let fmc_info = self.verify_fmc(image_info.fmc, reason)?;

        // Verify Runtime
        let runtime_info = self.verify_runtime(image_info.runtime)?;

        self.verify_svn(manifest.header.svn)?;

        let effective_fuse_svn = self.effective_fuse_svn();

        let info = ImageVerificationInfo {
            vendor_ecc_pub_key_idx: header_info.vendor_ecc_pub_key_idx,
            vendor_pqc_pub_key_idx: header_info.vendor_pqc_pub_key_idx,
            owner_pub_keys_digest: header_info.owner_pub_keys_digest,
            owner_pub_keys_digest_in_fuses: header_info.owner_pub_keys_digest_in_fuses,
            fmc: fmc_info,
            runtime: runtime_info,
            fw_svn: manifest.header.svn,
            effective_fuse_svn,
            log_info: ImageVerificationLogInfo {
                vendor_ecc_pub_key_idx: header_info.vendor_ecc_pub_key_idx,
                fuse_vendor_ecc_pub_key_revocation: header_info.vendor_ecc_pub_key_revocation,
                fuse_vendor_pqc_pub_key_revocation: header_info.vendor_pqc_pub_key_revocation,
                vendor_pqc_pub_key_idx: header_info.vendor_pqc_pub_key_idx,
                fw_log_info: FirmwareSvnLogInfo {
                    manifest_svn: manifest.header.svn,
                    reserved: 0,
                    fuse_svn: self.env.fw_fuse_svn(),
                },
            },
            pqc_key_type,
        };

        Ok(info)
    }

    /// Verifies that the SVN is supported and, when anti-rollback is enabled,
    /// is greater than or equal to the fuse SVN and soft anti-rollback SVN.
    fn verify_svn(&mut self, fw_svn: u32) -> CaliptraResult<()> {
        // Enforce the key ladder's maximum supported SVN regardless of rollback policy.
        if cfi_launder(fw_svn) > MAX_FIRMWARE_SVN {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_FIRMWARE_SVN_GREATER_THAN_MAX_SUPPORTED)?;
        } else {
            cfi_assert!(fw_svn <= MAX_FIRMWARE_SVN);
        }

        if self.svn_check_required() {
            if cfi_launder(fw_svn) < self.env.fw_fuse_svn() {
                Err(CaliptraError::IMAGE_VERIFIER_ERR_FIRMWARE_SVN_LESS_THAN_FUSE)?;
            } else {
                cfi_assert_ge(fw_svn, self.env.fw_fuse_svn());
            }

            if cfi_launder(fw_svn) < self.env.fw_soft_arb_svn() {
                Err(CaliptraError::IMAGE_VERIFIER_ERR_FIRMWARE_SVN_LESS_THAN_SOFT_ARB)?;
            } else {
                cfi_assert_ge(fw_svn, self.env.fw_soft_arb_svn());
            }
        }
        Ok(())
    }

    /// Calculates the effective fuse SVN.
    ///
    /// If anti-rollback is disabled, the effective fuse-SVN is zero.
    /// Otherwise, it is the value in fuses.
    fn effective_fuse_svn(&mut self) -> u32 {
        if cfi_launder(self.env.anti_rollback_disable()) {
            cfi_assert!(self.env.anti_rollback_disable());
            0_u32
        } else {
            cfi_assert!(!self.env.anti_rollback_disable());
            self.env.fw_fuse_svn()
        }
    }

    /// Verify Preamble
    #[cfg_attr(all(not(test), feature = "cfi"), cfi_impl_fn)]
    fn verify_preamble<'a>(
        &mut self,
        preamble: &'a ImagePreamble,
        reason: ResetReason,
        pqc_key_type: FwVerificationPqcKeyType,
    ) -> CaliptraResult<HeaderInfo<'a>> {
        // Verify Vendor Public Key Info Digest
        self.verify_vendor_pub_key_info_digest(preamble, pqc_key_type)?;

        // Verify Owner Public Key Info Digest
        let (owner_pub_keys_digest, owner_pub_keys_digest_in_fuses) =
            self.verify_owner_pk_digest(preamble, reason)?;

        // Verify ECC Vendor Key Index
        let (vendor_ecc_pub_key_idx, vendor_ecc_pub_key_revocation) =
            self.verify_vendor_ecc_pk_idx(preamble, reason)?;

        // ECC Vendor Information
        let vendor_ecc_info = (
            &preamble.vendor_ecc_active_pub_key,
            &preamble.vendor_sigs.ecc_sig,
        );

        struct PubKeyIndexInfo {
            key_idx: u32,
            key_revocation: u32,
        }

        // Verify PQC Vendor Key Index
        let vendor_pqc_info: PqcKeyInfo<'a>;
        let vendor_pqc_pub_key_idx_info = match pqc_key_type {
            FwVerificationPqcKeyType::LMS => {
                // Read the LMS public key and signature from the preamble
                let (lms_pub_key, _) = ImageLmsPublicKey::ref_from_prefix(
                    preamble.vendor_pqc_active_pub_key.0.as_bytes(),
                )
                .or(Err(
                    CaliptraError::IMAGE_VERIFIER_ERR_LMS_VENDOR_PUB_KEY_INVALID,
                ))?;

                let (lms_sig, _) =
                    ImageLmsSignature::ref_from_prefix(preamble.vendor_sigs.pqc_sig.0.as_bytes())
                        .or(Err(
                        CaliptraError::IMAGE_VERIFIER_ERR_LMS_VENDOR_SIG_INVALID,
                    ))?;

                vendor_pqc_info = PqcKeyInfo::Lms(lms_pub_key, lms_sig);

                // Verify the vendor LMS public key index and revocation status
                let key_revocation = self.env.vendor_lms_pub_key_revocation();
                let vendor_pqc_pub_key_idx =
                    self.verify_vendor_pqc_pk_idx(preamble, reason, key_revocation, pqc_key_type)?;

                // Return the public key index information
                PubKeyIndexInfo {
                    key_idx: vendor_pqc_pub_key_idx,
                    key_revocation,
                }
            }
            FwVerificationPqcKeyType::MLDSA => {
                let (mldsa_pub_key, _) = ImageMldsaPubKey::ref_from_prefix(
                    preamble.vendor_pqc_active_pub_key.0.as_bytes(),
                )
                .or(Err(
                    CaliptraError::IMAGE_VERIFIER_ERR_MLDSA_VENDOR_PUB_KEY_READ_FAILED,
                ))?;

                let (mldsa_sig, _) =
                    ImageMldsaSignature::ref_from_prefix(preamble.vendor_sigs.pqc_sig.0.as_bytes())
                        .or(Err(
                            CaliptraError::IMAGE_VERIFIER_ERR_MLDSA_VENDOR_SIG_READ_FAILED,
                        ))?;

                vendor_pqc_info = PqcKeyInfo::Mldsa(mldsa_pub_key, mldsa_sig);

                // Verify the vendor MLDSA public key index and revocation status
                let key_revocation = self.env.vendor_mldsa_pub_key_revocation();
                let vendor_pqc_pub_key_idx =
                    self.verify_vendor_pqc_pk_idx(preamble, reason, key_revocation, pqc_key_type)?;

                // Return the public key index information
                PubKeyIndexInfo {
                    key_idx: vendor_pqc_pub_key_idx,
                    key_revocation,
                }
            }
        };

        // Owner Information
        let owner_ecc_info = (
            &preamble.owner_pub_keys.ecc_pub_key,
            &preamble.owner_sigs.ecc_sig,
        );

        let owner_pqc_info: PqcKeyInfo<'a> = match pqc_key_type {
            FwVerificationPqcKeyType::LMS => {
                let (lms_pub_key, _) = ImageLmsPublicKey::ref_from_prefix(
                    preamble.owner_pub_keys.pqc_pub_key.0.as_bytes(),
                )
                .or(Err(
                    CaliptraError::IMAGE_VERIFIER_ERR_LMS_OWNER_PUB_KEY_INVALID,
                ))?;

                let (lms_sig, _) =
                    ImageLmsSignature::ref_from_prefix(preamble.owner_sigs.pqc_sig.0.as_bytes())
                        .or(Err(CaliptraError::IMAGE_VERIFIER_ERR_LMS_OWNER_SIG_INVALID))?;

                PqcKeyInfo::Lms(lms_pub_key, lms_sig)
            }
            FwVerificationPqcKeyType::MLDSA => {
                let (mldsa_pub_key, _) = ImageMldsaPubKey::ref_from_prefix(
                    preamble.owner_pub_keys.pqc_pub_key.0.as_bytes(),
                )
                .or(Err(
                    CaliptraError::IMAGE_VERIFIER_ERR_MLDSA_OWNER_PUB_KEY_READ_FAILED,
                ))?;

                let (mldsa_sig, _) =
                    ImageMldsaSignature::ref_from_prefix(preamble.owner_sigs.pqc_sig.0.as_bytes())
                        .or(Err(
                            CaliptraError::IMAGE_VERIFIER_ERR_MLDSA_OWNER_SIG_READ_FAILED,
                        ))?;

                PqcKeyInfo::Mldsa(mldsa_pub_key, mldsa_sig)
            }
        };

        let info = HeaderInfo {
            vendor_ecc_pub_key_idx,
            vendor_pqc_pub_key_idx: vendor_pqc_pub_key_idx_info.key_idx,
            vendor_ecc_info,
            vendor_pqc_info,
            owner_pqc_info,
            owner_pub_keys_digest,
            owner_pub_keys_digest_in_fuses,
            owner_ecc_info,
            vendor_ecc_pub_key_revocation,
            vendor_pqc_pub_key_revocation: vendor_pqc_pub_key_idx_info.key_revocation,
        };

        Ok(info)
    }

    /// Verify Vendor ECC Public Key Index
    fn verify_vendor_ecc_pk_idx(
        &mut self,
        preamble: &ImagePreamble,
        reason: ResetReason,
    ) -> CaliptraResult<(u32, VendorEccPubKeyRevocation)> {
        let key_idx = preamble.vendor_ecc_pub_key_idx;
        let revocation = self.env.vendor_ecc_pub_key_revocation();
        let key_hash_count = preamble
            .vendor_pub_key_info
            .ecc_key_descriptor
            .key_hash_count;
        if cfi_launder(key_hash_count as u32) > VENDOR_ECC_MAX_KEY_COUNT {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_ECC_KEY_DESCRIPTOR_HASH_COUNT_GT_MAX)?;
        } else {
            cfi_assert_le(key_hash_count as u32, VENDOR_ECC_MAX_KEY_COUNT);
        }
        let last_key_idx: u32 = (key_hash_count as u32)
            .checked_sub(1)
            .ok_or(CaliptraError::IMAGE_VERIFIER_ERR_ECC_KEY_DESCRIPTOR_INVALID_HASH_COUNT)?;

        // Check if the key index is within bounds.
        if cfi_launder(key_idx) > last_key_idx {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_PUB_KEY_INDEX_OUT_OF_BOUNDS)?;
        } else {
            cfi_assert_le(key_idx, last_key_idx);
        }

        // Check if key idx is the last key index. Last key index is never revoked.
        if key_idx == last_key_idx {
            cfi_assert_eq(cfi_launder(key_idx), last_key_idx);
        } else {
            let key = VendorEccPubKeyRevocation::from_bits_truncate(0x01u32 << key_idx);
            if cfi_launder(revocation).contains(cfi_launder(key)) {
                Err(CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_PUB_KEY_REVOKED)?;
            } else {
                cfi_assert!(!revocation.contains(key));
            }
        }

        if cfi_launder(reason) == ResetReason::UpdateReset {
            let expected = self.env.vendor_ecc_pub_key_idx_dv();
            if cfi_launder(expected) != key_idx {
                Err(
                    CaliptraError::IMAGE_VERIFIER_ERR_UPDATE_RESET_VENDOR_ECC_PUB_KEY_IDX_MISMATCH,
                )?;
            } else {
                cfi_assert_eq(self.env.vendor_ecc_pub_key_idx_dv(), key_idx);
            }
        } else {
            cfi_assert_ne(reason, ResetReason::UpdateReset);
        }

        Ok((key_idx, revocation))
    }

    /// Verify Vendor PQC (LMS or MLDSA) Public Key Index
    fn verify_vendor_pqc_pk_idx(
        &mut self,
        preamble: &ImagePreamble,
        reason: ResetReason,
        revocation: u32,
        pqc_key_type: FwVerificationPqcKeyType,
    ) -> CaliptraResult<u32> {
        let key_idx = preamble.vendor_pqc_pub_key_idx;
        let key_hash_count = preamble
            .vendor_pub_key_info
            .pqc_key_descriptor
            .key_hash_count;
        let max_key_count = match pqc_key_type {
            FwVerificationPqcKeyType::LMS => VENDOR_LMS_MAX_KEY_COUNT,
            FwVerificationPqcKeyType::MLDSA => VENDOR_MLDSA_MAX_KEY_COUNT,
        };
        if cfi_launder(key_hash_count as u32) > max_key_count {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_PQC_KEY_DESCRIPTOR_HASH_COUNT_GT_MAX)?;
        } else {
            cfi_assert_le(key_hash_count as u32, max_key_count);
        }
        let last_key_idx: u32 = (key_hash_count as u32)
            .checked_sub(1)
            .ok_or(CaliptraError::IMAGE_VERIFIER_ERR_PQC_KEY_DESCRIPTOR_INVALID_HASH_COUNT)?;

        // Check if the key index is within bounds.
        if cfi_launder(key_idx) > last_key_idx {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_PQC_PUB_KEY_INDEX_OUT_OF_BOUNDS)?;
        } else {
            cfi_assert_le(key_idx, last_key_idx);
        }

        // Check if key idx is the last key index. Last key index is never revoked.
        if key_idx == last_key_idx {
            cfi_assert_eq(cfi_launder(key_idx), last_key_idx);
        } else if (cfi_launder(revocation) & (0x01u32 << key_idx)) != 0 {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_PQC_PUB_KEY_REVOKED)?;
        } else {
            cfi_assert_eq(revocation & (0x01u32 << key_idx), 0);
        }

        if cfi_launder(reason) == ResetReason::UpdateReset {
            let expected = self.env.vendor_pqc_pub_key_idx_dv();
            if cfi_launder(expected) != key_idx {
                Err(
                    CaliptraError::IMAGE_VERIFIER_ERR_UPDATE_RESET_VENDOR_PQC_PUB_KEY_IDX_MISMATCH,
                )?;
            } else {
                cfi_assert_eq(self.env.vendor_pqc_pub_key_idx_dv(), key_idx);
            }
        } else {
            cfi_assert_ne(reason, ResetReason::UpdateReset);
        }

        Ok(key_idx)
    }

    /// Verify vendor public key info digest
    fn verify_vendor_pub_key_info_digest(
        &mut self,
        preamble: &ImagePreamble,
        pqc_key_type: FwVerificationPqcKeyType,
    ) -> Result<(), NonZeroU32> {
        // We skip vendor public key fuse digest check in unprovisioned state,
        // but still validate descriptor key counts so downstream index and
        // revocation bitmask checks stay in bounds.
        if cfi_launder(self.env.dev_lifecycle() as u32) == Lifecycle::Unprovisioned as u32 {
            cfi_assert_eq(
                self.env.dev_lifecycle() as u32,
                Lifecycle::Unprovisioned as u32,
            );
            let pub_key_info = preamble.vendor_pub_key_info;
            if pub_key_info.ecc_key_descriptor.key_hash_count == 0 {
                Err(CaliptraError::IMAGE_VERIFIER_ERR_ECC_KEY_DESCRIPTOR_INVALID_HASH_COUNT)?;
            }
            if pub_key_info.ecc_key_descriptor.key_hash_count > VENDOR_ECC_MAX_KEY_COUNT as u8 {
                Err(CaliptraError::IMAGE_VERIFIER_ERR_ECC_KEY_DESCRIPTOR_HASH_COUNT_GT_MAX)?;
            }
            if pub_key_info.pqc_key_descriptor.key_hash_count == 0 {
                Err(CaliptraError::IMAGE_VERIFIER_ERR_PQC_KEY_DESCRIPTOR_INVALID_HASH_COUNT)?;
            }
            if (pqc_key_type == FwVerificationPqcKeyType::LMS
                && pub_key_info.pqc_key_descriptor.key_hash_count > VENDOR_LMS_MAX_KEY_COUNT as u8)
                || (pqc_key_type == FwVerificationPqcKeyType::MLDSA
                    && pub_key_info.pqc_key_descriptor.key_hash_count
                        > VENDOR_MLDSA_MAX_KEY_COUNT as u8)
            {
                Err(CaliptraError::IMAGE_VERIFIER_ERR_PQC_KEY_DESCRIPTOR_HASH_COUNT_GT_MAX)?;
            }
            return Ok(());
        } else {
            cfi_assert_ne(
                self.env.dev_lifecycle() as u32,
                Lifecycle::Unprovisioned as u32,
            );
        }

        // Read expected value from the fuses
        let expected = &self.env.vendor_pub_key_info_digest_fuses();

        // Vendor public key digest from the fuses must never be zero
        cfi_require_non_zero_12_words(
            expected,
            CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_PUB_KEY_DIGEST_INVALID,
        )?;

        let pub_key_info = preamble.vendor_pub_key_info;

        // Validate the ECC key descriptor.
        if pub_key_info.ecc_key_descriptor.version != KEY_DESCRIPTOR_VERSION {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_ECC_KEY_DESCRIPTOR_VERSION_MISMATCH)?;
        }
        if pub_key_info.ecc_key_descriptor.key_hash_count == 0 {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_ECC_KEY_DESCRIPTOR_INVALID_HASH_COUNT)?;
        }
        if pub_key_info.ecc_key_descriptor.key_hash_count > VENDOR_ECC_MAX_KEY_COUNT as u8 {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_ECC_KEY_DESCRIPTOR_HASH_COUNT_GT_MAX)?;
        }

        // Validate the PQC key descriptor.
        if pub_key_info.pqc_key_descriptor.version != KEY_DESCRIPTOR_VERSION {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_PQC_KEY_DESCRIPTOR_VERSION_MISMATCH)?;
        }
        if pub_key_info.pqc_key_descriptor.key_type != pqc_key_type as u8 {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_PQC_KEY_DESCRIPTOR_TYPE_MISMATCH)?;
        }
        if pub_key_info.pqc_key_descriptor.key_hash_count == 0 {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_PQC_KEY_DESCRIPTOR_INVALID_HASH_COUNT)?;
        }
        if (pqc_key_type == FwVerificationPqcKeyType::LMS
            && pub_key_info.pqc_key_descriptor.key_hash_count > VENDOR_LMS_MAX_KEY_COUNT as u8)
            || (pqc_key_type == FwVerificationPqcKeyType::MLDSA
                && pub_key_info.pqc_key_descriptor.key_hash_count
                    > VENDOR_MLDSA_MAX_KEY_COUNT as u8)
        {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_PQC_KEY_DESCRIPTOR_HASH_COUNT_GT_MAX)?;
        }

        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            caliptra_drivers::FipsTestHook::update_hook_cmd_if_hook_set(
                caliptra_drivers::FipsTestHook::FW_LOAD_VENDOR_PUB_KEY_DIGEST_FAILURE,
                caliptra_drivers::FipsTestHook::SHA384_DIGEST_FAILURE,
            )
        };

        let actual = &self.env.sha384_acc_digest_slice(
            preamble.vendor_pub_key_info.as_bytes(),
            CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_PUB_KEY_DIGEST_FAILURE,
        )?;

        cfi_require_eq_12_words(
            expected,
            actual,
            CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_PUB_KEY_DIGEST_MISMATCH,
        )?;

        self.verify_active_ecc_pub_key_digest(preamble)?;
        self.verify_active_pqc_pub_key_digest(preamble, pqc_key_type)?;

        Ok(())
    }

    fn verify_active_ecc_pub_key_digest(&mut self, preamble: &ImagePreamble) -> CaliptraResult<()> {
        let pub_key_info = preamble.vendor_pub_key_info;
        let ecc_key_idx = preamble.vendor_ecc_pub_key_idx;

        if cfi_launder(ecc_key_idx) >= VENDOR_ECC_MAX_KEY_COUNT {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_PUB_KEY_INDEX_OUT_OF_BOUNDS)?;
        } else {
            cfi_assert_lt(ecc_key_idx, VENDOR_ECC_MAX_KEY_COUNT);
        }

        let expected = pub_key_info
            .ecc_key_descriptor
            .key_hash
            .get(ecc_key_idx as usize)
            .ok_or(CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_PUB_KEY_INDEX_OUT_OF_BOUNDS)?;

        let actual = &self.env.sha384_acc_digest_slice(
            preamble.vendor_ecc_active_pub_key.as_bytes(),
            CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_PUB_KEY_DIGEST_FAILURE,
        )?;

        cfi_require_eq_12_words(
            expected,
            actual,
            CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_PUB_KEY_DIGEST_MISMATCH,
        )?;

        Ok(())
    }

    fn verify_active_pqc_pub_key_digest(
        &mut self,
        preamble: &ImagePreamble,
        pqc_key_type: FwVerificationPqcKeyType,
    ) -> CaliptraResult<()> {
        let pub_key_info = preamble.vendor_pub_key_info;
        let pqc_key_idx = preamble.vendor_pqc_pub_key_idx;

        let max_key_count = match pqc_key_type {
            FwVerificationPqcKeyType::LMS => VENDOR_LMS_MAX_KEY_COUNT,
            FwVerificationPqcKeyType::MLDSA => VENDOR_MLDSA_MAX_KEY_COUNT,
        };
        if cfi_launder(pqc_key_idx) >= max_key_count {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_PQC_PUB_KEY_INDEX_OUT_OF_BOUNDS)?;
        } else {
            cfi_assert_lt(pqc_key_idx, max_key_count);
        }

        let expected = pub_key_info
            .pqc_key_descriptor
            .key_hash
            .get(pqc_key_idx as usize)
            .ok_or(CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_PQC_PUB_KEY_INDEX_OUT_OF_BOUNDS)?;

        let size = if pqc_key_type == FwVerificationPqcKeyType::MLDSA {
            MLDSA87_PUB_KEY_BYTE_SIZE
        } else {
            LMS_PUB_KEY_BYTE_SIZE
        };

        let actual = &self.env.sha384_acc_digest_slice(
            &preamble.vendor_pqc_active_pub_key.0.as_bytes()[..size],
            CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_PUB_KEY_DIGEST_FAILURE,
        )?;

        cfi_require_eq_12_words(
            expected,
            actual,
            CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_PQC_PUB_KEY_DIGEST_MISMATCH,
        )?;

        Ok(())
    }

    /// Verify owner public key digest.
    /// Returns a bool indicating whether the digest was in fuses.
    fn verify_owner_pk_digest(
        &mut self,
        preamble: &ImagePreamble,
        reason: ResetReason,
    ) -> CaliptraResult<(ImageDigest384, bool)> {
        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            caliptra_drivers::FipsTestHook::update_hook_cmd_if_hook_set(
                caliptra_drivers::FipsTestHook::FW_LOAD_OWNER_PUB_KEY_DIGEST_FAILURE,
                caliptra_drivers::FipsTestHook::SHA384_DIGEST_FAILURE,
            )
        };

        let actual = &self.env.sha384_acc_digest_slice(
            preamble.owner_pub_keys.as_bytes(),
            CaliptraError::IMAGE_VERIFIER_ERR_OWNER_PUB_KEY_DIGEST_FAILURE,
        )?;

        let fuses_digest = &self.env.owner_pub_key_digest_fuses();
        let owner_pk_in_fuses;

        if cfi_launder(fuses_digest) == ZERO_DIGEST {
            caliptra_cfi_lib::cfi_assert_eq_12_words(fuses_digest, ZERO_DIGEST);
            owner_pk_in_fuses = false;
        } else {
            cfi_require_non_zero_12_words(
                fuses_digest,
                CaliptraError::IMAGE_VERIFIER_ERR_OWNER_PUB_KEY_DIGEST_MISMATCH,
            )?;
            cfi_require_eq_12_words(
                fuses_digest,
                actual,
                CaliptraError::IMAGE_VERIFIER_ERR_OWNER_PUB_KEY_DIGEST_MISMATCH,
            )?;
            owner_pk_in_fuses = true;
        }

        if cfi_launder(reason) == ResetReason::UpdateReset {
            let cold_boot_digest = &self.env.owner_pub_key_digest_dv();
            cfi_require_eq_12_words(
                cold_boot_digest,
                actual,
                CaliptraError::IMAGE_VERIFIER_ERR_UPDATE_RESET_OWNER_DIGEST_FAILURE,
            )?;
        } else {
            cfi_assert_ne(reason, ResetReason::UpdateReset);
        }

        Ok((*actual, cfi_launder(owner_pk_in_fuses)))
    }

    /// Verify Header
    #[cfg_attr(all(not(test), feature = "cfi"), cfi_impl_fn)]
    fn verify_header<'a>(
        &mut self,
        header: &'a ImageHeader,
        info: &HeaderInfo,
    ) -> CaliptraResult<TocInfo<'a>> {
        // Calculate the digest for the header
        let vendor_header_len = offset_of!(ImageHeader, owner_data);
        let vendor_header = &header.as_bytes()[..vendor_header_len];

        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            caliptra_drivers::FipsTestHook::update_hook_cmd_if_hook_set(
                caliptra_drivers::FipsTestHook::FW_LOAD_HEADER_DIGEST_FAILURE,
                caliptra_drivers::FipsTestHook::SHA384_DIGEST_FAILURE,
            )
        };

        // Vendor header digest is calculated up to the owner_data field.
        let vendor_digest_384 = self.env.sha384_acc_digest_slice(
            vendor_header,
            CaliptraError::IMAGE_VERIFIER_ERR_HEADER_DIGEST_FAILURE,
        )?;

        let mut vendor_signdata_holder = ImageSignData {
            digest_384: &vendor_digest_384,
            mldsa_msg: None,
        };

        let owner_digest_384 = self.env.sha384_acc_digest_slice(
            header.as_bytes(),
            CaliptraError::IMAGE_VERIFIER_ERR_HEADER_DIGEST_FAILURE,
        )?;

        let mut owner_signdata_holder = ImageSignData {
            digest_384: &owner_digest_384,
            mldsa_msg: None,
        };

        // Update vendor_signdata_holder and owner_signdata_holder with data if MLDSA validation is required.
        if let PqcKeyInfo::Mldsa(_, _) = info.vendor_pqc_info {
            vendor_signdata_holder.mldsa_msg = Some(vendor_header);
            owner_signdata_holder.mldsa_msg = Some(header.as_bytes());
        }

        // Verify vendor signatures.
        self.verify_vendor_sig(
            &vendor_signdata_holder,
            info.vendor_ecc_info,
            &info.vendor_pqc_info,
        )?;

        // Verify the ECC public key index used to verify header signature is encoded
        // in the header
        if cfi_launder(header.vendor_ecc_pub_key_idx) != info.vendor_ecc_pub_key_idx {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_PUB_KEY_INDEX_MISMATCH)?;
        } else {
            cfi_assert_eq(header.vendor_ecc_pub_key_idx, info.vendor_ecc_pub_key_idx);
        }

        // Verify the PQC (LMS or MLDSA) public key index used to verify header signature is encoded
        // in the header
        if cfi_launder(header.vendor_pqc_pub_key_idx) != info.vendor_pqc_pub_key_idx {
            return Err(CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_PQC_PUB_KEY_INDEX_MISMATCH);
        } else {
            cfi_assert_eq(header.vendor_pqc_pub_key_idx, info.vendor_pqc_pub_key_idx);
        }

        // Debug images can only be loaded in subsystem mode when SS_DEBUG_INTENT is asserted.
        let debug_image = (header.flags & IMAGE_FLAGS_DEBUG_IMAGE) != 0;
        if cfi_launder(debug_image) {
            cfi_assert_bool(debug_image);

            let debug_image_allowed = self.env.debug_image_allowed();
            if !cfi_launder(debug_image_allowed) {
                cfi_assert_bool(!debug_image_allowed);
                Err(CaliptraError::IMAGE_VERIFIER_ERR_DEBUG_IMAGE_NOT_ALLOWED)?;
            }
            cfi_assert_bool(debug_image_allowed);
        } else {
            cfi_assert_bool(!debug_image);
        }

        // Verify owner signatures.
        self.verify_owner_sig(
            &owner_signdata_holder,
            info.owner_ecc_info,
            &info.owner_pqc_info,
        )?;

        let verif_info = TocInfo {
            len: header.toc_len,
            digest: &header.toc_digest,
        };

        Ok(verif_info)
    }

    /// Verify ECC Signature
    #[cfg_attr(all(not(test), feature = "cfi"), cfi_impl_fn)]
    fn verify_ecc_sig(
        &mut self,
        digest: &ImageDigest384,
        pub_key: &ImageEccPubKey,
        sig: &ImageEccSignature,
        is_owner: bool,
    ) -> CaliptraResult<()> {
        let (signature_invalid, pub_key_invalid_arg, sig_invalid_arg) = if is_owner {
            (
                CaliptraError::IMAGE_VERIFIER_ERR_OWNER_ECC_SIGNATURE_INVALID,
                CaliptraError::IMAGE_VERIFIER_ERR_OWNER_ECC_PUB_KEY_INVALID_ARG,
                CaliptraError::IMAGE_VERIFIER_ERR_OWNER_ECC_SIGNATURE_INVALID_ARG,
            )
        } else {
            (
                CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_SIGNATURE_INVALID,
                CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_PUB_KEY_INVALID_ARG,
                CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_SIGNATURE_INVALID_ARG,
            )
        };

        cfi_require_non_zero_12_words(&pub_key.x, pub_key_invalid_arg)?;
        cfi_require_non_zero_12_words(&pub_key.y, pub_key_invalid_arg)?;
        cfi_require_non_zero_12_words(&sig.r, sig_invalid_arg)?;
        cfi_require_non_zero_12_words(&sig.s, sig_invalid_arg)?;

        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            let fips_verify_failure = if is_owner {
                caliptra_drivers::FipsTestHook::FW_LOAD_OWNER_ECC_VERIFY_FAILURE
            } else {
                caliptra_drivers::FipsTestHook::FW_LOAD_VENDOR_ECC_VERIFY_FAILURE
            };
            caliptra_drivers::FipsTestHook::update_hook_cmd_if_hook_set(
                fips_verify_failure,
                caliptra_drivers::FipsTestHook::ECC384_VERIFY_FAILURE,
            )
        };

        let verify_r = self
            .env
            .ecc384_verify(digest, pub_key, sig)
            .map_err(|err| {
                if err == CaliptraError::DRIVER_ECC384_SIGNATURE_VERIFICATION_FAILED {
                    signature_invalid
                } else {
                    self.env.set_fw_extended_error(err.into());
                    if is_owner {
                        CaliptraError::IMAGE_VERIFIER_ERR_OWNER_ECC_VERIFY_FAILURE
                    } else {
                        CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_VERIFY_FAILURE
                    }
                }
            })?;

        cfi_require_eq_12_words(&verify_r.0, &sig.r, signature_invalid)?;

        Ok(())
    }

    /// Verify Vendor Signature
    fn verify_vendor_sig(
        &mut self,
        digest_holder: &ImageSignData,
        ecc_info: (&ImageEccPubKey, &ImageEccSignature),
        pqc_info: &PqcKeyInfo,
    ) -> CaliptraResult<()> {
        let (ecc_pub_key, ecc_sig) = ecc_info;
        self.verify_ecc_sig(digest_holder.digest_384, ecc_pub_key, ecc_sig, false)?;

        // Verify PQC signature.
        match pqc_info {
            PqcKeyInfo::Lms(lms_pub_key, lms_sig) => {
                self.verify_lms_sig(digest_holder.digest_384, lms_pub_key, lms_sig, false)?;
            }
            PqcKeyInfo::Mldsa(mldsa_pub_key, mldsa_sig) => {
                if let Some(mldsa_msg) = digest_holder.mldsa_msg {
                    self.verify_mldsa_sig(mldsa_msg, mldsa_pub_key, mldsa_sig, false)?;
                } else {
                    Err(CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_MLDSA_MSG_MISSING)?;
                }
            }
        }

        Ok(())
    }

    fn verify_owner_sig(
        &mut self,
        digest_holder: &ImageSignData,
        ecc_info: (&ImageEccPubKey, &ImageEccSignature),
        pqc_info: &PqcKeyInfo,
    ) -> CaliptraResult<()> {
        // Verify owner ECC signature
        let (ecc_pub_key, ecc_sig) = ecc_info;
        self.verify_ecc_sig(digest_holder.digest_384, ecc_pub_key, ecc_sig, true)?;

        // Verify owner PQC signature
        match pqc_info {
            PqcKeyInfo::Lms(lms_pub_key, lms_sig) => {
                self.verify_lms_sig(digest_holder.digest_384, lms_pub_key, lms_sig, true)?;
            }
            PqcKeyInfo::Mldsa(mldsa_pub_key, mldsa_sig) => {
                if let Some(mldsa_msg) = digest_holder.mldsa_msg {
                    self.verify_mldsa_sig(mldsa_msg, mldsa_pub_key, mldsa_sig, true)?;
                } else {
                    Err(CaliptraError::IMAGE_VERIFIER_ERR_OWNER_MLDSA_MSG_MISSING)?;
                }
            }
        }

        Ok(())
    }

    /// Verify owner LMS Signature
    fn verify_lms_sig(
        &mut self,
        digest: &ImageDigest384,
        lms_pub_key: &ImageLmsPublicKey,
        lms_sig: &ImageLmsSignature,
        is_owner: bool,
    ) -> CaliptraResult<()> {
        let (verify_failure, signature_invalid) = if is_owner {
            (
                CaliptraError::IMAGE_VERIFIER_ERR_OWNER_LMS_VERIFY_FAILURE,
                CaliptraError::IMAGE_VERIFIER_ERR_OWNER_LMS_SIGNATURE_INVALID,
            )
        } else {
            (
                CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_LMS_VERIFY_FAILURE,
                CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_LMS_SIGNATURE_INVALID,
            )
        };

        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            let fips_verify_failure = if is_owner {
                caliptra_drivers::FipsTestHook::FW_LOAD_OWNER_LMS_VERIFY_FAILURE
            } else {
                caliptra_drivers::FipsTestHook::FW_LOAD_VENDOR_LMS_VERIFY_FAILURE
            };
            caliptra_drivers::FipsTestHook::update_hook_cmd_if_hook_set(
                fips_verify_failure,
                caliptra_drivers::FipsTestHook::LMS_VERIFY_FAILURE,
            )
        };

        let candidate_key = self
            .env
            .lms_verify(digest, lms_pub_key, lms_sig)
            .map_err(|err| {
                self.env.set_fw_extended_error(err.into());
                verify_failure
            })?;

        let pub_key_digest = HashValue::from(lms_pub_key.digest);
        if cfi_launder(&candidate_key.0) != &pub_key_digest.0 {
            return Err(signature_invalid);
        } else {
            caliptra_cfi_lib::cfi_assert_eq_6_words(&candidate_key.0, &pub_key_digest.0);
        }

        Ok(())
    }

    /// Verify MLDSA Signature
    fn verify_mldsa_sig(
        &mut self,
        msg: &[u8],
        mldsa_pub_key: &ImageMldsaPubKey,
        mldsa_sig: &ImageMldsaSignature,
        is_owner: bool,
    ) -> CaliptraResult<()> {
        let (verify_failure, signature_invalid) = if is_owner {
            (
                CaliptraError::IMAGE_VERIFIER_ERR_OWNER_MLDSA_VERIFY_FAILURE,
                CaliptraError::IMAGE_VERIFIER_ERR_OWNER_MLDSA_SIGNATURE_INVALID,
            )
        } else {
            (
                CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_MLDSA_VERIFY_FAILURE,
                CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_MLDSA_SIGNATURE_INVALID,
            )
        };

        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            let fips_verify_failure = if is_owner {
                caliptra_drivers::FipsTestHook::FW_LOAD_OWNER_MLDSA_VERIFY_FAILURE
            } else {
                caliptra_drivers::FipsTestHook::FW_LOAD_VENDOR_MLDSA_VERIFY_FAILURE
            };
            caliptra_drivers::FipsTestHook::update_hook_cmd_if_hook_set(
                fips_verify_failure,
                caliptra_drivers::FipsTestHook::MLDSA_VERIFY_FAILURE,
            )
        };

        let result = self
            .env
            .mldsa87_verify(msg, mldsa_pub_key, mldsa_sig)
            .map_err(|err| {
                self.env.set_fw_extended_error(err.into());
                verify_failure
            })?;

        if cfi_launder(result) != Mldsa87Result::Success {
            return Err(signature_invalid);
        } else {
            caliptra_cfi_lib::cfi_assert_eq(result, Mldsa87Result::Success);
        }

        Ok(())
    }

    /// Verify Table of Contents
    #[cfg_attr(all(not(test), feature = "cfi"), cfi_impl_fn)]
    fn verify_toc<'a>(
        &mut self,
        manifest: &'a ImageManifest,
        verify_info: &TocInfo,
        img_bundle_sz: u32,
    ) -> CaliptraResult<ImageInfo<'a>> {
        if cfi_launder(verify_info.len) != MAX_TOC_ENTRY_COUNT {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_TOC_ENTRY_COUNT_INVALID)?;
        } else {
            cfi_assert_eq(verify_info.len, MAX_TOC_ENTRY_COUNT);
        }

        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            caliptra_drivers::FipsTestHook::update_hook_cmd_if_hook_set(
                caliptra_drivers::FipsTestHook::FW_LOAD_OWNER_TOC_DIGEST_FAILURE,
                caliptra_drivers::FipsTestHook::SHA384_DIGEST_FAILURE,
            )
        };

        let actual = self.env.sha384_acc_digest_slice(
            &manifest.as_bytes()[span_of!(ImageManifest, fmc..=runtime)],
            CaliptraError::IMAGE_VERIFIER_ERR_TOC_DIGEST_FAILURE,
        )?;

        cfi_require_eq_12_words(
            verify_info.digest,
            &actual,
            CaliptraError::IMAGE_VERIFIER_ERR_TOC_DIGEST_MISMATCH,
        )?;

        // Verify the FMC size is not zero.
        if manifest.fmc.image_size() == 0 {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_FMC_SIZE_ZERO)?;
        }

        // Verify the Runtime size is not zero.
        if manifest.runtime.image_size() == 0 {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_SIZE_ZERO)?;
        }

        // Verify the FMC immediately follows the manifest with no gap
        if cfi_launder(manifest.fmc.offset) != IMAGE_MANIFEST_BYTE_SIZE as u32 {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_FMC_OFFSET_INVALID)?;
        } else {
            cfi_assert_eq(manifest.fmc.offset, IMAGE_MANIFEST_BYTE_SIZE as u32);
        }

        // Image length does not exceed the Image Bundle size
        let img_len: u64 = manifest.size as u64
            + manifest.fmc.image_size() as u64
            + manifest.runtime.image_size() as u64;

        if img_len > img_bundle_sz.into() {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_IMAGE_LEN_MORE_THAN_BUNDLE_SIZE)?;
        }

        // Check if fmc and runtime sections overlap in the image.
        let fmc_range = manifest.fmc.image_range()?;
        let runtime_range = manifest.runtime.image_range()?;
        if fmc_range.start < runtime_range.end && fmc_range.end > runtime_range.start {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_FMC_RUNTIME_OVERLAP)?;
        }

        // Ensure the fmc section is before the runtime section in the manifest.
        if fmc_range.end > runtime_range.start {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_FMC_RUNTIME_INCORRECT_ORDER)?;
        }

        if cfi_launder(fmc_range.end) > img_bundle_sz
            || cfi_launder(runtime_range.end) > img_bundle_sz
        {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_IMAGE_LEN_MORE_THAN_BUNDLE_SIZE)?;
        } else {
            cfi_assert_le(fmc_range.end, img_bundle_sz);
            cfi_assert_le(runtime_range.end, img_bundle_sz);
        }

        if cfi_launder(runtime_range.start) != fmc_range.end {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_OFFSET_INVALID)?;
        } else {
            cfi_assert_eq(runtime_range.start, fmc_range.end);
        }

        // Check if fmc and runtime images don't overlap on loading in the ICCM.
        let fmc_load_addr_start = manifest.fmc.load_addr;
        let (fmc_load_addr_end, overflow) =
            fmc_load_addr_start.overflowing_add(manifest.fmc.image_size() - 1);
        if overflow {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_FMC_LOAD_ADDRESS_IMAGE_SIZE_ARITHMETIC_OVERFLOW)?;
        }

        let runtime_load_addr_start = manifest.runtime.load_addr;
        let (runtime_load_addr_end, overflow) =
            runtime_load_addr_start.overflowing_add(manifest.runtime.image_size() - 1);
        if overflow {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_LOAD_ADDRESS_IMAGE_SIZE_ARITHMETIC_OVERFLOW)?;
        }

        if fmc_load_addr_start <= runtime_load_addr_end
            && fmc_load_addr_end >= runtime_load_addr_start
        {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_FMC_RUNTIME_LOAD_ADDR_OVERLAP)?;
        }

        let info = ImageInfo {
            fmc: &manifest.fmc,
            runtime: &manifest.runtime,
        };

        Ok(info)
    }

    // Check if SVN check is required
    #[inline(always)]
    fn svn_check_required(&mut self) -> bool {
        // If device is unprovisioned or if rollback is enabled (anti_rollback_disable == true), don't check the SVN.
        if cfi_launder(self.env.dev_lifecycle() as u32) == Lifecycle::Unprovisioned as u32 {
            cfi_assert_eq(
                self.env.dev_lifecycle() as u32,
                Lifecycle::Unprovisioned as u32,
            );
            false // SVN check not required
        } else if cfi_launder(self.env.anti_rollback_disable()) {
            cfi_assert!(self.env.anti_rollback_disable());
            false // SVN check not required
        } else {
            true // SVN check required
        }
    }

    /// Verify FMC
    #[cfg_attr(all(not(test), feature = "cfi"), cfi_impl_fn)]
    fn verify_fmc(
        &mut self,
        verify_info: &ImageTocEntry,
        reason: ResetReason,
    ) -> CaliptraResult<ImageVerificationExeInfo> {
        let range = verify_info.image_range()?;

        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            caliptra_drivers::FipsTestHook::update_hook_cmd_if_hook_set(
                caliptra_drivers::FipsTestHook::FW_LOAD_FMC_DIGEST_FAILURE,
                caliptra_drivers::FipsTestHook::SHA384_DIGEST_FAILURE,
            )
        };

        let actual = self.env.sha384_acc_digest(
            range.start,
            range.len() as u32,
            CaliptraError::IMAGE_VERIFIER_ERR_FMC_DIGEST_FAILURE,
        )?;

        cfi_require_eq_12_words(
            &verify_info.digest,
            &actual,
            CaliptraError::IMAGE_VERIFIER_ERR_FMC_DIGEST_MISMATCH,
        )?;

        // Size and load-address overflow are checked in verify_toc; use checked
        // arithmetic so load_addr + size == 1 << 32 cannot overflow before - 1.
        let load_addr_end = verify_info
            .size
            .checked_sub(1)
            .and_then(|s| verify_info.load_addr.checked_add(s))
            .ok_or(CaliptraError::IMAGE_VERIFIER_ERR_FMC_LOAD_ADDR_INVALID)?;
        let iccm_range = self.env.iccm_range();
        if !iccm_range.contains(&verify_info.load_addr) || !iccm_range.contains(&load_addr_end) {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_FMC_LOAD_ADDR_INVALID)?;
        } else {
            cfi_assert_ge(verify_info.load_addr, iccm_range.start);
            cfi_assert_lt(load_addr_end, iccm_range.end);
        }
        if !verify_info.load_addr.is_multiple_of(4) {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_FMC_LOAD_ADDR_UNALIGNED)?;
        }

        // Verify execution starts within the authenticated FMC image.
        if !iccm_range.contains(&verify_info.entry_point)
            || verify_info.entry_point < verify_info.load_addr
            || verify_info.entry_point > load_addr_end
        {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_FMC_ENTRY_POINT_INVALID)?;
        }
        if !verify_info.entry_point.is_multiple_of(4) {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_FMC_ENTRY_POINT_UNALIGNED)?;
        }
        if cfi_launder(verify_info.entry_point) != verify_info.load_addr {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_FMC_ENTRY_POINT_NOT_AT_LOAD_ADDR)?;
        } else {
            cfi_assert_eq(verify_info.entry_point, verify_info.load_addr);
        }

        if cfi_launder(reason) == ResetReason::UpdateReset {
            if cfi_launder(actual) != self.env.get_fmc_digest_dv() {
                Err(CaliptraError::IMAGE_VERIFIER_ERR_UPDATE_RESET_FMC_DIGEST_MISMATCH)?;
            } else {
                cfi_assert_eq(actual, self.env.get_fmc_digest_dv());
            }

            // Ensure FMC load address and size are unchanged from cold boot
            let cold_fmc_load_addr = self.env.get_cold_reset_fmc_load_addr();
            let cold_fmc_size = self.env.get_cold_reset_fmc_size();
            if cfi_launder(verify_info.load_addr) != cold_fmc_load_addr
                || cfi_launder(verify_info.size) != cold_fmc_size
            {
                Err(CaliptraError::IMAGE_VERIFIER_ERR_UPDATE_RESET_FMC_LOAD_ADDR_MISMATCH)?;
            } else {
                cfi_assert_eq(verify_info.load_addr, cold_fmc_load_addr);
                cfi_assert_eq(verify_info.size, cold_fmc_size);
            }
        } else {
            cfi_assert_ne(reason, ResetReason::UpdateReset);
        }

        let info = ImageVerificationExeInfo {
            load_addr: verify_info.load_addr,
            entry_point: verify_info.entry_point,
            digest: verify_info.digest,
            size: verify_info.size,
        };

        Ok(info)
    }

    /// Verify Runtime
    #[cfg_attr(all(not(test), feature = "cfi"), cfi_impl_fn)]
    fn verify_runtime(
        &mut self,
        verify_info: &ImageTocEntry,
    ) -> CaliptraResult<ImageVerificationExeInfo> {
        let range = verify_info.image_range()?;

        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            caliptra_drivers::FipsTestHook::update_hook_cmd_if_hook_set(
                caliptra_drivers::FipsTestHook::FW_LOAD_RUNTIME_DIGEST_FAILURE,
                caliptra_drivers::FipsTestHook::SHA384_DIGEST_FAILURE,
            )
        };

        let actual = self.env.sha384_acc_digest(
            range.start,
            range.len() as u32,
            CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_DIGEST_FAILURE,
        )?;

        cfi_require_eq_12_words(
            &verify_info.digest,
            &actual,
            CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_DIGEST_MISMATCH,
        )?;

        // Size and load-address overflow are checked in verify_toc; use checked
        // arithmetic so load_addr + size == 1 << 32 cannot overflow before - 1.
        let load_addr_end = verify_info
            .size
            .checked_sub(1)
            .and_then(|s| verify_info.load_addr.checked_add(s))
            .ok_or(CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_LOAD_ADDR_INVALID)?;
        let iccm_range = self.env.iccm_range();
        if !iccm_range.contains(&verify_info.load_addr) || !iccm_range.contains(&load_addr_end) {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_LOAD_ADDR_INVALID)?;
        } else {
            cfi_assert_ge(verify_info.load_addr, iccm_range.start);
            cfi_assert_lt(load_addr_end, iccm_range.end);
        }
        if !verify_info.load_addr.is_multiple_of(4) {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_LOAD_ADDR_UNALIGNED)?;
        }

        // Verify execution starts within the authenticated Runtime image.
        if !iccm_range.contains(&verify_info.entry_point)
            || verify_info.entry_point < verify_info.load_addr
            || verify_info.entry_point > load_addr_end
        {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_ENTRY_POINT_INVALID)?;
        }
        if !verify_info.entry_point.is_multiple_of(4) {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_ENTRY_POINT_UNALIGNED)?;
        }
        if cfi_launder(verify_info.entry_point) != verify_info.load_addr {
            Err(CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_ENTRY_POINT_NOT_AT_LOAD_ADDR)?;
        } else {
            cfi_assert_eq(verify_info.entry_point, verify_info.load_addr);
        }

        let info = ImageVerificationExeInfo {
            load_addr: verify_info.load_addr,
            entry_point: verify_info.entry_point,
            digest: verify_info.digest,
            size: verify_info.size,
        };

        Ok(info)
    }
}

#[cfg(all(test, target_family = "unix"))]
mod tests {
    use super::*;
    use caliptra_common::memory_layout::*;
    use std::{vec, vec::Vec};

    const DUMMY_DATA: [u32; 12] = [
        0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef,
        0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef,
    ];
    const VENDOR_ECC_PUBKEY: ImageEccPubKey = ImageEccPubKey {
        x: DUMMY_DATA,
        y: DUMMY_DATA,
    };
    const VENDOR_ECC_SIG: ImageEccSignature = ImageEccSignature {
        r: DUMMY_DATA,
        s: DUMMY_DATA,
    };
    fn vendor_lms_pubkey() -> ImageLmsPublicKey {
        ImageLmsPublicKey::default()
    }
    fn vendor_lms_sig() -> ImageLmsSignature {
        ImageLmsSignature::default()
    }
    const OWNER_ECC_PUBKEY: ImageEccPubKey = ImageEccPubKey {
        x: DUMMY_DATA,
        y: DUMMY_DATA,
    };
    const OWNER_ECC_SIG: ImageEccSignature = ImageEccSignature {
        r: DUMMY_DATA,
        s: DUMMY_DATA,
    };

    #[test]
    fn test_preamble_hashes_manifest_snapshot() {
        for pqc_key_type in [
            FwVerificationPqcKeyType::LMS,
            FwVerificationPqcKeyType::MLDSA,
        ] {
            let mut preamble = ImagePreamble {
                vendor_pub_key_info: ImageVendorPubKeyInfo {
                    ecc_key_descriptor: ImageEccKeyDescriptor {
                        version: KEY_DESCRIPTOR_VERSION,
                        key_hash_count: 1,
                        key_hash: [DUMMY_DATA; VENDOR_ECC_MAX_KEY_COUNT as usize],
                        ..Default::default()
                    },
                    pqc_key_descriptor: ImagePqcKeyDescriptor {
                        version: KEY_DESCRIPTOR_VERSION,
                        key_type: pqc_key_type as u8,
                        key_hash_count: 1,
                        key_hash: [DUMMY_DATA; VENDOR_PQC_MAX_KEY_COUNT as usize],
                    },
                },
                vendor_ecc_active_pub_key: VENDOR_ECC_PUBKEY,
                owner_pub_keys: ImageOwnerPubKeys {
                    ecc_pub_key: OWNER_ECC_PUBKEY,
                    ..Default::default()
                },
                ..Default::default()
            };
            preamble.vendor_pqc_active_pub_key.0[0] = 0x5a;
            let mut verifier = ImageVerifier::new(TestEnv {
                lifecycle: Lifecycle::Production,
                vendor_pub_key_digest: DUMMY_DATA,
                owner_pub_key_digest: DUMMY_DATA,
                digest_384: DUMMY_DATA,
                ..Default::default()
            });

            verifier
                .verify_vendor_pub_key_info_digest(&preamble, pqc_key_type)
                .unwrap();
            verifier
                .verify_owner_pk_digest(&preamble, ResetReason::ColdReset)
                .unwrap();

            let pqc_key_size = match pqc_key_type {
                FwVerificationPqcKeyType::LMS => LMS_PUB_KEY_BYTE_SIZE,
                FwVerificationPqcKeyType::MLDSA => MLDSA87_PUB_KEY_BYTE_SIZE,
            };
            assert_eq!(
                verifier.env.manifest_digest_inputs,
                vec![
                    preamble.vendor_pub_key_info.as_bytes().to_vec(),
                    preamble.vendor_ecc_active_pub_key.as_bytes().to_vec(),
                    preamble.vendor_pqc_active_pub_key.0.as_bytes()[..pqc_key_size].to_vec(),
                    preamble.owner_pub_keys.as_bytes().to_vec(),
                ]
            );
        }
    }

    #[test]
    fn test_vendor_ecc_pk_idx_update_rst() {
        let test_env = TestEnv {
            verify_result: true,
            ..Default::default()
        };
        let mut verifier = ImageVerifier::new(test_env);
        let preamble = ImagePreamble {
            vendor_pub_key_info: ImageVendorPubKeyInfo {
                ecc_key_descriptor: ImageEccKeyDescriptor {
                    version: KEY_DESCRIPTOR_VERSION,
                    key_hash_count: 1,
                    reserved: 0,
                    key_hash: ImageEccKeyHashes::default(),
                },
                pqc_key_descriptor: ImagePqcKeyDescriptor {
                    version: KEY_DESCRIPTOR_VERSION,
                    key_type: FwVerificationPqcKeyType::LMS as u8,
                    key_hash_count: 1,
                    key_hash: ImagePqcKeyHashes::default(),
                },
            },
            ..Default::default()
        };

        let result = verifier.verify_vendor_ecc_pk_idx(&preamble, ResetReason::UpdateReset);
        assert!(result.is_ok());
    }

    #[test]
    fn test_vendor_ecc_pk_idx_mismatch_update_rst() {
        let test_env = TestEnv {
            verify_result: true,
            ..Default::default()
        };
        let mut verifier = ImageVerifier::new(test_env);

        let preamble = ImagePreamble {
            vendor_pub_key_info: ImageVendorPubKeyInfo {
                ecc_key_descriptor: ImageEccKeyDescriptor {
                    version: KEY_DESCRIPTOR_VERSION,
                    key_hash_count: 4,
                    reserved: 0,
                    key_hash: ImageEccKeyHashes::default(),
                },
                pqc_key_descriptor: ImagePqcKeyDescriptor {
                    version: KEY_DESCRIPTOR_VERSION,
                    key_type: FwVerificationPqcKeyType::LMS as u8,
                    key_hash_count: 1,
                    key_hash: ImagePqcKeyHashes::default(),
                },
            },
            vendor_ecc_pub_key_idx: 2,
            ..Default::default()
        };

        let result = verifier.verify_vendor_ecc_pk_idx(&preamble, ResetReason::UpdateReset);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_UPDATE_RESET_VENDOR_ECC_PUB_KEY_IDX_MISMATCH)
        );
    }

    #[test]
    fn test_owner_pk_digest_update_rst() {
        let test_env = TestEnv {
            lifecycle: Lifecycle::Production,
            vendor_pub_key_digest: DUMMY_DATA,
            owner_pub_key_digest: DUMMY_DATA,
            digest_384: DUMMY_DATA,
            ..Default::default()
        };

        let mut verifier = ImageVerifier::new(test_env);

        let preamble = ImagePreamble {
            vendor_pub_key_info: ImageVendorPubKeyInfo {
                ecc_key_descriptor: ImageEccKeyDescriptor {
                    version: KEY_DESCRIPTOR_VERSION,

                    key_hash_count: 1,
                    reserved: 0,
                    key_hash: [DUMMY_DATA; 4],
                },
                pqc_key_descriptor: ImagePqcKeyDescriptor {
                    version: KEY_DESCRIPTOR_VERSION,

                    key_type: FwVerificationPqcKeyType::LMS as u8,
                    key_hash_count: 1,
                    key_hash: [DUMMY_DATA; 32],
                },
            },
            ..Default::default()
        };

        let result = verifier.verify_preamble(
            &preamble,
            ResetReason::UpdateReset,
            FwVerificationPqcKeyType::LMS,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_verify_fmc_update_rst() {
        let test_env = TestEnv {
            lifecycle: Lifecycle::Production,
            vendor_pub_key_digest: DUMMY_DATA,
            owner_pub_key_digest: DUMMY_DATA,
            digest_384: DUMMY_DATA,
            fmc_digest: DUMMY_DATA,
            cold_reset_fmc_size: 100,
            ..Default::default()
        };

        let mut verifier = ImageVerifier::new(test_env);

        let verify_info = ImageTocEntry {
            digest: DUMMY_DATA,
            load_addr: ICCM_ORG,
            entry_point: ICCM_ORG,
            size: 100,
            ..Default::default()
        };

        let result = verifier.verify_fmc(&verify_info, ResetReason::UpdateReset);
        assert!(result.is_ok());
    }

    #[test]
    fn test_verify_fmc_mismatch_update_rst() {
        let test_env = TestEnv {
            lifecycle: Lifecycle::Production,
            vendor_pub_key_digest: DUMMY_DATA,
            owner_pub_key_digest: DUMMY_DATA,
            digest_384: DUMMY_DATA,
            ..Default::default()
        };

        let mut verifier = ImageVerifier::new(test_env);
        let verify_info = ImageTocEntry {
            digest: DUMMY_DATA,
            load_addr: ICCM_ORG,
            entry_point: ICCM_ORG,
            size: 100,
            ..Default::default()
        };

        let result = verifier.verify_fmc(&verify_info, ResetReason::UpdateReset);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_UPDATE_RESET_FMC_DIGEST_MISMATCH)
        );
    }

    #[test]
    fn test_owner_verify_preamble_update_rst() {
        let test_env = TestEnv {
            lifecycle: Lifecycle::Production,
            vendor_pub_key_digest: DUMMY_DATA,
            owner_pub_key_digest: DUMMY_DATA,
            digest_384: DUMMY_DATA,
            fmc_digest: DUMMY_DATA,
            ..Default::default()
        };

        let mut verifier = ImageVerifier::new(test_env);
        let preamble = ImagePreamble {
            vendor_pub_key_info: ImageVendorPubKeyInfo {
                ecc_key_descriptor: ImageEccKeyDescriptor {
                    version: KEY_DESCRIPTOR_VERSION,

                    key_hash_count: 1,
                    reserved: 0,
                    key_hash: [DUMMY_DATA; 4],
                },
                pqc_key_descriptor: ImagePqcKeyDescriptor {
                    version: KEY_DESCRIPTOR_VERSION,

                    key_type: FwVerificationPqcKeyType::LMS as u8,
                    key_hash_count: 1,
                    key_hash: [DUMMY_DATA; 32],
                },
            },
            ..Default::default()
        };

        let result = verifier.verify_preamble(
            &preamble,
            ResetReason::UpdateReset,
            FwVerificationPqcKeyType::LMS,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_manifest_marker() {
        let manifest = ImageManifest::default();
        let mut verifier = ImageVerifier::new(TestEnv::default());
        let result = verifier.verify(&manifest, manifest.size, ResetReason::ColdReset);
        assert!(result.is_err());
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_MANIFEST_MARKER_MISMATCH)
        );
    }

    #[test]
    fn test_manifest_size() {
        let manifest = ImageManifest {
            marker: MANIFEST_MARKER,
            size: 100,
            ..Default::default()
        };
        let mut verifier = ImageVerifier::new(TestEnv::default());
        let result = verifier.verify(&manifest, manifest.size, ResetReason::ColdReset);
        assert!(result.is_err());
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_MANIFEST_SIZE_MISMATCH)
        );
    }

    #[test]
    fn test_unprovisioned_invalid_key_hash_counts() {
        let mut verifier = ImageVerifier::new(TestEnv {
            lifecycle: Lifecycle::Unprovisioned,
            ..Default::default()
        });

        let mut preamble = ImagePreamble::default();
        // ECC key_hash_count == 0
        assert_eq!(
            verifier.verify_vendor_pub_key_info_digest(&preamble, FwVerificationPqcKeyType::MLDSA),
            Err(CaliptraError::IMAGE_VERIFIER_ERR_ECC_KEY_DESCRIPTOR_INVALID_HASH_COUNT.into())
        );
        assert_eq!(
            verifier
                .verify_vendor_ecc_pk_idx(&preamble, ResetReason::ColdReset)
                .err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_ECC_KEY_DESCRIPTOR_INVALID_HASH_COUNT)
        );

        // ECC key_hash_count > VENDOR_ECC_MAX_KEY_COUNT
        preamble
            .vendor_pub_key_info
            .ecc_key_descriptor
            .key_hash_count = (VENDOR_ECC_MAX_KEY_COUNT + 1) as u8;
        preamble.vendor_ecc_pub_key_idx = VENDOR_ECC_MAX_KEY_COUNT;
        assert_eq!(
            verifier.verify_vendor_pub_key_info_digest(&preamble, FwVerificationPqcKeyType::MLDSA),
            Err(CaliptraError::IMAGE_VERIFIER_ERR_ECC_KEY_DESCRIPTOR_HASH_COUNT_GT_MAX.into())
        );
        assert_eq!(
            verifier
                .verify_vendor_ecc_pk_idx(&preamble, ResetReason::ColdReset)
                .err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_ECC_KEY_DESCRIPTOR_HASH_COUNT_GT_MAX)
        );

        // Valid ECC, PQC key_hash_count == 0
        preamble
            .vendor_pub_key_info
            .ecc_key_descriptor
            .key_hash_count = 1;
        preamble.vendor_ecc_pub_key_idx = 0;
        assert_eq!(
            verifier.verify_vendor_pub_key_info_digest(&preamble, FwVerificationPqcKeyType::MLDSA),
            Err(CaliptraError::IMAGE_VERIFIER_ERR_PQC_KEY_DESCRIPTOR_INVALID_HASH_COUNT.into())
        );
        assert_eq!(
            verifier.verify_vendor_pqc_pk_idx(
                &preamble,
                ResetReason::ColdReset,
                0,
                FwVerificationPqcKeyType::MLDSA
            ),
            Err(CaliptraError::IMAGE_VERIFIER_ERR_PQC_KEY_DESCRIPTOR_INVALID_HASH_COUNT)
        );

        // Valid ECC, PQC key_hash_count > max (also guards against `1u32 << key_idx` shift overflow)
        preamble
            .vendor_pub_key_info
            .pqc_key_descriptor
            .key_hash_count = 255;
        preamble.vendor_pqc_pub_key_idx = 32;
        assert_eq!(
            verifier.verify_vendor_pub_key_info_digest(&preamble, FwVerificationPqcKeyType::LMS),
            Err(CaliptraError::IMAGE_VERIFIER_ERR_PQC_KEY_DESCRIPTOR_HASH_COUNT_GT_MAX.into())
        );
        assert_eq!(
            verifier.verify_vendor_pqc_pk_idx(
                &preamble,
                ResetReason::ColdReset,
                0,
                FwVerificationPqcKeyType::LMS
            ),
            Err(CaliptraError::IMAGE_VERIFIER_ERR_PQC_KEY_DESCRIPTOR_HASH_COUNT_GT_MAX)
        );

        // Valid MLDSA vs LMS max distinction
        preamble
            .vendor_pub_key_info
            .pqc_key_descriptor
            .key_hash_count = (VENDOR_MLDSA_MAX_KEY_COUNT + 1) as u8;
        preamble.vendor_pqc_pub_key_idx = 0;
        assert_eq!(
            verifier.verify_vendor_pub_key_info_digest(&preamble, FwVerificationPqcKeyType::MLDSA),
            Err(CaliptraError::IMAGE_VERIFIER_ERR_PQC_KEY_DESCRIPTOR_HASH_COUNT_GT_MAX.into())
        );
        assert_eq!(
            verifier.verify_vendor_pub_key_info_digest(&preamble, FwVerificationPqcKeyType::LMS),
            Ok(())
        );
    }

    #[test]
    fn test_svn_greater_than_max_rejected_when_unprovisioned() {
        let mut verifier = ImageVerifier::new(TestEnv {
            lifecycle: Lifecycle::Unprovisioned,
            ..Default::default()
        });

        assert_eq!(
            verifier.verify_svn(MAX_FIRMWARE_SVN + 1),
            Err(CaliptraError::IMAGE_VERIFIER_ERR_FIRMWARE_SVN_GREATER_THAN_MAX_SUPPORTED)
        );
    }

    #[test]
    fn test_svn_greater_than_max_rejected_when_anti_rollback_disabled() {
        let mut verifier = ImageVerifier::new(TestEnv {
            lifecycle: Lifecycle::Production,
            anti_rollback_disable: true,
            ..Default::default()
        });

        assert_eq!(
            verifier.verify_svn(MAX_FIRMWARE_SVN + 1),
            Err(CaliptraError::IMAGE_VERIFIER_ERR_FIRMWARE_SVN_GREATER_THAN_MAX_SUPPORTED)
        );
    }

    #[test]
    fn test_max_svn_accepted_when_anti_rollback_disabled() {
        let mut verifier = ImageVerifier::new(TestEnv {
            lifecycle: Lifecycle::Production,
            anti_rollback_disable: true,
            ..Default::default()
        });

        assert_eq!(verifier.verify_svn(MAX_FIRMWARE_SVN), Ok(()));
    }

    #[test]
    fn test_svn_less_than_fuse_accepted_when_anti_rollback_disabled() {
        let mut verifier = ImageVerifier::new(TestEnv {
            lifecycle: Lifecycle::Production,
            anti_rollback_disable: true,
            fw_fuse_svn: 10,
            ..Default::default()
        });

        assert_eq!(verifier.verify_svn(9), Ok(()));
    }

    #[test]
    fn test_svn_vs_soft_arb() {
        let mut verifier = ImageVerifier::new(TestEnv {
            lifecycle: Lifecycle::Production,
            fw_fuse_svn: 5,
            fw_soft_arb_svn: 10,
            ..Default::default()
        });

        // Fuse floor check runs before soft ARB floor check.
        assert_eq!(
            verifier.verify_svn(4),
            Err(CaliptraError::IMAGE_VERIFIER_ERR_FIRMWARE_SVN_LESS_THAN_FUSE)
        );
        assert_eq!(
            verifier.verify_svn(9),
            Err(CaliptraError::IMAGE_VERIFIER_ERR_FIRMWARE_SVN_LESS_THAN_SOFT_ARB)
        );
        assert_eq!(verifier.verify_svn(10), Ok(()));
        assert_eq!(verifier.verify_svn(11), Ok(()));
    }

    #[test]
    fn test_soft_arb_svn_ignored_when_anti_rollback_disabled_or_unprovisioned() {
        let mut verifier_arb_disabled = ImageVerifier::new(TestEnv {
            lifecycle: Lifecycle::Production,
            anti_rollback_disable: true,
            fw_fuse_svn: 5,
            fw_soft_arb_svn: 10,
            ..Default::default()
        });
        assert_eq!(verifier_arb_disabled.verify_svn(5), Ok(()));

        let mut verifier_unprov = ImageVerifier::new(TestEnv {
            lifecycle: Lifecycle::Unprovisioned,
            fw_fuse_svn: 5,
            fw_soft_arb_svn: 10,
            ..Default::default()
        });
        assert_eq!(verifier_unprov.verify_svn(5), Ok(()));
    }

    #[test]
    fn test_preamble_vendor_pubkey_info_digest() {
        let preamble = ImagePreamble::default();
        let test_env = TestEnv {
            lifecycle: Lifecycle::Production,
            ..Default::default()
        };
        let mut verifier = ImageVerifier::new(test_env);
        let result = verifier.verify_preamble(
            &preamble,
            ResetReason::ColdReset,
            FwVerificationPqcKeyType::LMS,
        );
        assert!(result.is_err());
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_PUB_KEY_DIGEST_INVALID)
        );
    }

    #[test]
    fn test_owner_pk_digest_register() {
        let mut mismatched_digest = DUMMY_DATA;
        mismatched_digest[0] ^= 1;
        let mut partial_digest = DUMMY_DATA;
        partial_digest[11] = 0;

        for (register_digest, expected) in [
            (*ZERO_DIGEST, Ok((DUMMY_DATA, false))),
            (DUMMY_DATA, Ok((DUMMY_DATA, true))),
            (
                mismatched_digest,
                Err(CaliptraError::IMAGE_VERIFIER_ERR_OWNER_PUB_KEY_DIGEST_MISMATCH),
            ),
            (
                partial_digest,
                Err(CaliptraError::IMAGE_VERIFIER_ERR_OWNER_PUB_KEY_DIGEST_MISMATCH),
            ),
        ] {
            let mut verifier = ImageVerifier::new(TestEnv {
                owner_pub_key_digest: register_digest,
                digest_384: DUMMY_DATA,
                ..Default::default()
            });

            assert_eq!(
                verifier.verify_owner_pk_digest(&ImagePreamble::default(), ResetReason::ColdReset),
                expected,
                "owner register: {register_digest:?}"
            );
        }
    }

    #[test]
    fn test_preamble_owner_pubkey_digest() {
        let test_env = TestEnv {
            lifecycle: Lifecycle::Production,
            vendor_pub_key_digest: DUMMY_DATA,
            owner_pub_key_digest: DUMMY_DATA,
            digest_384: DUMMY_DATA,
            ..Default::default()
        };
        let mut verifier = ImageVerifier::new(test_env);
        let preamble = ImagePreamble {
            vendor_pub_key_info: ImageVendorPubKeyInfo {
                ecc_key_descriptor: ImageEccKeyDescriptor {
                    version: KEY_DESCRIPTOR_VERSION,

                    key_hash_count: 1,
                    reserved: 0,
                    key_hash: [DUMMY_DATA; 4],
                },
                pqc_key_descriptor: ImagePqcKeyDescriptor {
                    version: KEY_DESCRIPTOR_VERSION,

                    key_type: FwVerificationPqcKeyType::LMS as u8,
                    key_hash_count: 1,
                    key_hash: [DUMMY_DATA; 32],
                },
            },
            ..Default::default()
        };

        let result = verifier.verify_preamble(
            &preamble,
            ResetReason::ColdReset,
            FwVerificationPqcKeyType::LMS,
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_preamble_vendor_pubkey() {
        let test_env = TestEnv {
            lifecycle: Lifecycle::Production,
            vendor_pub_key_digest: DUMMY_DATA,
            owner_pub_key_digest: DUMMY_DATA,
            ..Default::default()
        };
        let mut verifier = ImageVerifier::new(test_env);
        let preamble = ImagePreamble {
            vendor_pub_key_info: ImageVendorPubKeyInfo {
                ecc_key_descriptor: ImageEccKeyDescriptor {
                    version: KEY_DESCRIPTOR_VERSION,

                    key_hash_count: 1,
                    reserved: 0,
                    key_hash: ImageEccKeyHashes::default(),
                },
                pqc_key_descriptor: ImagePqcKeyDescriptor {
                    version: KEY_DESCRIPTOR_VERSION,

                    key_type: FwVerificationPqcKeyType::LMS as u8,
                    key_hash_count: 1,
                    key_hash: ImagePqcKeyHashes::default(),
                },
            },
            ..Default::default()
        };
        let result = verifier.verify_preamble(
            &preamble,
            ResetReason::ColdReset,
            FwVerificationPqcKeyType::LMS,
        );
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_PUB_KEY_DIGEST_MISMATCH)
        );
    }

    #[test]
    fn test_header_vendor_pubkey_invalid_arg() {
        let test_env = TestEnv::default();
        let mut verifier = ImageVerifier::new(test_env);
        let header = ImageHeader::default();
        let ecc_pubkey = ImageEccPubKey::default();
        let ecc_sig = ImageEccSignature::default();
        let owner_lms_pubkey = ImageLmsPublicKey::default();
        let owner_lms_sig = ImageLmsSignature::default();
        let binding_vendor_lms_pubkey = vendor_lms_pubkey();
        let binding_vendor_lms_sig = vendor_lms_sig();
        let header_info: HeaderInfo = HeaderInfo {
            vendor_ecc_pub_key_idx: 0,
            vendor_pqc_pub_key_idx: 0,
            vendor_ecc_info: (&ImageEccPubKey::default(), &ImageEccSignature::default()),
            vendor_pqc_info: PqcKeyInfo::Lms(&binding_vendor_lms_pubkey, &binding_vendor_lms_sig),
            owner_ecc_info: (&ecc_pubkey, &ecc_sig),
            owner_pqc_info: PqcKeyInfo::Lms(&owner_lms_pubkey, &owner_lms_sig),
            owner_pub_keys_digest: ImageDigest384::default(),
            owner_pub_keys_digest_in_fuses: false,
            vendor_ecc_pub_key_revocation: Default::default(),
            vendor_pqc_pub_key_revocation: Default::default(),
        };
        let result = verifier.verify_header(&header, &header_info);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_PUB_KEY_INVALID_ARG)
        );
    }

    #[test]
    fn test_header_vendor_signature_invalid_arg() {
        let test_env = TestEnv::default();
        let mut verifier = ImageVerifier::new(test_env);
        let header = ImageHeader::default();
        let owner_ecc_pubkey = ImageEccPubKey::default();
        let owner_ecc_sig = ImageEccSignature::default();
        let owner_lms_pubkey = ImageLmsPublicKey::default();
        let owner_lms_sig = ImageLmsSignature::default();
        let binding_vendor_lms_pubkey = vendor_lms_pubkey();
        let binding_vendor_lms_sig = vendor_lms_sig();
        let header_info: HeaderInfo = HeaderInfo {
            vendor_ecc_pub_key_idx: 0,
            vendor_pqc_pub_key_idx: 0,
            vendor_ecc_info: (&VENDOR_ECC_PUBKEY, &ImageEccSignature::default()),
            vendor_pqc_info: PqcKeyInfo::Lms(&binding_vendor_lms_pubkey, &binding_vendor_lms_sig),
            owner_ecc_info: (&owner_ecc_pubkey, &owner_ecc_sig),
            owner_pqc_info: PqcKeyInfo::Lms(&owner_lms_pubkey, &owner_lms_sig),
            owner_pub_keys_digest: ImageDigest384::default(),
            owner_pub_keys_digest_in_fuses: false,
            vendor_ecc_pub_key_revocation: Default::default(),
            vendor_pqc_pub_key_revocation: Default::default(),
        };
        let result = verifier.verify_header(&header, &header_info);
        assert_eq!(
            result.err(),
            // verified error
            Some(CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_SIGNATURE_INVALID_ARG)
        );
    }

    #[test]
    fn test_header_vendor_signature_invalid() {
        let test_env = TestEnv {
            lifecycle: Lifecycle::Production,
            vendor_pub_key_digest: DUMMY_DATA,
            owner_pub_key_digest: DUMMY_DATA,
            ..Default::default()
        };
        let mut verifier = ImageVerifier::new(test_env);
        let header = ImageHeader::default();
        let owner_ecc_pubkey = ImageEccPubKey::default();
        let owner_ecc_sig = ImageEccSignature::default();
        let owner_lms_pubkey = ImageLmsPublicKey::default();
        let owner_lms_sig = ImageLmsSignature::default();
        let binding_vendor_lms_pubkey = vendor_lms_pubkey();
        let binding_vendor_lms_sig = vendor_lms_sig();
        let header_info: HeaderInfo = HeaderInfo {
            vendor_ecc_pub_key_idx: 0,
            vendor_pqc_pub_key_idx: 0,
            vendor_ecc_info: (&VENDOR_ECC_PUBKEY, &VENDOR_ECC_SIG),
            vendor_pqc_info: PqcKeyInfo::Lms(&binding_vendor_lms_pubkey, &binding_vendor_lms_sig),
            owner_ecc_info: (&owner_ecc_pubkey, &owner_ecc_sig),
            owner_pqc_info: PqcKeyInfo::Lms(&owner_lms_pubkey, &owner_lms_sig),
            owner_pub_keys_digest: ImageDigest384::default(),
            owner_pub_keys_digest_in_fuses: false,
            vendor_ecc_pub_key_revocation: Default::default(),
            vendor_pqc_pub_key_revocation: Default::default(),
        };
        let result = verifier.verify_header(&header, &header_info);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_SIGNATURE_INVALID)
        );
    }

    #[test]
    fn test_header_vendor_lms_signature_invalid() {
        let test_env = TestEnv {
            lifecycle: Lifecycle::Production,
            vendor_pub_key_digest: DUMMY_DATA,
            owner_pub_key_digest: DUMMY_DATA,
            verify_result: true,
            ..Default::default()
        };
        let mut verifier = ImageVerifier::new(test_env);
        let header = ImageHeader::default();
        let owner_ecc_pubkey = ImageEccPubKey::default();
        let owner_ecc_sig = ImageEccSignature::default();
        let owner_lms_pubkey = ImageLmsPublicKey::default();
        let owner_lms_sig = ImageLmsSignature::default();
        let binding_vendor_lms_pubkey = vendor_lms_pubkey();
        let binding_vendor_lms_sig = vendor_lms_sig();
        let header_info: HeaderInfo = HeaderInfo {
            vendor_ecc_pub_key_idx: 0,
            vendor_pqc_pub_key_idx: 0,
            vendor_ecc_pub_key_revocation: Default::default(),
            vendor_ecc_info: (&VENDOR_ECC_PUBKEY, &VENDOR_ECC_SIG),
            vendor_pqc_info: PqcKeyInfo::Lms(&binding_vendor_lms_pubkey, &binding_vendor_lms_sig),
            owner_ecc_info: (&owner_ecc_pubkey, &owner_ecc_sig),
            owner_pqc_info: PqcKeyInfo::Lms(&owner_lms_pubkey, &owner_lms_sig),
            owner_pub_keys_digest: ImageDigest384::default(),
            owner_pub_keys_digest_in_fuses: false,
            vendor_pqc_pub_key_revocation: Default::default(),
        };
        let result = verifier.verify_header(&header, &header_info);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_LMS_SIGNATURE_INVALID)
        );
    }

    #[test]
    fn test_header_incorrect_pubkey_index() {
        let test_env = TestEnv {
            verify_result: true,
            verify_pqc_result: true,
            ..Default::default()
        };
        let mut verifier = ImageVerifier::new(test_env);
        let header = ImageHeader::default();
        let owner_ecc_pubkey = ImageEccPubKey::default();
        let owner_ecc_sig = ImageEccSignature::default();
        let owner_lms_pubkey = ImageLmsPublicKey::default();
        let owner_lms_sig = ImageLmsSignature::default();
        let binding_vendor_lms_pubkey = vendor_lms_pubkey();
        let binding_vendor_lms_sig = vendor_lms_sig();
        let header_info: HeaderInfo = HeaderInfo {
            vendor_ecc_pub_key_idx: 1,
            vendor_pqc_pub_key_idx: 0,
            vendor_ecc_info: (&VENDOR_ECC_PUBKEY, &VENDOR_ECC_SIG),
            vendor_pqc_info: PqcKeyInfo::Lms(&binding_vendor_lms_pubkey, &binding_vendor_lms_sig),
            owner_ecc_info: (&owner_ecc_pubkey, &owner_ecc_sig),
            owner_pqc_info: PqcKeyInfo::Lms(&owner_lms_pubkey, &owner_lms_sig),
            owner_pub_keys_digest: ImageDigest384::default(),
            owner_pub_keys_digest_in_fuses: false,
            vendor_ecc_pub_key_revocation: Default::default(),
            vendor_pqc_pub_key_revocation: Default::default(),
        };
        let result = verifier.verify_header(&header, &header_info);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_PUB_KEY_INDEX_MISMATCH)
        );
    }

    #[test]
    fn test_header_incorrect_lms_pubkey_index() {
        let test_env = TestEnv {
            verify_result: true,
            verify_pqc_result: true,
            ..Default::default()
        };
        let mut verifier = ImageVerifier::new(test_env);
        let header = ImageHeader::default();
        let owner_ecc_pubkey = ImageEccPubKey::default();
        let owner_ecc_sig = ImageEccSignature::default();
        let owner_lms_pubkey = ImageLmsPublicKey::default();
        let owner_lms_sig = ImageLmsSignature::default();
        let binding_vendor_lms_pubkey = vendor_lms_pubkey();
        let binding_vendor_lms_sig = vendor_lms_sig();
        let header_info: HeaderInfo = HeaderInfo {
            vendor_ecc_pub_key_idx: 0,
            vendor_pqc_pub_key_idx: 1,
            vendor_ecc_info: (&VENDOR_ECC_PUBKEY, &VENDOR_ECC_SIG),
            vendor_pqc_info: PqcKeyInfo::Lms(&binding_vendor_lms_pubkey, &binding_vendor_lms_sig),
            owner_ecc_info: (&owner_ecc_pubkey, &owner_ecc_sig),
            owner_pqc_info: PqcKeyInfo::Lms(&owner_lms_pubkey, &owner_lms_sig),
            owner_pub_keys_digest: ImageDigest384::default(),
            owner_pub_keys_digest_in_fuses: false,
            vendor_ecc_pub_key_revocation: Default::default(),
            vendor_pqc_pub_key_revocation: Default::default(),
        };
        let result = verifier.verify_header(&header, &header_info);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_PQC_PUB_KEY_INDEX_MISMATCH)
        );
    }

    #[test]
    fn test_header_owner_pubkey_invalid_arg() {
        let test_env = TestEnv {
            verify_result: true,
            verify_pqc_result: true,
            ..Default::default()
        };
        let mut verifier = ImageVerifier::new(test_env);
        let header = ImageHeader::default();
        let owner_ecc_pubkey = ImageEccPubKey::default();
        let owner_ecc_sig = ImageEccSignature::default();
        let owner_lms_pubkey = ImageLmsPublicKey::default();
        let owner_lms_sig = ImageLmsSignature::default();
        let binding_vendor_lms_pubkey = vendor_lms_pubkey();
        let binding_vendor_lms_sig = vendor_lms_sig();
        let header_info: HeaderInfo = HeaderInfo {
            vendor_ecc_pub_key_idx: 0,
            vendor_pqc_pub_key_idx: 0,
            vendor_ecc_info: (&VENDOR_ECC_PUBKEY, &VENDOR_ECC_SIG),
            vendor_pqc_info: PqcKeyInfo::Lms(&binding_vendor_lms_pubkey, &binding_vendor_lms_sig),
            owner_ecc_info: (&owner_ecc_pubkey, &owner_ecc_sig),
            owner_pqc_info: PqcKeyInfo::Lms(&owner_lms_pubkey, &owner_lms_sig),
            owner_pub_keys_digest: ImageDigest384::default(),
            owner_pub_keys_digest_in_fuses: false,
            vendor_ecc_pub_key_revocation: Default::default(),
            vendor_pqc_pub_key_revocation: Default::default(),
        };
        let result = verifier.verify_header(&header, &header_info);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_OWNER_ECC_PUB_KEY_INVALID_ARG)
        );
    }

    #[test]
    fn test_header_owner_signature_invalid_arg() {
        let test_env = TestEnv {
            verify_result: true,
            verify_pqc_result: true,
            ..Default::default()
        };
        let mut verifier = ImageVerifier::new(test_env);
        let header = ImageHeader::default();
        let owner_ecc_sig = ImageEccSignature::default();
        let owner_lms_pubkey = ImageLmsPublicKey::default();
        let owner_lms_sig = ImageLmsSignature::default();
        let binding_vendor_lms_pubkey = vendor_lms_pubkey();
        let binding_vendor_lms_sig = vendor_lms_sig();
        let header_info: HeaderInfo = HeaderInfo {
            vendor_ecc_pub_key_idx: 0,
            vendor_pqc_pub_key_idx: 0,
            vendor_ecc_info: (&VENDOR_ECC_PUBKEY, &VENDOR_ECC_SIG),
            vendor_pqc_info: PqcKeyInfo::Lms(&binding_vendor_lms_pubkey, &binding_vendor_lms_sig),
            owner_ecc_info: (&OWNER_ECC_PUBKEY, &owner_ecc_sig),
            owner_pqc_info: PqcKeyInfo::Lms(&owner_lms_pubkey, &owner_lms_sig),
            owner_pub_keys_digest: ImageDigest384::default(),
            owner_pub_keys_digest_in_fuses: false,
            vendor_ecc_pub_key_revocation: Default::default(),
            vendor_pqc_pub_key_revocation: Default::default(),
        };
        let result = verifier.verify_header(&header, &header_info);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_OWNER_ECC_SIGNATURE_INVALID_ARG)
        );
    }

    #[test]
    fn test_header_success() {
        let test_env = TestEnv {
            verify_result: true,
            verify_pqc_result: true,
            ..Default::default()
        };
        let mut verifier = ImageVerifier::new(test_env);
        let header = ImageHeader {
            toc_len: 100,
            toc_digest: DUMMY_DATA,
            ..Default::default()
        };
        let owner_lms_pubkey = ImageLmsPublicKey::default();
        let owner_lms_sig = ImageLmsSignature::default();
        let binding_vendor_lms_pubkey = vendor_lms_pubkey();
        let binding_vendor_lms_sig = vendor_lms_sig();
        let header_info: HeaderInfo = HeaderInfo {
            vendor_ecc_pub_key_idx: 0,
            vendor_pqc_pub_key_idx: 0,
            vendor_ecc_info: (&VENDOR_ECC_PUBKEY, &VENDOR_ECC_SIG),
            vendor_pqc_info: PqcKeyInfo::Lms(&binding_vendor_lms_pubkey, &binding_vendor_lms_sig),
            owner_ecc_info: (&OWNER_ECC_PUBKEY, &OWNER_ECC_SIG),
            owner_pqc_info: PqcKeyInfo::Lms(&owner_lms_pubkey, &owner_lms_sig),
            owner_pub_keys_digest: ImageDigest384::default(),
            owner_pub_keys_digest_in_fuses: false,
            vendor_ecc_pub_key_revocation: Default::default(),
            vendor_pqc_pub_key_revocation: Default::default(),
        };
        let toc_info = verifier.verify_header(&header, &header_info).unwrap();
        assert_eq!(toc_info.len, 100);
        assert_eq!(toc_info.digest, &DUMMY_DATA);
        assert_eq!(
            verifier.env.manifest_digest_inputs,
            vec![
                header.as_bytes()[..offset_of!(ImageHeader, owner_data)].to_vec(),
                header.as_bytes().to_vec(),
            ]
        );
    }

    #[test]
    fn test_debug_image_rejected_without_permission() {
        let test_env = TestEnv {
            verify_result: true,
            verify_pqc_result: true,
            ..Default::default()
        };
        let mut verifier = ImageVerifier::new(test_env);
        let header = ImageHeader {
            flags: IMAGE_FLAGS_DEBUG_IMAGE,
            ..Default::default()
        };
        let binding_vendor_lms_pubkey = vendor_lms_pubkey();
        let binding_vendor_lms_sig = vendor_lms_sig();
        let owner_lms_pubkey = ImageLmsPublicKey::default();
        let owner_lms_sig = ImageLmsSignature::default();
        let header_info = HeaderInfo {
            vendor_ecc_pub_key_idx: 0,
            vendor_pqc_pub_key_idx: 0,
            vendor_ecc_info: (&VENDOR_ECC_PUBKEY, &VENDOR_ECC_SIG),
            vendor_pqc_info: PqcKeyInfo::Lms(&binding_vendor_lms_pubkey, &binding_vendor_lms_sig),
            owner_ecc_info: (&ImageEccPubKey::default(), &ImageEccSignature::default()),
            owner_pqc_info: PqcKeyInfo::Lms(&owner_lms_pubkey, &owner_lms_sig),
            owner_pub_keys_digest: ImageDigest384::default(),
            owner_pub_keys_digest_in_fuses: false,
            vendor_ecc_pub_key_revocation: Default::default(),
            vendor_pqc_pub_key_revocation: Default::default(),
        };

        assert_eq!(
            verifier.verify_header(&header, &header_info).err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_DEBUG_IMAGE_NOT_ALLOWED)
        );
    }

    #[test]
    fn test_debug_image_allowed_with_permission() {
        let test_env = TestEnv {
            verify_result: true,
            verify_pqc_result: true,
            debug_image_allowed: true,
            ..Default::default()
        };
        let mut verifier = ImageVerifier::new(test_env);
        let header = ImageHeader {
            flags: IMAGE_FLAGS_DEBUG_IMAGE,
            ..Default::default()
        };
        let binding_vendor_lms_pubkey = vendor_lms_pubkey();
        let binding_vendor_lms_sig = vendor_lms_sig();
        let owner_lms_pubkey = ImageLmsPublicKey::default();
        let owner_lms_sig = ImageLmsSignature::default();
        let header_info = HeaderInfo {
            vendor_ecc_pub_key_idx: 0,
            vendor_pqc_pub_key_idx: 0,
            vendor_ecc_info: (&VENDOR_ECC_PUBKEY, &VENDOR_ECC_SIG),
            vendor_pqc_info: PqcKeyInfo::Lms(&binding_vendor_lms_pubkey, &binding_vendor_lms_sig),
            owner_ecc_info: (&OWNER_ECC_PUBKEY, &OWNER_ECC_SIG),
            owner_pqc_info: PqcKeyInfo::Lms(&owner_lms_pubkey, &owner_lms_sig),
            owner_pub_keys_digest: ImageDigest384::default(),
            owner_pub_keys_digest_in_fuses: false,
            vendor_ecc_pub_key_revocation: Default::default(),
            vendor_pqc_pub_key_revocation: Default::default(),
        };

        assert!(verifier.verify_header(&header, &header_info).is_ok());
    }

    #[test]
    fn test_debug_image_vendor_error_precedes_permission_error() {
        let mut verifier = ImageVerifier::new(TestEnv::default());
        let header = ImageHeader {
            flags: IMAGE_FLAGS_DEBUG_IMAGE,
            ..Default::default()
        };
        let binding_vendor_lms_pubkey = vendor_lms_pubkey();
        let binding_vendor_lms_sig = vendor_lms_sig();
        let owner_lms_pubkey = ImageLmsPublicKey::default();
        let owner_lms_sig = ImageLmsSignature::default();
        let header_info = HeaderInfo {
            vendor_ecc_pub_key_idx: 0,
            vendor_pqc_pub_key_idx: 0,
            vendor_ecc_info: (&VENDOR_ECC_PUBKEY, &VENDOR_ECC_SIG),
            vendor_pqc_info: PqcKeyInfo::Lms(&binding_vendor_lms_pubkey, &binding_vendor_lms_sig),
            owner_ecc_info: (&ImageEccPubKey::default(), &ImageEccSignature::default()),
            owner_pqc_info: PqcKeyInfo::Lms(&owner_lms_pubkey, &owner_lms_sig),
            owner_pub_keys_digest: ImageDigest384::default(),
            owner_pub_keys_digest_in_fuses: false,
            vendor_ecc_pub_key_revocation: Default::default(),
            vendor_pqc_pub_key_revocation: Default::default(),
        };

        assert_eq!(
            verifier.verify_header(&header, &header_info).err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_SIGNATURE_INVALID)
        );
    }

    #[test]
    fn test_toc_incorrect_length() {
        let manifest = ImageManifest::default();
        let test_env = TestEnv::default();
        let mut verifier = ImageVerifier::new(test_env);
        let toc_info = TocInfo {
            len: MAX_TOC_ENTRY_COUNT / 2,
            digest: &ImageDigest384::default(),
        };
        let result = verifier.verify_toc(&manifest, &toc_info, manifest.size);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_TOC_ENTRY_COUNT_INVALID)
        );
    }

    #[test]
    fn test_toc_digest_mismatch() {
        let manifest = ImageManifest::default();
        let test_env = TestEnv::default();
        let mut verifier = ImageVerifier::new(test_env);
        let toc_info = TocInfo {
            len: MAX_TOC_ENTRY_COUNT,
            digest: &DUMMY_DATA,
        };
        let result = verifier.verify_toc(&manifest, &toc_info, manifest.size);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_TOC_DIGEST_MISMATCH)
        );
        assert_eq!(
            verifier.env.manifest_digest_inputs,
            vec![manifest.as_bytes()[span_of!(ImageManifest, fmc..=runtime)].to_vec()]
        );
    }

    #[test]
    fn test_toc_fmc_rt_overlap() {
        let mut manifest = ImageManifest::default();
        let test_env = TestEnv::default();
        let mut verifier = ImageVerifier::new(test_env);
        let toc_info = TocInfo {
            len: MAX_TOC_ENTRY_COUNT,
            digest: &ImageDigest384::default(),
        };

        // Must use valid FMC offset or failure code will not be what is intended
        let manifest_sz = IMAGE_MANIFEST_BYTE_SIZE as u32;

        // Case 0:
        // [-FMC--]
        // [--RT--]
        manifest.fmc.offset = manifest_sz;
        manifest.fmc.size = 100;
        manifest.runtime.offset = manifest_sz;
        manifest.runtime.size = 100;
        let result = verifier.verify_toc(
            &manifest,
            &toc_info,
            manifest.size + manifest.fmc.image_size() + manifest.runtime.image_size(),
        );
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_FMC_RUNTIME_OVERLAP)
        );

        // Case 1:
        // [-FMC--]
        //        [--RT--]
        manifest.fmc.offset = manifest_sz;
        manifest.fmc.size = 100;
        manifest.runtime.offset = manifest_sz + 99;
        manifest.runtime.size = 200;
        let result = verifier.verify_toc(
            &manifest,
            &toc_info,
            manifest.size + manifest.fmc.image_size() + manifest.runtime.image_size(),
        );
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_FMC_RUNTIME_OVERLAP)
        );

        // Case 2:
        // [-FMC--]
        //   [-RT-]
        manifest.fmc.offset = manifest_sz;
        manifest.fmc.size = 100;
        manifest.runtime.offset = manifest_sz + 5;
        manifest.runtime.size = 100;
        let result = verifier.verify_toc(
            &manifest,
            &toc_info,
            manifest.size + manifest.fmc.image_size() + manifest.runtime.image_size(),
        );
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_FMC_RUNTIME_OVERLAP)
        );

        // Case 3:
        //   [-FMC-]
        // [---RT--]
        manifest.fmc.offset = manifest_sz;
        manifest.fmc.size = 100;
        manifest.runtime.offset = manifest_sz - 5;
        manifest.runtime.size = 100;
        let result = verifier.verify_toc(
            &manifest,
            &toc_info,
            manifest.size + manifest.fmc.image_size() + manifest.runtime.image_size(),
        );
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_FMC_RUNTIME_OVERLAP)
        );

        // Case 4:
        //        [-FMC--]
        // [--RT--]
        manifest.runtime.offset = manifest_sz - 99;
        manifest.runtime.size = 100;
        manifest.fmc.offset = manifest_sz;
        manifest.fmc.size = 200;
        let result = verifier.verify_toc(
            &manifest,
            &toc_info,
            manifest.size + manifest.fmc.image_size() + manifest.runtime.image_size(),
        );
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_FMC_RUNTIME_OVERLAP)
        );

        // Case 5:
        //  [---FMC---]
        //    [-RT-]
        manifest.fmc.offset = manifest_sz;
        manifest.fmc.size = 500;
        manifest.runtime.offset = manifest_sz + 50;
        manifest.runtime.size = 200;
        let result = verifier.verify_toc(
            &manifest,
            &toc_info,
            manifest.size + manifest.fmc.image_size() + manifest.runtime.image_size(),
        );
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_FMC_RUNTIME_OVERLAP)
        );

        // Case 6:
        //  [----RT----]
        //    [-FMC-]
        manifest.runtime.offset = manifest_sz - 20;
        manifest.runtime.size = 200;
        manifest.fmc.offset = manifest_sz;
        manifest.fmc.size = 30;
        let result = verifier.verify_toc(
            &manifest,
            &toc_info,
            manifest.size + manifest.fmc.image_size() + manifest.runtime.image_size(),
        );
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_FMC_RUNTIME_OVERLAP)
        );
    }

    #[test]
    fn test_toc_fmc_offset_invalid() {
        let mut manifest = ImageManifest::default();
        let test_env = TestEnv::default();
        let mut verifier = ImageVerifier::new(test_env);
        let toc_info = TocInfo {
            len: MAX_TOC_ENTRY_COUNT,
            digest: &ImageDigest384::default(),
        };

        // FMC offset is zero (gap or missing manifest prefix)
        manifest.fmc.offset = 0;
        manifest.fmc.size = 100;
        manifest.runtime.offset = 100;
        manifest.runtime.size = 200;
        let result = verifier.verify_toc(
            &manifest,
            &toc_info,
            manifest.size + manifest.fmc.image_size() + manifest.runtime.image_size(),
        );
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_FMC_OFFSET_INVALID)
        );

        // FMC offset has a gap after the manifest
        manifest.fmc.offset = IMAGE_MANIFEST_BYTE_SIZE as u32 + 0x100;
        let result = verifier.verify_toc(
            &manifest,
            &toc_info,
            manifest.size + manifest.fmc.image_size() + manifest.runtime.image_size(),
        );
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_FMC_OFFSET_INVALID)
        );
    }

    #[test]
    fn test_size_failure() {
        let mut manifest = ImageManifest::default();
        let test_env = TestEnv::default();
        let mut verifier = ImageVerifier::new(test_env);
        let toc_info = TocInfo {
            len: MAX_TOC_ENTRY_COUNT,
            digest: &ImageDigest384::default(),
        };
        let manifest_sz = IMAGE_MANIFEST_BYTE_SIZE as u32;

        manifest.fmc.offset = manifest_sz;
        manifest.fmc.size = 0;
        manifest.runtime.offset = manifest_sz + 100;
        manifest.runtime.size = 200;
        let result = verifier.verify_toc(&manifest, &toc_info, 500);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_FMC_SIZE_ZERO)
        );

        // RT size == 0
        manifest.fmc.offset = manifest_sz;
        manifest.fmc.size = 100;
        manifest.runtime.offset = manifest_sz + 100;
        manifest.runtime.size = 0;
        let result = verifier.verify_toc(&manifest, &toc_info, 500);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_SIZE_ZERO)
        );

        // [-FMC--]
        // [--RT--]
        manifest.fmc.offset = manifest_sz;
        manifest.fmc.size = 100;
        manifest.runtime.offset = manifest_sz + 100;
        manifest.runtime.size = 200;
        let result = verifier.verify_toc(&manifest, &toc_info, 100);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_IMAGE_LEN_MORE_THAN_BUNDLE_SIZE)
        );
    }

    #[test]
    fn test_size_success() {
        let mut manifest = ImageManifest::default();
        let test_env = TestEnv::default();
        let mut verifier = ImageVerifier::new(test_env);
        let toc_info = TocInfo {
            len: MAX_TOC_ENTRY_COUNT,
            digest: &ImageDigest384::default(),
        };
        let manifest_sz = IMAGE_MANIFEST_BYTE_SIZE as u32;

        manifest.fmc.offset = manifest_sz;
        manifest.fmc.size = 100;
        manifest.runtime.offset = manifest_sz + 100;
        manifest.runtime.size = 200;
        manifest.fmc.load_addr = 0x1000;
        manifest.runtime.load_addr = 0x2000;
        let result = verifier.verify_toc(
            &manifest,
            &toc_info,
            manifest.size + manifest.fmc.image_size() + manifest.runtime.image_size(),
        );

        assert!(result.is_ok());
    }

    #[test]
    fn test_toc_source_bounds() {
        let manifest_size = IMAGE_MANIFEST_BYTE_SIZE as u32;
        let mut manifest = ImageManifest {
            fmc: ImageTocEntry {
                offset: manifest_size,
                size: 128,
                load_addr: ICCM_ORG,
                ..Default::default()
            },
            runtime: ImageTocEntry {
                offset: manifest_size + 256,
                size: 128,
                load_addr: ICCM_ORG + 256,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut verifier = ImageVerifier::new(TestEnv::default());
        let toc_info = TocInfo {
            len: MAX_TOC_ENTRY_COUNT,
            digest: &ImageDigest384::default(),
        };
        let runtime_end = manifest.runtime.image_range().unwrap().end;
        let size_sum = manifest.size + manifest.fmc.size + manifest.runtime.size;

        for bundle_size in [size_sum, runtime_end - 1] {
            assert_eq!(
                verifier.verify_toc(&manifest, &toc_info, bundle_size).err(),
                Some(CaliptraError::IMAGE_VERIFIER_ERR_IMAGE_LEN_MORE_THAN_BUNDLE_SIZE)
            );
        }

        let fmc_end = manifest.fmc.image_range().unwrap().end;
        for gap in [1, 4, 16, 128] {
            manifest.runtime.offset = fmc_end + gap;
            let runtime_end = manifest.runtime.image_range().unwrap().end;
            for bundle_size in [runtime_end, runtime_end + 16] {
                assert_eq!(
                    verifier.verify_toc(&manifest, &toc_info, bundle_size).err(),
                    Some(CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_OFFSET_INVALID),
                    "runtime gap {gap}, bundle size {bundle_size}"
                );
            }
        }

        manifest.runtime.offset = fmc_end;
        let runtime_end = manifest.runtime.image_range().unwrap().end;
        for bundle_size in [runtime_end, runtime_end + 16] {
            assert!(verifier
                .verify_toc(&manifest, &toc_info, bundle_size)
                .is_ok());
        }

        manifest.runtime.offset = u32::MAX - 64;
        assert_eq!(
            verifier.verify_toc(&manifest, &toc_info, u32::MAX).err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_TOC_ENTRY_RANGE_ARITHMETIC_OVERFLOW)
        );
    }

    #[test]
    fn test_toc_fmc_rt_order() {
        let mut manifest = ImageManifest::default();
        let test_env = TestEnv::default();
        let mut verifier = ImageVerifier::new(test_env);
        let toc_info = TocInfo {
            len: MAX_TOC_ENTRY_COUNT,
            digest: &ImageDigest384::default(),
        };
        let manifest_sz = IMAGE_MANIFEST_BYTE_SIZE as u32;

        // [-FMC--]
        // [--RT--]
        manifest.runtime.offset = manifest_sz - 100;
        manifest.runtime.size = 100;
        manifest.fmc.offset = manifest_sz;
        manifest.fmc.size = 200;
        let result = verifier.verify_toc(
            &manifest,
            &toc_info,
            manifest.size + manifest.fmc.image_size() + manifest.runtime.image_size(),
        );
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_FMC_RUNTIME_INCORRECT_ORDER)
        );
    }

    #[test]
    fn test_fmc_rt_load_address_range_overlap() {
        let mut manifest = ImageManifest::default();
        let test_env = TestEnv::default();
        let mut verifier = ImageVerifier::new(test_env);
        let toc_info = TocInfo {
            len: MAX_TOC_ENTRY_COUNT,
            digest: &ImageDigest384::default(),
        };
        let manifest_sz = IMAGE_MANIFEST_BYTE_SIZE as u32;

        manifest.fmc.offset = manifest_sz;
        manifest.runtime.offset = manifest_sz + 100;
        manifest.fmc.size = 100;
        manifest.runtime.size = 200;

        // Case 1:
        // [-FMC--]
        //      [--RT--]
        manifest.fmc.load_addr = 0;
        manifest.fmc.size = 100;
        manifest.runtime.load_addr = 50;
        manifest.runtime.size = 100;
        let result = verifier.verify_toc(
            &manifest,
            &toc_info,
            manifest.size + manifest.fmc.image_size() + manifest.runtime.image_size(),
        );
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_FMC_RUNTIME_LOAD_ADDR_OVERLAP)
        );

        // Case 2:
        //      [-FMC--]
        //  [--RT--]
        manifest.fmc.load_addr = 50;
        manifest.fmc.size = 100;
        manifest.runtime.load_addr = 0;
        manifest.runtime.size = 100;
        let result = verifier.verify_toc(
            &manifest,
            &toc_info,
            manifest.size + manifest.fmc.image_size() + manifest.runtime.image_size(),
        );

        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_FMC_RUNTIME_LOAD_ADDR_OVERLAP)
        );
    }

    #[test]
    fn test_fmc_contained_in_iccm() {
        let test_env = TestEnv::default();
        let mut verifier = ImageVerifier::new(test_env);
        let verify_info = ImageTocEntry {
            load_addr: ICCM_ORG,
            entry_point: ICCM_ORG,
            size: ICCM_SIZE + 1,
            ..Default::default()
        };

        let result = verifier.verify_fmc(&verify_info, ResetReason::ColdReset);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_FMC_LOAD_ADDR_INVALID)
        );

        let verify_info = ImageTocEntry {
            load_addr: ICCM_ORG,
            entry_point: ICCM_ORG,
            size: ICCM_SIZE,
            ..Default::default()
        };

        let result = verifier.verify_fmc(&verify_info, ResetReason::ColdReset);
        assert_eq!(result.err(), None);
    }

    #[test]
    fn test_fmc_entry_point_contained_in_image() {
        let mut verifier = ImageVerifier::new(TestEnv::default());

        // Entry point is immediately before the FMC image.
        let mut verify_info = ImageTocEntry {
            load_addr: ICCM_ORG + 4,
            entry_point: ICCM_ORG,
            size: 100,
            ..Default::default()
        };

        let result = verifier.verify_fmc(&verify_info, ResetReason::ColdReset);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_FMC_ENTRY_POINT_INVALID)
        );

        // Entry point is at the exclusive end of the FMC image.
        verify_info.entry_point = verify_info.load_addr + verify_info.size;
        let result = verifier.verify_fmc(&verify_info, ResetReason::ColdReset);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_FMC_ENTRY_POINT_INVALID)
        );

        // Entry point is within image bounds but not at load_addr
        // Expected to be rejected by the stricter entry_point==load_addr check
        verify_info.entry_point = verify_info.load_addr + verify_info.size - 4;
        let result = verifier.verify_fmc(&verify_info, ResetReason::ColdReset);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_FMC_ENTRY_POINT_NOT_AT_LOAD_ADDR)
        );
    }

    #[test]
    fn test_fmc_digest_mismatch() {
        let test_env = TestEnv::default();
        let mut verifier = ImageVerifier::new(test_env);
        let verify_info = ImageTocEntry {
            digest: DUMMY_DATA,
            ..Default::default()
        };
        let result = verifier.verify_fmc(&verify_info, ResetReason::ColdReset);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_FMC_DIGEST_MISMATCH)
        );
    }

    #[test]
    fn test_fmc_success() {
        let test_env = TestEnv::default();
        let mut verifier = ImageVerifier::new(test_env);
        let verify_info = ImageTocEntry {
            load_addr: ICCM_ORG,
            entry_point: ICCM_ORG,
            size: 100,
            ..Default::default()
        };

        let result = verifier.verify_fmc(&verify_info, ResetReason::ColdReset);
        assert!(result.is_ok());
        let info = result.unwrap();
        assert_eq!(info.load_addr, ICCM_ORG);
        assert_eq!(info.entry_point, ICCM_ORG);
        assert_eq!(info.size, 100);
    }

    #[test]
    fn test_rt_digest_mismatch() {
        let test_env = TestEnv::default();
        let mut verifier = ImageVerifier::new(test_env);
        let verify_info = ImageTocEntry {
            digest: DUMMY_DATA,
            ..Default::default()
        };
        let result = verifier.verify_runtime(&verify_info);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_DIGEST_MISMATCH)
        );
    }

    #[test]
    fn test_rt_contained_in_iccm() {
        let test_env = TestEnv::default();
        let mut verifier = ImageVerifier::new(test_env);
        let verify_info = ImageTocEntry {
            load_addr: ICCM_ORG,
            entry_point: ICCM_ORG,
            size: ICCM_SIZE + 1,
            ..Default::default()
        };

        let result = verifier.verify_runtime(&verify_info);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_LOAD_ADDR_INVALID)
        );

        let verify_info = ImageTocEntry {
            load_addr: ICCM_ORG,
            entry_point: ICCM_ORG,
            size: ICCM_SIZE,
            ..Default::default()
        };

        let result = verifier.verify_runtime(&verify_info);
        assert_eq!(result.err(), None);
    }

    #[test]
    fn test_rt_entry_point_contained_in_image() {
        let mut verifier = ImageVerifier::new(TestEnv::default());

        // Entry point is immediately before the Runtime image.
        let mut verify_info = ImageTocEntry {
            load_addr: ICCM_ORG + 4,
            entry_point: ICCM_ORG,
            size: 100,
            ..Default::default()
        };

        let result = verifier.verify_runtime(&verify_info);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_ENTRY_POINT_INVALID)
        );

        // Entry point is at the exclusive end of the Runtime image.
        verify_info.entry_point = verify_info.load_addr + verify_info.size;
        let result = verifier.verify_runtime(&verify_info);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_ENTRY_POINT_INVALID)
        );

        // Entry point is within image bounds but not at load_addr
        // Expected to be rejected by the stricter entry_point==load_addr check
        verify_info.entry_point = verify_info.load_addr + verify_info.size - 4;
        let result = verifier.verify_runtime(&verify_info);
        assert_eq!(
            result.err(),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_ENTRY_POINT_NOT_AT_LOAD_ADDR)
        );
    }

    #[test]
    fn test_rt_success() {
        let test_env = TestEnv::default();
        let mut verifier = ImageVerifier::new(test_env);
        let verify_info = ImageTocEntry {
            load_addr: ICCM_ORG,
            entry_point: ICCM_ORG,
            size: 100,
            ..Default::default()
        };
        let result = verifier.verify_runtime(&verify_info);
        assert!(result.is_ok());
        let info = result.unwrap();
        assert_eq!(info.load_addr, ICCM_ORG);
        assert_eq!(info.entry_point, ICCM_ORG);
        assert_eq!(info.size, 100);
    }

    #[test]
    fn test_ecc_hardware_rejection_preserves_signature_errors() {
        let public_key = ImageEccPubKey {
            x: DUMMY_DATA,
            y: DUMMY_DATA,
        };
        let signature = ImageEccSignature {
            r: DUMMY_DATA,
            s: DUMMY_DATA,
        };
        for is_owner in [false, true] {
            for error in [
                CaliptraError::DRIVER_ECC384_SIGNATURE_VERIFICATION_FAILED,
                CaliptraError::DRIVER_ECC384_VERIFY_RESULT_MISMATCH,
            ] {
                let mut verifier = ImageVerifier::new(TestEnv {
                    ecc_verify_error: Some(error),
                    ..Default::default()
                });
                let expected =
                    if error == CaliptraError::DRIVER_ECC384_SIGNATURE_VERIFICATION_FAILED {
                        if is_owner {
                            CaliptraError::IMAGE_VERIFIER_ERR_OWNER_ECC_SIGNATURE_INVALID
                        } else {
                            CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_SIGNATURE_INVALID
                        }
                    } else if is_owner {
                        CaliptraError::IMAGE_VERIFIER_ERR_OWNER_ECC_VERIFY_FAILURE
                    } else {
                        CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_VERIFY_FAILURE
                    };
                assert_eq!(
                    verifier.verify_ecc_sig(&DUMMY_DATA, &public_key, &signature, is_owner),
                    Err(expected)
                );
            }
        }
    }

    #[test]
    fn test_vendor_hardware_rejection_preserves_signature_error() {
        let public_key = ImageEccPubKey {
            x: DUMMY_DATA,
            y: DUMMY_DATA,
        };
        let signature = ImageEccSignature {
            r: DUMMY_DATA,
            s: DUMMY_DATA,
        };
        let digest = ImageSignData {
            digest_384: &DUMMY_DATA,
            mldsa_msg: None,
        };
        let public_lms = ImageLmsPublicKey::default();
        let signature_lms = ImageLmsSignature::default();
        let pqc = PqcKeyInfo::Lms(&public_lms, &signature_lms);
        let mut verifier = ImageVerifier::new(TestEnv {
            ecc_verify_error: Some(CaliptraError::DRIVER_ECC384_SIGNATURE_VERIFICATION_FAILED),
            ..Default::default()
        });
        assert_eq!(
            verifier.verify_vendor_sig(&digest, (&public_key, &signature), &pqc),
            Err(CaliptraError::IMAGE_VERIFIER_ERR_VENDOR_ECC_SIGNATURE_INVALID)
        );
    }

    struct TestEnv {
        digest_384: ImageDigest384,
        digest_512: ImageDigest512,
        manifest_digest_inputs: Vec<Vec<u8>>,
        fmc_digest: ImageDigest384,
        verify_result: bool,
        ecc_verify_error: Option<CaliptraError>,
        verify_pqc_result: bool,
        vendor_pub_key_digest: ImageDigest384,
        vendor_ecc_pub_key_revocation: VendorEccPubKeyRevocation,
        vendor_pqc_pub_key_revocation: u32,
        owner_pub_key_digest: ImageDigest384,
        lifecycle: Lifecycle,
        pqc_key_type: FwVerificationPqcKeyType,
        debug_image_allowed: bool,
        cold_reset_fmc_load_addr: u32,
        cold_reset_fmc_size: u32,
        anti_rollback_disable: bool,
        fw_fuse_svn: u32,
        fw_soft_arb_svn: u32,
    }

    impl Default for TestEnv {
        fn default() -> Self {
            TestEnv {
                digest_384: ImageDigest384::default(),
                digest_512: ImageDigest512::default(),
                manifest_digest_inputs: Vec::new(),
                fmc_digest: ImageDigest384::default(),
                verify_result: false,
                ecc_verify_error: None,
                verify_pqc_result: false,
                vendor_pub_key_digest: ImageDigest384::default(),
                vendor_ecc_pub_key_revocation: VendorEccPubKeyRevocation::default(),
                vendor_pqc_pub_key_revocation: 0,
                owner_pub_key_digest: ImageDigest384::default(),
                lifecycle: Lifecycle::Unprovisioned,
                pqc_key_type: FwVerificationPqcKeyType::MLDSA,
                debug_image_allowed: false,
                cold_reset_fmc_load_addr: ICCM_ORG,
                cold_reset_fmc_size: ICCM_SIZE,
                anti_rollback_disable: false,
                fw_fuse_svn: 0,
                fw_soft_arb_svn: 0,
            }
        }
    }

    impl ImageVerificationEnv for TestEnv {
        fn sha384_digest(&mut self, _offset: u32, _len: u32) -> CaliptraResult<ImageDigest384> {
            Ok(self.digest_384)
        }

        fn sha512_digest(&mut self, _offset: u32, _len: u32) -> CaliptraResult<ImageDigest512> {
            Ok(self.digest_512)
        }

        fn sha384_acc_digest_slice(
            &mut self,
            data: &[u8],
            _digest_failure: CaliptraError,
        ) -> CaliptraResult<ImageDigest384> {
            self.manifest_digest_inputs.push(data.to_vec());
            Ok(self.digest_384)
        }

        fn sha384_acc_digest(
            &mut self,
            _offset: u32,
            _len: u32,
            _digest_failure: CaliptraError,
        ) -> CaliptraResult<ImageDigest384> {
            Ok(self.digest_384)
        }

        fn sha512_acc_digest(
            &mut self,
            _offset: u32,
            _len: u32,
            _digest_failure: CaliptraError,
        ) -> CaliptraResult<ImageDigest512> {
            Ok(self.digest_512)
        }

        fn ecc384_verify(
            &mut self,
            _digest: &ImageDigest384,
            _pub_key: &ImageEccPubKey,
            sig: &ImageEccSignature,
        ) -> CaliptraResult<Array4xN<12, 48>> {
            if let Some(error) = self.ecc_verify_error {
                return Err(error);
            }
            if self.verify_result {
                Ok(Array4x12::from(sig.r))
            } else {
                Ok(Array4x12::from(&[0xFF; 48]))
            }
        }

        fn lms_verify(
            &mut self,
            _digest: &ImageDigest384,
            pub_key: &ImageLmsPublicKey,
            _sig: &ImageLmsSignature,
        ) -> CaliptraResult<HashValue<SHA192_DIGEST_WORD_SIZE>> {
            if self.verify_pqc_result {
                Ok(HashValue::from(pub_key.digest))
            } else {
                Ok(HashValue::from(&[0xDEADBEEF; 6]))
            }
        }

        fn mldsa87_verify(
            &mut self,
            _msg: &[u8],
            _pub_key: &ImageMldsaPubKey,
            _sig: &ImageMldsaSignature,
        ) -> CaliptraResult<Mldsa87Result> {
            if self.verify_pqc_result {
                Ok(Mldsa87Result::Success)
            } else {
                Ok(Mldsa87Result::SigVerifyFailed)
            }
        }

        fn vendor_pub_key_info_digest_fuses(&self) -> ImageDigest384 {
            self.vendor_pub_key_digest
        }

        fn vendor_ecc_pub_key_revocation(&self) -> VendorEccPubKeyRevocation {
            self.vendor_ecc_pub_key_revocation
        }

        fn vendor_lms_pub_key_revocation(&self) -> u32 {
            self.vendor_pqc_pub_key_revocation
        }

        fn vendor_mldsa_pub_key_revocation(&self) -> u32 {
            self.vendor_pqc_pub_key_revocation
        }

        fn owner_pub_key_digest_fuses(&self) -> ImageDigest384 {
            self.owner_pub_key_digest
        }

        fn anti_rollback_disable(&self) -> bool {
            self.anti_rollback_disable
        }

        fn dev_lifecycle(&self) -> Lifecycle {
            self.lifecycle
        }

        fn vendor_ecc_pub_key_idx_dv(&self) -> u32 {
            0
        }

        fn vendor_pqc_pub_key_idx_dv(&self) -> u32 {
            0
        }

        fn owner_pub_key_digest_dv(&self) -> ImageDigest384 {
            self.owner_pub_key_digest
        }

        fn get_fmc_digest_dv(&self) -> ImageDigest384 {
            self.fmc_digest
        }

        fn get_cold_reset_fmc_load_addr(&self) -> u32 {
            self.cold_reset_fmc_load_addr
        }

        fn get_cold_reset_fmc_size(&self) -> u32 {
            self.cold_reset_fmc_size
        }

        fn fw_fuse_svn(&self) -> u32 {
            self.fw_fuse_svn
        }

        fn fw_soft_arb_svn(&self) -> u32 {
            self.fw_soft_arb_svn
        }

        fn iccm_range(&self) -> Range<u32> {
            Range {
                start: ICCM_ORG,
                end: ICCM_ORG + ICCM_SIZE,
            }
        }

        fn pqc_key_type_fuse(&self) -> CaliptraResult<FwVerificationPqcKeyType> {
            Ok(self.pqc_key_type)
        }

        fn set_fw_extended_error(&mut self, _err: u32) {}

        fn debug_image_allowed(&self) -> bool {
            self.debug_image_allowed
        }
    }
}
