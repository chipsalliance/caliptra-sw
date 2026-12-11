/*++

Licensed under the Apache-2.0 license.

File Name:

    verifier.rs

Abstract:

    Image Verification support routines.

--*/

use caliptra_drivers::*;
use caliptra_image_types::*;
use caliptra_image_verify::ImageVerificationEnv;
use core::ops::Range;
use zerocopy::{FromBytes, IntoBytes};

use caliptra_drivers::memory_layout::ICCM_RANGE;

/// Image source for verification
pub enum ImageSource<'a, 'b> {
    /// Image is in memory (accessible as a byte slice)
    MboxMemory(&'b [u8]),
    /// Image is retrieved from memory on AXI (requires DMA access)
    Axi { dma: &'a Dma, axi_start: AxiAddr },
    /// Image is in ICCM/DCCM for FIPS self-test (manifest, FMC, and runtime in their loaded locations)
    FipsTest {
        manifest: &'b [u8],
        fmc: &'b [u8],
        runtime: &'b [u8],
    },
}

/// ROM Verification Environemnt
pub struct FirmwareImageVerificationEnv<'a, 'b, 'c> {
    pub sha256: &'a mut Sha256,
    pub sha2_512_384: &'a mut Sha2_512_384,
    pub sha2_512_384_acc: &'a mut Sha2_512_384Acc,
    pub soc_ifc: &'a mut SocIfc,
    pub ecc384: &'a mut Ecc384,
    pub mldsa87: &'a mut Mldsa87<'c>,
    pub data_vault: &'a DataVault,
    pub pcr_bank: &'a mut PcrBank,
    pub image_source: ImageSource<'a, 'b>,
    pub persistent_data: &'a PersistentData,
}

impl FirmwareImageVerificationEnv<'_, '_, '_> {
    fn create_dma_recovery<'a>(soc_ifc: &'a SocIfc, dma: &'a Dma) -> DmaRecovery<'a> {
        DmaRecovery::new(
            soc_ifc.recovery_interface_base_addr().into(),
            soc_ifc.caliptra_base_axi_addr().into(),
            soc_ifc.mci_base_addr().into(),
            dma,
        )
    }

    /// Helper to read from composite FipsTest image without copying
    fn read_fips_test_slice<'a>(
        manifest: &'a [u8],
        fmc: &'a [u8],
        runtime: &'a [u8],
        offset: usize,
        len: usize,
    ) -> CaliptraResult<&'a [u8]> {
        let manifest_len = manifest.len();
        let fmc_len = fmc.len();
        let total_len = manifest_len + fmc_len + runtime.len();

        if offset >= total_len || offset + len > total_len {
            return Err(CaliptraError::IMAGE_VERIFIER_ERR_DIGEST_OUT_OF_BOUNDS);
        }

        // Determine which image(s) the requested range spans
        if offset + len <= manifest_len {
            // Entirely in manifest
            manifest
                .get(offset..offset + len)
                .ok_or(CaliptraError::IMAGE_VERIFIER_ERR_DIGEST_OUT_OF_BOUNDS)
        } else if offset >= manifest_len && offset + len <= manifest_len + fmc_len {
            // Entirely in FMC
            let fmc_offset = offset - manifest_len;
            fmc.get(fmc_offset..fmc_offset + len)
                .ok_or(CaliptraError::IMAGE_VERIFIER_ERR_DIGEST_OUT_OF_BOUNDS)
        } else if offset >= manifest_len + fmc_len {
            // Entirely in runtime
            let rt_offset = offset - manifest_len - fmc_len;
            runtime
                .get(rt_offset..rt_offset + len)
                .ok_or(CaliptraError::IMAGE_VERIFIER_ERR_DIGEST_OUT_OF_BOUNDS)
        } else {
            // Spans multiple images - not supported for zero-copy
            Err(CaliptraError::IMAGE_VERIFIER_ERR_DIGEST_OUT_OF_BOUNDS)
        }
    }
}

impl ImageVerificationEnv for &mut FirmwareImageVerificationEnv<'_, '_, '_> {
    /// Calculate 384 digest using SHA2 Engine
    fn sha384_digest(&mut self, offset: u32, len: u32) -> CaliptraResult<ImageDigest384> {
        let err = CaliptraError::IMAGE_VERIFIER_ERR_DIGEST_OUT_OF_BOUNDS;
        match &self.image_source {
            ImageSource::MboxMemory(image) => {
                let data = image
                    .get(offset as usize..)
                    .ok_or(err)?
                    .get(..len as usize)
                    .ok_or(err)?;
                let result = self.sha2_512_384.sha384_digest(data)?.0;
                Ok(result)
            }
            ImageSource::FipsTest {
                manifest,
                fmc,
                runtime,
            } => {
                // For FipsTest, the data must be within a single component for non-accelerator digest.
                // Multi-component spans are not supported here - use sha384_acc_digest instead.
                let data = FirmwareImageVerificationEnv::read_fips_test_slice(
                    manifest,
                    fmc,
                    runtime,
                    offset as usize,
                    len as usize,
                )
                .map_err(|_| CaliptraError::IMAGE_VERIFIER_ERR_DIGEST_OUT_OF_BOUNDS)?;
                let result = self.sha2_512_384.sha384_digest(data)?.0;
                Ok(result)
            }
            ImageSource::Axi { dma, axi_start } => {
                let source = axi_start.checked_offset(offset as u64, len as u64)?;
                let dma_recovery =
                    FirmwareImageVerificationEnv::create_dma_recovery(self.soc_ifc, dma);
                let result = dma_recovery
                    .sha384_image(self.sha2_512_384_acc, source, len, dma::AesDmaMode::None)?
                    .0;
                Ok(result)
            }
        }
    }

    /// Calculate 512 digest using SHA2 Engine
    fn sha512_digest(&mut self, offset: u32, len: u32) -> CaliptraResult<ImageDigest512> {
        let err = CaliptraError::IMAGE_VERIFIER_ERR_DIGEST_OUT_OF_BOUNDS;
        match &self.image_source {
            ImageSource::MboxMemory(image) => {
                let data = image
                    .get(offset as usize..)
                    .ok_or(err)?
                    .get(..len as usize)
                    .ok_or(err)?;
                Ok(self.sha2_512_384.sha512_digest(data)?.0)
            }
            ImageSource::FipsTest {
                manifest,
                fmc,
                runtime,
            } => {
                // For FipsTest, the data must be within a single component for non-accelerator digest.
                // Multi-component spans are not supported here - use sha512_acc_digest instead.
                let data = FirmwareImageVerificationEnv::read_fips_test_slice(
                    manifest,
                    fmc,
                    runtime,
                    offset as usize,
                    len as usize,
                )
                .map_err(|_| CaliptraError::IMAGE_VERIFIER_ERR_DIGEST_OUT_OF_BOUNDS)?;
                Ok(self.sha2_512_384.sha512_digest(data)?.0)
            }
            ImageSource::Axi { dma, axi_start } => {
                let source = axi_start.checked_offset(offset as u64, len as u64)?;
                let dma_recovery =
                    FirmwareImageVerificationEnv::create_dma_recovery(self.soc_ifc, dma);
                let result = dma_recovery.sha512_image(
                    self.sha2_512_384_acc,
                    source,
                    len,
                    dma::AesDmaMode::None,
                )?;
                Ok(result.into())
            }
        }
    }

    fn sha384_acc_digest_slice(
        &mut self,
        data: &[u8],
        digest_failure: CaliptraError,
    ) -> CaliptraResult<ImageDigest384> {
        let mut digest = Array4x12::default();
        let mut sha_acc_op = self
            .sha2_512_384_acc
            .try_start_operation(ShaAccLockState::NotAcquired)?
            .ok_or(CaliptraError::DRIVER_SHA2_512_384_ACC_DIGEST_START_OP_FAILURE)?;
        sha_acc_op
            .digest_384_slice(data, StreamEndianness::Reorder, &mut digest)
            .map_err(|_| digest_failure)?;
        Ok(digest.0)
    }

    fn sha384_acc_digest(
        &mut self,
        offset: u32,
        len: u32,
        digest_failure: CaliptraError,
    ) -> CaliptraResult<ImageDigest384> {
        match &self.image_source {
            ImageSource::Axi { .. } => {
                // For MCU case, use the existing sha384_digest function
                self.sha384_digest(offset, len).map_err(|_| digest_failure)
            }
            ImageSource::MboxMemory(_) => {
                let mut digest = Array4x12::default();

                if let Some(mut sha_acc_op) = self
                    .sha2_512_384_acc
                    .try_start_operation(ShaAccLockState::NotAcquired)?
                {
                    sha_acc_op
                        .digest_384(len, offset, StreamEndianness::Reorder, &mut digest)
                        .map_err(|_| digest_failure)?;
                } else {
                    Err(CaliptraError::DRIVER_SHA2_512_384_ACC_DIGEST_START_OP_FAILURE)?;
                };
                Ok(digest.0)
            }
            ImageSource::FipsTest {
                manifest,
                fmc,
                runtime,
            } => {
                // For FIPS test, the data must be within a single component.
                // Multi-component spans are not supported.
                let data = FirmwareImageVerificationEnv::read_fips_test_slice(
                    manifest,
                    fmc,
                    runtime,
                    offset as usize,
                    len as usize,
                )
                .map_err(|_| digest_failure)?;

                self.sha384_acc_digest_slice(data, digest_failure)
            }
        }
    }

    fn sha512_acc_digest(
        &mut self,
        offset: u32,
        len: u32,
        digest_failure: CaliptraError,
    ) -> CaliptraResult<ImageDigest512> {
        match &self.image_source {
            ImageSource::Axi { .. } => {
                // For MCU case, use the existing sha512_digest function
                self.sha512_digest(offset, len).map_err(|_| digest_failure)
            }
            ImageSource::MboxMemory(_) => {
                let mut digest = Array4x16::default();

                if let Some(mut sha_acc_op) = self
                    .sha2_512_384_acc
                    .try_start_operation(ShaAccLockState::NotAcquired)?
                {
                    sha_acc_op
                        .digest_512(len, offset, StreamEndianness::Reorder, &mut digest)
                        .map_err(|_| digest_failure)?;
                } else {
                    Err(CaliptraError::DRIVER_SHA2_512_384_ACC_DIGEST_START_OP_FAILURE)?;
                };

                Ok(digest.0)
            }
            ImageSource::FipsTest {
                manifest,
                fmc,
                runtime,
            } => {
                // For FIPS test, the data must be within a single component.
                // Multi-component spans are not supported.
                let data = FirmwareImageVerificationEnv::read_fips_test_slice(
                    manifest,
                    fmc,
                    runtime,
                    offset as usize,
                    len as usize,
                )
                .map_err(|_| digest_failure)?;

                let mut digest = Array4x16::default();

                if let Some(mut sha_acc_op) = self
                    .sha2_512_384_acc
                    .try_start_operation(ShaAccLockState::NotAcquired)?
                {
                    sha_acc_op
                        .digest_512_slice(data, StreamEndianness::Reorder, &mut digest)
                        .map_err(|_| digest_failure)?;
                } else {
                    Err(CaliptraError::DRIVER_SHA2_512_384_ACC_DIGEST_START_OP_FAILURE)?;
                };

                Ok(digest.0)
            }
        }
    }

    /// ECC-384 Verification routine
    fn ecc384_verify(
        &mut self,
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

        self.ecc384.verify_r(&pub_key, &digest, &sig)
    }

    fn lms_verify(
        &mut self,
        digest: &ImageDigest384,
        pub_key: &ImageLmsPublicKey,
        sig: &ImageLmsSignature,
    ) -> CaliptraResult<HashValue<SHA192_DIGEST_WORD_SIZE>> {
        let mut message = [0u8; SHA384_DIGEST_BYTE_SIZE];
        for i in 0..digest.len() {
            message[i * 4..][..4].copy_from_slice(&digest[i].to_be_bytes());
        }
        Lms::default().verify_lms_signature_cfi(self.sha256, &message, pub_key, sig)
    }

    fn mldsa87_verify(
        &mut self,
        msg: &[u8],
        pub_key: &ImageMldsaPubKey,
        sig: &ImageMldsaSignature,
    ) -> CaliptraResult<Mldsa87Result> {
        // MLDSA public key is stored as raw bytes in the image; no byte-order conversion needed.
        let pub_key_bytes: [u8; MLDSA87_PUB_KEY_BYTE_SIZE] = pub_key
            .0
            .as_bytes()
            .try_into()
            .map_err(|_| CaliptraError::IMAGE_VERIFIER_ERR_MLDSA_TYPE_CONVERSION_FAILED)?;
        let pub_key = Mldsa87PubKey::read_from_bytes(pub_key_bytes.as_bytes()).or(Err(
            CaliptraError::IMAGE_VERIFIER_ERR_MLDSA_TYPE_CONVERSION_FAILED,
        ))?;

        // MLDSA signature is stored as raw bytes in the image; no byte-order conversion needed.
        let sig_bytes: [u8; MLDSA87_SIGNATURE_BYTE_SIZE] = sig
            .0
            .as_bytes()
            .try_into()
            .map_err(|_| CaliptraError::IMAGE_VERIFIER_ERR_MLDSA_TYPE_CONVERSION_FAILED)?;
        let sig = Mldsa87Signature::read_from_bytes(sig_bytes.as_bytes()).or(Err(
            CaliptraError::IMAGE_VERIFIER_ERR_MLDSA_TYPE_CONVERSION_FAILED,
        ))?;

        self.mldsa87.verify_var(&pub_key, msg, &sig)
    }

    /// Retrieve Vendor Public Key Info Digest
    fn vendor_pub_key_info_digest_fuses(&self) -> ImageDigest384 {
        self.soc_ifc.fuse_bank().vendor_pub_key_info_hash().into()
    }

    /// Retrieve Vendor ECC Public Key Revocation Bitmask
    fn vendor_ecc_pub_key_revocation(&self) -> VendorEccPubKeyRevocation {
        self.soc_ifc.fuse_bank().vendor_ecc_pub_key_revocation()
    }

    /// Retrieve Vendor LMS Public Key Revocation Bitmask
    fn vendor_lms_pub_key_revocation(&self) -> u32 {
        self.soc_ifc.fuse_bank().vendor_lms_pub_key_revocation()
    }

    /// Retrieve Vendor MLDSA Public Key Revocation Bitmask
    fn vendor_mldsa_pub_key_revocation(&self) -> u32 {
        self.soc_ifc.fuse_bank().vendor_mldsa_pub_key_revocation()
    }

    /// Retrieve Owner Public Key Digest from fuses
    fn owner_pub_key_digest_fuses(&self) -> ImageDigest384 {
        self.soc_ifc.fuse_bank().owner_pub_key_hash().into()
    }

    /// Retrieve Anti-Rollback disable fuse value
    fn anti_rollback_disable(&self) -> bool {
        self.soc_ifc.fuse_bank().anti_rollback_disable()
    }

    /// Retrieve Device Lifecycle state
    fn dev_lifecycle(&self) -> Lifecycle {
        self.soc_ifc.lifecycle()
    }

    /// Get the vendor ECC key index saved in data vault on cold boot
    fn vendor_ecc_pub_key_idx_dv(&self) -> u32 {
        self.data_vault.vendor_ecc_pk_index()
    }

    /// Get the vendor PQC key index saved in data vault on cold boot
    fn vendor_pqc_pub_key_idx_dv(&self) -> u32 {
        self.data_vault.vendor_pqc_pk_index()
    }

    /// Get the owner public keys digest saved in the dv on cold boot
    fn owner_pub_key_digest_dv(&self) -> ImageDigest384 {
        self.data_vault.owner_pk_hash().into()
    }

    // Get the fmc digest from the data vault on cold boot
    fn get_fmc_digest_dv(&self) -> ImageDigest384 {
        self.data_vault.fmc_tci().into()
    }

    // Get FMC load address from the cold boot
    fn get_cold_reset_fmc_load_addr(&self) -> u32 {
        self.persistent_data.rom.manifest1.fmc.load_addr
    }

    // Get FMC size from the cold boot
    fn get_cold_reset_fmc_size(&self) -> u32 {
        self.persistent_data.rom.manifest1.fmc.size
    }

    // Get firmware fuse SVN
    #[inline(never)]
    fn fw_fuse_svn(&self) -> u32 {
        self.soc_ifc.fuse_bank().fw_fuse_svn()
    }

    // Get firmware soft anti-rollback SVN
    fn fw_soft_arb_svn(&self) -> u32 {
        if cfg!(feature = "rom")
            || self
                .persistent_data
                .rom
                .fht
                .has_rom_capability(caliptra_drivers::hand_off::ROM_CAP_SOFT_ARB_SVN)
        {
            self.data_vault.fw_soft_arb_svn()
        } else {
            0
        }
    }

    fn iccm_range(&self) -> Range<u32> {
        ICCM_RANGE
    }

    fn set_fw_extended_error(&mut self, err: u32) {
        self.soc_ifc.set_fw_extended_error(err);
    }

    fn pqc_key_type_fuse(&self) -> CaliptraResult<FwVerificationPqcKeyType> {
        let pqc_key_type =
            FwVerificationPqcKeyType::from_u8(self.soc_ifc.fuse_bank().pqc_key_type() as u8)
                .ok_or(CaliptraError::IMAGE_VERIFIER_ERR_INVALID_PQC_KEY_TYPE_IN_FUSE)?;
        Ok(pqc_key_type)
    }

    fn debug_image_allowed(&self) -> bool {
        self.soc_ifc.vendor_debug_image_allowed()
    }
}
