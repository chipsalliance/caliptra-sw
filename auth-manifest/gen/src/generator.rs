/*++

Licensed under the Apache-2.0 license.

File Name:

   generator.rs

Abstract:

    Caliptra Authorization Manifest generator

--*/

use caliptra_image_gen::ImageGeneratorCrypto;
use zerocopy::IntoBytes;

use crate::*;
use core::mem::size_of;

/// Authorization Manifest generator
pub struct AuthManifestGenerator<Crypto: ImageGeneratorCrypto> {
    crypto: Crypto,
}

impl<Crypto: ImageGeneratorCrypto> AuthManifestGenerator<Crypto> {
    /// Create an instance `AuthManifestGenerator`
    pub fn new(crypto: Crypto) -> Self {
        Self { crypto }
    }

    pub fn generate(
        &self,
        config: &AuthManifestGeneratorConfig,
    ) -> anyhow::Result<AuthorizationManifest> {
        let mut auth_manifest = AuthorizationManifest::default();

        if config.image_metadata_list.len() > AUTH_MANIFEST_IMAGE_METADATA_MAX_COUNT {
            eprintln!(
                "Unsupported image metadata count, only {} entries supported.",
                AUTH_MANIFEST_IMAGE_METADATA_MAX_COUNT
            );
            return Err(anyhow::anyhow!("Error converting image metadata list"));
        }

        // Generate the Image Metadata List.
        let slice = config.image_metadata_list.as_slice();
        auth_manifest.image_metadata_col.image_metadata_list[..slice.len()].copy_from_slice(slice);

        auth_manifest.image_metadata_col.entry_count = config.image_metadata_list.len() as u32;

        // Generate the preamble.
        auth_manifest.preamble.marker = AUTH_MANIFEST_MARKER;
        auth_manifest.preamble.size = size_of::<AuthManifestPreamble>() as u32;
        auth_manifest.preamble.version = config.version;
        auth_manifest.preamble.svn = config.svn;
        auth_manifest.preamble.flags = config.flags.bits();

        // A UEID-bound preamble is bound to one device: both preamble
        // signatures also cover the device UEID, taken from the IMC's
        // UEID entry (which Runtime requires to be present).
        let ueid = if config
            .flags
            .contains(AuthManifestFlags::UEID_BOUND_PREAMBLE)
        {
            let entry = config
                .image_metadata_list
                .iter()
                .find(|metadata| metadata.fw_id == AUTH_MANIFEST_UEID_FW_ID)
                .ok_or_else(|| {
                    anyhow::anyhow!("UEID_BOUND_PREAMBLE requires a UEID image metadata entry")
                })?;
            // Runtime rejects non-zero padding, so fail here rather than
            // sign a manifest that can never verify.
            if entry.digest[AUTH_MANIFEST_UEID_LEN..]
                .iter()
                .any(|&b| b != 0)
            {
                return Err(anyhow::anyhow!(
                    "UEID image metadata entry has non-zero digest padding"
                ));
            }
            entry.ueid()
        } else {
            None
        };

        // Sign the vendor manifest public keys.
        if let Some(vendor_man_config) = &config.vendor_man_key_info {
            auth_manifest.preamble.vendor_pub_keys.ecc_pub_key =
                vendor_man_config.pub_keys.ecc_pub_key;
            let pqc_pub_key = match config.pqc_key_type {
                FwVerificationPqcKeyType::LMS => vendor_man_config.pub_keys.lms_pub_key.as_bytes(),
                FwVerificationPqcKeyType::MLDSA => {
                    vendor_man_config.pub_keys.mldsa_pub_key.0.as_bytes()
                }
            };
            auth_manifest.preamble.vendor_pub_keys.pqc_pub_key.0[..pqc_pub_key.len()]
                .copy_from_slice(pqc_pub_key);
        }

        if let Some(vendor_fw_config) = &config.vendor_fw_key_info {
            if let Some(priv_keys) = vendor_fw_config.priv_keys {
                let data: Vec<u8> = auth_manifest
                    .preamble
                    .vendor_signed_data_chunks(ueid.as_ref())
                    .flatten()
                    .copied()
                    .collect();

                let digest_sha384 = self.crypto.sha384_digest(&data)?;
                let sig = self.crypto.ecdsa384_sign(
                    &digest_sha384,
                    &priv_keys.ecc_priv_key,
                    &vendor_fw_config.pub_keys.ecc_pub_key,
                )?;
                auth_manifest.preamble.vendor_pub_keys_signatures.ecc_sig = sig;

                if config.pqc_key_type == FwVerificationPqcKeyType::LMS {
                    let lms_sig = self
                        .crypto
                        .lms_sign(&digest_sha384, &priv_keys.lms_priv_key)?;
                    let sig = lms_sig.as_bytes();
                    auth_manifest.preamble.vendor_pub_keys_signatures.pqc_sig.0[..sig.len()]
                        .copy_from_slice(sig);
                } else {
                    let mldsa_sig = self.crypto.mldsa_sign(
                        &data,
                        &priv_keys.mldsa_priv_key,
                        &vendor_fw_config.pub_keys.mldsa_pub_key,
                    )?;

                    let sig = mldsa_sig.as_bytes();
                    auth_manifest.preamble.vendor_pub_keys_signatures.pqc_sig.0[..sig.len()]
                        .copy_from_slice(sig);
                }
            }
        }

        // Sign the owner manifest public keys.
        if let (Some(owner_fw_config), Some(owner_man_config)) =
            (&config.owner_fw_key_info, &config.owner_man_key_info)
        {
            auth_manifest.preamble.owner_pub_keys.ecc_pub_key =
                owner_man_config.pub_keys.ecc_pub_key;
            let pqc_pub_key = match config.pqc_key_type {
                FwVerificationPqcKeyType::LMS => owner_man_config.pub_keys.lms_pub_key.as_bytes(),
                FwVerificationPqcKeyType::MLDSA => {
                    owner_man_config.pub_keys.mldsa_pub_key.0.as_bytes()
                }
            };
            auth_manifest.preamble.owner_pub_keys.pqc_pub_key.0[..pqc_pub_key.len()]
                .copy_from_slice(pqc_pub_key);

            // The owner signs version, svn, flags, owner_pub_keys and the device
            // UEID (if UEID_BOUND_PREAMBLE).
            let owner_data: Vec<u8> = auth_manifest
                .preamble
                .owner_signed_data_chunks(ueid.as_ref())
                .flatten()
                .copied()
                .collect();
            let digest = self.crypto.sha384_digest(&owner_data)?;

            if let Some(owner_fw_priv_keys) = owner_fw_config.priv_keys {
                let sig = self.crypto.ecdsa384_sign(
                    &digest,
                    &owner_fw_priv_keys.ecc_priv_key,
                    &owner_fw_config.pub_keys.ecc_pub_key,
                )?;
                auth_manifest.preamble.owner_pub_keys_signatures.ecc_sig = sig;

                if config.pqc_key_type == FwVerificationPqcKeyType::LMS {
                    let lms_sig = self
                        .crypto
                        .lms_sign(&digest, &owner_fw_priv_keys.lms_priv_key)?;
                    let sig = lms_sig.as_bytes();
                    auth_manifest.preamble.owner_pub_keys_signatures.pqc_sig.0[..sig.len()]
                        .copy_from_slice(sig);
                } else {
                    let mldsa_sig = self.crypto.mldsa_sign(
                        &owner_data,
                        &owner_fw_priv_keys.mldsa_priv_key,
                        &owner_fw_config.pub_keys.mldsa_pub_key,
                    )?;
                    let sig = mldsa_sig.as_bytes();
                    auth_manifest.preamble.owner_pub_keys_signatures.pqc_sig.0[..sig.len()]
                        .copy_from_slice(sig);
                }
            }
        }

        // Hash the IMC.
        let digest = self
            .crypto
            .sha384_digest(auth_manifest.image_metadata_col.as_bytes())?;

        // Sign the IMC with the vendor manifest public keys if indicated in the flags.
        if config
            .flags
            .contains(AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED)
        {
            if let Some(vendor_man_config) = &config.vendor_man_key_info {
                if let Some(vendor_man_priv_keys) = vendor_man_config.priv_keys {
                    let sig = self.crypto.ecdsa384_sign(
                        &digest,
                        &vendor_man_priv_keys.ecc_priv_key,
                        &vendor_man_config.pub_keys.ecc_pub_key,
                    )?;
                    auth_manifest
                        .preamble
                        .vendor_image_metdata_signatures
                        .ecc_sig = sig;

                    if config.pqc_key_type == FwVerificationPqcKeyType::LMS {
                        let lms_sig = self
                            .crypto
                            .lms_sign(&digest, &vendor_man_priv_keys.lms_priv_key)?;
                        let sig = lms_sig.as_bytes();
                        auth_manifest
                            .preamble
                            .vendor_image_metdata_signatures
                            .pqc_sig
                            .0[..sig.len()]
                            .copy_from_slice(sig);
                    } else {
                        let mldsa_sig = self.crypto.mldsa_sign(
                            auth_manifest.image_metadata_col.as_bytes(),
                            &vendor_man_priv_keys.mldsa_priv_key,
                            &vendor_man_config.pub_keys.mldsa_pub_key,
                        )?;
                        let sig = mldsa_sig.as_bytes();
                        auth_manifest
                            .preamble
                            .vendor_image_metdata_signatures
                            .pqc_sig
                            .0[..sig.len()]
                            .copy_from_slice(sig);
                    }
                }
            }
        }

        // Sign the IMC with the owner manifest public keys.
        if let Some(owner_man_config) = &config.owner_man_key_info {
            if let Some(owner_man_priv_keys) = &owner_man_config.priv_keys {
                let sig = self.crypto.ecdsa384_sign(
                    &digest,
                    &owner_man_priv_keys.ecc_priv_key,
                    &owner_man_config.pub_keys.ecc_pub_key,
                )?;
                auth_manifest
                    .preamble
                    .owner_image_metdata_signatures
                    .ecc_sig = sig;

                if config.pqc_key_type == FwVerificationPqcKeyType::LMS {
                    let lms_sig = self
                        .crypto
                        .lms_sign(&digest, &owner_man_priv_keys.lms_priv_key)?;

                    let sig = lms_sig.as_bytes();
                    auth_manifest
                        .preamble
                        .owner_image_metdata_signatures
                        .pqc_sig
                        .0[..sig.len()]
                        .copy_from_slice(sig);
                } else {
                    let mldsa_sig = self.crypto.mldsa_sign(
                        auth_manifest.image_metadata_col.as_bytes(),
                        &owner_man_priv_keys.mldsa_priv_key,
                        &owner_man_config.pub_keys.mldsa_pub_key,
                    )?;
                    let sig = mldsa_sig.as_bytes();
                    auth_manifest
                        .preamble
                        .owner_image_metdata_signatures
                        .pqc_sig
                        .0[..sig.len()]
                        .copy_from_slice(sig);
                }
            }
        }

        Ok(auth_manifest)
    }

    pub fn generate_owner(
        &self,
        config: &OwnerAuthManifestGeneratorConfig,
    ) -> anyhow::Result<OwnerAuthorizationManifest> {
        let mut auth_manifest = OwnerAuthorizationManifest::default();

        if config.image_metadata_list.is_empty() {
            return Err(anyhow::anyhow!(
                "Owner authorization manifest requires at least one image metadata entry"
            ));
        }

        if config.image_metadata_list.len() > OWNER_AUTH_MANIFEST_IMAGE_METADATA_MAX_COUNT {
            eprintln!(
                "Unsupported owner image metadata count, only {} entries supported.",
                OWNER_AUTH_MANIFEST_IMAGE_METADATA_MAX_COUNT
            );
            return Err(anyhow::anyhow!(
                "Error converting owner image metadata list"
            ));
        }

        let owner_fw_priv_keys = config
            .owner_fw_key_info
            .priv_keys
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Owner firmware private keys are required"))?;
        let owner_man_priv_keys = config
            .owner_man_key_info
            .priv_keys
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Owner manifest private keys are required"))?;

        let slice = config.image_metadata_list.as_slice();
        auth_manifest.image_metadata_col.image_metadata_list[..slice.len()].copy_from_slice(slice);
        auth_manifest.image_metadata_col.entry_count = config.image_metadata_list.len() as u32;

        auth_manifest.preamble.marker = OWNER_AUTH_MANIFEST_MARKER;
        auth_manifest.preamble.size = size_of::<OwnerAuthManifestPreamble>() as u32;
        auth_manifest.preamble.version = config.version;
        auth_manifest.preamble.svn = config.svn;

        auth_manifest.preamble.owner_pub_keys.ecc_pub_key =
            config.owner_man_key_info.pub_keys.ecc_pub_key;
        let pqc_pub_key = match config.pqc_key_type {
            FwVerificationPqcKeyType::LMS => {
                config.owner_man_key_info.pub_keys.lms_pub_key.as_bytes()
            }
            FwVerificationPqcKeyType::MLDSA => config
                .owner_man_key_info
                .pub_keys
                .mldsa_pub_key
                .0
                .as_bytes(),
        };
        auth_manifest.preamble.owner_pub_keys.pqc_pub_key.0[..pqc_pub_key.len()]
            .copy_from_slice(pqc_pub_key);

        let range = OwnerAuthManifestPreamble::owner_signed_data_range();
        let owner_data = auth_manifest
            .preamble
            .as_bytes()
            .get(range.start as usize..)
            .ok_or_else(|| anyhow::anyhow!("Failed to get owner signed data range start"))?
            .get(..range.len())
            .ok_or(anyhow::anyhow!(
                "Failed to get owner signed data range length"
            ))?
            .to_vec();
        let owner_digest = self.crypto.sha384_digest(&owner_data)?;

        let sig = self.crypto.ecdsa384_sign(
            &owner_digest,
            &owner_fw_priv_keys.ecc_priv_key,
            &config.owner_fw_key_info.pub_keys.ecc_pub_key,
        )?;
        auth_manifest.preamble.owner_pub_keys_signatures.ecc_sig = sig;

        if config.pqc_key_type == FwVerificationPqcKeyType::LMS {
            let lms_sig = self
                .crypto
                .lms_sign(&owner_digest, &owner_fw_priv_keys.lms_priv_key)?;
            let sig = lms_sig.as_bytes();
            auth_manifest.preamble.owner_pub_keys_signatures.pqc_sig.0[..sig.len()]
                .copy_from_slice(sig);
        } else {
            let mldsa_sig = self.crypto.mldsa_sign(
                &owner_data,
                &owner_fw_priv_keys.mldsa_priv_key,
                &config.owner_fw_key_info.pub_keys.mldsa_pub_key,
            )?;
            let sig = mldsa_sig.as_bytes();
            auth_manifest.preamble.owner_pub_keys_signatures.pqc_sig.0[..sig.len()]
                .copy_from_slice(sig);
        }

        let imc_data = auth_manifest.image_metadata_col.as_bytes().to_vec();
        let imc_digest = self.crypto.sha384_digest(&imc_data)?;

        let sig = self.crypto.ecdsa384_sign(
            &imc_digest,
            &owner_man_priv_keys.ecc_priv_key,
            &config.owner_man_key_info.pub_keys.ecc_pub_key,
        )?;
        auth_manifest
            .preamble
            .owner_image_metdata_signatures
            .ecc_sig = sig;

        if config.pqc_key_type == FwVerificationPqcKeyType::LMS {
            let lms_sig = self
                .crypto
                .lms_sign(&imc_digest, &owner_man_priv_keys.lms_priv_key)?;
            let sig = lms_sig.as_bytes();
            auth_manifest
                .preamble
                .owner_image_metdata_signatures
                .pqc_sig
                .0[..sig.len()]
                .copy_from_slice(sig);
        } else {
            let mldsa_sig = self.crypto.mldsa_sign(
                &imc_data,
                &owner_man_priv_keys.mldsa_priv_key,
                &config.owner_man_key_info.pub_keys.mldsa_pub_key,
            )?;
            let sig = mldsa_sig.as_bytes();
            auth_manifest
                .preamble
                .owner_image_metdata_signatures
                .pqc_sig
                .0[..sig.len()]
                .copy_from_slice(sig);
        }

        Ok(auth_manifest)
    }
}
