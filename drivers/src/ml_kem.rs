/*++

Licensed under the Apache-2.0 license.

File Name:

    ml_kem.rs

Abstract:

    File contains API for ML-KEM-1024 Cryptography operations

--*/
#![allow(dead_code)]

use crate::{
    array::{LEArray4x392, LEArray4x792, LEArray4x8},
    kv_access::{KvAccess, KvAccessErr},
    wait, Aes, AesKey, AesOperation, CaliptraError, CaliptraResult, KeyId, KeyReadArgs, KeyUsage,
    KeyWriteArgs, Trng, AES_BLOCK_SIZE_BYTES,
};
#[cfg(feature = "cfi")]
use caliptra_cfi_derive::cfi_impl_fn;
use caliptra_cfi_derive::Launder;
use caliptra_registers::abr::{AbrReg, RegisterBlock};
use zerocopy::IntoBytes;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[must_use]
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Launder)]
pub enum MlKemResult {
    Success = 0xAAAAAAAA,
    OperationFailed = 0x55555555,
}

/// ML-KEM-1024 Encapsulation Key (1568 bytes)
pub type MlKem1024EncapsKey = LEArray4x392;

/// ML-KEM-1024 Decapsulation Key (3168 bytes)
#[repr(transparent)]
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MlKem1024DecapsKey(LEArray4x792);

impl MlKem1024DecapsKey {
    fn read_from_reg<
        TReg: caliptra_ureg::ReadableReg<ReadVal = u32, Raw = u32>,
        TMmio: caliptra_ureg::Mmio + Copy,
    >(
        reg_array: caliptra_ureg::Array<792, caliptra_ureg::RegRef<TReg, TMmio>>,
    ) -> Self {
        Self(LEArray4x792::read_from_reg(reg_array))
    }

    fn write_to_reg<
        TReg: caliptra_ureg::ResettableReg + caliptra_ureg::WritableReg<WriteVal = u32, Raw = u32>,
        TMmio: caliptra_ureg::MmioMut + Copy,
    >(
        &self,
        reg_array: caliptra_ureg::Array<792, caliptra_ureg::RegRef<TReg, TMmio>>,
    ) {
        self.0.write_to_reg(reg_array);
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    #[cfg(feature = "cavp-test-harness")]
    pub fn is_zero(&self) -> bool {
        self.0 .0.iter().all(|word| *word == 0)
    }

    #[cfg(feature = "cavp-test-harness")]
    pub fn matches(&self, expected: &[u32; 792]) -> bool {
        self.0 .0 == *expected
    }
}

/// ML-KEM-1024 Ciphertext (1568 bytes)
pub type MlKem1024Ciphertext = LEArray4x392;

/// ML-KEM-1024 Shared Key (32 bytes)
pub type MlKem1024SharedKey = LEArray4x8;

/// ML-KEM-1024 Message (32 bytes)
pub type MlKem1024Message = LEArray4x8;

/// ML-KEM-1024 Seed (32 bytes)
pub type MlKem1024Seed = LEArray4x8;

// Control register constants.
const KEYGEN: u32 = 1;
const ENCAPS: u32 = 2;
const DECAPS: u32 = 3;
const KEYGEN_DECAPS: u32 = 4;

/// ML-KEM-1024 Seeds
#[derive(Copy, Clone)]
pub enum MlKem1024Seeds<'a> {
    /// Array pair (seed_d, seed_z)
    Arrays(&'a MlKem1024Seed, &'a MlKem1024Seed),

    /// Key Vault Key (contains both seeds)
    Key(KeyReadArgs),
}

impl<'a> From<(&'a MlKem1024Seed, &'a MlKem1024Seed)> for MlKem1024Seeds<'a> {
    /// Converts to this type from the input type.
    fn from(value: (&'a MlKem1024Seed, &'a MlKem1024Seed)) -> Self {
        Self::Arrays(value.0, value.1)
    }
}

impl From<KeyReadArgs> for MlKem1024Seeds<'_> {
    /// Converts to this type from the input type.
    fn from(value: KeyReadArgs) -> Self {
        Self::Key(value)
    }
}

/// ML-KEM-1024 Message source
#[derive(Copy, Clone)]
pub enum MlKem1024MessageSource<'a> {
    /// Array
    Array(&'a MlKem1024Message),

    /// Key Vault Key
    Key(KeyReadArgs),
}

impl<'a> From<&'a MlKem1024Message> for MlKem1024MessageSource<'a> {
    /// Converts to this type from the input type.
    fn from(value: &'a MlKem1024Message) -> Self {
        Self::Array(value)
    }
}

impl From<KeyReadArgs> for MlKem1024MessageSource<'_> {
    /// Converts to this type from the input type.
    fn from(value: KeyReadArgs) -> Self {
        Self::Key(value)
    }
}

/// ML-KEM-1024 Shared Key output
pub enum MlKem1024SharedKeyOut<'a> {
    /// Array
    Array(&'a mut MlKem1024SharedKey),

    /// Key Vault Key
    Key(KeyWriteArgs),
}

impl<'a> From<&'a mut MlKem1024SharedKey> for MlKem1024SharedKeyOut<'a> {
    /// Converts to this type from the input type.
    fn from(value: &'a mut MlKem1024SharedKey) -> Self {
        Self::Array(value)
    }
}

impl From<KeyWriteArgs> for MlKem1024SharedKeyOut<'_> {
    /// Converts to this type from the input type.
    fn from(value: KeyWriteArgs) -> Self {
        Self::Key(value)
    }
}

/// Context for ML-KEM pairwise consistency test when seeds come from Key Vault.
/// When seeds are in KV, the decapsulation key register is not readable.
/// This context provides resources to verify key pair consistency by routing
/// shared secrets through a scratch KV slot and using AES-ECB encryption as a
/// comparison function: both encapsulate and keygen_decapsulate produce shared
/// secrets routed to the same KV slot. AES-ECB encrypting a zero block with
/// each shared secret as the key produces ciphertexts that can be compared.
pub struct MlKemPctKvContext<'a> {
    /// AES driver for encrypting with the shared secret.
    pub aes: &'a mut Aes,
    /// Scratch KV slot for the shared secret (used as AES key).
    pub shared_key_id: KeyId,
}

/// ML-KEM-1024 API
pub struct MlKem1024<'a> {
    mlkem: &'a mut AbrReg,
}

impl<'a> MlKem1024<'a> {
    pub fn new(mlkem: &'a mut AbrReg) -> Self {
        Self { mlkem }
    }

    /// Re-run KATs (for FIPS self-test).
    pub fn run_kats(&mut self, trng: &mut Trng) -> CaliptraResult<()> {
        crate::kats::execute_mlkem1024_kat(self, trng)
    }

    // Wait on the provided condition OR the error condition defined in this function
    // In the event of the error condition being set, clear the error bits and return an error
    fn wait<F>(regs: RegisterBlock<caliptra_ureg::RealMmioMut>, condition: F) -> CaliptraResult<()>
    where
        F: Fn() -> bool,
    {
        let err_condition = || {
            (u32::from(regs.intr_block_rf().error_global_intr_r().read()) != 0)
                || (u32::from(regs.intr_block_rf().error_internal_intr_r().read()) != 0)
                || regs.mlkem_status().read().error()
        };

        // Wait for either the given condition or the error condition
        wait::until(|| condition() || err_condition());

        if err_condition() {
            // Clear the errors
            // error_global_intr_r is RO
            regs.intr_block_rf()
                .error_internal_intr_r()
                .write(|_| u32::from(regs.intr_block_rf().error_internal_intr_r().read()).into());
            regs.mlkem_ctrl().write(|w| w.zeroize(true));
            return Err(CaliptraError::DRIVER_MLKEM_HW_ERROR);
        }

        Ok(())
    }

    // Wait for the shared-key write to the key vault and check its result.
    //
    // Key-vault write failures are not part of the Adams Bridge error flag,
    // so `wait` alone would report them as success; the KV write status
    // error code must be checked explicitly. On failure, zeroize before
    // returning: the engine stays parked (READY low) until zeroize, so
    // returning directly would hang the next operation in
    // `zeroize_internal`. The error code is captured before zeroize clears
    // the KV status.
    fn wait_kv_shared_key_write(
        mlkem: RegisterBlock<caliptra_ureg::RealMmioMut>,
        key: KeyWriteArgs,
    ) -> CaliptraResult<()> {
        MlKem1024::wait(mlkem, || {
            mlkem.kv_mlkem_sharedkey_wr_status().read().valid()
        })?;
        KvAccess::end_copy_to_kv(mlkem.kv_mlkem_sharedkey_wr_status(), key).map_err(|err| {
            mlkem.mlkem_ctrl().write(|w| w.zeroize(true));
            err.into_write_shared_key_err()
        })
    }

    // Generate randomness for SCA protection (must be written after zeroize,
    // which clears ABR_ENTROPY in hardware).
    fn write_entropy(
        mlkem: RegisterBlock<caliptra_ureg::RealMmioMut>,
        trng: &mut Trng,
    ) -> CaliptraResult<()> {
        let entropy = Zeroizing::new(trng.generate16()?);
        entropy.write_to_reg(mlkem.entropy());
        Ok(())
    }

    // Copy seeds from Key Vault; zeroize on failure so Adams Bridge READY is not
    // left latched low by kv_read_client and freshly written ABR_ENTROPY is cleared.
    fn copy_seeds_from_kv(
        mlkem: RegisterBlock<caliptra_ureg::RealMmioMut>,
        key: KeyReadArgs,
    ) -> CaliptraResult<()> {
        KvAccess::copy_from_kv(
            key,
            mlkem.kv_mlkem_seed_rd_status(),
            mlkem.kv_mlkem_seed_rd_ctrl(),
        )
        .map_err(|err| {
            mlkem.mlkem_ctrl().write(|w| w.zeroize(true));
            err.into_read_seed_err()
        })
    }

    /// Generate ML-KEM-1024 Key Pair
    ///
    /// # Arguments
    ///
    /// * `seeds` - Either arrays of seed_d and seed_z or a key vault key containing both seeds.
    /// * `trng` - TRNG driver instance for side-channel countermeasures.
    /// * `pct_kv` - Context for pairwise consistency test when seeds come from KV.
    ///   Required when seeds are `MlKem1024Seeds::Key`. When seeds are arrays,
    ///   the decapsulation key is directly readable and this is not needed.
    ///
    /// # Returns
    ///
    /// * `(MlKem1024EncapsKey, MlKem1024DecapsKey)` - Generated ML-KEM-1024 key pair
    pub fn key_pair(
        &mut self,
        seeds: MlKem1024Seeds,
        trng: &mut Trng,
        pct_kv: Option<MlKemPctKvContext<'_>>,
    ) -> CaliptraResult<(MlKem1024EncapsKey, MlKem1024DecapsKey)> {
        let kv_seeds = matches!(&seeds, MlKem1024Seeds::Key(_));

        self.zeroize_internal()?;

        let mlkem = self.mlkem.regs_mut();

        MlKem1024::write_entropy(mlkem, trng)?;

        // Copy seeds to the hardware
        match &seeds {
            MlKem1024Seeds::Arrays(seed_d, seed_z) => {
                seed_d.write_to_reg(mlkem.mlkem_seed_d());
                seed_z.write_to_reg(mlkem.mlkem_seed_z());
            }
            MlKem1024Seeds::Key(key) => MlKem1024::copy_seeds_from_kv(mlkem, *key)?,
        }

        // Program the command register for key generation
        mlkem.mlkem_ctrl().write(|w| w.ctrl(KEYGEN));

        // Wait for hardware ready
        MlKem1024::wait(mlkem, || mlkem.mlkem_status().read().valid())?;

        // Copy keys
        let encaps_key = MlKem1024EncapsKey::read_from_reg(mlkem.mlkem_encaps_key());
        let mut decaps_key = MlKem1024DecapsKey::read_from_reg(mlkem.mlkem_decaps_key());

        // Clear the keygen hardware state before PCT operations.
        mlkem.mlkem_ctrl().write(|w| w.zeroize(true));

        if let Err(err) = self.pct(&encaps_key, &decaps_key, kv_seeds, seeds, trng, pct_kv) {
            decaps_key.zeroize();
            return Err(err);
        }

        Ok((encaps_key, decaps_key))
    }

    /// # Implementation Guidance for FIPS 140-3, 10.3.A:
    ///
    /// Pairwise consistency test: verify that the generated encapsulation
    /// and decapsulation keys are consistent.
    fn pct(
        &mut self,
        encaps_key: &MlKem1024EncapsKey,
        decaps_key: &MlKem1024DecapsKey,
        kv_seeds: bool,
        seeds: MlKem1024Seeds,
        trng: &mut Trng,
        pct_kv: Option<MlKemPctKvContext<'_>>,
    ) -> CaliptraResult<()> {
        #[cfg(feature = "fips-test-hooks")]
        let encaps_key = &unsafe {
            crate::FipsTestHook::corrupt_data_if_hook_set(
                crate::FipsTestHook::MLKEM_PAIRWISE_CONSISTENCY_ERROR,
                encaps_key,
            )
        };

        if kv_seeds {
            let pct =
                pct_kv.ok_or(CaliptraError::DRIVER_MLKEM_KEYGEN_PAIRWISE_CONSISTENCY_FAILURE)?;
            self.pct_kv(encaps_key, seeds, trng, pct)?;
        } else {
            self.pct_direct(encaps_key, decaps_key, trng)?;
        }

        Ok(())
    }

    /// Direct PCT: encapsulate then decapsulate and compare shared secrets.
    fn pct_direct(
        &mut self,
        encaps_key: &MlKem1024EncapsKey,
        decaps_key: &MlKem1024DecapsKey,
        trng: &mut Trng,
    ) -> CaliptraResult<()> {
        let pct_msg = MlKem1024Message::default();
        let mut pct_shared_key_enc = MlKem1024SharedKey::default();
        let mut pct_shared_key_dec = MlKem1024SharedKey::default();

        let result = (|| {
            let pct_ciphertext = self
                .encapsulate(
                    encaps_key,
                    MlKem1024MessageSource::Array(&pct_msg),
                    trng,
                    MlKem1024SharedKeyOut::Array(&mut pct_shared_key_enc),
                )
                .map_err(|_| CaliptraError::DRIVER_MLKEM_KEYGEN_PAIRWISE_CONSISTENCY_FAILURE)?;

            self.decapsulate(
                decaps_key,
                &pct_ciphertext,
                trng,
                MlKem1024SharedKeyOut::Array(&mut pct_shared_key_dec),
            )
            .map_err(|_| CaliptraError::DRIVER_MLKEM_KEYGEN_PAIRWISE_CONSISTENCY_FAILURE)?;

            if pct_shared_key_enc != pct_shared_key_dec {
                return Err(CaliptraError::DRIVER_MLKEM_KEYGEN_PAIRWISE_CONSISTENCY_FAILURE);
            }

            Ok(())
        })();

        pct_shared_key_enc.zeroize();
        pct_shared_key_dec.zeroize();
        result
    }

    /// KV-based PCT: route shared secrets to a scratch KV slot, then encrypt
    /// a zero block with AES-ECB using each shared secret as the key. If both
    /// ciphertexts match, the shared secrets were identical and the key pair
    /// is consistent.
    fn pct_kv(
        &mut self,
        encaps_key: &MlKem1024EncapsKey,
        seeds: MlKem1024Seeds,
        trng: &mut Trng,
        pct: MlKemPctKvContext<'_>,
    ) -> CaliptraResult<()> {
        let pct_msg = MlKem1024Message::default();
        let sk_slot = pct.shared_key_id;

        // Encapsulate → shared secret to scratch KV slot
        let pct_ciphertext = self.encapsulate(
            encaps_key,
            MlKem1024MessageSource::Array(&pct_msg),
            trng,
            MlKem1024SharedKeyOut::Key(KeyWriteArgs {
                id: sk_slot,
                usage: KeyUsage::default().set_aes_key_en(),
            }),
        )?;

        // AES-ECB encrypt a zero block with the encapsulated shared secret
        let ct_enc = Self::pct_aes_ecb(pct.aes, sk_slot)?;

        // keygen_decapsulate → shared secret to scratch KV slot
        self.keygen_decapsulate(
            seeds,
            &pct_ciphertext,
            trng,
            MlKem1024SharedKeyOut::Key(KeyWriteArgs {
                id: sk_slot,
                usage: KeyUsage::default().set_aes_key_en(),
            }),
        )?;

        // AES-ECB encrypt a zero block with the decapsulated shared secret
        let ct_dec = Self::pct_aes_ecb(pct.aes, sk_slot)?;

        if ct_enc != ct_dec {
            return Err(CaliptraError::DRIVER_MLKEM_KEYGEN_PAIRWISE_CONSISTENCY_FAILURE);
        }

        Ok(())
    }

    /// Helper: AES-256-ECB encrypt a zero block using a key from KV.
    fn pct_aes_ecb(aes: &mut Aes, key_id: KeyId) -> CaliptraResult<[u8; AES_BLOCK_SIZE_BYTES]> {
        let plaintext = [0u8; AES_BLOCK_SIZE_BYTES];
        let mut ciphertext = [0u8; AES_BLOCK_SIZE_BYTES];
        aes.aes_256_ecb(
            AesKey::KV(KeyReadArgs::new(key_id)),
            AesOperation::Encrypt,
            &plaintext,
            &mut ciphertext,
        )?;
        Ok(ciphertext)
    }

    /// Encapsulate a shared secret
    ///
    /// # Arguments
    ///
    /// * `encaps_key` - Encapsulation key.
    /// * `message` - Message source (array or key vault).
    /// * `trng` - TRNG driver instance for side-channel countermeasures.
    /// * `shared_key_out` - Shared key output destination.
    ///
    /// # Returns
    ///
    /// * `MlKem1024Ciphertext` - Generated ciphertext
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    pub fn encapsulate(
        &mut self,
        encaps_key: &MlKem1024EncapsKey,
        message: MlKem1024MessageSource,
        trng: &mut Trng,
        shared_key_out: MlKem1024SharedKeyOut,
    ) -> CaliptraResult<MlKem1024Ciphertext> {
        self.zeroize_internal()?;

        let mlkem = self.mlkem.regs_mut();

        MlKem1024::write_entropy(mlkem, trng)?;

        // Copy encapsulation key
        encaps_key.write_to_reg(mlkem.mlkem_encaps_key());

        // Copy message
        match message {
            MlKem1024MessageSource::Array(msg) => msg.write_to_reg(mlkem.mlkem_msg()),
            MlKem1024MessageSource::Key(key) => KvAccess::copy_from_kv(
                key,
                mlkem.kv_mlkem_msg_rd_status(),
                mlkem.kv_mlkem_msg_rd_ctrl(),
            )
            .map_err(|err| {
                mlkem.mlkem_ctrl().write(|w| w.zeroize(true));
                err.into_read_msg_err()
            })?,
        }

        // Set up shared key output destination
        let mut shared_key_out = shared_key_out;
        match &mut shared_key_out {
            MlKem1024SharedKeyOut::Array(_) => {
                // No key vault setup needed for array output
            }
            MlKem1024SharedKeyOut::Key(key) => {
                mlkem.kv_mlkem_sharedkey_wr_ctrl().write(|w| {
                    w.write_en(true)
                        .write_entry(key.id.into())
                        .hmac_key_dest_valid(key.usage.hmac_key())
                        .hmac_block_dest_valid(key.usage.hmac_data())
                        .mldsa_seed_dest_valid(key.usage.mldsa_seed())
                        .ecc_pkey_dest_valid(key.usage.ecc_private_key())
                        .ecc_seed_dest_valid(key.usage.ecc_key_gen_seed())
                        .aes_key_dest_valid(key.usage.aes_key())
                        .mlkem_seed_dest_valid(key.usage.mlkem_seed())
                        .mlkem_msg_dest_valid(key.usage.mlkem_msg())
                });
            }
        }

        // Program the command register for encapsulation
        mlkem.mlkem_ctrl().write(|w| w.ctrl(ENCAPS));

        // Wait for hardware ready
        MlKem1024::wait(mlkem, || mlkem.mlkem_status().read().valid())?;

        // Copy results
        match &mut shared_key_out {
            MlKem1024SharedKeyOut::Array(shared_key) => {
                **shared_key = MlKem1024SharedKey::read_from_reg(mlkem.mlkem_shared_key());
            }
            MlKem1024SharedKeyOut::Key(key) => {
                MlKem1024::wait_kv_shared_key_write(mlkem, *key)?;
            }
        }

        let ciphertext = MlKem1024Ciphertext::read_from_reg(mlkem.mlkem_ciphertext());

        // Clear the hardware when done
        mlkem.mlkem_ctrl().write(|w| w.zeroize(true));

        Ok(ciphertext)
    }

    /// Decapsulate a shared secret
    ///
    /// # Arguments
    ///
    /// * `decaps_key` - Decapsulation key.
    /// * `ciphertext` - Ciphertext to decapsulate.
    /// * `trng` - TRNG driver instance for side-channel countermeasures.
    /// * `shared_key_out` - Shared key output destination.
    ///
    /// # Returns
    ///
    /// * `()` - Success
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    pub fn decapsulate(
        &mut self,
        decaps_key: &MlKem1024DecapsKey,
        ciphertext: &MlKem1024Ciphertext,
        trng: &mut Trng,
        shared_key_out: MlKem1024SharedKeyOut,
    ) -> CaliptraResult<()> {
        self.zeroize_internal()?;

        let mlkem = self.mlkem.regs_mut();

        MlKem1024::write_entropy(mlkem, trng)?;

        // Copy decapsulation key and ciphertext
        decaps_key.write_to_reg(mlkem.mlkem_decaps_key());
        ciphertext.write_to_reg(mlkem.mlkem_ciphertext());

        // Set up shared key output destination
        let mut shared_key_out = shared_key_out;
        match &mut shared_key_out {
            MlKem1024SharedKeyOut::Array(_) => {
                // No key vault setup needed for array output
            }
            MlKem1024SharedKeyOut::Key(key) => {
                mlkem.kv_mlkem_sharedkey_wr_ctrl().write(|w| {
                    w.write_en(true)
                        .write_entry(key.id.into())
                        .hmac_key_dest_valid(key.usage.hmac_key())
                        .hmac_block_dest_valid(key.usage.hmac_data())
                        .mldsa_seed_dest_valid(key.usage.mldsa_seed())
                        .ecc_pkey_dest_valid(key.usage.ecc_private_key())
                        .ecc_seed_dest_valid(key.usage.ecc_key_gen_seed())
                        .aes_key_dest_valid(key.usage.aes_key())
                        .mlkem_seed_dest_valid(key.usage.mlkem_seed())
                        .mlkem_msg_dest_valid(key.usage.mlkem_msg())
                });
            }
        }

        // Program the command register for decapsulation
        mlkem.mlkem_ctrl().write(|w| w.ctrl(DECAPS));

        // Wait for hardware ready
        MlKem1024::wait(mlkem, || mlkem.mlkem_status().read().valid())?;

        // Copy results
        match &mut shared_key_out {
            MlKem1024SharedKeyOut::Array(shared_key) => {
                **shared_key = MlKem1024SharedKey::read_from_reg(mlkem.mlkem_shared_key());
            }
            MlKem1024SharedKeyOut::Key(key) => {
                MlKem1024::wait_kv_shared_key_write(mlkem, *key)?;
            }
        }

        // Clear the hardware when done
        mlkem.mlkem_ctrl().write(|w| w.zeroize(true));

        Ok(())
    }

    /// Generate key pair and immediately decapsulate (saves memory for decaps key)
    ///
    /// # Arguments
    ///
    /// * `seeds` - Either arrays of seed_d and seed_z or a key vault key containing both seeds.
    /// * `ciphertext` - Ciphertext to decapsulate.
    /// * `trng` - TRNG driver instance for side-channel countermeasures.
    /// * `shared_key_out` - Shared key output destination.
    ///
    /// # Returns
    ///
    /// * `()` - Success
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    pub fn keygen_decapsulate(
        &mut self,
        seeds: MlKem1024Seeds,
        ciphertext: &MlKem1024Ciphertext,
        trng: &mut Trng,
        shared_key_out: MlKem1024SharedKeyOut,
    ) -> CaliptraResult<()> {
        self.zeroize_internal()?;

        let mlkem = self.mlkem.regs_mut();

        MlKem1024::write_entropy(mlkem, trng)?;

        // Copy seeds to the hardware
        match seeds {
            MlKem1024Seeds::Arrays(seed_d, seed_z) => {
                seed_d.write_to_reg(mlkem.mlkem_seed_d());
                seed_z.write_to_reg(mlkem.mlkem_seed_z());
            }
            MlKem1024Seeds::Key(key) => MlKem1024::copy_seeds_from_kv(mlkem, key)?,
        }

        // Copy ciphertext
        ciphertext.write_to_reg(mlkem.mlkem_ciphertext());

        // Set up shared key output destination
        let mut shared_key_out = shared_key_out;
        match &mut shared_key_out {
            MlKem1024SharedKeyOut::Array(_) => {
                // No key vault setup needed for array output
            }
            MlKem1024SharedKeyOut::Key(key) => {
                mlkem.kv_mlkem_sharedkey_wr_ctrl().write(|w| {
                    w.write_en(true)
                        .write_entry(key.id.into())
                        .hmac_key_dest_valid(key.usage.hmac_key())
                        .hmac_block_dest_valid(key.usage.hmac_data())
                        .mldsa_seed_dest_valid(key.usage.mldsa_seed())
                        .ecc_pkey_dest_valid(key.usage.ecc_private_key())
                        .ecc_seed_dest_valid(key.usage.ecc_key_gen_seed())
                        .aes_key_dest_valid(key.usage.aes_key())
                        .mlkem_seed_dest_valid(key.usage.mlkem_seed())
                        .mlkem_msg_dest_valid(key.usage.mlkem_msg())
                });
            }
        }

        // Program the command register for keygen + decapsulation
        mlkem.mlkem_ctrl().write(|w| w.ctrl(KEYGEN_DECAPS));

        // Wait for hardware ready
        MlKem1024::wait(mlkem, || mlkem.mlkem_status().read().valid())?;

        // Copy results
        match &mut shared_key_out {
            MlKem1024SharedKeyOut::Array(shared_key) => {
                **shared_key = MlKem1024SharedKey::read_from_reg(mlkem.mlkem_shared_key());
            }
            MlKem1024SharedKeyOut::Key(key) => {
                MlKem1024::wait_kv_shared_key_write(mlkem, *key)?;
            }
        }

        // Clear the hardware when done
        mlkem.mlkem_ctrl().write(|w| w.zeroize(true));

        Ok(())
    }

    /// Zeroize the hardware registers.
    ///
    /// This is useful to call from a fatal-error-handling routine.
    ///
    /// # Safety
    ///
    /// The caller must be certain that the results of any pending cryptographic
    /// operations will not be used after this function is called.
    ///
    /// This function is safe to call from a trap handler.
    pub unsafe fn zeroize() {
        let mut mlkem_reg = AbrReg::new();
        let mlkem = mlkem_reg.regs_mut();
        mlkem.mlkem_ctrl().write(|f| f.zeroize(true));

        // Wait for hardware ready. Ignore errors
        let _ = MlKem1024::wait(mlkem, || mlkem.mlkem_status().read().ready());
    }

    /// Zeroize the hardware registers without waiting.
    ///
    /// This is useful to call from a fatal-error-handling routine.
    ///
    /// # Safety
    ///
    /// The caller must be certain that the results of any pending cryptographic
    /// operations will not be used after this function is called.
    ///
    /// This function is safe to call from a trap handler.
    pub unsafe fn zeroize_no_wait() {
        let mut mlkem_reg = AbrReg::new();
        let mlkem = mlkem_reg.regs_mut();
        mlkem.mlkem_ctrl().write(|f| f.zeroize(true));
    }

    fn zeroize_internal(&mut self) -> CaliptraResult<()> {
        let mlkem = self.mlkem.regs_mut();

        // Wait for hardware ready
        MlKem1024::wait(mlkem, || mlkem.mlkem_status().read().ready())?;

        // Clear the hardware before start
        mlkem.mlkem_ctrl().write(|w| w.zeroize(true));

        // Wait for hardware ready
        MlKem1024::wait(mlkem, || mlkem.mlkem_status().read().ready())?;

        Ok(())
    }
}

/// ML-KEM key access error trait
trait MlKemKeyAccessErr {
    /// Convert to read seed operation error
    fn into_read_seed_err(self) -> CaliptraError;
    /// Convert to read message operation error
    fn into_read_msg_err(self) -> CaliptraError;
    /// Convert to write shared key operation error
    fn into_write_shared_key_err(self) -> CaliptraError;
}

impl MlKemKeyAccessErr for KvAccessErr {
    /// Convert to read seed operation error
    fn into_read_seed_err(self) -> CaliptraError {
        match self {
            KvAccessErr::KeyRead => CaliptraError::DRIVER_MLKEM_READ_SEED_KV_READ,
            KvAccessErr::KeyWrite => CaliptraError::DRIVER_MLKEM_READ_SEED_KV_WRITE,
            KvAccessErr::Generic => CaliptraError::DRIVER_MLKEM_READ_SEED_KV_UNKNOWN,
        }
    }

    /// Convert to read message operation error
    fn into_read_msg_err(self) -> CaliptraError {
        match self {
            KvAccessErr::KeyRead => CaliptraError::DRIVER_MLKEM_READ_MSG_KV_READ,
            KvAccessErr::KeyWrite => CaliptraError::DRIVER_MLKEM_READ_MSG_KV_WRITE,
            KvAccessErr::Generic => CaliptraError::DRIVER_MLKEM_READ_MSG_KV_UNKNOWN,
        }
    }

    /// Convert to write shared key operation error
    fn into_write_shared_key_err(self) -> CaliptraError {
        match self {
            KvAccessErr::KeyRead => CaliptraError::DRIVER_MLKEM_WRITE_SHARED_KEY_KV_READ,
            KvAccessErr::KeyWrite => CaliptraError::DRIVER_MLKEM_WRITE_SHARED_KEY_KV_WRITE,
            KvAccessErr::Generic => CaliptraError::DRIVER_MLKEM_WRITE_SHARED_KEY_KV_UNKNOWN,
        }
    }
}
