/*++

Licensed under the Apache-2.0 license.

File Name:

    ecc384.rs

Abstract:

    File contains API for ECC-384 Cryptography operations

--*/

use crate::kv_access::{KvAccess, KvAccessErr};
use crate::{
    array_concat3, okmutref, wait, Array4x12, Array4xN, CaliptraError, CaliptraResult, KeyReadArgs,
    KeyWriteArgs, PcrDigestLive, SocIfc, Trng,
};
#[cfg(feature = "cfi")]
use caliptra_cfi_derive::cfi_impl_fn;
use caliptra_registers::{
    ecc::{EccReg, RegisterBlock},
    soc_ifc::SocIfcReg,
};
use core::cmp::Ordering;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};
use zeroize::Zeroize;

/// ECC-384 Coordinate
pub type Ecc384Scalar = Array4x12;

#[must_use]
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, caliptra_cfi_derive::Launder)]
pub enum Ecc384Result {
    Success = 0xAAAAAAAA,
    SigVerifyFailed = 0x55555555,
}

/// ECC-384 Seed
#[derive(Debug, Copy, Clone)]
pub enum Ecc384Seed<'a> {
    /// Array
    Array4x12(&'a Ecc384Scalar),

    /// Key Vault Key
    Key(KeyReadArgs),
}

impl<'a> From<&'a Array4x12> for Ecc384Seed<'a> {
    /// Converts to this type from the input type.
    fn from(value: &'a Array4x12) -> Self {
        Self::Array4x12(value)
    }
}

impl From<KeyReadArgs> for Ecc384Seed<'_> {
    /// Converts to this type from the input type.
    fn from(value: KeyReadArgs) -> Self {
        Self::Key(value)
    }
}

/// ECC-384 Public Key output
#[derive(Debug)]
pub enum Ecc384PrivKeyOut<'a> {
    /// Array
    Array4x12(&'a mut Ecc384Scalar),

    /// Key Vault Key
    Key(KeyWriteArgs),
}

impl<'a> From<&'a mut Array4x12> for Ecc384PrivKeyOut<'a> {
    /// Converts to this type from the input type.
    fn from(value: &'a mut Array4x12) -> Self {
        Self::Array4x12(value)
    }
}

impl From<KeyWriteArgs> for Ecc384PrivKeyOut<'_> {
    /// Converts to this type from the input type.
    fn from(value: KeyWriteArgs) -> Self {
        Self::Key(value)
    }
}

/// ECC-384 Public Key input
#[derive(Debug, Copy, Clone)]
pub enum Ecc384PrivKeyIn<'a> {
    /// Array
    Array4x12(&'a Ecc384Scalar),

    /// Key Vault Key
    Key(KeyReadArgs),
}

impl<'a> From<&'a Array4x12> for Ecc384PrivKeyIn<'a> {
    /// Converts to this type from the input type.
    fn from(value: &'a Array4x12) -> Self {
        Self::Array4x12(value)
    }
}
impl From<KeyReadArgs> for Ecc384PrivKeyIn<'_> {
    /// Converts to this type from the input type.
    fn from(value: KeyReadArgs) -> Self {
        Self::Key(value)
    }
}
impl<'a> From<Ecc384PrivKeyOut<'a>> for Ecc384PrivKeyIn<'a> {
    fn from(value: Ecc384PrivKeyOut<'a>) -> Self {
        match value {
            Ecc384PrivKeyOut::Array4x12(arr) => Ecc384PrivKeyIn::Array4x12(arr),
            Ecc384PrivKeyOut::Key(key) => Ecc384PrivKeyIn::Key(KeyReadArgs { id: key.id }),
        }
    }
}

/// ECC-384 Public Key
#[repr(C)]
#[derive(
    IntoBytes,
    FromBytes,
    Immutable,
    KnownLayout,
    Debug,
    Default,
    Copy,
    Clone,
    Eq,
    PartialEq,
    Zeroize,
)]
pub struct Ecc384PubKey {
    /// X coordinate
    pub x: Ecc384Scalar,

    /// Y coordinate
    pub y: Ecc384Scalar,
}

impl Ecc384PubKey {
    /// Return DER formatted public key in uncompressed form
    #[inline(never)]
    pub fn to_der(&self) -> [u8; 97] {
        array_concat3([0x04], (&self.x).into(), (&self.y).into())
    }
}

/// ECC-384 Signature
#[repr(C)]
#[derive(
    Debug,
    Default,
    IntoBytes,
    FromBytes,
    Immutable,
    KnownLayout,
    Copy,
    Clone,
    Eq,
    PartialEq,
    Zeroize,
)]
pub struct Ecc384Signature {
    /// Random point
    pub r: Ecc384Scalar,

    /// Proof
    pub s: Ecc384Scalar,
}

/// Elliptic Curve P-384 API
pub struct Ecc384 {
    ecc: EccReg,
}

impl Ecc384 {
    pub fn new(ecc: EccReg) -> Self {
        Self { ecc }
    }

    // Check that `scalar` is in the range [1, n-1] for the P-384 curve
    fn scalar_range_check(scalar: &Ecc384Scalar) -> bool {
        // n-1 for The NIST P-384 curve
        const SECP384_ORDER_MIN1: &[u32] = &[
            0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xc7634d81,
            0xf4372ddf, 0x581a0db2, 0x48b0a77a, 0xecec196a, 0xccc52972,
        ];

        // Check scalar <= n-1
        for (i, word) in SECP384_ORDER_MIN1.iter().enumerate() {
            match scalar.0[i].cmp(word) {
                Ordering::Greater => return false,
                Ordering::Less => break,
                Ordering::Equal => continue,
            }
        }

        // If scalar is non-zero, return true
        for word in scalar.0 {
            if word != 0 {
                return true;
            }
        }

        // scalar is zero
        false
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
        };

        // Wait for either the given condition or the error condition
        wait::until(|| condition() || err_condition());

        if err_condition() {
            // Clear the errors
            // error_global_intr_r is RO
            regs.intr_block_rf()
                .error_internal_intr_r()
                .write(|_| u32::from(regs.intr_block_rf().error_internal_intr_r().read()).into());
            regs.ctrl().write(|w| w.zeroize(true));
            return Err(CaliptraError::DRIVER_ECC384_HW_ERROR);
        }

        Ok(())
    }

    /// Generate ECC-384 Key Pair
    ///
    /// # Arguments
    ///
    /// * `seed` - Seed for deterministic ECC Key Pair generation
    /// * `nonce` - Nonce for deterministic ECC Key Pair generation
    /// * `trng` - TRNG driver instance
    /// * `priv_key` - Generate ECC-384 Private key
    ///
    /// # Returns
    ///
    /// * `Ecc384PubKey` - Generated ECC-384 Public Key
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    pub fn key_pair(
        &mut self,
        seed: Ecc384Seed,
        nonce: &Array4x12,
        trng: &mut Trng,
        priv_key: Ecc384PrivKeyOut,
    ) -> CaliptraResult<Ecc384PubKey> {
        self.key_pair_base(seed, nonce, trng, priv_key, None, None)
    }

    /// Generate ECC-384 Key Pair for FIPS KAT testing
    /// ONLY to be used for KAT testing
    ///
    /// # Arguments
    ///
    /// * `trng` - TRNG driver instance
    /// * `priv_key` - Generate ECC-384 Private key
    /// * `pct_sig` - Ecc 384 signature to return signature generated during the pairwise consistency test
    /// * `pct_digest` - Digest to use for the pairwise consistency test signature
    ///
    /// # Returns
    ///
    /// * `Ecc384PubKey` - Generated ECC-384 Public Key
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    pub fn key_pair_for_fips_kat(
        &mut self,
        trng: &mut Trng,
        priv_key: Ecc384PrivKeyOut,
        pct_sig: &mut Ecc384Signature,
        pct_digest: &Array4x12,
    ) -> CaliptraResult<Ecc384PubKey> {
        let seed = Array4x12::new([0u32; 12]);
        let nonce = Array4x12::new([0u32; 12]);
        self.key_pair_base(
            Ecc384Seed::from(&seed),
            &nonce,
            trng,
            priv_key,
            Some(pct_sig),
            Some(pct_digest),
        )
    }

    /// Generate ECC-384 Key Pair for ECDH key agreement.
    ///
    /// # Arguments
    ///
    /// * `seed` - Seed for deterministic ECC Key Pair generation
    /// * `nonce` - Nonce for deterministic ECC Key Pair generation
    /// * `trng` - TRNG driver instance
    /// * `priv_key` - Generated ECC-384 Private key
    ///
    /// # Returns
    ///
    /// * `Ecc384PubKey` - Generated ECC-384 Public Key
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    pub fn ecdh_key_pair(
        &mut self,
        seed: Ecc384Seed,
        nonce: &Array4x12,
        trng: &mut Trng,
        priv_key: &mut Ecc384Scalar,
    ) -> CaliptraResult<Ecc384PubKey> {
        let pub_key = self.key_pair_base(
            seed,
            nonce,
            trng,
            Ecc384PrivKeyOut::Array4x12(priv_key),
            None,
            None,
        )?;
        self.ecdh_pct(Ecc384PrivKeyIn::Array4x12(priv_key), &pub_key, trng)?;
        Ok(pub_key)
    }

    /// Private base function to generate ECC-384 Key Pair
    /// pct_sig should only be provided in the KAT use case
    /// pct_digest is the digest to use for the pairwise consistency test sign operation
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    #[inline(never)]
    fn key_pair_base(
        &mut self,
        seed: Ecc384Seed,
        nonce: &Array4x12,
        trng: &mut Trng,
        priv_key: Ecc384PrivKeyOut,
        pct_sig: Option<&mut Ecc384Signature>,
        pct_digest: Option<&Array4x12>,
    ) -> CaliptraResult<Ecc384PubKey> {
        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            crate::FipsTestHook::error_if_hook_set(
                crate::FipsTestHook::ECC384_KEY_PAIR_GENERATE_FAILURE,
            )?
        }

        let ecc = self.ecc.regs_mut();
        let mut priv_key = priv_key;

        // Wait for hardware ready
        Ecc384::wait(ecc, || ecc.status().read().ready())?;

        // Configure hardware to route keys to user specified hardware blocks
        match &mut priv_key {
            Ecc384PrivKeyOut::Array4x12(_arr) => {
                KvAccess::begin_copy_to_arr(ecc.kv_wr_pkey_status(), ecc.kv_wr_pkey_ctrl())?;
            }
            Ecc384PrivKeyOut::Key(key) => {
                if !key.usage.ecc_private_key() {
                    // The key MUST be usable as a private key so we can do a
                    // pairwise consistency test, which is required to prevent
                    // leakage of secret material if the peripheral is glitched.
                    return Err(CaliptraError::DRIVER_ECC384_KEYGEN_BAD_USAGE);
                }

                KvAccess::begin_copy_to_kv(ecc.kv_wr_pkey_status(), ecc.kv_wr_pkey_ctrl(), *key)?;
            }
        }

        // Copy seed to the hardware
        match seed {
            Ecc384Seed::Array4x12(arr) => KvAccess::copy_from_arr(arr, ecc.seed())?,
            Ecc384Seed::Key(key) => {
                KvAccess::copy_from_kv(key, ecc.kv_rd_seed_status(), ecc.kv_rd_seed_ctrl())
                    .map_err(|err| err.into_read_seed_err())?
            }
        }

        // Copy nonce to the hardware
        KvAccess::copy_from_arr(nonce, ecc.nonce())?;

        // Generate an IV.
        let iv = trng.generate()?;
        KvAccess::copy_from_arr(&iv, ecc.iv())?;

        // Program the command register for key generation
        ecc.ctrl().write(|w| w.ctrl(|w| w.keygen()));

        // Wait for command to complete
        Ecc384::wait(ecc, || ecc.status().read().valid())?;

        // Copy the private key
        match &mut priv_key {
            Ecc384PrivKeyOut::Array4x12(arr) => KvAccess::end_copy_to_arr(ecc.privkey_out(), arr)?,
            Ecc384PrivKeyOut::Key(key) => {
                KvAccess::end_copy_to_kv(ecc.kv_wr_pkey_status(), *key).map_err(|err| {
                    // The operation completed, so the engine stays busy until zeroized.
                    ecc.ctrl().write(|w| w.zeroize(true));
                    err.into_write_priv_key_err()
                })?;
            }
        }

        let pub_key = Ecc384PubKey {
            x: Array4x12::read_from_reg(ecc.pubkey_x()),
            y: Array4x12::read_from_reg(ecc.pubkey_y()),
        };

        self.zeroize_internal();

        // Pairwise consistency check.
        #[cfg(feature = "fips-test-hooks")]
        let pub_key = unsafe {
            crate::FipsTestHook::corrupt_data_if_hook_set(
                crate::FipsTestHook::ECC384_PAIRWISE_CONSISTENCY_ERROR,
                &pub_key,
            )
        };

        let zero_digest = Array4x12::new([0u32; 12]);
        let digest = pct_digest.unwrap_or(&zero_digest);
        match self.sign(priv_key.into(), &pub_key, digest, trng) {
            Ok(mut sig) => {
                // Return the signature from this test if requested (only used for KAT)
                if let Some(output_sig) = pct_sig {
                    *output_sig = sig;
                }
                sig.zeroize();
            }
            Err(_) => {
                // Remap error to a pairwise consistency check failure
                return Err(CaliptraError::DRIVER_ECC384_KEYGEN_PAIRWISE_CONSISTENCY_FAILURE);
            }
        }

        self.zeroize_internal();

        #[cfg(feature = "fips-test-hooks")]
        let pub_key = unsafe {
            crate::FipsTestHook::corrupt_data_if_hook_set(
                crate::FipsTestHook::ECC384_CORRUPT_KEY_PAIR,
                &pub_key,
            )
        };

        Ok(pub_key)
    }

    /// ECDH pairwise consistency test.
    ///
    /// Must be called after key pair generation when the key pair will be
    /// used for ECDH key agreement. Generates an ephemeral key pair,
    /// computes ECDH from both sides, and verifies the shared secrets match.
    ///
    /// # Arguments
    ///
    /// * `priv_key` - Private key to test
    /// * `pub_key` - Public key to test
    /// * `trng` - TRNG driver instance
    fn ecdh_pct(
        &mut self,
        priv_key: Ecc384PrivKeyIn,
        pub_key: &Ecc384PubKey,
        trng: &mut Trng,
    ) -> CaliptraResult<()> {
        // Generate an ephemeral key pair for the PCT.
        let eph_seed = trng.generate()?;
        let eph_nonce = Array4x12::new([0u32; 12]);
        let mut eph_priv_key = Array4x12::default();
        let eph_pub_key = {
            let ecc = self.ecc.regs_mut();

            Ecc384::wait(ecc, || ecc.status().read().ready())?;
            KvAccess::begin_copy_to_arr(ecc.kv_wr_pkey_status(), ecc.kv_wr_pkey_ctrl())?;
            KvAccess::copy_from_arr(&eph_seed, ecc.seed())?;
            KvAccess::copy_from_arr(&eph_nonce, ecc.nonce())?;
            let iv = trng.generate()?;
            KvAccess::copy_from_arr(&iv, ecc.iv())?;
            ecc.ctrl().write(|w| w.ctrl(|w| w.keygen()));
            Ecc384::wait(ecc, || ecc.status().read().valid())?;
            KvAccess::end_copy_to_arr(ecc.privkey_out(), &mut eph_priv_key)?;
            let pub_key = Ecc384PubKey {
                x: Array4x12::read_from_reg(ecc.pubkey_x()),
                y: Array4x12::read_from_reg(ecc.pubkey_y()),
            };
            ecc.ctrl().write(|w| w.zeroize(true));
            pub_key
        };

        #[cfg(feature = "fips-test-hooks")]
        let pub_key = &unsafe {
            crate::FipsTestHook::corrupt_data_if_hook_set(
                crate::FipsTestHook::ECC384_ECDH_PAIRWISE_CONSISTENCY_ERROR,
                pub_key,
            )
        };

        // ECDH(priv_A, pub_B)
        let mut shared_secret_a = Array4x12::default();
        self.ecdh(
            priv_key,
            &eph_pub_key,
            trng,
            Ecc384PrivKeyOut::Array4x12(&mut shared_secret_a),
        )
        .map_err(|_| CaliptraError::DRIVER_ECC384_ECDH_PAIRWISE_CONSISTENCY_FAILURE)?;

        // ECDH(priv_B, pub_A)
        let mut shared_secret_b = Array4x12::default();
        self.ecdh(
            Ecc384PrivKeyIn::Array4x12(&eph_priv_key),
            pub_key,
            trng,
            Ecc384PrivKeyOut::Array4x12(&mut shared_secret_b),
        )
        .map_err(|_| CaliptraError::DRIVER_ECC384_ECDH_PAIRWISE_CONSISTENCY_FAILURE)?;

        // Shared secrets must match
        if shared_secret_a != shared_secret_b {
            return Err(CaliptraError::DRIVER_ECC384_ECDH_PAIRWISE_CONSISTENCY_FAILURE);
        }

        shared_secret_a.zeroize();
        shared_secret_b.zeroize();
        eph_priv_key.zeroize();

        Ok(())
    }

    /// Sign the PCR digest with PCR signing private key in keyvault slot 7 (KV7).
    /// KV7 contains the dedicated PCR signing ECC private key.
    /// This signing path does not generate a public key; Runtime uses the copy saved by ROM.
    ///
    /// # Arguments
    ///
    /// * `pcr_digest` - Witness proving a PCR digest is currently live in SHA512 hardware
    /// * `trng` - TRNG driver instance
    ///
    /// # Returns
    ///
    /// * `Ecc384Signature` - Generated signature
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    pub fn pcr_sign_flow(
        &mut self,
        pcr_digest: PcrDigestLive<'_>,
        trng: &mut Trng,
    ) -> CaliptraResult<Ecc384Signature> {
        let _ = pcr_digest;
        let ecc = self.ecc.regs_mut();

        // Wait for hardware ready
        Ecc384::wait(ecc, || ecc.status().read().ready())?;

        // Generate an IV.
        let iv = trng.generate()?;
        KvAccess::copy_from_arr(&iv, ecc.iv())?;

        ecc.ctrl().write(|w| w.pcr_sign(true).ctrl(|w| w.signing()));

        // Wait for command to complete
        Ecc384::wait(ecc, || ecc.status().read().valid())?;

        // Copy signature
        let signature = Ecc384Signature {
            r: Array4x12::read_from_reg(ecc.sign_r()),
            s: Array4x12::read_from_reg(ecc.sign_s()),
        };

        self.zeroize_internal();

        Ok(signature)
    }

    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    fn sign_internal(
        &mut self,
        priv_key: Ecc384PrivKeyIn,
        data: &Ecc384Scalar,
        trng: &mut Trng,
    ) -> CaliptraResult<Ecc384Signature> {
        let ecc = self.ecc.regs_mut();

        // Wait for hardware ready
        Ecc384::wait(ecc, || ecc.status().read().ready())?;

        // Copy private key
        match priv_key {
            Ecc384PrivKeyIn::Array4x12(arr) => KvAccess::copy_from_arr(arr, ecc.privkey_in())?,
            Ecc384PrivKeyIn::Key(key) => {
                KvAccess::copy_from_kv(key, ecc.kv_rd_pkey_status(), ecc.kv_rd_pkey_ctrl())
                    .map_err(|err| err.into_read_priv_key_err())?
            }
        }

        // Copy digest
        KvAccess::copy_from_arr(data, ecc.msg())?;

        // Generate an IV.
        let iv = trng.generate()?;
        KvAccess::copy_from_arr(&iv, ecc.iv())?;

        // Program the command register
        ecc.ctrl().write(|w| w.ctrl(|w| w.signing()));

        // Wait for command to complete
        Ecc384::wait(ecc, || ecc.status().read().valid())?;

        // Copy signature
        let signature = Ecc384Signature {
            r: Array4x12::read_from_reg(ecc.sign_r()),
            s: Array4x12::read_from_reg(ecc.sign_s()),
        };

        self.zeroize_internal();

        Ok(signature)
    }

    /// Sign the digest with specified private key. To defend against glitching
    /// attacks that could expose the private key, this function also verifies
    /// the generated signature.
    ///
    /// # Arguments
    ///
    /// * `priv_key` - Private key
    /// * `pub_key` - Public key to verify with
    /// * `data` - Digest to sign
    /// * `trng` - TRNG driver instance
    ///
    /// # Returns
    ///
    /// * `Ecc384Signature` - Generate signature
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    pub fn sign(
        &mut self,
        priv_key: Ecc384PrivKeyIn,
        pub_key: &Ecc384PubKey,
        data: &Ecc384Scalar,
        trng: &mut Trng,
    ) -> CaliptraResult<Ecc384Signature> {
        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            crate::FipsTestHook::error_if_hook_set(
                crate::FipsTestHook::ECC384_SIGNATURE_GENERATE_FAILURE,
            )?
        }

        let mut sig_result = self.sign_internal(priv_key, data, trng);
        let sig = okmutref(&mut sig_result)?;

        // Verify the signature just created
        let (result, _r) = self.verify_internal(pub_key, data, sig)?;
        // Not using standard error flow here for increased CFI safety
        // An error here will end up reporting the CFI assert failure
        #[cfg(feature = "cfi")]
        caliptra_cfi_lib::cfi_assert_eq_12_words(&_r.0, &sig.r.0);
        if result != Ecc384Result::Success {
            return Err(CaliptraError::DRIVER_ECC384_SIGN_VALIDATION_FAILED);
        }

        #[cfg(feature = "fips-test-hooks")]
        let sig_result = Ok(unsafe {
            crate::FipsTestHook::corrupt_data_if_hook_set(
                crate::FipsTestHook::ECC384_CORRUPT_SIGNATURE,
                sig,
            )
        });

        sig_result
    }

    /// Verify signature with specified public key and digest
    ///
    /// # Arguments
    ///
    /// * `pub_key` - Public key
    /// * `digest` - digest to verify
    /// * `signature` - Signature to verify
    ///
    /// Checks the hardware verdict against an independent firmware comparison.
    /// Use `verify_r` when the caller also needs the computed R.
    ///
    /// # Result
    ///
    /// *  `Ecc384Result` - Ecc384Result::Success if the signature verification passed else an error code.
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    pub fn verify(
        &mut self,
        pub_key: &Ecc384PubKey,
        digest: &Ecc384Scalar,
        signature: &Ecc384Signature,
    ) -> CaliptraResult<Ecc384Result> {
        let (result, mut verify_r) = self.verify_internal(pub_key, digest, signature)?;
        verify_r.0.zeroize();
        Ok(result)
    }

    /// Returns the computed R only if hardware accepts the signature and the
    /// independent firmware comparison agrees. Callers may additionally compare
    /// this value against their own signature R as a fault-attack check.
    ///
    /// # Arguments
    ///
    /// * `pub_key` - Public key
    /// * `digest` - digest to verify
    /// * `signature` - Signature to verify
    ///
    /// # Result
    ///
    /// *  `Array4xN<12, 48>` - verify R value
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    pub fn verify_r(
        &mut self,
        pub_key: &Ecc384PubKey,
        digest: &Ecc384Scalar,
        signature: &Ecc384Signature,
    ) -> CaliptraResult<Array4xN<12, 48>> {
        let (result, mut verify_r) = self.verify_internal(pub_key, digest, signature)?;
        if result != Ecc384Result::Success {
            verify_r.zeroize();
            return Err(CaliptraError::DRIVER_ECC384_SIGNATURE_VERIFICATION_FAILED);
        }
        #[cfg(feature = "cfi")]
        caliptra_cfi_lib::cfi_assert_eq(
            caliptra_cfi_lib::cfi_launder(result),
            Ecc384Result::Success,
        );
        Ok(verify_r)
    }

    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    fn verify_internal(
        &mut self,
        pub_key: &Ecc384PubKey,
        digest: &Ecc384Scalar,
        signature: &Ecc384Signature,
    ) -> CaliptraResult<(Ecc384Result, Array4x12)> {
        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            crate::FipsTestHook::error_if_hook_set(crate::FipsTestHook::ECC384_VERIFY_FAILURE)?
        }

        // If R or S are not in the range [1, N-1], signature check must fail
        if !Self::scalar_range_check(&signature.r) || !Self::scalar_range_check(&signature.s) {
            return Err(CaliptraError::DRIVER_ECC384_SCALAR_RANGE_CHECK_FAILED);
        }

        let expected_r = signature.r.0;
        let ecc = self.ecc.regs_mut();

        // Wait for hardware ready
        Ecc384::wait(ecc, || ecc.status().read().ready())?;

        // Copy public key to registers
        pub_key.x.write_to_reg(ecc.pubkey_x());
        pub_key.y.write_to_reg(ecc.pubkey_y());

        // Copy digest to registers
        digest.write_to_reg(ecc.msg());

        // Copy signature to registers
        signature.r.write_to_reg(ecc.sign_r());
        signature.s.write_to_reg(ecc.sign_s());

        // Program the command register
        ecc.ctrl().write(|w| w.ctrl(|w| w.verifying()));

        // READY stays low after completion until zeroize, so wait for VALID.
        Ecc384::wait(ecc, || ecc.status().read().valid())?;

        // Capture both outputs before zeroize clears the hardware verdict.
        let verify_pass = ecc.status().read().verify_pass();
        let verify_r = Array4x12::read_from_reg(ecc.verify_r());

        self.zeroize_internal();

        let result = Self::check_verify_result(verify_pass, &verify_r.0, &expected_r)?;
        #[cfg(feature = "cfi")]
        {
            caliptra_cfi_lib::cfi_assert_eq(verify_pass, verify_r.0 == expected_r);
            if verify_pass {
                caliptra_cfi_lib::cfi_assert_eq_12_words(&verify_r.0, &expected_r);
            }
        }
        Ok((result, verify_r))
    }

    fn check_verify_result(
        verify_pass: bool,
        verify_r: &[u32; 12],
        expected_r: &[u32; 12],
    ) -> CaliptraResult<Ecc384Result> {
        let firmware_pass = verify_r == expected_r;
        if verify_pass != firmware_pass {
            return Err(CaliptraError::DRIVER_ECC384_VERIFY_RESULT_MISMATCH);
        }
        if verify_pass {
            Ok(Ecc384Result::Success)
        } else {
            Ok(Ecc384Result::SigVerifyFailed)
        }
    }

    /// Compute a shared secret using ECDH (Elliptic Curve Diffie-Hellman)
    ///
    /// # Arguments
    ///
    /// * `priv_key` - Private key
    /// * `pub_key` - Public key of the other party
    /// * `trng` - TRNG driver instance
    /// * `shared_key_out` - Output destination for the shared key
    ///
    /// # Returns
    ///
    /// * `()` - Success or error
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    pub fn ecdh(
        &mut self,
        priv_key: Ecc384PrivKeyIn,
        pub_key: &Ecc384PubKey,
        trng: &mut Trng,
        shared_key_out: Ecc384PrivKeyOut,
    ) -> CaliptraResult<()> {
        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            crate::FipsTestHook::error_if_hook_set(crate::FipsTestHook::ECC384_ECDH_FAILURE)?
        }

        let ecc = self.ecc.regs_mut();
        let mut shared_key_out = shared_key_out;

        // Wait for hardware ready
        Ecc384::wait(ecc, || ecc.status().read().ready())?;

        // Configure hardware to route keys to user specified hardware blocks
        match &mut shared_key_out {
            Ecc384PrivKeyOut::Array4x12(_arr) => {
                KvAccess::begin_copy_to_arr(ecc.kv_wr_pkey_status(), ecc.kv_wr_pkey_ctrl())?;
            }
            Ecc384PrivKeyOut::Key(key) => {
                KvAccess::begin_copy_to_kv(ecc.kv_wr_pkey_status(), ecc.kv_wr_pkey_ctrl(), *key)?;
            }
        }

        // Copy private key
        match priv_key {
            Ecc384PrivKeyIn::Array4x12(arr) => KvAccess::copy_from_arr(arr, ecc.privkey_in())?,
            Ecc384PrivKeyIn::Key(key) => {
                KvAccess::copy_from_kv(key, ecc.kv_rd_pkey_status(), ecc.kv_rd_pkey_ctrl())
                    .map_err(|err| err.into_read_priv_key_err())?
            }
        }

        // Copy public key to registers
        pub_key.x.write_to_reg(ecc.pubkey_x());
        pub_key.y.write_to_reg(ecc.pubkey_y());

        // Generate an IV.
        let iv = trng.generate()?;
        KvAccess::copy_from_arr(&iv, ecc.iv())?;

        // Program the command register for ECDH
        ecc.ctrl()
            .write(|w| w.dh_sharedkey(true).ctrl(|w| w.none()));

        // Wait for command to complete
        Ecc384::wait(ecc, || ecc.status().read().valid())?;

        // Copy the shared key
        match &mut shared_key_out {
            Ecc384PrivKeyOut::Array4x12(arr) => {
                KvAccess::end_copy_to_arr(ecc.dh_shared_key(), arr)?
            }
            Ecc384PrivKeyOut::Key(key) => {
                KvAccess::end_copy_to_kv(ecc.kv_wr_pkey_status(), *key).map_err(|err| {
                    // The operation completed, so the engine stays busy until zeroized.
                    ecc.ctrl().write(|w| w.zeroize(true));
                    err.into_write_priv_key_err()
                })?;
            }
        }

        self.zeroize_internal();

        Ok(())
    }

    /// Zeroize the hardware registers.
    fn zeroize_internal(&mut self) {
        self.ecc.regs_mut().ctrl().write(|w| w.zeroize(true));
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
        let mut ecc = EccReg::new();
        ecc.regs_mut().ctrl().write(|w| w.zeroize(true));
    }

    /// Zeroize the hardware registers, then wait until the engine and its
    /// key vault read and write interfaces are idle again.
    ///
    /// Return a boolean where a `false` indicates that a fatal hardware error
    /// was raised.
    ///
    /// # Safety
    ///
    /// The caller must be certain that the results of any pending cryptographic
    /// operations will not be used after this function is called.
    ///
    /// This function is safe to call from a trap handler.
    pub unsafe fn zeroize_and_wait() -> bool {
        let soc_ifc = SocIfc::new(SocIfcReg::new());
        if soc_ifc.unmasked_hw_fatal() {
            return false;
        }

        Self::zeroize();

        let ecc = EccReg::new();
        let ecc = ecc.regs();
        wait::until(|| {
            soc_ifc.unmasked_hw_fatal()
                || (ecc.status().read().ready()
                    && ecc.kv_rd_pkey_status().read().ready()
                    && ecc.kv_rd_seed_status().read().ready()
                    && ecc.kv_wr_pkey_status().read().ready())
        });

        !soc_ifc.unmasked_hw_fatal()
    }
}

/// ECC-384 key access error trait
trait Ecc384KeyAccessErr {
    /// Convert to read seed operation error
    fn into_read_seed_err(self) -> CaliptraError;

    /// Convert to read private key operation error
    fn into_read_priv_key_err(self) -> CaliptraError;

    /// Convert to write private key operation error
    fn into_write_priv_key_err(self) -> CaliptraError;
}

impl Ecc384KeyAccessErr for KvAccessErr {
    /// Convert to read seed operation error
    fn into_read_seed_err(self) -> CaliptraError {
        match self {
            KvAccessErr::KeyRead => CaliptraError::DRIVER_ECC384_READ_SEED_KV_READ,
            KvAccessErr::KeyWrite => CaliptraError::DRIVER_ECC384_READ_SEED_KV_WRITE,
            KvAccessErr::Generic => CaliptraError::DRIVER_ECC384_READ_SEED_KV_UNKNOWN,
        }
    }

    /// Convert to read private key operation error
    fn into_read_priv_key_err(self) -> CaliptraError {
        match self {
            KvAccessErr::KeyRead => CaliptraError::DRIVER_ECC384_READ_PRIV_KEY_KV_READ,
            KvAccessErr::KeyWrite => CaliptraError::DRIVER_ECC384_READ_PRIV_KEY_KV_WRITE,
            KvAccessErr::Generic => CaliptraError::DRIVER_ECC384_READ_PRIV_KEY_KV_UNKNOWN,
        }
    }

    /// Convert to write private key operation error
    fn into_write_priv_key_err(self) -> CaliptraError {
        match self {
            KvAccessErr::KeyRead => CaliptraError::DRIVER_ECC384_WRITE_PRIV_KEY_KV_READ,
            KvAccessErr::KeyWrite => CaliptraError::DRIVER_ECC384_WRITE_PRIV_KEY_KV_WRITE,
            KvAccessErr::Generic => CaliptraError::DRIVER_ECC384_WRITE_PRIV_KEY_KV_UNKNOWN,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_result_truth_table() {
        let expected = [0x1234_5678; 12];
        let different = [0x1234_5679; 12];
        for (hardware_pass, actual, result) in [
            (true, expected, Ok(Ecc384Result::Success)),
            (false, different, Ok(Ecc384Result::SigVerifyFailed)),
            (
                false,
                expected,
                Err(CaliptraError::DRIVER_ECC384_VERIFY_RESULT_MISMATCH),
            ),
            (
                true,
                different,
                Err(CaliptraError::DRIVER_ECC384_VERIFY_RESULT_MISMATCH),
            ),
        ] {
            assert_eq!(
                Ecc384::check_verify_result(hardware_pass, &actual, &expected),
                result
            );
        }
    }

    #[test]
    fn test_verify_result_checks_every_word() {
        let expected = [0xa5a5_a5a5; 12];
        for index in 0..expected.len() {
            let mut actual = expected;
            actual[index] ^= 1;
            assert_eq!(
                Ecc384::check_verify_result(true, &actual, &expected),
                Err(CaliptraError::DRIVER_ECC384_VERIFY_RESULT_MISMATCH)
            );
            assert_eq!(
                Ecc384::check_verify_result(false, &actual, &expected),
                Ok(Ecc384Result::SigVerifyFailed)
            );
        }
    }
}
