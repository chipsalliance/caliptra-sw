/*++

Licensed under the Apache-2.0 license.

File Name:

    Mldsa87.rs

Abstract:

    File contains API for MLDSA-87 Cryptography operations

--*/
#![allow(dead_code)]

use crate::{
    array::{LEArray4x1157, LEArray4x1224, LEArray4x16, LEArray4x648, LEArray4x8},
    kv_access::{KvAccess, KvAccessErr},
    wait, CaliptraError, CaliptraResult, KeyReadArgs, PcrDigestLive, Trng,
};
#[cfg(feature = "cfi")]
use caliptra_cfi_derive::cfi_impl_fn;
use caliptra_cfi_derive::Launder;
use caliptra_cfi_lib::{
    cfi_assert_eq, cfi_assert_eq_16_words, cfi_assert_ne_16_words, cfi_launder,
};
use caliptra_registers::abr::{AbrReg, RegisterBlock};
use zerocopy::FromBytes;
use zerocopy::{IntoBytes, Unalign};
use zeroize::Zeroize;

#[must_use]
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Launder)]
pub enum Mldsa87Result {
    Success = 0xAAAAAAAA,
    SigVerifyFailed = 0x55555555,
}

/// MLDSA-87 Public Key
pub type Mldsa87PubKey = LEArray4x648;

/// MLDSA-87 Private Key
pub type Mldsa87PrivKey = LEArray4x1224;

/// MLDSA-87 Signature
pub type Mldsa87Signature = LEArray4x1157;

/// MLDSA-87 Message (64 Bytes)
pub type Mldsa87Msg = LEArray4x16;

/// MLDSA-87 External Mu (64 Bytes)
pub type Mldsa87Mu = LEArray4x16;

/// MLDSA-87 Signature RND
pub type Mldsa87SignRnd = LEArray4x8;

type Mldsa87VerifyRes = LEArray4x16;

pub const MLDSA87_VERIFY_RES_WORD_LEN: usize = 16;
// Control register constants.
const KEYGEN: u32 = 1;
const SIGN: u32 = 2;
const VERIFY: u32 = 3;
const KEYGEN_SIGN: u32 = 4;

/// MLDSA-87 Seed
#[derive(Debug, Copy, Clone)]
pub enum Mldsa87Seed<'a> {
    /// Array
    Array4x8(&'a LEArray4x8),

    /// Key Vault Key
    Key(KeyReadArgs),

    /// Private Key
    PrivKey(&'a Mldsa87PrivKey),
}

/// What type of information is being signed/verified.
enum SigData<'a> {
    /// Raw Sha512 hash
    Msg(&'a Mldsa87Msg),
    /// External Mu (64 Bytes)
    Mu(&'a Mldsa87Mu),
}

impl<'a> From<&'a LEArray4x8> for Mldsa87Seed<'a> {
    /// Converts to this type from the input type.
    fn from(value: &'a LEArray4x8) -> Self {
        Self::Array4x8(value)
    }
}

impl From<KeyReadArgs> for Mldsa87Seed<'_> {
    /// Converts to this type from the input type.
    fn from(value: KeyReadArgs) -> Self {
        Self::Key(value)
    }
}

impl<'a> From<&'a Mldsa87PrivKey> for Mldsa87Seed<'a> {
    /// Converts to this type from the input type.
    fn from(value: &'a Mldsa87PrivKey) -> Self {
        Self::PrivKey(value)
    }
}

/// MLDSA-87  API
pub struct Mldsa87<'a> {
    mldsa87: &'a mut AbrReg,
}

impl<'a> Mldsa87<'a> {
    pub fn new(mldsa87: &'a mut AbrReg) -> Self {
        Self { mldsa87 }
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
            regs.mldsa_ctrl().write(|w| w.zeroize(true));
            return Err(CaliptraError::DRIVER_MLDSA87_HW_ERROR);
        }

        Ok(())
    }

    /// Generate MLDSA-87 Key Pair
    ///
    /// # Arguments
    ///
    /// * `seed` - Either an array of 4x8 bytes or a key vault key to use as seed.
    /// * `trng` - TRNG driver instance.
    /// * `priv_key_out` - Optional output parameter to store the private key.
    ///
    /// # Returns
    ///
    /// * `Mldsa87PubKey` - Generated MLDSA-87 Public Key
    pub fn key_pair(
        &mut self,
        seed: Mldsa87Seed,
        trng: &mut Trng,
        priv_key_out: Option<&mut Mldsa87PrivKey>,
    ) -> CaliptraResult<Mldsa87PubKey> {
        let pubkey = self.key_pair_internal(seed, trng, priv_key_out)?;

        #[cfg(feature = "fips-test-hooks")]
        let pubkey = unsafe {
            crate::FipsTestHook::corrupt_data_if_hook_set(
                crate::FipsTestHook::MLDSA87_PAIRWISE_CONSISTENCY_ERROR,
                &pubkey,
            )
        };

        self.pct(seed, &pubkey, trng)?;
        Ok(pubkey)
    }

    /// Raw key pair generation without PCT.
    #[inline(never)]
    fn key_pair_internal(
        &mut self,
        seed: Mldsa87Seed,
        trng: &mut Trng,
        priv_key_out: Option<&mut Mldsa87PrivKey>,
    ) -> CaliptraResult<Mldsa87PubKey> {
        let mldsa = self.mldsa87.regs_mut();

        // Wait for hardware ready
        Mldsa87::wait(mldsa, || mldsa.mldsa_status().read().ready())?;

        // Copy seed to the hardware
        match seed {
            Mldsa87Seed::Array4x8(arr) => arr.write_to_reg(mldsa.mldsa_seed()),
            Mldsa87Seed::Key(key) => KvAccess::copy_from_kv(
                key,
                mldsa.kv_mldsa_seed_rd_status(),
                mldsa.kv_mldsa_seed_rd_ctrl(),
            )
            .map_err(|err| err.into_read_seed_err())?,
            Mldsa87Seed::PrivKey(_) => Err(CaliptraError::DRIVER_MLDSA87_KEY_GEN_SEED_BAD_USAGE)?,
        }

        // Generate randomness for SCA protection.
        trng.generate16()?.write_to_reg(mldsa.entropy());

        // Program the command register for key generation
        mldsa.mldsa_ctrl().write(|w| w.ctrl(KEYGEN));

        // Wait for hardware ready
        Mldsa87::wait(mldsa, || mldsa.mldsa_status().read().valid())?;

        // Copy pubkey
        let pubkey = Mldsa87PubKey::read_from_reg(mldsa.mldsa_pubkey());

        // Copy private key if requested.
        if let Some(priv_key) = priv_key_out {
            *priv_key = Mldsa87PrivKey::read_from_reg(mldsa.mldsa_privkey_out());
        }

        // Clear the hardware when done
        mldsa.mldsa_ctrl().write(|w| w.zeroize(true));

        Ok(pubkey)
    }

    /// Pairwise consistency test: sign a zero message with the seed and
    /// verify against the public key.
    #[inline(never)]
    fn pct(
        &mut self,
        seed: Mldsa87Seed,
        pubkey: &Mldsa87PubKey,
        trng: &mut Trng,
    ) -> CaliptraResult<()> {
        let pct_msg = Mldsa87Msg::default();
        let pct_sign_rnd = Mldsa87SignRnd::default();

        match self.sign_var(seed, pubkey, pct_msg.as_bytes(), &pct_sign_rnd, trng) {
            Ok(mut sig) => {
                sig.zeroize();
            }
            Err(_) => {
                return Err(CaliptraError::DRIVER_MLDSA87_KEYGEN_PAIRWISE_CONSISTENCY_FAILURE);
            }
        }

        Ok(())
    }

    fn sign_internal(
        &mut self,
        seed: Mldsa87Seed,
        pub_key: &Mldsa87PubKey,
        data: SigData,
        sign_rnd: &Mldsa87SignRnd,
        trng: &mut Trng,
    ) -> CaliptraResult<Mldsa87Signature> {
        let mut gen_keypair = true;
        let external_mu = matches!(data, SigData::Mu(_));
        let mldsa = self.mldsa87.regs_mut();

        // Wait for hardware ready
        Mldsa87::wait(mldsa, || mldsa.mldsa_status().read().ready())?;

        // Copy seed or the private key to the hardware
        match seed {
            Mldsa87Seed::Array4x8(arr) => arr.write_to_reg(mldsa.mldsa_seed()),
            Mldsa87Seed::Key(key) => KvAccess::copy_from_kv(
                key,
                mldsa.kv_mldsa_seed_rd_status(),
                mldsa.kv_mldsa_seed_rd_ctrl(),
            )
            .map_err(|err| err.into_read_seed_err())?,
            Mldsa87Seed::PrivKey(priv_key) => {
                gen_keypair = false;
                priv_key.write_to_reg(mldsa.mldsa_privkey_in())
            }
        }

        // Copy data to corresponding registers
        match data {
            SigData::Msg(msg) => msg.write_to_reg(mldsa.mldsa_msg()),
            SigData::Mu(mu) => mu.write_to_reg(mldsa.mldsa_external_mu()),
        }

        // Sign RND, TODO do we want deterministic?
        sign_rnd.write_to_reg(mldsa.mldsa_sign_rnd());

        // Generate randomness for SCA protection.
        trng.generate16()?.write_to_reg(mldsa.entropy());

        // Program the command register for key generation
        mldsa.mldsa_ctrl().write(|w| {
            w.ctrl(if gen_keypair { KEYGEN_SIGN } else { SIGN })
                .external_mu(external_mu)
        });

        // Wait for hardware ready
        Mldsa87::wait(mldsa, || mldsa.mldsa_status().read().valid())?;

        // Copy signature
        let signature = Mldsa87Signature::read_from_reg(mldsa.mldsa_signature());

        // Clear the hardware.
        mldsa.mldsa_ctrl().write(|w| w.zeroize(true));

        let result = self.verify_internal(pub_key, data, &signature)?;
        if result == Mldsa87Result::Success {
            cfi_assert_eq(cfi_launder(result), Mldsa87Result::Success);
            Ok(signature)
        } else {
            Err(CaliptraError::DRIVER_MLDSA87_SIGN_VALIDATION_FAILED)
        }
    }

    /// Sign the digest with specified private key. To defend against glitching
    /// attacks that could expose the private key, this function also verifies
    /// the generated signature.
    ///
    /// # Arguments
    ///
    /// * `seed` - Key Vault slot containing the seed for deterministic MLDSA Key Pair generation.
    /// * `pub_key` - Public key to verify the signature with.
    /// * `msg` - Message to sign.
    /// * `sign_rnd` - Signature RND input
    /// * `trng` - TRNG driver instance.
    ///
    /// # Returns
    ///
    /// * `Mldsa87Signature` - Generated signature
    pub fn sign(
        &mut self,
        seed: Mldsa87Seed,
        pub_key: &Mldsa87PubKey,
        msg: &Mldsa87Msg,
        sign_rnd: &Mldsa87SignRnd,
        trng: &mut Trng,
    ) -> CaliptraResult<Mldsa87Signature> {
        self.sign_internal(seed, pub_key, SigData::Msg(msg), sign_rnd, trng)
    }

    /// Sign the pre-computed external mu with specified private key. To defend
    /// against glitching attacks that could expose the private key, this
    /// function also verifies the generated signature.
    ///
    /// # Arguments
    ///
    /// * `seed` - Key Vault slot containing the seed for deterministic MLDSA Key Pair generation.
    /// * `pub_key` - Public key to verify the signature with.
    /// * `mu` - External mu to sign.
    /// * `sign_rnd` - Signature RND input
    /// * `trng` - TRNG driver instance.
    ///
    /// # Returns
    ///
    /// * `Mldsa87Signature` - Generated signature
    pub fn sign_external_mu(
        &mut self,
        seed: Mldsa87Seed,
        pub_key: &Mldsa87PubKey,
        mu: &Mldsa87Mu,
        sign_rnd: &Mldsa87SignRnd,
        trng: &mut Trng,
    ) -> CaliptraResult<Mldsa87Signature> {
        self.sign_internal(seed, pub_key, SigData::Mu(mu), sign_rnd, trng)
    }

    fn program_var_msg(
        mldsa: RegisterBlock<caliptra_ureg::RealMmioMut>,
        msg: &[u8],
    ) -> CaliptraResult<()> {
        // Wait for stream ready or valid status.
        Mldsa87::wait(mldsa, || {
            mldsa.mldsa_status().read().msg_stream_ready() || mldsa.mldsa_status().read().valid()
        })?;

        // Check if the operation completed prematurely.
        // This can happen in case of verification where the signature is invalid.
        // In this case, we should not proceed with streaming the message.
        if mldsa.mldsa_status().read().valid() {
            return Ok(());
        }

        // Reset the message strobe register.
        mldsa.mldsa_msg_strobe().write(|s| s.strobe(0xF));

        // Stream the message to the hardware.
        let dwords = msg.chunks_exact(size_of::<u32>());
        let remainder = dwords.remainder();
        for dword in dwords {
            let dw = <Unalign<u32>>::read_from_bytes(dword).unwrap();
            mldsa.mldsa_msg().at(0).write(|_| dw.get());
        }

        let last_strobe = match remainder.len() {
            0 => 0b0000,
            1 => 0b0001,
            2 => 0b0011,
            3 => 0b0111,
            _ => 0b0000, // should never happen
        };
        mldsa.mldsa_msg_strobe().write(|s| s.strobe(last_strobe));

        // Write last dword; 0 for no remainder.
        let mut last_word = 0_u32;
        last_word.as_mut_bytes()[..remainder.len()].copy_from_slice(remainder);
        mldsa.mldsa_msg().at(0).write(|_| last_word);

        // Wait for status to be valid
        Mldsa87::wait(mldsa, || mldsa.mldsa_status().read().valid())?;

        Ok(())
    }

    pub fn sign_var(
        &mut self,
        seed: Mldsa87Seed,
        pub_key: &Mldsa87PubKey,
        msg: &[u8],
        sign_rnd: &Mldsa87SignRnd,
        trng: &mut Trng,
    ) -> CaliptraResult<Mldsa87Signature> {
        let mut gen_keypair = true;
        let mldsa = self.mldsa87.regs_mut();

        // Wait for hardware ready
        Mldsa87::wait(mldsa, || mldsa.mldsa_status().read().ready())?;

        // Sign RND.
        sign_rnd.write_to_reg(mldsa.mldsa_sign_rnd());

        // Generate randomness for SCA protection.
        trng.generate16()?.write_to_reg(mldsa.entropy());

        // Copy seed or the private key to the hardware
        match seed {
            Mldsa87Seed::Array4x8(arr) => arr.write_to_reg(mldsa.mldsa_seed()),
            Mldsa87Seed::Key(key) => KvAccess::copy_from_kv(
                key,
                mldsa.kv_mldsa_seed_rd_status(),
                mldsa.kv_mldsa_seed_rd_ctrl(),
            )
            .map_err(|err| err.into_read_seed_err())?,
            Mldsa87Seed::PrivKey(priv_key) => {
                gen_keypair = false;
                priv_key.write_to_reg(mldsa.mldsa_privkey_in())
            }
        }

        // Program the command register for key generation
        mldsa.mldsa_ctrl().write(|w| {
            w.ctrl(if gen_keypair { KEYGEN_SIGN } else { SIGN })
                .stream_msg(true)
        });

        // Program the message to the hardware
        Mldsa87::program_var_msg(mldsa, msg)?;

        // Copy signature
        let signature = Mldsa87Signature::read_from_reg(mldsa.mldsa_signature());

        // Clear the hardware.
        mldsa.mldsa_ctrl().write(|w| w.zeroize(true));

        let result = self.verify_var(pub_key, msg, &signature)?;
        if result == Mldsa87Result::Success {
            cfi_assert_eq(cfi_launder(result), Mldsa87Result::Success);
            Ok(signature)
        } else {
            Err(CaliptraError::DRIVER_MLDSA87_SIGN_VALIDATION_FAILED)
        }
    }

    /// Sign a variable-length message with the specified private key, skipping the
    /// post-sign verification step. Intended for ACVP testing only, where the public
    /// key is not available and the anti-glitch check cannot be performed.
    #[cfg(feature = "cavp-test-harness")]
    pub fn sign_var_no_verify(
        &mut self,
        seed: Mldsa87Seed,
        msg: &[u8],
        sign_rnd: &Mldsa87SignRnd,
        trng: &mut Trng,
    ) -> CaliptraResult<Mldsa87Signature> {
        let mut gen_keypair = true;
        let mldsa = self.mldsa87.regs_mut();

        // Wait for hardware ready
        Mldsa87::wait(mldsa, || mldsa.mldsa_status().read().ready())?;

        // Sign RND.
        sign_rnd.write_to_reg(mldsa.mldsa_sign_rnd());

        // Generate randomness for SCA protection.
        trng.generate16()?.write_to_reg(mldsa.entropy());

        // Copy seed or the private key to the hardware
        match seed {
            Mldsa87Seed::Array4x8(arr) => arr.write_to_reg(mldsa.mldsa_seed()),
            Mldsa87Seed::Key(key) => KvAccess::copy_from_kv(
                key,
                mldsa.kv_mldsa_seed_rd_status(),
                mldsa.kv_mldsa_seed_rd_ctrl(),
            )
            .map_err(|err| err.into_read_seed_err())?,
            Mldsa87Seed::PrivKey(priv_key) => {
                gen_keypair = false;
                priv_key.write_to_reg(mldsa.mldsa_privkey_in())
            }
        }

        // Program the command register
        mldsa.mldsa_ctrl().write(|w| {
            w.ctrl(if gen_keypair { KEYGEN_SIGN } else { SIGN })
                .stream_msg(true)
        });

        // Program the message to the hardware
        Mldsa87::program_var_msg(mldsa, msg)?;

        // Copy signature
        let signature = Mldsa87Signature::read_from_reg(mldsa.mldsa_signature());

        // Clear the hardware.
        mldsa.mldsa_ctrl().write(|w| w.zeroize(true));

        Ok(signature)
    }

    /// Common setup for verification functions
    /// Returns the truncated signature for later comparison
    fn verify_common_setup(
        &mut self,
        pub_key: &Mldsa87PubKey,
        signature: &Mldsa87Signature,
    ) -> CaliptraResult<[u32; MLDSA87_VERIFY_RES_WORD_LEN]> {
        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            crate::FipsTestHook::error_if_hook_set(crate::FipsTestHook::MLDSA_VERIFY_FAILURE)?
        }

        let truncated_signature = &signature.0[..MLDSA87_VERIFY_RES_WORD_LEN];
        let empty_verify_res = [0; MLDSA87_VERIFY_RES_WORD_LEN];
        if truncated_signature == empty_verify_res {
            Err(CaliptraError::DRIVER_MLDSA87_UNSUPPORTED_SIGNATURE)?;
        }
        cfi_assert_ne_16_words(truncated_signature.try_into().unwrap(), &empty_verify_res);

        let mldsa = self.mldsa87.regs_mut();

        // Wait for hardware ready
        Mldsa87::wait(mldsa, || mldsa.mldsa_status().read().ready())?;

        // Copy pubkey
        pub_key.write_to_reg(mldsa.mldsa_pubkey());

        // Copy signature
        signature.write_to_reg(mldsa.mldsa_signature());

        Ok(truncated_signature.try_into().unwrap())
    }

    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    fn verify_internal(
        &mut self,
        pub_key: &Mldsa87PubKey,
        data: SigData,
        signature: &Mldsa87Signature,
    ) -> CaliptraResult<Mldsa87Result> {
        let truncated_signature = self.verify_common_setup(pub_key, signature)?;
        let external_mu = matches!(data, SigData::Mu(_));
        let mldsa = self.mldsa87.regs_mut();

        // Copy data to corresponding registers
        match data {
            SigData::Msg(msg) => msg.write_to_reg(mldsa.mldsa_msg()),
            SigData::Mu(mu) => mu.write_to_reg(mldsa.mldsa_external_mu()),
        }

        // Program the command register for signature verification and optionally external mu.
        mldsa
            .mldsa_ctrl()
            .write(|w| w.ctrl(VERIFY).external_mu(external_mu));

        Self::finish_verify(mldsa, &truncated_signature)
    }

    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    pub fn verify(
        &mut self,
        pub_key: &Mldsa87PubKey,
        msg: &Mldsa87Msg,
        signature: &Mldsa87Signature,
    ) -> CaliptraResult<Mldsa87Result> {
        self.verify_internal(pub_key, SigData::Msg(msg), signature)
    }

    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    pub fn verify_external_mu(
        &mut self,
        pub_key: &Mldsa87PubKey,
        mu: &Mldsa87Mu,
        signature: &Mldsa87Signature,
    ) -> CaliptraResult<Mldsa87Result> {
        self.verify_internal(pub_key, SigData::Mu(mu), signature)
    }

    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    pub fn verify_var(
        &mut self,
        pub_key: &Mldsa87PubKey,
        msg: &[u8],
        signature: &Mldsa87Signature,
    ) -> CaliptraResult<Mldsa87Result> {
        let truncated_signature = self.verify_common_setup(pub_key, signature)?;
        let mldsa = self.mldsa87.regs_mut();

        // Program the command register for signature verification with streaming
        mldsa
            .mldsa_ctrl()
            .write(|w| w.ctrl(VERIFY).stream_msg(true));

        // Program the message to the hardware
        Mldsa87::program_var_msg(mldsa, msg)?;

        Self::finish_verify(mldsa, &truncated_signature)
    }

    fn finish_verify(
        mldsa: RegisterBlock<caliptra_ureg::RealMmioMut>,
        expected_c: &[u32; MLDSA87_VERIFY_RES_WORD_LEN],
    ) -> CaliptraResult<Mldsa87Result> {
        Mldsa87::wait(mldsa, || mldsa.mldsa_status().read().valid())?;
        // Capture both outputs before zeroize clears the hardware verdict.
        let verify_pass = mldsa.mldsa_status().read().verify_pass();
        let verify_res = LEArray4x16::read_from_reg(mldsa.mldsa_verify_res());
        mldsa.mldsa_ctrl().write(|w| w.zeroize(true));

        let result = Self::check_verify_result(verify_pass, &verify_res.0, expected_c)?;
        cfi_assert_eq(verify_pass, verify_res.0 == *expected_c);
        if verify_pass {
            cfi_assert_eq_16_words(&verify_res.0, expected_c);
        }
        Ok(result)
    }

    fn check_verify_result(
        verify_pass: bool,
        verify_res: &[u32; MLDSA87_VERIFY_RES_WORD_LEN],
        expected_c: &[u32; MLDSA87_VERIFY_RES_WORD_LEN],
    ) -> CaliptraResult<Mldsa87Result> {
        let firmware_pass = verify_res == expected_c;
        if verify_pass != firmware_pass {
            return Err(CaliptraError::DRIVER_MLDSA87_VERIFY_RESULT_MISMATCH);
        }
        if verify_pass {
            Ok(Mldsa87Result::Success)
        } else {
            Ok(Mldsa87Result::SigVerifyFailed)
        }
    }

    /// Sign the PCR digest with PCR signing private key (seed) in keyvault slot 8 (KV8).
    /// KV8 contains the dedicated PCR signing MLDSA keypair seed.
    /// KEYGEN_SIGN regenerates the public key from this seed, so it remains readable after
    /// the operation completes and must be copied before the hardware is zeroized.
    ///
    /// # Arguments
    ///
    /// * `pcr_digest` - Witness proving a PCR digest is currently live in SHA512 hardware
    /// * `trng` - TRNG driver instance
    /// * `signature_out` - Buffer for the generated signature
    /// * `pub_key_out` - Buffer for the regenerated public key
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    pub fn pcr_sign_flow(
        &mut self,
        pcr_digest: PcrDigestLive<'_>,
        trng: &mut Trng,
        signature_out: &mut Mldsa87Signature,
        pub_key_out: &mut Mldsa87PubKey,
    ) -> CaliptraResult<()> {
        let _ = pcr_digest;
        let mldsa = self.mldsa87.regs_mut();

        // Wait for hardware ready
        Mldsa87::wait(mldsa, || mldsa.mldsa_status().read().ready())?;

        // Generate randomness for SCA protection.
        trng.generate16()?.write_to_reg(mldsa.entropy());

        mldsa
            .mldsa_ctrl()
            .write(|w| w.pcr_sign(true).ctrl(KEYGEN_SIGN));

        // Wait for command to complete
        Mldsa87::wait(mldsa, || mldsa.mldsa_status().read().valid())?;

        // Read directly into caller buffers, without large intermediate arrays or return values.
        for (i, word) in signature_out.0.iter_mut().enumerate() {
            *word = mldsa.mldsa_signature().at(i).read();
        }
        for (i, word) in pub_key_out.0.iter_mut().enumerate() {
            *word = mldsa.mldsa_pubkey().at(i).read();
        }

        // Clear the hardware.
        mldsa.mldsa_ctrl().write(|w| w.zeroize(true));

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
        Self::zeroize_no_wait();

        let mut mldsa_reg = AbrReg::new();
        let mldsa = mldsa_reg.regs_mut();

        // Wait for hardware ready. Ignore errors
        let _ = Mldsa87::wait(mldsa, || mldsa.mldsa_status().read().ready());
    }

    /// Zeroize the hardware registers without waiting for readiness.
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
        let mut mldsa_reg = AbrReg::new();
        let mldsa = mldsa_reg.regs_mut();
        mldsa.mldsa_ctrl().write(|f| f.zeroize(true));
    }
}

/// Mldsa87 key access error trait
trait MlDsaKeyAccessErr {
    /// Convert to read seed operation error
    fn into_read_seed_err(self) -> CaliptraError;
}

impl MlDsaKeyAccessErr for KvAccessErr {
    /// Convert to read seed operation error
    fn into_read_seed_err(self) -> CaliptraError {
        match self {
            KvAccessErr::KeyRead => CaliptraError::DRIVER_MLDSA87_READ_SEED_KV_READ,
            KvAccessErr::KeyWrite => CaliptraError::DRIVER_MLDSA87_READ_SEED_KV_WRITE,
            KvAccessErr::Generic => CaliptraError::DRIVER_MLDSA87_READ_SEED_KV_UNKNOWN,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_result_truth_table() {
        let expected = [0x1234_5678; MLDSA87_VERIFY_RES_WORD_LEN];
        let different = [0x1234_5679; MLDSA87_VERIFY_RES_WORD_LEN];
        for (hardware_pass, actual, result) in [
            (true, expected, Ok(Mldsa87Result::Success)),
            (false, different, Ok(Mldsa87Result::SigVerifyFailed)),
            (
                false,
                expected,
                Err(CaliptraError::DRIVER_MLDSA87_VERIFY_RESULT_MISMATCH),
            ),
            (
                true,
                different,
                Err(CaliptraError::DRIVER_MLDSA87_VERIFY_RESULT_MISMATCH),
            ),
        ] {
            assert_eq!(
                Mldsa87::check_verify_result(hardware_pass, &actual, &expected),
                result
            );
        }
    }

    #[test]
    fn test_verify_result_checks_every_word() {
        let expected = [0xa5a5_a5a5; MLDSA87_VERIFY_RES_WORD_LEN];
        for index in 0..expected.len() {
            let mut actual = expected;
            actual[index] ^= 1;
            assert_eq!(
                Mldsa87::check_verify_result(true, &actual, &expected),
                Err(CaliptraError::DRIVER_MLDSA87_VERIFY_RESULT_MISMATCH)
            );
            assert_eq!(
                Mldsa87::check_verify_result(false, &actual, &expected),
                Ok(Mldsa87Result::SigVerifyFailed)
            );
        }
    }
}
