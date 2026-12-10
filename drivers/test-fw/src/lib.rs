// Licensed under the Apache-2.0 license

#![no_std]

use caliptra_drivers::{
    Abr, Aes, Array4x16, Csrng, CsrngSeed, DeobfuscationEngine, Dma, DmaEncryptionEngine, Ecc384,
    Ecc384PubKey, EntropyRegs, Hmac, HmacData, HmacKey, HmacMode, KeyId, KeyReadArgs, KeyUsage,
    KeyVault, KeyWriteArgs, PersistentDataAccessor, Sha3, SocIfc, Trng,
};
use caliptra_error::CaliptraError;
use caliptra_kat::CaliptraResult;
use caliptra_registers::{
    abr::AbrReg, aes::AesReg, aes_clp::AesClpReg, csrng::CsrngReg, doe::DoeReg, ecc::EccReg,
    entropy_src::EntropySrcReg, hmac::HmacReg, kmac::Kmac as KmacReg, kv::KvReg,
    soc_ifc::SocIfcReg, soc_ifc_trng::SocIfcTrngReg,
};

/// Code shared between the caliptra-drivers integration_test.rs (running on the
/// host) and the test binaries (running inside the hw-model).
use core::fmt::Debug;

use itertools::Itertools;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

pub const DOE_TEST_IV: [u32; 4] = [0xc6b407a2, 0xd119a37d, 0xb7a5bdeb, 0x26214aed];

pub const DOE_TEST_HMAC_KEY: [u32; 12] = [
    0x15f4a700, 0xd79bd4e1, 0x0f92b714, 0x3a38d570, 0x7cf2ebb4, 0xab47cc6e, 0xa4827e80, 0x32e6d3b4,
    0xc6879874, 0x0aa49a0f, 0x4e740e9c, 0x2c9f9aad,
];

/// Constant for OCP LOCK tests.
pub const ENCRYPTED_MEK: [u8; 64] = [
    0xa5, 0x30, 0x8a, 0x37, 0xfa, 0x5d, 0xdd, 0x82, 0xee, 0x36, 0xf1, 0x7f, 0x0a, 0x96, 0x0a, 0xc2,
    0xbc, 0xe6, 0xde, 0x51, 0xdc, 0xca, 0xa8, 0x69, 0x8e, 0x6b, 0x9b, 0x36, 0xf3, 0xe5, 0x75, 0xfd,
    0x55, 0x87, 0x81, 0x23, 0x49, 0x15, 0x4a, 0x12, 0x82, 0xd9, 0x03, 0x01, 0xe6, 0x34, 0xdb, 0xc1,
    0x26, 0x5e, 0x85, 0x81, 0x5e, 0x38, 0xc6, 0x90, 0xf9, 0x08, 0xe2, 0x2a, 0x18, 0x37, 0x6e, 0x6f,
];

/// Constant for OCP LOCK tests.
pub const PLAINTEXT_MEK: [u8; 64] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
];

pub const OCP_LOCK_WARM_RESET_MAGIC_BOOT_STATUS: u32 = 0xFEEB;

#[derive(IntoBytes, KnownLayout, Immutable, Clone, Copy, Default, Eq, PartialEq, FromBytes)]
#[repr(C)]
pub struct DoeTestResults {
    /// HMAC result of the UDS as key, and b"Hello world!" as data.
    pub hmac_uds_as_key_out_pub: Ecc384PubKey,

    /// HMAC result of HMAC_KEY as key, and UDS as data.
    pub hmac_uds_as_data_out_pub: Ecc384PubKey,

    /// HMAC result of HMAC_KEY as key, and field entropy (excluding padding) as
    /// data.
    pub hmac_field_entropy_as_data_out_pub: Ecc384PubKey,
}
impl Debug for DoeTestResults {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DoeTestResults")
            .field("hmac_uds_as_key_out_pub", &self.hmac_uds_as_key_out_pub)
            .field("hmac_uds_as_data_out_pub", &self.hmac_uds_as_data_out_pub)
            .field(
                "hmac_field_entropy_as_data_out_pub",
                &self.hmac_field_entropy_as_data_out_pub,
            )
            .finish()
    }
}

pub struct TestRegisters {
    pub soc: SocIfc,
    pub hmac: Hmac,
    pub aes: Aes,
    pub trng: Trng,
    pub dma: Dma,
    pub doe: DeobfuscationEngine,
    pub kv: KeyVault,
    pub abr: Abr,
    pub sha3: Sha3,
    pub ecc: Ecc384,
}

impl Default for TestRegisters {
    fn default() -> Self {
        let soc_ifc = unsafe { SocIfcReg::new() };
        let soc = SocIfc::new(soc_ifc);
        let hmac = unsafe { Hmac::new(HmacReg::new()) };
        let aes = unsafe { Aes::new(AesReg::new(), AesClpReg::new()).unwrap() };
        let trng = unsafe {
            Trng::new(
                CsrngReg::new(),
                EntropyRegs::new(),
                SocIfcTrngReg::new(),
                &SocIfcReg::new(),
                PersistentDataAccessor::new(),
            )
            .unwrap()
        };
        let dma = Dma::default();
        let doe = unsafe { DeobfuscationEngine::new(DoeReg::new()) };
        let kv = unsafe { KeyVault::new(KvReg::new()) };
        let abr = unsafe { Abr::new(AbrReg::new()) };
        let sha3 = unsafe { Sha3::new(KmacReg::new()) };
        let ecc = unsafe { Ecc384::new(EccReg::new()) };

        Self {
            soc,
            hmac,
            aes,
            trng,
            dma,
            doe,
            kv,
            abr,
            sha3,
            ecc,
        }
    }
}

// OCP LOCK helpers

/// Checks KV rules enforced by OCP LOCK hardware.
pub fn hmac_kv_sequence_check<T: Iterator<Item = u8> + Clone>(
    input_key_ids: T,
    output_key_ids: T,
    populate_kv: bool,
    check_result: impl Fn(CaliptraResult<()>),
) {
    let mut test_regs = TestRegisters::default();

    for (input_kv, output_kv) in input_key_ids.cartesian_product(output_key_ids) {
        let input = KeyId::try_from(input_kv).unwrap();
        let output = KeyId::try_from(output_kv).unwrap();
        let kv_filter_set = [KeyId::KeyId16, KeyId::KeyId23];

        // Only populate the KV in the first test.
        if populate_kv {
            populate_slot(
                &mut test_regs.hmac,
                &mut test_regs.trng,
                input,
                KeyUsage::default().set_hmac_key_en(),
            )
            .unwrap();
        }

        // Skip overwriting MDK and MEK. They have special rules exercised elsewhere.
        if kv_filter_set.contains(&input) || kv_filter_set.contains(&output) {
            continue;
        }

        check_result(hmac_helper(
            input,
            output,
            &mut test_regs.hmac,
            &mut test_regs.trng,
        ));
    }
}

/// Populates a KV slot with a known constant.
pub fn populate_slot(
    hmac: &mut Hmac,
    trng: &mut Trng,
    slot: KeyId,
    usage: KeyUsage,
) -> CaliptraResult<()> {
    hmac.hmac(
        HmacKey::Array4x16(&Array4x16::default()),
        HmacData::from(&[0]),
        trng,
        KeyWriteArgs::new(slot, usage).into(),
        HmacMode::Hmac512,
    )
}

/// Performs a HMAC from a KV to another KV.
pub fn hmac_helper(
    input: KeyId,
    output: KeyId,
    hmac: &mut Hmac,
    trng: &mut Trng,
) -> CaliptraResult<()> {
    hmac.hmac(
        HmacKey::Key(KeyReadArgs::new(input)),
        HmacData::from(&[0]),
        trng,
        KeyWriteArgs::new(
            output,
            KeyUsage::default().set_aes_key_en().set_hmac_key_en(),
        )
        .into(),
        HmacMode::Hmac512,
    )
}

/// Verifies the OCP LOCK KV release flow
pub fn kv_release(test_regs: &mut TestRegisters) {
    let kv_release_size = test_regs.soc.ocp_lock_get_key_size();
    let kv_release_addr = test_regs.soc.ocp_lock_get_key_release_addr();

    // We expect the MCU TEST ROM to set the OCP LOCK key release size to 0x40.
    assert_eq!(0x40, kv_release_size);

    let dma_encryption_engine = DmaEncryptionEngine::new(kv_release_addr.into(), &test_regs.dma);
    let _ = dma_encryption_engine
        .release_mek_from_key_vault(kv_release_size, || test_regs.kv.erase_key(KeyId::KeyId23));
}

/// Initializes CSRNG, verifies `ALERT_THRESHOLD` and its 16-bit complement
/// were programmed without raising `ES_THRESH_CFG_ALERT`, and exercises a
/// continuous-mode reseed.
pub fn verify_csrng_alert_threshold_and_reseed(expect_repcnt_fail: bool) {
    const DEFAULT_ALERT_THRESHOLD: u32 = 2;

    let csrng_reg = unsafe { CsrngReg::new() };
    let entropy_regs = unsafe { EntropyRegs::new() };
    let soc_ifc_reg = unsafe { SocIfcReg::new() };
    let persistent_data = unsafe { PersistentDataAccessor::new() };

    let mut csrng = Csrng::new(csrng_reg, entropy_regs, &soc_ifc_reg, persistent_data)
        .expect("CSRNG should pass startup health testing");

    let cfg_alert = soc_ifc_reg
        .regs()
        .cptra_i_trng_entropy_config_1()
        .read()
        .alert_threshold();
    let expected = if cfg_alert == 0 {
        DEFAULT_ALERT_THRESHOLD
    } else {
        cfg_alert
    };
    let es0 = unsafe { EntropySrcReg::new() };
    let programmed = es0.regs().alert_threshold().read();
    assert_eq!(programmed.alert_threshold(), expected);
    assert_eq!(programmed.alert_threshold_inv(), !expected & 0xffff);
    assert!(!es0.regs().recov_alert_sts().read().es_thresh_cfg_alert());

    let result = csrng.reseed(CsrngSeed::EntropySrc);
    if expect_repcnt_fail {
        assert_eq!(
            result,
            Err(CaliptraError::DRIVER_CSRNG_REPCNT_HEALTH_CHECK_FAILED)
        );
    } else {
        result.expect("reseed should succeed below alert threshold");
    }
}
