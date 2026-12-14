// Licensed under the Apache-2.0 license
#![allow(unused_imports)]
#![allow(dead_code)]
#![allow(unexpected_cfgs)]
use caliptra_api::mailbox::AlgorithmType;
use caliptra_api::soc_mgr::SocManager;
use caliptra_api_types::{DeviceLifecycle, Fuses};
use caliptra_auth_man_gen::default_test_manifest::DEFAULT_MCU_FW;
use caliptra_builder::firmware::{APP_WITH_UART, APP_WITH_UART_FPGA, FMC_WITH_UART};
use caliptra_builder::{firmware, ImageOptions};
use caliptra_common::dice::{FuseOwnerInfo, FuseVendorInfo, FUSE_INFO_VENDOR_INFO_VERSION};
use caliptra_common::mailbox_api::{
    GetFmcAliasEcc384CertReq, GetFmcAliasEccCsrReq, GetFmcAliasMlDsa87CertReq,
    GetFmcAliasMldsaCsrReq, GetLdevEcc384CertReq, GetLdevMldsa87CertReq, GetRtAliasEcc384CertReq,
    GetRtAliasMlDsa87CertReq,
};
use caliptra_common::x509::FwSvnInfo;
use caliptra_common::RomBootStatus;
use caliptra_drivers::{CaliptraError, InitDevIdCsrEnvelope};
use caliptra_hw_model::{BootParams, HwModel, InitParams, SecurityState};
use caliptra_hw_model_types::{RandomEtrngResponses, RandomNibbles};
use caliptra_image_types::FwVerificationPqcKeyType;
use caliptra_test::derive::{PcrRtCurrentInput, RtAliasKey};
use caliptra_test::{
    bytes_to_be_words_48, default_soc_manifest_bytes,
    derive::{DoeInput, DoeOutput, FmcAliasKey, IDevId, LDevId, Pcr0, Pcr0Input},
    swap_word_bytes, test_upload_firmware,
    x509::{get_cert_extension, DiceFwid, DiceTcbInfo},
};
use caliptra_test::{derive, redact_cert, redact_csr, run_test, RedactOpts, UnwrapSingle};
use openssl::nid::Nid;
use openssl::sha::{sha384, Sha384};
use rand::rngs::StdRng;
use rand::SeedableRng;
use regex::Regex;
use std::mem;
use zerocopy::{IntoBytes, TryFromBytes};

pub const PQC_KEY_TYPE: [FwVerificationPqcKeyType; 2] = [
    FwVerificationPqcKeyType::LMS,
    FwVerificationPqcKeyType::MLDSA,
];

// Support testing against older versions of ROM in CI
// More constants may need to be added here as the ROMs further diverge
struct RomTestParams<'a> {
    #[allow(dead_code)]
    testdata_path: &'a str,
    fmc_alias_cert_redacted_txt: &'a str,
    fmc_alias_cert_redacted_der: &'a [u8],
    tcb_info_vendor: Option<&'a str>,
    tcb_device_info_model: Option<&'a str>,
    tcb_fmc_info_model: Option<&'a str>,
}
const ROM_LATEST_TEST_PARAMS: RomTestParams = RomTestParams {
    testdata_path: "tests/caliptra_integration_tests/smoke_testdata/rom-latest",
    fmc_alias_cert_redacted_txt: include_str!(
        "smoke_testdata/rom-latest/fmc_alias_cert_redacted.txt"
    ),
    fmc_alias_cert_redacted_der: include_bytes!(
        "smoke_testdata/rom-latest/fmc_alias_cert_redacted.der"
    ),
    tcb_info_vendor: None,
    tcb_device_info_model: None,
    tcb_fmc_info_model: None,
};

fn get_rom_test_params() -> RomTestParams<'static> {
    ROM_LATEST_TEST_PARAMS
}

#[track_caller]
fn assert_output_contains(haystack: &str, needle: &str) {
    assert!(
        haystack.contains(needle),
        "Expected substring in output not found: {needle}"
    );
}

#[track_caller]
fn assert_output_contains_regex(haystack: &str, needle: &str) {
    let re = Regex::new(needle).unwrap();
    assert! {
    re.is_match(haystack),
    "Expected substring in output not found: {needle}"
    }
}

#[test]
fn retrieve_csr_test() {
    const GENERATE_IDEVID_CSR: u32 = 1;
    let rom = caliptra_builder::rom_for_fw_integration_tests_fpga(cfg!(feature = "fpga_subsystem"))
        .unwrap();
    let mut hw = caliptra_hw_model::new(
        InitParams {
            rom: &rom,
            security_state: *SecurityState::default()
                .set_debug_locked(true)
                .set_device_lifecycle(DeviceLifecycle::Manufacturing),
            ..Default::default()
        },
        BootParams {
            initial_dbg_manuf_service_reg: GENERATE_IDEVID_CSR,
            ..Default::default()
        },
    )
    .unwrap();

    let mut txn = hw.wait_for_mailbox_receive().unwrap();
    let (csr_envelop, _) =
        InitDevIdCsrEnvelope::try_read_from_prefix(&mem::take(&mut txn.req.data)).unwrap();
    txn.respond_success();

    let ecc_csr_der = &csr_envelop.ecc_csr.csr[..csr_envelop.ecc_csr.csr_len as usize];
    let ecc_csr = openssl::x509::X509Req::from_der(ecc_csr_der).unwrap();
    let ecc_csr_txt = String::from_utf8(ecc_csr.to_text().unwrap()).unwrap();

    let mldsa_csr_der = &csr_envelop.mldsa_csr.csr[..csr_envelop.mldsa_csr.csr_len as usize];
    let mldsa_csr = openssl::x509::X509Req::from_der(mldsa_csr_der).unwrap();
    let mldsa_csr_txt = String::from_utf8(mldsa_csr.to_text().unwrap()).unwrap();

    // To update the CSR testdata:
    // std::fs::write(
    //     "tests/caliptra_integration_tests/smoke_testdata/idevid_csr_ecc.txt",
    //     &ecc_csr_txt,
    // )
    // .unwrap();
    // std::fs::write(
    //     "tests/caliptra_integration_tests/smoke_testdata/idevid_csr_ecc.der",
    //     &ecc_csr_der,
    // )
    // .unwrap();
    // std::fs::write(
    //     "tests/caliptra_integration_tests/smoke_testdata/idevid_csr_mldsa.txt",
    //     &mldsa_csr_txt,
    // )
    // .unwrap();
    // std::fs::write(
    //     "tests/caliptra_integration_tests/smoke_testdata/idevid_csr_mldsa.der",
    //     &mldsa_csr_der,
    // )
    // .unwrap();

    println!("ecc csr: {}", ecc_csr_txt);
    println!("mldsa csr: {}", mldsa_csr_txt);

    assert_eq!(
        ecc_csr_txt.as_str(),
        include_str!("smoke_testdata/idevid_csr_ecc.txt")
    );
    assert_eq!(
        mldsa_csr_txt.as_str(),
        include_str!("smoke_testdata/idevid_csr_mldsa.txt")
    );
    assert_eq!(
        ecc_csr_der,
        include_bytes!("smoke_testdata/idevid_csr_ecc.der")
    );
    assert_eq!(
        mldsa_csr_der,
        include_bytes!("smoke_testdata/idevid_csr_mldsa.der")
    );

    assert!(
        ecc_csr.verify(&ecc_csr.public_key().unwrap()).unwrap(),
        "ECC CSR's self signature failed to validate"
    );
    assert!(
        mldsa_csr.verify(&mldsa_csr.public_key().unwrap()).unwrap(),
        "ECC CSR's self signature failed to validate"
    );
}

fn get_idevid_pubkey_ecc() -> openssl::pkey::PKey<openssl::pkey::Public> {
    let csr = openssl::x509::X509Req::from_der(include_bytes!("smoke_testdata/idevid_csr_ecc.der"))
        .unwrap();
    csr.public_key().unwrap()
}

fn get_ldevid_pubkey_ecc() -> openssl::pkey::PKey<openssl::pkey::Public> {
    let cert = openssl::x509::X509::from_der(include_bytes!("smoke_testdata/ldevid_cert_ecc.der"))
        .unwrap();
    cert.public_key().unwrap()
}

fn get_idevid_pubkey_mldsa() -> openssl::pkey::PKey<openssl::pkey::Public> {
    let csr =
        openssl::x509::X509Req::from_der(include_bytes!("smoke_testdata/idevid_csr_mldsa.der"))
            .unwrap();
    csr.public_key().unwrap()
}

fn get_ldevid_pubkey_mldsa() -> openssl::pkey::PKey<openssl::pkey::Public> {
    let cert =
        openssl::x509::X509::from_der(include_bytes!("smoke_testdata/ldevid_cert_mldsa.der"))
            .unwrap();
    cert.public_key().unwrap()
}

fn first_set_msbit(num_le: &[u32; 4]) -> u32 {
    let fuse: u128 = u128::from_le_bytes(num_le.as_bytes().try_into().unwrap());
    128 - fuse.leading_zeros()
}

#[test]
fn test_golden_idevid_pubkey_matches_generated() {
    let idevid_pubkey_ecc = get_idevid_pubkey_ecc();
    let idevid_pubkey_mldsa = get_idevid_pubkey_mldsa();

    let doe_out = DoeOutput::generate(&DoeInput::default());
    let generated_idevid = IDevId::derive(&doe_out);
    assert_eq!(
        generated_idevid.cdi,
        [
            1595302429, 2693222204, 2700750034, 2341068947, 1086336218, 1015077934, 3439704633,
            2756110496, 670106478, 1965056064, 3175014961, 1018544412, 1086626027, 1869434586,
            2638089882, 3209973098
        ]
    );
    assert!(generated_idevid
        .derive_ecc_public_key()
        .public_eq(&idevid_pubkey_ecc));
    assert!(generated_idevid
        .derive_mldsa_public_key()
        .public_eq(&idevid_pubkey_mldsa));
}

#[test]
fn test_golden_ldevid_pubkey_matches_generated() {
    let ldevid_pubkey_ecc = get_ldevid_pubkey_ecc();
    let ldevid_pubkey_mldsa = get_ldevid_pubkey_mldsa();

    let doe_out = DoeOutput::generate(&DoeInput::default());
    let generated_ldevid = LDevId::derive(&doe_out);
    assert_eq!(
        generated_ldevid.cdi,
        [
            2646856615, 2999180291, 4071428836, 3246385254, 3302857457, 919578714, 2458268004,
            291060689, 3979116117, 4017638804, 3557014009, 2639554114, 2914235687, 3521247795,
            1993163061, 3092908117
        ]
    );
    assert!(generated_ldevid
        .derive_ecc_public_key()
        .public_eq(&ldevid_pubkey_ecc));
    assert!(generated_ldevid
        .derive_mldsa_public_key()
        .public_eq(&ldevid_pubkey_mldsa));
}

#[test]
#[cfg(feature = "slow_tests")]
fn smoke_test() {
    const ALGORITHM_TYPES: [AlgorithmType; 2] = [AlgorithmType::Ecc384, AlgorithmType::Mldsa87];

    for pqc_key_type in PQC_KEY_TYPE.iter() {
        for algorithm_type in ALGORITHM_TYPES.iter() {
            let security_state = *SecurityState::default()
                .set_debug_locked(true)
                .set_device_lifecycle(DeviceLifecycle::Production);
            let idevid_pubkey = match algorithm_type {
                AlgorithmType::Ecc384 => get_idevid_pubkey_ecc(),
                AlgorithmType::Mldsa87 => get_idevid_pubkey_mldsa(),
            };

            let rom = caliptra_builder::rom_for_fw_integration_tests_fpga(cfg!(
                feature = "fpga_subsystem"
            ))
            .unwrap();
            let fw_svn = 9;
            let image = caliptra_builder::build_and_sign_image(
                &firmware::FMC_WITH_UART,
                &if cfg!(feature = "fpga_subsystem") {
                    firmware::APP_WITH_UART_FPGA
                } else {
                    firmware::APP_WITH_UART
                },
                ImageOptions {
                    fw_svn,
                    pqc_key_type: *pqc_key_type,
                    ..Default::default()
                },
            )
            .unwrap();
            let vendor_pk_desc_hash =
                sha384(image.manifest.preamble.vendor_pub_key_info.as_bytes());
            let owner_pk_hash = sha384(image.manifest.preamble.owner_pub_keys.as_bytes());
            let vendor_pk_desc_hash_words = bytes_to_be_words_48(&vendor_pk_desc_hash);
            let owner_pk_hash_words = bytes_to_be_words_48(&owner_pk_hash);

            let fuses = Fuses {
                vendor_pk_hash: vendor_pk_desc_hash_words,
                owner_pk_hash: owner_pk_hash_words,
                fw_svn: [0x7F, 0, 0, 0], // Equals 7
                fuse_pqc_key_type: *pqc_key_type as u32,
                ..Default::default()
            };
            let mut hw = caliptra_hw_model::new(
                InitParams {
                    fuses: fuses.clone(),
                    rom: &rom,
                    security_state,
                    ..Default::default()
                },
                BootParams {
                    fw_image: Some(&image.to_bytes().unwrap()),
                    soc_manifest: Some(&default_soc_manifest_bytes(*pqc_key_type, fw_svn)),
                    mcu_fw_image: Some(&DEFAULT_MCU_FW),
                    ..Default::default()
                },
            )
            .unwrap();

            hw.step_until_output_contains("[rt] RT listening for mailbox commands...\n")
                .unwrap();

            if firmware::rom_from_env() == &firmware::ROM_WITH_UART {
                let output = hw.output().take(usize::MAX);
                assert_output_contains(&output, "Running Caliptra ROM");
                assert_output_contains(&output, "[cold-reset]");
                // Confirm KAT is running.
                assert_output_contains(&output, "[kat] ++");
                assert_output_contains(&output, "[kat] sha1");
                assert_output_contains(&output, "[kat] SHA2-256");
                assert_output_contains(&output, "[kat] SHA2-384");
                assert_output_contains(&output, "[kat] SHA2-512");
                assert_output_contains_regex(&output, r"\[kat\] SHA2-(384|512)-ACC");
                assert_output_contains(&output, "[kat] HMAC-384Kdf");
                assert_output_contains(&output, "[kat] HMAC-512Kdf");
                assert_output_contains(&output, "[kat] LMS");
                assert_output_contains(&output, "[kat] MLDSA87");
                assert_output_contains(&output, "[kat] --");
                assert_output_contains(&output, "Running Caliptra FMC");
                assert_output_contains(&output, "Caliptra RT");
            }

            let ldev_cert_resp = match algorithm_type {
                AlgorithmType::Ecc384 => hw
                    .mailbox_execute_req(GetLdevEcc384CertReq::default())
                    .unwrap(),
                AlgorithmType::Mldsa87 => hw
                    .mailbox_execute_req(GetLdevMldsa87CertReq::default())
                    .unwrap(),
            };

            // Extract the certificate from the response
            let ldev_cert_der = ldev_cert_resp.data().unwrap();
            let ldev_cert = openssl::x509::X509::from_der(ldev_cert_der).unwrap();
            let ldev_cert_txt = String::from_utf8(ldev_cert.to_text().unwrap()).unwrap();

            // To update the ldev cert testdata:
            // std::fs::write(
            //     format!(
            //         "tests/caliptra_integration_tests/smoke_testdata/ldevid_cert{}.txt",
            //         if *algorithm_type == AlgorithmType::Mldsa87 {
            //             "_mldsa"
            //         } else {
            //             "_ecc"
            //         }
            //     ),
            //     &ldev_cert_txt,
            // )
            // .unwrap();
            // std::fs::write(
            //     format!(
            //         "tests/caliptra_integration_tests/smoke_testdata/ldevid_cert{}.der",
            //         if *algorithm_type == AlgorithmType::Mldsa87 {
            //             "_mldsa"
            //         } else {
            //             "_ecc"
            //         }
            //     ),
            //     ldev_cert_der,
            // )
            // .unwrap();

            match algorithm_type {
                AlgorithmType::Ecc384 => {
                    assert_eq!(
                        ldev_cert_txt.as_str(),
                        include_str!("smoke_testdata/ldevid_cert_ecc.txt")
                    );
                    assert_eq!(
                        ldev_cert_der,
                        include_bytes!("smoke_testdata/ldevid_cert_ecc.der")
                    );
                }
                AlgorithmType::Mldsa87 => {
                    assert_eq!(
                        ldev_cert_txt.as_str(),
                        include_str!("smoke_testdata/ldevid_cert_mldsa.txt")
                    );
                    assert_eq!(
                        ldev_cert_der,
                        include_bytes!("smoke_testdata/ldevid_cert_mldsa.der")
                    );
                }
            }

            assert!(
                ldev_cert.verify(&idevid_pubkey).unwrap(),
                "ldev cert failed to validate with idev pubkey"
            );

            let ldev_pubkey = ldev_cert.public_key().unwrap();

            let expected_ldevid_key = LDevId::derive(&DoeOutput::generate(&DoeInput::default()));

            // Check that the LDevID key has all the field entropy input mixed into it
            // If a firmware change causes this assertion to fail, it is likely that the
            // logic in the ROM that derives LDevID has changed. Ensure this is
            // intentional, and then make the same change to
            // caliptra_test::LDevId::derive().
            match algorithm_type {
                AlgorithmType::Ecc384 => {
                    assert!(expected_ldevid_key
                        .derive_ecc_public_key()
                        .public_eq(&ldev_pubkey));
                }
                AlgorithmType::Mldsa87 => {
                    assert!(expected_ldevid_key
                        .derive_mldsa_public_key()
                        .public_eq(&ldev_pubkey));
                }
            }

            println!("ldev-cert: {}", ldev_cert_txt);

            // Execute command
            let fmc_alias_cert_resp = match algorithm_type {
                AlgorithmType::Ecc384 => hw
                    .mailbox_execute_req(GetFmcAliasEcc384CertReq::default())
                    .unwrap(),
                AlgorithmType::Mldsa87 => hw
                    .mailbox_execute_req(GetFmcAliasMlDsa87CertReq::default())
                    .unwrap(),
            };

            // Extract the certificate from the response
            let fmc_alias_cert_der = fmc_alias_cert_resp.data().unwrap();
            // For fake rom
            // std::fs::write(
            //     format!(
            //         "tests/caliptra_integration_tests/smoke_testdata/fmc_alias_cert{}.der",
            //         if *algorithm_type == AlgorithmType::Mldsa87 {
            //             "_mldsa"
            //         } else {
            //             ""
            //         }
            //     ),
            //     fmc_alias_cert_der,
            // )
            // .unwrap();

            let fmc_alias_cert = openssl::x509::X509::from_der(fmc_alias_cert_der).unwrap();

            println!(
                "fmc-alias cert: {}",
                String::from_utf8_lossy(&fmc_alias_cert.to_text().unwrap())
            );

            let owner_pk_in_fuses = fuses.owner_pk_hash != [0u32; 12];
            let is_rom_latest = !matches!(
                caliptra_builder::get_ci_rom_version(),
                caliptra_builder::CiRomVersion::Rom2_1_0
                    | caliptra_builder::CiRomVersion::Rom2_1_1
                    | caliptra_builder::CiRomVersion::Rom2_1_2
            );

            let mut hasher = Sha384::new();
            hasher.update(&owner_pk_hash);
            hasher.update(&[owner_pk_in_fuses as u8]);
            hasher.update(&[fuses.anti_rollback_disable as u8]);
            hasher.update(&[fuses.fuse_ecc_revocation as u8]);
            hasher.update(&fuses.fuse_lms_revocation.to_le_bytes());
            hasher.update(&[fuses.fuse_mldsa_revocation as u8]);
            hasher.update(&[first_set_msbit(&fuses.fw_svn) as u8]);
            hasher.update(&[u8::try_from(fuses.soc_manifest_svn[0]).unwrap()]);
            hasher.update(&[fuses.soc_manifest_max_svn as u8]);
            let owner_info_hash = hasher.finish();

            let mut hasher = Sha384::new();
            hasher.update(&vendor_pk_desc_hash);
            hasher.update(&[fuses.fuse_pqc_key_type as u8]);
            hasher.update(&[security_state.device_lifecycle() as u8]);
            hasher.update(&[security_state.debug_locked() as u8]);
            hasher.update(&[fw_svn as u8]);
            hasher.update(&[image.manifest.header.vendor_ecc_pub_key_idx as u8]);
            hasher.update(&[image.manifest.header.vendor_pqc_pub_key_idx as u8]);
            if is_rom_latest {
                hasher.update(&[hw.subsystem_mode() as u8]);
            }
            let vendor_info_hash = hasher.finish();

            let expected_owner_vendor_info = FuseOwnerInfo {
                version: FUSE_INFO_VENDOR_INFO_VERSION,
                anti_rollback_disable: fuses.anti_rollback_disable as u8,
                vendor_ecc_pub_key_revocation: fuses.fuse_ecc_revocation as u8,
                vendor_lms_pub_key_revocation: fuses.fuse_lms_revocation.into(),
                vendor_mldsa_pub_key_revocation: fuses.fuse_mldsa_revocation as u8,
                fw_fuse_svn: first_set_msbit(&fuses.fw_svn) as u8,
                soc_manifest_min_svn: u8::try_from(fuses.soc_manifest_svn[0]).unwrap(),
            };
            let expected_vendor_vendor_info = FuseVendorInfo {
                version: FUSE_INFO_VENDOR_INFO_VERSION,
                debug_locked: security_state.debug_locked() as u8,
                vendor_ecc_pk_index: image.manifest.header.vendor_ecc_pub_key_idx as u8,
                vendor_pqc_pk_index: image.manifest.header.vendor_pqc_pub_key_idx as u8,
            };

            let fmc_expected_csr_tcb_info = [
                DiceTcbInfo {
                    vendor: get_rom_test_params().tcb_info_vendor.map(String::from),
                    model: get_rom_test_params()
                        .tcb_device_info_model
                        .map(String::from),
                    fwids: vec![DiceFwid {
                        hash_alg: asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 2),
                        digest: owner_info_hash.to_vec(),
                    }],
                    ty: Some(b"CALIPTRA_2_X_FUSE_OWNER_INFO".to_vec()),
                    ..Default::default()
                },
                DiceTcbInfo {
                    vendor: get_rom_test_params().tcb_info_vendor.map(String::from),
                    model: get_rom_test_params()
                        .tcb_device_info_model
                        .map(String::from),
                    fwids: vec![DiceFwid {
                        hash_alg: asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 2),
                        digest: vendor_info_hash.to_vec(),
                    }],
                    ty: Some(b"CALIPTRA_2_X_FUSE_VENDOR_INFO".to_vec()),
                    ..Default::default()
                },
                DiceTcbInfo {
                    vendor: get_rom_test_params().tcb_info_vendor.map(String::from),
                    model: get_rom_test_params().tcb_fmc_info_model.map(String::from),
                    // This is from the SVN in the image (9)
                    svn: Some(0x100 | fw_svn),
                    fwids: vec![DiceFwid {
                        // FMC
                        hash_alg: asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 2),
                        digest: swap_word_bytes(&image.manifest.fmc.digest)
                            .as_bytes()
                            .to_vec(),
                    }],
                    ty: Some(b"CALIPTRA_2_X_FMC_FIRMWARE_INFO".to_vec()),
                    ..Default::default()
                },
            ];

            let fmc_expected_cert_tcb_info = [
                DiceTcbInfo {
                    vendor: get_rom_test_params().tcb_info_vendor.map(String::from),
                    model: get_rom_test_params()
                        .tcb_device_info_model
                        .map(String::from),
                    fwids: vec![DiceFwid {
                        hash_alg: asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 2),
                        digest: owner_info_hash.to_vec(),
                    }],
                    vendor_info: is_rom_latest
                        .then(|| expected_owner_vendor_info.as_array().to_vec()),
                    ty: Some(b"CALIPTRA_2_X_FUSE_OWNER_INFO".to_vec()),
                    ..Default::default()
                },
                DiceTcbInfo {
                    vendor: get_rom_test_params().tcb_info_vendor.map(String::from),
                    model: get_rom_test_params()
                        .tcb_device_info_model
                        .map(String::from),
                    fwids: vec![DiceFwid {
                        hash_alg: asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 2),
                        digest: vendor_info_hash.to_vec(),
                    }],
                    vendor_info: is_rom_latest
                        .then(|| expected_vendor_vendor_info.as_array().to_vec()),
                    ty: Some(b"CALIPTRA_2_X_FUSE_VENDOR_INFO".to_vec()),
                    ..Default::default()
                },
                DiceTcbInfo {
                    vendor: get_rom_test_params().tcb_info_vendor.map(String::from),
                    model: get_rom_test_params().tcb_fmc_info_model.map(String::from),
                    // This is from the SVN in the image (9)
                    svn: Some(0x100 | fw_svn),
                    fwids: vec![DiceFwid {
                        // FMC
                        hash_alg: asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 2),
                        digest: swap_word_bytes(&image.manifest.fmc.digest)
                            .as_bytes()
                            .to_vec(),
                    }],
                    ty: Some(b"CALIPTRA_2_X_FMC_FIRMWARE_INFO".to_vec()),
                    ..Default::default()
                },
            ];

            let dice_tcb_info = DiceTcbInfo::find_multiple_in_cert(fmc_alias_cert_der).unwrap();
            assert_eq!(dice_tcb_info, fmc_expected_cert_tcb_info);

            let expected_fmc_alias_key = FmcAliasKey::derive(
                &Pcr0::derive(&Pcr0Input {
                    fmc_digest: image.manifest.fmc.digest,
                    owner_pub_key_hash: owner_pk_hash_words,
                    owner_pub_key_hash_in_fuses: owner_pk_in_fuses,
                    anti_rollback_disable: fuses.anti_rollback_disable,
                    vendor_ecc_pub_key_revocation: fuses.fuse_ecc_revocation as u8,
                    vendor_lms_pub_key_revocation: fuses.fuse_lms_revocation,
                    vendor_mldsa_pub_key_revocation: fuses.fuse_mldsa_revocation as u8,
                    fw_fuse_svn: first_set_msbit(&fuses.fw_svn) as u8,
                    soc_manifest_fuse_svn: u8::try_from(fuses.soc_manifest_svn[0]).unwrap(),
                    max_soc_manifest_fuse_svn: fuses.soc_manifest_max_svn,
                    vendor_pub_key_hash: vendor_pk_desc_hash_words,
                    pqc_key_type: fuses.fuse_pqc_key_type as u8,
                    lifecycle: security_state.device_lifecycle() as u8,
                    debug_locked: security_state.debug_locked() as u8,
                    fw_svn: fw_svn as u8,
                    vendor_ecc_pk_index: image.manifest.header.vendor_ecc_pub_key_idx as u8,
                    vendor_pqc_pk_index: image.manifest.header.vendor_pqc_pub_key_idx as u8,
                    subsystem_mode: hw.subsystem_mode() as u8,
                }),
                &expected_ldevid_key,
            );

            // Check that the fmc-alias key has all the pcr0 input above mixed into it
            // If a firmware change causes this assertion to fail, it is likely that the
            // logic in the ROM that update PCR0 has changed. Ensure this is
            // intentional, and then make the same change to
            // caliptra_test::Pcr0Input::derive_pcr0().
            match algorithm_type {
                AlgorithmType::Ecc384 => {
                    assert!(expected_fmc_alias_key
                        .derive_public_key()
                        .public_eq(&fmc_alias_cert.public_key().unwrap()));
                }
                AlgorithmType::Mldsa87 => {
                    assert!(expected_fmc_alias_key
                        .derive_mldsa_public_key()
                        .public_eq(&fmc_alias_cert.public_key().unwrap()));
                }
            }

            assert!(
                fmc_alias_cert.verify(&ldev_pubkey).unwrap(),
                "fmc_alias cert failed to validate with ldev pubkey"
            );

            // Validate the signed, measurement-dependent PCR binding before golden-data redaction.
            let pcr_signing_key_oid = match algorithm_type {
                AlgorithmType::Ecc384 => asn1::oid!(1, 3, 6, 1, 4, 1, 42623, 2, 1),
                AlgorithmType::Mldsa87 => asn1::oid!(1, 3, 6, 1, 4, 1, 42623, 2, 2),
            };
            let pcr_signing_key_ext = get_cert_extension(fmc_alias_cert_der, &pcr_signing_key_oid)
                .unwrap()
                .expect("FMC Alias certificate must bind its PCR signing public key");
            let pcr_signing_key_digest = asn1::parse_single::<&[u8]>(pcr_signing_key_ext).unwrap();
            assert_eq!(
                pcr_signing_key_digest,
                expected_fmc_alias_key.derive_pcr_signing_key_digest(*algorithm_type),
                "PCR signing key binding differs from the independently derived key"
            );

            let fmc_alias_pubkey = fmc_alias_cert.public_key().unwrap();

            // Validate the fmc-alias fields (this are redacted in the testdata because they can change):
            match algorithm_type {
                AlgorithmType::Ecc384 => {
                    assert_eq!(
                        fmc_alias_cert
                            .serial_number()
                            .to_bn()
                            .unwrap()
                            .to_vec_padded(20)
                            .unwrap(),
                        derive::ecc_cert_serial_number(&fmc_alias_pubkey)
                    );
                    assert_eq!(
                        fmc_alias_cert.subject_key_id().unwrap().as_slice(),
                        derive::ecc_key_id(&fmc_alias_pubkey),
                    );
                }
                AlgorithmType::Mldsa87 => {
                    assert_eq!(
                        fmc_alias_cert
                            .serial_number()
                            .to_bn()
                            .unwrap()
                            .to_vec_padded(20)
                            .unwrap(),
                        derive::mldsa_cert_serial_number(&fmc_alias_pubkey)
                    );
                    assert_eq!(
                        fmc_alias_cert.subject_key_id().unwrap().as_slice(),
                        derive::mldsa_key_id(&fmc_alias_pubkey),
                    );
                }
            }
            assert_eq!(
                fmc_alias_cert.authority_key_id().unwrap().as_slice(),
                ldev_cert.subject_key_id().unwrap().as_slice(),
            );
            match algorithm_type {
                AlgorithmType::Ecc384 => {
                    assert_eq!(
                        &fmc_alias_cert
                            .subject_name()
                            .entries_by_nid(Nid::SERIALNUMBER)
                            .unwrap_single()
                            .data()
                            .as_utf8()
                            .unwrap()[..],
                        derive::ecc_serial_number_str(&fmc_alias_pubkey)
                    );
                }
                AlgorithmType::Mldsa87 => {
                    assert_eq!(
                        &fmc_alias_cert
                            .subject_name()
                            .entries_by_nid(Nid::SERIALNUMBER)
                            .unwrap_single()
                            .data()
                            .as_utf8()
                            .unwrap()[..],
                        derive::mldsa_serial_number_str(&fmc_alias_pubkey)
                    );
                }
            }
            assert_eq!(
                &fmc_alias_cert
                    .issuer_name()
                    .entries_by_nid(Nid::SERIALNUMBER)
                    .unwrap_single()
                    .data()
                    .as_utf8()
                    .unwrap()[..],
                &ldev_cert
                    .subject_name()
                    .entries_by_nid(Nid::SERIALNUMBER)
                    .unwrap_single()
                    .data()
                    .as_utf8()
                    .unwrap()[..],
            );

            if *algorithm_type == AlgorithmType::Ecc384 {
                // When comparing fmc-alias golden-data, redact fields that are affected
                // by firmware measurements (this is ok because these values are checked
                // above)
                let fmc_alias_cert_redacted_der = redact_cert(
                    fmc_alias_cert_der,
                    RedactOpts {
                        keep_authority: true,
                    },
                );
                let fmc_alias_cert_redacted =
                    openssl::x509::X509::from_der(&fmc_alias_cert_redacted_der).unwrap();
                let fmc_alias_cert_redacted_txt =
                    String::from_utf8(fmc_alias_cert_redacted.to_text().unwrap()).unwrap();

                // To update the alias-cert golden-data:
                // std::fs::write(format!("{}/fmc_alias_cert_redacted.txt", get_rom_test_params().testdata_path), &fmc_alias_cert_redacted_txt,).unwrap();
                // std::fs::write(format!("{}/fmc_alias_cert_redacted.der", get_rom_test_params().testdata_path), &fmc_alias_cert_redacted_der,).unwrap();

                assert_eq!(
                    fmc_alias_cert_redacted_txt.as_str(),
                    get_rom_test_params().fmc_alias_cert_redacted_txt
                );
                assert_eq!(
                    fmc_alias_cert_redacted_der,
                    get_rom_test_params().fmc_alias_cert_redacted_der
                );
            }

            // Get FMC Alias CSR so we can verify it
            let fmc_alias_csr_resp = match algorithm_type {
                AlgorithmType::Ecc384 => hw
                    .mailbox_execute_req(GetFmcAliasEccCsrReq::default())
                    .unwrap(),
                AlgorithmType::Mldsa87 => hw
                    .mailbox_execute_req(GetFmcAliasMldsaCsrReq::default())
                    .unwrap(),
            };

            // Extract the CSR from the response
            let fmc_alias_csr_der = fmc_alias_csr_resp.data().unwrap();
            let fmc_alias_csr = openssl::x509::X509Req::from_der(fmc_alias_csr_der).unwrap();

            println!(
                "fmc-alias csr: {}",
                String::from_utf8_lossy(&fmc_alias_csr.to_text().unwrap())
            );

            // Validate TCB info (FMC CSR omits vendorInfo until the FMC CSR template update)
            let dice_tcb_info = DiceTcbInfo::find_multiple_in_csr(fmc_alias_csr_der).unwrap();

            assert_eq!(dice_tcb_info, fmc_expected_csr_tcb_info);

            // Use the same expected public key from FMC Alias cert
            match algorithm_type {
                AlgorithmType::Ecc384 => {
                    assert!(expected_fmc_alias_key
                        .derive_public_key()
                        .public_eq(&fmc_alias_csr.public_key().unwrap()));
                }
                AlgorithmType::Mldsa87 => {
                    assert!(expected_fmc_alias_key
                        .derive_mldsa_public_key()
                        .public_eq(&fmc_alias_csr.public_key().unwrap()));
                }
            }

            assert!(
                fmc_alias_csr.verify(&fmc_alias_pubkey).unwrap(),
                "fmc_alias csr failed to validate with ldev pubkey"
            );

            // Validate the fmc-alias CSR fields that are redacted in the testdata because they can change:
            match algorithm_type {
                AlgorithmType::Ecc384 => {
                    assert_eq!(
                        &fmc_alias_csr
                            .subject_name()
                            .entries_by_nid(Nid::SERIALNUMBER)
                            .unwrap_single()
                            .data()
                            .as_utf8()
                            .unwrap()[..],
                        derive::ecc_serial_number_str(&fmc_alias_pubkey)
                    );
                }
                AlgorithmType::Mldsa87 => {
                    assert_eq!(
                        &fmc_alias_csr
                            .subject_name()
                            .entries_by_nid(Nid::SERIALNUMBER)
                            .unwrap_single()
                            .data()
                            .as_utf8()
                            .unwrap()[..],
                        derive::mldsa_serial_number_str(&fmc_alias_pubkey)
                    );
                }
            }
            if *algorithm_type == AlgorithmType::Ecc384 {
                // When comparing fmc-alias CSR golden-data, redact fields that will change
                let fmc_alias_csr_redacted_der = redact_csr(fmc_alias_csr_der);
                let fmc_alias_csr_redacted =
                    openssl::x509::X509Req::from_der(&fmc_alias_csr_redacted_der).unwrap();
                let fmc_alias_csr_redacted_txt =
                    String::from_utf8(fmc_alias_csr_redacted.to_text().unwrap()).unwrap();

                // To update the CSR testdata:
                // std::fs::write("tests/caliptra_integration_tests/smoke_testdata/fmc_alias_csr_redacted.txt", &fmc_alias_csr_redacted_txt,).unwrap();
                // std::fs::write("tests/caliptra_integration_tests/smoke_testdata/fmc_alias_csr_redacted.der",&fmc_alias_csr_redacted_der,).unwrap();

                assert_eq!(
                    fmc_alias_csr_redacted_txt.as_str(),
                    include_str!("smoke_testdata/fmc_alias_csr_redacted.txt")
                );
                assert_eq!(
                    fmc_alias_csr_redacted_der,
                    include_bytes!("smoke_testdata/fmc_alias_csr_redacted.der")
                );
            }

            // Get the RT Alias Cert so we can verify it
            let rt_alias_cert_resp = match algorithm_type {
                AlgorithmType::Ecc384 => hw
                    .mailbox_execute_req(GetRtAliasEcc384CertReq::default())
                    .unwrap(),
                AlgorithmType::Mldsa87 => hw
                    .mailbox_execute_req(GetRtAliasMlDsa87CertReq::default())
                    .unwrap(),
            };

            // Extract the certificate from the response
            let rt_alias_cert_der = rt_alias_cert_resp.data().unwrap();
            let rt_alias_cert = openssl::x509::X509::from_der(rt_alias_cert_der).unwrap();
            let rt_alias_cert_txt = String::from_utf8(rt_alias_cert.to_text().unwrap()).unwrap();

            let expected_rt_alias_key = RtAliasKey::derive(
                &PcrRtCurrentInput {
                    runtime_digest: image.manifest.runtime.digest,
                },
                &expected_fmc_alias_key,
            );

            // Check that the rt-alias key has the rt measurements input above mixed into it
            // If a firmware change causes this assertion to fail, it is likely that the
            // logic in the FMC that derives the CDI. Ensure this is intentional, and
            // then make the same change to caliptra_test::RtAliasKey::derive().
            match algorithm_type {
                AlgorithmType::Ecc384 => {
                    assert!(expected_rt_alias_key
                        .derive_public_key()
                        .public_eq(&rt_alias_cert.public_key().unwrap()));
                }
                AlgorithmType::Mldsa87 => {
                    assert!(expected_rt_alias_key
                        .derive_mldsa_public_key()
                        .public_eq(&rt_alias_cert.public_key().unwrap()));
                }
            }

            println!("rt-alias cert: {rt_alias_cert_txt}");

            assert!(
                rt_alias_cert.verify(&fmc_alias_pubkey).unwrap(),
                "rt_alias cert failed to validate with fmc_alias pubkey"
            );

            let rt_alias_pubkey = rt_alias_cert.public_key().unwrap();

            let expected_fw_soft_arb_svn = if matches!(
                caliptra_builder::get_ci_rom_version(),
                caliptra_builder::CiRomVersion::Rom2_1_0
                    | caliptra_builder::CiRomVersion::Rom2_1_1
                    | caliptra_builder::CiRomVersion::Rom2_1_2
            ) {
                0
            } else {
                7
            };

            let rt_dice_tcb_info = DiceTcbInfo::find_single_in_cert(rt_alias_cert_der).unwrap();
            assert_eq!(
                rt_dice_tcb_info,
                Some(DiceTcbInfo {
                    vendor: None,
                    model: None,
                    // This is from the SVN in the image (9)
                    svn: Some(0x109),
                    fwids: vec![DiceFwid {
                        // RT
                        hash_alg: asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 2),
                        digest: swap_word_bytes(&image.manifest.runtime.digest)
                            .as_bytes()
                            .to_vec(),
                    },],
                    vendor_info: Some(
                        FwSvnInfo {
                            fw_min_svn: 9,
                            fw_fuse_svn: 7,
                            fw_soft_arb_svn: expected_fw_soft_arb_svn,
                        }
                        .to_bytes()
                        .to_vec()
                    ),
                    ty: Some(b"CALIPTRA_2_X_RT_FIRMWARE_INFO".to_vec()),
                    ..Default::default()
                }),
            );

            // Validate the rt-alias fields (this are redacted in the testdata because they can change):
            match algorithm_type {
                AlgorithmType::Ecc384 => {
                    assert_eq!(
                        rt_alias_cert
                            .serial_number()
                            .to_bn()
                            .unwrap()
                            .to_vec_padded(20)
                            .unwrap(),
                        derive::ecc_cert_serial_number(&rt_alias_pubkey)
                    );
                    assert_eq!(
                        rt_alias_cert.subject_key_id().unwrap().as_slice(),
                        derive::ecc_key_id(&rt_alias_pubkey),
                    );
                }
                AlgorithmType::Mldsa87 => {
                    assert_eq!(
                        rt_alias_cert
                            .serial_number()
                            .to_bn()
                            .unwrap()
                            .to_vec_padded(20)
                            .unwrap(),
                        derive::mldsa_cert_serial_number(&rt_alias_pubkey)
                    );
                    assert_eq!(
                        rt_alias_cert.subject_key_id().unwrap().as_slice(),
                        derive::mldsa_key_id(&rt_alias_pubkey),
                    );
                }
            }
            assert_eq!(
                rt_alias_cert.authority_key_id().unwrap().as_slice(),
                fmc_alias_cert.subject_key_id().unwrap().as_slice(),
            );
            match algorithm_type {
                AlgorithmType::Ecc384 => {
                    assert_eq!(
                        &rt_alias_cert
                            .subject_name()
                            .entries_by_nid(Nid::SERIALNUMBER)
                            .unwrap_single()
                            .data()
                            .as_utf8()
                            .unwrap()[..],
                        derive::ecc_serial_number_str(&rt_alias_pubkey)
                    );
                }
                AlgorithmType::Mldsa87 => {
                    assert_eq!(
                        &rt_alias_cert
                            .subject_name()
                            .entries_by_nid(Nid::SERIALNUMBER)
                            .unwrap_single()
                            .data()
                            .as_utf8()
                            .unwrap()[..],
                        derive::mldsa_serial_number_str(&rt_alias_pubkey)
                    );
                }
            }
            assert_eq!(
                &rt_alias_cert
                    .issuer_name()
                    .entries_by_nid(Nid::SERIALNUMBER)
                    .unwrap_single()
                    .data()
                    .as_utf8()
                    .unwrap()[..],
                &fmc_alias_cert
                    .subject_name()
                    .entries_by_nid(Nid::SERIALNUMBER)
                    .unwrap_single()
                    .data()
                    .as_utf8()
                    .unwrap()[..],
            );

            if *algorithm_type == AlgorithmType::Ecc384 {
                let rt_alias_cert_redacted_der = redact_cert(
                    rt_alias_cert_der,
                    RedactOpts {
                        keep_authority: false,
                    },
                );
                let rt_alias_cert_redacted =
                    openssl::x509::X509::from_der(&rt_alias_cert_redacted_der).unwrap();
                let rt_alias_cert_redacted_txt =
                    String::from_utf8(rt_alias_cert_redacted.to_text().unwrap()).unwrap();

                // To update the alias-cert golden-data:
                // std::fs::write("tests/caliptra_integration_tests/smoke_testdata/rt_alias_cert_redacted.txt", &rt_alias_cert_redacted_txt,).unwrap();
                // std::fs::write("tests/caliptra_integration_tests/smoke_testdata/rt_alias_cert_redacted.der", &rt_alias_cert_redacted_der,).unwrap();

                assert_eq!(
                    rt_alias_cert_redacted_txt.as_str(),
                    include_str!("smoke_testdata/rt_alias_cert_redacted.txt")
                );
                assert_eq!(
                    rt_alias_cert_redacted_der,
                    include_bytes!("smoke_testdata/rt_alias_cert_redacted.der")
                );
            }

            assert!(!hw
                .soc_ifc()
                .cptra_hw_error_non_fatal()
                .read()
                .mbox_ecc_unc());

            // Hitlessly update to the no-uart runtime firmware

            let image2 = caliptra_builder::build_and_sign_image(
                &firmware::FMC_WITH_UART,
                &firmware::APP,
                ImageOptions {
                    fmc_version: 1,
                    app_version: 2,
                    pqc_key_type: *pqc_key_type,
                    fw_svn: 10,
                    ..Default::default()
                },
            )
            .unwrap();

            // Hitlessly update to the no-uart application firmware
            hw.upload_firmware_to_mbox(&image2.to_bytes().unwrap())
                .unwrap();

            // Make sure the ldevid cert hasn't changed
            let ldev_cert_resp2 = match algorithm_type {
                AlgorithmType::Ecc384 => hw
                    .mailbox_execute_req(GetLdevEcc384CertReq::default())
                    .unwrap(),
                AlgorithmType::Mldsa87 => hw
                    .mailbox_execute_req(GetLdevMldsa87CertReq::default())
                    .unwrap(),
            };
            assert_eq!(ldev_cert_resp2.data(), ldev_cert_resp.data());

            // Make sure the fmcalias cert hasn't changed
            let fmc_alias_cert_resp2 = match algorithm_type {
                AlgorithmType::Ecc384 => hw
                    .mailbox_execute_req(GetFmcAliasEcc384CertReq::default())
                    .unwrap(),
                AlgorithmType::Mldsa87 => hw
                    .mailbox_execute_req(GetFmcAliasMlDsa87CertReq::default())
                    .unwrap(),
            };
            assert_eq!(fmc_alias_cert_resp2.data(), fmc_alias_cert_resp.data());

            let rt_alias_cert2_resp = match algorithm_type {
                AlgorithmType::Ecc384 => hw
                    .mailbox_execute_req(GetRtAliasEcc384CertReq::default())
                    .unwrap(),
                AlgorithmType::Mldsa87 => hw
                    .mailbox_execute_req(GetRtAliasMlDsa87CertReq::default())
                    .unwrap(),
            };

            let rt_alias_cert2_der = rt_alias_cert2_resp.data().unwrap();
            let rt_alias_cert2 = openssl::x509::X509::from_der(rt_alias_cert2_der).unwrap();
            let rt_alias_cert2_txt = String::from_utf8(rt_alias_cert2.to_text().unwrap()).unwrap();

            println!("rt-alias cert2: {rt_alias_cert2_txt}");

            // The new rt-alias cert must be different than the old one
            assert_ne!(rt_alias_cert2_resp, rt_alias_cert_resp);

            // The new rt-alias key must be different than the old one
            assert!(!rt_alias_cert2
                .public_key()
                .unwrap()
                .public_eq(&rt_alias_cert.public_key().unwrap()));

            // Check that the new rt-alias cert was signed correctly
            assert!(
                rt_alias_cert2.verify(&fmc_alias_pubkey).unwrap(),
                "rt_alias cert2 failed to validate with fmc_alias pubkey"
            );

            let rt_alias_pubkey2 = rt_alias_cert2.public_key().unwrap();

            let rt_dice_tcb_info2 = DiceTcbInfo::find_single_in_cert(rt_alias_cert2_der).unwrap();
            assert_eq!(
                rt_dice_tcb_info2,
                Some(DiceTcbInfo {
                    vendor: None,
                    model: None,
                    // This is from the SVN in the image (10)
                    svn: Some(0x10A),
                    fwids: vec![DiceFwid {
                        // FMC
                        hash_alg: asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 2),
                        digest: swap_word_bytes(&image2.manifest.runtime.digest)
                            .as_bytes()
                            .to_vec(),
                    },],
                    vendor_info: Some(
                        FwSvnInfo {
                            fw_min_svn: 9,
                            fw_fuse_svn: 7,
                            fw_soft_arb_svn: expected_fw_soft_arb_svn,
                        }
                        .to_bytes()
                        .to_vec()
                    ),
                    ty: Some(b"CALIPTRA_2_X_RT_FIRMWARE_INFO".to_vec()),
                    ..Default::default()
                }),
            );

            // Validate the rt-alias fields (this are redacted in the testdata because they can change):
            match algorithm_type {
                AlgorithmType::Ecc384 => {
                    assert_eq!(
                        rt_alias_cert2
                            .serial_number()
                            .to_bn()
                            .unwrap()
                            .to_vec_padded(20)
                            .unwrap(),
                        derive::ecc_cert_serial_number(&rt_alias_pubkey2)
                    );
                    assert_eq!(
                        rt_alias_cert2.subject_key_id().unwrap().as_slice(),
                        derive::ecc_key_id(&rt_alias_pubkey2),
                    );
                }
                AlgorithmType::Mldsa87 => {
                    assert_eq!(
                        rt_alias_cert2
                            .serial_number()
                            .to_bn()
                            .unwrap()
                            .to_vec_padded(20)
                            .unwrap(),
                        derive::mldsa_cert_serial_number(&rt_alias_pubkey2)
                    );
                    assert_eq!(
                        rt_alias_cert2.subject_key_id().unwrap().as_slice(),
                        derive::mldsa_key_id(&rt_alias_pubkey2),
                    );
                }
            }
            assert_eq!(
                rt_alias_cert2.authority_key_id().unwrap().as_slice(),
                fmc_alias_cert.subject_key_id().unwrap().as_slice(),
            );
            match algorithm_type {
                AlgorithmType::Ecc384 => {
                    assert_eq!(
                        &rt_alias_cert2
                            .subject_name()
                            .entries_by_nid(Nid::SERIALNUMBER)
                            .unwrap_single()
                            .data()
                            .as_utf8()
                            .unwrap()[..],
                        derive::ecc_serial_number_str(&rt_alias_pubkey2)
                    );
                }
                AlgorithmType::Mldsa87 => {
                    assert_eq!(
                        &rt_alias_cert2
                            .subject_name()
                            .entries_by_nid(Nid::SERIALNUMBER)
                            .unwrap_single()
                            .data()
                            .as_utf8()
                            .unwrap()[..],
                        derive::mldsa_serial_number_str(&rt_alias_pubkey2)
                    );
                }
            }
            assert_eq!(
                &rt_alias_cert2
                    .issuer_name()
                    .entries_by_nid(Nid::SERIALNUMBER)
                    .unwrap_single()
                    .data()
                    .as_utf8()
                    .unwrap()[..],
                &fmc_alias_cert
                    .subject_name()
                    .entries_by_nid(Nid::SERIALNUMBER)
                    .unwrap_single()
                    .data()
                    .as_utf8()
                    .unwrap()[..],
            );

            if *algorithm_type == AlgorithmType::Ecc384 {
                // Check that the redacted output is the same as before (the only thing
                // that should have changed is the keys and the firmware hash, which are checked above)
                let rt_alias_cert2_redacted_der = redact_cert(
                    rt_alias_cert2_der,
                    RedactOpts {
                        keep_authority: false,
                    },
                );
                let rt_alias_cert2_redacted =
                    openssl::x509::X509::from_der(&rt_alias_cert2_redacted_der).unwrap();
                let rt_alias_cert2_redacted_txt =
                    String::from_utf8(rt_alias_cert2_redacted.to_text().unwrap()).unwrap();

                assert_eq!(
                    rt_alias_cert2_redacted_txt.as_str(),
                    include_str!("smoke_testdata/rt_alias_cert_redacted.txt")
                );
                assert_eq!(
                    rt_alias_cert2_redacted_der,
                    include_bytes!("smoke_testdata/rt_alias_cert_redacted.der")
                );
            }
        } // Close the algorithm_type loop
    }
}

#[test]
fn test_rt_wdt_timeout() {
    // There is too much jitter in the fpga_realtime TRNG response timing to hit
    // the window of time where the RT is running but hasn't yet reset the
    // watchdog as part of the runtime event loop.
    #![cfg_attr(feature = "fpga_realtime", ignore)]

    const RUNTIME_BOOT_STATUS_READY: u32 = 0x600;

    let rom = caliptra_builder::rom_for_fw_integration_tests_fpga(cfg!(feature = "fpga_subsystem"))
        .unwrap();

    // Boot in debug mode to capture timestamps by boot status.
    let security_state = *caliptra_hw_model::SecurityState::default().set_debug_locked(false);
    let pqc_key_type = FwVerificationPqcKeyType::MLDSA;
    let init_params = caliptra_hw_model::InitParams {
        fuses: Fuses {
            fuse_pqc_key_type: pqc_key_type as u32,
            ..Default::default()
        },
        rom: &rom,
        security_state,
        itrng_nibbles: Box::new(RandomNibbles(StdRng::seed_from_u64(0))),
        etrng_responses: Box::new(RandomEtrngResponses(StdRng::seed_from_u64(0))),
        ..Default::default()
    };

    let image_options = ImageOptions {
        pqc_key_type,
        ..Default::default()
    };

    let image = caliptra_builder::build_and_sign_image(
        &FMC_WITH_UART,
        &if cfg!(feature = "fpga_subsystem") {
            APP_WITH_UART_FPGA
        } else {
            APP_WITH_UART
        },
        image_options.clone(),
    )
    .unwrap();

    let mut hw = caliptra_hw_model::new(init_params, BootParams::default()).unwrap();

    // WDT started shortly before KATs are started.
    if !cfg!(feature = "fpga_subsystem") {
        hw.step_until_boot_status(u32::from(RomBootStatus::KatStarted), true);
    }
    let wdt_start = hw.output().sink().now();

    hw.assert_end_of_stash();

    test_upload_firmware(&mut hw, &image.to_bytes().unwrap(), pqc_key_type);

    hw.step_until_boot_status(RUNTIME_BOOT_STATUS_READY, true);
    let fmc_target = hw.output().sink().now();

    let rt_wdt_timeout_cycles = fmc_target - wdt_start - 5_000;
    drop(hw);

    let security_state = *caliptra_hw_model::SecurityState::default().set_debug_locked(true);
    let init_params = caliptra_hw_model::InitParams {
        fuses: Fuses {
            fuse_pqc_key_type: pqc_key_type as u32,
            ..Default::default()
        },
        rom: &rom,
        security_state,
        itrng_nibbles: Box::new(RandomNibbles(StdRng::seed_from_u64(0))),
        etrng_responses: Box::new(RandomEtrngResponses(StdRng::seed_from_u64(0))),
        ..Default::default()
    };

    let boot_params = caliptra_hw_model::BootParams {
        wdt_timeout_cycles: rt_wdt_timeout_cycles,
        ..Default::default()
    };

    let mut hw = run_test(
        None,
        Some(image_options),
        Some(init_params),
        Some(boot_params),
    );

    hw.step_until(|m| m.soc_ifc().cptra_fw_error_fatal().read() != 0);
    assert_eq!(
        hw.soc_ifc().cptra_fw_error_fatal().read(),
        u32::from(CaliptraError::RUNTIME_GLOBAL_WDT_EXPIRED)
    );

    let mcause = hw.soc_ifc().cptra_fw_extended_error_info().at(0).read();
    let mscause = hw.soc_ifc().cptra_fw_extended_error_info().at(1).read();
    let mepc = hw.soc_ifc().cptra_fw_extended_error_info().at(2).read();
    let ra = hw.soc_ifc().cptra_fw_extended_error_info().at(3).read();
    let error_internal_intr_r = hw.soc_ifc().cptra_fw_extended_error_info().at(4).read();

    // no mcause if wdt times out
    assert_eq!(mcause, 0);
    // no mscause if wdt times out
    assert_eq!(mscause, 0);
    // mepc is a memory address so won't be 0
    assert_ne!(mepc, 0);
    // return address won't be 0
    assert_ne!(ra, 0);
    // error_internal_intr_r must be 0b01000000 since the error_wdt_timer1_timeout_sts bit must be set
    assert_eq!(error_internal_intr_r, 0b01000000);
}

#[test]
fn test_fmc_wdt_timeout() {
    for pqc_key_type in PQC_KEY_TYPE.iter() {
        let image_options = ImageOptions {
            pqc_key_type: *pqc_key_type,
            ..Default::default()
        };
        const RTALIAS_BOOT_STATUS_BASE: u32 = 0x400;

        let rom =
            caliptra_builder::rom_for_fw_integration_tests_fpga(cfg!(feature = "fpga_subsystem"))
                .unwrap();

        // Boot in debug mode to capture timestamps by boot status.
        let security_state = *caliptra_hw_model::SecurityState::default().set_debug_locked(false);
        let fuses = Fuses {
            fuse_pqc_key_type: *pqc_key_type as u32,
            ..Default::default()
        };
        let init_params = caliptra_hw_model::InitParams {
            fuses: fuses.clone(),
            rom: &rom,
            security_state,
            itrng_nibbles: Box::new(RandomNibbles(StdRng::seed_from_u64(0))),
            etrng_responses: Box::new(RandomEtrngResponses(StdRng::seed_from_u64(0))),
            ..Default::default()
        };

        let image = caliptra_builder::build_and_sign_image(
            &FMC_WITH_UART,
            &if cfg!(feature = "fpga_subsystem") {
                APP_WITH_UART_FPGA
            } else {
                APP_WITH_UART
            },
            image_options.clone(),
        )
        .unwrap();

        let mut hw = caliptra_hw_model::new(
            init_params,
            BootParams {
                ..Default::default()
            },
        )
        .unwrap();

        // WDT started shortly before KATs are started.
        hw.step_until_boot_status(u32::from(RomBootStatus::KatStarted), true);
        let wdt_start = hw.output().sink().now();

        test_upload_firmware(&mut hw, &image.to_bytes().unwrap(), *pqc_key_type);

        hw.step_until_boot_status(RTALIAS_BOOT_STATUS_BASE, true);
        let fmc_target = hw.output().sink().now();

        let fmc_wdt_timeout_cycles = fmc_target - wdt_start;
        drop(hw);

        let security_state = *caliptra_hw_model::SecurityState::default().set_debug_locked(true);
        let init_params = caliptra_hw_model::InitParams {
            fuses,
            rom: &rom,
            security_state,
            itrng_nibbles: Box::new(RandomNibbles(StdRng::seed_from_u64(0))),
            etrng_responses: Box::new(RandomEtrngResponses(StdRng::seed_from_u64(0))),
            ..Default::default()
        };

        let boot_params = caliptra_hw_model::BootParams {
            wdt_timeout_cycles: fmc_wdt_timeout_cycles,
            ..Default::default()
        };

        let mut hw = caliptra_test::run_test(
            None,
            Some(image_options),
            Some(init_params),
            Some(boot_params),
        );

        hw.step_until(|m| m.soc_ifc().cptra_fw_error_fatal().read() != 0);
        assert_eq!(
            hw.soc_ifc().cptra_fw_error_fatal().read(),
            u32::from(CaliptraError::FMC_GLOBAL_WDT_EXPIRED),
        );

        let mcause = hw.soc_ifc().cptra_fw_extended_error_info().at(0).read();
        let mscause = hw.soc_ifc().cptra_fw_extended_error_info().at(1).read();
        let mepc = hw.soc_ifc().cptra_fw_extended_error_info().at(2).read();
        let ra = hw.soc_ifc().cptra_fw_extended_error_info().at(3).read();
        let error_internal_intr_r = hw.soc_ifc().cptra_fw_extended_error_info().at(4).read();

        // no mcause if wdt times out
        assert_eq!(mcause, 0);
        // no mscause if wdt times out
        assert_eq!(mscause, 0);
        // mepc is a memory address so won't be 0
        assert_ne!(mepc, 0);
        // return address won't be 0
        assert_ne!(ra, 0);
        // error_internal_intr_r must be 0b01000000 since the error_wdt_timer1_timeout_sts bit must be set
        assert_eq!(error_internal_intr_r, 0b01000000);
    }
}

/// Test that flash-based boot works: firmware is loaded from flash by MCU ROM
/// via AXI bypass into the recovery interface, instead of streaming via I3C/BMC.
#[cfg(feature = "fpga_subsystem")]
#[test]
fn smoke_test_flash_boot() {
    use caliptra_hw_model::flash_image::build_flash_image_bytes;
    use caliptra_hw_model::SubsystemInitParams;

    let pqc_key_type = FwVerificationPqcKeyType::MLDSA;
    let fw_svn = 1;

    let rom = caliptra_builder::rom_for_fw_integration_tests_fpga(true).unwrap();

    let image = caliptra_builder::build_and_sign_image(
        &FMC_WITH_UART,
        &APP_WITH_UART_FPGA,
        ImageOptions {
            fw_svn,
            pqc_key_type,
            ..Default::default()
        },
    )
    .unwrap();
    let image_bytes = image.to_bytes().unwrap();
    let vendor_pk_desc_hash = sha384(image.manifest.preamble.vendor_pub_key_info.as_bytes());
    let vendor_pk_desc_hash_words = bytes_to_be_words_48(&vendor_pk_desc_hash);
    let soc_manifest_bytes = default_soc_manifest_bytes(pqc_key_type, fw_svn);

    // Build the flash image containing all firmware components
    let flash_image = build_flash_image_bytes(
        Some(&image_bytes),
        Some(&soc_manifest_bytes),
        Some(&DEFAULT_MCU_FW),
    );

    let fuses = Fuses {
        vendor_pk_hash: vendor_pk_desc_hash_words,
        fuse_pqc_key_type: pqc_key_type as u32,
        ..Default::default()
    };

    let mut hw = caliptra_hw_model::new(
        InitParams {
            fuses,
            rom: &rom,
            security_state: *SecurityState::default()
                .set_debug_locked(true)
                .set_device_lifecycle(DeviceLifecycle::Production),
            ss_init_params: SubsystemInitParams {
                primary_flash_initial_contents: Some(&flash_image),
                ..Default::default()
            },
            ..Default::default()
        },
        BootParams::default(),
    )
    .unwrap();

    hw.step_until_output_contains("[rt] RT listening for mailbox commands...\n")
        .unwrap();
}
