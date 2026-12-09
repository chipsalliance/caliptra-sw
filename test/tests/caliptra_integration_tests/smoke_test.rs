// Licensed under the Apache-2.0 license
use caliptra_api::soc_mgr::SocManager;
use caliptra_api_types::{DeviceLifecycle, Fuses};
use caliptra_builder::firmware::{APP_WITH_UART, FMC_WITH_UART};
use caliptra_builder::{firmware, get_ci_rom_version, CiRomVersion, ImageOptions};
use caliptra_common::checksum::calc_checksum;
use caliptra_common::mailbox_api::{
    CommandId, GetFmcAliasCertReq, GetFmcAliasCsrReq, GetLdevCertReq, GetPqCsrResp,
    GetRtAliasCertReq, MailboxReq, MailboxReqHeader, ResponseVarSize, SetPqSeedReq,
    SET_PQ_SEED_SEED_SIZE,
};
use caliptra_common::RomBootStatus;
use caliptra_drivers::CaliptraError;
use caliptra_hw_model::{BootParams, HwModel, InitParams, SecurityState};
use caliptra_hw_model_types::{RandomEtrngResponses, RandomNibbles};
use caliptra_test::derive::{PcrRtCurrentInput, RtAliasKey};
use caliptra_test::{derive, redact_cert, redact_csr, run_test, RedactOpts, UnwrapSingle};
use caliptra_test::{
    derive::{DoeInput, DoeOutput, FmcAliasKey, IDevId, LDevId, Pcr0, Pcr0Input},
    swap_word_bytes, swap_word_bytes_inplace,
    x509::{DiceFwid, DiceTcbInfo},
};
use openssl::nid::Nid;
use openssl::sha::{sha384, Sha384};
use rand::rngs::StdRng;
use rand::SeedableRng;
use regex::Regex;
use std::mem;
use zerocopy::{FromBytes, IntoBytes};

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
    tcb_info_flags: Option<u32>,
}
const ROM_1_0_TEST_PARAMS: RomTestParams = RomTestParams {
    testdata_path: "tests/caliptra_integration_tests/smoke_testdata/rom-1.0",
    fmc_alias_cert_redacted_txt: include_str!("smoke_testdata/rom-1.0/fmc_alias_cert_redacted.txt"),
    fmc_alias_cert_redacted_der: include_bytes!(
        "smoke_testdata/rom-1.0/fmc_alias_cert_redacted.der"
    ),
    tcb_info_vendor: Some("Caliptra"),
    tcb_device_info_model: Some("Device"),
    tcb_fmc_info_model: Some("FMC"),
    tcb_info_flags: Some(0x80000000),
};
const ROM_1_1_TEST_PARAMS: RomTestParams = RomTestParams {
    testdata_path: "tests/caliptra_integration_tests/smoke_testdata/rom-1.1",
    fmc_alias_cert_redacted_txt: include_str!("smoke_testdata/rom-1.1/fmc_alias_cert_redacted.txt"),
    fmc_alias_cert_redacted_der: include_bytes!(
        "smoke_testdata/rom-1.1/fmc_alias_cert_redacted.der"
    ),
    tcb_info_vendor: None,
    tcb_device_info_model: None,
    tcb_fmc_info_model: None,
    tcb_info_flags: Some(0x00000001),
};
const ROM_LATEST_TEST_PARAMS: RomTestParams = RomTestParams {
    testdata_path: "tests/caliptra_integration_tests/smoke_testdata/rom-latest",
    fmc_alias_cert_redacted_txt: include_str!(
        "smoke_testdata/rom-latest/fmc_alias_cert_redacted.txt"
    ),
    fmc_alias_cert_redacted_der: include_bytes!(
        "smoke_testdata/rom-latest/fmc_alias_cert_redacted.der"
    ),
    ..ROM_1_1_TEST_PARAMS
};

// ROM 1.0 cold boot is slower than later ROMs. With FMC also deriving the RT
// Alias key into the PCR signing slot, ROM 1.0 + FMC on FPGA exceeds the
// hw-model's default 40M-cycle WDT budget before RT is reached.
const ROM_1_0_WDT_TIMEOUT_CYCLES: u64 = 50_000_000;

fn get_wdt_timeout_cycles() -> u64 {
    match get_ci_rom_version() {
        CiRomVersion::Rom1_0 => ROM_1_0_WDT_TIMEOUT_CYCLES,
        _ => BootParams::default().wdt_timeout_cycles,
    }
}

fn get_rom_test_params() -> RomTestParams<'static> {
    match get_ci_rom_version() {
        CiRomVersion::Rom1_0 => ROM_1_0_TEST_PARAMS,
        CiRomVersion::Rom1_1 => ROM_1_1_TEST_PARAMS,
        _ => ROM_LATEST_TEST_PARAMS,
    }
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
    let rom = caliptra_builder::rom_for_fw_integration_tests().unwrap();
    let mut hw = caliptra_hw_model::new(
        InitParams {
            rom: &rom,
            security_state: *SecurityState::default().set_debug_locked(true),
            ..Default::default()
        },
        BootParams {
            initial_dbg_manuf_service_reg: GENERATE_IDEVID_CSR,
            ..Default::default()
        },
    )
    .unwrap();

    let mut txn = hw.wait_for_mailbox_receive().unwrap();
    let csr_der = mem::take(&mut txn.req.data);
    txn.respond_success();

    let csr = openssl::x509::X509Req::from_der(&csr_der).unwrap();
    let csr_txt = String::from_utf8(csr.to_text().unwrap()).unwrap();

    // To update the CSR testdata:
    // std::fs::write("tests/caliptra_integration_tests/smoke_testdata/idevid_csr.txt", &csr_txt).unwrap();
    // std::fs::write("tests/caliptra_integration_tests/smoke_testdata/idevid_csr.der", &csr_der).unwrap();

    println!("csr: {}", csr_txt);

    assert_eq!(
        csr_txt.as_str(),
        include_str!("smoke_testdata/idevid_csr.txt")
    );
    assert_eq!(csr_der, include_bytes!("smoke_testdata/idevid_csr.der"));

    assert!(
        csr.verify(&csr.public_key().unwrap()).unwrap(),
        "CSR's self signature failed to validate"
    );
}

#[test]
fn retrieve_pq_csr_test() {
    // Fixed seed so the PQ.DevID key (and therefore the CSR) is deterministic.
    const PQ_SEED: [u8; SET_PQ_SEED_SEED_SIZE] = [0x5a; SET_PQ_SEED_SEED_SIZE];

    let rom = caliptra_builder::rom_for_fw_integration_tests().unwrap();
    let mut hw = run_test(
        None,
        None,
        Some(InitParams {
            rom: &rom,
            security_state: *SecurityState::default().set_debug_locked(true),
            ..Default::default()
        }),
        None,
    );
    hw.step_until(|m| m.soc_ifc().cptra_flow_status().read().ready_for_runtime());

    // SET_PQ_SEED and GET_PQ_CSR run ML-DSA-87 in software, which exceeds
    // SocManager's MAX_WAIT_CYCLES budget used by `mailbox_execute_req`. Use the
    // raw `mailbox_execute`, which waits for completion without a cycle budget.
    let mut set_seed = MailboxReq::SetPqSeed(SetPqSeedReq {
        hdr: MailboxReqHeader { chksum: 0 },
        seed: PQ_SEED,
    });
    set_seed.populate_chksum().unwrap();
    hw.mailbox_execute(
        u32::from(CommandId::SET_PQ_SEED),
        set_seed.as_bytes().unwrap(),
    )
    .unwrap();

    let get_csr = MailboxReqHeader {
        chksum: calc_checksum(u32::from(CommandId::GET_PQ_CSR), &[]),
    };
    let resp_bytes = hw
        .mailbox_execute(u32::from(CommandId::GET_PQ_CSR), get_csr.as_bytes())
        .unwrap()
        .unwrap();
    let (csr_resp, _) = GetPqCsrResp::ref_from_prefix(&resp_bytes).unwrap();
    let csr_der = &csr_resp.data[..csr_resp.data_size as usize];

    let csr = openssl::x509::X509Req::from_der(csr_der).unwrap();
    let csr_txt = String::from_utf8(csr.to_text().unwrap()).unwrap();

    // To update the CSR testdata:
    // std::fs::write("tests/caliptra_integration_tests/smoke_testdata/pq_devid_csr.txt", &csr_txt).unwrap();
    // std::fs::write("tests/caliptra_integration_tests/smoke_testdata/pq_devid_csr.der", csr_der).unwrap();

    println!("pq csr: {}", csr_txt);

    assert_eq!(
        csr_txt.as_str(),
        include_str!("smoke_testdata/pq_devid_csr.txt")
    );
    assert_eq!(csr_der, include_bytes!("smoke_testdata/pq_devid_csr.der"));

    assert!(
        csr.verify(&csr.public_key().unwrap()).unwrap(),
        "PQ CSR's self signature failed to validate"
    );
}

fn get_idevid_pubkey() -> openssl::pkey::PKey<openssl::pkey::Public> {
    let csr =
        openssl::x509::X509Req::from_der(include_bytes!("smoke_testdata/idevid_csr.der")).unwrap();
    csr.public_key().unwrap()
}

fn get_ldevid_pubkey() -> openssl::pkey::PKey<openssl::pkey::Public> {
    let cert =
        openssl::x509::X509::from_der(include_bytes!("smoke_testdata/ldevid_cert.der")).unwrap();
    cert.public_key().unwrap()
}

#[test]
fn test_golden_idevid_pubkey_matches_generated() {
    let idevid_pubkey = get_idevid_pubkey();

    let doe_out = DoeOutput::generate(&DoeInput::default());
    let generated_idevid = IDevId::derive(&doe_out);
    assert_eq!(
        generated_idevid.cdi,
        [
            0x4443b819, 0x8ca0984a, 0x2d566eed, 0x40f94074, 0x0c7cc63b, 0x85f939ac, 0xa2df92bf,
            0xb00f2f3e, 0x1e70ec47, 0x6736c596, 0x58a8a450, 0xeeac2f20,
        ]
    );
    assert!(generated_idevid
        .derive_public_key()
        .public_eq(&idevid_pubkey));
}

#[test]
fn test_golden_ldevid_pubkey_matches_generated() {
    let ldevid_pubkey = get_ldevid_pubkey();

    let doe_out = DoeOutput::generate(&DoeInput::default());
    let generated_ldevid = LDevId::derive(&doe_out);
    assert_eq!(
        generated_ldevid.cdi,
        [
            0xf226cb0f, 0x1b527a8d, 0x9abeb5eb, 0xf407069a, 0xeda6909b, 0xad434d1d, 0x5f3586ff,
            0xa4729b8c, 0xd9e34ef9, 0xcb4317aa, 0x596674e5, 0x7f3c0f5b,
        ]
    );
    assert!(generated_ldevid
        .derive_public_key()
        .public_eq(&ldevid_pubkey));
}

fn bytes_to_be_words_48(buf: &[u8; 48]) -> [u32; 12] {
    let mut result: [u32; 12] = zerocopy::transmute!(*buf);
    swap_word_bytes_inplace(&mut result);
    result
}

#[test]
fn smoke_test() {
    let security_state = *SecurityState::default()
        .set_debug_locked(true)
        .set_device_lifecycle(DeviceLifecycle::Production);
    let idevid_pubkey = get_idevid_pubkey();

    let rom = caliptra_builder::rom_for_fw_integration_tests().unwrap();
    let image = caliptra_builder::build_and_sign_image(
        &firmware::FMC_WITH_UART,
        &firmware::APP_WITH_UART,
        ImageOptions {
            fmc_svn: 9,
            ..Default::default()
        },
    )
    .unwrap();
    let vendor_pk_hash = sha384(image.manifest.preamble.vendor_pub_keys.as_bytes());
    let owner_pk_hash = sha384(image.manifest.preamble.owner_pub_keys.as_bytes());
    let vendor_pk_hash_words = bytes_to_be_words_48(&vendor_pk_hash);
    let owner_pk_hash_words = bytes_to_be_words_48(&owner_pk_hash);

    let fuses = Fuses {
        key_manifest_pk_hash: vendor_pk_hash_words,
        owner_pk_hash: owner_pk_hash_words,
        fmc_key_manifest_svn: 0b1111111,
        lms_verify: true,
        ..Default::default()
    };
    let mut hw = caliptra_hw_model::new(
        InitParams {
            rom: &rom,
            security_state,
            ..Default::default()
        },
        BootParams {
            fuses: fuses.clone(),
            fw_image: Some(&image.to_bytes().unwrap()),
            wdt_timeout_cycles: get_wdt_timeout_cycles(),
            ..Default::default()
        },
    )
    .unwrap();

    if firmware::rom_from_env() == &firmware::ROM_WITH_UART {
        hw.step_until_output_contains("[rt] RT listening for mailbox commands...\n")
            .unwrap();

        let output = hw.output().take(usize::MAX);
        assert_output_contains(&output, "Running Caliptra ROM");
        assert_output_contains(&output, "[cold-reset]");
        // Confirm KAT is running.
        assert_output_contains(&output, "[kat] ++");
        assert_output_contains(&output, "[kat] sha1");
        assert_output_contains(&output, "[kat] SHA2-256");
        assert_output_contains(&output, "[kat] SHA2-384");
        assert_output_contains_regex(&output, r"\[kat\] SHA2-(384|512)-ACC");
        assert_output_contains(&output, "[kat] HMAC-384");
        assert_output_contains(&output, "[kat] LMS");
        assert_output_contains(&output, "[kat] --");
        assert_output_contains(&output, "Running Caliptra FMC");
        assert_output_contains(&output, "Caliptra RT");
    }

    let ldev_cert_resp = hw.mailbox_execute_req(GetLdevCertReq::default()).unwrap();

    // Extract the certificate from the response
    let ldev_cert_der = ldev_cert_resp.data().unwrap();
    let ldev_cert = openssl::x509::X509::from_der(ldev_cert_der).unwrap();
    let ldev_cert_txt = String::from_utf8(ldev_cert.to_text().unwrap()).unwrap();

    // To update the ldev cert testdata:
    // std::fs::write("tests/caliptra_integration_tests/smoke_testdata/ldevid_cert.txt", &ldev_cert_txt).unwrap();
    // std::fs::write("tests/caliptra_integration_tests/smoke_testdata/ldevid_cert.der", ldev_cert_der).unwrap();

    assert_eq!(
        ldev_cert_txt.as_str(),
        include_str!("smoke_testdata/ldevid_cert.txt")
    );
    assert_eq!(
        ldev_cert_der,
        include_bytes!("smoke_testdata/ldevid_cert.der")
    );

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
    assert!(expected_ldevid_key
        .derive_public_key()
        .public_eq(&ldev_pubkey));

    println!("ldev-cert: {}", ldev_cert_txt);

    // Execute command
    let fmc_alias_cert_resp = hw
        .mailbox_execute_req(GetFmcAliasCertReq::default())
        .unwrap();

    // Extract the certificate from the response
    let fmc_alias_cert_der = fmc_alias_cert_resp.data().unwrap();
    let fmc_alias_cert = openssl::x509::X509::from_der(fmc_alias_cert_der).unwrap();

    println!(
        "fmc-alias cert: {}",
        String::from_utf8_lossy(&fmc_alias_cert.to_text().unwrap())
    );

    let mut hasher = Sha384::new();
    hasher.update(&[security_state.device_lifecycle() as u8]);
    hasher.update(&[security_state.debug_locked() as u8]);
    hasher.update(&[fuses.anti_rollback_disable as u8]);
    hasher.update(/*ecc_vendor_pk_index=*/ &[0u8]); // No keys are revoked
    hasher.update(&[image.manifest.header.vendor_lms_pub_key_idx as u8]);
    hasher.update(&[fuses.lms_verify as u8]);
    hasher.update(&[true as u8]);
    hasher.update(&vendor_pk_hash);
    hasher.update(&owner_pk_hash);
    let device_info_hash = hasher.finish();

    let dice_tcb_info = DiceTcbInfo::find_multiple_in_cert(fmc_alias_cert_der).unwrap();
    assert_eq!(
        dice_tcb_info,
        [
            DiceTcbInfo {
                vendor: get_rom_test_params().tcb_info_vendor.map(String::from),
                model: get_rom_test_params()
                    .tcb_device_info_model
                    .map(String::from),
                // This is from the SVN in the fuses (7 bits set)
                svn: Some(0x107),
                fwids: vec![DiceFwid {
                    hash_alg: asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 2),
                    digest: device_info_hash.to_vec(),
                }],

                flags: get_rom_test_params().tcb_info_flags,
                ty: Some(b"DEVICE_INFO".to_vec()),
                ..Default::default()
            },
            DiceTcbInfo {
                vendor: get_rom_test_params().tcb_info_vendor.map(String::from),
                model: get_rom_test_params().tcb_fmc_info_model.map(String::from),
                // This is from the SVN in the image (9)
                svn: Some(0x109),
                fwids: vec![DiceFwid {
                    // FMC
                    hash_alg: asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 2),
                    digest: swap_word_bytes(&image.manifest.fmc.digest)
                        .as_bytes()
                        .to_vec(),
                }],
                ty: Some(b"FMC_INFO".to_vec()),
                ..Default::default()
            },
        ]
    );

    let expected_fmc_alias_key = FmcAliasKey::derive(
        &Pcr0::derive(&Pcr0Input {
            security_state,
            fuse_anti_rollback_disable: false,
            vendor_pub_key_hash: vendor_pk_hash_words,
            owner_pub_key_hash: owner_pk_hash_words,
            owner_pub_key_hash_from_fuses: true,
            ecc_vendor_pub_key_index: image.manifest.preamble.vendor_ecc_pub_key_idx,
            fmc_digest: image.manifest.fmc.digest,
            fmc_svn: image.manifest.fmc.svn,
            // This is from the SVN in the fuses (7 bits set)
            fmc_fuse_svn: 7,
            lms_vendor_pub_key_index: image.manifest.header.vendor_lms_pub_key_idx,
            rom_verify_config: 1, // RomVerifyConfig::EcdsaAndLms
        }),
        &expected_ldevid_key,
    );

    // Check that the fmc-alias key has all the pcr0 input above mixed into it
    // If a firmware change causes this assertion to fail, it is likely that the
    // logic in the ROM that update PCR0 has changed. Ensure this is
    // intentional, and then make the same change to
    // caliptra_test::Pcr0Input::derive_pcr0().
    assert!(expected_fmc_alias_key
        .derive_public_key()
        .public_eq(&fmc_alias_cert.public_key().unwrap()));

    assert!(
        fmc_alias_cert.verify(&ldev_pubkey).unwrap(),
        "fmc_alias cert failed to validate with ldev pubkey"
    );

    let fmc_alias_pubkey = fmc_alias_cert.public_key().unwrap();

    // Validate the fmc-alias fields (this are redacted in the testdata because they can change):
    assert_eq!(
        fmc_alias_cert
            .serial_number()
            .to_bn()
            .unwrap()
            .to_vec_padded(20)
            .unwrap(),
        derive::cert_serial_number(&fmc_alias_pubkey)
    );
    assert_eq!(
        fmc_alias_cert.subject_key_id().unwrap().as_slice(),
        derive::key_id(&fmc_alias_pubkey),
    );
    assert_eq!(
        fmc_alias_cert.authority_key_id().unwrap().as_slice(),
        ldev_cert.subject_key_id().unwrap().as_slice(),
    );
    assert_eq!(
        &fmc_alias_cert
            .subject_name()
            .entries_by_nid(Nid::SERIALNUMBER)
            .unwrap_single()
            .data()
            .as_utf8()
            .unwrap()[..],
        derive::serial_number_str(&fmc_alias_pubkey)
    );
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

    {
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
        // std::fs::write(format!("{}/fmc_alias_cert_redacted.txt", get_rom_test_params().testdata_path), &fmc_alias_cert_redacted_txt).unwrap();
        // std::fs::write(format!("{}/fmc_alias_cert_redacted.der", get_rom_test_params().testdata_path), &fmc_alias_cert_redacted_der).unwrap();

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
    let fmc_alias_csr_resp: caliptra_api::mailbox::GetFmcAliasCsrResp = hw
        .mailbox_execute_req(GetFmcAliasCsrReq::default())
        .unwrap();

    // Extract the CSR from the response
    let fmc_alias_csr_der = fmc_alias_csr_resp.data().unwrap();
    let fmc_alias_csr = openssl::x509::X509Req::from_der(fmc_alias_csr_der).unwrap();

    println!(
        "fmc-alias csr: {}",
        String::from_utf8_lossy(&fmc_alias_csr.to_text().unwrap())
    );

    // Validate TCB info
    let dice_tcb_info = DiceTcbInfo::find_multiple_in_csr(fmc_alias_csr_der).unwrap();
    // Use similar TCB info from FMC Alias cert
    // (Some fields may differ from older ROMs. Use latest version of these changed params.)
    assert_eq!(
        dice_tcb_info,
        [
            DiceTcbInfo {
                vendor: ROM_LATEST_TEST_PARAMS.tcb_info_vendor.map(String::from),
                model: ROM_LATEST_TEST_PARAMS
                    .tcb_device_info_model
                    .map(String::from),
                // This is from the SVN in the fuses (7 bits set)
                svn: Some(0x107),
                fwids: vec![DiceFwid {
                    hash_alg: asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 2),
                    digest: device_info_hash.to_vec(),
                }],

                flags: ROM_LATEST_TEST_PARAMS.tcb_info_flags,
                ty: Some(b"DEVICE_INFO".to_vec()),
                ..Default::default()
            },
            DiceTcbInfo {
                vendor: ROM_LATEST_TEST_PARAMS.tcb_info_vendor.map(String::from),
                model: ROM_LATEST_TEST_PARAMS.tcb_fmc_info_model.map(String::from),
                // This is from the SVN in the image (9)
                svn: Some(0x109),
                fwids: vec![DiceFwid {
                    // FMC
                    hash_alg: asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 2),
                    digest: swap_word_bytes(&image.manifest.fmc.digest)
                        .as_bytes()
                        .to_vec(),
                }],
                ty: Some(b"FMC_INFO".to_vec()),
                ..Default::default()
            },
        ]
    );

    // Use the same expected public key from FMC Alias cert
    assert!(expected_fmc_alias_key
        .derive_public_key()
        .public_eq(&fmc_alias_csr.public_key().unwrap()));
    assert!(
        fmc_alias_csr.verify(&fmc_alias_pubkey).unwrap(),
        "fmc_alias csr failed to validate with fmc alias pubkey"
    );

    // Validate the fmc-alias CSR fields that are redacted in the testdata because they can change:
    assert_eq!(
        &fmc_alias_csr
            .subject_name()
            .entries_by_nid(Nid::SERIALNUMBER)
            .unwrap_single()
            .data()
            .as_utf8()
            .unwrap()[..],
        derive::serial_number_str(&fmc_alias_pubkey),
    );

    {
        // When comparing fmc-alias CSR golden-data, redact fields that will change
        let fmc_alias_csr_redacted_der = redact_csr(fmc_alias_csr_der);
        let fmc_alias_csr_redacted =
            openssl::x509::X509Req::from_der(&fmc_alias_csr_redacted_der).unwrap();
        let fmc_alias_csr_redacted_txt =
            String::from_utf8(fmc_alias_csr_redacted.to_text().unwrap()).unwrap();

        // To update the CSR testdata:
        // std::fs::write("tests/caliptra_integration_tests/smoke_testdata/fmc_alias_csr.txt", &fmc_alias_csr_redacted_txt).unwrap();
        // std::fs::write("tests/caliptra_integration_tests/smoke_testdata/fmc_alias_csr.der", &fmc_alias_csr_redacted_der).unwrap();

        assert_eq!(
            fmc_alias_csr_redacted_txt.as_str(),
            include_str!("smoke_testdata/fmc_alias_csr.txt")
        );
        assert_eq!(
            fmc_alias_csr_redacted_der,
            include_bytes!("smoke_testdata/fmc_alias_csr.der")
        );
    }

    // Get the RT Alias Cert so we can verify it
    let rt_alias_cert_resp = hw
        .mailbox_execute_req(GetRtAliasCertReq::default())
        .unwrap();

    // Extract the certificate from the response
    let rt_alias_cert_der = rt_alias_cert_resp.data().unwrap();
    let rt_alias_cert = openssl::x509::X509::from_der(rt_alias_cert_der).unwrap();
    let rt_alias_cert_txt = String::from_utf8(rt_alias_cert.to_text().unwrap()).unwrap();

    println!(
        "Manifest digest is {:02x?}",
        image.manifest.runtime.digest.as_bytes()
    );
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
    assert!(expected_rt_alias_key
        .derive_public_key()
        .public_eq(&rt_alias_cert.public_key().unwrap()));

    println!("rt-alias cert: {rt_alias_cert_txt}");

    assert!(
        rt_alias_cert.verify(&fmc_alias_pubkey).unwrap(),
        "rt_alias cert failed to validate with fmc_alias pubkey"
    );

    let rt_alias_pubkey = rt_alias_cert.public_key().unwrap();

    let rt_dice_tcb_info = DiceTcbInfo::find_single_in_cert(rt_alias_cert_der).unwrap();
    assert_eq!(
        rt_dice_tcb_info,
        Some(DiceTcbInfo {
            vendor: None,
            model: None,
            svn: Some(0x100),
            fwids: vec![DiceFwid {
                // RT
                hash_alg: asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 2),
                digest: swap_word_bytes(&image.manifest.runtime.digest)
                    .as_bytes()
                    .to_vec(),
            },],
            ty: Some(b"RT_INFO".to_vec()),
            ..Default::default()
        }),
    );

    // Validate the rt-alias fields (this are redacted in the testdata because they can change):
    assert_eq!(
        rt_alias_cert
            .serial_number()
            .to_bn()
            .unwrap()
            .to_vec_padded(20)
            .unwrap(),
        derive::cert_serial_number(&rt_alias_pubkey)
    );
    assert_eq!(
        rt_alias_cert.subject_key_id().unwrap().as_slice(),
        derive::key_id(&rt_alias_pubkey),
    );
    assert_eq!(
        rt_alias_cert.authority_key_id().unwrap().as_slice(),
        fmc_alias_cert.subject_key_id().unwrap().as_slice(),
    );
    assert_eq!(
        &rt_alias_cert
            .subject_name()
            .entries_by_nid(Nid::SERIALNUMBER)
            .unwrap_single()
            .data()
            .as_utf8()
            .unwrap()[..],
        derive::serial_number_str(&rt_alias_pubkey)
    );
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

    {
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
        // std::fs::write("tests/caliptra_integration_tests/smoke_testdata/rt_alias_cert_redacted.txt", &rt_alias_cert_redacted_txt).unwrap();
        // std::fs::write("tests/caliptra_integration_tests/smoke_testdata/rt_alias_cert_redacted.der", &rt_alias_cert_redacted_der).unwrap();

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
            fmc_svn: 10,
            app_version: 2,
            ..Default::default()
        },
    )
    .unwrap();

    // Hitlessly update to the no-uart application firmware
    hw.upload_firmware(&image2.to_bytes().unwrap()).unwrap();

    // Make sure the ldevid cert hasn't changed
    let ldev_cert_resp2 = hw.mailbox_execute_req(GetLdevCertReq::default()).unwrap();
    assert_eq!(ldev_cert_resp2.data(), ldev_cert_resp.data());

    // Make sure the fmcalias cert hasn't changed
    let fmc_alias_cert_resp2 = hw
        .mailbox_execute_req(GetFmcAliasCertReq::default())
        .unwrap();
    assert_eq!(fmc_alias_cert_resp2.data(), fmc_alias_cert_resp.data());

    let rt_alias_cert2_resp = hw
        .mailbox_execute_req(GetRtAliasCertReq::default())
        .unwrap();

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
        "rt_alias cert failed to validate with fmc_alias pubkey"
    );

    let rt_alias_pubkey2 = rt_alias_cert2.public_key().unwrap();

    let rt_dice_tcb_info2 = DiceTcbInfo::find_single_in_cert(rt_alias_cert2_der).unwrap();
    assert_eq!(
        rt_dice_tcb_info2,
        Some(DiceTcbInfo {
            vendor: None,
            model: None,
            svn: Some(0x100),
            fwids: vec![DiceFwid {
                // FMC
                hash_alg: asn1::oid!(2, 16, 840, 1, 101, 3, 4, 2, 2),
                digest: swap_word_bytes(&image2.manifest.runtime.digest)
                    .as_bytes()
                    .to_vec(),
            },],
            ty: Some(b"RT_INFO".to_vec()),
            ..Default::default()
        }),
    );

    // Validate the rt-alias fields (this are redacted in the testdata because they can change):
    assert_eq!(
        rt_alias_cert2
            .serial_number()
            .to_bn()
            .unwrap()
            .to_vec_padded(20)
            .unwrap(),
        derive::cert_serial_number(&rt_alias_pubkey2)
    );
    assert_eq!(
        rt_alias_cert2.subject_key_id().unwrap().as_slice(),
        derive::key_id(&rt_alias_pubkey2),
    );
    assert_eq!(
        rt_alias_cert2.authority_key_id().unwrap().as_slice(),
        fmc_alias_cert.subject_key_id().unwrap().as_slice(),
    );
    assert_eq!(
        &rt_alias_cert2
            .subject_name()
            .entries_by_nid(Nid::SERIALNUMBER)
            .unwrap_single()
            .data()
            .as_utf8()
            .unwrap()[..],
        derive::serial_number_str(&rt_alias_pubkey2)
    );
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

    {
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
}

#[test]
fn test_rt_wdt_timeout() {
    // There is too much jitter in the fpga_realtime TRNG response timing to hit
    // the window of time where the RT is running but hasn't yet reset the
    // watchdog as part of the runtime event loop.
    #![cfg_attr(feature = "fpga_realtime", ignore)]

    const RUNTIME_BOOT_STATUS_READY: u32 = 0x600;

    let rom = caliptra_builder::rom_for_fw_integration_tests().unwrap();

    // Boot in debug mode to capture timestamps by boot status.
    let security_state = *caliptra_hw_model::SecurityState::default().set_debug_locked(false);
    let init_params = caliptra_hw_model::InitParams {
        rom: &rom,
        security_state,
        itrng_nibbles: Box::new(RandomNibbles(StdRng::seed_from_u64(0))),
        etrng_responses: Box::new(RandomEtrngResponses(StdRng::seed_from_u64(0))),
        ..Default::default()
    };

    let image = caliptra_builder::build_and_sign_image(
        &FMC_WITH_UART,
        &APP_WITH_UART,
        ImageOptions::default(),
    )
    .unwrap();

    let mut hw = caliptra_hw_model::new(init_params, BootParams::default()).unwrap();

    // WDT started shortly before KATs are started.
    hw.step_until_boot_status(u32::from(RomBootStatus::KatStarted), true);
    let wdt_start = hw.output().sink().now();

    hw.upload_firmware(&image.to_bytes().unwrap()).unwrap();

    hw.step_until_boot_status(RUNTIME_BOOT_STATUS_READY, true);
    let fmc_target = hw.output().sink().now();

    let rt_wdt_timeout_cycles = fmc_target - wdt_start - 5_000;
    drop(hw);

    let security_state = *caliptra_hw_model::SecurityState::default().set_debug_locked(true);
    let init_params = caliptra_hw_model::InitParams {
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

    let mut hw = run_test(None, None, Some(init_params), Some(boot_params));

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
    const RTALIAS_BOOT_STATUS_BASE: u32 = 0x400;

    let rom = caliptra_builder::rom_for_fw_integration_tests().unwrap();

    // Boot in debug mode to capture timestamps by boot status.
    let security_state = *caliptra_hw_model::SecurityState::default().set_debug_locked(false);
    let init_params = caliptra_hw_model::InitParams {
        rom: &rom,
        security_state,
        itrng_nibbles: Box::new(RandomNibbles(StdRng::seed_from_u64(0))),
        etrng_responses: Box::new(RandomEtrngResponses(StdRng::seed_from_u64(0))),
        ..Default::default()
    };

    let image = caliptra_builder::build_and_sign_image(
        &FMC_WITH_UART,
        &APP_WITH_UART,
        ImageOptions::default(),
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

    hw.upload_firmware(&image.to_bytes().unwrap()).unwrap();

    hw.step_until_boot_status(RTALIAS_BOOT_STATUS_BASE, true);
    let fmc_target = hw.output().sink().now();

    let fmc_wdt_timeout_cycles = fmc_target - wdt_start;
    drop(hw);

    let security_state = *caliptra_hw_model::SecurityState::default().set_debug_locked(true);
    let init_params = caliptra_hw_model::InitParams {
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

    let mut hw = caliptra_test::run_test(None, None, Some(init_params), Some(boot_params));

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
