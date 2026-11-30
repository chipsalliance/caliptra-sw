// Licensed under the Apache-2.0 license

use caliptra_api::SocManager;
use caliptra_builder::{firmware, ImageOptions};
use caliptra_common::mailbox_api::{CommandId, GetLdevCertResp, MailboxReqHeader};
use caliptra_drivers::{IdevidCertAttr, InitDevIdCsrEnvelope, MfgFlags, X509KeyIdAlgo};
use caliptra_hw_model::{
    BootParams, DefaultHwModel, DeviceLifecycle, Fuses, HwModel, InitParams, SecurityState,
};
use caliptra_image_types::{FwVerificationPqcKeyType, ImageBundle};
use openssl::pkey::{PKey, Public};
use openssl::x509::X509;
use openssl::{hash::MessageDigest, sign::Signer};
use openssl::{rand::rand_bytes, x509::X509Req};
use zerocopy::IntoBytes;

use crate::helpers;

const ROM_READY_FOR_FW_PROCESSOR: u32 = 70;

fn generate_csr_envelop(
    hw: &mut DefaultHwModel,
    image_bundle: &ImageBundle,
    pqc_key_type: FwVerificationPqcKeyType,
) -> InitDevIdCsrEnvelope {
    // GENERATE_IDEVID_CSR is latched via BootParams when the model is built, so
    // ROM sees it before sampling it during cold reset.

    // Download the CSR Envelope from the mailbox.
    let csr_envelop = helpers::get_csr_envelop(hw).unwrap();

    // Wait for uploading firmware. Bound the waits so a failed boot fails fast
    // instead of hanging until the harness timeout (boot is well under 30M
    // cycles).
    const MAX_WAIT_CYCLES: u32 = 30_000_000;
    hw.assert_end_of_stash();
    hw.step_until_or_timeout("ready_for_mb_processing", MAX_WAIT_CYCLES, |m| {
        m.soc_ifc()
            .cptra_flow_status()
            .read()
            .ready_for_mb_processing()
    });
    helpers::test_upload_firmware(hw, &image_bundle.to_bytes().unwrap(), pqc_key_type);

    hw.step_until_or_timeout("ready_for_runtime", MAX_WAIT_CYCLES, |m| {
        m.soc_ifc().cptra_flow_status().read().ready_for_runtime()
    });

    let output = hw.output().take(usize::MAX);
    if crate::helpers::rom_from_env() == &firmware::ROM_WITH_UART {
        let csr_str = helpers::get_data("[idev] ECC CSR = ", &output);
        let uploaded = hex::decode(csr_str).unwrap();
        assert_eq!(
            uploaded,
            &csr_envelop.ecc_csr.csr[..csr_envelop.ecc_csr.csr_len as usize]
        );
    }
    csr_envelop
}

#[test]
fn test_generate_csr_envelop() {
    for pqc_key_type in helpers::PQC_KEY_TYPE.iter() {
        let image_options = ImageOptions {
            pqc_key_type: *pqc_key_type,
            ..Default::default()
        };
        let fuses = Fuses {
            fuse_pqc_key_type: *pqc_key_type as u32,
            ..Default::default()
        };
        let (mut hw, image_bundle) = helpers::build_hw_model_and_image_bundle_with_mfg_flags(
            fuses,
            image_options,
            MfgFlags::GENERATE_IDEVID_CSR,
        );
        generate_csr_envelop(&mut hw, &image_bundle, *pqc_key_type);
    }
}

#[test]
fn test_idev_subj_key_id_algo() {
    for pqc_key_type in helpers::PQC_KEY_TYPE.iter() {
        let image_options = ImageOptions {
            pqc_key_type: *pqc_key_type,
            ..Default::default()
        };
        for algo in 0..(X509KeyIdAlgo::Fuse as u32 + 1) {
            let mut fuses = Fuses {
                fuse_pqc_key_type: *pqc_key_type as u32,
                ..Default::default()
            };
            fuses.idevid_cert_attr[IdevidCertAttr::Flags as usize] = algo;

            let (mut hw, _image_bundle) =
                helpers::build_hw_model_and_image_bundle(fuses, image_options.clone());

            hw.step_until_boot_status(ROM_READY_FOR_FW_PROCESSOR, true);
        }
    }
}

fn fuses_with_random_uds() -> Fuses {
    const UDS_LEN: usize = core::mem::size_of::<u32>() * 16;
    let mut uds_bytes = [0; UDS_LEN];
    rand_bytes(&mut uds_bytes).unwrap();
    let mut uds_seed = [0u32; 16];

    for (word, bytes) in uds_seed.iter_mut().zip(uds_bytes.chunks_exact(4)) {
        *word = u32::from_be_bytes(bytes.try_into().unwrap());
    }
    Fuses {
        uds_seed,
        ..Default::default()
    }
}

#[test]
fn test_generate_csr_envelop_stress() {
    for pqc_key_type in helpers::PQC_KEY_TYPE.iter() {
        let image_options = ImageOptions {
            pqc_key_type: *pqc_key_type,
            ..Default::default()
        };
        let num_tests = if cfg!(feature = "slow_tests") { 50 } else { 1 };

        for _ in 0..num_tests {
            let mut fuses = fuses_with_random_uds();
            fuses.fuse_pqc_key_type = *pqc_key_type as u32;
            let (mut hw, image_bundle) = helpers::build_hw_model_and_image_bundle_with_mfg_flags(
                fuses.clone(),
                image_options.clone(),
                MfgFlags::GENERATE_IDEVID_CSR,
            );

            let csr_envelop = generate_csr_envelop(&mut hw, &image_bundle, *pqc_key_type);

            // Ensure ECC CSR is valid X.509
            let req =
                X509Req::from_der(&csr_envelop.ecc_csr.csr[..csr_envelop.ecc_csr.csr_len as usize])
                    .unwrap_or_else(|_| {
                        panic!(
                            "Failed to create a valid X509 cert with UDS seed {:?}",
                            fuses.uds_seed
                        )
                    });
            let idevid_pubkey = req.public_key().unwrap();
            assert!(
                req.verify(&idevid_pubkey).unwrap(),
                "Invalid public key. Unable to verify CSR with UDS seed {:?}",
                fuses.uds_seed
            );

            let ldev_cert = verify_key(
                &mut hw,
                u32::from(CommandId::GET_LDEV_ECC384_CERT),
                &idevid_pubkey,
                &fuses.uds_seed,
            );
            let fmc_cert = verify_key(
                &mut hw,
                u32::from(CommandId::GET_FMC_ALIAS_ECC384_CERT),
                &ldev_cert.public_key().unwrap(),
                &fuses.uds_seed,
            );
            let _rt_cert = verify_key(
                &mut hw,
                u32::from(CommandId::GET_RT_ALIAS_ECC384_CERT),
                &fmc_cert.public_key().unwrap(),
                &fuses.uds_seed,
            );
        }
    }
}

fn assert_csr_hmac_key_locked(hw: &mut DefaultHwModel, reset: &str) {
    let security_state = hw.soc_ifc().cptra_security_state().read();
    assert!(
        security_state.device_lifecycle().manufacturing(),
        "CSR key coverage requires Manufacturing lifecycle"
    );
    assert!(
        security_state.debug_locked(),
        "CSR key coverage requires debug-locked hardware"
    );
    let response = hw.mailbox_execute(0x1000_0013, &[]).unwrap().unwrap();
    assert_eq!(response.len(), 72, "{reset} reset CSR HMAC response size");
    assert_eq!(
        u32::from_le_bytes(response[..4].try_into().unwrap()),
        1,
        "CSR HMAC key must be locked before FMC after {reset} reset"
    );
    assert_eq!(
        u32::from_le_bytes(response[4..8].try_into().unwrap()),
        1,
        "FMC must not clear the CSR HMAC key lock after {reset} reset"
    );

    let tag: Vec<u8> = response[8..]
        .chunks_exact(4)
        .flat_map(|word| u32::from_le_bytes(word.try_into().unwrap()).to_be_bytes())
        .collect();
    let key = PKey::hmac(&[0; 64]).unwrap();
    let mut signer = Signer::new(MessageDigest::sha512(), &key).unwrap();
    signer.update(b"CSR HMAC key lock").unwrap();
    assert_eq!(
        tag,
        signer.sign_to_vec().unwrap(),
        "FMC CSR-mode HMAC must use a zero key after {reset} reset"
    );
}

#[test]
fn test_csr_hmac_key_lock_across_resets() {
    let rom = caliptra_builder::build_firmware_rom(helpers::rom_from_env()).unwrap();
    let image_bundle = caliptra_builder::build_and_sign_image(
        &firmware::rom_tests::TEST_FMC_INTERACTIVE,
        &firmware::APP_WITH_UART_FPGA,
        ImageOptions {
            pqc_key_type: FwVerificationPqcKeyType::MLDSA,
            ..Default::default()
        },
    )
    .unwrap();
    let (vendor_pk_desc_hash, owner_pk_hash) =
        caliptra_test::image_pk_desc_hash(&image_bundle.manifest);
    let image = image_bundle.to_bytes().unwrap();
    let mut hw = caliptra_hw_model::new_unbooted(InitParams {
        rom: &rom,
        security_state: *SecurityState::default()
            .set_device_lifecycle(DeviceLifecycle::Manufacturing)
            .set_debug_locked(true),
        fuses: Fuses {
            fuse_pqc_key_type: 1,
            life_cycle: DeviceLifecycle::Manufacturing,
            vendor_pk_hash: vendor_pk_desc_hash,
            owner_pk_hash,
            ..Default::default()
        },
        subsystem_mode: cfg!(feature = "fpga_subsystem"),
        ..Default::default()
    })
    .unwrap();

    hw.output().set_search_term("Running Caliptra FMC");
    hw.boot(BootParams {
        fw_image: Some(&image),
        ..Default::default()
    })
    .unwrap();
    hw.step_until(|m| m.output().search_matched());
    assert_csr_hmac_key_locked(&mut hw, "cold");

    hw.output().set_search_term("Running Caliptra FMC");
    hw.start_mailbox_execute(CommandId::FIRMWARE_LOAD.into(), &image)
        .unwrap();
    assert_eq!(hw.finish_mailbox_execute(), Ok(None));
    hw.step_until(|m| m.output().search_matched());
    assert_csr_hmac_key_locked(&mut hw, "update");

    hw.output().set_search_term("Running Caliptra FMC");
    hw.warm_reset_flow().unwrap();
    hw.step_until(|m| m.output().search_matched());
    assert_csr_hmac_key_locked(&mut hw, "warm");
}

fn verify_key(
    hw: &mut DefaultHwModel,
    cmd_id: u32,
    pubkey: &PKey<Public>,
    test_uds: &[u32; 16],
) -> X509 {
    let payload = MailboxReqHeader {
        chksum: caliptra_common::checksum::calc_checksum(cmd_id, &[]),
    };

    // Execute the command
    let resp = hw
        .mailbox_execute(cmd_id, payload.as_bytes())
        .unwrap()
        .unwrap();

    assert!(resp.len() <= std::mem::size_of::<GetLdevCertResp>());
    let mut cert_resp = GetLdevCertResp::default();
    cert_resp.as_mut_bytes()[..resp.len()].copy_from_slice(&resp);

    // Extract the certificate from the response
    let cert_der = &cert_resp.data[..(cert_resp.data_size as usize)];
    let cert = openssl::x509::X509::from_der(cert_der).unwrap();

    assert!(
        cert.verify(pubkey).unwrap(),
        "{:?} cert failed to validate with {:?} pubkey with UDS: {test_uds:?}",
        cert.subject_name(),
        cert.issuer_name(),
    );

    cert
}
