// Licensed under the Apache-2.0 license

#![allow(clippy::result_large_err)]

use crate::common::{
    run_rt_test, run_rt_test_pqc, soc_manifest_measurements, RuntimeTestArgs, PQC_KEY_TYPE,
};
use crate::test_info::get_fwinfo_allow_attestation_disabled;
use crate::test_set_auth_manifest::{
    create_auth_manifest_with_metadata, create_ueid_bound_manifest, DEVICE_UEID, UEID_BOUND_FLAGS,
};
use caliptra_auth_man_gen::default_test_manifest::create_test_auth_manifest_with_config;
use caliptra_auth_man_gen::{
    AuthManifestGenerator, AuthManifestGeneratorConfig, AuthManifestGeneratorKeyConfig,
};
use caliptra_auth_man_types::{
    AuthManifestFlags, AuthManifestImageMetadata, AuthManifestPrivKeysConfig,
    AuthManifestPubKeysConfig, AuthorizationManifest, ImageMetadataFlags, AUTH_MANIFEST_UEID_LEN,
};
use caliptra_common::mailbox_api::{
    CommandId, FwInfoResp, MailboxReq, MailboxReqHeader, QuotePcrsEcc384Req, QuotePcrsEcc384Resp,
    SetAuthManifestReq,
};
use caliptra_drivers::DmaRecovery;
#[cfg(not(feature = "fpga_subsystem"))]
use caliptra_emu_bus::{Device, EventData};
use caliptra_error::CaliptraError;
use caliptra_hw_model::{DefaultHwModel, HwModel, InitParams};
use caliptra_image_crypto::OsslCrypto as Crypto;
use caliptra_image_fake_keys::*;
use caliptra_image_gen::from_hw_format;
use caliptra_image_gen::ImageGeneratorCrypto;
use caliptra_image_types::FwVerificationPqcKeyType;
use sha2::{Digest, Sha384};
use zerocopy::{FromBytes, IntoBytes};

const RT_READY_FOR_COMMANDS: u32 = 0x600;
const PCR_ID_STASH_MEASUREMENT: usize = 31;
const DISABLE_VENDOR_DEBUG_IMAGES: u32 = 1 << 31;

#[derive(asn1::Asn1Read)]
struct Fwid<'a> {
    _hash_alg: asn1::ObjectIdentifier,
    digest: &'a [u8],
}

#[derive(asn1::Asn1Read)]
struct IntegrityRegister<'a> {
    #[implicit(0)]
    _register_name: Option<asn1::IA5String<'a>>,
    #[implicit(1)]
    _register_num: Option<u64>,
    #[implicit(2)]
    _register_digests: Option<asn1::SequenceOf<'a, Fwid<'a>>>,
}

#[derive(asn1::Asn1Read)]
struct TcbInfo<'a> {
    #[implicit(0)]
    _vendor: Option<asn1::Utf8String<'a>>,
    #[implicit(1)]
    _model: Option<asn1::Utf8String<'a>>,
    #[implicit(2)]
    _version: Option<asn1::Utf8String<'a>>,
    #[implicit(3)]
    svn: Option<u64>,
    #[implicit(4)]
    _layer: Option<u64>,
    #[implicit(5)]
    _index: Option<u64>,
    #[implicit(6)]
    fwids: Option<asn1::SequenceOf<'a, Fwid<'a>>>,
    #[implicit(7)]
    _flags: Option<asn1::BitString<'a>>,
    #[implicit(8)]
    _vendor_info: Option<&'a [u8]>,
    #[implicit(9)]
    tci_type: Option<&'a [u8]>,
    #[implicit(10)]
    _operational_flags_mask: Option<asn1::BitString<'a>>,
    #[implicit(11)]
    _integrity_registers: Option<asn1::SequenceOf<'a, IntegrityRegister<'a>>>,
}

struct TcbSnapshot {
    tci_type: [u8; 4],
    svn: Option<u64>,
    digest: Option<[u8; 48]>,
}

fn sha384_digest(data: &[u8]) -> [u8; 48] {
    Sha384::digest(data).into()
}

fn create_recovery_auth_manifest(
    mcu_fw: &[u8],
    manifest_flags: AuthManifestFlags,
    ueid: Option<&[u8; AUTH_MANIFEST_UEID_LEN]>,
    pqc_key_type: FwVerificationPqcKeyType,
) -> AuthorizationManifest {
    let mut image_flags = ImageMetadataFlags(0);
    image_flags.set_image_source(1);
    let mut metadata = vec![AuthManifestImageMetadata {
        fw_id: 2,
        flags: image_flags.0,
        digest: sha384_digest(mcu_fw),
        ..Default::default()
    }];
    metadata.extend(ueid.map(AuthManifestImageMetadata::new_ueid));
    create_test_auth_manifest_with_config(
        metadata,
        manifest_flags,
        pqc_key_type,
        0,
        Crypto::default(),
    )
}

fn somv_measurement(manifest: &AuthorizationManifest) -> [u8; 48] {
    soc_manifest_measurements(manifest).0
}

fn somo_measurement(manifest: &AuthorizationManifest) -> [u8; 48] {
    soc_manifest_measurements(manifest).1
}

fn create_auth_manifest_with_alt_owner_keys(
    image_metadata_list: Vec<AuthManifestImageMetadata>,
    pqc_key_type: FwVerificationPqcKeyType,
    svn: u32,
) -> AuthorizationManifest {
    let vendor_fw_key_info = Some(AuthManifestGeneratorKeyConfig {
        pub_keys: AuthManifestPubKeysConfig {
            ecc_pub_key: VENDOR_ECC_KEY_0_PUBLIC,
            lms_pub_key: VENDOR_LMS_KEY_0_PUBLIC,
            mldsa_pub_key: VENDOR_MLDSA_KEY_0_PUBLIC,
        },
        priv_keys: Some(AuthManifestPrivKeysConfig {
            ecc_priv_key: VENDOR_ECC_KEY_0_PRIVATE,
            lms_priv_key: VENDOR_LMS_KEY_0_PRIVATE,
            mldsa_priv_key: VENDOR_MLDSA_KEY_0_PRIVATE,
        }),
    });
    let vendor_man_key_info = Some(AuthManifestGeneratorKeyConfig {
        pub_keys: AuthManifestPubKeysConfig {
            ecc_pub_key: VENDOR_ECC_KEY_1_PUBLIC,
            lms_pub_key: VENDOR_LMS_KEY_1_PUBLIC,
            mldsa_pub_key: VENDOR_MLDSA_KEY_1_PUBLIC,
        },
        priv_keys: Some(AuthManifestPrivKeysConfig {
            ecc_priv_key: VENDOR_ECC_KEY_1_PRIVATE,
            lms_priv_key: VENDOR_LMS_KEY_1_PRIVATE,
            mldsa_priv_key: VENDOR_MLDSA_KEY_1_PRIVATE,
        }),
    });
    let owner_fw_key_info = Some(AuthManifestGeneratorKeyConfig {
        pub_keys: AuthManifestPubKeysConfig {
            ecc_pub_key: OWNER_ECC_KEY_PUBLIC,
            lms_pub_key: OWNER_LMS_KEY_PUBLIC,
            mldsa_pub_key: OWNER_MLDSA_KEY_PUBLIC,
        },
        priv_keys: Some(AuthManifestPrivKeysConfig {
            ecc_priv_key: OWNER_ECC_KEY_PRIVATE,
            lms_priv_key: OWNER_LMS_KEY_PRIVATE,
            mldsa_priv_key: OWNER_MLDSA_KEY_PRIVATE,
        }),
    });
    let owner_man_key_info = Some(AuthManifestGeneratorKeyConfig {
        pub_keys: AuthManifestPubKeysConfig {
            ecc_pub_key: VENDOR_ECC_KEY_2_PUBLIC,
            lms_pub_key: VENDOR_LMS_KEY_2_PUBLIC,
            mldsa_pub_key: VENDOR_MLDSA_KEY_2_PUBLIC,
        },
        priv_keys: Some(AuthManifestPrivKeysConfig {
            ecc_priv_key: VENDOR_ECC_KEY_2_PRIVATE,
            lms_priv_key: VENDOR_LMS_KEY_2_PRIVATE,
            mldsa_priv_key: VENDOR_MLDSA_KEY_2_PRIVATE,
        }),
    });

    let gen = AuthManifestGenerator::new(Crypto::default());
    gen.generate(&AuthManifestGeneratorConfig {
        vendor_fw_key_info,
        vendor_man_key_info,
        owner_fw_key_info,
        owner_man_key_info,
        image_metadata_list,
        version: 1,
        flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
        pqc_key_type,
        svn,
    })
    .unwrap()
}

fn set_auth_manifest(model: &mut DefaultHwModel, manifest: &AuthorizationManifest) {
    let buf = manifest.as_bytes();
    let mut auth_manifest_slice = [0u8; SetAuthManifestReq::MAX_MAN_SIZE];
    auth_manifest_slice[..buf.len()].copy_from_slice(buf);

    let mut set_auth_manifest_cmd = MailboxReq::SetAuthManifest(SetAuthManifestReq {
        hdr: MailboxReqHeader { chksum: 0 },
        manifest_size: buf.len() as u32,
        manifest: auth_manifest_slice,
    });
    set_auth_manifest_cmd.populate_chksum().unwrap();

    model
        .mailbox_execute(
            u32::from(CommandId::SET_AUTH_MANIFEST),
            set_auth_manifest_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");
}

fn quote_pcr31(model: &mut DefaultHwModel) -> [u8; 48] {
    let mut cmd = MailboxReq::QuotePcrsEcc384(QuotePcrsEcc384Req {
        hdr: MailboxReqHeader { chksum: 0 },
        nonce: [0xf5; 32],
    });
    cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::QUOTE_PCRS_ECC384),
            cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");
    let resp = QuotePcrsEcc384Resp::read_from_bytes(resp.as_slice()).unwrap();
    resp.pcrs[PCR_ID_STASH_MEASUREMENT]
}

fn dpe_tcb_snapshots(model: &mut DefaultHwModel) -> Vec<TcbSnapshot> {
    use crate::common::{certify_key, CertifyKeyCommandNoRef, CreateCertifyKeyCmdArgs};
    use caliptra_dpe::{commands::CertifyKeyCommand, response::CertifyKeyResp};
    use x509_parser::{nom::Parser, prelude::*};

    let certify_key_cmd = &mut CertifyKeyCommandNoRef::new(CreateCertifyKeyCmdArgs {
        format: CertifyKeyCommand::FORMAT_X509,
        ..Default::default()
    });
    let CertifyKeyResp::P384(certify_key_resp) = certify_key(model, certify_key_cmd).unwrap()
    else {
        panic!("Wrong response type!");
    };
    let cert_bytes = &certify_key_resp.cert[..certify_key_resp.header.cert_size as usize];
    let (_, cert) = X509CertificateParser::new()
        .with_deep_parse_extensions(true)
        .parse(cert_bytes)
        .unwrap();
    let multi_tcb_info_oid = x509_parser::oid_registry::asn1_rs::oid!(2.23.133 .5 .4 .5);
    let ext = cert
        .get_extension_unique(&multi_tcb_info_oid)
        .unwrap()
        .expect("MultiTcbInfo extension missing");
    let parsed_tcb_infos = asn1::parse_single::<asn1::SequenceOf<TcbInfo>>(ext.value).unwrap();
    parsed_tcb_infos
        .filter_map(|mut tcb_info| {
            let tci_type: [u8; 4] = tcb_info.tci_type?.try_into().ok()?;
            let digest = tcb_info
                .fwids
                .as_mut()
                .and_then(|fwids| fwids.next().and_then(|fwid| fwid.digest.try_into().ok()));
            Some(TcbSnapshot {
                tci_type,
                svn: tcb_info.svn,
                digest,
            })
        })
        .collect()
}

fn find_tcb_snapshot<'a>(snapshots: &'a [TcbSnapshot], tci_type: &[u8; 4]) -> &'a TcbSnapshot {
    snapshots
        .iter()
        .find(|snapshot| snapshot.tci_type == *tci_type)
        .unwrap_or_else(|| {
            panic!(
                "{} TCB info missing",
                core::str::from_utf8(tci_type).unwrap()
            )
        })
}

/// The ROM and the runtime each clear the RECOVERY_CTRL Activate Recovery
/// Image field after an image lands. OCP Recovery 1.1 page 42 defines 0x0
/// DoNotActivate and 0xF Activate for that byte and nothing else, so a clear
/// writes one of the two and the Recovery Agent reads back a defined value.
///
/// The test boots `ROM_WITH_ACTIVATE_REC_IMG_CLEAR_0XF`, because the default
/// ROM still writes 0x1 to keep the frozen ROM image unchanged.
///
/// Emulator only: `recovery_ctrl_writes` is a `ModelEmulated` accessor.
#[cfg(not(any(
    feature = "verilator",
    feature = "fpga_realtime",
    feature = "fpga_subsystem"
)))]
#[test]
fn test_recovery_ctrl_activate_clear_writes_a_defined_value() {
    const ACTIVATE_SHIFT: u32 = 16;
    const ACTIVATE_MASK: u32 = 0xff;
    const DO_NOT_ACTIVATE: u32 = 0x0;
    const ACTIVATE: u32 = 0xf;
    // The two call sites the test covers: the ROM clears after the Caliptra
    // firmware image, the runtime after the SoC manifest. The length assert
    // checks that both clears ran before the value check reads them.
    const COVERED_CLEAR_SITES: usize = 2;

    let mcu_fw = vec![0x37u8; 256];
    const IMAGE_SOURCE_IN_REQUEST: u32 = 1;
    let mut flags = ImageMetadataFlags(0);
    flags.set_image_source(IMAGE_SOURCE_IN_REQUEST);
    let crypto = Crypto::default();
    let digest = from_hw_format(&crypto.sha384_digest(&mcu_fw).unwrap());
    let metadata = vec![AuthManifestImageMetadata {
        fw_id: 2,
        flags: flags.0,
        digest,
        ..Default::default()
    }];
    let soc_manifest = create_auth_manifest_with_metadata(metadata);
    let soc_manifest = soc_manifest.as_bytes();
    let mut args = RuntimeTestArgs::default();
    // TODO: once the Caliptra TAC approves a new frozen ROM image that writes
    // 0xF, boot the default ROM and drop the doc comment paragraph about
    // `ROM_WITH_ACTIVATE_REC_IMG_CLEAR_0XF`.
    let rom = caliptra_builder::build_firmware_rom(
        &caliptra_builder::firmware::ROM_WITH_ACTIVATE_REC_IMG_CLEAR_0XF,
    )
    .unwrap();
    args.init_params = Some(InitParams {
        rom: &rom,
        subsystem_mode: true,
        ..Default::default()
    });
    args.soc_manifest = Some(soc_manifest);
    args.mcu_fw_image = Some(&mcu_fw);
    let mut model = run_rt_test(args);
    model.step_until_boot_status(RT_READY_FOR_COMMANDS, true);

    let activate_values: Vec<u32> = model
        .recovery_ctrl_writes()
        .iter()
        .map(|word| (word >> ACTIVATE_SHIFT) & ACTIVATE_MASK)
        .collect();
    assert!(
        activate_values.len() >= COVERED_CLEAR_SITES,
        "expected the ROM and the runtime to each clear the activate field, got {activate_values:x?}"
    );
    for value in activate_values.iter() {
        assert!(
            *value == DO_NOT_ACTIVATE || *value == ACTIVATE,
            "RECOVERY_CTRL activate written as {value:#x}, which page 42 does not define; writes were {activate_values:x?}"
        );
    }
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_loads_mcu_fw() {
    // Test that the recovery flow runs and loads MCU's firmware

    let mcu_fw = vec![0x37u8; 256];
    const IMAGE_SOURCE_IN_REQUEST: u32 = 1;
    let mut flags = ImageMetadataFlags(0);
    flags.set_image_source(IMAGE_SOURCE_IN_REQUEST);
    let crypto = Crypto::default();
    let digest = from_hw_format(&crypto.sha384_digest(&mcu_fw).unwrap());
    let metadata = vec![AuthManifestImageMetadata {
        fw_id: 2,
        flags: flags.0,
        digest,
        ..Default::default()
    }];
    let soc_manifest = create_auth_manifest_with_metadata(metadata);
    let soc_manifest = soc_manifest.as_bytes();
    let mut args = RuntimeTestArgs::default();
    let rom = crate::common::rom_for_fw_integration_tests().unwrap();
    args.init_params = Some(InitParams {
        rom: &rom,
        subsystem_mode: true,
        ..Default::default()
    });
    args.soc_manifest = Some(soc_manifest);
    args.mcu_fw_image = Some(&mcu_fw);
    let mut model = run_rt_test(args);
    model.step_until_boot_status(RT_READY_FOR_COMMANDS, true);

    #[cfg(not(feature = "fpga_subsystem"))]
    {
        // check that we got an MCU write
        let events = model.events_from_caliptra();
        let mut found = false;
        for event in events {
            if event.dest == Device::MCU && matches!(event.event, EventData::MemoryWrite { .. }) {
                found = true;
                break;
            }
        }
        assert!(found);
    }
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_recovery_flow_reports_debug_auth_manifest() {
    let mcu_fw = vec![0x37u8; 256];
    let debug_flags = AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED | AuthManifestFlags::DEBUG_IMAGE;

    for pqc_key_type in PQC_KEY_TYPE {
        let soc_manifest = create_recovery_auth_manifest(&mcu_fw, debug_flags, None, pqc_key_type);
        let rom = crate::common::rom_for_fw_integration_tests().unwrap();
        let args = RuntimeTestArgs {
            init_params: Some(InitParams {
                rom: &rom,
                subsystem_mode: true,
                debug_intent: true,
                ..Default::default()
            }),
            subsystem_mode: true,
            debug_intent: true,
            soc_manifest: Some(soc_manifest.as_bytes()),
            mcu_fw_image: Some(&mcu_fw),
            ..Default::default()
        };
        let mut model = run_rt_test_pqc(args, pqc_key_type);
        model.step_until_boot_status(RT_READY_FOR_COMMANDS, true);

        assert_eq!(
            get_fwinfo_allow_attestation_disabled(&mut model).debug_policy,
            FwInfoResp::DEBUG_AUTH_MANIFEST_ACTIVE
        );
    }
}

#[cfg_attr(
    any(
        feature = "verilator",
        feature = "fpga_realtime",
        feature = "fpga_subsystem"
    ),
    ignore
)]
#[test]
fn test_recovery_flow_debug_auth_manifest_requires_debug_intent() {
    let mcu_fw = vec![0x37u8; 256];
    let debug_flags = AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED | AuthManifestFlags::DEBUG_IMAGE;

    for pqc_key_type in PQC_KEY_TYPE {
        let soc_manifest = create_recovery_auth_manifest(&mcu_fw, debug_flags, None, pqc_key_type);
        let rom = crate::common::rom_for_fw_integration_tests().unwrap();
        let args = RuntimeTestArgs {
            init_params: Some(InitParams {
                rom: &rom,
                subsystem_mode: true,
                debug_intent: false,
                ..Default::default()
            }),
            subsystem_mode: true,
            debug_intent: false,
            soc_manifest: Some(soc_manifest.as_bytes()),
            mcu_fw_image: Some(&mcu_fw),
            successful_reach_rt: false,
            ..Default::default()
        };
        let mut model = run_rt_test_pqc(args, pqc_key_type);
        model.step_until_fatal_error(
            CaliptraError::RUNTIME_AUTH_MANIFEST_DEBUG_IMAGE_NOT_ALLOWED.into(),
            30_000_000,
        );
    }
}

#[cfg_attr(
    any(
        feature = "verilator",
        feature = "fpga_realtime",
        feature = "fpga_subsystem"
    ),
    ignore
)]
#[test]
fn test_recovery_flow_debug_auth_manifest_disabled_by_strap() {
    let mcu_fw = vec![0x37u8; 256];
    let debug_flags = AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED | AuthManifestFlags::DEBUG_IMAGE;

    for pqc_key_type in PQC_KEY_TYPE {
        let soc_manifest = create_recovery_auth_manifest(&mcu_fw, debug_flags, None, pqc_key_type);
        let rom = crate::common::rom_for_fw_integration_tests().unwrap();
        let args = RuntimeTestArgs {
            init_params: Some(InitParams {
                rom: &rom,
                subsystem_mode: true,
                debug_intent: true,
                ..Default::default()
            }),
            subsystem_mode: true,
            debug_intent: true,
            initial_ss_strap_generic_3: Some(DISABLE_VENDOR_DEBUG_IMAGES),
            soc_manifest: Some(soc_manifest.as_bytes()),
            mcu_fw_image: Some(&mcu_fw),
            successful_reach_rt: false,
            ..Default::default()
        };
        let mut model = run_rt_test_pqc(args, pqc_key_type);
        model.step_until_fatal_error(
            CaliptraError::RUNTIME_AUTH_MANIFEST_DEBUG_IMAGE_NOT_ALLOWED.into(),
            30_000_000,
        );

        #[cfg(not(feature = "fpga_subsystem"))]
        assert_auth_failure_reported(
            &mut model,
            SOC_MANIFEST_INDEX,
            DmaRecovery::RECOVERY_REASON_DEBUG_IMAGE_NOT_ALLOWED,
        );
    }
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_recovery_flow_ueid_bound_manifest() {
    let mcu_fw = vec![0x37u8; 256];

    for pqc_key_type in PQC_KEY_TYPE {
        let soc_manifest = create_recovery_auth_manifest(
            &mcu_fw,
            UEID_BOUND_FLAGS,
            Some(&DEVICE_UEID),
            pqc_key_type,
        );
        let rom = crate::common::rom_for_fw_integration_tests().unwrap();
        let args = RuntimeTestArgs {
            init_params: Some(InitParams {
                rom: &rom,
                subsystem_mode: true,
                ..Default::default()
            }),
            subsystem_mode: true,
            ueid: Some(DEVICE_UEID),
            soc_manifest: Some(soc_manifest.as_bytes()),
            mcu_fw_image: Some(&mcu_fw),
            ..Default::default()
        };
        let mut model = run_rt_test_pqc(args, pqc_key_type);
        model.step_until_boot_status(RT_READY_FOR_COMMANDS, true);

        assert_eq!(
            get_fwinfo_allow_attestation_disabled(&mut model).debug_policy,
            FwInfoResp::UEID_BOUND_PREAMBLE_ACTIVE
        );
        // SOMV / SOMO include the device UEID.
        let snapshots = dpe_tcb_snapshots(&mut model);
        assert_eq!(
            find_tcb_snapshot(&snapshots, b"SOMV").digest,
            Some(somv_measurement(&soc_manifest))
        );
        assert_eq!(
            find_tcb_snapshot(&snapshots, b"SOMO").digest,
            Some(somo_measurement(&soc_manifest))
        );
    }
}

#[cfg_attr(
    any(
        feature = "verilator",
        feature = "fpga_realtime",
        feature = "fpga_subsystem"
    ),
    ignore
)]
#[test]
fn test_recovery_flow_ueid_bound_manifest_other_device() {
    let mcu_fw = vec![0x37u8; 256];

    for pqc_key_type in PQC_KEY_TYPE {
        let soc_manifest = create_recovery_auth_manifest(
            &mcu_fw,
            UEID_BOUND_FLAGS,
            Some(&[0xA5; AUTH_MANIFEST_UEID_LEN]),
            pqc_key_type,
        );
        let rom = crate::common::rom_for_fw_integration_tests().unwrap();
        let args = RuntimeTestArgs {
            init_params: Some(InitParams {
                rom: &rom,
                subsystem_mode: true,
                ..Default::default()
            }),
            subsystem_mode: true,
            ueid: Some(DEVICE_UEID),
            soc_manifest: Some(soc_manifest.as_bytes()),
            mcu_fw_image: Some(&mcu_fw),
            successful_reach_rt: false,
            ..Default::default()
        };
        let mut model = run_rt_test_pqc(args, pqc_key_type);
        model.step_until_fatal_error(
            CaliptraError::RUNTIME_AUTH_MANIFEST_VENDOR_ECC_SIGNATURE_INVALID.into(),
            30_000_000,
        );
    }
}

#[test]
fn test_debug_auth_manifest_recovery_reason() {
    assert_eq!(
        DmaRecovery::recovery_reason_from_auth_manifest_error(
            CaliptraError::RUNTIME_AUTH_MANIFEST_DEBUG_IMAGE_NOT_ALLOWED,
        ),
        DmaRecovery::RECOVERY_REASON_DEBUG_IMAGE_NOT_ALLOWED
    );
}

#[cfg_attr(
    any(
        feature = "verilator",
        feature = "fpga_realtime",
        feature = "fpga_subsystem"
    ),
    ignore
)]
#[test]
fn test_mcu_fw_bad_signature() {
    // Test that the recovery flow runs and loads MCU's firmware

    let mcu_fw = vec![0x37u8; 256];
    let bad_mcu_fw = vec![5, 6, 7, 8];
    const IMAGE_SOURCE_IN_REQUEST: u32 = 1;
    let mut flags = ImageMetadataFlags(0);
    flags.set_image_source(IMAGE_SOURCE_IN_REQUEST);
    let crypto = Crypto::default();
    // add a different digest to the to the SoC manifest
    let digest = from_hw_format(&crypto.sha384_digest(&bad_mcu_fw).unwrap());
    let metadata = vec![AuthManifestImageMetadata {
        fw_id: 2,
        flags: flags.0,
        digest,
        ..Default::default()
    }];
    let soc_manifest = create_auth_manifest_with_metadata(metadata);
    let soc_manifest = soc_manifest.as_bytes();
    let mut args = RuntimeTestArgs::default();
    let rom = crate::common::rom_for_fw_integration_tests().unwrap();
    args.init_params = Some(InitParams {
        rom: &rom,
        subsystem_mode: true,
        ..Default::default()
    });
    args.soc_manifest = Some(soc_manifest);
    args.mcu_fw_image = Some(&mcu_fw);
    args.successful_reach_rt = false;
    let mut model = run_rt_test(args);
    model.step_until_fatal_error(
        CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_DIGEST_MISMATCH.into(),
        30_000_000,
    );

    #[cfg(not(feature = "fpga_subsystem"))]
    assert_auth_failure_reported(
        &mut model,
        MCU_FIRMWARE_INDEX,
        DmaRecovery::RECOVERY_REASON_MAIN_FIRMWARE_AUTHENTICATION_FAILURE,
    );
}

#[cfg(not(feature = "fpga_subsystem"))]
const SOC_MANIFEST_INDEX: u32 = 1;
#[cfg(not(feature = "fpga_subsystem"))]
pub(crate) const MCU_FIRMWARE_INDEX: u32 = 2;

/// Asserts what `report_failure` writes after an authentication failure
/// on `image_idx`: RECOVERY_STATUS 0xD 'Recovery image authentication error'
/// with `image_idx`, and DEVICE_STATUS 0xE 'Boot failure' with
/// `recovery_reason`. The 0xD write succeeds in the tests that call this
/// helper. `report_failure` writes 0xC 'Recovery failed' only after a failed
/// 0xD write, so RECOVERY_STATUS still holds 0xD when the helper reads it.
#[cfg(not(feature = "fpga_subsystem"))]
fn assert_auth_failure_reported(model: &mut DefaultHwModel, image_idx: u32, recovery_reason: u32) {
    use crate::test_encrypted_firmware::read_recovery_register;
    use caliptra_emu_bus::RecoveryCommandCode;

    // RECOVERY_STATUS byte 0 holds the status in bits [3:0] and the image
    // index in bits [7:4]. `set_recovery_status` modifies the status and index
    // fields only, so byte 1 stays 0.
    let recovery_status = read_recovery_register(model, RecoveryCommandCode::RecoveryStatus);
    assert_eq!(
        u32::from(u16::from_le_bytes(recovery_status[..2].try_into().unwrap())),
        (image_idx << 4) | DmaRecovery::RECOVERY_STATUS_IMAGE_AUTHENTICATION_ERROR
    );

    // DEVICE_STATUS byte 0 holds the device status, bytes 2-3 the recovery
    // reason.
    let device_status = read_recovery_register(model, RecoveryCommandCode::DeviceStatus);
    assert_eq!(
        u32::from(device_status[0]),
        DmaRecovery::DEVICE_STATUS_BOOT_FAILURE
    );
    assert_eq!(
        u32::from(u16::from_le_bytes(device_status[2..4].try_into().unwrap())),
        recovery_reason
    );
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_recovery_flow_with_svn() {
    // Test that recovery boot passes the SoC manifest SVN to the MCU RT DPE context.
    // The manifest is created with SVN=5, and fuses are configured to allow it.
    use crate::test_set_auth_manifest::create_auth_manifest_with_metadata_with_svn;

    let mcu_fw = vec![0x37u8; 256];
    const IMAGE_SOURCE_IN_REQUEST: u32 = 1;
    let mut flags = ImageMetadataFlags(0);
    flags.set_image_source(IMAGE_SOURCE_IN_REQUEST);
    let crypto = Crypto::default();
    let digest = from_hw_format(&crypto.sha384_digest(&mcu_fw).unwrap());
    let metadata = vec![AuthManifestImageMetadata {
        fw_id: 2,
        flags: flags.0,
        digest,
        ..Default::default()
    }];
    let soc_manifest = create_auth_manifest_with_metadata_with_svn(
        metadata,
        FwVerificationPqcKeyType::MLDSA,
        5, // SVN = 5
    );
    let soc_manifest_bytes = soc_manifest.as_bytes();
    let mut args = RuntimeTestArgs::default();
    let rom = crate::common::rom_for_fw_integration_tests().unwrap();
    args.init_params = Some(InitParams {
        rom: &rom,
        subsystem_mode: true,
        ..Default::default()
    });
    args.soc_manifest = Some(soc_manifest_bytes);
    args.mcu_fw_image = Some(&mcu_fw);
    args.soc_manifest_svn = Some(5);
    args.soc_manifest_max_svn = Some(127);
    args.key_type = Some(FwVerificationPqcKeyType::MLDSA);
    let mut model = run_rt_test(args);
    model.step_until_boot_status(RT_READY_FOR_COMMANDS, true);

    let snapshots = dpe_tcb_snapshots(&mut model);
    let somv_tcb_info = find_tcb_snapshot(&snapshots, b"SOMV");
    assert_eq!(somv_tcb_info.svn, Some(5));
    assert_eq!(somv_tcb_info.digest, Some(somv_measurement(&soc_manifest)));
    let somo_tcb_info = find_tcb_snapshot(&snapshots, b"SOMO");
    assert_eq!(somo_tcb_info.svn, Some(0));
    assert_eq!(somo_tcb_info.digest, Some(somo_measurement(&soc_manifest)));
    let mcfw_tcb_info = find_tcb_snapshot(&snapshots, b"MCFW");
    assert_eq!(mcfw_tcb_info.svn, Some(5));
}

#[cfg_attr(
    any(
        feature = "verilator",
        feature = "fpga_realtime",
        feature = "fpga_subsystem"
    ),
    ignore
)]
#[test]
fn test_set_auth_manifest_updates_soc_manifest_dpe_contexts() {
    use crate::test_set_auth_manifest::create_auth_manifest_with_metadata_with_svn;

    let mcu_fw = vec![0x37u8; 256];
    const IMAGE_SOURCE_IN_REQUEST: u32 = 1;
    let mut flags = ImageMetadataFlags(0);
    flags.set_image_source(IMAGE_SOURCE_IN_REQUEST);
    let crypto = Crypto::default();
    let digest = from_hw_format(&crypto.sha384_digest(&mcu_fw).unwrap());
    let metadata = vec![AuthManifestImageMetadata {
        fw_id: 2,
        flags: flags.0,
        digest,
        ..Default::default()
    }];
    let soc_manifest_v5 = create_auth_manifest_with_metadata_with_svn(
        metadata.clone(),
        FwVerificationPqcKeyType::MLDSA,
        5,
    );
    let soc_manifest_v5_bytes = soc_manifest_v5.as_bytes();
    let mut args = RuntimeTestArgs::default();
    let rom = crate::common::rom_for_fw_integration_tests().unwrap();
    args.init_params = Some(InitParams {
        rom: &rom,
        subsystem_mode: true,
        ..Default::default()
    });
    args.soc_manifest = Some(soc_manifest_v5_bytes);
    args.mcu_fw_image = Some(&mcu_fw);
    args.soc_manifest_svn = Some(5);
    args.soc_manifest_max_svn = Some(127);
    args.key_type = Some(FwVerificationPqcKeyType::MLDSA);
    let mut model = run_rt_test(args);
    model.step_until_boot_status(RT_READY_FOR_COMMANDS, true);

    let initial_snapshots = dpe_tcb_snapshots(&mut model);
    let initial_somv = find_tcb_snapshot(&initial_snapshots, b"SOMV");
    assert_eq!(initial_somv.svn, Some(5));
    assert_eq!(
        initial_somv.digest,
        Some(somv_measurement(&soc_manifest_v5))
    );
    let initial_somo = find_tcb_snapshot(&initial_snapshots, b"SOMO");
    assert_eq!(initial_somo.svn, Some(0));
    assert_eq!(
        initial_somo.digest,
        Some(somo_measurement(&soc_manifest_v5))
    );
    let initial_pcr31 = quote_pcr31(&mut model);

    set_auth_manifest(&mut model, &soc_manifest_v5);
    let same_manifest_snapshots = dpe_tcb_snapshots(&mut model);
    let same_somv = find_tcb_snapshot(&same_manifest_snapshots, b"SOMV");
    assert_eq!(same_somv.svn, Some(5));
    assert_eq!(same_somv.digest, initial_somv.digest);
    let same_somo = find_tcb_snapshot(&same_manifest_snapshots, b"SOMO");
    assert_eq!(same_somo.svn, Some(0));
    assert_eq!(same_somo.digest, initial_somo.digest);
    assert_eq!(quote_pcr31(&mut model), initial_pcr31);

    let soc_manifest_v6 =
        create_auth_manifest_with_metadata_with_svn(metadata, FwVerificationPqcKeyType::MLDSA, 6);
    set_auth_manifest(&mut model, &soc_manifest_v6);
    let updated_snapshots = dpe_tcb_snapshots(&mut model);
    let updated_somv = find_tcb_snapshot(&updated_snapshots, b"SOMV");
    assert_eq!(updated_somv.svn, Some(5));
    assert_eq!(
        updated_somv.digest,
        Some(somv_measurement(&soc_manifest_v6))
    );
    assert_ne!(updated_somv.digest, initial_somv.digest);
    let updated_somo = find_tcb_snapshot(&updated_snapshots, b"SOMO");
    assert_eq!(updated_somo.svn, Some(0));
    assert_eq!(
        updated_somo.digest,
        Some(somo_measurement(&soc_manifest_v6))
    );
    assert_ne!(updated_somo.digest, initial_somo.digest);
    assert_ne!(quote_pcr31(&mut model), initial_pcr31);

    let pcr31_after_somv_update = quote_pcr31(&mut model);
    let soc_manifest_alt_owner = create_auth_manifest_with_alt_owner_keys(
        vec![AuthManifestImageMetadata {
            fw_id: 2,
            flags: flags.0,
            digest,
            ..Default::default()
        }],
        FwVerificationPqcKeyType::MLDSA,
        6,
    );
    set_auth_manifest(&mut model, &soc_manifest_alt_owner);
    let owner_updated_snapshots = dpe_tcb_snapshots(&mut model);
    let owner_updated_somv = find_tcb_snapshot(&owner_updated_snapshots, b"SOMV");
    assert_eq!(owner_updated_somv.svn, Some(5));
    assert_eq!(owner_updated_somv.digest, updated_somv.digest);
    let owner_updated_somo = find_tcb_snapshot(&owner_updated_snapshots, b"SOMO");
    assert_eq!(owner_updated_somo.svn, Some(0));
    assert_eq!(
        owner_updated_somo.digest,
        Some(somo_measurement(&soc_manifest_alt_owner))
    );
    assert_ne!(owner_updated_somo.digest, updated_somo.digest);
    assert_ne!(quote_pcr31(&mut model), pcr31_after_somv_update);
}

#[cfg_attr(
    any(
        feature = "verilator",
        feature = "fpga_realtime",
        feature = "fpga_subsystem"
    ),
    ignore
)]
#[test]
fn test_set_auth_manifest_ueid_bound_updates_soc_manifest_dpe_contexts() {
    let mcu_fw = vec![0x37u8; 256];
    let pqc_key_type = FwVerificationPqcKeyType::MLDSA;
    let soc_manifest = create_recovery_auth_manifest(
        &mcu_fw,
        AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
        None,
        pqc_key_type,
    );
    let rom = crate::common::rom_for_fw_integration_tests().unwrap();
    let args = RuntimeTestArgs {
        init_params: Some(InitParams {
            rom: &rom,
            subsystem_mode: true,
            ..Default::default()
        }),
        ueid: Some(DEVICE_UEID),
        soc_manifest: Some(soc_manifest.as_bytes()),
        mcu_fw_image: Some(&mcu_fw),
        key_type: Some(pqc_key_type),
        ..Default::default()
    };
    let mut model = run_rt_test(args);
    model.step_until_boot_status(RT_READY_FOR_COMMANDS, true);

    let bound_manifest = create_ueid_bound_manifest(&DEVICE_UEID, UEID_BOUND_FLAGS, pqc_key_type);
    set_auth_manifest(&mut model, &bound_manifest);
    let snapshots = dpe_tcb_snapshots(&mut model);
    let somv = find_tcb_snapshot(&snapshots, b"SOMV");
    assert_eq!(somv.digest, Some(somv_measurement(&bound_manifest)));
    assert_ne!(somv.digest, Some(somv_measurement(&soc_manifest)));
    let somo = find_tcb_snapshot(&snapshots, b"SOMO");
    assert_eq!(somo.digest, Some(somo_measurement(&bound_manifest)));
    assert_ne!(somo.digest, Some(somo_measurement(&soc_manifest)));
}
