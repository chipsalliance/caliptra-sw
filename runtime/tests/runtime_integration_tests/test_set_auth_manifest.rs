// Licensed under the Apache-2.0 license

use crate::test_activate_firmware::{TEST_SRAM_BASE, TEST_SRAM_SIZE};
use crate::{
    common::{assert_error, run_rt_test_pqc, warm_reset_when_idle, RuntimeTestArgs, PQC_KEY_TYPE},
    test_authorize_and_stash::IMAGE_DIGEST1,
    test_info::{get_fwinfo, get_fwinfo_allow_attestation_disabled},
};
use caliptra_api::mailbox::{AuthManifestSource, ExternalMailboxCmdReq, GetImageInfoReq};
use caliptra_api::{mailbox::ImageHashSource, SocManager};
use caliptra_auth_man_gen::default_test_manifest::{
    create_test_auth_manifest_with_config, create_test_auth_manifest_with_metadata,
};
use caliptra_auth_man_types::{
    AuthManifestFlags, AuthManifestImageMetadata, AuthorizationManifest, ImageMetadataFlags,
    AUTH_MANIFEST_IMAGE_METADATA_MAX_COUNT, AUTH_MANIFEST_UEID_LEN,
};
use caliptra_builder::ImageOptions;
use caliptra_common::mailbox_api::{
    CommandId, FwInfoResp, MailboxReq, MailboxReqHeader, SetAuthManifestReq, VerifyAuthManifestReq,
};
use caliptra_error::CaliptraError;
use caliptra_hw_model::{DefaultHwModel, DeviceLifecycle, HwModel, SecurityState};
use caliptra_image_crypto::OsslCrypto as Crypto;
use caliptra_image_types::FwVerificationPqcKeyType;
use caliptra_runtime::RtBootStatus;
use sha2::{Digest, Sha384};
use zerocopy::IntoBytes;

const DISABLE_VENDOR_DEBUG_IMAGES: u32 = 1 << 31;

pub struct AuthManifestBuilderCfg {
    pub manifest_flags: AuthManifestFlags,
    pub pqc_key_type: FwVerificationPqcKeyType,
    pub svn: u32,
}

const DEVICE_UEID: [u8; AUTH_MANIFEST_UEID_LEN] = [
    1, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10,
];

impl Default for AuthManifestBuilderCfg {
    fn default() -> Self {
        Self {
            manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
            pqc_key_type: FwVerificationPqcKeyType::MLDSA,
            svn: 1,
        }
    }
}

pub fn create_auth_manifest(cfg: &AuthManifestBuilderCfg) -> AuthorizationManifest {
    let image_digest2: [u8; 48] = [
        0xCB, 0x00, 0x75, 0x3F, 0x45, 0xA3, 0x5E, 0x8B, 0xB5, 0xA0, 0x3D, 0x69, 0x9A, 0xC6, 0x50,
        0x07, 0x27, 0x2C, 0x32, 0xAB, 0x0E, 0xDE, 0xD1, 0x63, 0x1A, 0x8B, 0x60, 0x5A, 0x43, 0xFF,
        0x5B, 0xED, 0x80, 0x86, 0x07, 0x2B, 0xA1, 0xE7, 0xCC, 0x23, 0x58, 0xBA, 0xEC, 0xA1, 0x34,
        0xC8, 0x25, 0xA7,
    ];

    let mut flags1 = ImageMetadataFlags(0);
    flags1.set_ignore_auth_check(false);
    flags1.set_image_source(ImageHashSource::InRequest as u32);

    let mut flags2 = ImageMetadataFlags(0);
    flags2.set_ignore_auth_check(true);
    flags2.set_image_source(ImageHashSource::InRequest as u32);

    // Generate authorization manifest.
    let image_metadata_list: Vec<AuthManifestImageMetadata> = vec![
        AuthManifestImageMetadata {
            fw_id: 1,
            flags: flags1.0,
            digest: IMAGE_DIGEST1,
            ..Default::default()
        },
        AuthManifestImageMetadata {
            fw_id: 2,
            flags: flags2.0,
            digest: image_digest2,
            ..Default::default()
        },
    ];

    create_test_auth_manifest_with_config(
        image_metadata_list,
        cfg.manifest_flags,
        cfg.pqc_key_type,
        cfg.svn,
        Crypto::default(),
    )
}

// Default
pub fn create_auth_manifest_with_metadata(
    image_metadata_list: Vec<AuthManifestImageMetadata>,
) -> AuthorizationManifest {
    create_auth_manifest_with_metadata_with_svn(
        image_metadata_list,
        FwVerificationPqcKeyType::MLDSA,
        1,
    )
}

pub fn create_auth_manifest_with_metadata_with_svn(
    image_metadata_list: Vec<AuthManifestImageMetadata>,
    pqc_key_type: FwVerificationPqcKeyType,
    svn: u32,
) -> AuthorizationManifest {
    create_test_auth_manifest_with_metadata(
        image_metadata_list,
        pqc_key_type,
        svn,
        Crypto::default(),
    )
}

fn create_auth_manifest_of_metadata_size(
    metadata_size: usize,
    pqc_key_type: FwVerificationPqcKeyType,
) -> AuthorizationManifest {
    let mut flags = ImageMetadataFlags(0);
    flags.set_ignore_auth_check(true);
    flags.set_image_source(ImageHashSource::InRequest as u32);
    let mut digest = crate::test_authorize_and_stash::IMAGE_DIGEST1;

    // Generate authorization manifest with a specific amount of elements.
    let mut image_metadata_list = Vec::new();
    for id in 0..metadata_size {
        digest[0] = id as u8;
        image_metadata_list.push(AuthManifestImageMetadata {
            fw_id: id as u32,
            flags: flags.0,
            digest,
            ..Default::default()
        })
    }

    create_test_auth_manifest_with_metadata(image_metadata_list, pqc_key_type, 1, Crypto::default())
}

#[test]
#[cfg(not(feature = "fpga_realtime"))] // subsystem only
fn test_set_auth_manifest_cmd_external() {
    let auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
        ..Default::default()
    });
    let buf = auth_manifest.as_bytes();
    let mut auth_manifest_slice = [0u8; SetAuthManifestReq::MAX_MAN_SIZE];
    auth_manifest_slice[..buf.len()].copy_from_slice(buf);

    let mut set_auth_manifest_cmd = MailboxReq::SetAuthManifest(SetAuthManifestReq {
        hdr: MailboxReqHeader { chksum: 0 },
        manifest_size: buf.len() as u32,
        manifest: auth_manifest_slice,
    });
    set_auth_manifest_cmd.populate_chksum().unwrap();
    let set_auth_manifest_cmd = set_auth_manifest_cmd.as_bytes().unwrap();

    let mut external_mailbox_cmd = MailboxReq::ExternalMailboxCmd(ExternalMailboxCmdReq {
        command_id: u32::from(CommandId::SET_AUTH_MANIFEST),
        command_size: set_auth_manifest_cmd.len() as u32,
        axi_address_start_low: TEST_SRAM_BASE.lo,
        axi_address_start_high: TEST_SRAM_BASE.hi,
        ..Default::default()
    });
    external_mailbox_cmd.populate_chksum().unwrap();
    let mut test_sram = [0u8; TEST_SRAM_SIZE];
    test_sram[..set_auth_manifest_cmd.len()].copy_from_slice(set_auth_manifest_cmd);

    let mut model = run_rt_test_pqc(
        RuntimeTestArgs {
            subsystem_mode: true,
            test_sram: Some(&test_sram),
            ..Default::default()
        },
        FwVerificationPqcKeyType::MLDSA,
    );

    model.step_until(|m| {
        m.soc_ifc().cptra_boot_status().read() == u32::from(RtBootStatus::RtReadyForCommands)
    });

    model
        .mailbox_execute(
            u32::from(CommandId::EXTERNAL_MAILBOX_CMD),
            external_mailbox_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");
}

#[test]
fn test_set_auth_manifest_cmd_pqc_mldsa() {
    let mut model = run_rt_test_pqc(RuntimeTestArgs::default(), FwVerificationPqcKeyType::MLDSA);
    model.step_until_ready_for_runtime();

    let auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
        pqc_key_type: FwVerificationPqcKeyType::MLDSA,
        ..Default::default()
    });
    let buf = auth_manifest.as_bytes();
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

#[test]
fn test_set_auth_manifest_cmd_pqc_lms() {
    let mut model = run_rt_test_pqc(RuntimeTestArgs::default(), FwVerificationPqcKeyType::LMS);
    model.step_until_ready_for_runtime();

    let auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
        pqc_key_type: FwVerificationPqcKeyType::LMS,
        ..Default::default()
    });
    let buf = auth_manifest.as_bytes();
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

#[test]
fn test_auth_manifest_matching_ueid() {
    for pqc_key_type in PQC_KEY_TYPE {
        let metadata = vec![
            AuthManifestImageMetadata {
                fw_id: 1,
                digest: IMAGE_DIGEST1,
                ..Default::default()
            },
            AuthManifestImageMetadata::new_ueid(&DEVICE_UEID),
        ];
        let manifest = create_auth_manifest_with_metadata_with_svn(metadata, pqc_key_type, 1);
        let mut model = run_rt_test_pqc(
            RuntimeTestArgs {
                ueid: Some(DEVICE_UEID),
                ..Default::default()
            },
            pqc_key_type,
        );

        model_manifest_command_execute(&mut model, manifest, CommandId::VERIFY_AUTH_MANIFEST, None);
        model_set_manifest_command_execute(&mut model, manifest, None);

        let mut get_image_info = MailboxReq::GetImageInfo(GetImageInfoReq {
            hdr: MailboxReqHeader { chksum: 0 },
            fw_id: caliptra_auth_man_types::AUTH_MANIFEST_UEID_FW_ID.to_le_bytes(),
            flags: AuthManifestSource::VendorOwner.flag_bits(),
        });
        get_image_info.populate_chksum().unwrap();
        let result = model.mailbox_execute(
            u32::from(CommandId::GET_IMAGE_INFO),
            get_image_info.as_bytes().unwrap(),
        );
        assert_error(
            &mut model,
            CaliptraError::RUNTIME_IMAGE_METADATA_NOT_FOUND,
            result.unwrap_err(),
        );
    }
}

#[test]
fn test_auth_manifest_mismatched_ueid_preserves_active_manifest() {
    for pqc_key_type in PQC_KEY_TYPE {
        let valid_metadata = vec![
            AuthManifestImageMetadata {
                fw_id: 1,
                digest: IMAGE_DIGEST1,
                ..Default::default()
            },
            AuthManifestImageMetadata::new_ueid(&DEVICE_UEID),
        ];
        let valid_manifest =
            create_auth_manifest_with_metadata_with_svn(valid_metadata, pqc_key_type, 1);
        let mut model = run_rt_test_pqc(
            RuntimeTestArgs {
                ueid: Some(DEVICE_UEID),
                ..Default::default()
            },
            pqc_key_type,
        );
        model_set_manifest_command_execute(&mut model, valid_manifest, None);
        let info_before = get_fwinfo(&mut model);

        let invalid_metadata = vec![
            AuthManifestImageMetadata {
                fw_id: 2,
                digest: IMAGE_DIGEST1,
                ..Default::default()
            },
            AuthManifestImageMetadata::new_ueid(&[0xA5; AUTH_MANIFEST_UEID_LEN]),
        ];
        let invalid_manifest =
            create_auth_manifest_with_metadata_with_svn(invalid_metadata, pqc_key_type, 2);

        model_manifest_command_execute(
            &mut model,
            invalid_manifest,
            CommandId::VERIFY_AUTH_MANIFEST,
            Some(CaliptraError::RUNTIME_AUTH_MANIFEST_UEID_MISMATCH),
        );
        model_set_manifest_command_execute(
            &mut model,
            invalid_manifest,
            Some(CaliptraError::RUNTIME_AUTH_MANIFEST_UEID_MISMATCH),
        );

        let info_after = get_fwinfo(&mut model);
        assert_eq!(
            info_after.authman_sha384_digest,
            info_before.authman_sha384_digest
        );
        assert_eq!(
            info_after.soc_manifest_current_svn,
            info_before.soc_manifest_current_svn
        );
    }
}

#[test]
fn test_auth_manifest_duplicate_ueid() {
    for pqc_key_type in PQC_KEY_TYPE {
        let ueid = AuthManifestImageMetadata::new_ueid(&[0; AUTH_MANIFEST_UEID_LEN]);
        let manifest =
            create_auth_manifest_with_metadata_with_svn(vec![ueid, ueid], pqc_key_type, 1);

        set_manifest_command_execute(
            manifest,
            pqc_key_type,
            Some(CaliptraError::RUNTIME_AUTH_MANIFEST_IMAGE_METADATA_LIST_DUPLICATE_FIRMWARE_ID),
        );
    }
}

#[test]
fn test_auth_manifest_ueid_nonzero_padding() {
    for pqc_key_type in PQC_KEY_TYPE {
        let mut ueid = AuthManifestImageMetadata::new_ueid(&[0; AUTH_MANIFEST_UEID_LEN]);
        ueid.digest[AUTH_MANIFEST_UEID_LEN] = 1;
        let manifest = create_auth_manifest_with_metadata_with_svn(vec![ueid], pqc_key_type, 1);
        let mut model = run_rt_test_pqc(RuntimeTestArgs::default(), pqc_key_type);

        model_manifest_command_execute(
            &mut model,
            manifest,
            CommandId::VERIFY_AUTH_MANIFEST,
            Some(CaliptraError::RUNTIME_AUTH_MANIFEST_UEID_MISMATCH),
        );
        model_set_manifest_command_execute(
            &mut model,
            manifest,
            Some(CaliptraError::RUNTIME_AUTH_MANIFEST_UEID_MISMATCH),
        );
    }
}

#[test]
fn test_set_auth_manifest_fw_info() {
    let mut rt_args = RuntimeTestArgs::test_productions_args();
    rt_args.soc_manifest_svn = Some(2);
    let subsystem_mode = !cfg!(feature = "fpga_realtime");
    rt_args.subsystem_mode = subsystem_mode;
    let mut image_options = ImageOptions {
        fw_svn: 12,
        pqc_key_type: FwVerificationPqcKeyType::MLDSA,
        ..Default::default()
    };
    image_options.vendor_config.pl0_pauser = Some(0x1);
    rt_args.test_image_options = Some(image_options);
    let mut model = run_rt_test_pqc(rt_args, FwVerificationPqcKeyType::MLDSA);
    model.step_until_ready_for_runtime();

    let info = get_fwinfo(&mut model);
    assert_eq!(
        info.soc_manifest_current_svn,
        if subsystem_mode { 2 } else { 0 }
    );
    assert_eq!(info.soc_manifest_min_svn, 2);
    assert_eq!(info.fw_svn, 12);

    let auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
        pqc_key_type: FwVerificationPqcKeyType::MLDSA,
        svn: 3,
    });
    let buf = auth_manifest.as_bytes();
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

    let mut hasher = Sha384::new();
    hasher.update(buf);
    let authman_digest = hasher.finalize();

    // Get firmware information
    let info = get_fwinfo(&mut model);

    // Convert to big endian dwords.
    let authman_digest: Vec<u32> = authman_digest
        .as_bytes()
        .chunks_exact(4)
        .map(|chunk| u32::from_be_bytes(chunk.try_into().unwrap()))
        .collect();

    assert_eq!(info.authman_sha384_digest, authman_digest.as_slice());
    assert_eq!(info.soc_manifest_current_svn, 3);
    assert_eq!(info.soc_manifest_min_svn, 2);
    assert_eq!(info.fw_svn, 12);

    warm_reset_when_idle(&mut model);
    let info = get_fwinfo_allow_attestation_disabled(&mut model);
    assert_eq!(info.soc_manifest_current_svn, 3);
    assert_eq!(info.soc_manifest_min_svn, 2);
    assert_eq!(info.fw_svn, 12);
}

#[test]
fn test_set_auth_manifest_unsorted_preserves_digest_and_verify_only() {
    let mut model = run_rt_test_pqc(
        RuntimeTestArgs::test_productions_args(),
        FwVerificationPqcKeyType::MLDSA,
    );
    model.step_until_ready_for_runtime();

    let mut flags = ImageMetadataFlags(0);
    flags.set_ignore_auth_check(false);
    flags.set_image_source(ImageHashSource::InRequest as u32);

    // Deliberately supply out-of-order fw_ids so in-place sorting would mutate the input.
    let digest_a = IMAGE_DIGEST1;
    let mut digest_b = IMAGE_DIGEST1;
    digest_b[0] ^= 0xFF;

    let unsorted_manifest = create_auth_manifest_with_metadata(vec![
        AuthManifestImageMetadata {
            fw_id: 20,
            flags: flags.0,
            digest: digest_b,
            ..Default::default()
        },
        AuthManifestImageMetadata {
            fw_id: 10,
            flags: flags.0,
            digest: digest_a,
            ..Default::default()
        },
    ]);

    let buf = unsorted_manifest.as_bytes();
    let mut manifest_bytes = [0u8; SetAuthManifestReq::MAX_MAN_SIZE];
    manifest_bytes[..buf.len()].copy_from_slice(buf);

    let mut set_cmd = MailboxReq::SetAuthManifest(SetAuthManifestReq {
        hdr: MailboxReqHeader { chksum: 0 },
        manifest_size: buf.len() as u32,
        manifest: manifest_bytes,
    });
    set_cmd.populate_chksum().unwrap();

    model
        .mailbox_execute(
            u32::from(CommandId::SET_AUTH_MANIFEST),
            set_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("SET_AUTH_MANIFEST should succeed");

    // FW_INFO must report the SHA-384 digest of the original (pre-sort) manifest bytes.
    let mut hasher = Sha384::new();
    hasher.update(buf);
    let expected_digest: Vec<u32> = hasher
        .finalize()
        .as_bytes()
        .chunks_exact(4)
        .map(|chunk| u32::from_be_bytes(chunk.try_into().unwrap()))
        .collect();
    let info = get_fwinfo(&mut model);
    assert_eq!(info.authman_sha384_digest, expected_digest.as_slice());

    // Both entries must be findable via binary search in the sorted active collection.
    for fw_id in [10u32, 20u32] {
        let mut get_cmd = MailboxReq::GetImageInfo(GetImageInfoReq {
            hdr: MailboxReqHeader { chksum: 0 },
            fw_id: fw_id.to_le_bytes(),
            flags: 0,
        });
        get_cmd.populate_chksum().unwrap();
        model
            .mailbox_execute(
                u32::from(CommandId::GET_IMAGE_INFO),
                get_cmd.as_bytes().unwrap(),
            )
            .unwrap()
            .expect("GET_IMAGE_INFO should find installed entry");
    }

    // VERIFY_AUTH_MANIFEST must validate without overwriting the active manifest or digest.
    let verify_manifest = create_auth_manifest_with_metadata(vec![AuthManifestImageMetadata {
        fw_id: 30,
        flags: flags.0,
        digest: digest_a,
        ..Default::default()
    }]);
    let vbuf = verify_manifest.as_bytes();
    let mut vbytes = [0u8; SetAuthManifestReq::MAX_MAN_SIZE];
    vbytes[..vbuf.len()].copy_from_slice(vbuf);

    let mut verify_cmd = MailboxReq::VerifyAuthManifest(VerifyAuthManifestReq {
        hdr: MailboxReqHeader { chksum: 0 },
        manifest_size: vbuf.len() as u32,
        manifest: vbytes,
    });
    verify_cmd.populate_chksum().unwrap();
    model
        .mailbox_execute(
            u32::from(CommandId::VERIFY_AUTH_MANIFEST),
            verify_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("VERIFY_AUTH_MANIFEST should succeed");

    let info_after = get_fwinfo(&mut model);
    assert_eq!(info_after.authman_sha384_digest, expected_digest.as_slice());

    // fw_id 30 must not have been installed, while fw_id 10 remains active.
    let mut get_30 = MailboxReq::GetImageInfo(GetImageInfoReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: 30u32.to_le_bytes(),
        flags: 0,
    });
    get_30.populate_chksum().unwrap();
    assert_eq!(
        model.mailbox_execute(
            u32::from(CommandId::GET_IMAGE_INFO),
            get_30.as_bytes().unwrap(),
        ),
        Err(caliptra_hw_model::ModelError::MailboxCmdFailed(
            CaliptraError::RUNTIME_IMAGE_METADATA_NOT_FOUND.into(),
        ))
    );

    let mut get_10 = MailboxReq::GetImageInfo(GetImageInfoReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: 10u32.to_le_bytes(),
        flags: 0,
    });
    get_10.populate_chksum().unwrap();
    let resp_bytes = model
        .mailbox_execute(
            u32::from(CommandId::GET_IMAGE_INFO),
            get_10.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("GET_IMAGE_INFO should still find active entry fw_id 10");
    let resp =
        <caliptra_common::mailbox_api::GetImageInfoResp as zerocopy::FromBytes>::ref_from_bytes(
            &resp_bytes,
        )
        .expect("valid GetImageInfoResp");
    assert_eq!(resp.digest, digest_a);
}

#[test]
fn test_set_auth_manifest_cmd_invalid_len() {
    for pqc_key_type in PQC_KEY_TYPE.iter() {
        let mut model = run_rt_test_pqc(RuntimeTestArgs::default(), *pqc_key_type);
        model.step_until_ready_for_runtime();

        let mut set_auth_manifest_cmd = MailboxReq::SetAuthManifest(SetAuthManifestReq {
            hdr: MailboxReqHeader { chksum: 0 },
            manifest_size: 0xffff_ffff,
            manifest: [0u8; SetAuthManifestReq::MAX_MAN_SIZE],
        });
        set_auth_manifest_cmd.populate_chksum().unwrap();

        let resp = model
            .mailbox_execute(
                u32::from(CommandId::SET_AUTH_MANIFEST),
                set_auth_manifest_cmd.as_bytes().unwrap(),
            )
            .unwrap_err();

        assert_error(
            &mut model,
            CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS,
            resp,
        );

        let mut set_auth_manifest_cmd = MailboxReq::SetAuthManifest(SetAuthManifestReq {
            hdr: MailboxReqHeader { chksum: 0 },
            manifest_size: 1_u32,
            manifest: [0u8; SetAuthManifestReq::MAX_MAN_SIZE],
        });
        set_auth_manifest_cmd.populate_chksum().unwrap();

        let resp = model
            .mailbox_execute(
                u32::from(CommandId::SET_AUTH_MANIFEST),
                set_auth_manifest_cmd.as_bytes().unwrap(),
            )
            .unwrap_err();

        assert_error(
            &mut model,
            CaliptraError::RUNTIME_AUTH_MANIFEST_PREAMBLE_SIZE_LT_MIN,
            resp,
        );
    }
}

fn set_manifest_command_execute(
    manifest: AuthorizationManifest,
    pqc_key_type: FwVerificationPqcKeyType,
    expected_err: Option<CaliptraError>,
) {
    let mut model = run_rt_test_pqc(RuntimeTestArgs::default(), pqc_key_type);
    model_set_manifest_command_execute(&mut model, manifest, expected_err);
}

fn model_set_manifest_command_execute(
    model: &mut DefaultHwModel,
    manifest: AuthorizationManifest,
    expected_err: Option<CaliptraError>,
) {
    model_manifest_command_execute(model, manifest, CommandId::SET_AUTH_MANIFEST, expected_err);
}

fn model_manifest_command_execute(
    model: &mut DefaultHwModel,
    manifest: AuthorizationManifest,
    command: CommandId,
    expected_err: Option<CaliptraError>,
) {
    let buf = manifest.as_bytes();
    let mut auth_manifest_slice = [0u8; SetAuthManifestReq::MAX_MAN_SIZE];
    auth_manifest_slice[..buf.len()].copy_from_slice(buf);

    let mut auth_manifest_cmd = if command == CommandId::VERIFY_AUTH_MANIFEST {
        MailboxReq::VerifyAuthManifest(VerifyAuthManifestReq {
            hdr: MailboxReqHeader { chksum: 0 },
            manifest_size: buf.len() as u32,
            manifest: auth_manifest_slice,
        })
    } else {
        MailboxReq::SetAuthManifest(SetAuthManifestReq {
            hdr: MailboxReqHeader { chksum: 0 },
            manifest_size: buf.len() as u32,
            manifest: auth_manifest_slice,
        })
    };
    auth_manifest_cmd.populate_chksum().unwrap();

    let result = model.mailbox_execute(u32::from(command), auth_manifest_cmd.as_bytes().unwrap());
    if let Some(expected_err) = expected_err {
        assert_error(model, expected_err, result.unwrap_err());
    } else {
        result.unwrap().expect("We should have received a response");
    }
}

#[test]
#[cfg(not(any(feature = "fpga_realtime", feature = "fpga_subsystem")))]
fn test_debug_auth_manifest_policy() {
    let debug_flags = AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED | AuthManifestFlags::DEBUG_IMAGE;

    for pqc_key_type in PQC_KEY_TYPE {
        let mut model = run_rt_test_pqc(
            RuntimeTestArgs {
                subsystem_mode: true,
                debug_intent: true,
                ..Default::default()
            },
            pqc_key_type,
        );
        model_set_manifest_command_execute(
            &mut model,
            create_auth_manifest(&AuthManifestBuilderCfg {
                manifest_flags: debug_flags,
                pqc_key_type,
                ..Default::default()
            }),
            None,
        );

        let mut model = run_rt_test_pqc(
            RuntimeTestArgs {
                subsystem_mode: true,
                debug_intent: false,
                ..Default::default()
            },
            pqc_key_type,
        );
        model_set_manifest_command_execute(
            &mut model,
            create_auth_manifest(&AuthManifestBuilderCfg {
                manifest_flags: debug_flags,
                pqc_key_type,
                ..Default::default()
            }),
            Some(CaliptraError::RUNTIME_AUTH_MANIFEST_DEBUG_IMAGE_NOT_ALLOWED),
        );

        let mut model = run_rt_test_pqc(
            RuntimeTestArgs {
                subsystem_mode: false,
                debug_intent: true,
                ..Default::default()
            },
            pqc_key_type,
        );
        model_set_manifest_command_execute(
            &mut model,
            create_auth_manifest(&AuthManifestBuilderCfg {
                manifest_flags: debug_flags,
                pqc_key_type,
                ..Default::default()
            }),
            Some(CaliptraError::RUNTIME_AUTH_MANIFEST_DEBUG_IMAGE_NOT_ALLOWED),
        );

        let mut model = run_rt_test_pqc(
            RuntimeTestArgs {
                subsystem_mode: true,
                debug_intent: true,
                initial_ss_fw_feature_cfg: Some(DISABLE_VENDOR_DEBUG_IMAGES),
                ..Default::default()
            },
            pqc_key_type,
        );
        model_set_manifest_command_execute(
            &mut model,
            create_auth_manifest(&AuthManifestBuilderCfg {
                manifest_flags: debug_flags,
                pqc_key_type,
                ..Default::default()
            }),
            Some(CaliptraError::RUNTIME_AUTH_MANIFEST_DEBUG_IMAGE_NOT_ALLOWED),
        );
        model_set_manifest_command_execute(
            &mut model,
            create_auth_manifest(&AuthManifestBuilderCfg {
                manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
                pqc_key_type,
                ..Default::default()
            }),
            None,
        );
    }
}

#[test]
#[cfg(not(feature = "fpga_realtime"))]
fn test_auth_manifest_debug_policy_reporting() {
    let debug_flags = AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED | AuthManifestFlags::DEBUG_IMAGE;
    for pqc_key_type in PQC_KEY_TYPE {
        let mut model = run_rt_test_pqc(
            RuntimeTestArgs {
                subsystem_mode: true,
                debug_intent: true,
                ..Default::default()
            },
            pqc_key_type,
        );

        assert_eq!(get_fwinfo(&mut model).debug_policy, 0);

        model_set_manifest_command_execute(
            &mut model,
            create_auth_manifest(&AuthManifestBuilderCfg {
                manifest_flags: debug_flags,
                pqc_key_type,
                ..Default::default()
            }),
            None,
        );
        assert_eq!(
            get_fwinfo(&mut model).debug_policy,
            FwInfoResp::DEBUG_AUTH_MANIFEST_ACTIVE
        );

        model.warm_reset_flow().unwrap();
        assert_eq!(
            get_fwinfo_allow_attestation_disabled(&mut model).debug_policy,
            FwInfoResp::DEBUG_AUTH_MANIFEST_ACTIVE
        );

        model_manifest_command_execute(
            &mut model,
            create_auth_manifest(&AuthManifestBuilderCfg {
                manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
                pqc_key_type,
                ..Default::default()
            }),
            CommandId::VERIFY_AUTH_MANIFEST,
            None,
        );
        assert_eq!(
            get_fwinfo_allow_attestation_disabled(&mut model).debug_policy,
            FwInfoResp::DEBUG_AUTH_MANIFEST_ACTIVE
        );

        model_set_manifest_command_execute(
            &mut model,
            create_auth_manifest(&AuthManifestBuilderCfg {
                manifest_flags: AuthManifestFlags::DEBUG_IMAGE,
                pqc_key_type,
                ..Default::default()
            }),
            Some(CaliptraError::RUNTIME_AUTH_MANIFEST_INVALID_FLAGS),
        );
        assert_eq!(
            get_fwinfo_allow_attestation_disabled(&mut model).debug_policy,
            FwInfoResp::DEBUG_AUTH_MANIFEST_ACTIVE
        );

        model_set_manifest_command_execute(
            &mut model,
            create_auth_manifest(&AuthManifestBuilderCfg {
                manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
                pqc_key_type,
                ..Default::default()
            }),
            None,
        );
        assert_eq!(
            get_fwinfo_allow_attestation_disabled(&mut model).debug_policy,
            0
        );

        model_manifest_command_execute(
            &mut model,
            create_auth_manifest(&AuthManifestBuilderCfg {
                manifest_flags: debug_flags,
                pqc_key_type,
                ..Default::default()
            }),
            CommandId::VERIFY_AUTH_MANIFEST,
            None,
        );
        assert_eq!(
            get_fwinfo_allow_attestation_disabled(&mut model).debug_policy,
            0
        );
    }
}

#[test]
fn test_debug_auth_manifest_requires_vendor_signature() {
    for pqc_key_type in PQC_KEY_TYPE {
        let mut model = run_rt_test_pqc(
            RuntimeTestArgs {
                subsystem_mode: true,
                debug_intent: true,
                ..Default::default()
            },
            pqc_key_type,
        );
        model_set_manifest_command_execute(
            &mut model,
            create_auth_manifest(&AuthManifestBuilderCfg {
                manifest_flags: AuthManifestFlags::DEBUG_IMAGE,
                pqc_key_type,
                ..Default::default()
            }),
            Some(CaliptraError::RUNTIME_AUTH_MANIFEST_INVALID_FLAGS),
        );
    }
}

#[test]
fn test_debug_auth_manifest_vendor_error_precedes_debug_intent() {
    let debug_flags = AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED | AuthManifestFlags::DEBUG_IMAGE;

    for pqc_key_type in PQC_KEY_TYPE {
        let mut model = run_rt_test_pqc(
            RuntimeTestArgs {
                subsystem_mode: true,
                debug_intent: false,
                ..Default::default()
            },
            pqc_key_type,
        );

        let mut auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
            manifest_flags: debug_flags,
            pqc_key_type,
            ..Default::default()
        });
        auth_manifest.preamble.vendor_pub_keys_signatures.ecc_sig = Default::default();
        model_set_manifest_command_execute(
            &mut model,
            auth_manifest,
            Some(CaliptraError::RUNTIME_AUTH_MANIFEST_VENDOR_ECC_SIGNATURE_INVALID),
        );

        let mut auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
            manifest_flags: debug_flags,
            pqc_key_type,
            ..Default::default()
        });
        auth_manifest.preamble.vendor_pub_keys_signatures.pqc_sig = Default::default();
        let expected_error = match pqc_key_type {
            FwVerificationPqcKeyType::LMS => {
                CaliptraError::RUNTIME_AUTH_MANIFEST_VENDOR_LMS_SIGNATURE_INVALID
            }
            FwVerificationPqcKeyType::MLDSA => CaliptraError::DRIVER_MLDSA87_UNSUPPORTED_SIGNATURE,
        };
        model_set_manifest_command_execute(&mut model, auth_manifest, Some(expected_error));
    }
}

#[test]
#[cfg(not(feature = "fpga_realtime"))]
fn test_verify_debug_auth_manifest_requires_debug_intent() {
    for pqc_key_type in PQC_KEY_TYPE {
        let mut model = run_rt_test_pqc(
            RuntimeTestArgs {
                subsystem_mode: true,
                debug_intent: false,
                ..Default::default()
            },
            pqc_key_type,
        );
        model_manifest_command_execute(
            &mut model,
            create_auth_manifest(&AuthManifestBuilderCfg {
                manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED
                    | AuthManifestFlags::DEBUG_IMAGE,
                pqc_key_type,
                ..Default::default()
            }),
            CommandId::VERIFY_AUTH_MANIFEST,
            Some(CaliptraError::RUNTIME_AUTH_MANIFEST_DEBUG_IMAGE_NOT_ALLOWED),
        );
    }
}

#[test]
fn test_set_auth_manifest_cmd_zero_metadata_entry() {
    for pqc_key_type in PQC_KEY_TYPE.iter() {
        let auth_manifest = create_auth_manifest_of_metadata_size(0, *pqc_key_type);
        set_manifest_command_execute(
            auth_manifest,
            *pqc_key_type,
            Some(CaliptraError::RUNTIME_AUTH_MANIFEST_IMAGE_METADATA_LIST_INVALID_ENTRY_COUNT),
        );
    }
}

#[test]
fn test_set_auth_manifest_cmd_max_metadata_entry_limit() {
    for pqc_key_type in PQC_KEY_TYPE.iter() {
        let auth_manifest = create_auth_manifest_of_metadata_size(
            AUTH_MANIFEST_IMAGE_METADATA_MAX_COUNT,
            *pqc_key_type,
        );
        set_manifest_command_execute(auth_manifest, *pqc_key_type, None);
    }
}

#[test]
fn test_set_auth_manifest_cmd_max_plus_one_metadata_entry_limit() {
    for pqc_key_type in PQC_KEY_TYPE.iter() {
        let mut auth_manifest = create_auth_manifest_of_metadata_size(
            AUTH_MANIFEST_IMAGE_METADATA_MAX_COUNT,
            *pqc_key_type,
        );
        auth_manifest.image_metadata_col.entry_count += 1;

        set_manifest_command_execute(
            auth_manifest,
            *pqc_key_type,
            Some(CaliptraError::RUNTIME_AUTH_MANIFEST_IMAGE_METADATA_LIST_INVALID_ENTRY_COUNT),
        );
    }
}

#[test]
fn test_set_auth_manifest_invalid_preamble_marker() {
    for pqc_key_type in PQC_KEY_TYPE.iter() {
        let mut auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
            manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
            pqc_key_type: *pqc_key_type,
            ..Default::default()
        });
        auth_manifest.preamble.marker = Default::default();
        set_manifest_command_execute(
            auth_manifest,
            *pqc_key_type,
            Some(CaliptraError::RUNTIME_INVALID_AUTH_MANIFEST_MARKER),
        );
    }
}

#[test]
fn test_set_auth_manifest_invalid_preamble_size() {
    for pqc_key_type in PQC_KEY_TYPE.iter() {
        let mut auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
            manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
            pqc_key_type: *pqc_key_type,
            ..Default::default()
        });
        auth_manifest.preamble.size -= 1;
        set_manifest_command_execute(
            auth_manifest,
            *pqc_key_type,
            Some(CaliptraError::RUNTIME_AUTH_MANIFEST_PREAMBLE_SIZE_MISMATCH),
        );
    }
}

#[test]
fn test_set_auth_manifest_invalid_vendor_ecc_sig() {
    let pqc_key_type = FwVerificationPqcKeyType::LMS;
    let mut auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
        pqc_key_type,
        ..Default::default()
    });
    auth_manifest.preamble.vendor_pub_keys_signatures.ecc_sig = Default::default();
    set_manifest_command_execute(
        auth_manifest,
        pqc_key_type,
        Some(CaliptraError::RUNTIME_AUTH_MANIFEST_VENDOR_ECC_SIGNATURE_INVALID),
    );
}

#[test]
fn test_set_auth_manifest_invalid_vendor_lms_sig() {
    let pqc_key_type = FwVerificationPqcKeyType::LMS;
    let mut auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
        pqc_key_type,
        ..Default::default()
    });
    auth_manifest.preamble.vendor_pub_keys_signatures.pqc_sig = Default::default();
    set_manifest_command_execute(
        auth_manifest,
        pqc_key_type,
        Some(CaliptraError::RUNTIME_AUTH_MANIFEST_VENDOR_LMS_SIGNATURE_INVALID),
    );
}

#[test]
fn test_set_auth_manifest_invalid_vendor_mldsa_sig() {
    let pqc_key_type = FwVerificationPqcKeyType::MLDSA;
    let mut auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
        pqc_key_type,
        ..Default::default()
    });
    auth_manifest.preamble.vendor_pub_keys_signatures.pqc_sig = Default::default();
    set_manifest_command_execute(
        auth_manifest,
        pqc_key_type,
        Some(CaliptraError::DRIVER_MLDSA87_UNSUPPORTED_SIGNATURE),
    );
}

#[test]
fn test_set_auth_manifest_invalid_owner_ecc_sig() {
    let pqc_key_type = FwVerificationPqcKeyType::LMS;
    let mut auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
        pqc_key_type,
        ..Default::default()
    });
    auth_manifest.preamble.owner_pub_keys_signatures.ecc_sig = Default::default();
    set_manifest_command_execute(
        auth_manifest,
        pqc_key_type,
        Some(CaliptraError::RUNTIME_AUTH_MANIFEST_OWNER_ECC_SIGNATURE_INVALID),
    );
}

#[test]
fn test_set_auth_manifest_invalid_owner_lms_sig() {
    let pqc_key_type = FwVerificationPqcKeyType::LMS;
    let mut auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
        pqc_key_type,
        ..Default::default()
    });
    auth_manifest.preamble.owner_pub_keys_signatures.pqc_sig = Default::default();
    set_manifest_command_execute(
        auth_manifest,
        pqc_key_type,
        Some(CaliptraError::RUNTIME_AUTH_MANIFEST_OWNER_LMS_SIGNATURE_INVALID),
    );
}

#[test]
fn test_set_auth_manifest_invalid_owner_mldsa_sig() {
    let pqc_key_type = FwVerificationPqcKeyType::MLDSA;
    let mut auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
        pqc_key_type,
        ..Default::default()
    });
    auth_manifest.preamble.owner_pub_keys_signatures.pqc_sig = Default::default();
    set_manifest_command_execute(
        auth_manifest,
        pqc_key_type,
        Some(CaliptraError::DRIVER_MLDSA87_UNSUPPORTED_SIGNATURE),
    );
}

#[test]
fn test_set_auth_manifest_invalid_metadata_list_count() {
    for pqc_key_type in PQC_KEY_TYPE.iter() {
        let mut auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
            manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
            pqc_key_type: *pqc_key_type,
            ..Default::default()
        });
        auth_manifest.image_metadata_col.entry_count = 0;
        set_manifest_command_execute(
            auth_manifest,
            *pqc_key_type,
            Some(CaliptraError::RUNTIME_AUTH_MANIFEST_IMAGE_METADATA_LIST_INVALID_ENTRY_COUNT),
        );
    }
}

#[test]
fn test_set_auth_manifest_invalid_vendor_metadata_ecc_sig() {
    let pqc_key_type = FwVerificationPqcKeyType::LMS;
    let mut auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
        pqc_key_type,
        ..Default::default()
    });
    auth_manifest
        .preamble
        .vendor_image_metdata_signatures
        .ecc_sig = Default::default();
    set_manifest_command_execute(
        auth_manifest,
        pqc_key_type,
        Some(CaliptraError::RUNTIME_AUTH_MANIFEST_VENDOR_ECC_SIGNATURE_INVALID),
    );
}

#[test]
fn test_set_auth_manifest_invalid_vendor_metadata_lms_sig() {
    let pqc_key_type = FwVerificationPqcKeyType::LMS;
    let mut auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
        pqc_key_type,
        ..Default::default()
    });
    auth_manifest
        .preamble
        .vendor_image_metdata_signatures
        .pqc_sig = Default::default();
    set_manifest_command_execute(
        auth_manifest,
        pqc_key_type,
        Some(CaliptraError::RUNTIME_AUTH_MANIFEST_VENDOR_LMS_SIGNATURE_INVALID),
    );
}

#[test]
fn test_set_auth_manifest_invalid_vendor_metadata_mldsa_sig() {
    let pqc_key_type = FwVerificationPqcKeyType::MLDSA;
    let mut auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
        pqc_key_type,
        ..Default::default()
    });
    auth_manifest
        .preamble
        .vendor_image_metdata_signatures
        .pqc_sig = Default::default();
    set_manifest_command_execute(
        auth_manifest,
        pqc_key_type,
        Some(CaliptraError::DRIVER_MLDSA87_UNSUPPORTED_SIGNATURE),
    );
}

#[test]
fn test_set_auth_manifest_invalid_owner_metadata_ecc_sig() {
    let pqc_key_type = FwVerificationPqcKeyType::LMS;
    let mut auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
        pqc_key_type,
        ..Default::default()
    });
    auth_manifest
        .preamble
        .owner_image_metdata_signatures
        .ecc_sig = Default::default();
    set_manifest_command_execute(
        auth_manifest,
        pqc_key_type,
        Some(CaliptraError::RUNTIME_AUTH_MANIFEST_OWNER_ECC_SIGNATURE_INVALID),
    );
}

#[test]
fn test_set_auth_manifest_invalid_owner_metadata_lms_sig() {
    let pqc_key_type = FwVerificationPqcKeyType::LMS;
    let mut auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
        pqc_key_type,
        ..Default::default()
    });
    auth_manifest
        .preamble
        .owner_image_metdata_signatures
        .pqc_sig = Default::default();
    set_manifest_command_execute(
        auth_manifest,
        pqc_key_type,
        Some(CaliptraError::RUNTIME_AUTH_MANIFEST_OWNER_LMS_SIGNATURE_INVALID),
    );
}

#[test]
fn test_set_auth_manifest_invalid_owner_metadata_mldsa_sig() {
    let pqc_key_type = FwVerificationPqcKeyType::MLDSA;
    let mut auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
        pqc_key_type,
        ..Default::default()
    });
    auth_manifest
        .preamble
        .owner_image_metdata_signatures
        .pqc_sig = Default::default();
    set_manifest_command_execute(
        auth_manifest,
        pqc_key_type,
        Some(CaliptraError::DRIVER_MLDSA87_UNSUPPORTED_SIGNATURE),
    );
}

#[test]
fn test_set_auth_manifest_cmd_ignore_vendor_ecc_sig() {
    let pqc_key_type = FwVerificationPqcKeyType::LMS;
    let mut auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        manifest_flags: 0.into(),
        pqc_key_type,
        ..Default::default()
    });

    // Erase the vendor manifest ECC signature.
    auth_manifest
        .preamble
        .vendor_image_metdata_signatures
        .ecc_sig = Default::default();

    set_manifest_command_execute(auth_manifest, pqc_key_type, None);
}

#[test]
fn test_set_auth_manifest_cmd_ignore_vendor_lms_sig() {
    let pqc_key_type = FwVerificationPqcKeyType::LMS;
    let mut auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        manifest_flags: 0.into(),
        pqc_key_type,
        ..Default::default()
    });

    // Erase the vendor manifest LMS signature.
    auth_manifest
        .preamble
        .vendor_image_metdata_signatures
        .pqc_sig = Default::default();

    set_manifest_command_execute(auth_manifest, pqc_key_type, None);
}

#[test]
fn test_set_auth_manifest_cmd_ignore_vendor_mldsa_sig() {
    let pqc_key_type = FwVerificationPqcKeyType::MLDSA;
    let mut auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        manifest_flags: 0.into(),
        pqc_key_type,
        ..Default::default()
    });

    // Erase the vendor manifest LMS signature.
    auth_manifest
        .preamble
        .vendor_image_metdata_signatures
        .pqc_sig = Default::default();

    set_manifest_command_execute(auth_manifest, pqc_key_type, None);
}

#[test]
fn test_set_auth_manifest_with_svn_unprovisioned() {
    let rt_args = RuntimeTestArgs {
        security_state: Some(
            *SecurityState::default().set_device_lifecycle(DeviceLifecycle::Unprovisioned),
        ),
        soc_manifest_max_svn: Some(127),
        soc_manifest_svn: Some(10),
        ..Default::default()
    };

    let mut model = run_rt_test_pqc(rt_args, FwVerificationPqcKeyType::default());

    let manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        svn: 1,
        ..Default::default()
    });
    model_set_manifest_command_execute(&mut model, manifest, None);
}

#[test]
#[cfg(not(feature = "fpga_subsystem"))]
fn test_set_auth_manifest_numeric_svn_floor() {
    for minimum in [3, 8] {
        let mut model = run_rt_test_pqc(
            RuntimeTestArgs {
                security_state: Some(
                    *SecurityState::default().set_device_lifecycle(DeviceLifecycle::Manufacturing),
                ),
                soc_manifest_svn: Some(minimum),
                ..Default::default()
            },
            FwVerificationPqcKeyType::default(),
        );
        model_set_manifest_command_execute(
            &mut model,
            create_auth_manifest(&AuthManifestBuilderCfg {
                svn: minimum - 1,
                ..Default::default()
            }),
            Some(CaliptraError::IMAGE_VERIFIER_ERR_FIRMWARE_SVN_LESS_THAN_FUSE),
        );
        model_set_manifest_command_execute(
            &mut model,
            create_auth_manifest(&AuthManifestBuilderCfg {
                svn: minimum,
                ..Default::default()
            }),
            None,
        );
        assert_eq!(
            crate::test_info::get_fwinfo(&mut model).soc_manifest_min_svn,
            minimum
        );
    }
}

#[test]
fn test_set_auth_manifest_good_svn() {
    let rt_args = RuntimeTestArgs {
        security_state: Some(
            *SecurityState::default().set_device_lifecycle(DeviceLifecycle::Manufacturing),
        ),
        soc_manifest_max_svn: Some(13),
        soc_manifest_svn: Some(10),
        ..Default::default()
    };

    let mut model = run_rt_test_pqc(rt_args, FwVerificationPqcKeyType::default());

    let manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        svn: 12,
        ..Default::default()
    });
    model_set_manifest_command_execute(&mut model, manifest, None);
}

#[test]
fn test_set_auth_manifest_svn_gt_max() {
    let rt_args = RuntimeTestArgs {
        security_state: Some(
            *SecurityState::default().set_device_lifecycle(DeviceLifecycle::Manufacturing),
        ),
        soc_manifest_max_svn: Some(11),
        soc_manifest_svn: Some(10),
        ..Default::default()
    };

    let mut model = run_rt_test_pqc(rt_args, FwVerificationPqcKeyType::default());

    let manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        svn: 12,
        ..Default::default()
    });
    model_set_manifest_command_execute(
        &mut model,
        manifest,
        Some(CaliptraError::IMAGE_VERIFIER_ERR_FIRMWARE_SVN_GREATER_THAN_MAX_SUPPORTED),
    );
}

#[test]
fn test_set_auth_manifest_svn_lt_fuse() {
    let rt_args = RuntimeTestArgs {
        security_state: Some(
            *SecurityState::default().set_device_lifecycle(DeviceLifecycle::Manufacturing),
        ),
        soc_manifest_max_svn: Some(127),
        soc_manifest_svn: Some(10),
        ..Default::default()
    };

    let mut model = run_rt_test_pqc(rt_args, FwVerificationPqcKeyType::default());

    let manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        svn: 1,
        ..Default::default()
    });
    model_set_manifest_command_execute(
        &mut model,
        manifest,
        Some(CaliptraError::IMAGE_VERIFIER_ERR_FIRMWARE_SVN_LESS_THAN_FUSE),
    );
}

#[test]
fn test_set_auth_manifest_svn_eq_128() {
    let rt_args = RuntimeTestArgs {
        security_state: Some(
            *SecurityState::default().set_device_lifecycle(DeviceLifecycle::Manufacturing),
        ),
        soc_manifest_max_svn: Some(128),
        soc_manifest_svn: Some(128),
        ..Default::default()
    };

    let mut model = run_rt_test_pqc(rt_args, FwVerificationPqcKeyType::default());

    let manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        svn: 128,
        ..Default::default()
    });
    model_set_manifest_command_execute(&mut model, manifest, None);
}

#[test]
// Subsystem load soc_manifest via RRI and it will never be to succeed verification
#[cfg(not(feature = "fpga_subsystem"))]
fn test_set_auth_manifest_svn_gt_128() {
    let rt_args = RuntimeTestArgs {
        security_state: Some(
            *SecurityState::default().set_device_lifecycle(DeviceLifecycle::Manufacturing),
        ),
        soc_manifest_max_svn: Some(129),
        soc_manifest_svn: Some(129),
        ..Default::default()
    };

    let mut model = run_rt_test_pqc(rt_args, FwVerificationPqcKeyType::default());

    let manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        svn: 129,
        ..Default::default()
    });
    model_set_manifest_command_execute(
        &mut model,
        manifest,
        Some(CaliptraError::IMAGE_VERIFIER_ERR_FIRMWARE_SVN_GREATER_THAN_MAX_SUPPORTED),
    );
}

fn mcu_runtime_svn_manifest(svn: u32) -> AuthorizationManifest {
    let mut flags = ImageMetadataFlags(0);
    flags.set_image_source(ImageHashSource::InRequest as u32);
    flags.set_mcu_runtime_svn(svn);
    create_auth_manifest_with_metadata_with_svn(
        vec![AuthManifestImageMetadata {
            fw_id: 2,
            flags: flags.0,
            digest: IMAGE_DIGEST1,
            ..Default::default()
        }],
        FwVerificationPqcKeyType::MLDSA,
        10,
    )
}

#[cfg(not(feature = "fpga_subsystem"))]
fn assert_retained_mcu_runtime_svn(model: &mut DefaultHwModel, expected_svn: Option<u32>) {
    let mut cmd = MailboxReq::GetImageInfo(GetImageInfoReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: 2u32.to_le_bytes(),
        flags: AuthManifestSource::VendorOwner.flag_bits(),
    });
    cmd.populate_chksum().unwrap();
    let result = model.mailbox_execute(
        u32::from(CommandId::GET_IMAGE_INFO),
        cmd.as_bytes().unwrap(),
    );
    match expected_svn {
        Some(expected) => {
            let resp_bytes = result
                .unwrap()
                .expect("GET_IMAGE_INFO should return installed MCU runtime entry");
            let resp = <caliptra_common::mailbox_api::GetImageInfoResp as zerocopy::FromBytes>::ref_from_bytes(
                &resp_bytes,
            )
            .expect("valid GetImageInfoResp");
            assert_eq!(ImageMetadataFlags(resp.flags).mcu_runtime_svn(), expected);
        }
        None => {
            assert_error(
                model,
                CaliptraError::RUNTIME_IMAGE_METADATA_NOT_FOUND,
                result.unwrap_err(),
            );
        }
    }
}

#[test]
#[cfg(not(feature = "fpga_subsystem"))]
fn test_set_auth_manifest_mcu_runtime_svn_floor_and_range() {
    let below = Some(CaliptraError::RUNTIME_MCU_RUNTIME_SVN_LESS_THAN_MIN);
    let above = Some(CaliptraError::RUNTIME_MCU_RUNTIME_SVN_GREATER_THAN_MAX);
    for (minimum, cases) in [
        (0, vec![(0, None)]),
        (
            8,
            vec![
                (8, None),
                (0, below),
                (7, below),
                (128, None),
                (129, above),
                (255, above),
            ],
        ),
        (128, vec![(128, None)]),
        (129, vec![(128, below)]),
    ] {
        let mut model = run_rt_test_pqc(
            RuntimeTestArgs {
                soc_manifest_svn: Some(10),
                soc_manifest_max_svn: Some(10),
                mcu_runtime_min_svn: Some(minimum),
                owner_manifest_min_svn: Some(42),
                ..RuntimeTestArgs::test_productions_args()
            },
            FwVerificationPqcKeyType::MLDSA,
        );
        let mut accepted_manifest_svn = 0;
        let mut accepted_mcu_svn = None;
        for (svn, expected_err) in cases {
            let manifest = mcu_runtime_svn_manifest(svn);
            model_manifest_command_execute(
                &mut model,
                manifest,
                CommandId::VERIFY_AUTH_MANIFEST,
                expected_err,
            );
            assert_eq!(
                get_fwinfo(&mut model).soc_manifest_current_svn,
                accepted_manifest_svn
            );
            assert_retained_mcu_runtime_svn(&mut model, accepted_mcu_svn);
            model_set_manifest_command_execute(&mut model, manifest, expected_err);
            if expected_err.is_none() {
                accepted_manifest_svn = 10;
                accepted_mcu_svn = Some(svn);
            }
            assert_eq!(
                get_fwinfo(&mut model).soc_manifest_current_svn,
                accepted_manifest_svn
            );
            assert_retained_mcu_runtime_svn(&mut model, accepted_mcu_svn);
            assert_eq!(
                model.soc_ifc().fuse_soc_manifest_svn().at(1).read(),
                minimum
            );
        }
    }
}

#[test]
#[cfg(not(feature = "fpga_subsystem"))]
fn test_set_auth_manifest_mcu_runtime_svn_rollback_bypass_policy() {
    for (lifecycle, anti_rollback_disable, enforce_floor) in [
        (DeviceLifecycle::Unprovisioned, false, false),
        (DeviceLifecycle::Manufacturing, false, true),
        (DeviceLifecycle::Manufacturing, true, false),
    ] {
        let mut model = run_rt_test_pqc(
            RuntimeTestArgs {
                security_state: Some(*SecurityState::default().set_device_lifecycle(lifecycle)),
                mcu_runtime_min_svn: Some(8),
                anti_rollback_disable,
                ..Default::default()
            },
            FwVerificationPqcKeyType::MLDSA,
        );
        if enforce_floor {
            model_set_manifest_command_execute(
                &mut model,
                mcu_runtime_svn_manifest(7),
                Some(CaliptraError::RUNTIME_MCU_RUNTIME_SVN_LESS_THAN_MIN),
            );
            model_set_manifest_command_execute(&mut model, mcu_runtime_svn_manifest(8), None);
        } else {
            model_set_manifest_command_execute(&mut model, mcu_runtime_svn_manifest(0), None);
        }
        model_set_manifest_command_execute(
            &mut model,
            mcu_runtime_svn_manifest(129),
            Some(CaliptraError::RUNTIME_MCU_RUNTIME_SVN_GREATER_THAN_MAX),
        );
    }
}

#[test]
fn test_set_auth_manifest_mcu_runtime_svn_is_signed() {
    let mut manifest = mcu_runtime_svn_manifest(8);
    manifest.image_metadata_col.image_metadata_list[0].flags ^= 1 << 16;
    let mut model = run_rt_test_pqc(RuntimeTestArgs::default(), FwVerificationPqcKeyType::MLDSA);
    for command in [
        CommandId::VERIFY_AUTH_MANIFEST,
        CommandId::SET_AUTH_MANIFEST,
    ] {
        model_manifest_command_execute(
            &mut model,
            manifest,
            command,
            Some(CaliptraError::RUNTIME_AUTH_MANIFEST_VENDOR_ECC_SIGNATURE_INVALID),
        );
    }
}
