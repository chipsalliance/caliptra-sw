// Licensed under the Apache-2.0 license

use crate::common::{
    assert_error, calculate_cptra_config_init_vals_hash, default_rt_test_soc_manifest_measurements,
    get_boot_dpe_context_info, run_rt_test, soc_manifest_measurements, RuntimeTestArgs,
};
use crate::test_set_auth_manifest::{
    create_auth_manifest, create_auth_manifest_with_metadata, AuthManifestBuilderCfg,
};
use crate::test_set_owner_auth_manifest::{
    build_owner_manifest, make_entry, send_set_owner_auth_manifest, OWNER_ONLY_DIGEST,
    OWNER_ONLY_FW_ID,
};
use crate::test_update_reset::update_fw;
use caliptra_api::mailbox::{MailboxRespHeader, VerifyAuthManifestReq};
use caliptra_api::SocManager;
use caliptra_auth_man_types::{
    Addr64, AuthManifestFlags, AuthManifestImageMetadata, AuthorizationManifest, ImageMetadataFlags,
};
use caliptra_builder::firmware::APP_WITH_UART;
use caliptra_builder::{firmware::FMC_WITH_UART, ImageOptions};
use caliptra_common::mailbox_api::{
    AuthManifestSource, AuthorizeAndStashReq, AuthorizeAndStashResp, CommandId, GetTaggedTciReq,
    GetTaggedTciResp, ImageHashSource, MailboxReq, MailboxReqHeader, SetAuthManifestReq, TagTciReq,
};
use caliptra_drivers::CaliptraError;
use caliptra_hw_model::{DefaultHwModel, HwModel, ModelError, SecurityState};
use caliptra_image_types::FwVerificationPqcKeyType;
use caliptra_runtime::{
    IMAGE_AUTHORIZED, IMAGE_AUTHORIZED_OWNER_ONLY, IMAGE_AUTHORIZED_VENDOR_OWNER,
    IMAGE_HASH_MISMATCH, IMAGE_NOT_AUTHORIZED,
};
use sha2::{Digest, Sha384};
use zerocopy::{FromBytes, IntoBytes};

pub const IMAGE_DIGEST1: [u8; 48] = [
    0x38, 0xB0, 0x60, 0xA7, 0x51, 0xAC, 0x96, 0x38, 0x4C, 0xD9, 0x32, 0x7E, 0xB1, 0xB1, 0xE3, 0x6A,
    0x21, 0xFD, 0xB7, 0x11, 0x14, 0xBE, 0x07, 0x43, 0x4C, 0x0C, 0xC7, 0xBF, 0x63, 0xF6, 0xE1, 0xDA,
    0x27, 0x4E, 0xDE, 0xBF, 0xE7, 0x6F, 0x65, 0xFB, 0xD5, 0x1A, 0xD2, 0xF1, 0x48, 0x98, 0xB9, 0x5B,
];

pub const IMAGE_DIGEST_BAD: [u8; 48] = [
    0x39, 0xB0, 0x60, 0xA7, 0x51, 0xAC, 0x96, 0x38, 0x4C, 0xD9, 0x32, 0x7E, 0xB1, 0xB1, 0xE3, 0x6A,
    0x21, 0xFD, 0xB7, 0x11, 0x14, 0xBE, 0x07, 0x43, 0x4C, 0x0C, 0xC7, 0xBF, 0x63, 0xF6, 0xE1, 0xDA,
    0x27, 0x4E, 0xDE, 0xBF, 0xE7, 0x6F, 0x65, 0xFB, 0xD5, 0x1A, 0xD2, 0xF1, 0x48, 0x98, 0xB9, 0x5B,
];

pub const FW_ID_1: [u8; 4] = [0x01, 0x00, 0x00, 0x00];
pub const FW_ID_2: [u8; 4] = [0x02, 0x00, 0x00, 0x00];
pub const FW_ID_BAD: [u8; 4] = [0xDE, 0xED, 0xBE, 0xEF];
pub const FW_ID_DEFAULT_PADDING: [u8; 4] = u32::MAX.to_le_bytes();
const AUTH_AND_STASH_TCI_TAG: u32 = 0x4154_5348;

#[cfg(feature = "fpga_subsystem")]
pub const TEST_SRAM_SIZE: usize = 0x1000;
#[cfg(feature = "fpga_subsystem")]
const MCI_BASE: u32 = 0xA8000000;
#[cfg(feature = "fpga_subsystem")]
const MCU_MBOX_SRAM_BASE: u32 = MCI_BASE + 0x400000;
#[cfg(feature = "fpga_subsystem")]
pub const TEST_SRAM_BASE: Addr64 = Addr64 {
    lo: MCU_MBOX_SRAM_BASE,
    hi: 0x0000_0000,
};

#[cfg(not(feature = "fpga_subsystem"))]
pub const TEST_SRAM_BASE: Addr64 = Addr64 {
    lo: 0x0050_0000,
    hi: 0x0000_0000,
};

/// The SoC manifest installed by `set_auth_manifest(None)`. Tests that compute
/// expected DPE SOMV/SOMO measurements must use this same manifest.
pub fn default_set_auth_manifest() -> AuthorizationManifest {
    create_auth_manifest(&AuthManifestBuilderCfg {
        manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
        pqc_key_type: crate::common::DEFAULT_PQC_KEY_TYPE,
        svn: 1,
    })
}

pub fn set_auth_manifest(auth_manifest: Option<AuthorizationManifest>) -> DefaultHwModel {
    let runtime_args = RuntimeTestArgs {
        test_image_options: Some(ImageOptions::default()),
        ..Default::default()
    };

    let mut model = run_rt_test(runtime_args);
    model.step_until_ready_for_runtime();

    let auth_manifest = auth_manifest.unwrap_or_else(default_set_auth_manifest);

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

    model
}

pub fn set_auth_manifest_with_test_sram(
    auth_manifest: Option<AuthorizationManifest>,
    test_sram: &[u8],
    mcu_image: &[u8],
) -> DefaultHwModel {
    set_auth_manifest_with_test_sram_args(
        auth_manifest,
        test_sram,
        mcu_image,
        RuntimeTestArgs::default(),
    )
}

fn set_auth_manifest_with_test_sram_args(
    auth_manifest: Option<AuthorizationManifest>,
    test_sram: &[u8],
    mcu_image: &[u8],
    args: RuntimeTestArgs,
) -> DefaultHwModel {
    let runtime_args = RuntimeTestArgs {
        test_image_options: Some(ImageOptions::default()),
        test_sram: Some(test_sram),
        soc_manifest: Some(
            auth_manifest
                .as_ref()
                .map(|m| m.as_bytes())
                .unwrap_or_default(),
        ),
        mcu_fw_image: Some(mcu_image),
        ..args
    };

    let mut model = run_rt_test(runtime_args);

    model.step_until_ready_for_runtime();

    let auth_manifest = auth_manifest.unwrap_or_else(default_set_auth_manifest);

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

    model
}

#[test]
fn test_authorize_and_stash_cmd_deny_authorization() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    model.step_until_ready_for_runtime();
    let boot_context = get_boot_dpe_context_info(&mut model);

    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        measurement: IMAGE_DIGEST1,
        source: ImageHashSource::InRequest as u32,
        flags: 0, // Don't skip stash
        fw_id: FW_ID_BAD,
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::ref_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(
        authorize_and_stash_resp.auth_req_result,
        IMAGE_NOT_AUTHORIZED
    );

    // create a new fw image with the runtime replaced by the mbox responder
    let image_options = ImageOptions::default();
    let updated_fw_image = caliptra_builder::build_and_sign_image(
        &FMC_WITH_UART,
        crate::test_update_reset::mbox_test_image(),
        image_options,
    )
    .unwrap();

    // trigger an update reset so we can use commands in mbox responder
    model
        .mailbox_execute(
            u32::from(CommandId::FIRMWARE_LOAD),
            &updated_fw_image.to_bytes().unwrap(),
        )
        .unwrap();

    let rt_current_pcr_resp = model.mailbox_execute(0x1000_0001, &[]).unwrap().unwrap();
    let rt_current_pcr: [u8; 48] = rt_current_pcr_resp.as_bytes().try_into().unwrap();

    let cptra_config_init_vals_hash: [u8; 48] =
        calculate_cptra_config_init_vals_hash(&mut model, &updated_fw_image);

    // We don't expect the image_digest to be part of the stash
    let mut hasher = Sha384::new();
    hasher.update(rt_current_pcr);
    hasher.update(cptra_config_init_vals_hash);
    if model.subsystem_mode() {
        let (somv_measurement, somo_measurement) = default_rt_test_soc_manifest_measurements(0);
        hasher.update(somv_measurement);
        hasher.update(somo_measurement);
        let mut mcu_hasher = Sha384::new();
        mcu_hasher.update(crate::common::DEFAULT_MCU_FW);
        hasher.update(mcu_hasher.finalize());
        if let Some(fe_measurement) = boot_context.fe_state_measurement {
            hasher.update(fe_measurement);
        }
    }
    let expected_measurement_hash = hasher.finalize();

    let dpe_measurement_hash = model.mailbox_execute(0x3000_0000, &[]).unwrap().unwrap();
    assert_eq!(expected_measurement_hash.as_bytes(), dpe_measurement_hash);
}

#[test]
fn test_authorize_and_stash_cmd_success() {
    let mut model = set_auth_manifest(None);
    let boot_context = get_boot_dpe_context_info(&mut model);

    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_1,
        measurement: IMAGE_DIGEST1,
        source: ImageHashSource::InRequest as u32,
        flags: 0, // Don't skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(authorize_and_stash_resp.auth_req_result, IMAGE_AUTHORIZED);

    // create a new fw image with the runtime replaced by the mbox responder
    let image_options = ImageOptions::default();
    let updated_fw_image = caliptra_builder::build_and_sign_image(
        &FMC_WITH_UART,
        crate::test_update_reset::mbox_test_image(),
        image_options,
    )
    .unwrap();

    // trigger an update reset so we can use commands in mbox responder
    model
        .mailbox_execute(
            u32::from(CommandId::FIRMWARE_LOAD),
            &updated_fw_image.to_bytes().unwrap(),
        )
        .unwrap();

    let rt_current_pcr_resp = model.mailbox_execute(0x1000_0001, &[]).unwrap().unwrap();
    let rt_current_pcr: [u8; 48] = rt_current_pcr_resp.as_bytes().try_into().unwrap();

    let cptra_config_init_vals_hash: [u8; 48] =
        calculate_cptra_config_init_vals_hash(&mut model, &updated_fw_image);

    // hash expected DPE measurements in order to check that stashed measurement was added to DPE
    let mut hasher = Sha384::new();
    hasher.update(rt_current_pcr);
    hasher.update(cptra_config_init_vals_hash);
    if model.subsystem_mode() {
        // SET_AUTH_MANIFEST above replaced the SOMV/SOMO contexts created from
        // the SoC manifest delivered over recovery, so measure that manifest.
        let (somv_measurement, somo_measurement) =
            soc_manifest_measurements(&default_set_auth_manifest());
        hasher.update(somv_measurement);
        hasher.update(somo_measurement);
        let mut mcu_hasher = Sha384::new();
        mcu_hasher.update(crate::common::DEFAULT_MCU_FW);
        hasher.update(mcu_hasher.finalize());
        if let Some(fe_measurement) = boot_context.fe_state_measurement {
            hasher.update(fe_measurement);
        }
    }
    hasher.update(IMAGE_DIGEST1);
    let expected_measurement_hash = hasher.finalize();

    let dpe_measurement_hash = model.mailbox_execute(0x3000_0000, &[]).unwrap().unwrap();
    assert_eq!(expected_measurement_hash.as_bytes(), dpe_measurement_hash);
}

#[test]
fn test_authorize_and_stash_selects_manifest_source() {
    let mut model = set_auth_manifest(None);
    let owner_manifest =
        build_owner_manifest(vec![make_entry(OWNER_ONLY_FW_ID, OWNER_ONLY_DIGEST)], 1);
    send_set_owner_auth_manifest(&mut model, &owner_manifest);

    let mut authorize =
        |fw_id: [u8; 4], measurement: [u8; 48], manifest_source: AuthManifestSource| {
            let mut cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
                hdr: MailboxReqHeader { chksum: 0 },
                fw_id,
                measurement,
                source: ImageHashSource::InRequest as u32,
                flags: manifest_source.flag_bits(),
                ..Default::default()
            });
            cmd.populate_chksum().unwrap();
            let response = model
                .mailbox_execute(
                    u32::from(CommandId::AUTHORIZE_AND_STASH),
                    cmd.as_bytes().unwrap(),
                )
                .unwrap()
                .expect("AUTHORIZE_AND_STASH should return a response");
            AuthorizeAndStashResp::read_from_bytes(response.as_slice()).unwrap()
        };

    assert_eq!(
        authorize(
            OWNER_ONLY_FW_ID.to_le_bytes(),
            OWNER_ONLY_DIGEST,
            AuthManifestSource::Owner,
        )
        .auth_req_result,
        IMAGE_AUTHORIZED_OWNER_ONLY
    );
    assert_eq!(
        authorize(
            OWNER_ONLY_FW_ID.to_le_bytes(),
            OWNER_ONLY_DIGEST,
            AuthManifestSource::VendorOwner,
        )
        .auth_req_result,
        IMAGE_NOT_AUTHORIZED
    );
    assert_eq!(
        authorize(FW_ID_1, IMAGE_DIGEST1, AuthManifestSource::VendorOwner).auth_req_result,
        IMAGE_AUTHORIZED_VENDOR_OWNER
    );
    assert_eq!(
        authorize(FW_ID_1, IMAGE_DIGEST1, AuthManifestSource::Owner).auth_req_result,
        IMAGE_NOT_AUTHORIZED
    );
}

#[test]
fn test_authorize_and_stash_cmd_deny_authorization_no_hash_or_id() {
    let mut model = set_auth_manifest(None);

    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        source: ImageHashSource::InRequest as u32,
        flags: 0, // Don't skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(
        authorize_and_stash_resp.auth_req_result,
        IMAGE_NOT_AUTHORIZED
    );
}

#[test]
fn test_authorize_and_stash_cmd_deny_authorization_wrong_id_no_hash() {
    let mut model = set_auth_manifest(None);

    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_BAD,
        source: ImageHashSource::InRequest as u32,
        flags: 0, // Don't skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(
        authorize_and_stash_resp.auth_req_result,
        IMAGE_NOT_AUTHORIZED
    );
}

#[test]
fn test_authorize_and_stash_ignores_padding_metadata_entries() {
    let mut flags = ImageMetadataFlags(0);
    flags.set_ignore_auth_check(false);
    flags.set_image_source(ImageHashSource::InRequest as u32);

    let image_metadata = vec![AuthManifestImageMetadata {
        fw_id: 1,
        flags: flags.0,
        digest: IMAGE_DIGEST1,
        ..Default::default()
    }];
    let auth_manifest = create_auth_manifest_with_metadata(image_metadata);
    let mut model = set_auth_manifest(Some(auth_manifest));

    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_DEFAULT_PADDING,
        measurement: [0u8; 48],
        source: ImageHashSource::InRequest as u32,
        flags: 0, // Don't skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(
        authorize_and_stash_resp.auth_req_result,
        IMAGE_NOT_AUTHORIZED
    );
}

#[test]
fn test_authorize_and_stash_cmd_deny_authorization_wrong_hash() {
    let mut model = set_auth_manifest(None);

    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_1,
        measurement: IMAGE_DIGEST_BAD,
        source: ImageHashSource::InRequest as u32,
        flags: 0, // Don't skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(
        authorize_and_stash_resp.auth_req_result,
        IMAGE_HASH_MISMATCH
    );
}

#[test]
fn test_authorize_and_stash_cmd_success_skip_auth() {
    let mut model = set_auth_manifest(None);

    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_2,
        measurement: IMAGE_DIGEST_BAD,
        source: ImageHashSource::InRequest as u32,
        flags: 1, // Skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(authorize_and_stash_resp.auth_req_result, IMAGE_AUTHORIZED);
}

#[test]
fn test_authorize_and_stash_fwid_0() {
    let mut flags = ImageMetadataFlags(0);
    flags.set_ignore_auth_check(false);
    flags.set_image_source(ImageHashSource::InRequest as u32);

    const FW_ID_0: [u8; 4] = [0x00, 0x00, 0x00, 0x00];

    let image_metadata = vec![AuthManifestImageMetadata {
        fw_id: 0,
        flags: flags.0,
        digest: IMAGE_DIGEST1,
        ..Default::default()
    }];
    let auth_manifest = create_auth_manifest_with_metadata(image_metadata);
    let mut model = set_auth_manifest(Some(auth_manifest));

    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_0,
        measurement: IMAGE_DIGEST1,
        source: ImageHashSource::InRequest as u32,
        flags: 0, // Don't skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(authorize_and_stash_resp.auth_req_result, IMAGE_AUTHORIZED);
}

#[test]
fn test_authorize_and_stash_fwid_127() {
    let mut flags = ImageMetadataFlags(0);
    flags.set_ignore_auth_check(false);
    flags.set_image_source(ImageHashSource::InRequest as u32);

    const FW_ID_127: [u8; 4] = [0x7F, 0x00, 0x00, 0x00];

    let image_metadata = vec![AuthManifestImageMetadata {
        fw_id: 127,
        flags: flags.0,
        digest: IMAGE_DIGEST1,
        ..Default::default()
    }];
    let auth_manifest = create_auth_manifest_with_metadata(image_metadata);
    let mut model = set_auth_manifest(Some(auth_manifest));

    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_127,
        measurement: IMAGE_DIGEST1,
        source: ImageHashSource::InRequest as u32,
        flags: 0, // Don't skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(authorize_and_stash_resp.auth_req_result, IMAGE_AUTHORIZED);
}

#[test]
fn test_authorize_and_stash_cmd_deny_second_bad_hash() {
    {
        let mut model = set_auth_manifest(None);

        let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
            hdr: MailboxReqHeader { chksum: 0 },
            fw_id: FW_ID_1,
            measurement: IMAGE_DIGEST1,
            source: ImageHashSource::InRequest as u32,
            flags: 0, // Don't skip stash
            ..Default::default()
        });
        authorize_and_stash_cmd.populate_chksum().unwrap();

        let resp = model
            .mailbox_execute(
                u32::from(CommandId::AUTHORIZE_AND_STASH),
                authorize_and_stash_cmd.as_bytes().unwrap(),
            )
            .unwrap()
            .expect("We should have received a response");

        let authorize_and_stash_resp =
            AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
        assert_eq!(authorize_and_stash_resp.auth_req_result, IMAGE_AUTHORIZED);
    }

    {
        let mut flags = ImageMetadataFlags(0);
        flags.set_ignore_auth_check(false);
        flags.set_image_source(ImageHashSource::InRequest as u32);

        let image_metadata = vec![AuthManifestImageMetadata {
            fw_id: 1,
            flags: flags.0,
            digest: IMAGE_DIGEST_BAD,
            ..Default::default()
        }];
        let auth_manifest = create_auth_manifest_with_metadata(image_metadata);
        let mut model = set_auth_manifest(Some(auth_manifest));

        let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
            hdr: MailboxReqHeader { chksum: 0 },
            fw_id: FW_ID_1,
            measurement: IMAGE_DIGEST1,
            source: ImageHashSource::InRequest as u32,
            flags: 0, // Don't skip stash
            ..Default::default()
        });
        authorize_and_stash_cmd.populate_chksum().unwrap();

        let resp = model
            .mailbox_execute(
                u32::from(CommandId::AUTHORIZE_AND_STASH),
                authorize_and_stash_cmd.as_bytes().unwrap(),
            )
            .unwrap()
            .expect("We should have received a response");

        let authorize_and_stash_resp =
            AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
        assert_eq!(
            authorize_and_stash_resp.auth_req_result,
            IMAGE_HASH_MISMATCH
        );
    }
}

#[test]
fn test_authorize_and_stash_after_update_reset() {
    let mut flags = ImageMetadataFlags(0);
    flags.set_ignore_auth_check(false);
    flags.set_image_source(ImageHashSource::InRequest as u32);

    const FW_ID_0: [u8; 4] = [0x00, 0x00, 0x00, 0x00];

    let image_metadata = vec![AuthManifestImageMetadata {
        fw_id: 0,
        flags: flags.0,
        digest: IMAGE_DIGEST1,
        ..Default::default()
    }];
    let auth_manifest = create_auth_manifest_with_metadata(image_metadata);
    let mut model = set_auth_manifest(Some(auth_manifest));

    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_0,
        measurement: IMAGE_DIGEST1,
        source: ImageHashSource::InRequest as u32,
        flags: 1, // Skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(authorize_and_stash_resp.auth_req_result, IMAGE_AUTHORIZED);

    // Trigger an update reset.
    let image_options = ImageOptions::default();
    update_fw(&mut model, &APP_WITH_UART, image_options);

    // Re-authorize the image.
    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_0,
        measurement: IMAGE_DIGEST1,
        source: ImageHashSource::InRequest as u32,
        flags: 1, // Skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(authorize_and_stash_resp.auth_req_result, IMAGE_AUTHORIZED);
}

#[test]
fn test_authorize_and_stash_after_update_reset_unauthorized_fw_id() {
    let mut flags = ImageMetadataFlags(0);
    flags.set_ignore_auth_check(false);
    flags.set_image_source(ImageHashSource::InRequest as u32);

    const FW_ID_127: [u8; 4] = [0x7F, 0x00, 0x00, 0x00];

    let image_metadata = vec![AuthManifestImageMetadata {
        fw_id: 0,
        flags: flags.0,
        digest: IMAGE_DIGEST1,
        ..Default::default()
    }];
    let auth_manifest = create_auth_manifest_with_metadata(image_metadata);
    let mut model = set_auth_manifest(Some(auth_manifest));

    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_127,
        measurement: IMAGE_DIGEST1,
        source: ImageHashSource::InRequest as u32,
        flags: 0, // Don't skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(
        authorize_and_stash_resp.auth_req_result,
        IMAGE_NOT_AUTHORIZED
    );

    // Trigger an update reset.
    let image_options = ImageOptions::default();
    update_fw(&mut model, &APP_WITH_UART, image_options);

    // Attempt Authorization with a unauthorized fw id.
    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_127,
        measurement: IMAGE_DIGEST1,
        source: ImageHashSource::InRequest as u32,
        flags: 0, // Don't skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(
        authorize_and_stash_resp.auth_req_result,
        IMAGE_NOT_AUTHORIZED
    );
}

#[test]
fn test_authorize_and_stash_after_update_reset_bad_hash() {
    let mut flags = ImageMetadataFlags(0);
    flags.set_ignore_auth_check(false);
    flags.set_image_source(ImageHashSource::InRequest as u32);

    const FW_ID_0: [u8; 4] = [0x00, 0x00, 0x00, 0x00];

    let image_metadata = vec![AuthManifestImageMetadata {
        fw_id: 0,
        flags: flags.0,
        digest: IMAGE_DIGEST1,
        ..Default::default()
    }];
    let auth_manifest = create_auth_manifest_with_metadata(image_metadata);
    let mut model = set_auth_manifest(Some(auth_manifest));

    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_0,
        measurement: IMAGE_DIGEST_BAD,
        source: ImageHashSource::InRequest as u32,
        flags: 0, // Don't skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(
        authorize_and_stash_resp.auth_req_result,
        IMAGE_HASH_MISMATCH
    );

    // Trigger an update reset.
    let image_options = ImageOptions::default();
    update_fw(&mut model, &APP_WITH_UART, image_options);

    // Attempt Authorization with a bad image hash.
    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_0,
        measurement: IMAGE_DIGEST_BAD,
        source: ImageHashSource::InRequest as u32,
        flags: 0, // Don't skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(
        authorize_and_stash_resp.auth_req_result,
        IMAGE_HASH_MISMATCH
    );
}

#[test]
fn test_authorize_and_stash_after_update_reset_skip_auth() {
    let mut model = set_auth_manifest(None);

    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_2,
        measurement: IMAGE_DIGEST_BAD,
        source: ImageHashSource::InRequest as u32,
        flags: 1, // Skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(authorize_and_stash_resp.auth_req_result, IMAGE_AUTHORIZED);

    // Trigger an update reset.
    let image_options = ImageOptions::default();
    update_fw(&mut model, &APP_WITH_UART, image_options);

    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_2,
        measurement: IMAGE_DIGEST_BAD,
        source: ImageHashSource::InRequest as u32,
        flags: 1, // Skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(authorize_and_stash_resp.auth_req_result, IMAGE_AUTHORIZED);
}

#[test]
fn test_authorize_and_stash_after_update_reset_multiple_set_manifest() {
    let mut flags = ImageMetadataFlags(0);
    flags.set_ignore_auth_check(false);
    flags.set_image_source(ImageHashSource::InRequest as u32);

    const FW_ID_0: [u8; 4] = [0x00, 0x00, 0x00, 0x00];
    const FW_ID_127: [u8; 4] = [0x7F, 0x00, 0x00, 0x00];

    let image_metadata = vec![AuthManifestImageMetadata {
        fw_id: 0,
        flags: flags.0,
        digest: IMAGE_DIGEST1,
        ..Default::default()
    }];
    let auth_manifest = create_auth_manifest_with_metadata(image_metadata);
    let mut model = set_auth_manifest(Some(auth_manifest));

    // Valid authorization.
    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_0,
        measurement: IMAGE_DIGEST1,
        source: ImageHashSource::InRequest as u32,
        flags: 1, // Skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(authorize_and_stash_resp.auth_req_result, IMAGE_AUTHORIZED);

    // Invalid authorization.
    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_127,
        measurement: IMAGE_DIGEST1,
        source: ImageHashSource::InRequest as u32,
        flags: 1, // Skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(
        authorize_and_stash_resp.auth_req_result,
        IMAGE_NOT_AUTHORIZED
    );

    // Trigger an update reset.
    let image_options = ImageOptions::default();
    update_fw(&mut model, &APP_WITH_UART, image_options);

    //
    // Check again
    //

    // Valid authorization.
    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_0,
        measurement: IMAGE_DIGEST1,
        source: ImageHashSource::InRequest as u32,
        flags: 1, // Skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(authorize_and_stash_resp.auth_req_result, IMAGE_AUTHORIZED);

    // Invalid authorization.
    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_127,
        measurement: IMAGE_DIGEST1,
        source: ImageHashSource::InRequest as u32,
        flags: 1, // Skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(
        authorize_and_stash_resp.auth_req_result,
        IMAGE_NOT_AUTHORIZED
    );

    //
    // Set another manifest.
    //
    let image_metadata = vec![AuthManifestImageMetadata {
        fw_id: 127,
        flags: flags.0,
        digest: IMAGE_DIGEST1,
        ..Default::default()
    }];
    let auth_manifest = create_auth_manifest_with_metadata(image_metadata);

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

    // Valid authorization.
    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_127,
        measurement: IMAGE_DIGEST1,
        source: ImageHashSource::InRequest as u32,
        flags: 1, // Skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(authorize_and_stash_resp.auth_req_result, IMAGE_AUTHORIZED);

    // Invalid authorization.
    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_0,
        measurement: IMAGE_DIGEST1,
        source: ImageHashSource::InRequest as u32,
        flags: 1, // Skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(
        authorize_and_stash_resp.auth_req_result,
        IMAGE_NOT_AUTHORIZED
    );
}

fn get_mcu_image_metadata(mcu_image: &[u8]) -> AuthManifestImageMetadata {
    let mut flags = ImageMetadataFlags(0);
    flags.set_ignore_auth_check(false);
    flags.set_exec_bit(2);
    let mut hasher = Sha384::new();
    hasher.update(mcu_image);
    let fw_digest = hasher.finalize();

    AuthManifestImageMetadata {
        fw_id: u32::from_le_bytes(FW_ID_2),
        flags: flags.0,
        digest: fw_digest.into(),
        image_staging_address: Addr64 {
            lo: TEST_SRAM_BASE.lo,
            hi: TEST_SRAM_BASE.hi,
        },
        image_load_address: Addr64 {
            lo: TEST_SRAM_BASE.lo,
            hi: TEST_SRAM_BASE.hi,
        },
        ..Default::default()
    }
}

#[cfg(feature = "fpga_subsystem")]
pub fn write_mcu_mbox_sram(model: &mut DefaultHwModel, data: &[u8]) {
    println!("locking  MCU mailbox SRAMs");
    unsafe {
        // Make sure the SRAMs are unlocked.
        // In case SRAM is locked from a previous test, we need to unlock it first
        // by writing 0 to the exec register.
        // If it's already unlocked, this is a no-op
        let mcu_mbox_exec_ptr = model.mmio.mci().unwrap().ptr.add(0x600018 / 4) as *mut u32;
        mcu_mbox_exec_ptr.write_volatile(0x0);

        // Read from the lock register to the lock the SRAM
        let mcu_mbox_lock_ptr = model.mmio.mci().unwrap().ptr.add(0x600000 / 4) as *mut u32;
        loop {
            let lock = mcu_mbox_lock_ptr.read_volatile();
            if lock & 0x1 == 0 {
                break;
            }
        }
    };

    println!("Writing MCU mailbox SRAMs");
    unsafe {
        let mcu_mbox_sram_ptr = model.mmio.mci().unwrap().ptr.add(0x400000 / 4) as *mut u32;

        for (count, chunk) in data.chunks(4).enumerate() {
            mcu_mbox_sram_ptr
                .offset(count as isize)
                .write_volatile(u32::from_le_bytes(chunk.try_into().unwrap()));
        }
    };
}

fn write_to_test_sram(model: &mut DefaultHwModel, address: Addr64, data: &[u8]) {
    // For FPGA testing, we'll use the MCU mailbox SRAMs to simulate the test SRAM.
    #[cfg(feature = "fpga_subsystem")]
    {
        let staging_address = address.lo as usize - TEST_SRAM_BASE.lo as usize;
        let mut test_sram_contents = vec![0u8; TEST_SRAM_SIZE];
        let image_size = data.len();
        test_sram_contents[staging_address..staging_address + image_size].copy_from_slice(data);

        write_mcu_mbox_sram(model, &test_sram_contents);
    }
    #[cfg(not(feature = "fpga_subsystem"))]
    {
        let _ = model;
        let _ = address;
        let _ = data;
    }
}

fn tag_and_get_default_tci(model: &mut DefaultHwModel) -> GetTaggedTciResp {
    let mut tag_cmd = MailboxReq::TagTci(TagTciReq {
        hdr: MailboxReqHeader { chksum: 0 },
        handle: [0u8; 16],
        tag: AUTH_AND_STASH_TCI_TAG,
    });
    tag_cmd.populate_chksum().unwrap();
    model
        .mailbox_execute(
            u32::from(CommandId::DPE_TAG_TCI),
            tag_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let mut get_cmd = MailboxReq::GetTaggedTci(GetTaggedTciReq {
        hdr: MailboxReqHeader { chksum: 0 },
        tag: AUTH_AND_STASH_TCI_TAG,
    });
    get_cmd.populate_chksum().unwrap();
    let resp = model
        .mailbox_execute(
            u32::from(CommandId::DPE_GET_TAGGED_TCI),
            get_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    GetTaggedTciResp::read_from_bytes(resp.as_slice()).unwrap()
}

#[test]
fn test_authorize_and_stash_uses_signed_mcu_runtime_svn() {
    for manifest_source in [AuthManifestSource::VendorOwner, AuthManifestSource::Owner] {
        let mut flags = ImageMetadataFlags(0);
        flags.set_image_source(ImageHashSource::InRequest as u32);
        flags.set_mcu_runtime_svn(7);
        let entry = AuthManifestImageMetadata {
            fw_id: 2,
            flags: flags.0,
            digest: IMAGE_DIGEST1,
            ..Default::default()
        };
        let mut model = match manifest_source {
            AuthManifestSource::VendorOwner => {
                set_auth_manifest(Some(create_auth_manifest_with_metadata(vec![entry])))
            }
            AuthManifestSource::Owner => {
                let mut model =
                    set_auth_manifest(Some(create_auth_manifest_with_metadata(vec![make_entry(
                        3,
                        IMAGE_DIGEST1,
                    )])));
                send_set_owner_auth_manifest(&mut model, &build_owner_manifest(vec![entry], 1));
                model
            }
        };
        let mut cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
            fw_id: FW_ID_2,
            measurement: IMAGE_DIGEST1,
            svn: u32::MAX,
            source: ImageHashSource::InRequest as u32,
            flags: manifest_source.flag_bits(),
            ..Default::default()
        });
        cmd.populate_chksum().unwrap();
        let resp = model
            .mailbox_execute(
                u32::from(CommandId::AUTHORIZE_AND_STASH),
                cmd.as_bytes().unwrap(),
            )
            .unwrap()
            .unwrap();
        let resp = AuthorizeAndStashResp::read_from_bytes(&resp).unwrap();
        assert_eq!(
            resp.auth_req_result,
            match manifest_source {
                AuthManifestSource::VendorOwner => IMAGE_AUTHORIZED_VENDOR_OWNER,
                AuthManifestSource::Owner => IMAGE_AUTHORIZED_OWNER_ONLY,
            }
        );
        let tci = tag_and_get_default_tci(&mut model);
        assert_eq!(tci.svn, 7);
        assert_eq!(tci.tci_current, IMAGE_DIGEST1);
    }
}

fn authorize_from_memory(
    single_dword_dma: bool,
    manifest_source: AuthManifestSource,
    image_source: ImageHashSource,
) {
    const IMAGE_SIZE: usize = 512;

    let image_offset = match image_source {
        ImageHashSource::LoadAddress => 0,
        ImageHashSource::StagingAddress => IMAGE_SIZE,
        _ => unreachable!(),
    };
    let image_source = image_source as u32;
    let mut flags = ImageMetadataFlags(0);
    flags.set_ignore_auth_check(false);
    flags.set_image_source(image_source);
    flags.set_dma_single_dword_read(single_dword_dma);

    let mut test_sram = [0u8; IMAGE_SIZE * 2];
    for (index, byte) in test_sram.iter_mut().enumerate() {
        *byte = (index as u8)
            .wrapping_mul(31)
            .wrapping_add((index >> 8) as u8);
    }

    let fw_digest: [u8; 48] =
        Sha384::digest(&test_sram[image_offset..image_offset + IMAGE_SIZE]).into();
    let (fw_id, expected_result) = match manifest_source {
        AuthManifestSource::VendorOwner => {
            (u32::from_le_bytes(FW_ID_1), IMAGE_AUTHORIZED_VENDOR_OWNER)
        }
        AuthManifestSource::Owner => (OWNER_ONLY_FW_ID, IMAGE_AUTHORIZED_OWNER_ONLY),
    };

    let image_metadata = AuthManifestImageMetadata {
        fw_id,
        flags: flags.0,
        digest: fw_digest,
        image_load_address: TEST_SRAM_BASE,
        image_staging_address: Addr64 {
            lo: TEST_SRAM_BASE.lo + IMAGE_SIZE as u32,
            hi: TEST_SRAM_BASE.hi,
        },
        ..Default::default()
    };
    let mcu_image = {
        let mut arr = [0u8; 256];
        for (i, item) in arr.iter_mut().enumerate() {
            *item = i as u8;
        }
        arr
    };

    let mcu_image_metadata = get_mcu_image_metadata(&mcu_image);
    let mut vendor_owner_metadata = vec![mcu_image_metadata];
    if manifest_source == AuthManifestSource::VendorOwner {
        vendor_owner_metadata.push(image_metadata);
    }
    let auth_manifest = create_auth_manifest_with_metadata(vendor_owner_metadata);
    let mut model = set_auth_manifest_with_test_sram(Some(auth_manifest), &test_sram, &mcu_image);

    write_to_test_sram(&mut model, TEST_SRAM_BASE, &test_sram);
    if manifest_source == AuthManifestSource::Owner {
        let owner_manifest = build_owner_manifest(vec![image_metadata], 1);
        send_set_owner_auth_manifest(&mut model, &owner_manifest);
    }
    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: fw_id.to_le_bytes(),
        measurement: [0; 48],
        source: image_source,
        flags: manifest_source.flag_bits(),
        image_size: IMAGE_SIZE as u32,
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(authorize_and_stash_resp.auth_req_result, expected_result);

    let tagged_tci = tag_and_get_default_tci(&mut model);
    assert_eq!(tagged_tci.tci_current, fw_digest);
}

#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_authorize_from_load_address() {
    authorize_from_memory(
        false,
        AuthManifestSource::VendorOwner,
        ImageHashSource::LoadAddress,
    );
}

#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_authorize_from_load_address_single_dword_dma() {
    authorize_from_memory(
        true,
        AuthManifestSource::VendorOwner,
        ImageHashSource::LoadAddress,
    );
}

#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_authorize_from_staging_address_single_dword_dma() {
    authorize_from_memory(
        true,
        AuthManifestSource::VendorOwner,
        ImageHashSource::StagingAddress,
    );
}

#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_authorize_from_load_address_owner_only_single_dword_dma() {
    authorize_from_memory(
        true,
        AuthManifestSource::Owner,
        ImageHashSource::LoadAddress,
    );
}

#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_authorize_from_staging_address_owner_only_single_dword_dma() {
    authorize_from_memory(
        true,
        AuthManifestSource::Owner,
        ImageHashSource::StagingAddress,
    );
}

#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_authorize_single_dword_rejects_unaligned_address_and_size() {
    const UNALIGNED_ADDRESS_FW_ID: [u8; 4] = 3u32.to_le_bytes();
    const UNALIGNED_SIZE_FW_ID: [u8; 4] = 4u32.to_le_bytes();

    let mut flags = ImageMetadataFlags(0);
    flags.set_ignore_auth_check(false);
    flags.set_image_source(ImageHashSource::LoadAddress as u32);
    flags.set_dma_single_dword_read(true);

    let unaligned_address_metadata = AuthManifestImageMetadata {
        fw_id: u32::from_le_bytes(UNALIGNED_ADDRESS_FW_ID),
        flags: flags.0,
        image_load_address: Addr64 {
            lo: TEST_SRAM_BASE.lo + 1,
            hi: TEST_SRAM_BASE.hi,
        },
        ..Default::default()
    };
    let unaligned_size_metadata = AuthManifestImageMetadata {
        fw_id: u32::from_le_bytes(UNALIGNED_SIZE_FW_ID),
        flags: flags.0,
        image_load_address: TEST_SRAM_BASE,
        ..Default::default()
    };
    let mcu_image = [0xAA; 256];
    let auth_manifest = create_auth_manifest_with_metadata(
        [
            get_mcu_image_metadata(&mcu_image),
            unaligned_address_metadata,
            unaligned_size_metadata,
        ]
        .to_vec(),
    );
    let test_sram = [0u8; 512];
    let mut model = set_auth_manifest_with_test_sram(Some(auth_manifest), &test_sram, &mcu_image);

    for (fw_id, image_size) in [(UNALIGNED_ADDRESS_FW_ID, 512), (UNALIGNED_SIZE_FW_ID, 510)] {
        let mut cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
            hdr: MailboxReqHeader { chksum: 0 },
            fw_id,
            source: ImageHashSource::LoadAddress as u32,
            image_size,
            ..Default::default()
        });
        cmd.populate_chksum().unwrap();

        let err = model
            .mailbox_execute(
                u32::from(CommandId::AUTHORIZE_AND_STASH),
                cmd.as_bytes().unwrap(),
            )
            .unwrap_err();
        assert_error(
            &mut model,
            CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS,
            err,
        );
    }
}

// Exercises an image larger than the DMA engine's 1 MiB per-transfer limit
// (see caliptra-rtl axi_dma_ctrl.sv DMA_MAX_XFER_SIZE). The driver must split
// the hash into multiple <= 1 MiB DMA transfers; this checks the resulting
// digest matches a single-shot SHA384 over the whole image.
// Ignored on FPGA: needs > 1 MiB of staging SRAM.
fn authorize_large_image_from_load_address(single_dword_dma: bool) {
    const EXTENDED_TIMEOUT_CYCLES: u32 = 1_000_000_000;

    let mut flags = ImageMetadataFlags(0);
    flags.set_ignore_auth_check(false);
    flags.set_image_source(ImageHashSource::LoadAddress as u32);
    flags.set_dma_single_dword_read(single_dword_dma);

    // 2 MiB + 3 KiB: spans three DMA transfers (1 MiB, 1 MiB, remainder).
    let mut load_memory_contents = vec![0u8; 2 * 1024 * 1024 + 3 * 1024];
    for (i, b) in load_memory_contents.iter_mut().enumerate() {
        *b = i as u8;
    }

    let mut hasher = Sha384::new();
    hasher.update(&load_memory_contents);
    let fw_digest: [u8; 48] = hasher.finalize().into();

    let image_metadata = AuthManifestImageMetadata {
        fw_id: u32::from_le_bytes(FW_ID_1),
        flags: flags.0,
        digest: fw_digest,
        image_load_address: Addr64 {
            lo: TEST_SRAM_BASE.lo,
            hi: TEST_SRAM_BASE.hi,
        },
        ..Default::default()
    };
    let mcu_image = [0xAAu8; 256];
    let mcu_image_metadata = get_mcu_image_metadata(&mcu_image);
    let auth_manifest =
        create_auth_manifest_with_metadata([mcu_image_metadata, image_metadata].to_vec());
    let args = if single_dword_dma {
        RuntimeTestArgs {
            security_state: Some(*SecurityState::default().set_debug_locked(true)),
            wdt_timeout_cycles: Some(u64::from(EXTENDED_TIMEOUT_CYCLES)),
            ..Default::default()
        }
    } else {
        RuntimeTestArgs::default()
    };
    let mut model = set_auth_manifest_with_test_sram_args(
        Some(auth_manifest),
        &load_memory_contents,
        &mcu_image,
        args,
    );

    write_to_test_sram(
        &mut model,
        image_metadata.image_load_address,
        &load_memory_contents,
    );
    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_1,
        measurement: [0; 48],
        source: ImageHashSource::LoadAddress as u32,
        flags: 0, // Don't skip stash
        image_size: load_memory_contents.len() as u32,
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let start_cycles = model.output().sink().now();
    let resp = if single_dword_dma {
        assert!(model.soc_ifc().cptra_security_state().read().debug_locked());
        model
            .start_mailbox_execute(
                u32::from(CommandId::AUTHORIZE_AND_STASH),
                authorize_and_stash_cmd.as_bytes().unwrap(),
            )
            .unwrap();
        model.step_until_or_timeout("DWORD command watchdog enabled", 100_000, |m| {
            m.soc_ifc().cptra_wdt_timer1_en().read().timer1_en()
        });
        model.step_until_or_timeout(
            "DWORD authorization completion",
            EXTENDED_TIMEOUT_CYCLES,
            |m| {
                assert_eq!(m.soc_ifc().cptra_fw_error_fatal().read(), 0);
                !m.soc_mbox().status().read().status().cmd_busy()
            },
        );
        model.finish_mailbox_execute()
    } else {
        model.mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
    }
    .unwrap()
    .expect("We should have received a response");

    if single_dword_dma {
        let elapsed_cycles = model.output().sink().now() - start_cycles;
        println!("DWORD authorization completed in {elapsed_cycles} cycles");
        assert!(elapsed_cycles > 20_000_000);
        assert!(elapsed_cycles < u64::from(EXTENDED_TIMEOUT_CYCLES));
    }

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(authorize_and_stash_resp.auth_req_result, IMAGE_AUTHORIZED);

    let tagged_tci = tag_and_get_default_tci(&mut model);
    assert_eq!(tagged_tci.tci_current, fw_digest);
}

#[cfg_attr(any(feature = "fpga_realtime", feature = "fpga_subsystem"), ignore)]
#[test]
fn test_authorize_from_load_address_larger_than_1mib() {
    authorize_large_image_from_load_address(false);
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
fn test_authorize_single_dword_with_extended_watchdog() {
    authorize_large_image_from_load_address(true);
}

#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_authorize_from_load_address_incorrect_digest() {
    let mut flags = ImageMetadataFlags(0);
    flags.set_ignore_auth_check(false);
    flags.set_image_source(ImageHashSource::LoadAddress as u32);

    let load_memory_contents = [0x55u8; 512];

    let image_metadata = AuthManifestImageMetadata {
        fw_id: u32::from_le_bytes(FW_ID_1),
        flags: flags.0,
        digest: [0; 48],
        image_load_address: Addr64 {
            lo: TEST_SRAM_BASE.lo,
            hi: TEST_SRAM_BASE.hi,
        },
        ..Default::default()
    };
    let mcu_image = [0xAAu8; 256];
    let mcu_image_metadata = get_mcu_image_metadata(&mcu_image);
    let auth_manifest =
        create_auth_manifest_with_metadata([mcu_image_metadata, image_metadata].to_vec());

    let mut model =
        set_auth_manifest_with_test_sram(Some(auth_manifest), &load_memory_contents, &mcu_image);
    write_to_test_sram(
        &mut model,
        image_metadata.image_load_address,
        &load_memory_contents,
    );
    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_1,
        measurement: [0; 48],
        source: ImageHashSource::LoadAddress as u32,
        flags: 0, // Don't skip stash
        image_size: load_memory_contents.len() as u32,
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(
        authorize_and_stash_resp.auth_req_result,
        IMAGE_HASH_MISMATCH
    );
}

#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_authorize_from_staging_address() {
    authorize_from_memory(
        false,
        AuthManifestSource::VendorOwner,
        ImageHashSource::StagingAddress,
    );
}

#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_authorize_from_staging_address_incorrect_digest() {
    let mut flags = ImageMetadataFlags(0);
    flags.set_ignore_auth_check(false);
    flags.set_image_source(ImageHashSource::StagingAddress as u32);

    let load_memory_contents = [0x55u8; 512];
    let image_metadata = AuthManifestImageMetadata {
        fw_id: u32::from_le_bytes(FW_ID_1),
        flags: flags.0,
        digest: [0; 48],
        image_staging_address: Addr64 {
            lo: TEST_SRAM_BASE.lo,
            hi: TEST_SRAM_BASE.hi,
        },
        ..Default::default()
    };
    let mcu_image = [0xAAu8; 256];
    let mcu_image_metadata = get_mcu_image_metadata(&mcu_image);
    let auth_manifest =
        create_auth_manifest_with_metadata([mcu_image_metadata, image_metadata].to_vec());

    let mut model =
        set_auth_manifest_with_test_sram(Some(auth_manifest), &load_memory_contents, &mcu_image);
    write_to_test_sram(
        &mut model,
        image_metadata.image_staging_address,
        &load_memory_contents,
    );
    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_1,
        measurement: [0; 48],
        source: ImageHashSource::StagingAddress as u32,
        flags: 0, // Don't skip stash
        image_size: load_memory_contents.len() as u32,
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(
        authorize_and_stash_resp.auth_req_result,
        IMAGE_HASH_MISMATCH
    );
}

#[test]
fn test_verify_valid_manifest() {
    // Create the model
    let runtime_args = RuntimeTestArgs::default();

    let mut model = run_rt_test(runtime_args);

    model.step_until_ready_for_runtime();

    // Create a valid auth manifest
    let valid_auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
        pqc_key_type: FwVerificationPqcKeyType::MLDSA,
        svn: 1,
    });

    // Verify the manifest
    let buf = valid_auth_manifest.as_bytes();
    let mut auth_manifest_slice = [0u8; SetAuthManifestReq::MAX_MAN_SIZE];
    auth_manifest_slice[..buf.len()].copy_from_slice(buf);

    let mut verify_auth_manifest_cmd = MailboxReq::VerifyAuthManifest(VerifyAuthManifestReq {
        hdr: MailboxReqHeader { chksum: 0 },
        manifest_size: buf.len() as u32,
        manifest: auth_manifest_slice,
    });
    verify_auth_manifest_cmd.populate_chksum().unwrap();

    let result = model.mailbox_execute(
        u32::from(CommandId::VERIFY_AUTH_MANIFEST),
        verify_auth_manifest_cmd.as_bytes().unwrap(),
    );

    match result {
        Ok(Some(resp)) => {
            let verify_auth_manifest_resp =
                MailboxRespHeader::read_from_bytes(resp.as_slice()).unwrap();
            assert_eq!(
                verify_auth_manifest_resp.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED
            );
        }
        Ok(None) => panic!("Expected a response but got None"),
        Err(e) => panic!("Mailbox execution failed: {:?}", e),
    }

    // Verify that sending a VERIFY_MANIFEST command doesn't set the manifest
    // Authorizing an image should fail
    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_1,
        measurement: IMAGE_DIGEST1,
        source: ImageHashSource::InRequest as u32,
        flags: 0, // Don't skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(
        authorize_and_stash_resp.auth_req_result,
        IMAGE_NOT_AUTHORIZED
    );

    // Set the manifest
    let buf = valid_auth_manifest.as_bytes();
    let mut auth_manifest_slice = [0u8; SetAuthManifestReq::MAX_MAN_SIZE];
    auth_manifest_slice[..buf.len()].copy_from_slice(buf);

    let mut set_auth_manifest_cmd = MailboxReq::SetAuthManifest(SetAuthManifestReq {
        hdr: MailboxReqHeader { chksum: 0 },
        manifest_size: buf.len() as u32,
        manifest: auth_manifest_slice,
    });
    set_auth_manifest_cmd.populate_chksum().unwrap();

    let result = model.mailbox_execute(
        u32::from(CommandId::SET_AUTH_MANIFEST),
        set_auth_manifest_cmd.as_bytes().unwrap(),
    );

    match result {
        Ok(Some(resp)) => {
            let set_auth_manifest_resp =
                MailboxRespHeader::read_from_bytes(resp.as_slice()).unwrap();
            assert_eq!(
                set_auth_manifest_resp.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED
            );
        }
        Ok(None) => panic!("Expected a response but got None"),
        Err(e) => panic!("Mailbox execution failed: {:?}", e),
    }

    // Now authorizing an image should succeed
    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(authorize_and_stash_resp.auth_req_result, IMAGE_AUTHORIZED);
}

#[test]
fn test_verify_invalid_manifest() {
    // Create the model
    let runtime_args = RuntimeTestArgs {
        test_image_options: Some(ImageOptions {
            pqc_key_type: FwVerificationPqcKeyType::MLDSA,
            ..Default::default()
        }),
        ..Default::default()
    };

    let mut model = run_rt_test(runtime_args);

    model.step_until_ready_for_runtime();

    // Create an invalid auth manifest
    let valid_auth_manifest = create_auth_manifest(&AuthManifestBuilderCfg {
        manifest_flags: AuthManifestFlags::VENDOR_SIGNATURE_REQUIRED,
        ..Default::default()
    });

    // Set the valid manifest first
    let buf = valid_auth_manifest.as_bytes();
    let mut auth_manifest_slice = [0u8; SetAuthManifestReq::MAX_MAN_SIZE];
    auth_manifest_slice[..buf.len()].copy_from_slice(buf);

    let mut set_auth_manifest_cmd = MailboxReq::SetAuthManifest(SetAuthManifestReq {
        hdr: MailboxReqHeader { chksum: 0 },
        manifest_size: buf.len() as u32,
        manifest: auth_manifest_slice,
    });
    set_auth_manifest_cmd.populate_chksum().unwrap();

    let result = model.mailbox_execute(
        u32::from(CommandId::SET_AUTH_MANIFEST),
        set_auth_manifest_cmd.as_bytes().unwrap(),
    );

    match result {
        Ok(Some(resp)) => {
            let set_auth_manifest_resp =
                MailboxRespHeader::read_from_bytes(resp.as_slice()).unwrap();
            assert_eq!(
                set_auth_manifest_resp.fips_status,
                MailboxRespHeader::FIPS_STATUS_APPROVED
            );
        }
        Ok(None) => panic!("Expected a response but got None"),
        Err(e) => panic!("Mailbox execution failed: {:?}", e),
    }

    // Modify the manifest to make it invalid (e.g., change a byte)
    let mut invalid_auth_manifest = valid_auth_manifest;
    invalid_auth_manifest.as_mut_bytes()[0] ^= 0xFF;

    // Verify the invalid manifest
    let buf = invalid_auth_manifest.as_bytes();
    let mut auth_manifest_slice = [0u8; SetAuthManifestReq::MAX_MAN_SIZE];
    auth_manifest_slice[..buf.len()].copy_from_slice(buf);

    let mut verify_auth_manifest_cmd = MailboxReq::VerifyAuthManifest(VerifyAuthManifestReq {
        hdr: MailboxReqHeader { chksum: 0 },
        manifest_size: buf.len() as u32,
        manifest: auth_manifest_slice,
    });
    verify_auth_manifest_cmd.populate_chksum().unwrap();

    let result = model.mailbox_execute(
        u32::from(CommandId::VERIFY_AUTH_MANIFEST),
        verify_auth_manifest_cmd.as_bytes().unwrap(),
    );

    match result {
        Ok(Some(resp)) => panic!(
            "Expected an error response but got a valid response: {:?}",
            resp
        ),
        Ok(None) => panic!("Expected a response but got None"),
        Err(_) => {
            // Expected error due to invalid manifest
        }
    }

    // Authorize and stash an image with the old manifest (i.e. the valid one)
    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_1,
        measurement: IMAGE_DIGEST1,
        source: ImageHashSource::InRequest as u32,
        flags: 0, // Don't skip stash
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp = AuthorizeAndStashResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(authorize_and_stash_resp.auth_req_result, IMAGE_AUTHORIZED);
}

#[test]
fn test_authorize_and_stash_pl1_without_skip_stash_fails() {
    let mut model = set_auth_manifest(None);

    // Switch to a non-PL0 pauser (AXI user 2 is not the pl0_pauser).
    model.set_axi_user(2);

    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_1,
        measurement: IMAGE_DIGEST1,
        source: ImageHashSource::InRequest as u32,
        flags: 0, // SKIP_STASH not set
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let result = model.mailbox_execute(
        u32::from(CommandId::AUTHORIZE_AND_STASH),
        authorize_and_stash_cmd.as_bytes().unwrap(),
    );

    assert_eq!(
        result.unwrap_err(),
        ModelError::MailboxCmdFailed(
            caliptra_error::CaliptraError::RUNTIME_INCORRECT_PAUSER_PRIVILEGE_LEVEL.into()
        )
    );
}

#[test]
fn test_authorize_and_stash_pl1_with_skip_stash_success() {
    let mut model = set_auth_manifest(None);

    // Switch to a non-PL0 pauser (AXI user 2 is not the pl0_pauser).
    model.set_axi_user(2);

    let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id: FW_ID_1,
        measurement: IMAGE_DIGEST1,
        source: ImageHashSource::InRequest as u32,
        flags: 1, // SKIP_STASH is set
        ..Default::default()
    });
    authorize_and_stash_cmd.populate_chksum().unwrap();

    let result = model
        .mailbox_execute(
            u32::from(CommandId::AUTHORIZE_AND_STASH),
            authorize_and_stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    let authorize_and_stash_resp =
        AuthorizeAndStashResp::read_from_bytes(result.as_slice()).unwrap();
    assert_eq!(authorize_and_stash_resp.auth_req_result, IMAGE_AUTHORIZED);
}
