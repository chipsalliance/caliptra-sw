// Licensed under the Apache-2.0 license
use crate::common::{run_rt_test, RuntimeTestArgs};
use crate::test_authorize_and_stash::set_auth_manifest;
use crate::test_set_auth_manifest::create_auth_manifest_with_metadata;
use crate::test_set_owner_auth_manifest::{build_owner_manifest, send_set_owner_auth_manifest};
use caliptra_api::mailbox::{ActivateFirmwareFlags, ActivateFirmwareReq};
use caliptra_api::SocManager;
use caliptra_auth_man_types::{Addr64, ImageMetadataFlags};
use caliptra_auth_man_types::{AuthManifestImageMetadata, AuthorizationManifest};
use caliptra_common::checksum::calc_checksum;
use caliptra_common::mailbox_api::{
    AuthManifestSource, AuthorizeAndStashReq, AuthorizeAndStashResp, CommandId, GetTaggedTciReq,
    GetTaggedTciResp, ImageHashSource, MailboxReq, MailboxReqHeader, QuotePcrsEcc384Req,
    QuotePcrsEcc384Resp, TagTciReq,
};
use caliptra_hw_model::{DefaultHwModel, HwModel, InitParams, ModelError};
use caliptra_kat::CaliptraError;
use caliptra_runtime::IMAGE_AUTHORIZED;
use sha2::{Digest, Sha384};
use zerocopy::{FromBytes, IntoBytes};

pub const TEST_SRAM_SIZE: usize = 64 * 1024; // 64 KB

#[cfg(feature = "fpga_subsystem")]
const MCI_BASE: u32 = 0xA8000000;
#[cfg(feature = "fpga_subsystem")]
const MCU_MBOX_SRAM_BASE: u32 = MCI_BASE + 0x400000;
#[cfg(feature = "fpga_subsystem")]
pub const TEST_SRAM_BASE: Addr64 = Addr64 {
    lo: MCU_MBOX_SRAM_BASE,
    hi: 0x0000_0000,
};

#[cfg(not(any(feature = "fpga_subsystem")))]
pub const TEST_SRAM_BASE: Addr64 = Addr64 {
    lo: 0x0050_0000,
    hi: 0x0000_0000,
};

pub const MCU_FW_ID_1: u32 = 0x2;
pub const SOC_FW_ID_1: u32 = 0x3;
pub const INVALID_FW_ID: u32 = 128;

pub const MCU_LOAD_OFFSET: usize = 0x000;

pub const MCU_STAGING_OFFSET: usize = 0x200;

pub const SOC_LOAD_OFFSET: usize = 0x200;

pub const SOC_STAGING_OFFSET: usize = 0x500;

// Must be > 0x100 so the firmware covers the MCU ROM entry point at
// MCU_SRAM + 0x100. On FPGA, MCU ROM jumps to that offset after a
// hitless-update reset.
pub const MCU_FW_SIZE: usize = 0x200;
pub const SOC_FW_SIZE: usize = 256;
const MCU_TCI_TAG: u32 = u32::from_be_bytes(*b"MCFW");
const PCR_ID_STASH_MEASUREMENT: usize = 31;

fn quote_stash_pcr(model: &mut DefaultHwModel) -> [u8; 48] {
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

/// Create a valid RISC-V firmware image that won't crash with an illegal
/// instruction exception on real FPGA hardware. Uses `0x37` repeated, which
/// encodes as `LUI x6, 0x37373` — a valid, harmless RISC-V instruction.
/// The single-byte pattern is byte-swap invariant, which is required because
/// `write_payload_to_mcu_sram` applies a BE byte swap when writing to MCU
/// SRAM via the MCI MMIO window.
fn mcu_test_firmware() -> Vec<u8> {
    vec![0x37u8; MCU_FW_SIZE]
}

#[derive(Debug, Clone)]
struct Image {
    pub fw_id: u32,
    pub staging_offset: usize,
    pub load_offset: usize,
    pub exec_bit: u8,
    pub contents: Vec<u8>,
}

impl Image {
    fn metadata(&self, staging_addr: u64) -> AuthManifestImageMetadata {
        let mut flags = ImageMetadataFlags(0);
        flags.set_ignore_auth_check(false);
        flags.set_image_source(ImageHashSource::StagingAddress as u32);
        flags.set_exec_bit(self.exec_bit as u32);
        let staging_address = staging_addr + self.staging_offset as u64;
        let load_address = staging_addr + self.load_offset as u64;
        AuthManifestImageMetadata {
            fw_id: self.fw_id,
            flags: flags.0,
            digest: Sha384::digest(&self.contents).into(),
            image_staging_address: Addr64 {
                lo: staging_address as u32,
                hi: (staging_address >> 32) as u32,
            },
            image_load_address: Addr64 {
                lo: load_address as u32,
                hi: (load_address >> 32) as u32,
            },
            ..Default::default()
        }
    }
}

fn load_and_authorize_fw(images: &[Image]) -> DefaultHwModel {
    load_and_authorize_fw_with_args(images, RuntimeTestArgs::default())
}

fn load_and_authorize_fw_with_args(images: &[Image], args: RuntimeTestArgs<'_>) -> DefaultHwModel {
    let staging_addr = caliptra_hw_model::new_unbooted(InitParams {
        subsystem_mode: true,
        ..Default::default()
    })
    .unwrap()
    .staging_physical_address()
    .unwrap();

    let auth_manifest = create_auth_manifest_with_metadata(
        images
            .iter()
            .map(|image| image.metadata(staging_addr))
            .collect(),
    );
    let runtime_args = RuntimeTestArgs {
        subsystem_mode: true,
        soc_manifest: Some(auth_manifest.as_bytes()),
        mcu_fw_image: Some(&images[0].contents),
        ..args
    };
    let mut model = run_rt_test(runtime_args);

    send_set_auth_manifest(&mut model, &auth_manifest);

    for image in images {
        model
            .write_payload_to_ss_staging_area(&image.contents, image.staging_offset)
            .unwrap();
        let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
            hdr: MailboxReqHeader { chksum: 0 },
            fw_id: image.fw_id.to_le_bytes(),
            measurement: [0; 48],
            source: ImageHashSource::StagingAddress as u32,
            flags: 1, // Skip stash
            image_size: image.contents.len() as u32,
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
    model
}

fn send_set_auth_manifest(model: &mut DefaultHwModel, auth_manifest: &AuthorizationManifest) {
    let mut command =
        MailboxReq::SetAuthManifest(caliptra_common::mailbox_api::SetAuthManifestReq {
            hdr: MailboxReqHeader { chksum: 0 },
            manifest_size: auth_manifest.as_bytes().len() as u32,
            manifest: {
                let mut bytes =
                    [0u8; caliptra_common::mailbox_api::SetAuthManifestReq::MAX_MAN_SIZE];
                bytes[..auth_manifest.as_bytes().len()].copy_from_slice(auth_manifest.as_bytes());
                bytes
            },
        });
    command.populate_chksum().unwrap();
    model
        .mailbox_execute(
            u32::from(CommandId::SET_AUTH_MANIFEST),
            command.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("SET_AUTH_MANIFEST should return a response");
}

fn send_activate_firmware_cmd(
    model: &mut DefaultHwModel,
    activate_cmd: MailboxReq,
    reset_expected: bool,
) -> std::result::Result<Option<Vec<u8>>, ModelError> {
    start_activate_firmware_cmd(model, activate_cmd.as_bytes().unwrap(), reset_expected)?;
    model.finish_mailbox_execute()
}

fn start_activate_firmware_cmd(
    model: &mut DefaultHwModel,
    request: &[u8],
    reset_expected: bool,
) -> Result<(), ModelError> {
    model.start_mailbox_execute(u32::from(CommandId::ACTIVATE_FIRMWARE), request)?;
    if reset_expected {
        #[cfg(feature = "fpga_subsystem")]
        {
            wait_for_fpga_activation(model, "MCU reset request", |model| {
                model
                    .mci()
                    .intr_block_rf()
                    .notif0_internal_intr_r()
                    .read()
                    .notif_cptra_mcu_reset_req_sts()
            });
            model
                .mci()
                .intr_block_rf()
                .notif0_internal_intr_r()
                .write(|w| w.notif_cptra_mcu_reset_req_sts(true));
            model.mci().reset_request().modify(|r| r.mcu_req(true));
        }
        #[cfg(all(
            not(feature = "verilator"),
            not(feature = "fpga_realtime"),
            not(feature = "fpga_subsystem")
        ))]
        {
            model.step_until(|m| {
                let intr_status = m.mci().intr_block_rf().notif0_internal_intr_r().read();
                intr_status.notif_cptra_mcu_reset_req_sts()
            });
            model
                .mci()
                .intr_block_rf()
                .notif0_internal_intr_r()
                .modify(|r| r.notif_cptra_mcu_reset_req_sts(false));
            model.mci().reset_request().modify(|r| r.mcu_req(true));
        }
    }
    Ok(())
}

#[cfg(feature = "fpga_subsystem")]
fn wait_for_fpga_activation(
    model: &mut DefaultHwModel,
    event: &str,
    mut ready: impl FnMut(&mut DefaultHwModel) -> bool,
) {
    use std::time::{Duration, Instant};

    let deadline = Instant::now() + Duration::from_secs(5);
    while !ready(model) {
        assert!(Instant::now() < deadline, "Timed out waiting for {event}");
        model.step();
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn assert_mcu_activation_succeeds(model: &mut DefaultHwModel, request: &[u8], image: &Image) {
    start_activate_firmware_cmd(model, request, true).unwrap();

    #[cfg(feature = "fpga_subsystem")]
    {
        // The host simulates the reset request, but MCU ROM is the mailbox
        // response reader after the reset. Reading from the host as well races
        // ROM's release of EXECUTE, after which the status reads as busy again.
        wait_for_fpga_activation(
            model,
            "MCU ROM to release the activation mailbox",
            |model| !model.soc_mbox().execute().read().execute(),
        );
    }
    #[cfg(not(feature = "fpga_subsystem"))]
    model
        .finish_mailbox_execute()
        .unwrap()
        .expect("MCU activation must return a response");

    assert_ne!(
        model.soc_ifc().ss_generic_fw_exec_ctrl().at(0).read() & (1 << image.exec_bit),
        0,
        "MCU activation must re-enable execution"
    );
    assert_eq!(
        model
            .read_payload_from_ss_staging_area(image.contents.len(), image.load_offset)
            .unwrap(),
        image.contents,
        "MCU activation must install the authorized image"
    );
}

#[cfg_attr(feature = "fpga_subsystem", allow(dead_code))]
fn tag_and_get_mcu_tci(model: &mut DefaultHwModel) -> GetTaggedTciResp {
    let mut tag_cmd = MailboxReq::TagTci(TagTciReq {
        hdr: MailboxReqHeader { chksum: 0 },
        handle: [0u8; 16],
        tag: MCU_TCI_TAG,
    });
    tag_cmd.populate_chksum().unwrap();
    model
        .mailbox_execute(
            u32::from(CommandId::DPE_TAG_TCI),
            tag_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    get_mcu_tci(model)
}

#[cfg_attr(feature = "fpga_subsystem", allow(dead_code))]
fn get_mcu_tci(model: &mut DefaultHwModel) -> GetTaggedTciResp {
    let mut get_cmd = MailboxReq::GetTaggedTci(GetTaggedTciReq {
        hdr: MailboxReqHeader { chksum: 0 },
        tag: MCU_TCI_TAG,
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

#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_activate_mcu_fw_success() {
    let mcu_contents = mcu_test_firmware();
    #[cfg(not(feature = "fpga_subsystem"))]
    let mcu_digest: [u8; 48] = {
        let mut hasher = Sha384::new();
        hasher.update(&mcu_contents);
        hasher.finalize().into()
    };

    let mcu_image = Image {
        fw_id: MCU_FW_ID_1,
        staging_offset: MCU_STAGING_OFFSET,
        load_offset: MCU_LOAD_OFFSET,
        contents: mcu_contents,
        exec_bit: 2,
    };

    let mut model = load_and_authorize_fw(std::slice::from_ref(&mcu_image));

    // The MCU firmware DPE context is located by tagging the DPE default
    // context. That only works when Caliptra's measurement of the MCU firmware
    // is the last context derived. On the subsystem FPGA, MCU ROM stashes the
    // field entropy state after Caliptra measures the MCU firmware, so the
    // field entropy context is the default one and the MCU firmware context
    // cannot be reached by handle.
    #[cfg(not(feature = "fpga_subsystem"))]
    let initial_mcu_tci = {
        let initial_mcu_tci = tag_and_get_mcu_tci(&mut model);
        assert_eq!(initial_mcu_tci.tci_current, mcu_digest);
        initial_mcu_tci
    };

    // Send ActivateFirmware command
    let mut activate_cmd = MailboxReq::ActivateFirmware(ActivateFirmwareReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id_count: 1,
        mcu_fw_image_size: MCU_FW_SIZE as u32,
        fw_ids: {
            let mut arr = [0u32; 128];
            arr[0] = MCU_FW_ID_1;
            arr
        },
        flags: 0,
    });
    activate_cmd.populate_chksum().unwrap();
    assert_mcu_activation_succeeds(&mut model, activate_cmd.as_bytes().unwrap(), &mcu_image);

    #[cfg(not(feature = "fpga_subsystem"))]
    {
        let updated_mcu_tci = get_mcu_tci(&mut model);
        assert_eq!(updated_mcu_tci.tci_current, mcu_digest);
        assert_eq!(
            updated_mcu_tci.tci_cumulative,
            initial_mcu_tci.tci_cumulative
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
fn test_activate_mcu_runtime_svn_updates_dpe() {
    for manifest_source in [AuthManifestSource::VendorOwner, AuthManifestSource::Owner] {
        let mut image = Image {
            fw_id: MCU_FW_ID_1,
            staging_offset: MCU_STAGING_OFFSET,
            load_offset: MCU_LOAD_OFFSET,
            exec_bit: 2,
            contents: mcu_test_firmware(),
        };
        let mut model = load_and_authorize_fw(std::slice::from_ref(&image));
        let initial_tci = tag_and_get_mcu_tci(&mut model);
        assert_eq!(initial_tci.svn, 0);
        let staging_address = model.staging_physical_address().unwrap();
        if manifest_source == AuthManifestSource::Owner {
            send_set_auth_manifest(
                &mut model,
                &create_auth_manifest_with_metadata(vec![AuthManifestImageMetadata {
                    fw_id: SOC_FW_ID_1,
                    ..Default::default()
                }]),
            );
        }

        for (svn, contents_changed) in [(7, false), (9, true)] {
            if contents_changed {
                image.contents[0] ^= 1;
            }
            let mut metadata = image.metadata(staging_address);
            let mut flags = ImageMetadataFlags(metadata.flags);
            flags.set_mcu_runtime_svn(svn);
            metadata.flags = flags.0;
            let previous_tci = get_mcu_tci(&mut model);
            let previous_pcr31 = quote_stash_pcr(&mut model);
            match manifest_source {
                AuthManifestSource::VendorOwner => send_set_auth_manifest(
                    &mut model,
                    &create_auth_manifest_with_metadata(vec![metadata]),
                ),
                AuthManifestSource::Owner => {
                    send_set_owner_auth_manifest(
                        &mut model,
                        &build_owner_manifest(vec![metadata], 1),
                    );
                }
            }
            assert_eq!(get_mcu_tci(&mut model).svn, previous_tci.svn);
            model
                .write_payload_to_ss_staging_area(&image.contents, image.staging_offset)
                .unwrap();
            let mut cmd = MailboxReq::ActivateFirmware(ActivateFirmwareReq {
                fw_id_count: 1,
                mcu_fw_image_size: image.contents.len() as u32,
                fw_ids: {
                    let mut ids = [0; ActivateFirmwareReq::MAX_FW_ID_COUNT];
                    ids[0] = MCU_FW_ID_1;
                    ids
                },
                flags: manifest_source.flag_bits(),
                ..Default::default()
            });
            cmd.populate_chksum().unwrap();
            assert_mcu_activation_succeeds(&mut model, cmd.as_bytes().unwrap(), &image);

            let tci = get_mcu_tci(&mut model);
            assert_eq!(tci.svn, svn);
            assert_eq!(tci.tci_current, metadata.digest);
            assert_eq!(
                tci.tci_cumulative != previous_tci.tci_cumulative,
                contents_changed
            );
            assert_eq!(
                quote_stash_pcr(&mut model) != previous_pcr31,
                contents_changed
            );
        }
    }
}

#[cfg_attr(any(feature = "fpga_realtime", feature = "fpga_subsystem"), ignore)]
#[test]
fn test_activate_mcu_soc_fw_success() {
    let mcu_image = Image {
        fw_id: MCU_FW_ID_1,
        staging_offset: MCU_STAGING_OFFSET,
        load_offset: MCU_LOAD_OFFSET,
        contents: mcu_test_firmware(),
        exec_bit: 2,
    };

    let soc_image = Image {
        fw_id: SOC_FW_ID_1,
        staging_offset: SOC_STAGING_OFFSET,
        load_offset: SOC_LOAD_OFFSET,
        contents: [0xAAu8; SOC_FW_SIZE].to_vec(),
        exec_bit: 3,
    };

    let mut model = load_and_authorize_fw(&[mcu_image, soc_image]);

    // Send ActivateFirmware command
    let mut activate_cmd = MailboxReq::ActivateFirmware(ActivateFirmwareReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id_count: 2,
        mcu_fw_image_size: MCU_FW_SIZE as u32,
        fw_ids: {
            let mut arr = [0u32; 128];
            arr[0] = MCU_FW_ID_1;
            arr[1] = SOC_FW_ID_1;
            arr
        },
        flags: 0,
    });
    activate_cmd.populate_chksum().unwrap();

    send_activate_firmware_cmd(&mut model, activate_cmd, true)
        .unwrap()
        .expect("We should have received a response");
}

#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_activate_soc_fw_success() {
    let mcu_image = Image {
        fw_id: MCU_FW_ID_1,
        staging_offset: MCU_STAGING_OFFSET,
        load_offset: 0x1000,
        contents: mcu_test_firmware(),
        exec_bit: 2,
    };

    let soc_image = Image {
        fw_id: SOC_FW_ID_1,
        staging_offset: SOC_STAGING_OFFSET,
        load_offset: SOC_LOAD_OFFSET,
        contents: [0xAAu8; SOC_FW_SIZE].to_vec(),
        exec_bit: 3,
    };

    let mut model = load_and_authorize_fw(&[mcu_image, soc_image]);

    // Send ActivateFirmware command
    let mut activate_cmd = MailboxReq::ActivateFirmware(ActivateFirmwareReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id_count: 1,
        mcu_fw_image_size: MCU_FW_SIZE as u32,
        fw_ids: {
            let mut arr = [0u32; 128];
            arr[0] = SOC_FW_ID_1;
            arr
        },
        flags: 0,
    });
    activate_cmd.populate_chksum().unwrap();

    send_activate_firmware_cmd(&mut model, activate_cmd, false)
        .unwrap()
        .expect("We should have received a response");
}

#[test]
fn test_activate_firmware_selects_owner_manifest() {
    const OWNER_SOC_FW_ID: u32 = 11;

    let mut metadata_flags = ImageMetadataFlags(0);
    metadata_flags.set_exec_bit(4);
    let owner_manifest = build_owner_manifest(
        vec![AuthManifestImageMetadata {
            fw_id: OWNER_SOC_FW_ID,
            flags: metadata_flags.0,
            ..Default::default()
        }],
        1,
    );
    let mut model = set_auth_manifest(None);
    send_set_owner_auth_manifest(&mut model, &owner_manifest);

    let request = |flags| ActivateFirmwareReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id_count: 1,
        fw_ids: {
            let mut fw_ids = [0; ActivateFirmwareReq::MAX_FW_ID_COUNT];
            fw_ids[0] = OWNER_SOC_FW_ID;
            fw_ids
        },
        mcu_fw_image_size: 0,
        flags,
    };

    let mut owner_cmd =
        MailboxReq::ActivateFirmware(request(AuthManifestSource::Owner.flag_bits()));
    owner_cmd.populate_chksum().unwrap();
    model
        .mailbox_execute(
            u32::from(CommandId::ACTIVATE_FIRMWARE),
            owner_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("owner-only firmware activation should return a response");

    let expected: u32 = CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS.into();
    for flags in [
        AuthManifestSource::VendorOwner.flag_bits(),
        0b10 << AuthManifestSource::FLAG_SHIFT,
    ] {
        let mut invalid_cmd = MailboxReq::ActivateFirmware(request(flags));
        invalid_cmd.populate_chksum().unwrap();
        assert!(matches!(
            model.mailbox_execute(
                u32::from(CommandId::ACTIVATE_FIRMWARE),
                invalid_cmd.as_bytes().unwrap(),
            ),
            Err(ModelError::MailboxCmdFailed(code)) if code == expected
        ));
    }
}

#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_activate_invalid_fw_id() {
    let mcu_image = Image {
        fw_id: MCU_FW_ID_1,
        staging_offset: MCU_STAGING_OFFSET,
        load_offset: MCU_LOAD_OFFSET,
        contents: mcu_test_firmware(),
        exec_bit: 2,
    };

    let soc_image = Image {
        fw_id: SOC_FW_ID_1,
        staging_offset: SOC_STAGING_OFFSET,
        load_offset: SOC_LOAD_OFFSET,
        contents: [0xAAu8; SOC_FW_SIZE].to_vec(),
        exec_bit: 3,
    };

    let mut model = load_and_authorize_fw(&[mcu_image, soc_image]);

    // Send ActivateFirmware command
    let mut activate_cmd = MailboxReq::ActivateFirmware(ActivateFirmwareReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id_count: 1,
        mcu_fw_image_size: MCU_FW_SIZE as u32,
        fw_ids: {
            let mut arr = [0u32; 128];
            arr[0] = INVALID_FW_ID;
            arr
        },
        flags: 0,
    });
    activate_cmd.populate_chksum().unwrap();

    assert!(send_activate_firmware_cmd(&mut model, activate_cmd, false).is_err());
}

#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_activate_fw_id_not_in_manifest() {
    let mcu_image = Image {
        fw_id: MCU_FW_ID_1,
        staging_offset: MCU_STAGING_OFFSET,
        load_offset: MCU_LOAD_OFFSET,
        contents: mcu_test_firmware(),
        exec_bit: 2,
    };

    let soc_image = Image {
        fw_id: SOC_FW_ID_1,
        staging_offset: SOC_STAGING_OFFSET,
        load_offset: SOC_LOAD_OFFSET,
        contents: [0xAAu8; SOC_FW_SIZE].to_vec(),
        exec_bit: 3,
    };

    let mut model = load_and_authorize_fw(&[mcu_image, soc_image]);

    // Send ActivateFirmware command
    let mut activate_cmd = MailboxReq::ActivateFirmware(ActivateFirmwareReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id_count: 1,
        mcu_fw_image_size: MCU_FW_SIZE as u32,
        fw_ids: {
            let mut arr = [0u32; 128];
            arr[0] = INVALID_FW_ID;
            arr
        },
        flags: 0,
    });
    activate_cmd.populate_chksum().unwrap();

    assert!(send_activate_firmware_cmd(&mut model, activate_cmd, false).is_err());
}

#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_invalid_exec_bit_in_manifest() {
    let mcu_image = Image {
        fw_id: MCU_FW_ID_1,
        staging_offset: MCU_STAGING_OFFSET,
        load_offset: MCU_LOAD_OFFSET,
        contents: mcu_test_firmware(),
        exec_bit: 2,
    };

    let soc_image = Image {
        fw_id: SOC_FW_ID_1,
        staging_offset: SOC_STAGING_OFFSET,
        load_offset: SOC_LOAD_OFFSET,
        contents: [0xAAu8; SOC_FW_SIZE].to_vec(),
        exec_bit: 0,
    };

    let mut model = load_and_authorize_fw(&[mcu_image, soc_image]);

    // Send ActivateFirmware command
    let mut activate_cmd = MailboxReq::ActivateFirmware(ActivateFirmwareReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id_count: 1,
        mcu_fw_image_size: MCU_FW_SIZE as u32,
        fw_ids: {
            let mut arr = [0u32; 128];
            arr[0] = SOC_FW_ID_1;
            arr
        },
        flags: 0,
    });
    activate_cmd.populate_chksum().unwrap();

    assert!(send_activate_firmware_cmd(&mut model, activate_cmd, false).is_err());
}

/// Backward-compat: clients that pre-date the `flags` field send a request
/// truncated to `size_of::<ActivateFirmwareReq>() - 4` bytes (no `flags`
/// trailer). The runtime must treat the missing field as zero and proceed
/// with the hitless-update path that those clients expect.
#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_activate_firmware_old_format_no_flags() {
    let mcu_image = Image {
        fw_id: MCU_FW_ID_1,
        staging_offset: MCU_STAGING_OFFSET,
        load_offset: MCU_LOAD_OFFSET,
        contents: mcu_test_firmware(),
        exec_bit: 2,
    };

    let mut model = load_and_authorize_fw(std::slice::from_ref(&mcu_image));

    // Build the request via the current `ActivateFirmwareReq` struct (which
    // includes `flags`), then truncate the trailing `flags` u32 off the wire
    // bytes so the runtime parser sees exactly what an old client would have
    // sent. Compute the checksum over the truncated bytes (excluding the
    // 4-byte `chksum` field).
    let req = ActivateFirmwareReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id_count: 1,
        mcu_fw_image_size: MCU_FW_SIZE as u32,
        fw_ids: {
            let mut arr = [0u32; 128];
            arr[0] = MCU_FW_ID_1;
            arr
        },
        flags: 0,
    };
    let full_bytes = req.as_bytes();
    let old_len = full_bytes.len() - core::mem::size_of::<u32>();
    let mut truncated = full_bytes[..old_len].to_vec();

    // Patch the checksum so it covers exactly the truncated payload.
    let chksum = calc_checksum(
        u32::from(CommandId::ACTIVATE_FIRMWARE),
        &truncated[core::mem::size_of::<u32>()..],
    );
    truncated[..core::mem::size_of::<u32>()].copy_from_slice(&chksum.to_le_bytes());

    assert_mcu_activation_succeeds(&mut model, &truncated, &mcu_image);
}

/// Reject unknown flag bits with `RUNTIME_MAILBOX_INVALID_PARAMS`. The
/// reserved high bit acts as a stand-in for any future undefined flag.
#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_activate_firmware_unknown_flag_bit_rejected() {
    let mcu_image = Image {
        fw_id: MCU_FW_ID_1,
        staging_offset: MCU_STAGING_OFFSET,
        load_offset: MCU_LOAD_OFFSET,
        contents: mcu_test_firmware(),
        exec_bit: 2,
    };

    let mut model = load_and_authorize_fw(&[mcu_image]);

    let mut activate_cmd = MailboxReq::ActivateFirmware(ActivateFirmwareReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id_count: 1,
        mcu_fw_image_size: MCU_FW_SIZE as u32,
        fw_ids: {
            let mut arr = [0u32; 128];
            arr[0] = MCU_FW_ID_1;
            arr
        },
        // A bit that is not part of `ActivateFirmwareFlags`.
        flags: 1 << 31,
    });
    activate_cmd.populate_chksum().unwrap();

    assert!(send_activate_firmware_cmd(&mut model, activate_cmd, false).is_err());
}

/// `INITIAL_ACTIVATE` is only honored when ROM set
/// `BootMode::EncryptedFirmware`. In the normal boot flow used by this test
/// the boot mode is `Normal`, so Caliptra must reject the request rather
/// than skip the hitless-update steps.
#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_activate_firmware_initial_activate_wrong_boot_mode() {
    let mcu_image = Image {
        fw_id: MCU_FW_ID_1,
        staging_offset: MCU_STAGING_OFFSET,
        load_offset: MCU_LOAD_OFFSET,
        contents: mcu_test_firmware(),
        exec_bit: 2,
    };

    let mut model = load_and_authorize_fw(&[mcu_image]);

    let mut activate_cmd = MailboxReq::ActivateFirmware(ActivateFirmwareReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id_count: 1,
        mcu_fw_image_size: MCU_FW_SIZE as u32,
        fw_ids: {
            let mut arr = [0u32; 128];
            arr[0] = MCU_FW_ID_1;
            arr
        },
        flags: ActivateFirmwareFlags::INITIAL_ACTIVATE.bits(),
    });
    activate_cmd.populate_chksum().unwrap();

    // `load_and_authorize_fw` does a normal boot, so boot_mode is Normal.
    // The flag must be rejected.
    assert!(send_activate_firmware_cmd(&mut model, activate_cmd, false).is_err());
}

/// `INITIAL_ACTIVATE` requires the MCU image bit to be in the activation
/// bitmap. Sending it with only SoC ids must be rejected.
#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_activate_firmware_initial_activate_without_mcu_bit_rejected() {
    let mcu_image = Image {
        fw_id: MCU_FW_ID_1,
        staging_offset: MCU_STAGING_OFFSET,
        load_offset: MCU_LOAD_OFFSET,
        contents: mcu_test_firmware(),
        exec_bit: 2,
    };

    let soc_image = Image {
        fw_id: SOC_FW_ID_1,
        staging_offset: SOC_STAGING_OFFSET,
        load_offset: SOC_LOAD_OFFSET,
        contents: [0xAAu8; SOC_FW_SIZE].to_vec(),
        exec_bit: 3,
    };

    let mut model = load_and_authorize_fw(&[mcu_image, soc_image]);

    let mut activate_cmd = MailboxReq::ActivateFirmware(ActivateFirmwareReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id_count: 1,
        mcu_fw_image_size: MCU_FW_SIZE as u32,
        fw_ids: {
            let mut arr = [0u32; 128];
            arr[0] = SOC_FW_ID_1;
            arr
        },
        flags: ActivateFirmwareFlags::INITIAL_ACTIVATE.bits(),
    });
    activate_cmd.populate_chksum().unwrap();

    assert!(send_activate_firmware_cmd(&mut model, activate_cmd, false).is_err());
}

#[cfg_attr(any(feature = "fpga_realtime", feature = "fpga_subsystem"), ignore)]
#[test]
fn test_activate_mcu_fw_load_address_mismatch() {
    assert_mcu_load_address_mismatch_rejected(0x1000, AuthManifestSource::VendorOwner);
}

#[cfg(target_pointer_width = "64")]
#[cfg_attr(any(feature = "fpga_realtime", feature = "fpga_subsystem"), ignore)]
#[test]
fn test_activate_mcu_fw_load_address_high_word_mismatch() {
    assert_mcu_load_address_mismatch_rejected(0x1_0000_0000, AuthManifestSource::VendorOwner);
}

#[cfg_attr(any(feature = "fpga_realtime", feature = "fpga_subsystem"), ignore)]
#[test]
fn test_activate_owner_mcu_fw_load_address_mismatch() {
    assert_mcu_load_address_mismatch_rejected(0x1000, AuthManifestSource::Owner);
}

#[cfg_attr(any(feature = "fpga_realtime", feature = "fpga_subsystem"), ignore)]
#[test]
fn test_activate_mcu_fw_staging_address_overflow() {
    for manifest_source in [AuthManifestSource::VendorOwner, AuthManifestSource::Owner] {
        assert_mcu_activation_range_checked(manifest_source, McuRangeError::StagingAddressOverflow);
    }
}

#[cfg_attr(any(feature = "fpga_realtime", feature = "fpga_subsystem"), ignore)]
#[test]
fn test_activate_mcu_fw_size_exceeds_sram() {
    for manifest_source in [AuthManifestSource::VendorOwner, AuthManifestSource::Owner] {
        assert_mcu_activation_range_checked(manifest_source, McuRangeError::ImageTooLarge);
    }
}

enum McuRangeError {
    StagingAddressOverflow,
    ImageTooLarge,
}

fn assert_mcu_activation_range_checked(
    manifest_source: AuthManifestSource,
    range_error: McuRangeError,
) {
    let mcu_image = Image {
        fw_id: MCU_FW_ID_1,
        staging_offset: 0x2000,
        load_offset: MCU_LOAD_OFFSET,
        contents: mcu_test_firmware(),
        exec_bit: 2,
    };
    let soc_image = Image {
        fw_id: SOC_FW_ID_1,
        staging_offset: SOC_STAGING_OFFSET,
        load_offset: SOC_LOAD_OFFSET,
        contents: vec![0xAA; SOC_FW_SIZE],
        exec_bit: 3,
    };
    let staged_contents = vec![0x73; 1024 * 1024];
    let mut model = load_and_authorize_fw_with_args(
        &[mcu_image.clone(), soc_image.clone()],
        RuntimeTestArgs {
            test_sram: Some(&staged_contents),
            ..RuntimeTestArgs::test_productions_args()
        },
    );
    let mcu_sram_size = model.mci().hw_config1().read().mcu_sram_size() * 1024;
    assert!(mcu_sram_size >= MCU_FW_SIZE as u32);
    assert!(mcu_sram_size as usize <= staged_contents.len());
    let staging_address = model.staging_physical_address().unwrap();
    if manifest_source == AuthManifestSource::Owner {
        let vendor_manifest = create_auth_manifest_with_metadata(vec![AuthManifestImageMetadata {
            fw_id: INVALID_FW_ID,
            ..soc_image.metadata(staging_address)
        }]);
        send_set_auth_manifest(&mut model, &vendor_manifest);
    }
    let image_size = match range_error {
        McuRangeError::StagingAddressOverflow => MCU_FW_SIZE as u32,
        McuRangeError::ImageTooLarge => mcu_sram_size,
    };
    let updated_contents = &staged_contents[..image_size as usize];
    let metadata = AuthManifestImageMetadata {
        image_staging_address: TEST_SRAM_BASE,
        digest: Sha384::digest(updated_contents).into(),
        ..mcu_image.metadata(staging_address)
    };
    let mut invalid_metadata = metadata;
    let invalid_sizes = match range_error {
        McuRangeError::StagingAddressOverflow => {
            invalid_metadata.image_staging_address = Addr64 {
                lo: 0xffff_ff00,
                hi: u32::MAX,
            };
            vec![image_size]
        }
        McuRangeError::ImageTooLarge => vec![mcu_sram_size + 1, mcu_sram_size + 4, u32::MAX],
    };
    let send_manifest = |model: &mut DefaultHwModel, mcu_metadata| {
        let metadata = vec![mcu_metadata, soc_image.metadata(staging_address)];
        match manifest_source {
            AuthManifestSource::Owner => {
                send_set_owner_auth_manifest(model, &build_owner_manifest(metadata, 1));
            }
            AuthManifestSource::VendorOwner => {
                send_set_auth_manifest(model, &create_auth_manifest_with_metadata(metadata));
            }
        }
    };
    send_manifest(&mut model, invalid_metadata);
    let initial_mcu_tci = tag_and_get_mcu_tci(&mut model);
    let activation_request = |image_size| {
        MailboxReq::ActivateFirmware(ActivateFirmwareReq {
            fw_id_count: 2,
            mcu_fw_image_size: image_size,
            fw_ids: {
                let mut fw_ids = [0; ActivateFirmwareReq::MAX_FW_ID_COUNT];
                fw_ids[0] = MCU_FW_ID_1;
                fw_ids[1] = SOC_FW_ID_1;
                fw_ids
            },
            flags: manifest_source.flag_bits(),
            ..Default::default()
        })
    };
    for invalid_size in invalid_sizes {
        assert_mcu_activation_rejected_without_side_effects(
            &mut model,
            activation_request(invalid_size),
        );
    }

    send_manifest(&mut model, metadata);
    let mut activate_cmd = activation_request(image_size);
    activate_cmd.populate_chksum().unwrap();
    send_activate_firmware_cmd(&mut model, activate_cmd, true)
        .unwrap()
        .expect("Activation should succeed with a valid source range and image size");
    assert_eq!(
        model
            .read_payload_from_ss_staging_area(image_size as usize, MCU_LOAD_OFFSET)
            .unwrap(),
        updated_contents
    );
    assert_eq!(
        model.soc_ifc().ss_generic_fw_exec_ctrl().at(0).read() & ((1 << 2) | (1 << 3)),
        (1 << 2) | (1 << 3)
    );
    let updated_mcu_tci = get_mcu_tci(&mut model);
    assert_eq!(updated_mcu_tci.tci_current, metadata.digest);
    assert_ne!(updated_mcu_tci.tci_current, initial_mcu_tci.tci_current);
    assert_ne!(
        updated_mcu_tci.tci_cumulative,
        initial_mcu_tci.tci_cumulative
    );
}

fn assert_mcu_activation_rejected_without_side_effects(
    model: &mut DefaultHwModel,
    mut activate_cmd: MailboxReq,
) {
    let initial_mcu_tci = get_mcu_tci(model);
    let initial_exec_ctrl: [u32; 4] =
        core::array::from_fn(|index| model.soc_ifc().ss_generic_fw_exec_ctrl().at(index).read());
    let initial_reset_reason = u32::from(model.mci().reset_reason().read());
    let mcu_sram_size = model.mci().hw_config1().read().mcu_sram_size() as usize * 1024;
    let initial_mcu_contents = model
        .read_payload_from_ss_staging_area(mcu_sram_size, MCU_LOAD_OFFSET)
        .unwrap();
    activate_cmd.populate_chksum().unwrap();
    model
        .start_mailbox_execute(
            u32::from(CommandId::ACTIVATE_FIRMWARE),
            activate_cmd.as_bytes().unwrap(),
        )
        .unwrap();
    for _ in 0..100_000 {
        model.step();
    }
    assert!(!model
        .mci()
        .intr_block_rf()
        .notif0_internal_intr_r()
        .read()
        .notif_cptra_mcu_reset_req_sts());
    assert_eq!(
        model.finish_mailbox_execute(),
        Err(ModelError::MailboxCmdFailed(
            CaliptraError::IMAGE_VERIFIER_ACTIVATION_FAILED.into()
        ))
    );
    let final_exec_ctrl: [u32; 4] =
        core::array::from_fn(|index| model.soc_ifc().ss_generic_fw_exec_ctrl().at(index).read());
    assert_eq!(final_exec_ctrl, initial_exec_ctrl);
    assert_eq!(
        u32::from(model.mci().reset_reason().read()),
        initial_reset_reason
    );
    assert_eq!(
        model
            .read_payload_from_ss_staging_area(mcu_sram_size, MCU_LOAD_OFFSET)
            .unwrap(),
        initial_mcu_contents
    );
    let final_mcu_tci = get_mcu_tci(model);
    assert_eq!(final_mcu_tci.tci_current, initial_mcu_tci.tci_current);
    assert_eq!(final_mcu_tci.tci_cumulative, initial_mcu_tci.tci_cumulative);
}

fn assert_mcu_load_address_mismatch_rejected(
    load_offset: usize,
    manifest_source: AuthManifestSource,
) {
    let approved_contents = mcu_test_firmware();
    let mcu_image = Image {
        fw_id: MCU_FW_ID_1,
        staging_offset: 0x2000,
        load_offset,
        contents: approved_contents.clone(),
        exec_bit: 2,
    };
    let soc_image = Image {
        fw_id: SOC_FW_ID_1,
        staging_offset: SOC_STAGING_OFFSET,
        load_offset: SOC_LOAD_OFFSET,
        contents: vec![0xAA; SOC_FW_SIZE],
        exec_bit: 3,
    };
    let mut model = load_and_authorize_fw_with_args(
        &[mcu_image.clone(), soc_image.clone()],
        RuntimeTestArgs::test_productions_args(),
    );
    let staging_address = model.staging_physical_address().unwrap();
    if manifest_source == AuthManifestSource::Owner {
        let vendor_manifest = create_auth_manifest_with_metadata(vec![AuthManifestImageMetadata {
            fw_id: INVALID_FW_ID,
            ..soc_image.metadata(staging_address)
        }]);
        send_set_auth_manifest(&mut model, &vendor_manifest);
        let owner_manifest = build_owner_manifest(
            vec![
                mcu_image.metadata(staging_address),
                soc_image.metadata(staging_address),
            ],
            1,
        );
        send_set_owner_auth_manifest(&mut model, &owner_manifest);
    }
    model
        .write_payload_to_ss_staging_area(&approved_contents, 0x1000)
        .unwrap();
    model
        .write_payload_to_ss_staging_area(&vec![0x73; MCU_FW_SIZE], 0x2000)
        .unwrap();
    let initial_mcu_tci = tag_and_get_mcu_tci(&mut model);

    let activate_cmd = MailboxReq::ActivateFirmware(ActivateFirmwareReq {
        fw_id_count: 2,
        mcu_fw_image_size: MCU_FW_SIZE as u32,
        fw_ids: {
            let mut fw_ids = [0; ActivateFirmwareReq::MAX_FW_ID_COUNT];
            fw_ids[0] = MCU_FW_ID_1;
            fw_ids[1] = SOC_FW_ID_1;
            fw_ids
        },
        flags: manifest_source.flag_bits(),
        ..Default::default()
    });
    assert_mcu_activation_rejected_without_side_effects(&mut model, activate_cmd);

    let updated_image = Image {
        load_offset: MCU_LOAD_OFFSET,
        contents: vec![0x73; MCU_FW_SIZE],
        ..mcu_image
    };
    let updated_metadata = vec![updated_image.metadata(staging_address)];
    if manifest_source == AuthManifestSource::Owner {
        let manifest = build_owner_manifest(updated_metadata, 1);
        send_set_owner_auth_manifest(&mut model, &manifest);
    } else {
        let manifest = create_auth_manifest_with_metadata(updated_metadata);
        send_set_auth_manifest(&mut model, &manifest);
    }
    model
        .write_payload_to_ss_staging_area(&updated_image.contents, updated_image.staging_offset)
        .unwrap();
    let mut activate_cmd = MailboxReq::ActivateFirmware(ActivateFirmwareReq {
        fw_id_count: 1,
        mcu_fw_image_size: MCU_FW_SIZE as u32,
        fw_ids: {
            let mut fw_ids = [0; ActivateFirmwareReq::MAX_FW_ID_COUNT];
            fw_ids[0] = MCU_FW_ID_1;
            fw_ids
        },
        flags: manifest_source.flag_bits(),
        ..Default::default()
    });
    activate_cmd.populate_chksum().unwrap();
    send_activate_firmware_cmd(&mut model, activate_cmd, true)
        .unwrap()
        .expect("Activation should succeed after correcting the manifest");
    assert_eq!(
        model
            .read_payload_from_ss_staging_area(MCU_FW_SIZE, MCU_LOAD_OFFSET)
            .unwrap(),
        updated_image.contents
    );
    assert_ne!(
        model.soc_ifc().ss_generic_fw_exec_ctrl().at(0).read() & (1 << 2),
        0
    );
    let updated_mcu_tci = get_mcu_tci(&mut model);
    let updated_digest: [u8; 48] = Sha384::digest(&updated_image.contents).into();
    assert_eq!(updated_mcu_tci.tci_current, updated_digest);
    assert_ne!(updated_mcu_tci.tci_current, initial_mcu_tci.tci_current);
    assert_ne!(
        updated_mcu_tci.tci_cumulative,
        initial_mcu_tci.tci_cumulative
    );
}

#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_activate_mcu_fw_digest_mismatch() {
    let mcu_image = Image {
        fw_id: MCU_FW_ID_1,
        staging_offset: MCU_STAGING_OFFSET,
        load_offset: MCU_LOAD_OFFSET,
        contents: mcu_test_firmware(),
        exec_bit: 2,
    };

    let mut model = load_and_authorize_fw(&[mcu_image]);

    #[cfg(not(feature = "fpga_subsystem"))]
    let initial_mcu_tci = tag_and_get_mcu_tci(&mut model);

    // Tamper with the image in the staging area so the digest won't match the manifest
    model
        .write_payload_to_ss_staging_area(&[0x75u8, 0x37u8, 0x37u8, 0x37u8], MCU_STAGING_OFFSET)
        .unwrap();

    // Send ActivateFirmware command
    let mut activate_cmd = MailboxReq::ActivateFirmware(ActivateFirmwareReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id_count: 1,
        mcu_fw_image_size: MCU_FW_SIZE as u32,
        fw_ids: {
            let mut arr = [0u32; 128];
            arr[0] = MCU_FW_ID_1;
            arr
        },
        flags: 0,
    });
    activate_cmd.populate_chksum().unwrap();

    assert_eq!(
        send_activate_firmware_cmd(&mut model, activate_cmd, true),
        Err(ModelError::MailboxCmdFailed(
            CaliptraError::IMAGE_VERIFIER_ACTIVATION_FAILED.into()
        ))
    );
    assert_eq!(
        model.soc_ifc().ss_generic_fw_exec_ctrl().at(0).read() & (1 << 2),
        0
    );
    #[cfg(not(feature = "fpga_subsystem"))]
    {
        let final_mcu_tci = get_mcu_tci(&mut model);
        assert_eq!(final_mcu_tci.tci_current, initial_mcu_tci.tci_current);
        assert_eq!(final_mcu_tci.tci_cumulative, initial_mcu_tci.tci_cumulative);
    }
}

#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_activate_firmware_cannot_be_called_from_pl1() {
    // Boot with no PL0 pauser so that every caller is PL1. No auth manifest is
    // loaded: the privilege check is the first thing ACTIVATE_FIRMWARE does, so
    // a PL1 caller must be rejected before any request parsing or manifest
    // lookup. A PL0 caller would instead get past the check and fail later with
    // RUNTIME_MAILBOX_INVALID_PARAMS.
    let mut image_opts = caliptra_builder::ImageOptions::default();
    image_opts.vendor_config.pl0_pauser = None;

    let mut model = run_rt_test(RuntimeTestArgs {
        subsystem_mode: true,
        test_image_options: Some(image_opts),
        ..Default::default()
    });

    model.step_until(|m| {
        m.soc_ifc().cptra_boot_status().read()
            == u32::from(caliptra_runtime::RtBootStatus::RtReadyForCommands)
    });

    let mut activate_cmd = MailboxReq::ActivateFirmware(ActivateFirmwareReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id_count: 1,
        mcu_fw_image_size: MCU_FW_SIZE as u32,
        fw_ids: {
            let mut arr = [0u32; 128];
            arr[0] = MCU_FW_ID_1;
            arr
        },
        flags: 0,
    });
    activate_cmd.populate_chksum().unwrap();

    assert_eq!(
        model.mailbox_execute(
            u32::from(CommandId::ACTIVATE_FIRMWARE),
            activate_cmd.as_bytes().unwrap(),
        ),
        Err(ModelError::MailboxCmdFailed(
            CaliptraError::RUNTIME_INCORRECT_PAUSER_PRIVILEGE_LEVEL.into()
        ))
    );
}
