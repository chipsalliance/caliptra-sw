// Licensed under the Apache-2.0 license
use crate::common::{run_rt_test, RuntimeTestArgs};
use crate::test_authorize_and_stash::set_auth_manifest;
use crate::test_authorize_and_stash::set_auth_manifest_with_test_sram;
use crate::test_set_auth_manifest::create_auth_manifest_with_metadata;
use crate::test_set_owner_auth_manifest::{build_owner_manifest, send_set_owner_auth_manifest};
use caliptra_api::{mailbox::ActivateFirmwareReq, SocManager};
use caliptra_auth_man_types::{Addr64, ImageMetadataFlags};
use caliptra_auth_man_types::{AuthManifestImageMetadata, AuthorizationManifest};
use caliptra_common::mailbox_api::{
    AuthManifestSource, AuthorizeAndStashReq, AuthorizeAndStashResp, CommandId, GetTaggedTciReq,
    GetTaggedTciResp, ImageHashSource, MailboxReq, MailboxReqHeader, SetAuthManifestReq, TagTciReq,
};
use caliptra_error::CaliptraError;
use caliptra_hw_model::{DefaultHwModel, HwModel, ModelError};
use caliptra_image_types::FwVerificationPqcKeyType;
use caliptra_runtime::{IMAGE_AUTHORIZED, IMAGE_AUTHORIZED_OWNER_ONLY};
use sha2::{Digest, Sha384};
use zerocopy::{FromBytes, IntoBytes};

pub const TEST_SRAM_SIZE: usize = 0x1000;

#[cfg(feature = "fpga_subsystem")]
const MCI_BASE: u32 = 0xA8000000;
// On the FPGA subsystem the test stages firmware in MCU SRAM directly (the
// same region the production DMA in `ActivateFirmware` writes to). This way
// the post-DMA `AuthorizeAndStash(LoadAddress)` (added in #3719) reads from
// the same address Caliptra just DMA'd into, and the test never has to
// acquire the MCU mailbox SRAM lock (which would block the MCU ROM's
// hitless-update flow when MCU comes out of reset).
#[cfg(feature = "fpga_subsystem")]
const MCU_SRAM_BASE: u32 = MCI_BASE + 0xC00000;
#[cfg(feature = "fpga_subsystem")]
pub const TEST_SRAM_BASE: Addr64 = Addr64 {
    lo: MCU_SRAM_BASE,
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

pub const MCU_LOAD_ADDRESS: Addr64 = Addr64 {
    lo: TEST_SRAM_BASE.lo,
    hi: 0x0000_0000,
};

pub const MCU_STAGING_ADDRESS: Addr64 = Addr64 {
    lo: TEST_SRAM_BASE.lo + 0x300,
    hi: 0x0000_0000,
};

pub const SOC_LOAD_ADDRESS: Addr64 = Addr64 {
    lo: TEST_SRAM_BASE.lo + 0x200,
    hi: 0x0000_0000,
};

pub const SOC_STAGING_ADDRESS: Addr64 = Addr64 {
    lo: TEST_SRAM_BASE.lo + 0x500,
    hi: 0x0000_0000,
};

// Must be > 0x100 so the firmware covers the MCU ROM entry point at
// MCU_SRAM + 0x100. On FPGA, MCU ROM jumps to that offset after a
// hitless-update reset.
pub const MCU_FW_SIZE: usize = 0x200;
pub const SOC_FW_SIZE: usize = 256;
const MCU_TCI_TAG: u32 = u32::from_be_bytes(*b"MCFW");

/// Create non-returning RISC-V firmware from a byte-swap-invariant word whose
/// first halfword is `c.j 0` (`0xa001`).
fn mcu_test_firmware() -> Vec<u8> {
    const LOOP_INSTRUCTION: [u8; 4] = [0x01, 0xa0, 0xa0, 0x01];

    LOOP_INSTRUCTION.repeat(MCU_FW_SIZE / LOOP_INSTRUCTION.len())
}

#[test]
fn test_mcu_test_firmware_encoding() {
    for word in mcu_test_firmware().chunks_exact(4) {
        let word: [u8; 4] = word.try_into().unwrap();
        assert_eq!(word, [word[3], word[2], word[1], word[0]]);
        assert_eq!(u16::from_le_bytes([word[0], word[1]]), 0xa001);
    }
}

#[derive(Debug, Clone)]
struct Image {
    pub fw_id: u32,
    pub staging_address: Addr64,
    pub load_address: Addr64,
    pub exec_bit: u8,
    pub contents: Vec<u8>,
}

fn load_and_authorize_fw(images: &[Image]) -> DefaultHwModel {
    load_and_authorize_fw_from_manifest(images, AuthManifestSource::VendorOwner)
}

fn load_and_authorize_fw_from_manifest(
    images: &[Image],
    manifest_source: AuthManifestSource,
) -> DefaultHwModel {
    let mut image_metadata = Vec::new();
    let mut test_sram_contents = vec![0u8; TEST_SRAM_SIZE];
    for image in images {
        let mut flags = ImageMetadataFlags(0);
        flags.set_ignore_auth_check(false);
        flags.set_image_source(ImageHashSource::StagingAddress as u32);
        flags.set_exec_bit(image.exec_bit as u32);

        let load_memory_contents = image.contents.clone();

        let mut hasher = Sha384::new();
        hasher.update(load_memory_contents);
        let fw_digest = hasher.finalize();

        image_metadata.push(AuthManifestImageMetadata {
            fw_id: image.fw_id,
            flags: flags.0,
            digest: fw_digest.into(),
            image_staging_address: image.staging_address,
            image_load_address: image.load_address,
            ..Default::default()
        });

        // Load the firmware contents into the staging area in test SRAM
        let staging_address = image.staging_address.lo as usize - TEST_SRAM_BASE.lo as usize;
        let image_size = image.contents.len();
        test_sram_contents.resize(
            test_sram_contents.len().max(staging_address + image_size),
            0,
        );
        test_sram_contents[staging_address..staging_address + image_size]
            .copy_from_slice(&image.contents);

        // Seed the boot fixture's load address. Activation metadata below is
        // rebound to the actual MCU SRAM destination after boot.
        #[cfg(not(feature = "fpga_subsystem"))]
        {
            let load_address = image.load_address.lo as usize - TEST_SRAM_BASE.lo as usize;
            assert!(load_address + image_size <= test_sram_contents.len());
            test_sram_contents[load_address..load_address + image_size]
                .copy_from_slice(&image.contents);
        }
    }

    let auth_manifest = create_auth_manifest_with_metadata(image_metadata.clone());
    let mut model = set_auth_manifest_with_test_sram(
        Some(auth_manifest),
        &test_sram_contents,
        &images[0].contents,
    );

    #[cfg(feature = "fpga_subsystem")]
    {
        write_payload_to_mcu_sram(&mut model, &test_sram_contents);
    }

    let mcu_load_address = mcu_load_address(&mut model);
    for metadata in &mut image_metadata {
        if metadata.fw_id == MCU_FW_ID_1 {
            metadata.image_load_address = mcu_load_address;
        }
    }

    if manifest_source == AuthManifestSource::Owner {
        // Recovery boots from the vendor + owner manifest. Move the test images
        // to the owner collection only after boot, avoiding firmware-ID collisions.
        let vendor_manifest = create_auth_manifest_with_metadata(vec![AuthManifestImageMetadata {
            fw_id: 10,
            ..Default::default()
        }]);
        send_set_auth_manifest(&mut model, &vendor_manifest);
        send_set_owner_auth_manifest(&mut model, &build_owner_manifest(image_metadata, 1));
    } else {
        send_set_auth_manifest(
            &mut model,
            &create_auth_manifest_with_metadata(image_metadata),
        );
    }

    for image in images {
        let mut authorize_and_stash_cmd = MailboxReq::AuthorizeAndStash(AuthorizeAndStashReq {
            hdr: MailboxReqHeader { chksum: 0 },
            fw_id: image.fw_id.to_le_bytes(),
            measurement: [0; 48],
            source: ImageHashSource::StagingAddress as u32,
            flags: manifest_source.flag_bits(),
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
        let expected = match manifest_source {
            AuthManifestSource::VendorOwner => IMAGE_AUTHORIZED,
            AuthManifestSource::Owner => IMAGE_AUTHORIZED_OWNER_ONLY,
        };
        assert_eq!(authorize_and_stash_resp.auth_req_result, expected);
    }
    model
}

fn mcu_load_address(model: &mut DefaultHwModel) -> Addr64 {
    let low = model.soc_ifc().ss_mci_base_addr_l().read();
    let high = model.soc_ifc().ss_mci_base_addr_h().read();
    let base = (u64::from(high) << 32) | u64::from(low);
    let address = base
        .checked_add(caliptra_drivers::dma::MCU_SRAM_OFFSET)
        .unwrap();
    Addr64 {
        lo: address as u32,
        hi: (address >> 32) as u32,
    }
}

fn send_set_auth_manifest(model: &mut DefaultHwModel, manifest: &AuthorizationManifest) {
    let bytes = manifest.as_bytes();
    let mut request = SetAuthManifestReq {
        manifest_size: bytes.len() as u32,
        ..Default::default()
    };
    request.manifest[..bytes.len()].copy_from_slice(bytes);
    let mut command = MailboxReq::SetAuthManifest(request);
    command.populate_chksum().unwrap();
    model
        .mailbox_execute(
            CommandId::SET_AUTH_MANIFEST.into(),
            command.as_bytes().unwrap(),
        )
        .unwrap();
}

#[cfg(not(any(
    feature = "verilator",
    feature = "fpga_realtime",
    feature = "fpga_subsystem"
)))]
mod mcu_binding_tests {
    use super::*;

    fn mci_regs(
        model: &DefaultHwModel,
    ) -> caliptra_registers::mci::RegisterBlock<impl caliptra_ureg::MmioMut> {
        // Legacy fixtures are core-only; the mock MCI bus uses relative register offsets.
        unsafe {
            caliptra_registers::mci::RegisterBlock::new_with_mmio(
                core::ptr::null_mut(),
                caliptra_emu_bus::BusMmio::new(model.mci.clone()),
            )
        }
    }

    #[derive(Debug, Clone, Copy)]
    enum Rejection {
        LoadOffset,
        LoadHighWord,
        StagingOverflow,
        Oversized,
    }

    fn assert_rejected(source: AuthManifestSource, rejection: Rejection) {
        let contents = mcu_test_firmware();
        let mut model = load_and_authorize_fw_from_manifest(
            &[Image {
                fw_id: MCU_FW_ID_1,
                staging_address: MCU_STAGING_ADDRESS,
                load_address: MCU_LOAD_ADDRESS,
                exec_bit: 2,
                contents: contents.clone(),
            }],
            source,
        );
        let capacity = mci_regs(&model).hw_config1().read().mcu_sram_size() * 1024;
        assert_eq!(capacity as usize, model.mcu_sram_contents().len());
        let mut flags = ImageMetadataFlags(0);
        flags.set_exec_bit(2);
        flags.set_image_source(ImageHashSource::StagingAddress as u32);
        let mut metadata = AuthManifestImageMetadata {
            fw_id: MCU_FW_ID_1,
            flags: flags.0,
            digest: Sha384::digest(&contents).into(),
            image_load_address: mcu_load_address(&mut model),
            image_staging_address: MCU_STAGING_ADDRESS,
            ..Default::default()
        };
        let image_sizes = match rejection {
            Rejection::LoadOffset => {
                metadata.image_load_address.lo ^= 0x1000;
                vec![MCU_FW_SIZE as u32]
            }
            Rejection::LoadHighWord => {
                metadata.image_load_address.hi ^= 1;
                vec![MCU_FW_SIZE as u32]
            }
            Rejection::StagingOverflow => {
                metadata.image_staging_address = Addr64 {
                    lo: u32::MAX - 15,
                    hi: u32::MAX,
                };
                vec![MCU_FW_SIZE as u32]
            }
            Rejection::Oversized => vec![capacity + 1, capacity + 4, u32::MAX],
        };
        if source == AuthManifestSource::Owner {
            send_set_owner_auth_manifest(&mut model, &build_owner_manifest(vec![metadata], 1));
        } else {
            send_set_auth_manifest(
                &mut model,
                &create_auth_manifest_with_metadata(vec![metadata]),
            );
        }

        let exec_before: [u32; 4] =
            std::array::from_fn(|i| model.soc_ifc().ss_generic_fw_exec_ctrl().at(i).read());
        let reset_before = u32::from(mci_regs(&model).reset_reason().read());
        let sram_before = model.mcu_sram_contents().to_vec();
        for image_size in image_sizes {
            let mut request = ActivateFirmwareReq {
                fw_id_count: 1,
                mcu_fw_image_size: image_size,
                flags: source.flag_bits(),
                ..Default::default()
            };
            request.fw_ids[0] = MCU_FW_ID_1;
            let mut command = MailboxReq::ActivateFirmware(request);
            command.populate_chksum().unwrap();
            assert_eq!(
                model.mailbox_execute(
                    CommandId::ACTIVATE_FIRMWARE.into(),
                    command.as_bytes().unwrap(),
                ),
                Err(ModelError::MailboxCmdFailed(
                    CaliptraError::IMAGE_VERIFIER_ACTIVATION_FAILED.into()
                )),
                "{source:?}: {rejection:?}, size {image_size}"
            );
            let exec_after: [u32; 4] =
                std::array::from_fn(|i| model.soc_ifc().ss_generic_fw_exec_ctrl().at(i).read());
            assert_eq!(exec_after, exec_before);
            assert_eq!(
                u32::from(mci_regs(&model).reset_reason().read()),
                reset_before
            );
            assert_eq!(model.mcu_sram_contents(), sram_before.as_slice());
            assert_eq!(model.soc_ifc().cptra_fw_error_fatal().read(), 0);
        }
    }

    #[test]
    fn rejects_mismatched_mcu_load_addresses() {
        for source in [AuthManifestSource::VendorOwner, AuthManifestSource::Owner] {
            assert_rejected(source, Rejection::LoadOffset);
            assert_rejected(source, Rejection::LoadHighWord);
        }
    }

    #[test]
    fn rejects_wrapping_mcu_staging_address() {
        for source in [AuthManifestSource::VendorOwner, AuthManifestSource::Owner] {
            assert_rejected(source, Rejection::StagingOverflow);
        }
    }

    #[test]
    fn rejects_mcu_images_larger_than_sram() {
        for source in [AuthManifestSource::VendorOwner, AuthManifestSource::Owner] {
            assert_rejected(source, Rejection::Oversized);
        }
    }

    #[test]
    fn accepts_mcu_image_exactly_filling_sram() {
        let capacity = caliptra_hw_model::new_unbooted(Default::default())
            .unwrap()
            .mcu_sram_contents()
            .len();
        assert_eq!(capacity % MCU_FW_SIZE, 0);
        for source in [AuthManifestSource::VendorOwner, AuthManifestSource::Owner] {
            let contents = mcu_test_firmware().repeat(capacity / MCU_FW_SIZE);
            let mut model = load_and_authorize_fw_from_manifest(
                &[Image {
                    fw_id: MCU_FW_ID_1,
                    staging_address: MCU_STAGING_ADDRESS,
                    load_address: MCU_LOAD_ADDRESS,
                    exec_bit: 2,
                    contents: contents.clone(),
                }],
                source,
            );
            assert_eq!(
                mci_regs(&model).hw_config1().read().mcu_sram_size() as usize * 1024,
                capacity
            );
            model.mcu_sram_contents_mut().fill(0xa5);
            let mut request = ActivateFirmwareReq {
                fw_id_count: 1,
                mcu_fw_image_size: u32::try_from(capacity).unwrap(),
                flags: source.flag_bits(),
                ..Default::default()
            };
            request.fw_ids[0] = MCU_FW_ID_1;
            let mut command = MailboxReq::ActivateFirmware(request);
            command.populate_chksum().unwrap();
            assert!(send_activate_firmware_cmd(&mut model, command, true).is_ok());
            assert_eq!(model.mcu_sram_contents(), contents.as_slice());
        }
    }
}

// Write the staged test payload directly into MCU SRAM (the same region
// Caliptra's `ActivateFirmware` DMAs into). Unlike `write_mcu_mbox_sram`,
// this does not acquire the MCU mailbox SRAM lock, so the MCU ROM remains
// free to use its mailbox during the hitless-update flow that ACTF triggers.
#[cfg(feature = "fpga_subsystem")]
fn write_payload_to_mcu_sram(model: &mut DefaultHwModel, data: &[u8]) {
    assert!(data.len() % 4 == 0, "payload length must be 4-byte aligned");
    unsafe {
        let mcu_sram_ptr = model.mmio.mci().unwrap().ptr.add(0xC00000 / 4) as *mut u32;
        for (count, chunk) in data.chunks(4).enumerate() {
            // Match the byte ordering used by `write_mcu_mbox_sram` for the
            // sibling MCU mailbox SRAM region on this same MCI MMIO window.
            mcu_sram_ptr
                .add(count)
                .write_volatile(u32::from_be_bytes(chunk.try_into().unwrap()));
        }
    }
}

fn send_activate_firmware_cmd(
    model: &mut DefaultHwModel,
    activate_cmd: MailboxReq,
    reset_expected: bool,
) -> std::result::Result<Option<Vec<u8>>, ModelError> {
    model
        .start_mailbox_execute(
            u32::from(CommandId::ACTIVATE_FIRMWARE),
            activate_cmd.as_bytes().unwrap(),
        )
        .unwrap();
    #[cfg(feature = "fpga_subsystem")]
    {
        if reset_expected {
            let clear_interrupt = |model: &mut DefaultHwModel| {
                let mut retry_count = 100;
                loop {
                    let intr_status = model
                        .mmio
                        .mci()
                        .unwrap()
                        .regs()
                        .intr_block_rf()
                        .notif0_internal_intr_r()
                        .read();
                    if intr_status.notif_cptra_mcu_reset_req_sts() {
                        break;
                    }
                    retry_count -= 1;
                    if retry_count == 0 {
                        panic!("Timed out waiting for notif_cptra_mcu_reset_req_sts interrupt");
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                model
                    .mmio
                    .mci()
                    .unwrap()
                    .regs()
                    .intr_block_rf()
                    .notif0_internal_intr_r()
                    .modify(|r| r.notif_cptra_mcu_reset_req_sts(true));
                model
                    .mmio
                    .mci()
                    .unwrap()
                    .regs()
                    .reset_request()
                    .modify(|r| r.mcu_req(true));
            };
            clear_interrupt(model);
            return wait_for_mcu_rom_to_finish_activate(model);
        }
    }
    #[cfg(all(
        not(feature = "verilator"),
        not(feature = "fpga_realtime"),
        not(feature = "fpga_subsystem")
    ))]
    {
        let _ = reset_expected;
        // In emulator mode, since FW_EXEC_CTRL bit is already cleared,
        // the MCU will be already in reset state
    }
    model.finish_mailbox_execute()
}

// When the MCU leaves reset, the MCU ROM's hitless update flow reads the
// ACTIVATE_FIRMWARE response and releases the mailbox, as it does when MCU
// firmware sent the command. Waits for that and takes the outcome from
// Caliptra's error register.
#[cfg(feature = "fpga_subsystem")]
fn wait_for_mcu_rom_to_finish_activate(
    model: &mut DefaultHwModel,
) -> std::result::Result<Option<Vec<u8>>, ModelError> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !model.soc_mbox().status().read().mbox_fsm_ps().mbox_idle() {
        if std::time::Instant::now() > deadline {
            return Err(ModelError::MailboxTimeout);
        }
        model.step();
    }
    match model.soc_ifc().cptra_fw_error_non_fatal().read() {
        0 => Ok(None),
        code => Err(ModelError::MailboxCmdFailed(code)),
    }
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
    activate_mcu_fw_success(AuthManifestSource::VendorOwner);
}

#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_activate_owner_mcu_fw_success() {
    activate_mcu_fw_success(AuthManifestSource::Owner);
}

fn activate_mcu_fw_success(manifest_source: AuthManifestSource) {
    let mcu_contents = mcu_test_firmware();
    #[cfg(not(feature = "fpga_subsystem"))]
    let mcu_digest: [u8; 48] = {
        let mut hasher = Sha384::new();
        hasher.update(&mcu_contents);
        hasher.finalize().into()
    };

    let mcu_image = Image {
        fw_id: MCU_FW_ID_1,
        staging_address: MCU_STAGING_ADDRESS,
        load_address: MCU_LOAD_ADDRESS,
        contents: mcu_contents,
        exec_bit: 2,
    };

    let mut model = load_and_authorize_fw_from_manifest(&[mcu_image], manifest_source);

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
        flags: manifest_source.flag_bits(),
        fw_ids: {
            let mut arr = [0u32; 128];
            arr[0] = MCU_FW_ID_1;
            arr
        },
    });
    activate_cmd.populate_chksum().unwrap();
    let resp = send_activate_firmware_cmd(&mut model, activate_cmd, true).unwrap();

    // The MCU go bit is set once Caliptra has installed and verified the image.
    #[cfg(feature = "fpga_subsystem")]
    {
        assert_eq!(resp, None);
        assert_ne!(
            model.soc_ifc().ss_generic_fw_exec_ctrl().at(0).read() & (1 << 2),
            0
        );
    }

    #[cfg(not(feature = "fpga_subsystem"))]
    {
        resp.expect("We should have received a response");
        let updated_mcu_tci = get_mcu_tci(&mut model);
        assert_eq!(updated_mcu_tci.tci_current, mcu_digest);
        assert_eq!(
            updated_mcu_tci.tci_cumulative,
            initial_mcu_tci.tci_cumulative
        );
    }
}

#[cfg_attr(any(feature = "fpga_realtime", feature = "fpga_subsystem"), ignore)]
#[test]
fn test_activate_mcu_soc_fw_success() {
    let mcu_image = Image {
        fw_id: MCU_FW_ID_1,
        staging_address: MCU_STAGING_ADDRESS,
        load_address: MCU_LOAD_ADDRESS,
        contents: mcu_test_firmware(),
        exec_bit: 2,
    };

    let soc_image = Image {
        fw_id: SOC_FW_ID_1,
        staging_address: SOC_STAGING_ADDRESS,
        load_address: SOC_LOAD_ADDRESS,
        contents: [0xAAu8; SOC_FW_SIZE].to_vec(),
        exec_bit: 3,
    };

    let mut model = load_and_authorize_fw(&[mcu_image, soc_image]);

    // Send ActivateFirmware command
    let mut activate_cmd = MailboxReq::ActivateFirmware(ActivateFirmwareReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id_count: 2,
        mcu_fw_image_size: MCU_FW_SIZE as u32,
        flags: 0,
        fw_ids: {
            let mut arr = [0u32; 128];
            arr[0] = MCU_FW_ID_1;
            arr[1] = SOC_FW_ID_1;
            arr
        },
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
        staging_address: MCU_STAGING_ADDRESS,
        load_address: MCU_LOAD_ADDRESS,
        contents: mcu_test_firmware(),
        exec_bit: 2,
    };

    let soc_image = Image {
        fw_id: SOC_FW_ID_1,
        staging_address: SOC_STAGING_ADDRESS,
        load_address: SOC_LOAD_ADDRESS,
        contents: [0xAAu8; SOC_FW_SIZE].to_vec(),
        exec_bit: 3,
    };

    let mut model = load_and_authorize_fw(&[mcu_image, soc_image]);

    // Send ActivateFirmware command
    let mut activate_cmd = MailboxReq::ActivateFirmware(ActivateFirmwareReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id_count: 1,
        mcu_fw_image_size: MCU_FW_SIZE as u32,
        flags: 0,
        fw_ids: {
            let mut arr = [0u32; 128];
            arr[0] = SOC_FW_ID_1;
            arr
        },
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
        0b11 << AuthManifestSource::FLAG_SHIFT,
        1,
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

#[test]
fn test_activate_firmware_legacy_request() {
    const SOC_FW_ID: u32 = 11;
    let mut metadata_flags = ImageMetadataFlags(0);
    metadata_flags.set_exec_bit(4);
    let manifest = create_auth_manifest_with_metadata(vec![AuthManifestImageMetadata {
        fw_id: SOC_FW_ID,
        flags: metadata_flags.0,
        ..Default::default()
    }]);
    let mut model = set_auth_manifest(Some(manifest));
    let mut request = ActivateFirmwareReq {
        fw_id_count: 1,
        ..Default::default()
    };
    request.fw_ids[0] = SOC_FW_ID;
    let mut cmd = MailboxReq::ActivateFirmware(request);
    cmd.populate_chksum().unwrap();
    let legacy_size = core::mem::offset_of!(ActivateFirmwareReq, flags);
    model
        .mailbox_execute(
            u32::from(CommandId::ACTIVATE_FIRMWARE),
            &cmd.as_bytes().unwrap()[..legacy_size],
        )
        .unwrap()
        .expect("legacy activation should select the vendor + owner manifest");
}

#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_activate_invalid_fw_id() {
    let mcu_image = Image {
        fw_id: MCU_FW_ID_1,
        staging_address: MCU_STAGING_ADDRESS,
        load_address: MCU_LOAD_ADDRESS,
        contents: mcu_test_firmware(),
        exec_bit: 2,
    };

    let soc_image = Image {
        fw_id: SOC_FW_ID_1,
        staging_address: SOC_STAGING_ADDRESS,
        load_address: SOC_LOAD_ADDRESS,
        contents: [0xAAu8; SOC_FW_SIZE].to_vec(),
        exec_bit: 3,
    };

    let mut model = load_and_authorize_fw(&[mcu_image, soc_image]);

    // Send ActivateFirmware command
    let mut activate_cmd = MailboxReq::ActivateFirmware(ActivateFirmwareReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id_count: 1,
        mcu_fw_image_size: MCU_FW_SIZE as u32,
        flags: 0,
        fw_ids: {
            let mut arr = [0u32; 128];
            arr[0] = INVALID_FW_ID;
            arr
        },
    });
    activate_cmd.populate_chksum().unwrap();

    assert!(send_activate_firmware_cmd(&mut model, activate_cmd, false).is_err());
}

#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_activate_fw_id_not_in_manifest() {
    let mcu_image = Image {
        fw_id: MCU_FW_ID_1,
        staging_address: MCU_STAGING_ADDRESS,
        load_address: MCU_LOAD_ADDRESS,
        contents: mcu_test_firmware(),
        exec_bit: 2,
    };

    let soc_image = Image {
        fw_id: SOC_FW_ID_1,
        staging_address: SOC_STAGING_ADDRESS,
        load_address: SOC_LOAD_ADDRESS,
        contents: [0xAAu8; SOC_FW_SIZE].to_vec(),
        exec_bit: 3,
    };

    let mut model = load_and_authorize_fw(&[mcu_image, soc_image]);

    // Send ActivateFirmware command
    let mut activate_cmd = MailboxReq::ActivateFirmware(ActivateFirmwareReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id_count: 1,
        mcu_fw_image_size: MCU_FW_SIZE as u32,
        flags: 0,
        fw_ids: {
            let mut arr = [0u32; 128];
            arr[0] = INVALID_FW_ID;
            arr
        },
    });
    activate_cmd.populate_chksum().unwrap();

    assert!(send_activate_firmware_cmd(&mut model, activate_cmd, false).is_err());
}

#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_invalid_exec_bit_in_manifest() {
    let mcu_image = Image {
        fw_id: MCU_FW_ID_1,
        staging_address: MCU_STAGING_ADDRESS,
        load_address: MCU_LOAD_ADDRESS,
        contents: mcu_test_firmware(),
        exec_bit: 2,
    };

    let soc_image = Image {
        fw_id: SOC_FW_ID_1,
        staging_address: SOC_STAGING_ADDRESS,
        load_address: SOC_LOAD_ADDRESS,
        contents: [0xAAu8; SOC_FW_SIZE].to_vec(),
        exec_bit: 0,
    };

    let mut model = load_and_authorize_fw(&[mcu_image, soc_image]);

    // Send ActivateFirmware command
    let mut activate_cmd = MailboxReq::ActivateFirmware(ActivateFirmwareReq {
        hdr: MailboxReqHeader { chksum: 0 },
        fw_id_count: 1,
        mcu_fw_image_size: MCU_FW_SIZE as u32,
        flags: 0,
        fw_ids: {
            let mut arr = [0u32; 128];
            arr[0] = SOC_FW_ID_1;
            arr
        },
    });
    activate_cmd.populate_chksum().unwrap();

    assert!(send_activate_firmware_cmd(&mut model, activate_cmd, false).is_err());
}

#[cfg_attr(feature = "fpga_realtime", ignore)]
#[test]
fn test_activate_firmware_cannot_be_called_from_pl1() {
    // Boot with no PL0 pauser so that every caller is PL1. No auth manifest is
    // loaded: the privilege check is the first thing ACTIVATE_FIRMWARE does, so
    // a PL1 caller must be rejected before any request parsing or manifest
    // lookup. A PL0 caller would instead get past the check and fail later with
    // RUNTIME_MAILBOX_INVALID_PARAMS.
    // The key type must match the fuse value `run_rt_test` programs, or ROM
    // rejects the image and the boot never reaches the runtime.
    let mut image_opts = caliptra_builder::ImageOptions {
        pqc_key_type: FwVerificationPqcKeyType::LMS,
        ..Default::default()
    };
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
        flags: 0,
        fw_ids: {
            let mut arr = [0u32; 128];
            arr[0] = MCU_FW_ID_1;
            arr
        },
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
