// Licensed under the Apache-2.0 license

use crate::helpers;
use crate::test_derive_stable_key::HW_MODEL_MODES_SUBSYSTEM;
use caliptra_api::SocManager;
use caliptra_builder::{
    firmware::{
        rom_tests::{
            FAKE_TEST_FMC_INTERACTIVE, FAKE_TEST_FMC_WITH_UART, TEST_FMC_INTERACTIVE,
            TEST_FMC_WITH_UART, TEST_RT_WITH_UART,
        },
        APP_WITH_UART_FPGA,
    },
    FwId, ImageOptions,
};
use caliptra_common::mailbox_api::{
    CommandId, ExternalMailboxCmdReq, IncreaseFwSoftArbSvnReq, MailboxReq, MailboxReqHeader,
};
use caliptra_common::RomBootStatus::*;
use caliptra_drivers::DataVault;
use caliptra_error::CaliptraError;
use caliptra_hw_model::{
    BootParams, DefaultHwModel, DeviceLifecycle, Fuses, HwModel, InitParams, ModelError,
    SecurityState,
};
use caliptra_image_crypto::OsslCrypto as Crypto;
use caliptra_image_elf::ElfExecutable;
use caliptra_image_fake_keys::VENDOR_CONFIG_KEY_0;
use caliptra_image_gen::{ImageGenerator, ImageGeneratorConfig, ImageGeneratorVendorConfig};
use caliptra_image_types::{FwVerificationPqcKeyType, ImageBundle, ImageSignData};
use zerocopy::{FromBytes, IntoBytes};

/// Re-sign the header after modifying the TOC entries, then return the image bytes.
fn rebuild_image_after_toc_change(image_bundle: &mut ImageBundle) -> Vec<u8> {
    let gen = ImageGenerator::new(Crypto::default());

    image_bundle.manifest.header.toc_digest = gen
        .toc_digest(&image_bundle.manifest.fmc, &image_bundle.manifest.runtime)
        .unwrap();

    let pqc_key_type =
        FwVerificationPqcKeyType::from_u8(image_bundle.manifest.pqc_key_type).unwrap();
    let config = ImageGeneratorConfig {
        fmc: ElfExecutable::default(),
        runtime: ElfExecutable::default(),
        vendor_config: caliptra_image_fake_keys::VENDOR_CONFIG_KEY_0,
        owner_config: Some(caliptra_image_fake_keys::OWNER_CONFIG),
        pqc_key_type,
        fw_svn: 0,
    };

    let vendor_header_digest_384 = gen
        .vendor_header_digest_384(&image_bundle.manifest.header)
        .unwrap();
    let vendor_header_bytes = gen.vendor_header_bytes(&image_bundle.manifest.header);
    let vendor_header_digest_holder = ImageSignData {
        digest_384: &vendor_header_digest_384,
        mldsa_msg: Some(vendor_header_bytes),
    };

    let owner_header_digest_384 = gen
        .owner_header_digest_384(&image_bundle.manifest.header)
        .unwrap();
    let owner_header_bytes = image_bundle.manifest.header.as_bytes();
    let owner_header_digest_holder = ImageSignData {
        digest_384: &owner_header_digest_384,
        mldsa_msg: Some(owner_header_bytes),
    };

    image_bundle.manifest.preamble = gen
        .gen_preamble(
            &config,
            image_bundle.manifest.preamble.vendor_ecc_pub_key_idx,
            image_bundle.manifest.preamble.vendor_pqc_pub_key_idx,
            &vendor_header_digest_holder,
            &owner_header_digest_holder,
        )
        .unwrap();

    let mut image = vec![];
    image.extend_from_slice(image_bundle.manifest.as_bytes());
    image.extend_from_slice(&image_bundle.fmc);
    image.extend_from_slice(&image_bundle.runtime);
    image
}

const TEST_FMC_CMD_RESET_FOR_UPDATE: u32 = 0x1000_0004;
const TEST_FMC_CMD_RESET_FOR_UPDATE_KEEP_MBOX_CMD: u32 = 0x1000_000B;

#[test]
fn test_update_reset_success() {
    for &subsystem_mode in &HW_MODEL_MODES_SUBSYSTEM {
        for pqc_key_type in helpers::PQC_KEY_TYPE.iter() {
            let image_options = ImageOptions {
                pqc_key_type: *pqc_key_type,
                ..Default::default()
            };
            let fuses = Fuses {
                fuse_pqc_key_type: *pqc_key_type as u32,
                ..Default::default()
            };
            let rom = caliptra_builder::build_firmware_rom(crate::helpers::rom_from_env()).unwrap();
            let image_bundle = caliptra_builder::build_and_sign_image(
                &TEST_FMC_INTERACTIVE,
                &APP_WITH_UART_FPGA,
                image_options,
            )
            .unwrap();

            let mut hw = caliptra_hw_model::new(
                InitParams {
                    fuses,
                    rom: &rom,
                    subsystem_mode,
                    ..Default::default()
                },
                BootParams {
                    fw_image: Some(&image_bundle.to_bytes().unwrap()),
                    ..Default::default()
                },
            )
            .unwrap();

            hw.step_until_boot_status(ColdResetComplete.into(), true);

            // Trigger an update reset with "new" firmware
            hw.start_mailbox_execute(
                CommandId::FIRMWARE_LOAD.into(),
                &image_bundle.to_bytes().unwrap(),
            )
            .unwrap();

            if cfg!(not(feature = "fpga_realtime")) {
                hw.step_until_boot_status(KatStarted.into(), true);
                hw.step_until_boot_status(KatComplete.into(), true);
                hw.step_until_boot_status(UpdateResetStarted.into(), false);
            }

            assert_eq!(hw.finish_mailbox_execute(), Ok(None));

            hw.step_until_boot_status(UpdateResetComplete.into(), true);

            // Exit test-fmc with success
            hw.mailbox_execute(0x1000_000C, &[]).unwrap();

            hw.step_until_exit_success().unwrap();
        }
    }
}

#[test]
#[cfg_attr(any(feature = "fpga_realtime", feature = "fpga_subsystem"), ignore)]
fn test_update_reset_axi_source_bounds() {
    for pqc_key_type in helpers::PQC_KEY_TYPE {
        let rom = caliptra_builder::build_firmware_rom(helpers::rom_from_env()).unwrap();
        let image_bundle = caliptra_builder::build_and_sign_image(
            &TEST_FMC_INTERACTIVE,
            &APP_WITH_UART_FPGA,
            ImageOptions {
                pqc_key_type,
                ..Default::default()
            },
        )
        .unwrap();
        let image_bytes = image_bundle.to_bytes().unwrap();
        let manifest_size = image_bundle.manifest.as_bytes().len() as u64;

        for staging_addr in [
            u64::MAX - manifest_size + 5,
            u64::MAX - image_bytes.len() as u64 + 5,
        ] {
            let mut hw = caliptra_hw_model::new(
                InitParams {
                    fuses: Fuses {
                        fuse_pqc_key_type: pqc_key_type as u32,
                        ..Default::default()
                    },
                    rom: &rom,
                    subsystem_mode: true,
                    ..Default::default()
                },
                BootParams {
                    fw_image: Some(&image_bytes),
                    ..Default::default()
                },
            )
            .unwrap();
            hw.step_until_boot_status(ColdResetComplete.into(), true);

            let mut request = MailboxReq::ExternalMailboxCmd(ExternalMailboxCmdReq {
                command_id: CommandId::FIRMWARE_LOAD.into(),
                command_size: image_bytes.len() as u32,
                axi_address_start_low: staging_addr as u32,
                axi_address_start_high: (staging_addr >> 32) as u32,
                ..Default::default()
            });
            request.populate_chksum().unwrap();
            hw.start_mailbox_execute(
                CommandId::EXTERNAL_MAILBOX_CMD.into(),
                request.as_bytes().unwrap(),
            )
            .unwrap();

            let expected = CaliptraError::DRIVER_DMA_AXI_ADDRESS_OVERFLOW;
            assert_eq!(
                hw.finish_mailbox_execute(),
                Err(caliptra_hw_model::ModelError::MailboxCmdFailed(
                    expected.into()
                ))
            );
            assert_eq!(
                hw.soc_ifc().cptra_fw_error_non_fatal().read(),
                u32::from(expected)
            );
            assert_eq!(hw.soc_ifc().cptra_fw_error_fatal().read(), 0);
            assert_eq!(
                hw.soc_ifc().cptra_boot_status().read(),
                u32::from(UpdateResetStarted)
            );

            hw.mailbox_execute(0x1000_000C, &[]).unwrap();
            hw.step_until_exit_success().unwrap();
        }
    }
}

#[test]
fn test_update_reset_runtime_gap() {
    const GAP_SIZE: usize = 16;

    for &subsystem_mode in &HW_MODEL_MODES_SUBSYSTEM {
        for pqc_key_type in helpers::PQC_KEY_TYPE {
            let rom = caliptra_builder::build_firmware_rom(helpers::rom_from_env()).unwrap();
            let mut image_bundle = caliptra_builder::build_and_sign_image(
                &TEST_FMC_INTERACTIVE,
                &APP_WITH_UART_FPGA,
                ImageOptions {
                    pqc_key_type,
                    ..Default::default()
                },
            )
            .unwrap();
            let image_bytes = image_bundle.to_bytes().unwrap();
            let mut hw = caliptra_hw_model::new(
                InitParams {
                    fuses: Fuses {
                        fuse_pqc_key_type: pqc_key_type as u32,
                        ..Default::default()
                    },
                    rom: &rom,
                    subsystem_mode,
                    ..Default::default()
                },
                BootParams {
                    fw_image: Some(&image_bytes),
                    ..Default::default()
                },
            )
            .unwrap();
            hw.step_until_boot_status(ColdResetComplete.into(), true);

            let runtime_offset = image_bundle.manifest.runtime.offset as usize;
            image_bundle.manifest.runtime.offset += GAP_SIZE as u32;
            let contiguous_image = rebuild_image_after_toc_change(&mut image_bundle);
            let mut image = contiguous_image[..runtime_offset].to_vec();
            image.extend_from_slice(&[0; GAP_SIZE]);
            image.extend_from_slice(&contiguous_image[runtime_offset..]);
            hw.start_mailbox_execute(CommandId::FIRMWARE_LOAD.into(), &image)
                .unwrap();

            let expected = CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_OFFSET_INVALID;
            assert_eq!(
                hw.finish_mailbox_execute(),
                Err(caliptra_hw_model::ModelError::MailboxCmdFailed(
                    expected.into()
                ))
            );
            assert_eq!(
                hw.soc_ifc().cptra_fw_error_non_fatal().read(),
                u32::from(expected)
            );
            assert_eq!(hw.soc_ifc().cptra_fw_error_fatal().read(), 0);
            assert_eq!(
                hw.soc_ifc().cptra_boot_status().read(),
                u32::from(UpdateResetLoadManifestComplete)
            );

            hw.mailbox_execute(0x1000_000C, &[]).unwrap();
            hw.step_until_exit_success().unwrap();
        }
    }
}

#[test]
fn test_update_reset_no_mailbox_cmd() {
    for &subsystem_mode in &HW_MODEL_MODES_SUBSYSTEM {
        for pqc_key_type in helpers::PQC_KEY_TYPE.iter() {
            let image_options = ImageOptions {
                pqc_key_type: *pqc_key_type,
                ..Default::default()
            };
            let fuses = Fuses {
                fuse_pqc_key_type: *pqc_key_type as u32,
                ..Default::default()
            };
            let rom = caliptra_builder::build_firmware_rom(crate::helpers::rom_from_env()).unwrap();
            let image_bundle = caliptra_builder::build_and_sign_image(
                &TEST_FMC_WITH_UART,
                &APP_WITH_UART_FPGA,
                image_options,
            )
            .unwrap();
            let mut hw = caliptra_hw_model::new(
                InitParams {
                    fuses,
                    rom: &rom,
                    subsystem_mode,
                    ..Default::default()
                },
                BootParams {
                    fw_image: Some(&image_bundle.to_bytes().unwrap()),
                    ..Default::default()
                },
            )
            .unwrap();

            hw.step_until_boot_status(ColdResetComplete.into(), true);

            // This command tells the test-fmc to do an update reset after clearing
            // itself from the mailbox.
            hw.mailbox_execute(TEST_FMC_CMD_RESET_FOR_UPDATE, &[])
                .unwrap();

            if cfg!(not(feature = "fpga_realtime")) {
                hw.step_until_boot_status(KatStarted.into(), true);
                hw.step_until_boot_status(KatComplete.into(), true);
            }
            hw.step_until_boot_status(UpdateResetStarted.into(), true);

            // No command in the mailbox.
            hw.step_until(|m| m.soc_ifc().cptra_fw_error_non_fatal().read() != 0);
            assert_eq!(
                hw.soc_ifc().cptra_fw_error_non_fatal().read(),
                u32::from(CaliptraError::ROM_UPDATE_RESET_FLOW_MAILBOX_ACCESS_FAILURE)
            );

            let _ = hw.mailbox_execute(0xDEADBEEF, &[]);
            hw.step_until_exit_success().unwrap();

            assert_eq!(
                hw.soc_ifc().cptra_boot_status().read(),
                u32::from(UpdateResetStarted)
            );
        }
    }
}

#[test]
fn test_update_reset_non_fw_load_cmd() {
    for &subsystem_mode in &HW_MODEL_MODES_SUBSYSTEM {
        for pqc_key_type in helpers::PQC_KEY_TYPE.iter() {
            let image_options = ImageOptions {
                pqc_key_type: *pqc_key_type,
                ..Default::default()
            };
            let fuses = Fuses {
                fuse_pqc_key_type: *pqc_key_type as u32,
                ..Default::default()
            };
            let rom = caliptra_builder::build_firmware_rom(crate::helpers::rom_from_env()).unwrap();
            let image_bundle = caliptra_builder::build_and_sign_image(
                &TEST_FMC_WITH_UART,
                &APP_WITH_UART_FPGA,
                image_options,
            )
            .unwrap();
            let mut hw = caliptra_hw_model::new(
                InitParams {
                    fuses,
                    rom: &rom,
                    subsystem_mode,
                    ..Default::default()
                },
                BootParams {
                    fw_image: Some(&image_bundle.to_bytes().unwrap()),
                    ..Default::default()
                },
            )
            .unwrap();

            hw.step_until_boot_status(ColdResetComplete.into(), true);

            // This command tells the test-fmc to do an update reset but leave the
            // "unknown" command in the mailbox for the ROM to find
            hw.start_mailbox_execute(TEST_FMC_CMD_RESET_FOR_UPDATE_KEEP_MBOX_CMD, &[])
                .unwrap();

            if cfg!(not(feature = "fpga_realtime")) {
                hw.step_until_boot_status(KatStarted.into(), true);
                hw.step_until_boot_status(KatComplete.into(), true);
            }
            hw.step_until_boot_status(UpdateResetStarted.into(), true);

            let _ = hw.mailbox_execute(0xDEADBEEF, &[]);
            hw.step_until_exit_success().unwrap();

            assert_eq!(
                hw.soc_ifc().cptra_fw_error_non_fatal().read(),
                u32::from(CaliptraError::ROM_UPDATE_RESET_FLOW_INVALID_FIRMWARE_COMMAND)
            );

            assert_eq!(
                hw.soc_ifc().cptra_boot_status().read(),
                u32::from(UpdateResetStarted)
            );
        }
    }
}

#[test]
fn test_update_reset_verify_image_failure() {
    for &subsystem_mode in &HW_MODEL_MODES_SUBSYSTEM {
        for pqc_key_type in helpers::PQC_KEY_TYPE.iter() {
            let image_options = ImageOptions {
                pqc_key_type: *pqc_key_type,
                ..Default::default()
            };
            let fuses = Fuses {
                fuse_pqc_key_type: *pqc_key_type as u32,
                ..Default::default()
            };
            let rom = caliptra_builder::build_firmware_rom(crate::helpers::rom_from_env()).unwrap();
            let image_bundle = caliptra_builder::build_and_sign_image(
                &TEST_FMC_WITH_UART,
                &APP_WITH_UART_FPGA,
                image_options,
            )
            .unwrap();
            let mut hw = caliptra_hw_model::new(
                InitParams {
                    fuses,
                    rom: &rom,
                    subsystem_mode,
                    ..Default::default()
                },
                BootParams {
                    fw_image: Some(&image_bundle.to_bytes().unwrap()),
                    ..Default::default()
                },
            )
            .unwrap();

            hw.step_until_boot_status(ColdResetComplete.into(), true);

            // Upload invalid manifest
            hw.start_mailbox_execute(CommandId::FIRMWARE_LOAD.into(), &[0u8; 4])
                .unwrap();

            if cfg!(not(any(
                feature = "fpga_realtime",
                feature = "fpga_subsystem"
            ))) {
                hw.step_until_boot_status(KatStarted.into(), true);
                hw.step_until_boot_status(KatComplete.into(), true);
            }
            hw.step_until(|model| {
                model.soc_ifc().cptra_boot_status().read() >= u32::from(UpdateResetStarted)
            });

            if subsystem_mode {
                assert_eq!(
                    hw.finish_mailbox_execute(),
                    Err(caliptra_hw_model::ModelError::MailboxCmdFailed(
                        CaliptraError::ROM_UPDATE_RESET_FLOW_IMAGE_NOT_IN_MCU_SRAM.into()
                    ))
                );
                // With subsystem mode this fails fatally as MBOX is used and not MCU SRAM
                continue;
            } else {
                assert_eq!(
                    hw.finish_mailbox_execute(),
                    Err(caliptra_hw_model::ModelError::MailboxCmdFailed(
                        CaliptraError::IMAGE_VERIFIER_ERR_MANIFEST_MARKER_MISMATCH.into()
                    ))
                );
            }

            hw.step_until_exit_success().unwrap();

            assert_eq!(
                hw.soc_ifc().cptra_fw_error_non_fatal().read(),
                u32::from(CaliptraError::IMAGE_VERIFIER_ERR_MANIFEST_MARKER_MISMATCH)
            );

            assert_eq!(
                hw.soc_ifc().cptra_boot_status().read(),
                u32::from(UpdateResetLoadManifestComplete)
            );
        }
    }
}

#[test]
fn test_update_reset_boot_status() {
    for &subsystem_mode in &HW_MODEL_MODES_SUBSYSTEM {
        for pqc_key_type in helpers::PQC_KEY_TYPE.iter() {
            let image_options = ImageOptions {
                pqc_key_type: *pqc_key_type,
                ..Default::default()
            };
            let fuses = Fuses {
                fuse_pqc_key_type: *pqc_key_type as u32,
                ..Default::default()
            };
            let rom = caliptra_builder::build_firmware_rom(crate::helpers::rom_from_env()).unwrap();
            let image_bundle = caliptra_builder::build_and_sign_image(
                &TEST_FMC_INTERACTIVE,
                &APP_WITH_UART_FPGA,
                image_options,
            )
            .unwrap();
            let mut hw = caliptra_hw_model::new(
                InitParams {
                    fuses,
                    rom: &rom,
                    subsystem_mode,
                    ..Default::default()
                },
                BootParams {
                    fw_image: Some(&image_bundle.to_bytes().unwrap()),
                    ..Default::default()
                },
            )
            .unwrap();

            hw.step_until_boot_status(ColdResetComplete.into(), true);

            // Start the firmware update process
            hw.start_mailbox_execute(
                CommandId::FIRMWARE_LOAD.into(),
                &image_bundle.to_bytes().unwrap(),
            )
            .unwrap();

            if cfg!(not(any(
                feature = "fpga_realtime",
                feature = "fpga_subsystem"
            ))) {
                hw.step_until_boot_status(CfiInitialized.into(), false);
                hw.step_until_boot_status(KatStarted.into(), false);
                hw.step_until_boot_status(KatComplete.into(), false);
                hw.step_until_boot_status(UpdateResetStarted.into(), false);
                hw.step_until_boot_status(UpdateResetLoadManifestComplete.into(), false);
                hw.step_until_boot_status(UpdateResetImageVerificationComplete.into(), false);
                hw.step_until_boot_status(UpdateResetPopulateDataVaultComplete.into(), false);
                hw.step_until_boot_status(UpdateResetExtendKeyLadderComplete.into(), false);
                hw.step_until_boot_status(UpdateResetExtendPcrComplete.into(), false);
                hw.step_until_boot_status(UpdateResetLoadImageComplete.into(), false);
                hw.step_until_boot_status(UpdateResetOverwriteManifestComplete.into(), false);
                hw.step_until_boot_status(UpdateResetComplete.into(), false);
            }

            hw.step_until_boot_status(UpdateResetComplete.into(), true);

            assert_eq!(hw.finish_mailbox_execute(), Ok(None));

            // Tell the test-fmc to "exit with success" (necessary because the FMC is in
            // interactive mode)
            hw.mailbox_execute(0x1000_000C, &[]).unwrap();

            hw.step_until_exit_success().unwrap();
        }
    }
}

#[cfg_attr(any(feature = "fpga_realtime", feature = "fpga_subsystem"), ignore)]
#[test]
fn test_update_reset_post_load_digest_mismatch_is_fatal() {
    let pqc_key_type = helpers::PQC_KEY_TYPE[0];
    let image_options = ImageOptions {
        pqc_key_type,
        ..Default::default()
    };
    let fuses = Fuses {
        fuse_pqc_key_type: pqc_key_type as u32,
        ..Default::default()
    };
    let rom = caliptra_builder::build_firmware_rom(crate::helpers::rom_from_env()).unwrap();
    let image_bundle = caliptra_builder::build_and_sign_image(
        &TEST_FMC_INTERACTIVE,
        &APP_WITH_UART_FPGA,
        image_options,
    )
    .unwrap();
    let image_bytes = image_bundle.to_bytes().unwrap();
    let mut hw = caliptra_hw_model::new(
        InitParams {
            fuses,
            rom: &rom,
            subsystem_mode: true,
            ..Default::default()
        },
        BootParams {
            fw_image: Some(&image_bytes),
            ..Default::default()
        },
    )
    .unwrap();

    hw.step_until_boot_status(ColdResetComplete.into(), true);
    hw.start_mailbox_execute(CommandId::FIRMWARE_LOAD.into(), &image_bytes)
        .unwrap();

    hw.step_until_boot_status(CfiInitialized.into(), false);
    hw.step_until_boot_status(KatStarted.into(), false);
    hw.step_until_boot_status(KatComplete.into(), false);
    hw.step_until_boot_status(UpdateResetStarted.into(), false);
    hw.step_until_boot_status(UpdateResetLoadManifestComplete.into(), false);
    hw.step_until_boot_status(UpdateResetImageVerificationComplete.into(), false);

    // Tamper with the staged runtime after authentication but before ROM copies it into ICCM.
    let runtime_offset =
        image_bundle.manifest.as_bytes().len() + image_bundle.manifest.fmc.size as usize;
    let tamper_offset = runtime_offset + image_bundle.manifest.runtime.size as usize - 4;
    let mut tampered_word: [u8; 4] = image_bytes[tamper_offset..tamper_offset + 4]
        .try_into()
        .unwrap();
    tampered_word[0] ^= 1;
    hw.write_payload_to_ss_staging_area(&tampered_word, tamper_offset)
        .unwrap();

    let expected_error = u32::from(CaliptraError::IMAGE_VERIFIER_ERR_RUNTIME_DIGEST_MISMATCH);
    hw.step_until(|model| {
        model.soc_ifc().cptra_fw_error_fatal().read() == expected_error
            && model.soc_ifc().cptra_fw_error_non_fatal().read() == expected_error
    });
    assert_eq!(hw.soc_ifc().cptra_fw_error_fatal().read(), expected_error);
    assert_eq!(
        hw.soc_ifc().cptra_fw_error_non_fatal().read(),
        expected_error
    );
    // The loaded-image check fails before DataVault population, key-ladder extension or
    // PCR extension, so no later update-reset boot status is reported.
    assert_eq!(
        hw.soc_ifc().cptra_boot_status().read(),
        u32::from(UpdateResetImageVerificationComplete)
    );
}

#[test]
fn test_update_reset_vendor_ecc_pub_key_idx_dv_mismatch() {
    for &subsystem_mode in &HW_MODEL_MODES_SUBSYSTEM {
        for pqc_key_type in helpers::PQC_KEY_TYPE.iter() {
            let rom = caliptra_builder::build_firmware_rom(crate::helpers::rom_from_env()).unwrap();
            let vendor_config_cold_boot = ImageGeneratorVendorConfig {
                ecc_key_idx: 3,
                ..VENDOR_CONFIG_KEY_0
            };
            let fuses = Fuses {
                fuse_pqc_key_type: *pqc_key_type as u32,
                ..Default::default()
            };
            let image_options = ImageOptions {
                vendor_config: vendor_config_cold_boot,
                pqc_key_type: *pqc_key_type,
                ..Default::default()
            };
            let image_bundle = caliptra_builder::build_and_sign_image(
                &TEST_FMC_INTERACTIVE,
                &APP_WITH_UART_FPGA,
                image_options,
            )
            .unwrap();
            let mut hw = caliptra_hw_model::new(
                InitParams {
                    fuses,
                    rom: &rom,
                    subsystem_mode,
                    ..Default::default()
                },
                BootParams {
                    fw_image: Some(&image_bundle.to_bytes().unwrap()),
                    ..Default::default()
                },
            )
            .unwrap();

            hw.step_until_boot_status(ColdResetComplete.into(), true);

            // Upload firmware with a different vendor ECC key index.
            let vendor_config_update_reset = ImageGeneratorVendorConfig {
                ecc_key_idx: 2,
                ..VENDOR_CONFIG_KEY_0
            };
            let image_options = ImageOptions {
                vendor_config: vendor_config_update_reset,
                pqc_key_type: *pqc_key_type,
                ..Default::default()
            };

            let image_bundle = caliptra_builder::build_and_sign_image(
                &TEST_FMC_WITH_UART,
                &APP_WITH_UART_FPGA,
                image_options,
            )
            .unwrap();

            hw.start_mailbox_execute(
                CommandId::FIRMWARE_LOAD.into(),
                &image_bundle.to_bytes().unwrap(),
            )
            .unwrap();

            hw.step_until_boot_status(UpdateResetStarted.into(), true);

            assert_eq!(
                hw.finish_mailbox_execute(),
                Err(caliptra_hw_model::ModelError::MailboxCmdFailed(
                    CaliptraError::IMAGE_VERIFIER_ERR_UPDATE_RESET_VENDOR_ECC_PUB_KEY_IDX_MISMATCH
                        .into()
                ))
            );

            // Exit test-fmc with success
            hw.mailbox_execute(0x1000_000C, &[]).unwrap();

            hw.step_until_exit_success().unwrap();

            assert_eq!(
                hw.soc_ifc().cptra_fw_error_non_fatal().read(),
                u32::from(
                    CaliptraError::IMAGE_VERIFIER_ERR_UPDATE_RESET_VENDOR_ECC_PUB_KEY_IDX_MISMATCH
                )
            );
        }
    }
}

#[test]
fn test_update_reset_vendor_lms_pub_key_idx_dv_mismatch() {
    for &subsystem_mode in &HW_MODEL_MODES_SUBSYSTEM {
        let rom = caliptra_builder::build_firmware_rom(crate::helpers::rom_from_env()).unwrap();
        let vendor_config_cold_boot = ImageGeneratorVendorConfig {
            pqc_key_idx: 3,
            ..VENDOR_CONFIG_KEY_0
        };
        let image_options = ImageOptions {
            vendor_config: vendor_config_cold_boot,
            ..Default::default()
        };
        let image_bundle = caliptra_builder::build_and_sign_image(
            &TEST_FMC_INTERACTIVE,
            &APP_WITH_UART_FPGA,
            image_options,
        )
        .unwrap();

        // Generate firmware with a different vendor LMS key index.
        let vendor_config_update_reset = ImageGeneratorVendorConfig {
            pqc_key_idx: 2,
            ..VENDOR_CONFIG_KEY_0
        };
        let image_options = ImageOptions {
            vendor_config: vendor_config_update_reset,
            ..Default::default()
        };
        let image_bundle2 = caliptra_builder::build_and_sign_image(
            &TEST_FMC_INTERACTIVE,
            &APP_WITH_UART_FPGA,
            image_options,
        )
        .unwrap();

        let mut hw = caliptra_hw_model::new(
            InitParams {
                fuses: caliptra_hw_model::Fuses {
                    ..Default::default()
                },
                rom: &rom,
                subsystem_mode,
                ..Default::default()
            },
            BootParams {
                fw_image: Some(&image_bundle.to_bytes().unwrap()),
                ..Default::default()
            },
        )
        .unwrap();

        hw.step_until_boot_status(ColdResetComplete.into(), true);
        hw.step_until_output_contains("Running Caliptra FMC ...")
            .unwrap();

        assert_eq!(
            hw.mailbox_execute(
                u32::from(CommandId::FIRMWARE_LOAD),
                &image_bundle2.to_bytes().unwrap()
            ),
            Err(caliptra_hw_model::ModelError::MailboxCmdFailed(
                CaliptraError::IMAGE_VERIFIER_ERR_UPDATE_RESET_VENDOR_PQC_PUB_KEY_IDX_MISMATCH
                    .into()
            ))
        );

        // Exit test-fmc with success
        hw.mailbox_execute(0x1000_000C, &[]).unwrap();

        hw.step_until_exit_success().unwrap();

        assert_eq!(
            hw.soc_ifc().cptra_fw_error_non_fatal().read(),
            u32::from(
                CaliptraError::IMAGE_VERIFIER_ERR_UPDATE_RESET_VENDOR_PQC_PUB_KEY_IDX_MISMATCH
            )
        );
    }
}

#[test]
fn test_check_rom_update_reset_status_reg() {
    for &subsystem_mode in &HW_MODEL_MODES_SUBSYSTEM {
        for pqc_key_type in helpers::PQC_KEY_TYPE.iter() {
            let image_options = ImageOptions {
                pqc_key_type: *pqc_key_type,
                ..Default::default()
            };
            let fuses = Fuses {
                fuse_pqc_key_type: *pqc_key_type as u32,
                ..Default::default()
            };
            let rom = caliptra_builder::build_firmware_rom(crate::helpers::rom_from_env()).unwrap();
            let image_bundle = caliptra_builder::build_and_sign_image(
                &TEST_FMC_INTERACTIVE,
                &APP_WITH_UART_FPGA,
                image_options,
            )
            .unwrap();

            let mut hw = caliptra_hw_model::new(
                InitParams {
                    fuses,
                    rom: &rom,
                    subsystem_mode,
                    ..Default::default()
                },
                BootParams {
                    fw_image: Some(&image_bundle.to_bytes().unwrap()),
                    ..Default::default()
                },
            )
            .unwrap();

            hw.step_until_boot_status(ColdResetComplete.into(), true);

            // Trigger an update reset with "new" firmware
            hw.start_mailbox_execute(
                CommandId::FIRMWARE_LOAD.into(),
                &image_bundle.to_bytes().unwrap(),
            )
            .unwrap();

            if cfg!(not(feature = "fpga_realtime")) {
                hw.step_until_boot_status(KatStarted.into(), true);
                hw.step_until_boot_status(KatComplete.into(), true);
                hw.step_until_boot_status(UpdateResetStarted.into(), false);
            }

            assert_eq!(hw.finish_mailbox_execute(), Ok(None));

            hw.step_until_boot_status(UpdateResetComplete.into(), true);

            let data_vault = hw.mailbox_execute(0x1000_0005, &[]).unwrap().unwrap();
            let (data_vault, _) = DataVault::ref_from_prefix(data_vault.as_bytes()).unwrap();
            assert_eq!(
                data_vault.rom_update_reset_status(),
                u32::from(UpdateResetComplete)
            );
        }
    }
}

#[test]
fn test_fmc_is_16k() {
    struct Fmc<'a> {
        name: &'a str,
        fwid: &'a FwId<'static>,
    }

    let errs: String = [
        Fmc {
            name: "TEST_FMC_INTERACTIVE",
            fwid: &TEST_FMC_INTERACTIVE,
        },
        Fmc {
            name: "FAKE_TEST_FMC_WITH_UART",
            fwid: &FAKE_TEST_FMC_WITH_UART,
        },
        Fmc {
            name: "FAKE_TEST_FMC_INTERACTIVE",
            fwid: &FAKE_TEST_FMC_INTERACTIVE,
        },
    ]
    .map(|fmc| -> String {
        let bundle = caliptra_builder::build_and_sign_image(
            fmc.fwid,
            &TEST_RT_WITH_UART,
            ImageOptions::default(),
        )
        .unwrap();

        let fmc_size = bundle.fmc.len();
        let delta = 16 * 1024 - fmc_size as isize;
        if delta != 0 {
            format!(
                "Adjust PAD_LEN in rom/dev/tools/test-fmc/src/main.rs by {} for {}",
                delta, fmc.name
            )
        } else {
            String::from("")
        }
    })
    .into_iter()
    .filter(|err| !err.is_empty())
    .collect::<Vec<String>>()
    .join("\n");

    println!("{}", errs);
    assert!(errs.is_empty());
}

#[test]
fn test_update_reset_max_fw_image() {
    for &subsystem_mode in &HW_MODEL_MODES_SUBSYSTEM {
        for pqc_key_type in helpers::PQC_KEY_TYPE.iter() {
            let image_options = ImageOptions {
                pqc_key_type: *pqc_key_type,
                ..Default::default()
            };
            let fuses = Fuses {
                fuse_pqc_key_type: *pqc_key_type as u32,
                ..Default::default()
            };
            let rom = caliptra_builder::build_firmware_rom(crate::helpers::rom_from_env()).unwrap();
            let image_bundle = caliptra_builder::build_and_sign_image(
                &TEST_FMC_INTERACTIVE,
                &APP_WITH_UART_FPGA,
                image_options.clone(),
            )
            .unwrap();

            let mut hw = caliptra_hw_model::new(
                InitParams {
                    fuses,
                    rom: &rom,
                    subsystem_mode,
                    ..Default::default()
                },
                BootParams {
                    fw_image: Some(&image_bundle.to_bytes().unwrap()),
                    ..Default::default()
                },
            )
            .unwrap();

            hw.step_until_boot_status(ColdResetComplete.into(), true);

            // Trigger an update reset with new firmware
            let updated_image_bundle = caliptra_builder::build_and_sign_image(
                &TEST_FMC_INTERACTIVE,
                &TEST_RT_WITH_UART,
                image_options,
            )
            .unwrap();

            let image_bytes = updated_image_bundle.to_bytes().unwrap();

            // Sanity-check that the image is 128k
            assert_eq!(
                128 * 1024 - image_bytes.len() as isize,
                0,
                "Try adjusting PAD_LEN in rom/dev/tools/test-fmc/src/main.rs"
            );

            hw.start_mailbox_execute(CommandId::FIRMWARE_LOAD.into(), &image_bytes)
                .unwrap();

            if cfg!(not(feature = "fpga_realtime")) {
                hw.step_until_boot_status(KatStarted.into(), true);
                hw.step_until_boot_status(KatComplete.into(), true);
                hw.step_until_boot_status(UpdateResetStarted.into(), false);
            }

            assert_eq!(hw.finish_mailbox_execute(), Ok(None));

            hw.step_until_boot_status(UpdateResetComplete.into(), true);

            // [TODO][CAP2.1] The following command is to validate fmc/rt load into ICCM. The logic isn't there in the test-fmc
            if subsystem_mode {
                continue;
            }

            let mut buf = vec![];
            buf.append(
                &mut updated_image_bundle
                    .manifest
                    .fmc
                    .image_size()
                    .to_le_bytes()
                    .to_vec(),
            );
            buf.append(
                &mut updated_image_bundle
                    .manifest
                    .runtime
                    .image_size()
                    .to_le_bytes()
                    .to_vec(),
            );
            buf.append(&mut updated_image_bundle.fmc.to_vec());
            buf.append(&mut updated_image_bundle.runtime.to_vec());

            let iccm_cmp: Vec<u8> = hw.mailbox_execute(0x1000_000E, &buf).unwrap().unwrap();
            assert_eq!(iccm_cmp.len(), 1);
            assert_eq!(iccm_cmp[0], 0);
        }
    }
}

#[test]
fn test_update_reset_fmc_load_addr_mismatch() {
    for &subsystem_mode in &HW_MODEL_MODES_SUBSYSTEM {
        let rom = caliptra_builder::build_firmware_rom(crate::helpers::rom_from_env()).unwrap();
        let image_bundle = caliptra_builder::build_and_sign_image(
            &TEST_FMC_INTERACTIVE,
            &APP_WITH_UART_FPGA,
            ImageOptions::default(),
        )
        .unwrap();
        let image_bytes = image_bundle.to_bytes().unwrap();

        let mut hw = caliptra_hw_model::new(
            InitParams {
                rom: &rom,
                subsystem_mode,
                ..Default::default()
            },
            BootParams {
                fw_image: Some(&image_bytes),
                ..Default::default()
            },
        )
        .unwrap();

        wait_for_fmc(&mut hw);

        assert_eq!(
            update_reset_cmd(&mut hw, CommandId::FIRMWARE_LOAD, &image_bytes),
            Ok(None)
        );
        let data_vault_before = read_data_vault(&mut hw);
        assert_eq!(
            data_vault_before.rom_update_reset_status(),
            u32::from(UpdateResetComplete)
        );

        // FMC bytes are identical so the digest check passes, but the shifted
        // load_addr must be rejected by the placement check before state changes.
        let mut tampered = ImageBundle {
            manifest: image_bundle.manifest,
            fmc: image_bundle.fmc.clone(),
            runtime: image_bundle.runtime.clone(),
        };
        tampered.manifest.fmc.load_addr += 4;
        tampered.manifest.fmc.entry_point += 4;
        let tampered_bytes = rebuild_image_after_toc_change(&mut tampered);

        assert_eq!(
            update_reset_cmd(&mut hw, CommandId::FIRMWARE_LOAD, &tampered_bytes),
            Err(ModelError::MailboxCmdFailed(
                CaliptraError::IMAGE_VERIFIER_ERR_UPDATE_RESET_FMC_LOAD_ADDR_MISMATCH.into()
            ))
        );

        let data_vault_after = read_data_vault(&mut hw);
        assert_eq!(
            data_vault_after.rom_update_reset_status(),
            u32::from(UpdateResetComplete)
        );
        assert_eq!(data_vault_after.as_bytes(), data_vault_before.as_bytes());

        // The prior update-reset status is retained, so a warm reset is not rejected.
        warm_reset_and_wait_for_fmc(&mut hw);
        hw.mailbox_execute(0x1000_000C, &[]).unwrap();
        hw.step_until_exit_success().unwrap();
    }
}

fn build_increase_soft_arb_svn_req(svn: u32) -> IncreaseFwSoftArbSvnReq {
    let mut req = IncreaseFwSoftArbSvnReq {
        hdr: MailboxReqHeader { chksum: 0 },
        svn,
    };
    req.hdr.chksum = caliptra_common::checksum::calc_checksum(
        CommandId::INCREASE_FW_SOFT_ARB_SVN.into(),
        &req.as_bytes()[4..],
    );
    req
}

fn read_data_vault(hw: &mut DefaultHwModel) -> DataVault {
    let dv_bytes = hw.mailbox_execute(0x1000_0005, &[]).unwrap().unwrap();
    DataVault::read_from_bytes(&dv_bytes).unwrap()
}

fn wait_for_fmc(hw: &mut DefaultHwModel) {
    hw.step_until_or_timeout("Running Caliptra FMC", 30_000_000, |m| {
        assert_eq!(m.soc_ifc().cptra_fw_error_fatal().read(), 0);
        m.output().peek().contains("Running Caliptra FMC")
    });
}

fn update_reset_cmd(
    hw: &mut DefaultHwModel,
    cmd: CommandId,
    payload: &[u8],
) -> Result<Option<Vec<u8>>, ModelError> {
    hw.output().take(usize::MAX);
    let res = hw.mailbox_execute(cmd.into(), payload);
    wait_for_fmc(hw);
    res
}

fn warm_reset_and_wait_for_fmc(hw: &mut DefaultHwModel) {
    hw.output().take(usize::MAX);
    hw.warm_reset_flow().unwrap();
    wait_for_fmc(hw);
}

fn build_soft_arb_image(
    pqc_key_type: FwVerificationPqcKeyType,
    fw_svn: u32,
    pl0_pauser: Option<u32>,
) -> ImageBundle {
    let mut vendor_config = VENDOR_CONFIG_KEY_0;
    vendor_config.pl0_pauser = pl0_pauser;
    caliptra_builder::build_and_sign_image(
        &TEST_FMC_INTERACTIVE,
        &APP_WITH_UART_FPGA,
        ImageOptions {
            vendor_config,
            pqc_key_type,
            fw_svn,
            ..Default::default()
        },
    )
    .unwrap()
}

fn boot_soft_arb_model(fuses: Fuses, image_bundle: &ImageBundle, axi_user: u32) -> DefaultHwModel {
    let rom = caliptra_builder::build_firmware_rom(helpers::rom_from_env()).unwrap();
    let security_state = *SecurityState::default().set_device_lifecycle(fuses.life_cycle);
    let mut hw = caliptra_hw_model::new(
        InitParams {
            fuses,
            rom: &rom,
            security_state,
            ..Default::default()
        },
        BootParams {
            fw_image: Some(&image_bundle.to_bytes().unwrap()),
            ..Default::default()
        },
    )
    .unwrap();
    hw.set_axi_user(axi_user);
    wait_for_fmc(&mut hw);
    hw
}

#[test]
fn test_update_reset_increase_fw_soft_arb_svn_lifecycle() {
    let pqc_key_type = helpers::PQC_KEY_TYPE[0];
    let img_svn5 = build_soft_arb_image(pqc_key_type, 5, Some(1));
    let vendor_pk_hash = ImageGenerator::new(Crypto::default())
        .vendor_pubkey_info_digest(&img_svn5.manifest.preamble)
        .unwrap();
    let fuses = Fuses {
        life_cycle: DeviceLifecycle::Production,
        anti_rollback_disable: false,
        fw_svn: [0x1, 0, 0, 0], // fuse SVN = 1
        vendor_pk_hash,
        fuse_pqc_key_type: pqc_key_type as u32,
        ..Default::default()
    };

    let mut hw = boot_soft_arb_model(fuses, &img_svn5, 1);

    // Cold boot initializes fw_soft_arb_svn from fuse SVN and records pl0_pauser.
    let dv = read_data_vault(&mut hw);
    assert_eq!(dv.fw_soft_arb_svn(), 1);
    assert_eq!(dv.fw_svn(), 5);
    assert_eq!(dv.pl0_pauser(), 1);

    // Set ready_for_runtime so we also verify Update Reset deasserts it (#8R).
    hw.mailbox_execute(0x1000_0014, &[]).unwrap();
    assert!(hw.soc_ifc().cptra_flow_status().read().ready_for_runtime());

    // Raise soft ARB SVN to 3 from PL0 PAUSER 1.
    let req3 = build_increase_soft_arb_svn_req(3);
    assert_eq!(
        update_reset_cmd(
            &mut hw,
            CommandId::INCREASE_FW_SOFT_ARB_SVN,
            req3.as_bytes()
        ),
        Ok(None)
    );
    assert!(!hw.soc_ifc().cptra_flow_status().read().ready_for_runtime());

    let dv = read_data_vault(&mut hw);
    assert_eq!(dv.fw_soft_arb_svn(), 3);
    assert_eq!(dv.fw_svn(), 5);
    assert_eq!(dv.pl0_pauser(), 1);

    // Idempotent increase to the same SVN succeeds.
    assert_eq!(
        update_reset_cmd(
            &mut hw,
            CommandId::INCREASE_FW_SOFT_ARB_SVN,
            req3.as_bytes()
        ),
        Ok(None)
    );
    assert_eq!(read_data_vault(&mut hw).fw_soft_arb_svn(), 3);

    // Warm reset preserves fw_soft_arb_svn.
    warm_reset_and_wait_for_fmc(&mut hw);
    let dv = read_data_vault(&mut hw);
    assert_eq!(dv.fw_soft_arb_svn(), 3);
    assert_eq!(dv.pl0_pauser(), 1);

    // FIRMWARE_LOAD rollback below soft ARB SVN (2 >= fuse 1, but 2 < soft ARB 3) is rejected.
    let img_svn2 = build_soft_arb_image(pqc_key_type, 2, Some(1));
    assert_eq!(
        update_reset_cmd(
            &mut hw,
            CommandId::FIRMWARE_LOAD,
            &img_svn2.to_bytes().unwrap()
        ),
        Err(ModelError::MailboxCmdFailed(
            CaliptraError::IMAGE_VERIFIER_ERR_FIRMWARE_SVN_LESS_THAN_SOFT_ARB.into()
        ))
    );

    // Failed pre-commit FIRMWARE_LOAD must not poison subsequent warm resets (#6).
    warm_reset_and_wait_for_fmc(&mut hw);
    assert_eq!(read_data_vault(&mut hw).fw_soft_arb_svn(), 3);

    // Valid FIRMWARE_LOAD at SVN 4 (>= soft ARB 3) with updated PL0 PAUSER = 2 succeeds
    // and updates PMP-locked pl0_pauser.
    let img_svn4_pl0_2 = build_soft_arb_image(pqc_key_type, 4, Some(2));
    assert_eq!(
        update_reset_cmd(
            &mut hw,
            CommandId::FIRMWARE_LOAD,
            &img_svn4_pl0_2.to_bytes().unwrap()
        ),
        Ok(None)
    );
    let dv = read_data_vault(&mut hw);
    assert_eq!(dv.fw_svn(), 4);
    assert_eq!(dv.fw_soft_arb_svn(), 3);
    assert_eq!(dv.pl0_pauser(), 2);

    // Old PL0 PAUSER (1) is now rejected; new PL0 PAUSER (2) can raise soft ARB SVN to 4.
    let req4 = build_increase_soft_arb_svn_req(4);
    assert_eq!(
        update_reset_cmd(
            &mut hw,
            CommandId::INCREASE_FW_SOFT_ARB_SVN,
            req4.as_bytes()
        ),
        Err(ModelError::MailboxCmdFailed(
            CaliptraError::ROM_UPDATE_RESET_FLOW_INCORRECT_PAUSER_PRIVILEGE_LEVEL.into()
        ))
    );
    hw.set_axi_user(2);
    assert_eq!(
        update_reset_cmd(
            &mut hw,
            CommandId::INCREASE_FW_SOFT_ARB_SVN,
            req4.as_bytes()
        ),
        Ok(None)
    );
    assert_eq!(read_data_vault(&mut hw).fw_soft_arb_svn(), 4);

    hw.mailbox_execute(0x1000_000C, &[]).unwrap();
    hw.step_until_exit_success().unwrap();
}

#[test]
fn test_update_reset_increase_fw_soft_arb_svn_errors_and_warm_reset_recovery() {
    let pqc_key_type = helpers::PQC_KEY_TYPE[0];
    let img_svn5 = build_soft_arb_image(pqc_key_type, 5, Some(1));
    let vendor_pk_hash = ImageGenerator::new(Crypto::default())
        .vendor_pubkey_info_digest(&img_svn5.manifest.preamble)
        .unwrap();
    let fuses = Fuses {
        life_cycle: DeviceLifecycle::Production,
        anti_rollback_disable: false,
        fw_svn: [0x1, 0, 0, 0], // fuse SVN = 1
        vendor_pk_hash,
        fuse_pqc_key_type: pqc_key_type as u32,
        ..Default::default()
    };

    let mut hw = boot_soft_arb_model(fuses, &img_svn5, 1);

    // Invalid checksum.
    let mut bad_chksum = build_increase_soft_arb_svn_req(2);
    bad_chksum.hdr.chksum ^= 1;
    assert_eq!(
        update_reset_cmd(
            &mut hw,
            CommandId::INCREASE_FW_SOFT_ARB_SVN,
            bad_chksum.as_bytes()
        ),
        Err(ModelError::MailboxCmdFailed(
            CaliptraError::FW_PROC_MAILBOX_INVALID_CHECKSUM.into()
        ))
    );

    // Invalid request length (valid checksum, but missing svn field).
    let short_req = MailboxReqHeader {
        chksum: caliptra_common::checksum::calc_checksum(
            CommandId::INCREASE_FW_SOFT_ARB_SVN.into(),
            &[],
        ),
    };
    assert_eq!(
        update_reset_cmd(
            &mut hw,
            CommandId::INCREASE_FW_SOFT_ARB_SVN,
            short_req.as_bytes()
        ),
        Err(ModelError::MailboxCmdFailed(
            CaliptraError::FW_PROC_MAILBOX_INVALID_REQUEST_LENGTH.into()
        ))
    );

    // Non-PL0 PAUSER rejected.
    hw.set_axi_user(2);
    let req3 = build_increase_soft_arb_svn_req(3);
    assert_eq!(
        update_reset_cmd(
            &mut hw,
            CommandId::INCREASE_FW_SOFT_ARB_SVN,
            req3.as_bytes()
        ),
        Err(ModelError::MailboxCmdFailed(
            CaliptraError::ROM_UPDATE_RESET_FLOW_INCORRECT_PAUSER_PRIVILEGE_LEVEL.into()
        ))
    );

    // Raise to 3 with PL0 PAUSER, then reject decrease (< 3) and exceeding running fw_svn (> 5).
    hw.set_axi_user(1);
    assert_eq!(
        update_reset_cmd(
            &mut hw,
            CommandId::INCREASE_FW_SOFT_ARB_SVN,
            req3.as_bytes()
        ),
        Ok(None)
    );

    let req2 = build_increase_soft_arb_svn_req(2);
    assert_eq!(
        update_reset_cmd(
            &mut hw,
            CommandId::INCREASE_FW_SOFT_ARB_SVN,
            req2.as_bytes()
        ),
        Err(ModelError::MailboxCmdFailed(
            CaliptraError::ROM_UPDATE_RESET_FLOW_INVALID_SOFT_ARB_SVN.into()
        ))
    );

    let req6 = build_increase_soft_arb_svn_req(6);
    assert_eq!(
        update_reset_cmd(
            &mut hw,
            CommandId::INCREASE_FW_SOFT_ARB_SVN,
            req6.as_bytes()
        ),
        Err(ModelError::MailboxCmdFailed(
            CaliptraError::ROM_UPDATE_RESET_FLOW_INVALID_SOFT_ARB_SVN.into()
        ))
    );

    // Failed INCREASE_FW_SOFT_ARB_SVN must leave warm reset working (#6) and preserve SVN 3.
    warm_reset_and_wait_for_fmc(&mut hw);
    assert_eq!(read_data_vault(&mut hw).fw_soft_arb_svn(), 3);

    hw.mailbox_execute(0x1000_000C, &[]).unwrap();
    hw.step_until_exit_success().unwrap();
}

#[test]
fn test_update_reset_increase_fw_soft_arb_svn_disabled_and_no_pl0() {
    let pqc_key_type = helpers::PQC_KEY_TYPE[0];
    let img_pl0 = build_soft_arb_image(pqc_key_type, 5, Some(1));
    let vendor_pk_hash = ImageGenerator::new(Crypto::default())
        .vendor_pubkey_info_digest(&img_pl0.manifest.preamble)
        .unwrap();

    // Case 1: anti_rollback_disable = true -> fw_soft_arb_svn initialized to 0 and command rejected.
    let mut hw = boot_soft_arb_model(
        Fuses {
            life_cycle: DeviceLifecycle::Production,
            anti_rollback_disable: true,
            fw_svn: [0x7, 0, 0, 0], // fuse SVN = 3, ignored when disabled
            vendor_pk_hash,
            fuse_pqc_key_type: pqc_key_type as u32,
            ..Default::default()
        },
        &img_pl0,
        1,
    );
    assert_eq!(read_data_vault(&mut hw).fw_soft_arb_svn(), 0);
    let req0 = build_increase_soft_arb_svn_req(0);
    assert_eq!(
        update_reset_cmd(
            &mut hw,
            CommandId::INCREASE_FW_SOFT_ARB_SVN,
            req0.as_bytes()
        ),
        Err(ModelError::MailboxCmdFailed(
            CaliptraError::ROM_UPDATE_RESET_FLOW_SOFT_ARB_SVN_DISABLED.into()
        ))
    );
    hw.mailbox_execute(0x1000_000C, &[]).unwrap();
    hw.step_until_exit_success().unwrap();
    drop(hw);

    // Case 2: Unprovisioned lifecycle -> fw_soft_arb_svn initialized to 0 and command rejected.
    let mut hw = boot_soft_arb_model(
        Fuses {
            life_cycle: DeviceLifecycle::Unprovisioned,
            anti_rollback_disable: false,
            fw_svn: [0x7, 0, 0, 0],
            vendor_pk_hash,
            fuse_pqc_key_type: pqc_key_type as u32,
            ..Default::default()
        },
        &img_pl0,
        1,
    );
    assert_eq!(read_data_vault(&mut hw).fw_soft_arb_svn(), 0);
    assert_eq!(
        update_reset_cmd(
            &mut hw,
            CommandId::INCREASE_FW_SOFT_ARB_SVN,
            req0.as_bytes()
        ),
        Err(ModelError::MailboxCmdFailed(
            CaliptraError::ROM_UPDATE_RESET_FLOW_SOFT_ARB_SVN_DISABLED.into()
        ))
    );
    hw.mailbox_execute(0x1000_000C, &[]).unwrap();
    hw.step_until_exit_success().unwrap();
    drop(hw);

    // Case 3: Manifest without IMAGE_FLAGS_PL0_PAUSER -> pl0_pauser == RESERVED_PAUSER and rejected.
    let img_no_pl0 = build_soft_arb_image(pqc_key_type, 5, None);
    let mut hw = boot_soft_arb_model(
        Fuses {
            life_cycle: DeviceLifecycle::Production,
            anti_rollback_disable: false,
            fw_svn: [0x1, 0, 0, 0],
            vendor_pk_hash,
            fuse_pqc_key_type: pqc_key_type as u32,
            ..Default::default()
        },
        &img_no_pl0,
        1,
    );
    assert_eq!(read_data_vault(&mut hw).pl0_pauser(), u32::MAX);
    let req2 = build_increase_soft_arb_svn_req(2);
    assert_eq!(
        update_reset_cmd(
            &mut hw,
            CommandId::INCREASE_FW_SOFT_ARB_SVN,
            req2.as_bytes()
        ),
        Err(ModelError::MailboxCmdFailed(
            CaliptraError::ROM_UPDATE_RESET_FLOW_INCORRECT_PAUSER_PRIVILEGE_LEVEL.into()
        ))
    );
    hw.mailbox_execute(0x1000_000C, &[]).unwrap();
    hw.step_until_exit_success().unwrap();
}
