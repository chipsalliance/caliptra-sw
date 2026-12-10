// Licensed under the Apache-2.0 license
#![allow(unused_imports)]
#![allow(dead_code)]
#![allow(unexpected_cfgs)]

use std::mem::size_of;

use caliptra_api::mailbox::ExternalMailboxCmdReq;
pub use caliptra_api::SocManager;
use caliptra_builder::{
    firmware::{
        runtime_tests::{MBOX, MBOX_FPGA, MBOX_WITHOUT_UART, MBOX_WITHOUT_UART_FPGA},
        APP_WITH_UART, APP_WITH_UART_FPGA, FMC_FAKE_WITH_UART, FMC_WITH_UART,
    },
    get_ci_rom_version, CiRomVersion, FwId, ImageOptions,
};
use caliptra_common::mailbox_api::{
    CommandId, FwInfoResp, IncrementPcrResetCounterReq, MailboxReq, MailboxReqHeader, TagTciReq,
};
use caliptra_dpe::{
    context::{Context, ContextHandle, ContextType},
    error::DpeErrorCode,
    tci::TciMeasurement,
    validation::{DpeValidator, ValidationError},
    U8Bool, MAX_HANDLES, TCI_SIZE,
};
use caliptra_drivers::PcrResetCounter;
use caliptra_error::CaliptraError;
use caliptra_hw_model::{
    DefaultHwModel, DeviceLifecycle, HwModel, InitParams, ModelError, SecurityState,
};
use caliptra_image_types::FwVerificationPqcKeyType;
use caliptra_runtime::{ContextState, RtBootStatus, PL0_DPE_ACTIVE_CONTEXT_DEFAULT_THRESHOLD};
use zerocopy::{FromBytes, IntoBytes, TryFromBytes};

use crate::common::{
    calculate_cptra_config_init_vals_hash, run_rt_test, run_rt_test_return_fw, RuntimeTestArgs,
    TEST_PL0_PAUSER, TEST_PL1_PAUSER,
};
use crate::test_activate_firmware::TEST_SRAM_BASE;
use crate::test_info::get_fwinfo_allow_attestation_disabled;

pub fn update_fw(model: &mut DefaultHwModel, rt_fw: &FwId<'static>, image_opts: ImageOptions) {
    let image = caliptra_builder::build_and_sign_image(&FMC_WITH_UART, rt_fw, image_opts)
        .unwrap()
        .to_bytes()
        .unwrap();
    model
        .mailbox_execute(u32::from(CommandId::FIRMWARE_LOAD), &image)
        .unwrap();
}

fn external_fw_load_req(staging_offset: usize, image_size: usize) -> MailboxReq {
    let staging_address =
        ((TEST_SRAM_BASE.hi as u64) << 32) | (TEST_SRAM_BASE.lo as u64 + staging_offset as u64);
    let mut request = MailboxReq::ExternalMailboxCmd(ExternalMailboxCmdReq {
        command_id: u32::from(CommandId::FIRMWARE_LOAD),
        command_size: image_size as u32,
        axi_address_start_low: staging_address as u32,
        axi_address_start_high: (staging_address >> 32) as u32,
        ..Default::default()
    });
    request.populate_chksum().unwrap();
    request
}

pub fn mbox_test_image() -> &'static FwId<'static> {
    if cfg!(any(feature = "fpga_realtime", feature = "fpga_subsystem")) {
        &MBOX_FPGA
    } else {
        &MBOX
    }
}

pub fn mbox_test_image_without_uart() -> &'static FwId<'static> {
    if cfg!(any(feature = "fpga_realtime", feature = "fpga_subsystem")) {
        &MBOX_WITHOUT_UART_FPGA
    } else {
        &MBOX_WITHOUT_UART
    }
}

fn app_test_image() -> &'static FwId<'static> {
    if cfg!(any(feature = "fpga_realtime", feature = "fpga_subsystem")) {
        &APP_WITH_UART_FPGA
    } else {
        &APP_WITH_UART
    }
}

const OPCODE_INVALIDATE_DPE_INDEX_CACHE: u32 = 0x6000_0004;
const OPCODE_READ_DPE_INDEX_CACHE: u32 = 0x6000_0005;
const OPCODE_READ_CACHED_DPE_CCIV_CONTEXT_MEASUREMENT: u32 = 0x6000_0006;
const OPCODE_READ_CACHED_DPE_CCIV_CONTEXT_CUMULATIVE: u32 = 0x6000_0007;
const OPCODE_READ_CACHED_DPE_MCU_RT_CONTEXT_MEASUREMENT: u32 = 0x6000_0008;
const OPCODE_READ_CACHED_DPE_MCU_RT_CONTEXT_CUMULATIVE: u32 = 0x6000_0009;
const OPCODE_READ_ATTESTATION_DISABLED: u32 = 0x6000_000A;
const OPCODE_READ_DPE_STATE: u32 = 0xA000_0000;
const OPCODE_WRITE_DPE_STATE: u32 = 0xB000_0000;
const DPE_CONTEXT_LIMIT_TIMEOUT_CYCLES: u32 = 40_000_000;
const MAILBOX_SETTLING_CYCLES: usize = 10_000;
const DISABLE_VENDOR_DEBUG_IMAGES: u32 = 1 << 31;

fn rom_supports_vendor_debug_image_enforcement() -> bool {
    match get_ci_rom_version() {
        CiRomVersion::Rom2_1_0 | CiRomVersion::Rom2_1_1 | CiRomVersion::Rom2_1_2 => false,
        CiRomVersion::Latest => true,
    }
}

fn read_48_byte_test_response(model: &mut DefaultHwModel, cmd: u32) -> [u8; 48] {
    model
        .mailbox_execute(cmd, &[])
        .unwrap()
        .expect("We should have received a response")
        .as_bytes()
        .try_into()
        .unwrap()
}

fn read_dpe_index_cache(model: &mut DefaultHwModel) -> Vec<u8> {
    model
        .mailbox_execute(OPCODE_READ_DPE_INDEX_CACHE, &[])
        .unwrap()
        .expect("We should have received a response")
        .as_bytes()
        .to_vec()
}

fn extend_journey_measurement(prev_journey: [u8; 48], current: [u8; 48]) -> [u8; 48] {
    use sha2::{Digest, Sha384};

    let mut hasher = Sha384::new();
    hasher.update(prev_journey);
    hasher.update(current);
    hasher.finalize().into()
}

/// Mirrors Drivers::update_caliptra_managed_measurement: only extends the journey when
/// the new measurement differs from tci_current.
fn extend_caliptra_managed_journey_measurement(
    prev_journey: [u8; 48],
    tci_current: [u8; 48],
    new_measurement: [u8; 48],
) -> [u8; 48] {
    if tci_current == new_measurement {
        prev_journey
    } else {
        extend_journey_measurement(prev_journey, new_measurement)
    }
}

#[test]
fn test_rt_pcr_updated_in_dpe() {
    let image_options = ImageOptions::default();
    let runtime_test_args = RuntimeTestArgs {
        test_image_options: Some(image_options.clone()),
        ..Default::default()
    };
    let mut model = run_rt_test(runtime_test_args);

    model.step_until_ready_for_runtime();

    // trigger update reset
    update_fw(&mut model, mbox_test_image(), image_options);

    let rt_journey_pcr_resp = model.mailbox_execute(0x1000_0000, &[]).unwrap().unwrap();
    let rt_journey_pcr: [u8; 48] = rt_journey_pcr_resp.as_bytes().try_into().unwrap();

    let dpe_root_measurement_resp = model.mailbox_execute(0x6000_0001, &[]).unwrap().unwrap();
    let dpe_root_measurement: [u8; 48] = dpe_root_measurement_resp.as_bytes().try_into().unwrap();

    assert_eq!(dpe_root_measurement, rt_journey_pcr);

    let rt_current_pcr_resp = model.mailbox_execute(0x1000_0001, &[]).unwrap().unwrap();
    let rt_current_pcr: [u8; 48] = rt_current_pcr_resp.as_bytes().try_into().unwrap();

    let dpe_root_measurement_resp = model.mailbox_execute(0x6000_0000, &[]).unwrap().unwrap();
    let dpe_root_measurement: [u8; 48] = dpe_root_measurement_resp.as_bytes().try_into().unwrap();

    assert_eq!(dpe_root_measurement, rt_current_pcr);
}

#[test]
fn test_rt_journey_pcr_updated_with_good_fw() {
    let image_options = ImageOptions::default();
    let runtime_test_args = RuntimeTestArgs {
        test_image_options: Some(image_options.clone()),
        test_fwid: Some(mbox_test_image_without_uart()),
        ..Default::default()
    };
    let mut model = run_rt_test(runtime_test_args);

    model.step_until_ready_for_runtime();

    let orig_rt_journey_pcr_resp = model.mailbox_execute(0x1000_0000, &[]).unwrap().unwrap();
    let orig_rt_journey_pcr: [u8; 48] = orig_rt_journey_pcr_resp.as_bytes().try_into().unwrap();

    // trigger update reset
    update_fw(&mut model, mbox_test_image(), image_options);

    model.step_until_ready_for_runtime();

    let new_rt_journey_pcr_resp = model.mailbox_execute(0x1000_0000, &[]).unwrap().unwrap();
    let new_rt_journey_pcr: [u8; 48] = new_rt_journey_pcr_resp.as_bytes().try_into().unwrap();

    assert_ne!(orig_rt_journey_pcr, new_rt_journey_pcr);
}

#[test]
fn test_rt_journey_pcr_not_updated_with_bad_fw() {
    let image_options = ImageOptions::default();
    let runtime_test_args = RuntimeTestArgs {
        test_image_options: Some(image_options.clone()),
        test_fwid: Some(mbox_test_image()),
        ..Default::default()
    };
    let mut model = run_rt_test(runtime_test_args);

    model.step_until_ready_for_runtime();

    let orig_rt_journey_pcr_resp = model.mailbox_execute(0x1000_0000, &[]).unwrap().unwrap();
    let orig_rt_journey_pcr: [u8; 48] = orig_rt_journey_pcr_resp.as_bytes().try_into().unwrap();

    let expected_error = if model.subsystem_mode() {
        CaliptraError::ROM_UPDATE_RESET_FLOW_IMAGE_NOT_IN_MCU_SRAM.into()
    } else {
        CaliptraError::IMAGE_VERIFIER_ERR_MANIFEST_MARKER_MISMATCH.into()
    };

    // trigger update reset with bad FW bundle
    assert_eq!(
        model.mailbox_execute(u32::from(CommandId::FIRMWARE_LOAD), &[0u8; 128]),
        Err(ModelError::MailboxCmdFailed(expected_error))
    );

    model.step_until_ready_for_runtime();

    assert_eq!(
        model.soc_ifc().cptra_fw_error_non_fatal().read(),
        expected_error
    );

    let new_rt_journey_pcr_resp = model.mailbox_execute(0x1000_0000, &[]).unwrap().unwrap();
    let new_rt_journey_pcr: [u8; 48] = new_rt_journey_pcr_resp.as_bytes().try_into().unwrap();

    assert_eq!(orig_rt_journey_pcr, new_rt_journey_pcr);
}

#[cfg_attr(any(feature = "fpga_realtime", feature = "fpga_subsystem"), ignore)]
#[test]
fn test_fw_info_debug_policy_tracks_update_reset() {
    let normal_image_options = ImageOptions::default();
    let mut debug_image_options = normal_image_options.clone();
    debug_image_options.vendor_config.debug_image = Some(true);

    let normal_image = caliptra_builder::build_and_sign_image(
        &FMC_WITH_UART,
        app_test_image(),
        normal_image_options,
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    let debug_image = caliptra_builder::build_and_sign_image(
        &FMC_WITH_UART,
        app_test_image(),
        debug_image_options.clone(),
    )
    .unwrap()
    .to_bytes()
    .unwrap();

    let debug_image_offset = normal_image.len().next_multiple_of(4);
    let mut test_sram = vec![0u8; debug_image_offset + debug_image.len()];
    test_sram[..normal_image.len()].copy_from_slice(&normal_image);
    test_sram[debug_image_offset..].copy_from_slice(&debug_image);

    let mut model = run_rt_test(RuntimeTestArgs {
        test_fwid: Some(app_test_image()),
        test_image_options: Some(debug_image_options),
        test_sram: Some(&test_sram),
        subsystem_mode: true,
        debug_intent: true,
        ..Default::default()
    });
    model.step_until(|model| {
        model.soc_ifc().cptra_boot_status().read() == u32::from(RtBootStatus::RtReadyForCommands)
    });
    assert_eq!(
        get_fwinfo_allow_attestation_disabled(&mut model).debug_policy,
        FwInfoResp::DEBUG_FIRMWARE_ACTIVE
    );

    let request = external_fw_load_req(0, normal_image.len());
    model
        .mailbox_execute(
            u32::from(CommandId::EXTERNAL_MAILBOX_CMD),
            request.as_bytes().unwrap(),
        )
        .unwrap();
    model.step_until_ready_for_runtime();
    assert_eq!(
        get_fwinfo_allow_attestation_disabled(&mut model).debug_policy,
        0
    );

    let request = external_fw_load_req(debug_image_offset, debug_image.len());
    model
        .mailbox_execute(
            u32::from(CommandId::EXTERNAL_MAILBOX_CMD),
            request.as_bytes().unwrap(),
        )
        .unwrap();
    model.step_until_ready_for_runtime();
    assert_eq!(
        get_fwinfo_allow_attestation_disabled(&mut model).debug_policy,
        FwInfoResp::DEBUG_FIRMWARE_ACTIVE
    );
}

#[cfg_attr(any(feature = "fpga_realtime", feature = "fpga_subsystem"), ignore)]
#[test]
fn test_rejected_debug_update_preserves_fw_info_policy() {
    if !rom_supports_vendor_debug_image_enforcement() {
        return;
    }

    let mut debug_image_options = ImageOptions::default();
    debug_image_options.vendor_config.debug_image = Some(true);
    let debug_image = caliptra_builder::build_and_sign_image(
        &FMC_WITH_UART,
        app_test_image(),
        debug_image_options,
    )
    .unwrap()
    .to_bytes()
    .unwrap();

    let mut model = run_rt_test(RuntimeTestArgs {
        test_fwid: Some(app_test_image()),
        test_sram: Some(&debug_image),
        subsystem_mode: true,
        debug_intent: false,
        ..Default::default()
    });
    assert_eq!(
        get_fwinfo_allow_attestation_disabled(&mut model).debug_policy,
        0
    );

    let request = external_fw_load_req(0, debug_image.len());
    assert_eq!(
        model.mailbox_execute(
            u32::from(CommandId::EXTERNAL_MAILBOX_CMD),
            request.as_bytes().unwrap(),
        ),
        Err(ModelError::MailboxCmdFailed(
            CaliptraError::IMAGE_VERIFIER_ERR_DEBUG_IMAGE_NOT_ALLOWED.into()
        ))
    );

    model.step_until_ready_for_runtime();
    assert_eq!(
        model.soc_ifc().cptra_fw_error_non_fatal().read(),
        u32::from(CaliptraError::IMAGE_VERIFIER_ERR_DEBUG_IMAGE_NOT_ALLOWED)
    );
    assert_eq!(
        get_fwinfo_allow_attestation_disabled(&mut model).debug_policy,
        0
    );
}

#[cfg_attr(any(feature = "fpga_realtime", feature = "fpga_subsystem"), ignore)]
#[test]
fn test_debug_update_disabled_by_strap_preserves_fw_info_policy() {
    if !rom_supports_vendor_debug_image_enforcement() {
        return;
    }

    let mut debug_image_options = ImageOptions::default();
    debug_image_options.vendor_config.debug_image = Some(true);
    let debug_image = caliptra_builder::build_and_sign_image(
        &FMC_WITH_UART,
        app_test_image(),
        debug_image_options,
    )
    .unwrap()
    .to_bytes()
    .unwrap();

    let mut model = run_rt_test(RuntimeTestArgs {
        test_fwid: Some(app_test_image()),
        test_sram: Some(&debug_image),
        subsystem_mode: true,
        debug_intent: true,
        initial_ss_strap_generic_3: Some(DISABLE_VENDOR_DEBUG_IMAGES),
        ..Default::default()
    });

    let request = external_fw_load_req(0, debug_image.len());
    assert_eq!(
        model.mailbox_execute(
            u32::from(CommandId::EXTERNAL_MAILBOX_CMD),
            request.as_bytes().unwrap(),
        ),
        Err(ModelError::MailboxCmdFailed(
            CaliptraError::IMAGE_VERIFIER_ERR_DEBUG_IMAGE_NOT_ALLOWED.into()
        ))
    );

    model.step_until_ready_for_runtime();
    assert_eq!(
        get_fwinfo_allow_attestation_disabled(&mut model).debug_policy,
        0
    );
}

#[test]
fn test_tags_persistence() {
    let image_options = ImageOptions::default();
    let runtime_test_args = RuntimeTestArgs {
        test_image_options: Some(image_options.clone()),
        ..Default::default()
    };
    let mut model = run_rt_test(runtime_test_args);

    model.step_until_ready_for_runtime();

    // Tag default context in order to change the context tags in persistent data
    let mut cmd = MailboxReq::TagTci(TagTciReq {
        hdr: MailboxReqHeader { chksum: 0 },
        handle: [0u8; 16],
        tag: 1,
    });
    cmd.populate_chksum().unwrap();
    let _ = model
        .mailbox_execute(u32::from(CommandId::DPE_TAG_TCI), cmd.as_bytes().unwrap())
        .unwrap()
        .expect("We expected a response");

    // trigger update reset
    update_fw(&mut model, mbox_test_image(), image_options.clone());

    const TAGS_INFO_SIZE: usize =
        size_of::<u32>() * MAX_HANDLES + size_of::<U8Bool>() * MAX_HANDLES;
    let tags_resp_1 = model.mailbox_execute(0x7000_0000, &[]).unwrap().unwrap();
    let tags_1: [u8; TAGS_INFO_SIZE] = tags_resp_1.as_bytes().try_into().unwrap();

    // trigger another update reset with same fw
    update_fw(&mut model, mbox_test_image(), image_options);

    let tags_resp_2 = model.mailbox_execute(0x7000_0000, &[]).unwrap().unwrap();
    let tags_2: [u8; TAGS_INFO_SIZE] = tags_resp_2.as_bytes().try_into().unwrap();

    // check that the tags are the same across update resets
    assert_eq!(tags_1, tags_2);
    // check that the tags are not default tags
    assert_ne!(tags_1, [0u8; TAGS_INFO_SIZE]);
}

#[test]
fn test_context_tags_validation() {
    let image_options = ImageOptions::default();
    let runtime_test_args = RuntimeTestArgs {
        test_fwid: Some(mbox_test_image()),
        test_image_options: Some(image_options.clone()),
        ..Default::default()
    };
    let mut model = run_rt_test(runtime_test_args);

    // make context_tags validation fail by "tagging" an inactive context
    let mut context_tags = [0u32; MAX_HANDLES];
    context_tags[20] = 1;

    let _ = model
        .mailbox_execute(0x8000_0000, context_tags.as_bytes())
        .unwrap()
        .unwrap();

    // trigger update reset
    let fw_id = if cfg!(all(feature = "fpga_realtime", feature = "fpga_subsystem")) {
        &MBOX_WITHOUT_UART
    } else {
        &MBOX_WITHOUT_UART_FPGA
    };
    update_fw(&mut model, fw_id, image_options);

    model.step_until(|m| {
        m.soc_ifc().cptra_fw_error_non_fatal().read()
            == u32::from(CaliptraError::RUNTIME_CONTEXT_TAGS_VALIDATION_FAILED)
    });
}

#[test]
fn test_context_has_tag_validation() {
    let image_options = ImageOptions::default();
    let args = RuntimeTestArgs {
        test_fwid: Some(mbox_test_image()),
        test_image_options: Some(image_options.clone()),
        ..Default::default()
    };
    let mut model = run_rt_test(args);

    // make context_has_tag validation fail by "tagging" an inactive context
    let mut context_has_tag = [U8Bool::new(false); MAX_HANDLES];
    context_has_tag[20] = U8Bool::new(true);

    let _ = model
        .mailbox_execute(0x9000_0000, context_has_tag.as_bytes())
        .unwrap()
        .unwrap();

    // trigger update reset
    update_fw(&mut model, &APP_WITH_UART, image_options);

    model.step_until(|m| {
        m.soc_ifc().cptra_fw_error_non_fatal().read()
            == u32::from(CaliptraError::RUNTIME_CONTEXT_HAS_TAG_VALIDATION_FAILED)
    });
}

#[test]
fn test_dpe_validation_deformed_structure() {
    let image_options = ImageOptions::default();
    let args = RuntimeTestArgs {
        test_fwid: Some(mbox_test_image()),
        test_image_options: Some(image_options.clone()),
        ..Default::default()
    };
    let mut model = run_rt_test(args);

    // read DPE after RT initialization
    let dpe_resp = model.mailbox_execute(0xA000_0000, &[]).unwrap().unwrap();
    let mut dpe = caliptra_dpe::State::try_read_from_bytes(dpe_resp.as_bytes()).unwrap();

    // corrupt DPE structure by creating multiple normal connected components
    dpe.contexts[0].children = 0.into();
    dpe.contexts[0].state = ContextState::Active;
    dpe.contexts[1].parent_idx = Context::ROOT_INDEX;
    let _ = model
        .mailbox_execute(0xB000_0000, dpe.as_bytes())
        .unwrap()
        .unwrap();

    // trigger update reset
    update_fw(&mut model, &APP_WITH_UART, image_options);
    model.step_until(|m| {
        m.soc_ifc().cptra_fw_error_non_fatal().read()
            == u32::from(CaliptraError::RUNTIME_DPE_VALIDATION_FAILED)
    });
    assert_eq!(
        model
            .soc_ifc()
            .cptra_fw_extended_error_info()
            .read()
            .as_bytes()[..size_of::<u32>()],
        DpeErrorCode::Validation(ValidationError::MultipleNormalConnectedComponents)
            .get_error_code()
            .to_le_bytes()
    );

    // check attestation disabled via FW_INFO
    let payload = MailboxReqHeader {
        chksum: caliptra_common::checksum::calc_checksum(u32::from(CommandId::FW_INFO), &[]),
    };
    let resp = model
        .mailbox_execute(u32::from(CommandId::FW_INFO), payload.as_bytes())
        .unwrap()
        .unwrap();
    let info = FwInfoResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(info.attestation_disabled, 1);
}

#[test]
fn test_dpe_validation_illegal_state() {
    let image_options = ImageOptions::default();
    let args = RuntimeTestArgs {
        test_fwid: Some(mbox_test_image()),
        test_image_options: Some(image_options.clone()),
        ..Default::default()
    };
    let mut model = run_rt_test(args);

    // read DPE after RT initialization
    let dpe_resp = model.mailbox_execute(0xA000_0000, &[]).unwrap().unwrap();
    let mut dpe = caliptra_dpe::State::try_read_from_bytes(dpe_resp.as_bytes()).unwrap();

    // corrupt DPE state by messing up parent-child links
    dpe.contexts[1].children = 0b1.into();
    let _ = model
        .mailbox_execute(0xB000_0000, dpe.as_bytes())
        .unwrap()
        .unwrap();

    // trigger update reset
    update_fw(&mut model, &APP_WITH_UART, image_options);
    model.step_until(|m| {
        m.soc_ifc().cptra_fw_error_non_fatal().read()
            == u32::from(CaliptraError::RUNTIME_DPE_VALIDATION_FAILED)
    });
    assert_eq!(
        model
            .soc_ifc()
            .cptra_fw_extended_error_info()
            .read()
            .as_bytes()[..size_of::<u32>()],
        DpeErrorCode::Validation(ValidationError::ParentChildLinksCorrupted)
            .get_error_code()
            .to_le_bytes()
    );

    // check attestation disabled via FW_INFO
    let payload = MailboxReqHeader {
        chksum: caliptra_common::checksum::calc_checksum(u32::from(CommandId::FW_INFO), &[]),
    };
    let resp = model
        .mailbox_execute(u32::from(CommandId::FW_INFO), payload.as_bytes())
        .unwrap()
        .unwrap();
    let info = FwInfoResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(info.attestation_disabled, 1);
}

fn create_over_limit_dpe_state(
    model: &mut DefaultHwModel,
    target_pauser: u32,
) -> caliptra_dpe::State {
    let response = model
        .mailbox_execute(OPCODE_READ_DPE_STATE, &[])
        .unwrap()
        .unwrap();
    let mut dpe = caliptra_dpe::State::try_read_from_bytes(&response).unwrap();
    let mut used_contexts = dpe
        .count_contexts(|context| {
            let context_is_used = context.state != ContextState::Inactive;
            let context_matches_pauser = context.locality == target_pauser;
            let context_is_caliptra_pl0 = target_pauser == TEST_PL0_PAUSER
                && context.locality == caliptra_runtime::CALIPTRA_LOCALITY;
            context_is_used && (context_matches_pauser || context_is_caliptra_pl0)
        })
        .unwrap();
    let limit = if target_pauser == TEST_PL0_PAUSER {
        PL0_DPE_ACTIVE_CONTEXT_DEFAULT_THRESHOLD
    } else {
        caliptra_runtime::PL1_DPE_ACTIVE_CONTEXT_DEFAULT_THRESHOLD
    };
    // Build a structurally valid DPE state with exactly one context over the
    // selected pool's limit. This isolates reset-time limit validation.
    for (index, context) in dpe.contexts.iter_mut().enumerate() {
        if context.state == ContextState::Active
            && context.locality == target_pauser
            && context.handle.is_default()
        {
            context.handle = ContextHandle([0xEE; ContextHandle::SIZE]);
        }
        if used_contexts > limit {
            break;
        }
        if context.state == ContextState::Inactive {
            context.state = ContextState::Active;
            context.context_type = ContextType::Simulation;
            context.locality = target_pauser;
            context.tci.locality = target_pauser;
            context.parent_idx = Context::ROOT_INDEX;
            let mut handle = [0xAA; ContextHandle::SIZE];
            handle[1] = index as u8;
            context.handle = ContextHandle(handle);
            used_contexts += 1;
        }
    }
    assert_eq!(used_contexts, limit + 1);
    DpeValidator { dpe: &mut dpe }.validate_dpe().unwrap();

    dpe
}

fn inject_dpe_state(model: &mut DefaultHwModel, target_pauser: u32, dpe: &caliptra_dpe::State) {
    // Use the opposite caller to show that reset validation checks both pools,
    // rather than only the pool associated with the last mailbox request.
    model.set_axi_user(if target_pauser == TEST_PL0_PAUSER {
        TEST_PL1_PAUSER
    } else {
        TEST_PL0_PAUSER
    });
    model
        .mailbox_execute(OPCODE_WRITE_DPE_STATE, dpe.as_bytes())
        .unwrap()
        .unwrap();
    for _ in 0..MAILBOX_SETTLING_CYCLES {
        model.step();
    }
}

fn reset_runtime_for_context_limit_test(
    model: &mut DefaultHwModel,
    warm_reset: bool,
    image_options: ImageOptions,
) {
    if warm_reset {
        model.warm_reset_flow().unwrap();
    } else {
        update_fw(model, app_test_image(), image_options);
    }
}

fn assert_context_limit_exceeded(model: &mut DefaultHwModel, target_pauser: u32, warm_reset: bool) {
    let expected_error = if target_pauser == TEST_PL0_PAUSER {
        CaliptraError::RUNTIME_PL0_USED_DPE_CONTEXT_THRESHOLD_EXCEEDED
    } else {
        CaliptraError::RUNTIME_PL1_USED_DPE_CONTEXT_THRESHOLD_EXCEEDED
    };
    model.step_until_or_timeout(
        "DPE context limit rejection",
        DPE_CONTEXT_LIMIT_TIMEOUT_CYCLES,
        |model| model.soc_ifc().cptra_fw_error_non_fatal().read() == u32::from(expected_error),
    );
    if warm_reset {
        let disabled = model
            .mailbox_execute(OPCODE_READ_ATTESTATION_DISABLED, &[])
            .unwrap()
            .unwrap();
        assert_eq!(disabled, 1u32.to_le_bytes());
    } else {
        assert_eq!(
            get_fwinfo_allow_attestation_disabled(model).attestation_disabled,
            1
        );
    }
    assert_eq!(model.soc_ifc().cptra_fw_error_fatal().read(), 0);
}

fn check_dpe_context_limit_exceeded(warm_reset: bool) {
    for target_pauser in [TEST_PL0_PAUSER, TEST_PL1_PAUSER] {
        let image_options = ImageOptions {
            fw_svn: 9,
            ..Default::default()
        };
        let mut model = run_rt_test(RuntimeTestArgs {
            test_fwid: Some(mbox_test_image()),
            test_image_options: Some(image_options.clone()),
            ..RuntimeTestArgs::test_productions_args()
        });
        let disabled = model
            .mailbox_execute(OPCODE_READ_ATTESTATION_DISABLED, &[])
            .unwrap()
            .unwrap();
        assert_eq!(disabled, 0u32.to_le_bytes());

        let dpe = create_over_limit_dpe_state(&mut model, target_pauser);
        inject_dpe_state(&mut model, target_pauser, &dpe);
        reset_runtime_for_context_limit_test(&mut model, warm_reset, image_options);
        assert_context_limit_exceeded(&mut model, target_pauser, warm_reset);
    }
}

#[test]
fn test_dpe_validation_used_context_threshold_exceeded() {
    check_dpe_context_limit_exceeded(false);
}

#[test]
fn test_dpe_validation_used_context_threshold_exceeded_warm_reset() {
    check_dpe_context_limit_exceeded(true);
}

#[test]
fn test_pcr_reset_counter_persistence() {
    let image_options = ImageOptions::default();
    let runtime_args = RuntimeTestArgs {
        test_image_options: Some(image_options.clone()),
        ..Default::default()
    };
    let mut model = run_rt_test(runtime_args);

    model.step_until_ready_for_runtime();

    // Increment counter for PCR0 in order to change the pcr reset counter in persistent data
    let mut cmd = MailboxReq::IncrementPcrResetCounter(IncrementPcrResetCounterReq {
        hdr: MailboxReqHeader { chksum: 0 },
        index: 0,
    });
    cmd.populate_chksum().unwrap();
    let _ = model
        .mailbox_execute(
            u32::from(CommandId::INCREMENT_PCR_RESET_COUNTER),
            cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We expected a response");

    // trigger update reset
    update_fw(&mut model, mbox_test_image(), image_options.clone());

    let pcr_reset_counter_resp_1 = model.mailbox_execute(0xC000_0000, &[]).unwrap().unwrap();
    let pcr_reset_counter_1: [u8; size_of::<PcrResetCounter>()] =
        pcr_reset_counter_resp_1.as_bytes().try_into().unwrap();

    // trigger another update reset with same fw
    update_fw(&mut model, mbox_test_image(), image_options);

    let pcr_reset_counter_resp_2 = model.mailbox_execute(0xC000_0000, &[]).unwrap().unwrap();
    let pcr_reset_counter_2: [u8; size_of::<PcrResetCounter>()] =
        pcr_reset_counter_resp_2.as_bytes().try_into().unwrap();

    // check that the pcr reset counters are the same across update resets
    assert_eq!(pcr_reset_counter_1, pcr_reset_counter_2);
    // check that the pcr reset counters are not default
    assert_ne!(pcr_reset_counter_1, [0u8; size_of::<PcrResetCounter>()]);
}

fn get_image_opts(svn: u32) -> ImageOptions {
    ImageOptions {
        fw_svn: svn,
        ..Default::default()
    }
}

fn cold_update_to_svn(model: DefaultHwModel, svn: u32) -> DefaultHwModel {
    drop(model);
    run_rt_test(RuntimeTestArgs {
        test_fwid: Some(mbox_test_image()),
        test_image_options: Some(get_image_opts(svn)),
        ..Default::default()
    })
}

fn runtime_update_to_svn(model: &mut DefaultHwModel, svn: u32) {
    update_fw(model, mbox_test_image(), get_image_opts(svn));
}

fn get_ladder_digest(model: &mut DefaultHwModel, target_svn: u32) -> Vec<u8> {
    let digest = model
        .mailbox_execute(0x1000_1000, target_svn.as_bytes())
        .unwrap()
        .unwrap();

    assert!(!digest.is_empty());
    digest
}

fn assert_target_svn_too_large(model: &mut DefaultHwModel, target_svn: u32) {
    assert_eq!(
        model.mailbox_execute(0x1000_1000, target_svn.as_bytes()),
        Err(ModelError::MailboxCmdFailed(u32::from(
            CaliptraError::RUNTIME_KEY_LADDER_TARGET_SVN_TOO_LARGE,
        )))
    );
}

const MAX_SVN: u32 = 128;

#[test]
#[cfg_attr(any(feature = "fpga_realtime", feature = "fpga_subsystem"), ignore)]
fn test_key_ladder_write_protected_without_boot_monitor() {
    if get_ci_rom_version() != CiRomVersion::Latest {
        println!("Skipping firmware ladder write-lock test for frozen ROM");
        return;
    }

    let mut model = run_rt_test(RuntimeTestArgs {
        test_fwid: Some(mbox_test_image()),
        test_image_options: Some(get_image_opts(MAX_SVN)),
        security_state: Some(
            *SecurityState::default()
                .set_debug_locked(false)
                .set_device_lifecycle(DeviceLifecycle::Production),
        ),
        subsystem_mode: false,
        ..Default::default()
    });

    let assert_overwrite_blocked = |model: &mut DefaultHwModel| {
        let result = model.mailbox_execute(0x1000_1001, &[]);
        assert!(
            matches!(
                result,
                Err(ModelError::MailboxCmdFailed(code))
                    if code == u32::from(CaliptraError::DRIVER_HMAC_WRITE_TAG_KV_WRITE)
                        || code == u32::from(CaliptraError::DRIVER_HMAC_WRITE_TAG_KV_UNKNOWN)
            ),
            "Expected a rejected key-vault write, got {result:?}"
        );
    };

    let ladder = get_ladder_digest(&mut model, MAX_SVN);
    let older_ladder = get_ladder_digest(&mut model, MAX_SVN - 1);
    assert_ne!(ladder, older_ladder);
    assert_overwrite_blocked(&mut model);
    assert_eq!(get_ladder_digest(&mut model, MAX_SVN), ladder);

    model.warm_reset_flow().unwrap();
    model.step_until_ready_for_runtime();
    assert_overwrite_blocked(&mut model);
    assert_eq!(get_ladder_digest(&mut model, MAX_SVN), ladder);

    runtime_update_to_svn(&mut model, MAX_SVN);
    assert_overwrite_blocked(&mut model);
    assert_eq!(get_ladder_digest(&mut model, MAX_SVN), ladder);

    runtime_update_to_svn(&mut model, MAX_SVN - 1);
    assert_overwrite_blocked(&mut model);
    assert_eq!(get_ladder_digest(&mut model, MAX_SVN - 1), older_ladder);
    assert_target_svn_too_large(&mut model, MAX_SVN);
}

#[test]
#[cfg(feature = "slow_tests")]
fn test_key_ladder_cold_boot() {
    let mut model = run_rt_test(RuntimeTestArgs {
        test_fwid: Some(mbox_test_image()),
        test_image_options: Some(get_image_opts(0)),
        ..Default::default()
    });

    let ladder_0 = get_ladder_digest(&mut model, 0);

    model = cold_update_to_svn(model, 1);

    // FW should now have a different key ladder.
    let ladder_1 = get_ladder_digest(&mut model, 1);

    // Ask FW to extend the ladder once before returning a digest.
    let ladder_0_from_1 = get_ladder_digest(&mut model, 0);

    assert_ne!(ladder_0_from_1, ladder_1);
    assert_eq!(ladder_0_from_1, ladder_0);

    // Update to the max SVN supported by ROM.
    model = cold_update_to_svn(model, MAX_SVN);

    let ladder_max = get_ladder_digest(&mut model, MAX_SVN);

    // Ask FW for a secret available to SVN 1.
    let ladder_1_from_max = get_ladder_digest(&mut model, 1);

    assert_ne!(ladder_1_from_max, ladder_max);
    assert_eq!(ladder_1_from_max, ladder_1);
}

#[test]
#[cfg(feature = "slow_tests")]
fn test_key_ladder_runtime_update() {
    let mut model = run_rt_test(RuntimeTestArgs {
        test_fwid: Some(mbox_test_image()),
        test_image_options: Some(get_image_opts(5)),
        ..Default::default()
    });

    // Start at SVN 5. (Min-SVN = 5)
    let ladder_5 = get_ladder_digest(&mut model, 5);

    // Update to SVN 6. (Min-SVN = 5)
    runtime_update_to_svn(&mut model, 6);
    let ladder_6 = get_ladder_digest(&mut model, 5);
    assert_eq!(ladder_5, ladder_6);

    // Try to get a secret for SVN 6 while the min-SVN is still 5.
    assert_target_svn_too_large(&mut model, 6);

    // Downgrade to SVN 4. (Min-SVN = 4)
    runtime_update_to_svn(&mut model, 4);
    let ladder_4 = get_ladder_digest(&mut model, 4);
    assert_ne!(ladder_4, ladder_5);

    assert_target_svn_too_large(&mut model, 5);

    // Upgrade to SVN 5. (Min-SVN = 4)
    runtime_update_to_svn(&mut model, 5);
    let ladder_5_after_4 = get_ladder_digest(&mut model, 4);
    assert_eq!(ladder_5_after_4, ladder_4);

    assert_target_svn_too_large(&mut model, 5);

    // Upgrade to SVN 6. (Min-SVN = 4)
    runtime_update_to_svn(&mut model, 6);
    let ladder_6_after_4 = get_ladder_digest(&mut model, 4);
    assert_eq!(ladder_6_after_4, ladder_4);

    assert_target_svn_too_large(&mut model, 5);
    assert_target_svn_too_large(&mut model, 6);

    // Cold-boot to SVN 6 (Min-SVN = 6)
    model = cold_update_to_svn(model, 6);
    let ladder_6_after_boot = get_ladder_digest(&mut model, 6);
    assert_ne!(ladder_6_after_boot, ladder_6_after_4);

    let ladder_5_from_6 = get_ladder_digest(&mut model, 5);
    let ladder_4_from_6 = get_ladder_digest(&mut model, 4);
    assert_eq!(ladder_5_from_6, ladder_5);
    assert_eq!(ladder_4_from_6, ladder_4);

    // Can still get its own secret after deriving older ones.
    let ladder_6_from_self = get_ladder_digest(&mut model, 6);
    assert_eq!(ladder_6_from_self, ladder_6_after_boot);

    assert_target_svn_too_large(&mut model, 7);

    // Downgrade to SVN 5 (Min-SVN = 5)
    runtime_update_to_svn(&mut model, 5);
    let ladder_5_after_boot = get_ladder_digest(&mut model, 5);
    assert_eq!(ladder_5_after_boot, ladder_5);

    let ladder_4_from_5 = get_ladder_digest(&mut model, 4);
    assert_eq!(ladder_4_from_5, ladder_4);

    assert_target_svn_too_large(&mut model, 6);
}

#[test]
fn test_key_ladder_max_svn() {
    let mut model = run_rt_test(RuntimeTestArgs {
        test_fwid: Some(mbox_test_image()),
        ..Default::default()
    });

    let resp = model.mailbox_execute(0xF000_0000, &[]).unwrap().unwrap();

    let max = u16::from_le_bytes(resp.try_into().unwrap());
    assert_eq!(max as u32, MAX_SVN);
}

fn make_model_with_security_state(
    fmc: &'static FwId<'static>,
    app: &'static FwId<'static>,
    debug_locked: bool,
    lifecycle: DeviceLifecycle,
) -> DefaultHwModel {
    run_rt_test(RuntimeTestArgs {
        test_fwid: Some(app),
        test_fmc_fwid: Some(fmc),
        init_params: Some(InitParams {
            rom: &crate::common::rom_for_fw_integration_tests().unwrap(),
            security_state: *SecurityState::default()
                .set_debug_locked(debug_locked)
                .set_device_lifecycle(lifecycle),
            ..Default::default()
        }),
        ..Default::default()
    })
}

#[test]
// With FPGA subsystem setting the device lifecycle automatically sets a value of debug_unlock
#[cfg_attr(feature = "fpga_subsystem", ignore)]
fn test_key_ladder_changes_with_lifecycle() {
    // Test with several combinations of security state.

    let ladder_a = {
        let mut model = make_model_with_security_state(
            &FMC_WITH_UART,
            mbox_test_image(),
            false,
            DeviceLifecycle::Production,
        );
        get_ladder_digest(&mut model, 0)
    };

    let ladder_b = {
        let mut model = make_model_with_security_state(
            &FMC_WITH_UART,
            mbox_test_image(),
            false,
            DeviceLifecycle::Manufacturing,
        );
        get_ladder_digest(&mut model, 0)
    };

    let ladder_c = {
        let mut model = make_model_with_security_state(
            &FMC_WITH_UART,
            mbox_test_image(),
            true,
            DeviceLifecycle::Production,
        );
        get_ladder_digest(&mut model, 0)
    };

    let ladder_d = {
        let mut model = make_model_with_security_state(
            &FMC_WITH_UART,
            mbox_test_image(),
            true,
            DeviceLifecycle::Manufacturing,
        );
        get_ladder_digest(&mut model, 0)
    };

    assert_ne!(ladder_a, ladder_b);
    assert_ne!(ladder_a, ladder_c);
    assert_ne!(ladder_a, ladder_d);

    assert_ne!(ladder_b, ladder_c);
    assert_ne!(ladder_b, ladder_d);

    assert_ne!(ladder_c, ladder_d);
}

#[test]
fn test_key_ladder_stable_across_fw_updates() {
    // Update both FMC and app FW, and ensure the key ladder is still identical.

    let (fmc_a, app_a) = (&FMC_WITH_UART, mbox_test_image());
    let (fmc_b, app_b) = (
        &FMC_FAKE_WITH_UART,
        if cfg!(feature = "fpga_subsystem") {
            &MBOX_WITHOUT_UART_FPGA
        } else {
            &MBOX_WITHOUT_UART
        },
    );

    let ladder_a = {
        let mut model =
            make_model_with_security_state(fmc_a, app_a, true, DeviceLifecycle::Production);
        get_ladder_digest(&mut model, 0)
    };

    let ladder_b = {
        let mut model =
            make_model_with_security_state(fmc_b, app_b, true, DeviceLifecycle::Production);
        get_ladder_digest(&mut model, 0)
    };

    assert_eq!(ladder_a, ladder_b);
}

#[cfg_attr(feature = "fpga_subsystem", ignore)]
#[test]
fn test_cciv_updated_in_dpe() {
    // Helper function to calculate updated journey measurement
    fn update_journey_measurement(prev_journey: [u8; 48], current: [u8; 48]) -> [u8; 48] {
        use sha2::{Digest, Sha384};

        let mut hasher = Sha384::new();

        hasher.update(prev_journey);
        hasher.update(current);

        hasher.finalize().into()
    }

    // Use both a standard FW and the mailbox responder FW
    let image_opts = ImageOptions {
        pqc_key_type: FwVerificationPqcKeyType::MLDSA,
        ..Default::default()
    };
    // Use a distinct pl0_pauser so the standard bundle produces a different CCIV than the
    // mbox bundle
    let mut image_opts_standard = image_opts.clone();
    image_opts_standard.vendor_config.pl0_pauser = Some(0x2);
    let image_bundle_standard = caliptra_builder::build_and_sign_image(
        &FMC_WITH_UART,
        app_test_image(),
        image_opts_standard,
    )
    .unwrap();

    // Start model with mailbox responder FW first
    let args = RuntimeTestArgs {
        test_fwid: Some(mbox_test_image()),
        key_type: Some(image_opts.pqc_key_type),
        ..Default::default()
    };
    let (mut model, image_bundle_mbox) = run_rt_test_return_fw(args);

    // Generate the expected CCIV values for each of the two FWs
    let cciv_hash_mbox_bundle_exp: [u8; 48] =
        calculate_cptra_config_init_vals_hash(&mut model, &image_bundle_mbox);
    let cciv_hash_standard_bundle_exp: [u8; 48] =
        calculate_cptra_config_init_vals_hash(&mut model, &image_bundle_standard);
    assert_ne!(cciv_hash_mbox_bundle_exp, cciv_hash_standard_bundle_exp);

    // Calculate initial journey measurement
    let zero_hash = [0u8; 48];
    let cciv_journey_exp: [u8; 48] =
        update_journey_measurement(zero_hash, cciv_hash_mbox_bundle_exp);

    // Get actual values from FW
    let cciv_current_resp = model.mailbox_execute(0x6000_0002, &[]).unwrap().unwrap();
    let cciv_current: [u8; 48] = cciv_current_resp.as_bytes().try_into().unwrap();

    let cciv_journey_resp = model.mailbox_execute(0x6000_0003, &[]).unwrap().unwrap();
    let cciv_journey: [u8; 48] = cciv_journey_resp.as_bytes().try_into().unwrap();

    // Compare actual vs expected
    assert_eq!(cciv_hash_mbox_bundle_exp, cciv_current);
    assert_eq!(cciv_journey_exp, cciv_journey);

    // Trigger update to the same FW
    model
        .mailbox_execute(
            u32::from(CommandId::FIRMWARE_LOAD),
            &image_bundle_mbox.to_bytes().unwrap(),
        )
        .unwrap();
    model.step_until_ready_for_runtime();

    // Get actual values from FW
    let cciv_current_resp = model.mailbox_execute(0x6000_0002, &[]).unwrap().unwrap();
    let cciv_current: [u8; 48] = cciv_current_resp.as_bytes().try_into().unwrap();

    let cciv_journey_resp = model.mailbox_execute(0x6000_0003, &[]).unwrap().unwrap();
    let cciv_journey: [u8; 48] = cciv_journey_resp.as_bytes().try_into().unwrap();

    // Compare actual vs expected
    // Journey should not have been updated since current did not change
    assert_eq!(cciv_hash_mbox_bundle_exp, cciv_current);
    assert_eq!(cciv_journey_exp, cciv_journey);

    // Trigger update reset to standard FW
    model
        .mailbox_execute(
            u32::from(CommandId::FIRMWARE_LOAD),
            &image_bundle_standard.to_bytes().unwrap(),
        )
        .unwrap();
    model.step_until_ready_for_runtime();

    // Update CCIV journey measurement
    let cciv_journey_exp: [u8; 48] =
        update_journey_measurement(cciv_journey_exp, cciv_hash_standard_bundle_exp);

    // Trigger update reset back to mailbox responder FW
    model
        .mailbox_execute(
            u32::from(CommandId::FIRMWARE_LOAD),
            &image_bundle_mbox.to_bytes().unwrap(),
        )
        .unwrap();
    model.step_until_ready_for_runtime();

    // Update expected CCIV journey measurement
    let cciv_journey_exp: [u8; 48] =
        update_journey_measurement(cciv_journey_exp, cciv_hash_mbox_bundle_exp);

    // Get actual values from FW
    let cciv_current_resp = model.mailbox_execute(0x6000_0002, &[]).unwrap().unwrap();
    let cciv_current: [u8; 48] = cciv_current_resp.as_bytes().try_into().unwrap();

    let cciv_journey_resp = model.mailbox_execute(0x6000_0003, &[]).unwrap().unwrap();
    let cciv_journey: [u8; 48] = cciv_journey_resp.as_bytes().try_into().unwrap();

    // Compare actual vs expected
    assert_eq!(cciv_hash_mbox_bundle_exp, cciv_current);
    assert_eq!(cciv_journey_exp, cciv_journey);
}

#[cfg_attr(any(feature = "fpga_realtime", feature = "fpga_subsystem"), ignore)]
#[test]
fn test_dpe_index_cache_initialized_after_hitless_update() {
    let image_opts = ImageOptions {
        pqc_key_type: FwVerificationPqcKeyType::LMS,
        ..Default::default()
    };
    let image_bundle_standard = caliptra_builder::build_and_sign_image(
        &FMC_WITH_UART,
        app_test_image(),
        image_opts.clone(),
    )
    .unwrap();

    // Boot with the mailbox responder so the test can inspect persistent DPE state.
    // Clearing the new cache fields simulates a fw-2.0.2 cold boot whose DCCM
    // did not initialize the cache appended by fw-2.0.3.
    let args = RuntimeTestArgs {
        subsystem_mode: true,
        test_fwid: Some(mbox_test_image_without_uart()),
        test_image_options: Some(image_opts.clone()),
        key_type: Some(image_opts.pqc_key_type),
        ..Default::default()
    };
    let (mut model, image_bundle_mbox) = run_rt_test_return_fw(args);

    let cciv_hash_mbox_bundle_exp: [u8; 48] =
        calculate_cptra_config_init_vals_hash(&mut model, &image_bundle_mbox);
    let cciv_hash_standard_bundle_exp: [u8; 48] =
        calculate_cptra_config_init_vals_hash(&mut model, &image_bundle_standard);

    let initial_cciv_current =
        read_48_byte_test_response(&mut model, OPCODE_READ_CACHED_DPE_CCIV_CONTEXT_MEASUREMENT);
    let initial_cciv_journey =
        read_48_byte_test_response(&mut model, OPCODE_READ_CACHED_DPE_CCIV_CONTEXT_CUMULATIVE);
    let initial_mcu_rt_current = read_48_byte_test_response(
        &mut model,
        OPCODE_READ_CACHED_DPE_MCU_RT_CONTEXT_MEASUREMENT,
    );
    let initial_mcu_rt_journey =
        read_48_byte_test_response(&mut model, OPCODE_READ_CACHED_DPE_MCU_RT_CONTEXT_CUMULATIVE);

    model
        .mailbox_execute(OPCODE_INVALIDATE_DPE_INDEX_CACHE, &[])
        .unwrap()
        .expect("We should have received a response");
    let invalid_cache = read_dpe_index_cache(&mut model);
    assert_eq!(invalid_cache[0], 0);
    assert_eq!(invalid_cache[1], 0xff);
    assert_eq!(invalid_cache[2], 0xff);

    // Hitlessly update from the simulated fw-2.0.2 DPE state to the new runtime.
    // Update reset should initialize the cache once, then use it to update CCIV.
    model
        .mailbox_execute(
            u32::from(CommandId::FIRMWARE_LOAD),
            &image_bundle_standard.to_bytes().unwrap(),
        )
        .unwrap();
    model.step_until_ready_for_runtime();

    // Perform a second hitless update back to the mailbox responder. This proves
    // the cache initialized during the first update persisted and remains usable.
    model
        .mailbox_execute(
            u32::from(CommandId::FIRMWARE_LOAD),
            &image_bundle_mbox.to_bytes().unwrap(),
        )
        .unwrap();
    model.step_until_ready_for_runtime();

    let initialized_cache = read_dpe_index_cache(&mut model);
    assert_ne!(initialized_cache[0], 0);
    assert_ne!(initialized_cache[1], 0xff);
    assert_ne!(initialized_cache[2], 0xff);

    let exp_cciv_journey_after_standard = extend_caliptra_managed_journey_measurement(
        initial_cciv_journey,
        initial_cciv_current,
        cciv_hash_standard_bundle_exp,
    );
    let exp_cciv_journey_after_mbox = extend_caliptra_managed_journey_measurement(
        exp_cciv_journey_after_standard,
        cciv_hash_standard_bundle_exp,
        cciv_hash_mbox_bundle_exp,
    );
    let cciv_current =
        read_48_byte_test_response(&mut model, OPCODE_READ_CACHED_DPE_CCIV_CONTEXT_MEASUREMENT);
    let cciv_journey =
        read_48_byte_test_response(&mut model, OPCODE_READ_CACHED_DPE_CCIV_CONTEXT_CUMULATIVE);
    assert_eq!(cciv_current, cciv_hash_mbox_bundle_exp);
    assert_eq!(cciv_journey, exp_cciv_journey_after_mbox);

    let mcu_rt_current = read_48_byte_test_response(
        &mut model,
        OPCODE_READ_CACHED_DPE_MCU_RT_CONTEXT_MEASUREMENT,
    );
    let mcu_rt_journey =
        read_48_byte_test_response(&mut model, OPCODE_READ_CACHED_DPE_MCU_RT_CONTEXT_CUMULATIVE);
    assert_eq!(mcu_rt_current, initial_mcu_rt_current);
    assert_eq!(mcu_rt_journey, initial_mcu_rt_journey);
}
