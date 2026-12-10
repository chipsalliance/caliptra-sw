// Licensed under the Apache-2.0 license
#![allow(unused_imports)]
#![allow(dead_code)]
#![allow(unexpected_cfgs)]

use crate::common;
use caliptra_api::SocManager;

use caliptra_auth_man_gen::default_test_manifest::{default_test_soc_manifest, DEFAULT_MCU_FW};
use caliptra_builder::firmware::{
    APP_WITH_UART_FIPS_TEST_HOOKS, APP_WITH_UART_FIPS_TEST_HOOKS_FPGA, FMC_WITH_UART,
    ROM_WITH_FIPS_TEST_HOOKS, ROM_WITH_FIPS_TEST_HOOKS_FPGA, ROM_WITH_UART,
};
use caliptra_builder::{FwId, ImageOptions};
use caliptra_common::mailbox_api::*;
use caliptra_drivers::CaliptraError;
use caliptra_drivers::FipsTestHook;
use caliptra_hw_model::{BootParams, HwModel, InitParams, ModelError, TrngMode};
use caliptra_image_crypto::OsslCrypto as Crypto;
use caliptra_image_types::FwVerificationPqcKeyType;
use common::*;
use zerocopy::{FromBytes, IntoBytes};

fn rom_with_fips_test() -> &'static FwId<'static> {
    if cfg!(feature = "fpga_subsystem") {
        &ROM_WITH_FIPS_TEST_HOOKS_FPGA
    } else {
        &ROM_WITH_FIPS_TEST_HOOKS
    }
}

// Helper function to upload firmware with subsystem mode support
fn try_upload_firmware<T: HwModel>(
    hw: &mut T,
    fw_image: &[u8],
    pqc_key_type: FwVerificationPqcKeyType,
) -> Result<(), ModelError> {
    if hw.subsystem_mode() {
        let soc_manifest =
            default_test_soc_manifest(&DEFAULT_MCU_FW, pqc_key_type, 1, Crypto::default());
        hw.upload_firmware_rri(
            fw_image,
            Some(soc_manifest.as_bytes()),
            Some(&DEFAULT_MCU_FW),
        )
    } else {
        hw.upload_firmware(fw_image)
    }
}

#[test]
//TODO: https://github.com/chipsalliance/caliptra-sw/issues/2070
#[cfg(all(
    not(feature = "test_env_immutable_rom"),
    not(any(feature = "fpga_realtime", feature = "fpga_subsystem")),
))]
pub fn kat_halt_check_no_output() {
    let rom = caliptra_builder::build_firmware_rom(rom_with_fips_test()).unwrap();

    let mut hw = fips_test_init_to_boot_start(
        Some(InitParams {
            rom: &rom,
            ..Default::default()
        }),
        Some(BootParams {
            initial_dbg_manuf_service_reg: (FipsTestHook::HALT_SELF_TESTS as u32)
                << HOOK_CODE_OFFSET,
            ..Default::default()
        }),
    );

    // Wait for ACK that ROM reached halt point
    hook_wait_for_complete(&mut hw);

    // Check output is inhibited
    verify_output_inhibited(&mut hw);
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn fw_load_halt_check_no_output() {
    let rom = caliptra_builder::build_firmware_rom(rom_with_fips_test()).unwrap();

    let mut hw = fips_test_init_to_rom(
        Some(InitParams {
            rom: &rom,
            ..Default::default()
        }),
        Some(BootParams {
            initial_dbg_manuf_service_reg: (FipsTestHook::HALT_FW_LOAD as u32) << HOOK_CODE_OFFSET,
            ..Default::default()
        }),
    );

    // Start the FW load (don't wait for a result)
    let fw_image = fips_fw_image();
    if hw.subsystem_mode() {
        hw.start_mailbox_execute(u32::from(CommandId::RI_DOWNLOAD_FIRMWARE), &[])
            .unwrap();
    } else {
        hw.start_mailbox_execute(u32::from(CommandId::FIRMWARE_LOAD), &fw_image)
            .unwrap();
    }

    // Wait for ACK that ROM reached halt point
    hook_wait_for_complete(&mut hw);

    // Check output is inhibited
    verify_mbox_output_inhibited(&mut hw);
    // NOTE: SHA engine is not locked during FW load
}

fn self_test_failure_flow_rom(hook_code: u8, exp_error_code: u32) {
    self_test_failure_flow_rom_inner(hook_code, exp_error_code, None);
}

// CSRNG hooks only fire on the internal CTR_DRBG path; on the default emulated
// model the trng_mode resolves to External absent the `itrng` feature, in
// which case 'Csrng::generate12' is never called and the KAT silently no-ops.
// Force Internal TRNG mode so the hook can drive the failure path.
fn self_test_failure_flow_rom_internal_trng(hook_code: u8, exp_error_code: u32) {
    self_test_failure_flow_rom_inner(hook_code, exp_error_code, Some(TrngMode::Internal));
}

fn self_test_failure_flow_rom_inner(
    hook_code: u8,
    exp_error_code: u32,
    trng_mode: Option<TrngMode>,
) {
    let rom = caliptra_builder::build_firmware_rom(rom_with_fips_test()).unwrap();

    let mut hw = fips_test_init_to_boot_start(
        Some(InitParams {
            rom: &rom,
            trng_mode,
            ..Default::default()
        }),
        Some(BootParams {
            initial_dbg_manuf_service_reg: (hook_code as u32) << HOOK_CODE_OFFSET,
            ..Default::default()
        }),
    );

    // Wait for fatal error
    hw.step_until(|m| m.soc_ifc().cptra_fw_error_fatal().read() != 0);
    // Wait for the remaining operations and cleanup from a fatal error to complete
    // (This is mainly for the SW emulator which only runs when we step)
    for _ in 0..1000 {
        hw.step();
    }

    // Verify fatal code is correct
    assert_eq!(hw.soc_ifc().cptra_fw_error_fatal().read(), exp_error_code);

    // Verify we cannot use the algorithm
    // We can't directly call this algorithm, so check that Caliptra will not process messages
    //     Using the Load FW message since that is what uses most of the crypto anyway
    // Check that the SHA engine is not usable
    let fw_image = fips_fw_image();
    match hw.upload_firmware_to_mbox(&fw_image) {
        Ok(_) => panic!("FW Load should fail at this point"),
        Err(act_error) => {
            if act_error != ModelError::MailboxCmdFailed(exp_error_code) {
                panic!("FW Load received unexpected error {}", act_error)
            }
        }
    }

    // Attempt to clear the error in an undocumented way
    // Clear the error reg and attempt output again
    // Now that we have cleared the error, we expect an error code of 0 because
    // The fatal error loop that marks all mbox messages as failed does not update the error code
    hw.soc_ifc().cptra_fw_error_fatal().write(|_| 0);
    hw.soc_ifc().cptra_fw_error_non_fatal().write(|_| 0);
    match hw.upload_firmware_to_mbox(&fw_image) {
        Ok(_) => panic!("FW Load should fail at this point"),
        Err(ModelError::MailboxCmdFailed(0x0)) => (),
        Err(e) => panic!("FW Load received unexpected error {}", e),
    }

    // Restart Caliptra
    if cfg!(any(
        feature = "verilator",
        feature = "fpga_realtime",
        feature = "fpga_subsystem"
    )) {
        hw.cold_reset();
    } else {
        hw = fips_test_init_model(Some(InitParams {
            rom: &rom,
            trng_mode,
            ..Default::default()
        }))
    }
    hw.boot(BootParams::default()).unwrap();
    hw.step_until(|m| {
        m.soc_ifc()
            .cptra_flow_status()
            .read()
            .ready_for_mb_processing()
    });

    // Verify we reach load FW, we don't care about success here
    //    hw.upload_firmware_to_mbox(&fw_image).unwrap();
    match hw.upload_firmware_to_mbox(&fw_image) {
        Ok(_) => {
            if hw.subsystem_mode() {
                panic!("FW Load should fail at this point")
            }
        }
        Err(error) => {
            if !hw.subsystem_mode() {
                panic!("FW Load should succeeds at this point")
            }
            if error
                != ModelError::MailboxCmdFailed(
                    CaliptraError::FW_PROC_MAILBOX_INVALID_COMMAND.into(),
                )
            {
                panic!("Unexpected error!")
            }
        }
    }
}

fn self_test_failure_flow_rt(hook_code: u8, exp_error_code: u32) {
    self_test_failure_flow_rt_inner(hook_code, exp_error_code, None);
}

// See note on 'self_test_failure_flow_rom_internal_trng' -- the runtime KAT
// path also requires Internal TRNG mode for the CSRNG hooks to be reachable.
fn self_test_failure_flow_rt_internal_trng(hook_code: u8, exp_error_code: u32) {
    self_test_failure_flow_rt_inner(hook_code, exp_error_code, Some(TrngMode::Internal));
}

fn self_test_failure_flow_rt_inner(
    hook_code: u8,
    exp_error_code: u32,
    trng_mode: Option<TrngMode>,
) {
    // Build FW with test hooks and init to runtime
    let fw_image = caliptra_builder::build_and_sign_image(
        &FMC_WITH_UART,
        &if cfg!(feature = "fpga_subsystem") {
            APP_WITH_UART_FIPS_TEST_HOOKS_FPGA
        } else {
            APP_WITH_UART_FIPS_TEST_HOOKS
        },
        ImageOptions::default(),
    )
    .unwrap()
    .to_bytes()
    .unwrap();

    let soc_manifest = default_test_soc_manifest(
        &DEFAULT_MCU_FW,
        FwVerificationPqcKeyType::MLDSA,
        1,
        Crypto::default(),
    );

    let init_params = trng_mode.map(|tm| InitParams {
        trng_mode: Some(tm),
        ..Default::default()
    });

    let mut hw = fips_test_init_to_rt(
        init_params,
        Some(BootParams {
            fw_image: Some(&fw_image),
            soc_manifest: Some(soc_manifest.as_bytes()),
            mcu_fw_image: Some(&DEFAULT_MCU_FW),
            ..Default::default()
        }),
    );

    // Wait for RT to be ready for commands before setting hook
    hw.step_until(|m| m.soc_ifc().cptra_flow_status().read().ready_for_runtime());

    // Set the test hook
    hw.soc_ifc()
        .cptra_dbg_manuf_service_reg()
        .write(|_| (hook_code as u32) << HOOK_CODE_OFFSET);

    // Start the self tests
    let payload = MailboxReqHeader {
        chksum: caliptra_common::checksum::calc_checksum(
            u32::from(CommandId::SELF_TEST_START),
            &[],
        ),
    };
    mbx_send_and_check_resp_hdr::<_, MailboxRespHeader>(
        &mut hw,
        u32::from(CommandId::SELF_TEST_START),
        payload.as_bytes(),
    )
    .unwrap();

    // Wait for error
    hw.step_until(|m| m.soc_ifc().cptra_fw_error_fatal().read() != 0);
    // Wait for the remaining operations and cleanup from a fatal error to complete
    // (This is mainly for the SW emulator which only runs when we step)
    for _ in 0..1000 {
        hw.step();
    }

    // Verify error code is correct
    assert_eq!(hw.soc_ifc().cptra_fw_error_fatal().read(), exp_error_code);

    // Verify we cannot use the algorithm
    match hw.upload_firmware_to_mbox(&fw_image) {
        Ok(_) => panic!("FW Load should fail at this point"),
        Err(act_error) => {
            if act_error != ModelError::MailboxCmdFailed(exp_error_code) {
                panic!("FW Load received unexpected error {}", act_error)
            }
        }
    }

    // Attempt to clear the error in an undocumented way
    // Clear the error reg and attempt output again
    // Now that we have cleared the error, we expect an error code of 0 because
    // The fatal error loop that marks all mbox messages as failed does not update the error code
    hw.soc_ifc().cptra_fw_error_fatal().write(|_| 0);
    hw.soc_ifc().cptra_fw_error_non_fatal().write(|_| 0);
    match hw.upload_firmware_to_mbox(&fw_image) {
        Ok(_) => panic!("FW Load should fail at this point"),
        Err(ModelError::MailboxCmdFailed(0x0)) => (),
        Err(e) => panic!("FW Load received unexpected error {}", e),
    }

    // Restart Caliptra
    if cfg!(any(
        feature = "verilator",
        feature = "fpga_realtime",
        feature = "fpga_subsystem"
    )) {
        hw.cold_reset();
    } else {
        hw = fips_test_init_model(None)
    }
    hw.boot(BootParams::default()).unwrap();
    hw.step_until(|m| {
        m.soc_ifc()
            .cptra_flow_status()
            .read()
            .ready_for_mb_processing()
    });

    // Verify we can load FW
    try_upload_firmware(&mut hw, &fw_image, FwVerificationPqcKeyType::MLDSA).unwrap();
    hw.step_until(|m| m.soc_ifc().cptra_flow_status().read().ready_for_runtime());
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn kat_sha1_digest_failure_rom() {
    self_test_failure_flow_rom(
        FipsTestHook::SHA1_DIGEST_FAILURE,
        u32::from(CaliptraError::KAT_SHA1_DIGEST_FAILURE),
    );
}

#[test]
#[cfg(feature = "slow_tests")]
pub fn kat_sha1_digest_failure_rt() {
    self_test_failure_flow_rt(
        FipsTestHook::SHA1_DIGEST_FAILURE,
        u32::from(CaliptraError::KAT_SHA1_DIGEST_FAILURE),
    );
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn kat_sha1_digest_mismatch_rom() {
    self_test_failure_flow_rom(
        FipsTestHook::SHA1_CORRUPT_DIGEST,
        u32::from(CaliptraError::KAT_SHA1_DIGEST_MISMATCH),
    );
}

#[test]
#[cfg(feature = "slow_tests")]
pub fn kat_sha1_digest_mismatch_rt() {
    self_test_failure_flow_rt(
        FipsTestHook::SHA1_CORRUPT_DIGEST,
        u32::from(CaliptraError::KAT_SHA1_DIGEST_MISMATCH),
    );
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn kat_sha256_digest_failure_rom() {
    self_test_failure_flow_rom(
        FipsTestHook::SHA256_DIGEST_FAILURE,
        u32::from(CaliptraError::KAT_SHA256_DIGEST_FAILURE),
    );
}

#[test]
#[cfg(feature = "slow_tests")]
pub fn kat_sha256_digest_failure_rt() {
    self_test_failure_flow_rt(
        FipsTestHook::SHA256_DIGEST_FAILURE,
        u32::from(CaliptraError::KAT_SHA256_DIGEST_FAILURE),
    );
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn kat_sha256_digest_mismatch_rom() {
    self_test_failure_flow_rom(
        FipsTestHook::SHA256_CORRUPT_DIGEST,
        u32::from(CaliptraError::KAT_SHA256_DIGEST_MISMATCH),
    );
}

#[test]
#[cfg(feature = "slow_tests")]
pub fn kat_sha256_digest_mismatch_rt() {
    self_test_failure_flow_rt(
        FipsTestHook::SHA256_CORRUPT_DIGEST,
        u32::from(CaliptraError::KAT_SHA256_DIGEST_MISMATCH),
    );
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn kat_sha384_digest_failure_rom() {
    self_test_failure_flow_rom(
        FipsTestHook::SHA384_DIGEST_FAILURE,
        u32::from(CaliptraError::KAT_SHA384_DIGEST_FAILURE),
    );
}

#[test]
#[cfg(feature = "slow_tests")]
pub fn kat_sha384_digest_failure_rt() {
    self_test_failure_flow_rt(
        FipsTestHook::SHA384_DIGEST_FAILURE,
        u32::from(CaliptraError::KAT_SHA384_DIGEST_FAILURE),
    );
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn kat_sha384_digest_mismatch_rom() {
    self_test_failure_flow_rom(
        FipsTestHook::SHA384_CORRUPT_DIGEST,
        u32::from(CaliptraError::KAT_SHA384_DIGEST_MISMATCH),
    );
}

#[test]
#[cfg(feature = "slow_tests")]
pub fn kat_sha384_digest_mismatch_rt() {
    self_test_failure_flow_rt(
        FipsTestHook::SHA384_CORRUPT_DIGEST,
        u32::from(CaliptraError::KAT_SHA384_DIGEST_MISMATCH),
    );
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn kat_sha2_512_384acc_digest_start_op_failure_rom() {
    self_test_failure_flow_rom(
        FipsTestHook::SHA2_512_384_ACC_START_OP_FAILURE,
        u32::from(CaliptraError::KAT_SHA2_512_384_ACC_DIGEST_START_OP_FAILURE),
    );
}

#[test]
#[cfg(feature = "slow_tests")]
pub fn kat_sha2_512_384acc_digest_start_op_failure_rt() {
    self_test_failure_flow_rt(
        FipsTestHook::SHA2_512_384_ACC_START_OP_FAILURE,
        u32::from(CaliptraError::KAT_SHA2_512_384_ACC_DIGEST_START_OP_FAILURE),
    );
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn kat_sha2_512_384acc_digest_failure_rom() {
    self_test_failure_flow_rom(
        FipsTestHook::SHA2_512_384_ACC_DIGEST_512_FAILURE,
        u32::from(CaliptraError::KAT_SHA2_512_384_ACC_DIGEST_FAILURE),
    );
}

#[test]
#[cfg(feature = "slow_tests")]
pub fn kat_sha2_512_384acc_digest_failure_rt() {
    self_test_failure_flow_rt(
        FipsTestHook::SHA2_512_384_ACC_DIGEST_512_FAILURE,
        u32::from(CaliptraError::KAT_SHA2_512_384_ACC_DIGEST_FAILURE),
    );
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn kat_sha2_512_384acc_digest_mismatch_rom() {
    self_test_failure_flow_rom(
        FipsTestHook::SHA2_512_384_ACC_CORRUPT_DIGEST_512,
        u32::from(CaliptraError::KAT_SHA2_512_384_ACC_DIGEST_MISMATCH),
    );
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn kat_csrng_generate_failure_rom() {
    self_test_failure_flow_rom_internal_trng(
        FipsTestHook::CSRNG_GENERATE_FAILURE,
        u32::from(CaliptraError::KAT_CSRNG_GENERATE_FAILURE),
    );
}

#[test]
#[cfg(feature = "slow_tests")]
pub fn kat_csrng_generate_failure_rt() {
    self_test_failure_flow_rt_internal_trng(
        FipsTestHook::CSRNG_GENERATE_FAILURE,
        u32::from(CaliptraError::KAT_CSRNG_GENERATE_FAILURE),
    );
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn kat_csrng_digest_mismatch_rom() {
    self_test_failure_flow_rom_internal_trng(
        FipsTestHook::CSRNG_CORRUPT_OUTPUT,
        u32::from(CaliptraError::KAT_CSRNG_DIGEST_MISMATCH),
    );
}

#[test]
#[cfg(feature = "slow_tests")]
pub fn kat_csrng_digest_mismatch_rt() {
    self_test_failure_flow_rt_internal_trng(
        FipsTestHook::CSRNG_CORRUPT_OUTPUT,
        u32::from(CaliptraError::KAT_CSRNG_DIGEST_MISMATCH),
    );
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn kat_csrng_reseed_failure_rom() {
    self_test_failure_flow_rom_internal_trng(
        FipsTestHook::CSRNG_RESEED_FAILURE,
        u32::from(CaliptraError::KAT_CSRNG_RESEED_FAILURE),
    );
}

#[test]
#[cfg(feature = "slow_tests")]
pub fn kat_csrng_reseed_failure_rt() {
    self_test_failure_flow_rt_internal_trng(
        FipsTestHook::CSRNG_RESEED_FAILURE,
        u32::from(CaliptraError::KAT_CSRNG_RESEED_FAILURE),
    );
}

#[test]
#[cfg(feature = "slow_tests")]
pub fn kat_sha2_512_384acc_digest_mismatch_rt() {
    self_test_failure_flow_rt(
        FipsTestHook::SHA2_512_384_ACC_CORRUPT_DIGEST_512,
        u32::from(CaliptraError::KAT_SHA2_512_384_ACC_DIGEST_MISMATCH),
    );
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn kat_ecc384_signature_generate_failure_rom() {
    self_test_failure_flow_rom(
        FipsTestHook::ECC384_SIGNATURE_GENERATE_FAILURE,
        u32::from(CaliptraError::KAT_ECC384_KEY_PAIR_GENERATE_FAILURE),
    );
}

#[test]
#[cfg(feature = "slow_tests")]
pub fn kat_ecc384_signature_generate_failure_rt() {
    self_test_failure_flow_rt(
        FipsTestHook::ECC384_SIGNATURE_GENERATE_FAILURE,
        u32::from(CaliptraError::KAT_ECC384_KEY_PAIR_GENERATE_FAILURE),
    );
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn kat_ecc384_signature_verify_failure_rom() {
    self_test_failure_flow_rom(
        FipsTestHook::ECC384_CORRUPT_SIGNATURE,
        u32::from(CaliptraError::KAT_ECC384_SIGNATURE_MISMATCH),
    );
}

#[test]
#[cfg(feature = "slow_tests")]
pub fn kat_ecc384_signature_verify_failure_rt() {
    self_test_failure_flow_rt(
        FipsTestHook::ECC384_CORRUPT_SIGNATURE,
        u32::from(CaliptraError::KAT_ECC384_SIGNATURE_MISMATCH),
    );
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn kat_ecc384_deterministic_key_gen_generate_failure_rom() {
    self_test_failure_flow_rom(
        FipsTestHook::ECC384_KEY_PAIR_GENERATE_FAILURE,
        u32::from(CaliptraError::KAT_ECC384_KEY_PAIR_GENERATE_FAILURE),
    );
}

#[test]
#[cfg(feature = "slow_tests")]
pub fn kat_ecc384_deterministic_key_gen_generate_failure_rt() {
    self_test_failure_flow_rt(
        FipsTestHook::ECC384_KEY_PAIR_GENERATE_FAILURE,
        u32::from(CaliptraError::KAT_ECC384_KEY_PAIR_GENERATE_FAILURE),
    );
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn kat_ecc384_deterministic_key_gen_verify_failure_rom() {
    self_test_failure_flow_rom(
        FipsTestHook::ECC384_CORRUPT_KEY_PAIR,
        u32::from(CaliptraError::KAT_ECC384_KEY_PAIR_VERIFY_FAILURE),
    );
}

#[test]
#[cfg(feature = "slow_tests")]
pub fn kat_ecc384_deterministic_key_gen_verify_failure_rt() {
    self_test_failure_flow_rt(
        FipsTestHook::ECC384_CORRUPT_KEY_PAIR,
        u32::from(CaliptraError::KAT_ECC384_KEY_PAIR_VERIFY_FAILURE),
    );
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn kat_hmac384_failure_rom() {
    self_test_failure_flow_rom(
        FipsTestHook::HMAC384_FAILURE,
        u32::from(CaliptraError::KAT_HMAC384_FAILURE),
    );
}

#[test]
#[cfg(feature = "slow_tests")]
pub fn kat_hmac384_failure_rt() {
    self_test_failure_flow_rt(
        FipsTestHook::HMAC384_FAILURE,
        u32::from(CaliptraError::KAT_HMAC384_FAILURE),
    );
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn kat_hmac384_tag_mismatch_rom() {
    self_test_failure_flow_rom(
        FipsTestHook::HMAC384_CORRUPT_TAG,
        u32::from(CaliptraError::KAT_HMAC384_TAG_MISMATCH),
    );
}

#[test]
#[cfg(feature = "slow_tests")]
pub fn kat_hmac384_tag_mismatch_rt() {
    self_test_failure_flow_rt(
        FipsTestHook::HMAC384_CORRUPT_TAG,
        u32::from(CaliptraError::KAT_HMAC384_TAG_MISMATCH),
    );
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn kat_lms_digest_mismatch_rom() {
    self_test_failure_flow_rom(
        FipsTestHook::LMS_CORRUPT_INPUT,
        u32::from(CaliptraError::KAT_LMS_DIGEST_MISMATCH),
    );
}

#[test]
#[cfg(feature = "slow_tests")]
pub fn kat_lms_digest_mismatch_rt() {
    self_test_failure_flow_rt(
        FipsTestHook::LMS_CORRUPT_INPUT,
        u32::from(CaliptraError::KAT_LMS_DIGEST_MISMATCH),
    );
}

fn find_rom_info_offset(rom: &[u8]) -> usize {
    for i in (0..rom.len()).step_by(64).rev() {
        if rom[i..][..64] != [0u8; 64] {
            return i;
        }
    }
    panic!("Could not find RomInfo");
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn integrity_check_failure_rom() {
    // NOTE: Corruption steps from test_rom_integrity.rs
    let exp_error_code = u32::from(CaliptraError::ROM_INTEGRITY_FAILURE);
    let mut rom = caliptra_builder::build_firmware_rom(&ROM_WITH_UART).unwrap();

    let rom_info_offset = find_rom_info_offset(&rom);

    // Corrupt a bit in the ROM info hash (we don't want to pick an arbitrary
    // location in the image as that might make the CPU crazy)
    rom[rom_info_offset + 9] ^= 1;

    let mut hw = fips_test_init_to_boot_start(
        Some(InitParams {
            rom: &rom,
            ..Default::default()
        }),
        None,
    );

    // Wait for fatal error
    hw.step_until(|m| m.soc_ifc().cptra_fw_error_fatal().read() != 0);
    // Wait for the remaining operations and cleanup from a fatal error to complete
    // (This is mainly for the SW emulator which only runs when we step)
    for _ in 0..1000 {
        hw.step();
    }

    // Verify fatal code is correct
    assert_eq!(hw.soc_ifc().cptra_fw_error_fatal().read(), exp_error_code);

    // Verify we cannot send messages or use the SHA engine
    let fw_image = fips_fw_image();
    match hw.upload_firmware_to_mbox(&fw_image) {
        Ok(_) => panic!("FW Load should fail at this point"),
        Err(act_error) => {
            if act_error != ModelError::MailboxCmdFailed(exp_error_code) {
                panic!("FW Load received unexpected error {}", act_error)
            }
        }
    }

    // Attempt to clear the error in an undocumented way
    // Clear the error reg and attempt output again
    // Now that we have cleared the error, we expect an error code of 0 because
    // The fatal error loop that marks all mbox messages as failed does not update the error code
    hw.soc_ifc().cptra_fw_error_fatal().write(|_| 0);
    hw.soc_ifc().cptra_fw_error_non_fatal().write(|_| 0);
    match hw.upload_firmware_to_mbox(&fw_image) {
        Ok(_) => panic!("FW Load should fail at this point"),
        Err(ModelError::MailboxCmdFailed(0x0)) => (),
        Err(e) => panic!("FW Load received unexpected error {}", e),
    }

    // This error cannot be cleared.
}

// TODO: Enable once https://github.com/chipsalliance/caliptra-sw/issues/1598 is addressed
// Operations with invalid key pairs not supported by SW emulator
// #[test]
// #[cfg(not(feature = "test_env_immutable_rom"))]
// #[cfg(any(feature = "verilator", feature = "fpga_realtime"))]
// pub fn ecc384_pairwise_consistency_error() {
//     self_test_failure_flow_rom(
//         FipsTestHook::ECC384_PAIRWISE_CONSISTENCY_ERROR,
//         u32::from(CaliptraError::DRIVER_ECC384_KEYGEN_PAIRWISE_CONSISTENCY_FAILURE),
//     );
// }

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn ecc384_ecdh_pairwise_consistency_error_rom() {
    self_test_failure_flow_rom(
        FipsTestHook::ECC384_ECDH_PAIRWISE_CONSISTENCY_ERROR,
        u32::from(CaliptraError::DRIVER_ECC384_ECDH_PAIRWISE_CONSISTENCY_FAILURE),
    );
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn ecc384_ecdh_pairwise_consistency_error_rt() {
    self_test_failure_flow_rt(
        FipsTestHook::ECC384_ECDH_PAIRWISE_CONSISTENCY_ERROR,
        u32::from(CaliptraError::DRIVER_ECC384_ECDH_PAIRWISE_CONSISTENCY_FAILURE),
    );
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn mldsa87_pairwise_consistency_error_rom() {
    self_test_failure_flow_rom(
        FipsTestHook::MLDSA87_PAIRWISE_CONSISTENCY_ERROR,
        u32::from(CaliptraError::KAT_MLDSA87_KEY_PAIR_GENERATE_FAILURE),
    );
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn mldsa87_pairwise_consistency_error_rt() {
    self_test_failure_flow_rt(
        FipsTestHook::MLDSA87_PAIRWISE_CONSISTENCY_ERROR,
        u32::from(CaliptraError::KAT_MLDSA87_KEY_PAIR_GENERATE_FAILURE),
    );
}

#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn mlkem_pairwise_consistency_error_rt() {
    self_test_failure_flow_rt(
        FipsTestHook::MLKEM_PAIRWISE_CONSISTENCY_ERROR,
        u32::from(CaliptraError::KAT_MLKEM1024_KEY_PAIR_GENERATE_FAILURE),
    );
}

const MLKEM_PCT_TEST_SEEDS: [u8; 64] = [0x5a; 64];

/// FIPS 140-3 https://github.com/chipsalliance/caliptra-sw/issues/4218
///
/// Boots to runtime with the FIPS test hooks firmware and imports an ML-KEM
/// seed. Returns the model, the seed CMK and a ciphertext encapsulated to the
/// key pair derived from that seed.
fn mlkem_pct_test_init() -> (caliptra_hw_model::DefaultHwModel, Cmk, [u8; 1568]) {
    let fw_image = caliptra_builder::build_and_sign_image(
        &FMC_WITH_UART,
        &if cfg!(feature = "fpga_subsystem") {
            APP_WITH_UART_FIPS_TEST_HOOKS_FPGA
        } else {
            APP_WITH_UART_FIPS_TEST_HOOKS
        },
        ImageOptions::default(),
    )
    .unwrap()
    .to_bytes()
    .unwrap();

    let soc_manifest = default_test_soc_manifest(
        &DEFAULT_MCU_FW,
        FwVerificationPqcKeyType::MLDSA,
        1,
        Crypto::default(),
    );

    let mut hw = fips_test_init_to_rt(
        None,
        Some(BootParams {
            fw_image: Some(&fw_image),
            soc_manifest: Some(soc_manifest.as_bytes()),
            mcu_fw_image: Some(&DEFAULT_MCU_FW),
            ..Default::default()
        }),
    );

    let mut req = MailboxReq::CmImport(CmImportReq {
        key_usage: CmKeyUsage::Mlkem.into(),
        input_size: MLKEM_PCT_TEST_SEEDS.len() as u32,
        input: MLKEM_PCT_TEST_SEEDS,
        ..Default::default()
    });
    req.populate_chksum().unwrap();
    let resp = hw
        .mailbox_execute(req.cmd_code().into(), req.as_bytes().unwrap())
        .unwrap()
        .unwrap();
    let cmk = CmImportResp::ref_from_bytes(resp.as_slice())
        .unwrap()
        .cmk
        .clone();

    let encaps_key = mlkem_key_gen(&mut hw, &cmk).unwrap().encaps_key;

    let mut req = MailboxReq::CmMlkemEncapsulate(CmMlkemEncapsulateReq {
        key_usage: CmKeyUsage::Aes.into(),
        encaps_key,
        ..Default::default()
    });
    req.populate_chksum().unwrap();
    let resp = hw
        .mailbox_execute(req.cmd_code().into(), req.as_bytes().unwrap())
        .unwrap()
        .unwrap();
    let ciphertext = CmMlkemEncapsulateResp::ref_from_bytes(resp.as_slice())
        .unwrap()
        .ciphertext;

    (hw, cmk, ciphertext)
}

fn mlkem_key_gen<T: HwModel>(hw: &mut T, cmk: &Cmk) -> Result<CmMlkemKeyGenResp, ModelError> {
    let mut req = MailboxReq::CmMlkemKeyGen(CmMlkemKeyGenReq {
        cmk: cmk.clone(),
        ..Default::default()
    });
    req.populate_chksum().unwrap();
    let resp = hw
        .mailbox_execute(req.cmd_code().into(), req.as_bytes().unwrap())?
        .unwrap();
    Ok(CmMlkemKeyGenResp::read_from_bytes(resp.as_slice()).unwrap())
}

fn mlkem_decapsulate<T: HwModel>(
    hw: &mut T,
    cmk: &Cmk,
    ciphertext: &[u8; 1568],
) -> Result<CmMlkemDecapsulateResp, ModelError> {
    let mut req = MailboxReq::CmMlkemDecapsulate(CmMlkemDecapsulateReq {
        key_usage: CmKeyUsage::Aes.into(),
        cmk: cmk.clone(),
        ciphertext: *ciphertext,
        ..Default::default()
    });
    req.populate_chksum().unwrap();
    let resp = hw
        .mailbox_execute(req.cmd_code().into(), req.as_bytes().unwrap())?
        .unwrap();
    Ok(CmMlkemDecapsulateResp::read_from_bytes(resp.as_slice()).unwrap())
}

fn assert_mlkem_pct_failure<T: HwModel, R>(hw: &mut T, result: Result<R, ModelError>) {
    let exp_error_code = u32::from(CaliptraError::DRIVER_MLKEM_KEYGEN_PAIRWISE_CONSISTENCY_FAILURE);
    match result {
        Ok(_) => panic!("Command should fail the pairwise consistency test"),
        Err(ModelError::MailboxCmdFailed(code)) => assert_eq!(code, exp_error_code),
        Err(e) => panic!("Command received unexpected error {}", e),
    }
    // A PCT failure in an operational command is recoverable
    assert_eq!(
        hw.soc_ifc().cptra_fw_error_non_fatal().read(),
        exp_error_code
    );
    assert_eq!(hw.soc_ifc().cptra_fw_error_fatal().read(), 0);
}

/// CM_MLKEM_DECAPSULATE must run the PCT on a key pair derived from an
/// imported seed that has not been used by CM_MLKEM_KEY_GEN while the fault
/// is present.
#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn mlkem_decapsulate_pairwise_consistency_error_rt() {
    let (mut hw, cmk, ciphertext) = mlkem_pct_test_init();

    hook_code_write(&mut hw, FipsTestHook::MLKEM_PAIRWISE_CONSISTENCY_ERROR);
    let result = mlkem_decapsulate(&mut hw, &cmk, &ciphertext);
    assert_mlkem_pct_failure(&mut hw, result);

    // The key pair is usable again once its PCT passes
    hook_code_write(&mut hw, FipsTestHook::RSVD);
    mlkem_decapsulate(&mut hw, &cmk, &ciphertext).unwrap();
}

/// A seed CMK whose key pair failed the PCT in CM_MLKEM_KEY_GEN must not be
/// usable by CM_MLKEM_DECAPSULATE until the PCT has been repeated and passed.
#[test]
#[cfg(not(feature = "test_env_immutable_rom"))]
pub fn mlkem_key_gen_pairwise_consistency_error_blocks_decapsulate_rt() {
    let (mut hw, cmk, ciphertext) = mlkem_pct_test_init();

    hook_code_write(&mut hw, FipsTestHook::MLKEM_PAIRWISE_CONSISTENCY_ERROR);
    let result = mlkem_key_gen(&mut hw, &cmk);
    assert_mlkem_pct_failure(&mut hw, result);
    let result = mlkem_decapsulate(&mut hw, &cmk, &ciphertext);
    assert_mlkem_pct_failure(&mut hw, result);

    // The key pair is usable again once its PCT passes
    hook_code_write(&mut hw, FipsTestHook::RSVD);
    mlkem_key_gen(&mut hw, &cmk).unwrap();
    mlkem_decapsulate(&mut hw, &cmk, &ciphertext).unwrap();
}
