// Licensed under the Apache-2.0 license

use crate::common::{
    assert_error, certify_key, get_rt_alias_ecc384_cert, get_rt_alias_mldsa87_cert, run_rt_test,
    warm_reset_when_idle, CertifyKeyCommandNoRef, RuntimeProductionArgs, RuntimeTestArgs,
    DEFAULT_PQC_KEY_TYPE, TEST_LABEL,
};
use crate::test_attested_csr::{
    verify_and_extract_attested_ecc_csr, verify_and_extract_attested_mldsa_csr, KEY_ID_RT_ALIAS,
};
use crate::test_info::get_fwinfo;
use caliptra_api::SocManager;
use caliptra_api_types::{DeviceLifecycle, SecurityState};
use caliptra_builder::{
    firmware::{APP_WITH_UART_OCP_LOCK, APP_WITH_UART_OCP_LOCK_FPGA, FMC_WITH_UART},
    get_ci_rom_version, CiRomVersion, FwId, ImageOptions,
};
use caliptra_common::mailbox_api::{
    CommandId, IncreaseFwSoftArbSvnReq, MailboxReq, MailboxReqHeader, QuotePcrsEcc384Req,
    QuotePcrsEcc384Resp, StashMeasurementReq, StashMeasurementResp,
};
use caliptra_common::x509::FwSvnInfo;
use caliptra_dpe::commands::{
    CertifyKeyCommand, CertifyKeyFlags, CertifyKeyP384Cmd as CertifyKeyCmd,
};
use caliptra_dpe::context::ContextHandle;
use caliptra_error::CaliptraError;
use caliptra_hw_model::{DefaultHwModel, HwModel};
use caliptra_test::x509::DiceTcbInfo;
use openssl::x509::X509;
use zerocopy::{FromBytes, IntoBytes};

fn rom_supports_soft_arb_svn() -> bool {
    match get_ci_rom_version() {
        CiRomVersion::Rom2_1_0 | CiRomVersion::Rom2_1_1 | CiRomVersion::Rom2_1_2 => false,
        CiRomVersion::Latest => true,
    }
}

fn default_rt_fwid() -> &'static FwId<'static> {
    if cfg!(any(feature = "fpga_realtime", feature = "fpga_subsystem")) {
        &APP_WITH_UART_OCP_LOCK_FPGA
    } else {
        &APP_WITH_UART_OCP_LOCK
    }
}

fn production_security_state() -> SecurityState {
    let mut sec_state = SecurityState::default();
    sec_state.set_debug_locked(true);
    sec_state.set_device_lifecycle(DeviceLifecycle::Production);
    sec_state
}

fn make_image_options(fw_svn: u32, pl0_pauser: Option<u32>) -> ImageOptions {
    let mut opts = ImageOptions::default();
    opts.vendor_config.pl0_pauser = pl0_pauser;
    opts.fw_svn = fw_svn;
    opts.pqc_key_type = DEFAULT_PQC_KEY_TYPE;
    opts
}

fn make_increase_soft_arb_svn_req(svn: u32) -> Vec<u8> {
    let mut cmd = MailboxReq::IncreaseFwSoftArbSvn(IncreaseFwSoftArbSvnReq {
        hdr: MailboxReqHeader { chksum: 0 },
        svn,
    });
    cmd.populate_chksum().unwrap();
    cmd.as_bytes().unwrap().to_vec()
}

fn quote_pcrs_ecc384(model: &mut DefaultHwModel) -> QuotePcrsEcc384Resp {
    let mut cmd = MailboxReq::QuotePcrsEcc384(QuotePcrsEcc384Req {
        hdr: MailboxReqHeader { chksum: 0 },
        nonce: [0x5Au8; 32],
    });
    cmd.populate_chksum().unwrap();
    let resp = model
        .mailbox_execute(
            u32::from(CommandId::QUOTE_PCRS_ECC384),
            cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("QUOTE_PCRS_ECC384 should return a response");
    QuotePcrsEcc384Resp::read_from_bytes(resp.as_slice()).unwrap()
}

fn assert_rt_alias_svn_claims(
    model: &mut DefaultHwModel,
    expected_fw_svn: u8,
    expected_info: FwSvnInfo,
) {
    let expected_svn = Some(0x100 | u32::from(expected_fw_svn));
    let expected_vendor_info = Some(expected_info.to_bytes().to_vec());

    let ecc_cert = get_rt_alias_ecc384_cert(model);
    let ecc_tcb = DiceTcbInfo::find_single_in_cert(&ecc_cert.data[..ecc_cert.data_size as usize])
        .unwrap()
        .expect("ECC RT Alias cert missing TcbInfo");
    assert_eq!(ecc_tcb.svn, expected_svn);
    assert_eq!(ecc_tcb.vendor_info, expected_vendor_info);

    let mldsa_cert = get_rt_alias_mldsa87_cert(model);
    let mldsa_tcb =
        DiceTcbInfo::find_single_in_cert(&mldsa_cert.data[..mldsa_cert.data_size as usize])
            .unwrap()
            .expect("ML-DSA RT Alias cert missing TcbInfo");
    assert_eq!(mldsa_tcb.svn, expected_svn);
    assert_eq!(mldsa_tcb.vendor_info, expected_vendor_info);

    let ecc_csr = verify_and_extract_attested_ecc_csr(model, KEY_ID_RT_ALIAS);
    let ecc_csr_tcb = DiceTcbInfo::find_single_in_csr(&ecc_csr.to_der().unwrap())
        .unwrap()
        .expect("ECC RT Alias CSR missing TcbInfo");
    assert_eq!(ecc_csr_tcb.svn, expected_svn);
    assert_eq!(ecc_csr_tcb.vendor_info, expected_vendor_info);

    let mldsa_csr = verify_and_extract_attested_mldsa_csr(model, KEY_ID_RT_ALIAS);
    let mldsa_csr_tcb = DiceTcbInfo::find_single_in_csr(&mldsa_csr.to_der().unwrap())
        .unwrap()
        .expect("ML-DSA RT Alias CSR missing TcbInfo");
    assert_eq!(mldsa_csr_tcb.svn, expected_svn);
    assert_eq!(mldsa_csr_tcb.vendor_info, expected_vendor_info);
}

#[test]
fn test_increase_fw_soft_arb_svn_end_to_end() {
    const FUSE_SVN: u32 = 3;
    const INITIAL_FW_SVN: u32 = 8;

    let mut model = run_rt_test(RuntimeTestArgs {
        test_fwid: Some(default_rt_fwid()),
        security_state: Some(production_security_state()),
        production_state: Some(RuntimeProductionArgs {
            fw_svn: FUSE_SVN,
            ..Default::default()
        }),
        test_image_options: Some(make_image_options(INITIAL_FW_SVN, Some(0x1))),
        ..Default::default()
    });

    let expected_init_soft_arb_svn = if rom_supports_soft_arb_svn() {
        FUSE_SVN as u8
    } else {
        0
    };
    assert_rt_alias_svn_claims(
        &mut model,
        INITIAL_FW_SVN as u8,
        FwSvnInfo {
            fw_min_svn: INITIAL_FW_SVN as u8,
            fw_fuse_svn: FUSE_SVN as u8,
            fw_soft_arb_svn: expected_init_soft_arb_svn,
        },
    );

    if !rom_supports_soft_arb_svn() {
        let req = make_increase_soft_arb_svn_req(5);
        let err = model
            .mailbox_execute(u32::from(CommandId::INCREASE_FW_SOFT_ARB_SVN), &req)
            .unwrap_err();
        assert_error(
            &mut model,
            CaliptraError::RUNTIME_UNIMPLEMENTED_COMMAND,
            err,
        );
        return;
    }

    assert!(!model.soc_ifc().cptra_reset_reason().read().fw_upd_reset());

    // Stash a measurement before raising the soft SVN floor so DPE state
    // preservation across the Update Reset is exercised.
    let mut stash_cmd = MailboxReq::StashMeasurement(StashMeasurementReq {
        hdr: MailboxReqHeader { chksum: 0 },
        metadata: [0x11; 4],
        measurement: [0x22; 48],
        context: [0x33; 48],
        svn: 1,
    });
    stash_cmd.populate_chksum().unwrap();
    let stash_resp = model
        .mailbox_execute(
            u32::from(CommandId::STASH_MEASUREMENT),
            stash_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("STASH_MEASUREMENT should return a response");
    assert_eq!(
        StashMeasurementResp::ref_from_bytes(stash_resp.as_slice())
            .unwrap()
            .dpe_result,
        0
    );

    let pcrs_before = quote_pcrs_ecc384(&mut model);

    // No-op request (svn == current_soft_arb_svn): succeeds without Update Reset.
    let noop_req = make_increase_soft_arb_svn_req(FUSE_SVN);
    let noop_resp = model
        .mailbox_execute(u32::from(CommandId::INCREASE_FW_SOFT_ARB_SVN), &noop_req)
        .unwrap();
    assert!(noop_resp.is_none());
    assert!(!model.soc_ifc().cptra_reset_reason().read().fw_upd_reset());

    // Raise the soft anti-rollback floor to 5 via Update Reset.
    let raise_req = make_increase_soft_arb_svn_req(5);
    let raise_resp = model
        .mailbox_execute(u32::from(CommandId::INCREASE_FW_SOFT_ARB_SVN), &raise_req)
        .unwrap();
    assert!(raise_resp.is_none());
    model.step_until_ready_for_runtime();
    assert!(model.soc_ifc().cptra_reset_reason().read().fw_upd_reset());

    let fw_info = get_fwinfo(&mut model);
    assert_eq!(fw_info.fw_svn, INITIAL_FW_SVN);
    assert_eq!(fw_info.min_fw_svn, INITIAL_FW_SVN);

    // RT PCRs (2 = journey, 3 = current) must remain unchanged across floor increase.
    let pcrs_after = quote_pcrs_ecc384(&mut model);
    assert_eq!(pcrs_after.pcrs[2], pcrs_before.pcrs[2]);
    assert_eq!(pcrs_after.pcrs[3], pcrs_before.pcrs[3]);

    // All four RT Alias certs and attested CSRs must advertise fw_soft_arb_svn = 5.
    assert_rt_alias_svn_claims(
        &mut model,
        INITIAL_FW_SVN as u8,
        FwSvnInfo {
            fw_min_svn: INITIAL_FW_SVN as u8,
            fw_fuse_svn: FUSE_SVN as u8,
            fw_soft_arb_svn: 5,
        },
    );

    // DPE must still be healthy and CertifyKey leaf cert must verify against the
    // regenerated RT Alias certificate public key.
    let mut certify_cmd = CertifyKeyCommandNoRef::P384(CertifyKeyCmd {
        handle: ContextHandle::default(),
        flags: CertifyKeyFlags::empty(),
        label: TEST_LABEL,
        format: CertifyKeyCommand::FORMAT_X509,
    });
    let certify_resp = certify_key(&mut model, &mut certify_cmd).unwrap();
    let dpe_cert = X509::from_der(certify_resp.cert().unwrap()).unwrap();
    let rt_cert_resp = get_rt_alias_ecc384_cert(&mut model);
    let rt_cert = X509::from_der(&rt_cert_resp.data[..rt_cert_resp.data_size as usize]).unwrap();
    assert!(dpe_cert.verify(&rt_cert.public_key().unwrap()).unwrap());

    // Downgrade FIRMWARE_LOAD below the new soft floor (4 < 5) must be rejected by ROM.
    let bad_update_image = caliptra_builder::build_and_sign_image(
        &FMC_WITH_UART,
        default_rt_fwid(),
        make_image_options(4, Some(0x1)),
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    let err = model
        .mailbox_execute(u32::from(CommandId::FIRMWARE_LOAD), &bad_update_image)
        .unwrap_err();
    assert_error(
        &mut model,
        CaliptraError::IMAGE_VERIFIER_ERR_FIRMWARE_SVN_LESS_THAN_SOFT_ARB,
        err,
    );
    model.step_until_ready_for_runtime();
    let fw_info = get_fwinfo(&mut model);
    assert_eq!(fw_info.fw_svn, INITIAL_FW_SVN);
    assert_eq!(fw_info.min_fw_svn, INITIAL_FW_SVN);
    assert_rt_alias_svn_claims(
        &mut model,
        INITIAL_FW_SVN as u8,
        FwSvnInfo {
            fw_min_svn: INITIAL_FW_SVN as u8,
            fw_fuse_svn: FUSE_SVN as u8,
            fw_soft_arb_svn: 5,
        },
    );

    // Valid FIRMWARE_LOAD at SVN 6 (>= soft floor 5, < previous fw_svn 8) must succeed,
    // lowering fw_min_svn to 6 while preserving fw_soft_arb_svn = 5.
    let valid_update_image = caliptra_builder::build_and_sign_image(
        &FMC_WITH_UART,
        default_rt_fwid(),
        make_image_options(6, Some(0x1)),
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    model
        .mailbox_execute(u32::from(CommandId::FIRMWARE_LOAD), &valid_update_image)
        .unwrap();
    model.step_until_ready_for_runtime();

    let fw_info = get_fwinfo(&mut model);
    assert_eq!(fw_info.fw_svn, 6);
    assert_eq!(fw_info.min_fw_svn, 6);
    assert_rt_alias_svn_claims(
        &mut model,
        6,
        FwSvnInfo {
            fw_min_svn: 6,
            fw_fuse_svn: FUSE_SVN as u8,
            fw_soft_arb_svn: 5,
        },
    );

    // Increasing soft floor above the newly running fw_svn (7 > 6) must fail.
    let too_high_req = make_increase_soft_arb_svn_req(7);
    let err = model
        .mailbox_execute(
            u32::from(CommandId::INCREASE_FW_SOFT_ARB_SVN),
            &too_high_req,
        )
        .unwrap_err();
    assert_error(&mut model, CaliptraError::RUNTIME_INVALID_SOFT_ARB_SVN, err);

    // Warm reset must preserve fw_soft_arb_svn = 5 and all RT Alias claims cleanly.
    warm_reset_when_idle(&mut model);
    model.step_until_ready_for_runtime();

    let fw_info = get_fwinfo(&mut model);
    assert_eq!(fw_info.fw_svn, 6);
    assert_eq!(fw_info.min_fw_svn, 6);
    assert_rt_alias_svn_claims(
        &mut model,
        6,
        FwSvnInfo {
            fw_min_svn: 6,
            fw_fuse_svn: FUSE_SVN as u8,
            fw_soft_arb_svn: 5,
        },
    );
}

#[test]
fn test_increase_fw_soft_arb_svn_validation_errors() {
    if !rom_supports_soft_arb_svn() {
        return;
    }

    const FUSE_SVN: u32 = 3;
    const FW_SVN: u32 = 8;

    let mut model = run_rt_test(RuntimeTestArgs {
        test_fwid: Some(default_rt_fwid()),
        security_state: Some(production_security_state()),
        production_state: Some(RuntimeProductionArgs {
            fw_svn: FUSE_SVN,
            ..Default::default()
        }),
        test_image_options: Some(make_image_options(FW_SVN, Some(0x1))),
        ..Default::default()
    });

    // Decreasing below current soft floor (2 < 3).
    let req = make_increase_soft_arb_svn_req(FUSE_SVN - 1);
    let err = model
        .mailbox_execute(u32::from(CommandId::INCREASE_FW_SOFT_ARB_SVN), &req)
        .unwrap_err();
    assert_error(&mut model, CaliptraError::RUNTIME_INVALID_SOFT_ARB_SVN, err);

    // Exceeding running fw_svn (9 > 8).
    let req = make_increase_soft_arb_svn_req(FW_SVN + 1);
    let err = model
        .mailbox_execute(u32::from(CommandId::INCREASE_FW_SOFT_ARB_SVN), &req)
        .unwrap_err();
    assert_error(&mut model, CaliptraError::RUNTIME_INVALID_SOFT_ARB_SVN, err);

    // Bad checksum.
    let mut bad_chksum = make_increase_soft_arb_svn_req(5);
    bad_chksum[0] ^= 0xFF;
    let err = model
        .mailbox_execute(u32::from(CommandId::INCREASE_FW_SOFT_ARB_SVN), &bad_chksum)
        .unwrap_err();
    assert_error(&mut model, CaliptraError::RUNTIME_INVALID_CHECKSUM, err);

    // Truncated payload (missing svn field).
    let short_hdr = MailboxReqHeader {
        chksum: caliptra_common::checksum::calc_checksum(
            u32::from(CommandId::INCREASE_FW_SOFT_ARB_SVN),
            &[],
        ),
    };
    let err = model
        .mailbox_execute(
            u32::from(CommandId::INCREASE_FW_SOFT_ARB_SVN),
            short_hdr.as_bytes(),
        )
        .unwrap_err();
    assert_error(
        &mut model,
        CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS,
        err,
    );

    // Oversized payload with valid checksum.
    let extra_body = [5u32, 0u32];
    let mut long_payload = Vec::with_capacity(12);
    long_payload.extend_from_slice(
        &caliptra_common::checksum::calc_checksum(
            u32::from(CommandId::INCREASE_FW_SOFT_ARB_SVN),
            extra_body.as_bytes(),
        )
        .to_le_bytes(),
    );
    long_payload.extend_from_slice(extra_body.as_bytes());
    let err = model
        .mailbox_execute(
            u32::from(CommandId::INCREASE_FW_SOFT_ARB_SVN),
            &long_payload,
        )
        .unwrap_err();
    assert_error(
        &mut model,
        CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS,
        err,
    );

    // None of the rejected requests may trigger an Update Reset or disable attestation.
    assert!(!model.soc_ifc().cptra_reset_reason().read().fw_upd_reset());
    let _ = get_fwinfo(&mut model);
}

#[test]
fn test_increase_fw_soft_arb_svn_pl1_rejected() {
    if !rom_supports_soft_arb_svn() {
        return;
    }

    let mut model = run_rt_test(RuntimeTestArgs {
        test_fwid: Some(default_rt_fwid()),
        security_state: Some(production_security_state()),
        production_state: Some(RuntimeProductionArgs {
            fw_svn: 3,
            ..Default::default()
        }),
        test_image_options: Some(make_image_options(8, None)),
        ..Default::default()
    });

    let req = make_increase_soft_arb_svn_req(5);
    let err = model
        .mailbox_execute(u32::from(CommandId::INCREASE_FW_SOFT_ARB_SVN), &req)
        .unwrap_err();
    assert_error(
        &mut model,
        CaliptraError::RUNTIME_INCORRECT_PAUSER_PRIVILEGE_LEVEL,
        err,
    );
    assert!(!model.soc_ifc().cptra_reset_reason().read().fw_upd_reset());
}

#[test]
fn test_increase_fw_soft_arb_svn_disabled_unprovisioned() {
    let mut sec_state = SecurityState::default();
    sec_state.set_device_lifecycle(DeviceLifecycle::Unprovisioned);

    let mut model = run_rt_test(RuntimeTestArgs {
        test_fwid: Some(default_rt_fwid()),
        security_state: Some(sec_state),
        production_state: Some(RuntimeProductionArgs {
            fw_svn: 3,
            ..Default::default()
        }),
        test_image_options: Some(make_image_options(8, Some(0x1))),
        ..Default::default()
    });

    assert_rt_alias_svn_claims(
        &mut model,
        8,
        FwSvnInfo {
            fw_min_svn: 8,
            fw_fuse_svn: 3,
            fw_soft_arb_svn: 0,
        },
    );

    if !rom_supports_soft_arb_svn() {
        return;
    }

    let req = make_increase_soft_arb_svn_req(5);
    let err = model
        .mailbox_execute(u32::from(CommandId::INCREASE_FW_SOFT_ARB_SVN), &req)
        .unwrap_err();
    assert_error(
        &mut model,
        CaliptraError::RUNTIME_SOFT_ARB_SVN_DISABLED,
        err,
    );
    assert!(!model.soc_ifc().cptra_reset_reason().read().fw_upd_reset());
}

#[test]
fn test_increase_fw_soft_arb_svn_disabled_anti_rollback_disable() {
    let mut model = run_rt_test(RuntimeTestArgs {
        test_fwid: Some(default_rt_fwid()),
        security_state: Some(production_security_state()),
        production_state: Some(RuntimeProductionArgs {
            fw_svn: 3,
            ..Default::default()
        }),
        test_image_options: Some(make_image_options(8, Some(0x1))),
        anti_rollback_disable: true,
        ..Default::default()
    });

    assert_rt_alias_svn_claims(
        &mut model,
        8,
        FwSvnInfo {
            fw_min_svn: 8,
            fw_fuse_svn: 3,
            fw_soft_arb_svn: 0,
        },
    );

    if !rom_supports_soft_arb_svn() {
        return;
    }

    let req = make_increase_soft_arb_svn_req(5);
    let err = model
        .mailbox_execute(u32::from(CommandId::INCREASE_FW_SOFT_ARB_SVN), &req)
        .unwrap_err();
    assert_error(
        &mut model,
        CaliptraError::RUNTIME_SOFT_ARB_SVN_DISABLED,
        err,
    );
    assert!(!model.soc_ifc().cptra_reset_reason().read().fw_upd_reset());
}
