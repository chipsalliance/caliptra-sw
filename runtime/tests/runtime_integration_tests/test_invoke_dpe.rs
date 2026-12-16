// Licensed under the Apache-2.0 license.

use crate::common::{
    execute_dpe_cmd, get_rt_alias_cert, run_rt_test, DpeResult, RuntimeTestArgs, TEST_DIGEST,
    TEST_LABEL,
};
use caliptra_api::{
    mailbox::{CommandId, FwInfoResp, ReallocateDpeContextLimitsReq},
    SocManager,
};
use caliptra_builder::{
    firmware::{APP_WITH_UART, FMC_WITH_UART},
    ImageOptions,
};
use caliptra_common::mailbox_api::{InvokeDpeReq, InvokeDpeResp, MailboxReq, MailboxReqHeader};
use caliptra_drivers::CaliptraError;
use caliptra_hw_model::{HwModel, ModelError};
use caliptra_runtime::{CaliptraDpeProfile, RtBootStatus, DPE_SUPPORT, VENDOR_ID, VENDOR_SKU};
use cms::{
    cert::x509::der::{Decode, Encode},
    content_info::{CmsVersion, ContentInfo},
    signed_data::{SignedData, SignerIdentifier},
};
use dpe::{
    commands::{
        CertifyKeyCommand, CertifyKeyFlags, CertifyKeyP384Cmd, Command, CommandHdr,
        DeriveContextCmd, DeriveContextFlags, GetCertificateChainCmd, GetProfileCmd, InitCtxCmd,
        RotateCtxCmd, RotateCtxFlags, SignFlags, SignP384Cmd,
    },
    context::ContextHandle,
    error::DpeErrorCode,
    response::{CertifyKeyResp, Response, ResponseHdr, SignResp},
    tci::TciMeasurement,
    TCI_SIZE,
};
use dpe_runtime_1_2::commands::{
    DeriveContextCmd as DeriveContextCmdV1, DeriveContextFlags as DeriveContextFlagsV1,
};
use dpe_runtime_1_2::context::ContextHandle as ContextHandleV1;
use openssl::{
    bn::BigNum,
    ec::{EcGroup, EcKey},
    ecdsa::EcdsaSig,
    nid::Nid,
    x509::X509,
};
use sha2::{Digest, Sha384};
use x509_parser::{nom::Parser, prelude::*};
use zerocopy::{FromBytes, IntoBytes, TryFromBytes};

const PROFILE: CaliptraDpeProfile = CaliptraDpeProfile::Ecc384;

#[test]
fn test_invoke_dpe_get_profile_cmd() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    model.step_until(|m| {
        m.soc_ifc().cptra_boot_status().read() == u32::from(RtBootStatus::RtReadyForCommands)
    });

    let mut cmd: Command<'_> = Command::GetProfile(&GetProfileCmd);
    let resp = execute_dpe_cmd(PROFILE, &mut model, &mut cmd, DpeResult::Success);
    let Some(Response::GetProfile(profile)) = resp else {
        panic!("Wrong response type!");
    };
    assert_eq!(profile.resp_hdr.profile, PROFILE.into());
    assert_eq!(profile.vendor_id, VENDOR_ID);
    assert_eq!(profile.vendor_sku, VENDOR_SKU);
    assert_eq!(profile.flags, DPE_SUPPORT.bits());
    assert_eq!(profile.max_tci_nodes, 32);
}

#[test]
fn test_invoke_dpe_size_too_big() {
    // Test with data_size too big.
    let mut cmd = MailboxReq::InvokeDpeCommand(InvokeDpeReq {
        hdr: MailboxReqHeader { chksum: 0 },
        data_size: InvokeDpeReq::DATA_MAX_SIZE as u32 + 1,
        data: [0u8; InvokeDpeReq::DATA_MAX_SIZE],
    });
    assert_eq!(
        cmd.populate_chksum(),
        Err(CaliptraError::RUNTIME_MAILBOX_API_REQUEST_DATA_LEN_TOO_LARGE)
    );
}

#[test]
fn test_invoke_dpe_get_certificate_chain_cmd() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    model.step_until(|m| {
        m.soc_ifc().cptra_boot_status().read() == u32::from(RtBootStatus::RtReadyForCommands)
    });

    let get_cert_chain_cmd = GetCertificateChainCmd {
        offset: 0,
        size: 2048,
    };
    let resp = execute_dpe_cmd(
        PROFILE,
        &mut model,
        &mut Command::GetCertificateChain(&get_cert_chain_cmd),
        DpeResult::Success,
    );
    let Some(Response::GetCertificateChain(cert_chain)) = resp else {
        panic!("Wrong response type!");
    };

    assert_eq!(cert_chain.certificate_size, 2048);
    assert_ne!([0u8; 2048], cert_chain.certificate_chain);
}

#[test]
fn test_invoke_dpe_sign_and_certify_key_cmds() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    let sign_cmd = SignP384Cmd {
        handle: ContextHandle::default(),
        label: TEST_LABEL,
        flags: SignFlags::empty(),
        digest: TEST_DIGEST,
    };
    let sign_resp = execute_dpe_cmd(
        PROFILE,
        &mut model,
        &mut Command::from(&sign_cmd),
        DpeResult::Success,
    )
    .unwrap();

    let certify_key_cmd = CertifyKeyP384Cmd {
        handle: ContextHandle::default(),
        label: TEST_LABEL,
        flags: CertifyKeyFlags::empty(),
        format: CertifyKeyCommand::FORMAT_X509,
    };
    let certify_key_resp = execute_dpe_cmd(
        PROFILE,
        &mut model,
        &mut Command::from(&certify_key_cmd),
        DpeResult::Success,
    )
    .unwrap();

    match (sign_resp, certify_key_resp) {
        (
            Response::Sign(SignResp::P384(sign_resp)),
            Response::CertifyKey(CertifyKeyResp::P384(certify_key_resp)),
        ) => {
            let sig = EcdsaSig::from_private_components(
                BigNum::from_slice(&sign_resp.sig_r).unwrap(),
                BigNum::from_slice(&sign_resp.sig_s).unwrap(),
            )
            .unwrap();

            let ecc_pub_key = EcKey::from_public_key_affine_coordinates(
                &EcGroup::from_curve_name(Nid::SECP384R1).unwrap(),
                &BigNum::from_slice(&certify_key_resp.header.derived_pubkey_x).unwrap(),
                &BigNum::from_slice(&certify_key_resp.header.derived_pubkey_y).unwrap(),
            )
            .unwrap();
            assert!(sig.verify(TEST_DIGEST.as_slice(), &ecc_pub_key).unwrap());
        }
        _ => panic!("Wrong response type!"),
    }
}

#[test]
fn test_invoke_dpe_asymmetric_sign() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    model.step_until(|m| {
        m.soc_ifc().cptra_boot_status().read() == u32::from(RtBootStatus::RtReadyForCommands)
    });

    let sign_cmd = SignP384Cmd {
        handle: ContextHandle::default(),
        label: TEST_LABEL,
        flags: SignFlags::empty(),
        digest: TEST_DIGEST,
    };
    let resp = execute_dpe_cmd(
        PROFILE,
        &mut model,
        &mut Command::from(&sign_cmd),
        DpeResult::Success,
    );
    match resp {
        Some(Response::Sign(SignResp::P384(sign_resp))) => {
            assert_ne!(sign_resp.sig_r, [0u8; 48]);
            assert_ne!(sign_resp.sig_s, [0u8; 48]);
        }
        _ => panic!("Wrong response type!"),
    }
}

#[test]
fn test_dpe_header_error_code() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    model.step_until(|m| {
        m.soc_ifc().cptra_boot_status().read() == u32::from(RtBootStatus::RtReadyForCommands)
    });

    // cannot initialize non-simulation contexts so expect DPE cmd to fail
    let init_ctx_cmd = InitCtxCmd::new_use_default();
    let resp = execute_dpe_cmd(
        PROFILE,
        &mut model,
        &mut Command::InitCtx(&init_ctx_cmd),
        DpeResult::DpeCmdFailure,
    );
    let Some(Response::Error(hdr)) = resp else {
        panic!("Wrong response type!");
    };
    assert_eq!(
        hdr.status,
        DpeErrorCode::ArgumentNotSupported.get_error_code()
    );
}

#[test]
fn test_invoke_dpe_certify_key_csr() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    model.step_until(|m| {
        m.soc_ifc().cptra_boot_status().read() == u32::from(RtBootStatus::RtReadyForCommands)
    });

    let certify_key_cmd = CertifyKeyP384Cmd {
        handle: ContextHandle::default(),
        label: TEST_LABEL,
        flags: CertifyKeyFlags::empty(),
        format: CertifyKeyCommand::FORMAT_CSR,
    };
    let resp = execute_dpe_cmd(
        PROFILE,
        &mut model,
        &mut Command::from(&certify_key_cmd),
        DpeResult::Success,
    );
    let Some(Response::CertifyKey(certify_key_resp)) = resp else {
        panic!("Wrong response type!");
    };

    let rt_resp = get_rt_alias_cert(&mut model);
    let rt_cert: X509 = X509::from_der(&rt_resp.data[..rt_resp.data_size as usize]).unwrap();

    // parse CMS ContentInfo
    let content_info = ContentInfo::from_der(certify_key_resp.cert().unwrap()).unwrap();
    // parse SignedData
    let mut signed_data = SignedData::from_der(&content_info.content.to_der().unwrap()).unwrap();
    assert_eq!(signed_data.version, CmsVersion::V3);

    // validate signer infos
    let signer_infos = signed_data.signer_infos.0;
    // ensure there is only 1 signer info
    assert_eq!(signer_infos.len(), 1);
    let signer_info = signer_infos.get(0).unwrap();
    assert_eq!(signer_info.version, CmsVersion::V3);

    // validate signer identifier
    let sid = &signer_info.sid;
    match sid {
        SignerIdentifier::SubjectKeyIdentifier(subject_key_identifier) => {
            // skip first two bytes - first byte is 0x4 der encoding byte and second byte is size byte
            let cert_ski = &subject_key_identifier.0.as_bytes()[2..];
            let ski = rt_cert.subject_key_id().unwrap().as_slice();
            assert_eq!(cert_ski, ski);
        }
        _ => panic!("Error: Signer Identifier is not SubjectKeyIdentifier!"),
    };

    // parse encapsulated content info
    let econtent_info = &mut signed_data.encap_content_info;
    // skip first 4 explicit encoding bytes
    let econtent = &econtent_info.econtent.as_mut().unwrap().to_der().unwrap()[4..];

    // validate csr signature with the alias key
    let mut hasher = Sha384::new();
    hasher.update(econtent);
    let csr_digest = hasher.finalize();
    let alias_key = rt_cert.public_key().unwrap().ec_key().unwrap();
    let csr_sig = EcdsaSig::from_der(signer_info.signature.as_bytes()).unwrap();
    assert!(csr_sig.verify(&csr_digest, &alias_key).unwrap());
}

#[test]
fn test_invoke_dpe_rotate_context() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    model.step_until(|m| {
        m.soc_ifc().cptra_boot_status().read() == u32::from(RtBootStatus::RtReadyForCommands)
    });

    let rotate_ctx_cmd = RotateCtxCmd {
        handle: ContextHandle::default(),
        flags: RotateCtxFlags::empty(),
    };

    let resp = execute_dpe_cmd(
        PROFILE,
        &mut model,
        &mut Command::RotateCtx(&rotate_ctx_cmd),
        DpeResult::Success,
    );
    let Some(Response::RotateCtx(rotate_ctx_resp)) = resp else {
        panic!("Wrong response type!");
    };

    assert!(!rotate_ctx_resp.handle.is_default());

    let rotate_ctx_cmd = RotateCtxCmd {
        handle: rotate_ctx_resp.handle,
        flags: RotateCtxFlags::TARGET_IS_DEFAULT,
    };

    let resp = execute_dpe_cmd(
        PROFILE,
        &mut model,
        &mut Command::RotateCtx(&rotate_ctx_cmd),
        DpeResult::Success,
    );
    let Some(Response::RotateCtx(rotate_ctx_resp)) = resp else {
        panic!("Wrong response type!");
    };

    assert!(rotate_ctx_resp.handle.is_default());
}

fn check_dice_extension_criticality(cert: &[u8], expected_criticality: bool) {
    let mut parser = X509CertificateParser::new().with_deep_parse_extensions(true);
    let Ok((_, cert)) = parser.parse(cert) else {
        panic!("Could not parse x509 certificate from CertifyKey!");
    };
    for extension in cert.iter_extensions() {
        // Unknown extensions are DICE extensions, and they should match the
        // criticality set by the DPE instance.
        if extension.parsed_extension().unsupported() {
            assert_eq!(extension.critical, expected_criticality);
        }
    }
}

#[test]
fn test_invoke_dpe_certify_key_with_non_critical_dice_extensions() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    let certify_key_cmd = CertifyKeyP384Cmd {
        handle: ContextHandle::default(),
        label: TEST_LABEL,
        flags: CertifyKeyFlags::empty(),
        format: CertifyKeyCommand::FORMAT_X509,
    };
    let resp = execute_dpe_cmd(
        PROFILE,
        &mut model,
        &mut Command::from(&certify_key_cmd),
        DpeResult::Success,
    );
    let Some(Response::CertifyKey(resp)) = resp else {
        panic!("Wrong response type!");
    };
    check_dice_extension_criticality(resp.cert().unwrap(), false);
}

#[test]
fn test_invoke_dpe_export_cdi_with_non_critical_dice_extensions() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    model.step_until(|m| {
        m.soc_ifc().cptra_boot_status().read() == u32::from(RtBootStatus::RtReadyForCommands)
    });

    let derive_ctx_cmd = DeriveContextCmd {
        handle: ContextHandle::default(),
        data: TciMeasurement([0; TCI_SIZE]),
        flags: DeriveContextFlags::EXPORT_CDI | DeriveContextFlags::CREATE_CERTIFICATE,
        tci_type: 0,
        target_locality: 0,
        ..Default::default()
    };
    let resp = execute_dpe_cmd(
        PROFILE,
        &mut model,
        &mut Command::DeriveContext(&derive_ctx_cmd),
        DpeResult::Success,
    );

    let Some(Response::DeriveContextExportedCdi(resp)) = resp else {
        panic!("expected derive context resp!");
    };
    check_dice_extension_criticality(
        &resp.new_certificate[..resp.header.certificate_size.try_into().unwrap()],
        false,
    );
}

#[test]
fn test_export_cdi_attestation_not_disabled_after_update_reset() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    let derive_ctx_cmd = DeriveContextCmd {
        handle: ContextHandle::default(),
        data: TciMeasurement([0; TCI_SIZE]),
        flags: DeriveContextFlags::EXPORT_CDI
            | DeriveContextFlags::CREATE_CERTIFICATE
            | DeriveContextFlags::RETAIN_PARENT_CONTEXT,
        tci_type: 0,
        target_locality: 0,
        ..Default::default()
    };

    let _ = execute_dpe_cmd(
        PROFILE,
        &mut model,
        &mut Command::DeriveContext(&derive_ctx_cmd),
        DpeResult::Success,
    );

    // trigger update reset to same firmware
    let updated_fw_image = caliptra_builder::build_and_sign_image(
        &FMC_WITH_UART,
        &APP_WITH_UART,
        ImageOptions::default(),
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    model
        .mailbox_execute(u32::from(CommandId::FIRMWARE_LOAD), &updated_fw_image)
        .unwrap();

    // check attestation is not disabled via FW_INFO
    let payload = MailboxReqHeader {
        chksum: caliptra_common::checksum::calc_checksum(u32::from(CommandId::FW_INFO), &[]),
    };
    let resp = model
        .mailbox_execute(u32::from(CommandId::FW_INFO), payload.as_bytes())
        .unwrap()
        .unwrap();
    let info = FwInfoResp::read_from_bytes(resp.as_slice()).unwrap();
    assert_eq!(info.attestation_disabled, 0);
}

#[test]
fn test_export_cdi_destroyed_root_context() {
    let mut model = run_rt_test(RuntimeTestArgs::default());
    // You probably want to retain the parent context, otherwise the whole DPE chain _may be
    // destroyed.
    //
    // This test case exercises that runtime cannot find the root context if the chain is
    // destroyed.
    let derive_ctx_cmd = DeriveContextCmd {
        handle: ContextHandle::default(),
        data: TciMeasurement([0; TCI_SIZE]),
        flags: DeriveContextFlags::EXPORT_CDI | DeriveContextFlags::CREATE_CERTIFICATE,
        tci_type: 0,
        target_locality: 0,
        ..Default::default()
    };

    let _ = execute_dpe_cmd(
        PROFILE,
        &mut model,
        &mut Command::DeriveContext(&derive_ctx_cmd),
        DpeResult::Success,
    );

    // trigger update reset to same firmware
    let updated_fw_image = caliptra_builder::build_and_sign_image(
        &FMC_WITH_UART,
        &APP_WITH_UART,
        ImageOptions::default(),
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    model
        .mailbox_execute(u32::from(CommandId::FIRMWARE_LOAD), &updated_fw_image)
        .unwrap();

    let payload = MailboxReqHeader {
        chksum: caliptra_common::checksum::calc_checksum(u32::from(CommandId::FW_INFO), &[]),
    };
    let resp = model
        .mailbox_execute(u32::from(CommandId::FW_INFO), payload.as_bytes())
        .unwrap_err();
    assert_eq!(
        resp,
        ModelError::MailboxCmdFailed(CaliptraError::RUNTIME_UNABLE_TO_FIND_DPE_ROOT_CONTEXT.into())
    );
}

#[test]
fn test_certify_key_with_max_contexts() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    // Set the limit to 32 so we don't have to deal with the PL1 locality
    model
        .mailbox_execute_req(ReallocateDpeContextLimitsReq {
            pl0_context_limit: 32,
            ..Default::default()
        })
        .unwrap();

    let base_derive_context_cmd = DeriveContextCmd {
        flags: DeriveContextFlags::MAKE_DEFAULT | DeriveContextFlags::INPUT_ALLOW_X509,
        ..Default::default()
    };

    // Fill PL0 contexts
    let max_after_init_contexts = 32 - 2;
    for i in 0..max_after_init_contexts {
        let cmd = DeriveContextCmd {
            tci_type: i + 1,
            ..base_derive_context_cmd
        };
        let _ = execute_dpe_cmd(
            PROFILE,
            &mut model,
            &mut Command::DeriveContext(&cmd),
            DpeResult::Success,
        );
    }

    // Trigger failure by trying to derive one more context to PL0
    let _ = execute_dpe_cmd(
        PROFILE,
        &mut model,
        &mut Command::DeriveContext(&base_derive_context_cmd),
        DpeResult::MboxCmdFailure(CaliptraError::RUNTIME_PL0_USED_DPE_CONTEXT_THRESHOLD_REACHED),
    );

    // Make sure we can get certificates and CSRs
    let formats = [
        CertifyKeyCommand::FORMAT_X509,
        CertifyKeyCommand::FORMAT_CSR,
    ];
    for format in formats {
        let certify_key_cmd = CertifyKeyP384Cmd {
            handle: ContextHandle::default(),
            label: TEST_LABEL,
            flags: CertifyKeyFlags::empty(),
            format,
        };

        let _ = execute_dpe_cmd(
            PROFILE,
            &mut model,
            &mut Command::from(&certify_key_cmd),
            DpeResult::Success,
        );
    }
}

/// Sends a legacy (DPE 1.2 / no SVN field) DeriveContext command through INVOKE_DPE and returns
/// the raw DPE response bytes.
fn execute_derive_context_v1(
    model: &mut caliptra_hw_model::DefaultHwModel,
    cmd: &DeriveContextCmdV1,
) -> Vec<u8> {
    let mut cmd_data = [0u8; InvokeDpeReq::DATA_MAX_SIZE];
    let cmd_hdr = CommandHdr::new(PROFILE.into(), Command::DERIVE_CONTEXT);
    let cmd_hdr_buf = cmd_hdr.as_bytes();
    cmd_data[..cmd_hdr_buf.len()].copy_from_slice(cmd_hdr_buf);
    let dpe_cmd_buf = cmd.as_bytes();
    cmd_data[cmd_hdr_buf.len()..cmd_hdr_buf.len() + dpe_cmd_buf.len()].copy_from_slice(dpe_cmd_buf);
    let mut mbox_cmd = MailboxReq::InvokeDpeCommand(InvokeDpeReq {
        hdr: MailboxReqHeader { chksum: 0 },
        data: cmd_data,
        data_size: (cmd_hdr_buf.len() + dpe_cmd_buf.len()) as u32,
    });
    mbox_cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::INVOKE_DPE),
            mbox_cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("We should have received a response");

    assert!(resp.len() <= std::mem::size_of::<InvokeDpeResp>());
    let mut resp_hdr = InvokeDpeResp::default();
    resp_hdr.as_mut_bytes()[..resp.len()].copy_from_slice(&resp);

    assert!(caliptra_common::checksum::verify_checksum(
        resp_hdr.hdr.chksum,
        0x0,
        &resp[core::mem::size_of_val(&resp_hdr.hdr.chksum)..],
    ));

    resp_hdr.data[..resp_hdr.data_size as usize].to_vec()
}

fn assert_dpe_status(resp_bytes: &[u8], expected: DpeErrorCode) {
    let (hdr, _) = ResponseHdr::try_read_from_prefix(resp_bytes).unwrap();
    assert_eq!(hdr.status, expected.get_error_code());
}

/// Returns the public key derived from the default context. Used to detect measurement changes.
fn default_context_pubkey(model: &mut caliptra_hw_model::DefaultHwModel) -> [u8; 48] {
    let certify_key_cmd = CertifyKeyP384Cmd {
        handle: ContextHandle::default(),
        label: TEST_LABEL,
        flags: CertifyKeyFlags::empty(),
        format: CertifyKeyCommand::FORMAT_CSR,
    };
    let resp = execute_dpe_cmd(
        PROFILE,
        model,
        &mut Command::from(&certify_key_cmd),
        DpeResult::Success,
    );
    let Some(Response::CertifyKey(CertifyKeyResp::P384(resp))) = resp else {
        panic!("Wrong response type!");
    };
    resp.header.derived_pubkey_x
}

/// Creates a new default child context the way a legacy (DPE 1.2) caller would, i.e. without
/// ALLOW_RECURSIVE, which did not exist in DPE 1.2.
fn derive_default_child_v1(model: &mut caliptra_hw_model::DefaultHwModel) {
    let derive_ctx_cmd = DeriveContextCmdV1 {
        handle: ContextHandleV1::default(),
        data: [1; TCI_SIZE],
        flags: DeriveContextFlagsV1::MAKE_DEFAULT,
        tci_type: u32::from_be_bytes(*b"SOCR"),
        target_locality: 0,
    };
    let resp = execute_derive_context_v1(model, &derive_ctx_cmd);
    assert_dpe_status(&resp, DpeErrorCode::NoError);
}

/// Recursively extends the default context with a legacy (DPE 1.2) DeriveContext command.
fn recursive_extend_default_v1(model: &mut caliptra_hw_model::DefaultHwModel) {
    let derive_ctx_cmd = DeriveContextCmdV1 {
        handle: ContextHandleV1::default(),
        data: [2; TCI_SIZE],
        flags: DeriveContextFlagsV1::RECURSIVE,
        tci_type: u32::from_be_bytes(*b"SOCR"),
        target_locality: 0,
    };
    let resp = execute_derive_context_v1(model, &derive_ctx_cmd);
    assert_dpe_status(&resp, DpeErrorCode::NoError);
}

/// Legacy callers (DPE 1.2) have no ALLOW_RECURSIVE flag, so contexts they create must still
/// accept RECURSIVE updates. See https://github.com/chipsalliance/caliptra-sw/issues/4585.
#[test]
fn test_invoke_dpe_derive_context_v1_recursive() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    model.step_until(|m| {
        m.soc_ifc().cptra_boot_status().read() == u32::from(RtBootStatus::RtReadyForCommands)
    });

    derive_default_child_v1(&mut model);
    let pubkey_before = default_context_pubkey(&mut model);

    recursive_extend_default_v1(&mut model);
    let pubkey_after = default_context_pubkey(&mut model);

    assert_ne!(pubkey_before, pubkey_after);
}

/// Same as `test_invoke_dpe_derive_context_v1_recursive`, but the recursive update happens after
/// an update reset, matching SoC ROMs that re-measure on update reset.
#[test]
fn test_invoke_dpe_derive_context_v1_recursive_after_update_reset() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    model.step_until(|m| {
        m.soc_ifc().cptra_boot_status().read() == u32::from(RtBootStatus::RtReadyForCommands)
    });

    derive_default_child_v1(&mut model);
    let pubkey_before = default_context_pubkey(&mut model);

    // trigger update reset to same firmware
    let updated_fw_image = caliptra_builder::build_and_sign_image(
        &FMC_WITH_UART,
        &APP_WITH_UART,
        ImageOptions::default(),
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    model
        .mailbox_execute(u32::from(CommandId::FIRMWARE_LOAD), &updated_fw_image)
        .unwrap();
    model.step_until(|m| {
        m.soc_ifc().cptra_boot_status().read() == u32::from(RtBootStatus::RtReadyForCommands)
    });

    recursive_extend_default_v1(&mut model);
    let pubkey_after = default_context_pubkey(&mut model);

    assert_ne!(pubkey_before, pubkey_after);
}

#[test]
fn test_invoke_dpe_derive_context_without_svn() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    model.step_until(|m| {
        m.soc_ifc().cptra_boot_status().read() == u32::from(RtBootStatus::RtReadyForCommands)
    });

    let derive_ctx_cmd = DeriveContextCmdV1 {
        flags: DeriveContextFlagsV1::EXPORT_CDI | DeriveContextFlagsV1::CREATE_CERTIFICATE,
        handle: ContextHandleV1::default(),
        data: [0; TCI_SIZE],
        tci_type: 0,
        target_locality: 0,
    };

    let resp_bytes = execute_derive_context_v1(&mut model, &derive_ctx_cmd);
    let resp_bytes = resp_bytes.as_slice();
    let v2_cmd = DeriveContextCmd {
        handle: ContextHandle(derive_ctx_cmd.handle.0),
        data: TciMeasurement(derive_ctx_cmd.data),
        flags: DeriveContextFlags(derive_ctx_cmd.flags.bits()),
        tci_type: derive_ctx_cmd.tci_type,
        target_locality: derive_ctx_cmd.target_locality,
        svn: 0,
    };
    let parsed_resp =
        Response::try_read_from_bytes(&Command::DeriveContext(&v2_cmd), resp_bytes).unwrap();

    let Response::DeriveContextExportedCdi(_) = parsed_resp else {
        panic!("expected derive context exported cdi resp!");
    };
}
