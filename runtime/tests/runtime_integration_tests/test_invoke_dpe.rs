// Licensed under the Apache-2.0 license.

#![allow(clippy::result_large_err)]

use crate::common::{
    certify_key, check_dpe_status, execute_dpe_cmd, execute_dpe_cmd_raw, get_boot_dpe_context_info,
    get_rt_alias_ecc384_cert, get_rt_alias_mldsa87_cert, run_rt_test, verify_sign_and_certify_key,
    CertifyKeyCommandNoRef, CreateCertifyKeyCmdArgs, CreateSignCmdArgs, DpeResult, RuntimeTestArgs,
    SignCommandNoRef, TEST_SD_MU, TEST_SD_SHA384,
};
use caliptra_api::{
    mailbox::{AxiResponseInfo, InvokeDpeMldsa87Flags, InvokeDpeMldsa87Req, InvokeDpeResp},
    SocManager,
};
use caliptra_common::mailbox_api::{
    CommandId, FwInfoResp, InvokeDpeReq, MailboxReq, MailboxReqHeader, StashMeasurementReq,
    StashMeasurementResp,
};
use caliptra_dpe::{
    commands::{
        CertifyKeyCommand, Command, DeriveContextCmd, DeriveContextFlags, GetCertificateChainCmd,
        GetProfileCmd, InitCtxCmd, RotateCtxCmd, RotateCtxFlags, SignFlags, SignMldsa87RawCmd,
    },
    context::ContextHandle,
    error::DpeErrorCode,
    response::{Response, SignResp},
};
use caliptra_drivers::CaliptraError;
use caliptra_hw_model::{DefaultHwModel, HwModel, SecurityState};
use caliptra_runtime::{
    CaliptraDpeProfile, RtBootStatus, DPE_SUPPORT, PL0_DPE_ACTIVE_CONTEXT_DEFAULT_THRESHOLD,
    VENDOR_ID, VENDOR_SKU,
};
use cms::{
    cert::x509::der::{Decode, Encode},
    content_info::{CmsVersion, ContentInfo},
    signed_data::{SignedData, SignerIdentifier},
};
use ml_dsa_01::{
    signature::Verifier, EncodedSignature, EncodedVerifyingKey, Signature, VerifyingKey,
};
use openssl::{ecdsa::EcdsaSig, x509::X509};
use sha2::{Digest, Sha384};
use x509_parser::{nom::Parser, prelude::*};
use zerocopy::{FromBytes, IntoBytes};

#[derive(asn1::Asn1Read)]
struct Fwid<'a> {
    pub(crate) _hash_alg: asn1::ObjectIdentifier,
    pub(crate) _digest: &'a [u8],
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
    _svn: Option<u64>,
    #[implicit(4)]
    _layer: Option<u64>,
    #[implicit(5)]
    _index: Option<u64>,
    #[implicit(6)]
    _fwids: Option<asn1::SequenceOf<'a, Fwid<'a>>>,
    #[implicit(7)]
    _flags: Option<asn1::BitString<'a>>,
    #[implicit(8)]
    _vendor_info: Option<&'a [u8]>,
    #[implicit(9)]
    pub tci_type: Option<&'a [u8]>,
    #[implicit(10)]
    _operational_flags_mask: Option<asn1::BitString<'a>>,
    #[implicit(11)]
    _integrity_registers: Option<asn1::SequenceOf<'a, IntegrityRegister<'a>>>,
}

#[test]
fn test_invoke_dpe_get_profile_cmd() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    model.step_until_ready_for_runtime();

    for p in [CaliptraDpeProfile::Ecc384, CaliptraDpeProfile::Mldsa87] {
        let mut cmd = Command::GetProfile(&GetProfileCmd);
        let resp = execute_dpe_cmd(&mut model, p, &mut cmd, DpeResult::Success);
        let Some(Response::GetProfile(profile)) = resp else {
            panic!("Wrong response type!");
        };
        assert_eq!(profile.resp_hdr.profile, p.into());
        assert_eq!(profile.vendor_id, VENDOR_ID);
        assert_eq!(profile.vendor_sku, VENDOR_SKU);
        assert_eq!(profile.flags, DPE_SUPPORT.bits());
        assert_eq!(profile.max_tci_nodes, 64);
    }
}

#[test]
fn test_invoke_dpe_size_too_big() {
    // Test with data_size too big with ECC384.
    let mut cmd = MailboxReq::InvokeDpeEcc384Command(InvokeDpeReq {
        hdr: MailboxReqHeader { chksum: 0 },
        data_size: InvokeDpeReq::DATA_MAX_SIZE as u32 + 1,
        data: [0u8; InvokeDpeReq::DATA_MAX_SIZE],
    });
    assert_eq!(
        cmd.populate_chksum(),
        Err(CaliptraError::RUNTIME_MAILBOX_API_REQUEST_DATA_LEN_TOO_LARGE)
    );
    // Test with data_size too big with MLDSA87.
    let mut cmd = MailboxReq::InvokeDpeMldsa87Command(InvokeDpeMldsa87Req {
        hdr: MailboxReqHeader { chksum: 0 },
        flags: InvokeDpeMldsa87Flags::empty(),
        axi_response: AxiResponseInfo::default(),
        data_size: InvokeDpeMldsa87Req::DATA_MAX_SIZE as u32 + 1,
        data: [0u8; InvokeDpeMldsa87Req::DATA_MAX_SIZE],
    });
    assert_eq!(
        cmd.populate_chksum(),
        Err(CaliptraError::RUNTIME_MAILBOX_API_REQUEST_DATA_LEN_TOO_LARGE)
    );
}

#[test]
fn test_invoke_dpe_mldsa87_raw_sign() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    model.step_until_ready_for_runtime();

    let message = [0x5au8; 148];
    let mut raw_data = [0u8; 1024];
    raw_data[..message.len()].copy_from_slice(&message);
    let sign_cmd = SignMldsa87RawCmd {
        handle: ContextHandle::default(),
        label: [0u8; 48],
        flags: SignFlags::IS_RAW,
        size: message.len() as u32,
        raw_data,
    };
    let mut cmd = Command::from(&sign_cmd);
    let resp =
        execute_dpe_cmd_raw(&mut model, CaliptraDpeProfile::Mldsa87, &mut cmd, None).unwrap();

    check_dpe_status(&resp.data, DpeErrorCode::NoError);
    assert!(matches!(
        Response::try_read_from_bytes(&cmd, &resp.data).unwrap(),
        Response::Sign(SignResp::Mldsa87(_))
    ));
}

#[test]
fn test_invoke_dpe_get_certificate_chain_cmd() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    model.step_until_ready_for_runtime();

    let mut chains = vec![];
    for p in [CaliptraDpeProfile::Ecc384, CaliptraDpeProfile::Mldsa87] {
        let get_cert_chain_cmd = GetCertificateChainCmd {
            offset: 0,
            size: 2048,
        };
        let resp = execute_dpe_cmd(
            &mut model,
            p,
            &mut Command::GetCertificateChain(&get_cert_chain_cmd),
            DpeResult::Success,
        );
        let Some(Response::GetCertificateChain(cert_chain)) = resp else {
            panic!("Wrong response type!");
        };

        assert_eq!(cert_chain.certificate_size, 2048);
        assert_ne!([0u8; 2048], cert_chain.certificate_chain);
        chains.push(cert_chain.certificate_chain);
    }

    // Ensure the two profiles return different certificate chains.
    assert_ne!(chains[0], chains[1]);
}

fn sign_and_certify_key_test_helper(model: &mut DefaultHwModel) {
    for profile in [CaliptraDpeProfile::Ecc384, CaliptraDpeProfile::Mldsa87] {
        let data = match profile {
            CaliptraDpeProfile::Ecc384 => TEST_SD_SHA384,
            CaliptraDpeProfile::Mldsa87 => TEST_SD_MU,
        };
        let sign_cmd = SignCommandNoRef::new(CreateSignCmdArgs {
            profile,
            data: data.clone(),
            ..Default::default()
        });
        let sign_resp = execute_dpe_cmd(
            model,
            profile,
            &mut Command::from(&sign_cmd),
            DpeResult::Success,
        )
        .unwrap();

        let certify_key_cmd = &mut CertifyKeyCommandNoRef::new(CreateCertifyKeyCmdArgs {
            profile,
            format: CertifyKeyCommand::FORMAT_X509,
            ..Default::default()
        });

        let certify_key_resp = certify_key(model, certify_key_cmd).unwrap();

        verify_sign_and_certify_key(
            model,
            profile,
            &sign_resp,
            &certify_key_resp,
            data.as_slice(),
        );
    }
}

#[test]
// This test is the same as test_invoke_dpe_sign_and_certify_key_cmds_with_subsystem on a subsystem FPGA
#[cfg_attr(feature = "fpga_subsystem", ignore)]
fn test_invoke_dpe_sign_and_certify_key_cmds() {
    let mut model = run_rt_test(RuntimeTestArgs::default());
    sign_and_certify_key_test_helper(&mut model);
}

#[test]
#[cfg_attr(feature = "fpga_realtime", ignore)]
fn test_invoke_dpe_sign_and_certify_key_cmds_with_subsystem() {
    let mut model = run_rt_test(RuntimeTestArgs {
        subsystem_mode: true,
        ..Default::default()
    });
    sign_and_certify_key_test_helper(&mut model);
}

#[test]
#[cfg_attr(any(feature = "fpga_realtime", feature = "fpga_subsystem"), ignore)]
fn test_boot_dpe_context_info_with_and_without_fe_measurement() {
    // Core-only models have no MCU ROM; reproduce both MCU ROM measurement layouts.
    for stash_fe in [false, true] {
        let mut model = run_rt_test(RuntimeTestArgs {
            subsystem_mode: true,
            ..Default::default()
        });
        let fe_measurement: [u8; 48] = Sha384::digest(0u32.to_le_bytes()).into();
        if stash_fe {
            let mut cmd = MailboxReq::StashMeasurement(StashMeasurementReq {
                measurement: fe_measurement,
                ..Default::default()
            });
            cmd.populate_chksum().unwrap();
            let resp = model
                .mailbox_execute(
                    u32::from(CommandId::STASH_MEASUREMENT),
                    cmd.as_bytes().unwrap(),
                )
                .unwrap()
                .unwrap();
            assert_eq!(
                StashMeasurementResp::read_from_bytes(&resp)
                    .unwrap()
                    .dpe_result,
                0
            );
        }

        let boot_context = get_boot_dpe_context_info(&mut model);
        assert_eq!(
            boot_context.fe_state_measurement,
            stash_fe.then_some(fe_measurement)
        );
        let recursive = DeriveContextCmd {
            flags: DeriveContextFlags::RECURSIVE,
            tci_type: boot_context.tci_type,
            ..Default::default()
        };
        execute_dpe_cmd(
            &mut model,
            CaliptraDpeProfile::Ecc384,
            &mut Command::from(&recursive),
            DpeResult::Success,
        );

        let init = InitCtxCmd::new_simulation();
        for _ in boot_context.pl0_context_count..PL0_DPE_ACTIVE_CONTEXT_DEFAULT_THRESHOLD {
            execute_dpe_cmd(
                &mut model,
                CaliptraDpeProfile::Ecc384,
                &mut Command::InitCtx(&init),
                DpeResult::Success,
            );
        }
        execute_dpe_cmd(
            &mut model,
            CaliptraDpeProfile::Ecc384,
            &mut Command::InitCtx(&init),
            DpeResult::MboxCmdFailure(
                CaliptraError::RUNTIME_PL0_USED_DPE_CONTEXT_THRESHOLD_REACHED,
            ),
        );
    }
}

#[test]
fn test_certify_key_with_max_contexts() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    // Set the limit to 64 so we don't have to deal with the PL1 locality
    model
        .mailbox_execute_req(caliptra_api::mailbox::ReallocateDpeContextLimitsReq {
            pl0_context_limit: 64,
            ..Default::default()
        })
        .unwrap();

    let base_derive_context_cmd = DeriveContextCmd {
        flags: DeriveContextFlags::MAKE_DEFAULT | DeriveContextFlags::INPUT_ALLOW_X509,
        ..Default::default()
    };

    let max_after_init_contexts = 64 - get_boot_dpe_context_info(&mut model).pl0_context_count;
    for i in 0..max_after_init_contexts {
        let cmd = DeriveContextCmd {
            tci_type: i as u32 + 1,
            ..base_derive_context_cmd
        };
        let _ = execute_dpe_cmd(
            &mut model,
            CaliptraDpeProfile::Ecc384,
            &mut Command::DeriveContext(&cmd),
            DpeResult::Success,
        );
    }

    // Trigger failure by trying to derive one more context to PL0
    let _ = execute_dpe_cmd(
        &mut model,
        CaliptraDpeProfile::Ecc384,
        &mut Command::DeriveContext(&base_derive_context_cmd),
        DpeResult::MboxCmdFailure(CaliptraError::RUNTIME_PL0_USED_DPE_CONTEXT_THRESHOLD_REACHED),
    );

    // Make sure both profiles can get certificates and CSRs
    for profile in [CaliptraDpeProfile::Ecc384, CaliptraDpeProfile::Mldsa87] {
        let formats = [
            CertifyKeyCommand::FORMAT_X509,
            CertifyKeyCommand::FORMAT_CSR,
        ];
        for format in formats {
            let certify_key_cmd = &mut CertifyKeyCommandNoRef::new(CreateCertifyKeyCmdArgs {
                profile,
                format,
                ..Default::default()
            });

            let _ = certify_key(&mut model, certify_key_cmd).unwrap();
        }
    }
}

#[test]
fn test_invoke_dpe_asymmetric_sign() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    model.step_until_ready_for_runtime();

    for profile in [CaliptraDpeProfile::Ecc384, CaliptraDpeProfile::Mldsa87] {
        let data = match profile {
            CaliptraDpeProfile::Ecc384 => TEST_SD_SHA384,
            CaliptraDpeProfile::Mldsa87 => TEST_SD_MU,
        };
        let sign_cmd = SignCommandNoRef::new(CreateSignCmdArgs {
            profile,
            data,
            ..Default::default()
        });
        let resp = execute_dpe_cmd(
            &mut model,
            profile,
            &mut Command::from(&sign_cmd),
            DpeResult::Success,
        );
        match resp {
            Some(Response::Sign(SignResp::P384(sign_resp))) => {
                assert_ne!(sign_resp.sig_r, [0u8; 48]);
                assert_ne!(sign_resp.sig_s, [0u8; 48]);
            }
            Some(Response::Sign(SignResp::Mldsa87(sign_resp))) => {
                assert_ne!(sign_resp.sig, [0u8; 4627]);
            }
            _ => panic!("Wrong response type!"),
        }
    }
}

#[test]
fn test_dpe_header_error_code() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    model.step_until_ready_for_runtime();

    for profile in [CaliptraDpeProfile::Ecc384, CaliptraDpeProfile::Mldsa87] {
        // cannot initialize non-simulation contexts so expect DPE cmd to fail
        let init_ctx_cmd = InitCtxCmd::new_use_default();
        let resp = execute_dpe_cmd(
            &mut model,
            profile,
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
}

#[test]
fn test_invoke_dpe_certify_key_csr() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    model.step_until_ready_for_runtime();

    for profile in [CaliptraDpeProfile::Ecc384, CaliptraDpeProfile::Mldsa87] {
        let certify_key_cmd = &mut CertifyKeyCommandNoRef::new(CreateCertifyKeyCmdArgs {
            profile,
            format: CertifyKeyCommand::FORMAT_CSR,
            ..Default::default()
        });
        let certify_key_resp = certify_key(&mut model, certify_key_cmd).unwrap();

        let rt_resp = match profile {
            CaliptraDpeProfile::Ecc384 => get_rt_alias_ecc384_cert(&mut model),
            CaliptraDpeProfile::Mldsa87 => get_rt_alias_mldsa87_cert(&mut model),
        };
        let rt_cert: X509 = X509::from_der(&rt_resp.data[..rt_resp.data_size as usize]).unwrap();

        // parse CMS ContentInfo
        let content_info = ContentInfo::from_der(certify_key_resp.cert().unwrap()).unwrap();
        // parse SignedData
        let mut signed_data =
            SignedData::from_der(&content_info.content.to_der().unwrap()).unwrap();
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
        match profile {
            CaliptraDpeProfile::Ecc384 => {
                let mut hasher = Sha384::new();
                hasher.update(econtent);
                let csr_digest = hasher.finalize();
                let alias_key = rt_cert.public_key().unwrap().ec_key().unwrap();
                let csr_sig = EcdsaSig::from_der(signer_info.signature.as_bytes()).unwrap();
                assert!(csr_sig.verify(&csr_digest, &alias_key).unwrap());
            }
            CaliptraDpeProfile::Mldsa87 => {
                let alias_key = rt_cert.public_key().unwrap().raw_public_key().unwrap();
                let alias_key: [u8; 2592] = alias_key.try_into().unwrap();
                let alias_key = EncodedVerifyingKey::<ml_dsa_01::MlDsa87>::from(alias_key);
                let alias_key = VerifyingKey::<ml_dsa_01::MlDsa87>::decode(&alias_key);
                let sig_bytes: [u8; 4627] = signer_info.signature.as_bytes().try_into().unwrap();
                let sig =
                    Signature::decode(&EncodedSignature::<ml_dsa_01::MlDsa87>::from(sig_bytes))
                        .unwrap();
                assert!(alias_key.verify(econtent, &sig).is_ok());
            }
        }
    }
}

#[test]
fn test_invoke_dpe_rotate_context() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    model.step_until_ready_for_runtime();

    let rotate_ctx_cmd = RotateCtxCmd {
        handle: ContextHandle::default(),
        flags: RotateCtxFlags::empty(),
    };

    for profile in [CaliptraDpeProfile::Ecc384, CaliptraDpeProfile::Mldsa87] {
        let resp = execute_dpe_cmd(
            &mut model,
            profile,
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
            &mut model,
            profile,
            &mut Command::RotateCtx(&rotate_ctx_cmd),
            DpeResult::Success,
        );
        let Some(Response::RotateCtx(rotate_ctx_resp)) = resp else {
            panic!("Wrong response type!");
        };

        assert!(rotate_ctx_resp.handle.is_default());
    }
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

    for profile in [CaliptraDpeProfile::Ecc384, CaliptraDpeProfile::Mldsa87] {
        let certify_key_cmd = &mut CertifyKeyCommandNoRef::new(CreateCertifyKeyCmdArgs {
            profile,
            format: CertifyKeyCommand::FORMAT_X509,
            ..Default::default()
        });

        let resp = certify_key(&mut model, certify_key_cmd).unwrap();
        check_dice_extension_criticality(resp.cert().unwrap(), false);
    }
}

#[test]
fn test_invoke_dpe_export_cdi_with_non_critical_dice_extensions() {
    // Exporting the CDI destroys the context so we need to run a separate HW model instance
    for profile in [CaliptraDpeProfile::Ecc384, CaliptraDpeProfile::Mldsa87] {
        let mut model = run_rt_test(RuntimeTestArgs::default());

        model.step_until(|m| {
            m.soc_ifc().cptra_boot_status().read() == u32::from(RtBootStatus::RtReadyForCommands)
        });

        let derive_ctx_cmd = DeriveContextCmd {
            flags: DeriveContextFlags::EXPORT_CDI | DeriveContextFlags::CREATE_CERTIFICATE,
            ..Default::default()
        };
        let resp = execute_dpe_cmd(
            &mut model,
            profile,
            &mut Command::from(&derive_ctx_cmd),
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
}

#[test]
fn test_export_cdi_attestation_not_disabled_after_update_reset() {
    // Exporting the CDI destroys the context so we need to run a separate HW model instance
    for profile in [CaliptraDpeProfile::Ecc384, CaliptraDpeProfile::Mldsa87] {
        let mut model = run_rt_test(RuntimeTestArgs {
            security_state: Some(
                *SecurityState::default()
                    .set_device_lifecycle(caliptra_hw_model::DeviceLifecycle::Production)
                    .set_debug_locked(true),
            ),
            ..Default::default()
        });

        let derive_ctx_cmd = DeriveContextCmd {
            flags: DeriveContextFlags::EXPORT_CDI
                | DeriveContextFlags::CREATE_CERTIFICATE
                | DeriveContextFlags::RETAIN_PARENT_CONTEXT,
            ..Default::default()
        };

        let _ = execute_dpe_cmd(
            &mut model,
            profile,
            &mut Command::DeriveContext(&derive_ctx_cmd),
            DpeResult::Success,
        );

        // Triggering a warm reset while a command is being processed will disable attestation.
        for _ in 0..1000 {
            model.step();
        }

        model.warm_reset_flow().unwrap();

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
}

#[test]
fn test_export_cdi_destroyed_root_context() {
    // Exporting the CDI destroys the context so we need to run a separate HW model instance
    for profile in [CaliptraDpeProfile::Ecc384, CaliptraDpeProfile::Mldsa87] {
        let mut model = run_rt_test(RuntimeTestArgs {
            security_state: Some(
                *SecurityState::default()
                    .set_device_lifecycle(caliptra_hw_model::DeviceLifecycle::Production)
                    .set_debug_locked(true),
            ),
            ..Default::default()
        });
        // You probably want to retain the parent context, otherwise the whole DPE chain _may be
        // destroyed.
        //
        // This test case exercises that runtime cannot find the root context if the chain is
        // destroyed.
        let derive_ctx_cmd = DeriveContextCmd {
            flags: DeriveContextFlags::EXPORT_CDI | DeriveContextFlags::CREATE_CERTIFICATE,
            ..Default::default()
        };

        let _ = execute_dpe_cmd(
            &mut model,
            profile,
            &mut Command::DeriveContext(&derive_ctx_cmd),
            DpeResult::Success,
        );

        // Triggering a warm reset while a command is being processed will disable attestation.
        for _ in 0..1000 {
            model.step();
        }

        model.warm_reset_flow().unwrap();

        model.step_until_fatal_error(
            CaliptraError::RUNTIME_UNABLE_TO_FIND_DPE_ROOT_CONTEXT.into(),
            30_000_000,
        );
    }
}

#[test]
#[cfg_attr(feature = "fpga_realtime", ignore)]
fn test_subsystem_response_buffer_limits() {
    let mut model = run_rt_test(RuntimeTestArgs {
        subsystem_mode: true,
        ..Default::default()
    });

    // The ECC384 command should succeed because it can't exceed the size of the mailbox
    let certify_key_cmd = CertifyKeyCommandNoRef::new(CreateCertifyKeyCmdArgs {
        profile: CaliptraDpeProfile::Ecc384,
        ..Default::default()
    });
    let _resp = execute_dpe_cmd(
        &mut model,
        CaliptraDpeProfile::Ecc384,
        &mut Command::from(&certify_key_cmd),
        DpeResult::Success,
    )
    .unwrap();

    // The ML-DSA command should fail because it can easily surpass the size of the mailbox
    let profile = CaliptraDpeProfile::Mldsa87;
    let certify_key_cmd = CertifyKeyCommandNoRef::new(CreateCertifyKeyCmdArgs {
        profile,
        ..Default::default()
    });
    let resp = execute_dpe_cmd_raw(
        &mut model,
        CaliptraDpeProfile::Mldsa87,
        &mut Command::from(&certify_key_cmd),
        None,
    )
    .unwrap();

    let resp_bytes = resp.as_bytes_partial().unwrap();
    check_dpe_status(resp_bytes, DpeErrorCode::InvalidMutRefBuf);

    // Set the AXI size too small to ensure there is an error there too
    let addr = model.staging_physical_address().unwrap();
    let resp = execute_dpe_cmd_raw(
        &mut model,
        CaliptraDpeProfile::Mldsa87,
        &mut Command::from(&certify_key_cmd),
        Some(AxiResponseInfo {
            addr_lo: addr as u32,
            addr_hi: (addr >> 32) as u32,
            max_size: 2 * 1024,
        }),
    )
    .unwrap();

    let resp_bytes = resp.as_bytes_partial().unwrap();
    check_dpe_status(resp_bytes, DpeErrorCode::InvalidMutRefBuf);
}

#[test]
#[cfg_attr(feature = "fpga_realtime", ignore)]
fn test_subsystem_leaf_cert_contains_caliptra_managed_tci_types() {
    let mut model = run_rt_test(RuntimeTestArgs {
        subsystem_mode: true,
        ..Default::default()
    });

    model.step_until_ready_for_runtime();

    for profile in [CaliptraDpeProfile::Ecc384, CaliptraDpeProfile::Mldsa87] {
        let certify_key_cmd = &mut CertifyKeyCommandNoRef::new(CreateCertifyKeyCmdArgs {
            profile,
            format: CertifyKeyCommand::FORMAT_X509,
            ..Default::default()
        });

        let certify_key_resp = certify_key(&mut model, certify_key_cmd).unwrap();

        let cert_bytes = certify_key_resp.cert().unwrap();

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
        let tcb_infos: Vec<TcbInfo> = parsed_tcb_infos.collect();
        for expected_tci_type in [b"RTMR", b"CCIV", b"SOMV", b"SOMO", b"MCFW"] {
            assert_eq!(
                tcb_infos
                    .iter()
                    .filter(|tcb_info| tcb_info.tci_type == Some(expected_tci_type.as_slice()))
                    .count(),
                1
            );
        }
    }
}

#[test]
#[cfg_attr(feature = "fpga_realtime", ignore)]
fn test_invoke_dpe_external_addr() {
    let mut model = run_rt_test(RuntimeTestArgs {
        subsystem_mode: true,
        ..Default::default()
    });

    let certify_key_cmd = CertifyKeyCommandNoRef::new(CreateCertifyKeyCmdArgs::default());

    let external_response_info = {
        let addr = model.staging_physical_address().unwrap() + 1024;
        Some(AxiResponseInfo {
            addr_lo: addr as u32,
            addr_hi: (addr >> 32) as u32,
            max_size: size_of::<InvokeDpeResp>() as u32,
        })
    };
    let _resp = execute_dpe_cmd_raw(
        &mut model,
        CaliptraDpeProfile::Mldsa87,
        &mut Command::from(&certify_key_cmd),
        external_response_info,
    )
    .unwrap();
}
