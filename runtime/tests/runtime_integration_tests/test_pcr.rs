// Licensed under the Apache-2.0 license

use crate::common::{
    get_ecc_fmc_alias_cert, get_mldsa_fmc_alias_cert, run_rt_test, RuntimeTestArgs,
};
use caliptra_api::SocManager;

use caliptra_common::mailbox_api::{
    CommandId, ExtendPcrReq, GetPcrLogResp, IncrementPcrResetCounterReq, MailboxReq,
    MailboxReqHeader, QuotePcrsEcc384Req, QuotePcrsEcc384Resp, QuotePcrsMldsa87Req,
    QuotePcrsMldsa87Resp,
};
use caliptra_drivers::{PcrId, PcrLogArray};
use caliptra_error::CaliptraError;
use caliptra_hw_model::{DefaultHwModel, HwModel, ModelError};
use ml_dsa::signature::Verifier;
use ml_dsa::{MlDsa87, Signature, VerifyingKey};
use openssl::{
    bn::BigNum,
    ecdsa::EcdsaSig,
    hash::{Hasher, MessageDigest},
    x509::X509,
};
use spki::DecodePublicKey;
use x509_cert::certificate::Certificate;
use x509_cert::der::{Decode, Encode};
use zerocopy::{FromBytes, IntoBytes};

fn extend_pcr(current: &[u8; 48], data: &[u8; 48]) -> [u8; 48] {
    let mut h = Hasher::new(MessageDigest::sha384()).unwrap();
    let _ = h.update(current);
    let _ = h.update(data);
    let res = h.finish().unwrap();
    res.as_bytes().try_into().unwrap()
}

// Every byte differs, so the digest depends on the order the nonce is hashed in.
const QUOTE_NONCE: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];

/// Returns the SHA2-512 digest that a PCR quote signs: the PCRs followed by the nonce, with the
/// 4-byte words of the nonce in reverse order.
fn pcr_quote_digest(pcrs: &[[u8; 48]; 32], nonce: &[u8; 32]) -> [u8; 64] {
    let mut h = Hasher::new(MessageDigest::sha512()).unwrap();
    pcrs.iter().for_each(|x| h.update(x).unwrap());
    nonce
        .chunks_exact(4)
        .rev()
        .for_each(|x| h.update(x).unwrap());
    h.finish().unwrap().as_bytes().try_into().unwrap()
}

#[test]
fn test_pcr_quote_ecc() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    const RESET_PCR: u32 = 7;

    model.step_until(|m| m.soc_mbox().status().read().mbox_fsm_ps().mbox_idle());

    let mut cmd = MailboxReq::IncrementPcrResetCounter(IncrementPcrResetCounterReq {
        hdr: MailboxReqHeader { chksum: 0 },
        index: RESET_PCR,
    });
    cmd.populate_chksum().unwrap();

    let _ = model
        .mailbox_execute(
            u32::from(CommandId::INCREMENT_PCR_RESET_COUNTER),
            cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .unwrap();

    let mut cmd = MailboxReq::QuotePcrsEcc384(QuotePcrsEcc384Req {
        hdr: MailboxReqHeader { chksum: 0 },
        nonce: QUOTE_NONCE,
    });
    cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::QUOTE_PCRS_ECC384),
            cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .unwrap();

    let resp = QuotePcrsEcc384Resp::read_from_bytes(resp.as_slice()).unwrap();

    // Compute the digest and compare to mailbox result
    assert_eq!(resp.nonce, QUOTE_NONCE);
    let digest = pcr_quote_digest(&resp.pcrs, &QUOTE_NONCE);
    assert_eq!(resp.digest, &digest[..48]);

    let pcr7_reset_counter: u32 = resp.reset_ctrs[usize::try_from(RESET_PCR).unwrap()];
    // See if incrementing the reset counter worked
    assert_eq!(pcr7_reset_counter, 1);

    // verify signature
    let big_r = BigNum::from_slice(&resp.signature_r).unwrap();
    let big_s = BigNum::from_slice(&resp.signature_s).unwrap();
    let sig = EcdsaSig::from_private_components(big_r, big_s).unwrap();

    let fmc_resp = get_ecc_fmc_alias_cert(&mut model);
    let fmc_cert: X509 = X509::from_der(&fmc_resp.data[..fmc_resp.data_size as usize]).unwrap();
    let pkey = fmc_cert.public_key().unwrap().ec_key().unwrap();
    assert!(sig.verify(&resp.digest, &pkey).unwrap());
}

#[test]
fn test_pcr_quote_mldsa() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    const RESET_PCR: u32 = 7;

    model.step_until(|m| m.soc_mbox().status().read().mbox_fsm_ps().mbox_idle());

    let mut cmd = MailboxReq::IncrementPcrResetCounter(IncrementPcrResetCounterReq {
        hdr: MailboxReqHeader { chksum: 0 },
        index: RESET_PCR,
    });
    cmd.populate_chksum().unwrap();

    let _ = model
        .mailbox_execute(
            u32::from(CommandId::INCREMENT_PCR_RESET_COUNTER),
            cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .unwrap();

    let mut cmd = MailboxReq::QuotePcrsMldsa87(QuotePcrsMldsa87Req {
        hdr: MailboxReqHeader { chksum: 0 },
        nonce: QUOTE_NONCE,
    });
    cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::QUOTE_PCRS_MLDSA87),
            cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .unwrap();

    let resp = QuotePcrsMldsa87Resp::read_from_bytes(resp.as_slice()).unwrap();

    // Compute the digest and compare to mailbox result
    assert_eq!(resp.nonce, QUOTE_NONCE);
    let mut digest = pcr_quote_digest(&resp.pcrs, &QUOTE_NONCE);

    // Reverse the sequence of bytes in the digest.
    // This is the byte order Caliptra hardware uses for MLDSA signing the PCR digest.
    digest.reverse();
    assert_eq!(resp.digest, digest);

    let pcr7_reset_counter: u32 = resp.reset_ctrs[usize::try_from(RESET_PCR).unwrap()];
    // See if incrementing the reset counter worked
    assert_eq!(pcr7_reset_counter, 1);

    // verify signature
    let fmc_resp = get_mldsa_fmc_alias_cert(&mut model);
    let cert = Certificate::from_der(&fmc_resp.data[..fmc_resp.data_size as usize]).unwrap();
    let pk_bytes = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .unwrap();
    let pk = VerifyingKey::<MlDsa87>::from_public_key_der(&pk_bytes).unwrap();
    let signature_bytes: [u8; 4627] = resp.signature[..4627].try_into().unwrap();
    let signature = Signature::<MlDsa87>::decode((&signature_bytes).into()).unwrap();
    pk.verify(&resp.digest, &signature).unwrap();
}

fn generate_mailbox_extend_pcr_req(idx: u32, pcr_extension_data: [u8; 48]) -> MailboxReq {
    let mut cmd = MailboxReq::ExtendPcr(ExtendPcrReq {
        hdr: MailboxReqHeader { chksum: 0 },
        pcr_idx: idx,
        data: pcr_extension_data,
    });
    cmd.populate_chksum().unwrap();

    cmd
}

pub fn get_model_pcrs(model: &mut DefaultHwModel) -> [[u8; 48]; 32] {
    let mut cmd = MailboxReq::QuotePcrsEcc384(QuotePcrsEcc384Req {
        hdr: MailboxReqHeader { chksum: 0 },
        nonce: [0u8; 32],
    });
    cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(
            u32::from(CommandId::QUOTE_PCRS_ECC384),
            cmd.as_bytes().unwrap(),
        )
        .unwrap()
        .unwrap();

    QuotePcrsEcc384Resp::read_from_bytes(resp.as_slice())
        .unwrap()
        .pcrs
}

#[test]
fn test_extend_pcr_cmd_multiple_extensions() {
    // 0. Get fresh pcr state and verify
    let mut model = run_rt_test(RuntimeTestArgs::default());
    assert_eq!(get_model_pcrs(&mut model)[4], [0u8; 48]);

    // 1.0 Testing for extension_data [0,...,0]
    let extension_data = [0u8; 48];

    let cmd = generate_mailbox_extend_pcr_req(4, extension_data);
    let res = model.mailbox_execute(u32::from(CommandId::EXTEND_PCR), cmd.as_bytes().unwrap());
    assert!(res.is_ok());

    // 1.1 Checking for PCR values using PCR_QUOTE
    let pcrs = get_model_pcrs(&mut model);
    let pcr = extend_pcr(&[0; 48], &extension_data);
    assert_eq!(pcrs[4], pcr);

    // 1.2 Extending PCR[4] with another [0,..,0] payload
    let cmd = generate_mailbox_extend_pcr_req(4, extension_data);
    let res = model.mailbox_execute(u32::from(CommandId::EXTEND_PCR), cmd.as_bytes().unwrap());

    assert!(res.is_ok());

    // 1.3 Checking for PCR values using PCR_QUOTE
    let pcr = extend_pcr(&pcr, &extension_data);
    let pcrs = get_model_pcrs(&mut model);
    assert_eq!(pcrs[4], pcr);

    // 2.0 Testing for extension data with high entropy
    let extension_data: [u8; 48] = [
        225, 73, 188, 244, 110, 120, 121, 204, 185, 203, 86, 129, 104, 186, 33, 110, 125, 116, 216,
        80, 244, 199, 184, 21, 127, 187, 78, 122, 18, 26, 32, 48, 171, 251, 17, 20, 67, 224, 15,
        81, 144, 232, 190, 103, 213, 7, 199, 148,
    ];

    let cmd = generate_mailbox_extend_pcr_req(4, extension_data);
    let res = model.mailbox_execute(u32::from(CommandId::EXTEND_PCR), cmd.as_bytes().unwrap());
    assert!(res.is_ok());

    // 2.1 Checking for PCR values using PCR_QUOTE
    let pcr = extend_pcr(&pcr, &extension_data);
    let pcrs = get_model_pcrs(&mut model);
    assert_eq!(pcrs[4], pcr);
}

#[test]
fn test_extend_pcr_cmd_invalid_pcr_index() {
    let mut model = run_rt_test(RuntimeTestArgs::default());
    let extension_data: [u8; 48] = [0u8; 48];

    // 3. Invalid PCR index
    let cmd = generate_mailbox_extend_pcr_req(33, extension_data);
    let res = model.mailbox_execute(u32::from(CommandId::EXTEND_PCR), cmd.as_bytes().unwrap());
    assert_eq!(
        res,
        Err(ModelError::MailboxCmdFailed(u32::from(
            CaliptraError::RUNTIME_PCR_INVALID_INDEX
        )))
    );
}

#[test]
fn test_extend_pcr_cmd_reserved_range() {
    let mut model = run_rt_test(RuntimeTestArgs::default());
    let extension_data: [u8; 48] = [0u8; 48];

    // 4. Ensure reserved PCR range
    let reserved_pcrs = [PcrId::PcrId0, PcrId::PcrId1, PcrId::PcrId2, PcrId::PcrId3];
    for test_pcr_index_reserved in reserved_pcrs {
        let cmd = generate_mailbox_extend_pcr_req(test_pcr_index_reserved.into(), extension_data);

        let res = model.mailbox_execute(u32::from(CommandId::EXTEND_PCR), cmd.as_bytes().unwrap());
        assert_eq!(
            res,
            Err(ModelError::MailboxCmdFailed(u32::from(
                CaliptraError::RUNTIME_PCR_RESERVED
            )))
        );
    }
}

#[test]
fn test_extend_pcr31_from_pl0_for_mcu_soc_measurements() {
    let mut model = run_rt_test(RuntimeTestArgs::default());
    let extension_data = [0xa5; 48];
    let current_pcr = get_model_pcrs(&mut model)[PcrId::PcrId31 as usize];

    // The MCU uses its PL0 locality to extend SoC firmware measurements into PCR31.
    let cmd = generate_mailbox_extend_pcr_req(PcrId::PcrId31.into(), extension_data);
    let res = model.mailbox_execute(u32::from(CommandId::EXTEND_PCR), cmd.as_bytes().unwrap());

    assert!(res.is_ok());
    assert_eq!(
        get_model_pcrs(&mut model)[PcrId::PcrId31 as usize],
        extend_pcr(&current_pcr, &extension_data)
    );
}

#[test]
fn test_extend_pcr_cmd_restricted_to_pl0() {
    let mut model = run_rt_test(RuntimeTestArgs::default());
    model.set_axi_user(2);

    for pcr in [PcrId::PcrId4, PcrId::PcrId31] {
        let cmd = generate_mailbox_extend_pcr_req(pcr.into(), [0xa5; 48]);
        let res = model.mailbox_execute(u32::from(CommandId::EXTEND_PCR), cmd.as_bytes().unwrap());

        assert_eq!(
            res,
            Err(ModelError::MailboxCmdFailed(u32::from(
                CaliptraError::RUNTIME_INCORRECT_PAUSER_PRIVILEGE_LEVEL
            )))
        );
    }
}

#[cfg_attr(feature = "fpga_subsystem", ignore)]
#[test]
fn test_extend_pcr_cmd_rejected_without_pl0_pauser() {
    let mut image_opts = caliptra_builder::ImageOptions::default();
    image_opts.vendor_config.pl0_pauser = None;

    let mut model = run_rt_test(RuntimeTestArgs {
        test_image_options: Some(image_opts),
        ..Default::default()
    });
    let cmd = generate_mailbox_extend_pcr_req(PcrId::PcrId31.into(), [0xa5; 48]);

    assert_eq!(
        model.mailbox_execute(u32::from(CommandId::EXTEND_PCR), cmd.as_bytes().unwrap()),
        Err(ModelError::MailboxCmdFailed(u32::from(
            CaliptraError::RUNTIME_INCORRECT_PAUSER_PRIVILEGE_LEVEL
        )))
    );
}

#[test]
fn test_get_pcr_log() {
    let mut model = run_rt_test(RuntimeTestArgs::default());

    let mut cmd = MailboxReq::GetPcrLog(MailboxReqHeader::default());
    cmd.populate_chksum().unwrap();

    let resp = model
        .mailbox_execute(u32::from(CommandId::GET_PCR_LOG), cmd.as_bytes().unwrap())
        .unwrap()
        .unwrap();

    let resp = GetPcrLogResp::read_from_bytes(resp.as_slice()).unwrap();
    let log = PcrLogArray::read_from_bytes(&resp.data[..resp.data_size as usize]);
    assert!(log.is_ok());
}
