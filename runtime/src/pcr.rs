/*++

Licensed under the Apache-2.0 license.

File Name:

    pcr.rs

Abstract:

    File contains mailbox commands that deal with PCRs.

--*/

use crate::{mutrefbytes, Drivers};
use caliptra_cfi_derive::cfi_impl_fn;
use caliptra_common::mailbox_api::{
    AlgorithmType, ExtendPcrReq, GetPcrLogResp, IncrementPcrResetCounterReq, MailboxRespHeader,
    QuotePcrsEcc384Req, QuotePcrsEcc384Resp, QuotePcrsMldsa87Req, QuotePcrsMldsa87Resp,
};
use caliptra_drivers::{CaliptraError, CaliptraResult, Mldsa87PubKey, Mldsa87Signature, PcrId};
use zerocopy::{FromBytes, IntoBytes};

pub struct IncrementPcrResetCounterCmd;
impl IncrementPcrResetCounterCmd {
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    #[inline(never)]
    pub(crate) fn execute(drivers: &mut Drivers, cmd_args: &[u8]) -> CaliptraResult<usize> {
        let cmd = IncrementPcrResetCounterReq::ref_from_bytes(cmd_args)
            .map_err(|_| CaliptraError::RUNTIME_INSUFFICIENT_MEMORY)?;

        let index =
            u8::try_from(cmd.index).map_err(|_| CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS)?;

        let pcr =
            PcrId::try_from(index).map_err(|_| CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS)?;

        if !drivers
            .persistent_data
            .get_mut()
            .fw
            .pcr_reset
            .increment(pcr)
        {
            return Err(CaliptraError::RUNTIME_INCREMENT_PCR_RESET_MAX_REACHED);
        }

        Ok(0)
    }
}

pub struct GetPcrQuoteCmd;
impl GetPcrQuoteCmd {
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    #[inline(never)]
    pub(crate) fn execute(
        drivers: &mut Drivers,
        alg_type: AlgorithmType,
        cmd_bytes: &[u8],
        resp: &mut [u8],
    ) -> CaliptraResult<usize> {
        let raw_pcrs = drivers.pcr_bank.read_all_pcrs();

        match alg_type {
            AlgorithmType::Ecc384 => {
                let args = QuotePcrsEcc384Req::ref_from_bytes(cmd_bytes)
                    .map_err(|_| CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS)?;
                let (pcr_hash, signature) = drivers
                    .sha2_512_384
                    .with_pcr_hash(args.nonce.into(), |pcr_digest| {
                        drivers.ecc384.pcr_sign_flow(pcr_digest, &mut drivers.trng)
                    })?;

                let resp = mutrefbytes::<QuotePcrsEcc384Resp>(resp)?;
                resp.hdr = MailboxRespHeader::default();
                resp.nonce = args.nonce;
                for (i, p) in raw_pcrs.iter().enumerate() {
                    resp.pcrs[i] = p.into()
                }
                resp.reset_ctrs = drivers.persistent_data.get().fw.pcr_reset.all_counters();

                // ECC uses big-endian word order; return the first 48 bytes of the 64-byte
                // SHA-512 output in the ECC-384 response digest field.
                // See runtime/README.md#byte-order-of-cryptographic-fields.
                resp.digest
                    .copy_from_slice((&<[_; 64]>::from(pcr_hash))[..48].as_ref());

                resp.signature_r = signature.r.into();
                resp.signature_s = signature.s.into();
                // ECC PCR_SIGN does not generate a public key; return ROM's cached identity.
                // The verifier authenticates these coordinates through the FMC certificate binding.
                let pub_key = drivers.persistent_data.get().rom.pcr_signing_ecc_pub_key;
                resp.pub_key_x = pub_key.x.into();
                resp.pub_key_y = pub_key.y.into();

                Ok(core::mem::size_of::<QuotePcrsEcc384Resp>())
            }
            AlgorithmType::Mldsa87 => {
                let args = QuotePcrsMldsa87Req::ref_from_bytes(cmd_bytes)
                    .map_err(|_| CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS)?;
                let resp = mutrefbytes::<QuotePcrsMldsa87Resp>(resp)?;
                // Fill response-backed little-endian arrays before the engine is zeroized.
                let (mut pcr_hash, ()) =
                    drivers
                        .sha2_512_384
                        .with_pcr_hash(args.nonce.into(), |pcr_digest| {
                            drivers.abr.with_mldsa87(|mut mldsa| {
                                mldsa.pcr_sign_flow(
                                    pcr_digest,
                                    &mut drivers.trng,
                                    mutrefbytes::<Mldsa87Signature>(&mut resp.signature)?,
                                    mutrefbytes::<Mldsa87PubKey>(&mut resp.pub_key)?,
                                )
                            })
                        })?;
                pcr_hash.0.reverse(); // Reverse the order of the DWORDs for MLDSA.

                resp.hdr = MailboxRespHeader::default();
                resp.nonce = args.nonce;
                for (i, p) in raw_pcrs.iter().enumerate() {
                    resp.pcrs[i] = p.into()
                }
                resp.reset_ctrs = drivers.persistent_data.get().fw.pcr_reset.all_counters();

                resp.digest.copy_from_slice(pcr_hash.0.as_bytes());

                Ok(core::mem::size_of::<QuotePcrsMldsa87Resp>())
            }
        }
    }
}

pub struct ExtendPcrCmd;
impl ExtendPcrCmd {
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    #[inline(never)]
    pub(crate) fn execute(drivers: &mut Drivers, cmd_args: &[u8]) -> CaliptraResult<usize> {
        drivers.ensure_pl0()?;

        let cmd = ExtendPcrReq::ref_from_bytes(cmd_args)
            .map_err(|_| CaliptraError::RUNTIME_INSUFFICIENT_MEMORY)?;

        let idx =
            u8::try_from(cmd.pcr_idx).map_err(|_| CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS)?;

        let pcr_index: PcrId =
            match PcrId::try_from(idx).map_err(|_| CaliptraError::RUNTIME_PCR_INVALID_INDEX)? {
                PcrId::PcrId0
                | PcrId::PcrId1
                | PcrId::PcrId2
                | PcrId::PcrId3
                | PcrId::PcrId4
                | PcrId::PcrId5 => return Err(CaliptraError::RUNTIME_PCR_RESERVED),
                pcr_id => pcr_id,
            };

        drivers
            .pcr_bank
            .extend_pcr(pcr_index, &mut drivers.sha2_512_384, &cmd.data)?;

        Ok(0)
    }
}

pub struct GetPcrLogCmd;
impl GetPcrLogCmd {
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    #[inline(never)]
    pub(crate) fn execute(drivers: &mut Drivers, resp: &mut [u8]) -> CaliptraResult<usize> {
        let resp = mutrefbytes::<GetPcrLogResp>(resp)?;
        resp.hdr = MailboxRespHeader::default();
        let pcr_log = drivers.persistent_data.get().rom.pcr_log.as_bytes();
        let len = pcr_log.len();
        resp.data_size = len as u32;
        resp.data[..len].copy_from_slice(&pcr_log[..len]);

        Ok(core::mem::size_of::<GetPcrLogResp>())
    }
}
