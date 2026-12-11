/*++

Licensed under the Apache-2.0 license.

File Name:

    get_idev_csr.rs

Abstract:

    File contains GET_IDEV_ECC384_CSR and GET_IDEV_MLDSA87_CSR mailbox commands.

--*/

use caliptra_api::mailbox::AlgorithmType;
use caliptra_common::mailbox_api::{GetIdevCsrResp, MailboxReqHeader, ResponseVarSize};
use caliptra_drivers::{CaliptraError, CaliptraResult, PersistentData};
use zerocopy::FromBytes;

pub struct GetIdevCsrCmd;
impl GetIdevCsrCmd {
    pub(crate) fn execute(
        cmd_bytes: &[u8],
        persistent_data: &PersistentData,
        algorithm: AlgorithmType,
        resp: &mut [u8],
    ) -> CaliptraResult<usize> {
        MailboxReqHeader::ref_from_bytes(cmd_bytes)
            .map_err(|_| CaliptraError::FW_PROC_MAILBOX_INVALID_REQUEST_LENGTH)?;
        let (resp, _) = GetIdevCsrResp::mut_from_prefix(resp)
            .map_err(|_| CaliptraError::FW_PROC_MAILBOX_INVALID_REQUEST_LENGTH)?;

        let envelope = &persistent_data.rom.idevid_csr_envelop;
        let csr = match algorithm {
            AlgorithmType::Ecc384 if !envelope.ecc_csr.is_unprovisioned() => envelope.ecc_csr.get(),
            AlgorithmType::Mldsa87 if !envelope.mldsa_csr.is_unprovisioned() => {
                envelope.mldsa_csr.get()
            }
            _ => return Err(CaliptraError::FW_PROC_MAILBOX_GET_IDEV_CSR_UNPROVISIONED_CSR),
        }
        .ok_or(CaliptraError::ROM_IDEVID_INVALID_CSR)?;

        resp.data_size = csr.len() as u32;
        resp.data[..csr.len()].copy_from_slice(csr);
        Ok(resp.as_bytes_partial()?.len())
    }
}
