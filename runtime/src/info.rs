/*++

Licensed under the Apache-2.0 license.

File Name:

    info.rs

Abstract:

    File contains mailbox commands to retrieve info about state of the Runtime firmware.

--*/

use crate::{handoff::RtHandoff, mutrefbytes, Drivers};
use caliptra_common::mailbox_api::{
    AlgorithmType, FwInfoExtResp, FwInfoResp, GetIdevEcc384InfoResp, GetIdevMldsa87InfoResp,
    MailboxRespHeader, MailboxRespHeaderVarSize, FW_INFO_EXT_MAX_DATA_SIZE,
};
use caliptra_common::uds_fe_programming::{UdsFeProgrammingFlow, FE_MAX_PARTITIONS};
use caliptra_drivers::{
    get_fw_error_non_fatal,
    pcr_log::{DEVICE_STATUS_SUBSYSTEM_MODE_OFFSET, DEVICE_STATUS_VENDOR_INFO_OFFSET},
    sha2_512_384::SHA384_HASH_SIZE,
    CaliptraError, CaliptraResult,
};
use caliptra_image_types::IMAGE_FLAGS_DEBUG_IMAGE;
use caliptra_x509::{
    TCB_TYPE_CALIPTRA_2_X_FUSE_OWNER_INFO, TCB_TYPE_CALIPTRA_2_X_FUSE_VENDOR_INFO,
};
use core::mem::size_of;

pub struct FwInfoCmd;
impl FwInfoCmd {
    #[inline(never)]
    pub(crate) fn execute(drivers: &Drivers, resp: &mut [u8]) -> CaliptraResult<usize> {
        let pdata = drivers.persistent_data.get();

        let handoff = RtHandoff {
            data_vault: &pdata.rom.data_vault,
            fht: &pdata.rom.fht,
        };
        let rom_info = handoff.fht.rom_info_addr.get()?;

        let resp = mutrefbytes::<FwInfoResp>(resp)?;
        resp.hdr = MailboxRespHeader::default();

        resp.pl0_pauser = pdata.rom.manifest1.header.pl0_pauser;
        resp.fw_svn = handoff.fw_svn();
        resp.min_fw_svn = handoff.fw_min_svn();
        resp.cold_boot_fw_svn = handoff.cold_boot_fw_svn();
        resp.attestation_disabled = pdata.fw.dpe.attestation_disabled.get().into();
        resp.rom_revision = rom_info.revision;
        resp.fmc_revision = pdata.rom.manifest1.fmc.revision;
        resp.runtime_revision = pdata.rom.manifest1.runtime.revision;
        resp.rom_sha256_digest = rom_info.sha256_digest;
        resp.fmc_sha384_digest = pdata.rom.manifest1.fmc.digest;
        resp.runtime_sha384_digest = pdata.rom.manifest1.runtime.digest;
        resp.owner_pub_key_hash = pdata.rom.data_vault.owner_pk_hash().into();
        resp.authman_sha384_digest = pdata.fw.auth_manifest_digest;
        resp.vendor_pub_key_hash = drivers
            .soc_ifc
            .fuse_bank()
            .vendor_pub_key_info_hash()
            .into();
        resp.image_manifest_pqc_type = pdata.rom.manifest1.pqc_key_type as u32;
        resp.vendor_ecc384_pub_key_index = handoff.data_vault.vendor_ecc_pk_index();
        resp.vendor_pqc_pub_key_index = handoff.data_vault.vendor_pqc_pk_index();
        resp.soc_manifest_current_svn = pdata.fw.auth_manifest_svn;
        resp.soc_manifest_min_svn = drivers.soc_ifc.fuse_bank().soc_manifest_fuse_svn();
        resp.owner_auth_manifest_current_svn = pdata.fw.owner_auth_manifest_svn;
        resp.owner_auth_manifest_min_svn = drivers.soc_ifc.ss_owner_manifest_min_svn();
        resp.debug_policy = 0;
        if pdata.rom.manifest1.header.flags & IMAGE_FLAGS_DEBUG_IMAGE != 0 {
            resp.debug_policy |= FwInfoResp::DEBUG_FIRMWARE_ACTIVE;
        }
        if pdata.fw.auth_manifest_is_debug.get() {
            resp.debug_policy |= FwInfoResp::DEBUG_AUTH_MANIFEST_ACTIVE;
        }
        resp.most_recent_fw_error = match get_fw_error_non_fatal() {
            0 => drivers.persistent_data.get().rom.cleared_non_fatal_fw_error,
            e => e,
        };
        resp.fe_status = 0;
        for partition in 0..FE_MAX_PARTITIONS {
            let status = UdsFeProgrammingFlow::fe_status(partition, &drivers.soc_ifc, &drivers.dma);
            resp.fe_status |= (status as u32) << (2 * partition);
        }
        Ok(core::mem::size_of::<FwInfoResp>())
    }
}

const RECORD_HEADER_SIZE: usize = size_of::<[u16; 2]>();

pub struct FwInfoExtCmd;
impl FwInfoExtCmd {
    #[inline(never)]
    pub(crate) fn execute(drivers: &Drivers, resp: &mut [u8]) -> CaliptraResult<usize> {
        const FW_INFO_RECORD_TYPE: &[u8] = b"FW_INFO";
        const FW_INFO_LEN: usize = size_of::<FwInfoResp>();
        const FW_INFO_HEADER_LEN: usize = size_of::<MailboxRespHeader>();
        const FW_INFO_BODY_LEN: usize = FW_INFO_LEN - FW_INFO_HEADER_LEN;
        const FW_INFO_VALUE_OFFSET: usize =
            size_of::<MailboxRespHeaderVarSize>() + RECORD_HEADER_SIZE + FW_INFO_RECORD_TYPE.len();
        const FW_INFO_VALUE_END: usize = FW_INFO_VALUE_OFFSET + FW_INFO_BODY_LEN;

        FwInfoCmd::execute(drivers, resp)?;
        resp.first_chunk_mut::<FW_INFO_VALUE_END>()
            .ok_or(CaliptraError::RUNTIME_INTERNAL)?
            .copy_within(FW_INFO_HEADER_LEN..FW_INFO_LEN, FW_INFO_VALUE_OFFSET);

        let response = mutrefbytes::<FwInfoExtResp>(resp)?;
        response.hdr = MailboxRespHeader::default();

        let data_len = {
            let mut offset = 0;
            let data = &mut response.data[..FW_INFO_EXT_MAX_DATA_SIZE];
            append_record(data, &mut offset, FW_INFO_RECORD_TYPE, FW_INFO_BODY_LEN)?;
            let [device_status, vendor_hash, owner_hash, ..] =
                &drivers.persistent_data.get().rom.pcr_log;
            let device_status = device_status.measured_data();

            let rom_with_subsystem_mode =
                caliptra_common::dice::rom_fw_includes_subsystem_mode(&drivers.soc_ifc);
            let vendor_status_end =
                DEVICE_STATUS_SUBSYSTEM_MODE_OFFSET + usize::from(rom_with_subsystem_mode);
            let vendor_status = device_status
                .get(DEVICE_STATUS_VENDOR_INFO_OFFSET..vendor_status_end)
                .ok_or(CaliptraError::RUNTIME_INTERNAL)?;
            let vendor_value = append_record(
                data,
                &mut offset,
                TCB_TYPE_CALIPTRA_2_X_FUSE_VENDOR_INFO,
                SHA384_HASH_SIZE + vendor_status.len(),
            )?;
            write_fwid_value(vendor_value, vendor_hash.measured_data(), vendor_status)?;

            let owner_status = device_status
                .get(..DEVICE_STATUS_VENDOR_INFO_OFFSET)
                .ok_or(CaliptraError::RUNTIME_INTERNAL)?;
            let owner_value = append_record(
                data,
                &mut offset,
                TCB_TYPE_CALIPTRA_2_X_FUSE_OWNER_INFO,
                SHA384_HASH_SIZE + owner_status.len(),
            )?;
            write_fwid_value(owner_value, owner_hash.measured_data(), owner_status)?;
            offset
        };

        let response = mutrefbytes::<FwInfoExtResp>(resp)?;
        response.data_size = data_len as u32;
        Ok(size_of::<MailboxRespHeaderVarSize>() + data_len)
    }
}

fn write_fwid_value(value: &mut [u8], hash: &[u8], status: &[u8]) -> CaliptraResult<()> {
    let (value_hash, value_status) = value
        .split_first_chunk_mut::<SHA384_HASH_SIZE>()
        .ok_or(CaliptraError::RUNTIME_INTERNAL)?;
    let hash: &[u8; SHA384_HASH_SIZE] = hash
        .try_into()
        .map_err(|_| CaliptraError::RUNTIME_INTERNAL)?;
    *value_hash = *hash;
    if value_status.len() != status.len() {
        return Err(CaliptraError::RUNTIME_INTERNAL);
    }
    value_status.copy_from_slice(status);
    Ok(())
}

fn append_record<'a>(
    data: &'a mut [u8],
    offset: &mut usize,
    record_type: &[u8],
    value_len: usize,
) -> CaliptraResult<&'a mut [u8]> {
    let type_len = u16::try_from(record_type.len()).map_err(|_| CaliptraError::RUNTIME_INTERNAL)?;
    let value_len_u16 = u16::try_from(value_len).map_err(|_| CaliptraError::RUNTIME_INTERNAL)?;
    let value_start = (*offset)
        .checked_add(RECORD_HEADER_SIZE + record_type.len())
        .ok_or(CaliptraError::RUNTIME_INSUFFICIENT_MEMORY)?;
    let end = value_start
        .checked_add(value_len)
        .ok_or(CaliptraError::RUNTIME_INSUFFICIENT_MEMORY)?;
    let record = data
        .get_mut(*offset..end)
        .ok_or(CaliptraError::RUNTIME_INSUFFICIENT_MEMORY)?;

    let (header, rest) = record
        .split_first_chunk_mut::<RECORD_HEADER_SIZE>()
        .ok_or(CaliptraError::RUNTIME_INTERNAL)?;
    let (ty, value) = rest
        .split_at_mut_checked(record_type.len())
        .ok_or(CaliptraError::RUNTIME_INTERNAL)?;
    let [t0, t1] = type_len.to_le_bytes();
    let [v0, v1] = value_len_u16.to_le_bytes();
    *header = [t0, t1, v0, v1];
    ty.copy_from_slice(record_type);
    *offset = end;
    Ok(value)
}

pub struct IDevIdInfoCmd;
impl IDevIdInfoCmd {
    #[inline(never)]
    pub(crate) fn execute(
        drivers: &Drivers,
        alg_type: AlgorithmType,
        resp: &mut [u8],
    ) -> CaliptraResult<usize> {
        let pdata = drivers.persistent_data.get();
        match alg_type {
            AlgorithmType::Ecc384 => {
                let pub_key = pdata.rom.fht.idev_dice_ecdsa_pub_key;

                let resp = mutrefbytes::<GetIdevEcc384InfoResp>(resp)?;
                resp.hdr = MailboxRespHeader::default();
                resp.idev_pub_x = pub_key.x.into();
                resp.idev_pub_y = pub_key.y.into();
                Ok(core::mem::size_of::<GetIdevEcc384InfoResp>())
            }
            AlgorithmType::Mldsa87 => {
                let pub_key = pdata.rom.idevid_mldsa_pub_key;

                let resp = mutrefbytes::<GetIdevMldsa87InfoResp>(resp)?;
                resp.hdr = MailboxRespHeader::default();
                resp.idev_pub_key = pub_key.into();
                Ok(core::mem::size_of::<GetIdevMldsa87InfoResp>())
            }
        }
    }
}
