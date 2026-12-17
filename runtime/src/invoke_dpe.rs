/*++

Licensed under the Apache-2.0 license.

File Name:

    invoke_dpe.rs

Abstract:

    File contains InvokeDpe mailbox command.

--*/

use crate::{ec_dpe_env, mldsa_dpe_env, AxiAddr, Drivers, PauserPrivileges};
use arrayvec::ArrayVec;
use caliptra_api::mailbox::{
    populate_checksum, AxiResponseInfo, InvokeDpeMldsa87Flags, InvokeDpeMldsa87Req,
    MailboxReqHeader, MailboxRespHeader, SUBSYSTEM_MAILBOX_SIZE_LIMIT,
};
use caliptra_cfi_derive::cfi_impl_fn;
use caliptra_common::mailbox_api::{InvokeDpeReq, InvokeDpeResp};
use caliptra_dpe::{
    commands::{
        CertifyKeyCommand, Command, CommandExecution, CommandHdr, InitCtxCmd, SignMldsa87RawCmd,
    },
    context::ContextState,
    error::{DpeErrorCode, InternalErrorCode},
    response::ResponseHdr,
    DpeInstance, DpeProfile, U8Bool, MAX_HANDLES,
};
use caliptra_dpe_platform::MAX_OTHER_NAME_SIZE;
use caliptra_dpe_response_buffer::SliceResponseBuffer;
use caliptra_drivers::{okmutref, CaliptraError, CaliptraResult};
use ufmt::derive::uDebug;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

#[derive(uDebug, Debug, Copy, Clone, PartialEq, Eq)]
pub enum CaliptraDpeProfile {
    Ecc384,
    Mldsa87,
}

impl From<CaliptraDpeProfile> for DpeProfile {
    fn from(profile: CaliptraDpeProfile) -> Self {
        match profile {
            CaliptraDpeProfile::Ecc384 => DpeProfile::P384Sha384,
            CaliptraDpeProfile::Mldsa87 => DpeProfile::Mldsa87,
        }
    }
}
pub struct InvokeDpeCmd;
impl InvokeDpeCmd {
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    #[inline(never)]
    pub(crate) fn execute_ecc384(
        drivers: &mut Drivers,
        cmd_args: &[u8],
        mbox_resp: &mut [u8],
    ) -> CaliptraResult<usize> {
        // The mailbox SRAM has to be accessed in word alignment, copying the command locally to
        // avoid unaligned accesses.
        let mut staging_buffer_buf = [0u32; size_of::<InvokeDpeReq>() / 4];
        let staging_buffer = staging_buffer_buf.as_mut_bytes();
        if cmd_args.len() > staging_buffer.len() {
            return Err(CaliptraError::RUNTIME_INSUFFICIENT_MEMORY);
        }
        staging_buffer[..cmd_args.len()].copy_from_slice(cmd_args);

        // Parse the header to get the DPE command size and buffer
        let (cmd, dpe_cmd_buf) = InvokeDpeEcc384Header::ref_from_prefix(staging_buffer)
            .map_err(|_| CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS)?;
        let dpe_cmd_buf = dpe_cmd_buf
            .get(..cmd.data_size as usize)
            .ok_or(CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS)?;

        Self::execute(drivers, dpe_cmd_buf, mbox_resp, CaliptraDpeProfile::Ecc384)
    }

    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    #[inline(never)]
    pub(crate) fn execute_mldsa87(
        drivers: &mut Drivers,
        cmd_args: &[u8],
        mbox_resp: &mut [u8],
    ) -> CaliptraResult<usize> {
        // The mailbox SRAM has to be accessed in word alignment, copying the command locally to
        // avoid unaligned accesses.
        let mut staging_buffer_buf = [0u32; size_of::<InvokeDpeMldsa87Req>() / 4];
        let staging_buffer = staging_buffer_buf.as_mut_bytes();
        if cmd_args.len() > staging_buffer.len() {
            return Err(CaliptraError::RUNTIME_INSUFFICIENT_MEMORY);
        }
        staging_buffer[..cmd_args.len()].copy_from_slice(cmd_args);

        // Parse the header to get the DPE command size and buffer
        let (cmd, dpe_cmd_buf) = InvokeDpeMldsa87Header::ref_from_prefix(staging_buffer)
            .map_err(|_| CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS)?;
        let dpe_cmd_buf = dpe_cmd_buf
            .get(..cmd.data_size as usize)
            .ok_or(CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS)?;

        // External responses can only be done in subsystem mode by PL0
        let external_response = cmd.flags.external_axi_response();
        let pl0 = drivers.caller_privilege_level() == PauserPrivileges::PL0;
        let subsystem_mode = drivers.soc_ifc.subsystem_mode();
        if external_response && !pl0 {
            return Err(CaliptraError::RUNTIME_INCORRECT_PAUSER_PRIVILEGE_LEVEL);
        }
        if external_response && !subsystem_mode {
            return Err(CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS);
        }

        // Trim the response buffer to the correct size. If the response doesn't fit, it will fail
        // during DPE execution and not at the transport layer. This is especially important for DPE
        // handle rotation so the caller doesn't lose the handle.
        let mbox_resp = if drivers.soc_ifc.subsystem_mode() {
            let len = if cmd.flags.external_axi_response() {
                usize::min(mbox_resp.len(), cmd.axi_response.max_size as usize)
            } else {
                // The mailbox size is smaller when subsystem is enabled
                usize::min(mbox_resp.len(), SUBSYSTEM_MAILBOX_SIZE_LIMIT)
            };
            mbox_resp
                .get_mut(..len)
                .ok_or(CaliptraError::RUNTIME_INSUFFICIENT_MEMORY)?
        } else {
            mbox_resp
        };

        // Execute the DPE command and get the length of the response that was written
        let len = Self::execute(drivers, dpe_cmd_buf, mbox_resp, CaliptraDpeProfile::Mldsa87)?;

        // We are done if the response is going over the mailbox
        let respond_to_mailbox = !cmd.flags.external_axi_response();
        if respond_to_mailbox {
            return Ok(len);
        }

        // Populate the checksum so the full response can be checked at the destination
        // Make sure there is at least enough space for the response header
        let len = usize::max(len, size_of::<MailboxRespHeader>());
        populate_checksum(
            mbox_resp
                .get_mut(..len)
                .ok_or(CaliptraError::RUNTIME_INSUFFICIENT_MEMORY)?,
        );

        // Get the number of words to send by rounding up to nearest word
        let num_words = len.div_ceil(4);
        let len = num_words * 4;
        if len > cmd.axi_response.max_size as usize {
            return Err(CaliptraError::RUNTIME_INSUFFICIENT_MEMORY);
        }

        // Get the buffer that will be sent over DMA. The DMA only supports sending words so we need
        // to convert the response buffer to a &[u32].
        let buffer = mbox_resp
            .get(..len)
            .ok_or(CaliptraError::RUNTIME_INSUFFICIENT_MEMORY)?;
        let buffer: &[u32] =
            FromBytes::ref_from_bytes(buffer).map_err(|_| CaliptraError::ADDRESS_MISALIGNED)?;

        // Send the response over DMA to the specified AXI address
        let axi_addr = AxiAddr {
            lo: cmd.axi_response.addr_lo,
            hi: cmd.axi_response.addr_hi,
        };
        drivers.dma.write_buffer(axi_addr, buffer)?;

        // Response is sent over DMA instead of the mailbox, so return 0 length
        Ok(0)
    }

    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    #[inline(never)]
    fn execute(
        drivers: &mut Drivers,
        cmd_args: &[u8],
        mbox_resp: &mut [u8],
        profile: CaliptraDpeProfile,
    ) -> CaliptraResult<usize> {
        let caller_privilege_level = drivers.caller_privilege_level();

        let command = &Command::deserialize(profile.into(), cmd_args)
            .map_err(|_| CaliptraError::RUNTIME_DPE_COMMAND_DESERIALIZATION_FAILED)?;

        // Determine the target privilege level of a new context then check if we exceed thresholds
        let new_context_privilege_level = match command {
            Command::DeriveContext(cmd) if cmd.flags.changes_locality() => {
                drivers.privilege_level_from_locality(cmd.target_locality)
            }
            _ => caller_privilege_level,
        };
        let dpe_context_threshold_err =
            drivers.is_dpe_context_threshold_exceeded(new_context_privilege_level);

        let pdata = drivers.persistent_data.get_mut();
        let pl0_pauser = pdata.rom.manifest1.header.pl0_pauser;

        // Apply Caliptra-specific preflight checks. Commands not matched here are still executed
        // by invoke_dpe_cmd below.
        match command {
            Command::InitCtx(cmd) if InitCtxCmd::flag_is_simulation(cmd) => {
                // InitCtx can only create new contexts if they are simulation contexts.
                dpe_context_threshold_err?;
            }
            Command::DeriveContext(cmd) => {
                let flags = cmd.flags;
                // If the recursive flag is not set, DeriveContext will generate a new context.
                // If recursive _is_ set, it will extend the existing one, which will not count
                // against the context threshold.
                if !flags.is_recursive() {
                    // Takes target locality into consideration if applicable. See above
                    dpe_context_threshold_err?;
                }
                if flags.changes_locality()
                    && cmd.target_locality == pl0_pauser
                    && caller_privilege_level != PauserPrivileges::PL0
                {
                    return Err(CaliptraError::RUNTIME_INCORRECT_PAUSER_PRIVILEGE_LEVEL);
                }

                if flags.exports_cdi() && caller_privilege_level != PauserPrivileges::PL0 {
                    return Err(CaliptraError::RUNTIME_INCORRECT_PAUSER_PRIVILEGE_LEVEL);
                }
            }
            Command::CertifyKey(cmd)
                if cmd.format() == CertifyKeyCommand::FORMAT_X509
                    && caller_privilege_level != PauserPrivileges::PL0 =>
            {
                // PL1 cannot request X509
                return Err(CaliptraError::RUNTIME_INCORRECT_PAUSER_PRIVILEGE_LEVEL);
            }
            _ => (),
        };

        let ueid = Some(drivers.soc_ifc.fuse_bank().ueid());
        let (invoke_resp, data) = InvokeDpeRespHeader::mut_from_prefix(mbox_resp)
            .map_err(|_| CaliptraError::RUNTIME_INSUFFICIENT_MEMORY)?;
        if data.len() < core::mem::size_of::<ResponseHdr>() {
            return Err(CaliptraError::RUNTIME_INSUFFICIENT_MEMORY);
        }
        let result = invoke_dpe_cmd(profile, drivers, command, None, ueid, None, data);

        if let Command::DestroyCtx(_) = command {
            // clear tags for destroyed contexts
            let pdata = drivers.persistent_data.get_mut();
            let state = &mut pdata.fw.dpe.state;
            let context_has_tag = &mut pdata.fw.dpe.context_has_tag;
            let context_tags = &mut pdata.fw.dpe.context_tags;
            Self::clear_tags_for_inactive_contexts(state, context_has_tag, context_tags);
        }

        // If DPE command failed, populate header with error code, but
        // don't fail the mailbox command.
        match result {
            Ok(data_size) => {
                invoke_resp.data_size = data_size as u32;
            }
            Err(ref e) => {
                drivers.soc_ifc.set_fw_extended_error(e.get_error_code());
                let r = ResponseHdr::new(profile.into(), *e);
                data[..core::mem::size_of::<ResponseHdr>()].copy_from_slice(r.as_bytes());
                invoke_resp.data_size = r.as_bytes().len() as u32;
            }
        };

        Ok(size_of::<InvokeDpeResp>() - InvokeDpeResp::DATA_MAX_SIZE
            + invoke_resp.data_size as usize)
    }

    /// Remove context tags for all inactive DPE contexts
    ///
    /// # Arguments
    ///
    /// * `dpe` - DPE state
    /// * `context_has_tag` - Bool slice indicating if a DPE context has a tag
    /// * `context_tags` - Tags for each DPE context
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    pub fn clear_tags_for_inactive_contexts(
        dpe: &mut caliptra_dpe::State,
        context_has_tag: &mut [U8Bool; MAX_HANDLES],
        context_tags: &mut [u32; MAX_HANDLES],
    ) {
        (0..MAX_HANDLES).for_each(|i| {
            if i < dpe.contexts.len()
                && i < context_has_tag.len()
                && i < context_tags.len()
                && dpe.contexts[i].state == ContextState::Inactive
            {
                context_has_tag[i] = U8Bool::new(false);
                context_tags[i] = 0;
            }
        });
    }
}

pub fn invoke_dpe_cmd(
    profile: CaliptraDpeProfile,
    drivers: &mut Drivers,
    command: &Command,
    dmtf_device_info: Option<ArrayVec<u8, { MAX_OTHER_NAME_SIZE }>>,
    ueid: Option<[u8; 17]>,
    locality: Option<u32>,
    out: &mut [u8],
) -> Result<usize, DpeErrorCode> {
    let locality = if let Some(locality) = locality {
        locality
    } else {
        drivers.mbox.id()
    };
    match profile {
        CaliptraDpeProfile::Ecc384 => {
            invoke_ecc_dpe_cmd(drivers, command, dmtf_device_info, ueid, locality, out)
        }
        CaliptraDpeProfile::Mldsa87 => {
            invoke_mldsa_dpe_cmd(drivers, command, dmtf_device_info, ueid, locality, out)
        }
    }
}

#[inline(never)]
fn invoke_ecc_dpe_cmd(
    drivers: &mut Drivers,
    command: &Command,
    dmtf_device_info: Option<ArrayVec<u8, { MAX_OTHER_NAME_SIZE }>>,
    ueid: Option<[u8; 17]>,
    locality: u32,
    out: &mut [u8],
) -> Result<usize, DpeErrorCode> {
    let mut env = ec_dpe_env(drivers, dmtf_device_info, ueid);
    let env = okmutref(&mut env)
        .map_err(|_| DpeErrorCode::from(InternalErrorCode::ActiveContextNotFound))?;
    let dpe = &mut DpeInstance::initialized(DpeProfile::P384Sha384);
    let mut resp_buf = SliceResponseBuffer::new(out);
    command.execute_serialized(dpe, env, locality, &mut resp_buf)
}

#[inline(never)]
fn invoke_mldsa_dpe_cmd(
    drivers: &mut Drivers,
    command: &Command,
    dmtf_device_info: Option<ArrayVec<u8, { MAX_OTHER_NAME_SIZE }>>,
    ueid: Option<[u8; 17]>,
    locality: u32,
    out: &mut [u8],
) -> Result<usize, DpeErrorCode> {
    let mut env = mldsa_dpe_env(drivers, dmtf_device_info, ueid);
    let env = okmutref(&mut env)
        .map_err(|_| DpeErrorCode::from(InternalErrorCode::ActiveContextNotFound))?;
    let dpe = &mut DpeInstance::initialized(DpeProfile::Mldsa87);
    let mut resp_buf = SliceResponseBuffer::new(out);
    command.execute_serialized(dpe, env, locality, &mut resp_buf)
}

#[repr(C)]
#[derive(Debug, IntoBytes, FromBytes, Immutable, KnownLayout, PartialEq, Eq)]
struct InvokeDpeEcc384Header {
    pub hdr: MailboxReqHeader,
    pub data_size: u32,
}

const _: () = assert!(
    size_of::<InvokeDpeEcc384Header>() == size_of::<InvokeDpeReq>() - InvokeDpeReq::DATA_MAX_SIZE
);

#[repr(C)]
#[derive(Debug, IntoBytes, FromBytes, Immutable, KnownLayout, PartialEq, Eq)]
struct InvokeDpeMldsa87Header {
    pub hdr: MailboxReqHeader,
    pub flags: InvokeDpeMldsa87Flags,
    pub axi_response: AxiResponseInfo,
    pub data_size: u32,
}

const _: () = assert!(
    size_of::<InvokeDpeMldsa87Header>()
        == size_of::<InvokeDpeMldsa87Req>() - InvokeDpeMldsa87Req::DATA_MAX_SIZE
);
const _: () = assert!(
    InvokeDpeMldsa87Req::DATA_MAX_SIZE == size_of::<CommandHdr>() + size_of::<SignMldsa87RawCmd>()
);

#[repr(C)]
#[derive(Debug, IntoBytes, FromBytes, Immutable, KnownLayout, PartialEq, Eq)]
pub struct InvokeDpeRespHeader {
    pub hdr: MailboxRespHeader,
    pub data_size: u32,
}

const _: () = assert!(
    size_of::<InvokeDpeRespHeader>() == size_of::<InvokeDpeResp>() - InvokeDpeResp::DATA_MAX_SIZE
);
