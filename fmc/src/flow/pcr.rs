/*++

Licensed under the Apache-2.0 license.

File Name:

    pcr.rs

Abstract:

    File contains execution routines for extending current and journey PCRs.

Environment:

    FMC

Note:

    PCR2 - Current PCR cleared by FMC before a Runtime TCI extension
    PCR3 - Journey PCR cleared on cold reset; otherwise extensions accumulate
    Both PCR values are preserved on warm reset and matching update measurements.

--*/
use crate::fmc_env::FmcEnv;
use crate::HandOff;
#[cfg(feature = "cfi")]
use caliptra_cfi_derive::cfi_mod_fn;
use caliptra_common::{RT_FW_CURRENT_PCR, RT_FW_JOURNEY_PCR};
use caliptra_drivers::{
    pcr_log::{PcrLogEntry, PcrLogEntryId},
    CaliptraResult, PersistentData,
};
use caliptra_error::CaliptraError;
use zerocopy::IntoBytes;

/// Extend common data into the RT current and journey PCRs
///
/// # Arguments
///
/// * `env` - FMC Environment
#[cfg_attr(feature = "cfi", cfi_mod_fn)]
pub fn extend_pcr_common(env: &mut FmcEnv) -> CaliptraResult<()> {
    // Retrieve the Runtime TCI supplied by ROM.
    let rt_tci: [u8; 48] = HandOff::rt_tci(env).into();

    // Clear current PCR before extending it.
    env.pcr_bank.erase_pcr(RT_FW_CURRENT_PCR)?;

    extend_and_log(env, PcrLogEntryId::RtTci, &rt_tci)?;

    Ok(())
}

/// Extend `data` into both the current and journey PCRs, and updates the PCR log.
#[cfg_attr(feature = "cfi", cfi_mod_fn)]
fn extend_and_log(env: &mut FmcEnv, entry_id: PcrLogEntryId, data: &[u8]) -> CaliptraResult<()> {
    env.pcr_bank
        .extend_pcr(RT_FW_CURRENT_PCR, &mut env.sha2_512_384, data)?;
    env.pcr_bank
        .extend_pcr(RT_FW_JOURNEY_PCR, &mut env.sha2_512_384, data)?;

    log_pcr(
        env.persistent_data.get_mut(),
        entry_id,
        (1 << RT_FW_CURRENT_PCR as u8) | (1 << RT_FW_JOURNEY_PCR as u8),
        data,
    )
}

#[cfg_attr(feature = "cfi", cfi_mod_fn)]
fn log_pcr(
    persistent_data: &mut PersistentData,
    pcr_entry_id: PcrLogEntryId,
    pcr_ids: u32,
    data: &[u8],
) -> CaliptraResult<()> {
    let fht = &mut persistent_data.rom.fht;

    let Some(dst) = persistent_data
        .rom
        .pcr_log
        .get_mut(fht.pcr_log_index as usize)
    else {
        return Err(CaliptraError::FMC_GLOBAL_PCR_LOG_EXHAUSTED);
    };

    // Create a PCR log entry
    *dst = PcrLogEntry {
        id: pcr_entry_id as u16,
        data_len: data.len() as u16,
        pcr_ids,
        ..Default::default()
    };
    dst.pcr_data.as_mut_bytes()[..data.len()].copy_from_slice(data);
    fht.pcr_log_index += 1;

    Ok(())
}
