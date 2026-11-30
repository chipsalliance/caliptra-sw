/*++

Licensed under the Apache-2.0 license.

File Name:

    update.rs

Abstract:

    File contains FirmwareLoad mailbox command.

--*/

use crate::Drivers;
use caliptra_cfi_derive::cfi_mod_fn;
use caliptra_drivers::{CaliptraError, CaliptraResult};

#[cfg_attr(feature = "cfi", cfi_mod_fn)]
pub(crate) fn handle_impactless_update(drivers: &mut Drivers) -> CaliptraResult<()> {
    // The ROM locks the SHA accelerator to verify the new firmware.
    crate::cryptographic_mailbox::Commands::sha_dma_stream_abort(drivers);

    let cycles = drivers.soc_ifc.internal_fw_update_reset_wait_cycles();
    for _ in 0..cycles {
        drivers.soc_ifc.assert_fw_update_reset();
    }

    Err(CaliptraError::RUNTIME_UNEXPECTED_UPDATE_RETURN)
}
