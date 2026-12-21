/*++

Licensed under the Apache-2.0 license.

File Name:

    debug_unlock.rs

Abstract:

    File contains code to handle production debug unlock in the runtime.

--*/

use crate::mutrefbytes;
use caliptra_cfi_lib::{cfi_assert_eq, cfi_assert_ne, cfi_launder, CfiCounter};
use caliptra_common::{
    debug_unlock::PROD_DBG_UNLOCK_VALID,
    mailbox_api::{
        ProductionAuthDebugUnlockChallenge, ProductionAuthDebugUnlockReq,
        ProductionAuthDebugUnlockToken,
    },
};
use caliptra_drivers::{CaliptraResult, Lifecycle};
use caliptra_error::CaliptraError;
use zerocopy::FromBytes;

/// Handle production debug unlock for runtime firmware
pub struct ProductionDebugUnlock {
    // Store the last challenge for token validation
    last_challenge: Option<ProductionAuthDebugUnlockChallenge>,
    // Store the original request for token validation
    last_request: Option<ProductionAuthDebugUnlockReq>,
}

impl Default for ProductionDebugUnlock {
    fn default() -> Self {
        Self::new()
    }
}

impl ProductionDebugUnlock {
    /// Create a new instance of the debug unlock handler
    pub fn new() -> Self {
        Self {
            last_challenge: None,
            last_request: None,
        }
    }

    /// Handle the production debug unlock request
    pub fn handle_request(
        &mut self,
        trng: &mut caliptra_drivers::Trng,
        soc_ifc: &mut caliptra_drivers::SocIfc,
        dma: &mut caliptra_drivers::Dma,
        cmd_bytes: &[u8],
        resp: &mut [u8],
    ) -> CaliptraResult<usize> {
        if !soc_ifc.subsystem_mode() {
            return Err(CaliptraError::SS_DBG_UNLOCK_REQ_IN_PASSIVE_MODE);
        }

        if !soc_ifc.ss_debug_unlock_req()? {
            Err(CaliptraError::SS_DBG_UNLOCK_REQ_BIT_NOT_SET)?;
        }

        // Parse the request
        let req = ProductionAuthDebugUnlockReq::read_from_bytes(cmd_bytes)
            .map_err(|_| CaliptraError::RUNTIME_MAILBOX_API_REQUEST_DATA_LEN_TOO_LARGE)?;

        // Check if the device is in Production lifecycle
        if soc_ifc.lifecycle() != Lifecycle::Production {
            return Err(CaliptraError::RUNTIME_DEBUG_UNLOCK_INVALID_LIFECYCLE);
        }

        // Set debug unlock in progress
        soc_ifc.set_ss_dbg_unlock_tap_mailbox_available(true);
        soc_ifc.set_ss_dbg_unlock_in_progress(true);

        let result = (|| -> CaliptraResult<usize> {
            // Use common function to create challenge
            let challenge = caliptra_common::debug_unlock::create_debug_unlock_challenge(
                trng, soc_ifc, dma, &req,
            )?;

            // Store the challenge for future token validation
            let stored_challenge = challenge.clone();
            self.last_challenge = Some(stored_challenge);
            self.last_request = Some(req);

            let resp = mutrefbytes::<ProductionAuthDebugUnlockChallenge>(resp)?;
            *resp = challenge;
            Ok(core::mem::size_of::<ProductionAuthDebugUnlockChallenge>())
        })();

        if result.is_err() {
            soc_ifc.set_ss_dbg_unlock_in_progress(false);
        }

        result
    }

    /// Handle the production debug unlock token verification
    #[allow(clippy::too_many_arguments)]
    pub fn handle_token(
        &mut self,
        soc_ifc: &mut caliptra_drivers::SocIfc,
        sha2_512_384: &mut caliptra_drivers::Sha2_512_384,
        ecc384: &mut caliptra_drivers::Ecc384,
        mldsa87: &mut caliptra_drivers::Mldsa87,
        dma: &mut caliptra_drivers::Dma,
        cmd_bytes: &[u8],
    ) -> CaliptraResult<usize> {
        if !soc_ifc.subsystem_mode() {
            return Err(CaliptraError::SS_DBG_UNLOCK_REQ_IN_PASSIVE_MODE);
        }

        // Parse the token
        let token = ProductionAuthDebugUnlockToken::read_from_bytes(cmd_bytes)
            .map_err(|_| CaliptraError::RUNTIME_MAILBOX_API_REQUEST_DATA_LEN_TOO_LARGE)?;

        // Random delay for CFI glitch protection.
        CfiCounter::delay();

        // Check if the device is in Production lifecycle
        if soc_ifc.lifecycle() != Lifecycle::Production {
            return Err(CaliptraError::RUNTIME_DEBUG_UNLOCK_INVALID_LIFECYCLE);
        }

        // Get the stored challenge and request
        let challenge = self
            .last_challenge
            .take()
            .ok_or(CaliptraError::RUNTIME_DEBUG_UNLOCK_NO_CHALLENGE)?;

        let request = self
            .last_request
            .take()
            .ok_or(CaliptraError::RUNTIME_DEBUG_UNLOCK_NO_REQUEST)?;

        // Use the common validation logic
        let result = caliptra_common::debug_unlock::validate_debug_unlock_token(
            soc_ifc,
            sha2_512_384,
            ecc384,
            mldsa87,
            dma,
            &request,
            &challenge,
            &token,
        );

        let ret = match result {
            Ok(status) if cfi_launder(status) == PROD_DBG_UNLOCK_VALID => {
                cfi_assert_eq(status, PROD_DBG_UNLOCK_VALID);
                cfi_assert_ne(u32::from(request.unlock_level), 0);
                soc_ifc.set_ss_dbg_unlock_level(request.unlock_level);
                soc_ifc.set_ss_dbg_unlock_result(true);
                Ok(0)
            }
            Ok(_) => {
                soc_ifc.set_ss_dbg_unlock_result(false);
                Err(CaliptraError::SS_DBG_UNLOCK_PROD_INVALID_TOKEN_INVALID_SIGNATURE)
            }
            Err(e) => {
                soc_ifc.set_ss_dbg_unlock_result(false);
                Err(e)
            }
        };
        soc_ifc.set_ss_dbg_unlock_in_progress(false);
        ret
    }
}
