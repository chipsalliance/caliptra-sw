/*++

Licensed under the Apache-2.0 license.

File Name:

    update_reset.rs

Abstract:

    File contains the implementation of update reset flow.

--*/
use crate::flow::cold_reset::fw_processor::{FirmwareProcessor, RESERVED_PAUSER};
use crate::flow::cold_reset::ocp_lock;
#[cfg(feature = "fake-rom")]
use crate::flow::fake::FakeRomImageVerificationEnv;
use crate::key_ladder;
use crate::{cprintln, pcr, rom_env::RomEnv};

#[cfg(feature = "cfi")]
use caliptra_cfi_derive::cfi_impl_fn;
use caliptra_cfi_lib::{cfi_assert, cfi_assert_bool, cfi_launder};
use caliptra_common::keyids::{
    KEY_ID_PCR_ECDSA_PRIV_KEY, KEY_ID_PCR_MLDSA_KEYPAIR_SEED, KEY_ID_ROM_FMC_CDI,
    KEY_ID_STABLE_IDEV, KEY_ID_STABLE_LDEV, KEY_ID_STABLE_OWNER,
};
use caliptra_common::mailbox_api::{CommandId, IncreaseFwSoftArbSvnReq};
use caliptra_common::verifier::FirmwareImageVerificationEnv;
use caliptra_common::{handle_fatal_error, RomBootStatus::*};
use caliptra_drivers::{
    okref, report_boot_status, Lifecycle, MailboxRecvTxn, PersistentDataAccessor, ResetReason,
    RomPersistentData, SocIfc,
};
use caliptra_drivers::{report_fw_error_non_fatal, Hmac, Trng};
use caliptra_drivers::{AxiAddr, DataVault, Dma};
use caliptra_error::{CaliptraError, CaliptraResult};
use caliptra_image_types::ImageManifest;
use caliptra_image_verify::{ImageVerificationInfo, ImageVerifier};
use zerocopy::{FromBytes, FromZeros, IntoBytes};

#[derive(Default)]
pub struct UpdateResetFlow {}

impl UpdateResetFlow {
    /// Execute update reset flow
    ///
    /// # Arguments
    ///
    /// * `env` - ROM Environment
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    pub fn run(env: &mut RomEnv) -> CaliptraResult<()> {
        cprintln!("[update-reset] ++");
        report_boot_status(UpdateResetStarted.into());

        // Clear ready_for_runtime so the SoC waits until Runtime finishes
        // re-initializing after ROM hands off to FMC.
        env.soc_ifc.deassert_ready_for_runtime();

        // The Key Vault write/use locks clear on every warm/update reset while
        // the key contents persist, so every write lock ROM established for its
        // long-lived keys must be re-applied here.
        ocp_lock::wr_lock_keyvault(&mut env.key_vault);
        env.key_vault.set_key_write_lock(KEY_ID_STABLE_IDEV);
        env.key_vault.set_key_write_lock(KEY_ID_STABLE_LDEV);
        env.key_vault.set_key_write_lock(KEY_ID_STABLE_OWNER);
        env.key_vault.set_key_write_lock(KEY_ID_ROM_FMC_CDI);
        // Update reset preserves PCR keys in either debug state and never regenerates them.
        // Restore the cleared locks unconditionally before FMC or Runtime can use these slots.
        env.key_vault.set_key_write_lock(KEY_ID_PCR_ECDSA_PRIV_KEY);
        env.key_vault
            .set_key_write_lock(KEY_ID_PCR_MLDSA_KEYPAIR_SEED);
        env.key_vault.set_key_use_lock(KEY_ID_PCR_ECDSA_PRIV_KEY);
        env.key_vault
            .set_key_use_lock(KEY_ID_PCR_MLDSA_KEYPAIR_SEED);

        // Check persistent data is valid
        let pdata = env.persistent_data.get();
        if pdata.rom.marker != RomPersistentData::MAGIC {
            handle_fatal_error(CaliptraError::ROM_INVALID_ROM_PERSISTENT_DATA_MARKER.into())
        }
        // Only check the major version because the minor version may have been modified by FMC
        if pdata.rom.major_version != RomPersistentData::MAJOR_VERSION {
            handle_fatal_error(CaliptraError::ROM_INVALID_ROM_PERSISTENT_DATA_VERSION.into())
        }

        let Some(mut recv_txn) = env.mbox.try_start_recv_txn() else {
            cprintln!("Failed To Get Mailbox Txn");
            return Err(CaliptraError::ROM_UPDATE_RESET_FLOW_MAILBOX_ACCESS_FAILURE);
        };

        if recv_txn.cmd() == CommandId::INCREASE_FW_SOFT_ARB_SVN.into() {
            return Self::handle_increase_fw_soft_arb_svn(
                &env.soc_ifc,
                &mut env.persistent_data,
                recv_txn,
            );
        }

        let mut manifest = ImageManifest::new_zeroed();
        let mut process_txn = || -> CaliptraResult<()> {
            // Parse command, staging address, and image size
            let (actual_cmd, staging_addr, img_bundle_sz) = if recv_txn.cmd()
                == CommandId::EXTERNAL_MAILBOX_CMD.into()
                && env.soc_ifc.subsystem_mode()
            {
                // Parse ExternalMailboxCmdReq to get actual command and staging address
                let mbox_contents = recv_txn.raw_mailbox_contents();
                if mbox_contents.len()
                    < core::mem::size_of::<caliptra_common::mailbox_api::ExternalMailboxCmdReq>()
                {
                    cprintln!("External mailbox command too small");
                    return Err(CaliptraError::ROM_UPDATE_RESET_FLOW_MAILBOX_ACCESS_FAILURE);
                }

                let external_cmd =
                    caliptra_common::mailbox_api::ExternalMailboxCmdReq::ref_from_bytes(
                        &mbox_contents[..core::mem::size_of::<
                            caliptra_common::mailbox_api::ExternalMailboxCmdReq,
                        >()],
                    )
                    .map_err(|_| CaliptraError::ROM_UPDATE_RESET_FLOW_MAILBOX_ACCESS_FAILURE)?;

                let staging_addr = ((external_cmd.axi_address_start_high as u64) << 32)
                    | (external_cmd.axi_address_start_low as u64);
                (
                    external_cmd.command_id,
                    Some(staging_addr),
                    external_cmd.command_size,
                )
            } else {
                (recv_txn.cmd(), None, recv_txn.dlen())
            };

            if actual_cmd != CommandId::FIRMWARE_LOAD.into() {
                cprintln!("Invalid command 0x{:08x} recv", actual_cmd);
                return Err(CaliptraError::ROM_UPDATE_RESET_FLOW_INVALID_FIRMWARE_COMMAND);
            }

            if let Some(addr) = staging_addr {
                AxiAddr::from(addr).checked_offset(0, img_bundle_sz as u64)?;
            }

            let mci_base = env.soc_ifc.mci_base_addr();
            Self::load_manifest(
                &mut manifest,
                &mut recv_txn,
                &mut env.soc_ifc,
                &mut env.dma,
                staging_addr,
            )?;
            report_boot_status(UpdateResetLoadManifestComplete.into());

            let image_source = if env.soc_ifc.subsystem_mode() {
                let axi_start = match staging_addr {
                    Some(addr) => AxiAddr::from(addr),
                    None => AxiAddr::from(mci_base).checked_offset(
                        caliptra_drivers::dma::MCU_SRAM_OFFSET,
                        img_bundle_sz as u64,
                    )?,
                };
                caliptra_common::verifier::ImageSource::Axi {
                    dma: &env.dma,
                    axi_start,
                }
            } else {
                caliptra_common::verifier::ImageSource::MboxMemory(recv_txn.raw_mailbox_contents())
            };
            let info = env.abr.with_mldsa87(|mut mldsa87| {
                let mut venv = FirmwareImageVerificationEnv {
                    sha256: &mut env.sha256,
                    sha2_512_384: &mut env.sha2_512_384,
                    sha2_512_384_acc: &mut env.sha2_512_384_acc,
                    soc_ifc: &mut env.soc_ifc,
                    ecc384: &mut env.ecc384,
                    mldsa87: &mut mldsa87,
                    data_vault: &env.persistent_data.get().rom.data_vault,
                    pcr_bank: &mut env.pcr_bank,
                    image_source,
                    persistent_data: env.persistent_data.get(),
                };
                Self::verify_image(&mut venv, &manifest, img_bundle_sz)
            });
            let info = okref(&info)?;
            if let Some(addr) = staging_addr {
                // Check the word-rounded DMA span before changing persistent boot state.
                let copy_size = u64::from(manifest.runtime.size).div_ceil(4) * 4;
                AxiAddr::from(addr).checked_offset(manifest.runtime.offset as u64, copy_size)?;
            }
            report_boot_status(UpdateResetImageVerificationComplete.into());

            // Point of no return: persistent boot state and ICCM are mutated below.
            // Record UpdateResetStarted in DataVault so an interrupted warm reset is
            // rejected, and treat any failure here as fatal rather than falling back
            // to the previous runtime with partially updated state.
            let mut commit = || -> CaliptraResult<()> {
                let data_vault = &mut env.persistent_data.get_mut().rom.data_vault;
                data_vault.set_rom_update_reset_status(UpdateResetStarted.into());
                Self::populate_data_vault(data_vault, info, &mut env.hmac, &mut env.trng)?;

                // Extend PCR0 and PCR1
                pcr::extend_pcrs(
                    env.persistent_data.get_mut(),
                    &env.soc_ifc,
                    &mut env.pcr_bank,
                    &mut env.sha2_512_384,
                )?;
                report_boot_status(UpdateResetExtendPcrComplete.into());

                cprintln!(
                    "[update-reset] Img verified w/ Vendor ECC Key Index {}",
                    info.vendor_ecc_pub_key_idx
                );

                Self::load_image(
                    &manifest,
                    &mut recv_txn,
                    &mut env.soc_ifc,
                    &mut env.dma,
                    staging_addr,
                )?;
                crate::flow::loaded_image::verify_runtime(&manifest, &mut env.sha2_512_384)?;
                // Complete only after the loaded ICCM contents have been verified.
                recv_txn.complete(true)?;
                Ok(())
            };
            if let Err(err) = commit() {
                handle_fatal_error(err.into());
            }
            Ok(())
        };
        if let Err(e) = process_txn() {
            // To prevent a race condition where the SoC sees the mailbox
            // transaction fail and reads the non-fatal error register before it
            // gets populated, report the non-fatal error code now.
            report_fw_error_non_fatal(e.into());
            return Err(e);
        }

        // Drop the transaction and release the Mailbox lock after the image
        // has been successfully verified and loaded in memory
        drop(recv_txn);
        report_boot_status(UpdateResetLoadImageComplete.into());

        let persistent_data = env.persistent_data.get_mut();
        persistent_data.rom.manifest1 = manifest;
        report_boot_status(UpdateResetOverwriteManifestComplete.into());

        // Set RT version. FMC does not change.
        env.soc_ifc
            .set_rt_fw_rev_id(persistent_data.rom.manifest1.runtime.version);

        let pl0_pauser = FirmwareProcessor::effective_pl0_pauser(&persistent_data.rom.manifest1);
        let data_vault = &mut persistent_data.rom.data_vault;
        data_vault.set_pl0_pauser(pl0_pauser);
        data_vault.set_rom_update_reset_status(UpdateResetComplete.into());

        cprintln!("[update-reset Success] --");
        report_boot_status(UpdateResetComplete.into());

        Ok(())
    }

    fn handle_increase_fw_soft_arb_svn(
        soc_ifc: &SocIfc,
        persistent_data: &mut PersistentDataAccessor,
        mut recv_txn: MailboxRecvTxn,
    ) -> CaliptraResult<()> {
        let validate = || -> CaliptraResult<u32> {
            // Verify request length and checksum.
            let cmd_bytes = FirmwareProcessor::get_and_verify_cmd_bytes(&recv_txn)?;
            let req_svn = IncreaseFwSoftArbSvnReq::read_from_bytes(cmd_bytes)
                .map_err(|_| CaliptraError::FW_PROC_MAILBOX_INVALID_REQUEST_LENGTH)?
                .svn;

            // Enforce PL0 PAUSER authorization using the PMP-locked DataVault entry.
            let caller_id = recv_txn.id();
            let data_vault = &persistent_data.get().rom.data_vault;
            let pl0_pauser = data_vault.pl0_pauser();
            if cfi_launder(caller_id) == RESERVED_PAUSER || cfi_launder(caller_id) != pl0_pauser {
                return Err(CaliptraError::ROM_UPDATE_RESET_FLOW_INCORRECT_PAUSER_PRIVILEGE_LEVEL);
            }

            // Reject when anti-rollback is disabled or device is unprovisioned.
            if cfi_launder(soc_ifc.lifecycle() as u32) == Lifecycle::Unprovisioned as u32
                || cfi_launder(soc_ifc.fuse_bank().anti_rollback_disable())
            {
                return Err(CaliptraError::ROM_UPDATE_RESET_FLOW_SOFT_ARB_SVN_DISABLED);
            }

            // Enforce monotonicity and upper bound: fw_soft_arb_svn <= req_svn <= fw_svn.
            let current_soft_arb_svn = data_vault.fw_soft_arb_svn();
            let current_fw_svn = data_vault.fw_svn();
            if cfi_launder(req_svn) < current_soft_arb_svn || cfi_launder(req_svn) > current_fw_svn
            {
                return Err(CaliptraError::ROM_UPDATE_RESET_FLOW_INVALID_SOFT_ARB_SVN);
            }

            // Re-verify all authorization and bounds invariants under CFI before commit.
            cfi_assert!(
                caller_id != RESERVED_PAUSER
                    && caller_id == pl0_pauser
                    && soc_ifc.lifecycle() != Lifecycle::Unprovisioned
                    && !soc_ifc.fuse_bank().anti_rollback_disable()
                    && req_svn >= current_soft_arb_svn
                    && req_svn <= current_fw_svn
            );

            Ok(req_svn)
        };

        let req_svn = match validate() {
            Ok(svn) => svn,
            Err(e) => {
                // Populate the non-fatal error register before Drop marks the mailbox CmdFailure.
                report_fw_error_non_fatal(e.into());
                return Err(e);
            }
        };

        // Commit new soft ARB SVN (idempotent if req_svn == current_soft_arb_svn).
        persistent_data
            .get_mut()
            .rom
            .data_vault
            .set_fw_soft_arb_svn(req_svn);
        if let Err(err) = recv_txn.complete(true) {
            handle_fatal_error(err.into());
        }
        drop(recv_txn);
        report_boot_status(UpdateResetComplete.into());
        Ok(())
    }

    /// Verify the image
    ///
    /// # Arguments
    ///
    /// * `env` - ROM Environment
    /// * 'manifest'- Manifest
    ///
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    fn verify_image(
        env: &mut FirmwareImageVerificationEnv,
        manifest: &ImageManifest,
        img_bundle_sz: u32,
    ) -> CaliptraResult<ImageVerificationInfo> {
        #[cfg(feature = "fake-rom")]
        let env = &mut FakeRomImageVerificationEnv {
            sha256: env.sha256,
            sha2_512_384: env.sha2_512_384,
            sha2_512_384_acc: env.sha2_512_384_acc,
            soc_ifc: env.soc_ifc,
            data_vault: env.data_vault,
            ecc384: env.ecc384,
            mldsa87: env.mldsa87,
            image_source: match &env.image_source {
                caliptra_common::verifier::ImageSource::MboxMemory(img) => {
                    crate::flow::fake::ImageSource::Memory(img)
                }
                caliptra_common::verifier::ImageSource::Axi { dma, axi_start: _ } => {
                    crate::flow::fake::ImageSource::McuSram(dma)
                }
                _ => panic!("Image source cannot be fips test"),
            },
            persistent_data: env.persistent_data,
        };

        let mut verifier = ImageVerifier::new(env);

        let info = verifier.verify(manifest, img_bundle_sz, ResetReason::UpdateReset)?;

        Ok(info)
    }

    /// Load the image to ICCM & DCCM
    ///
    /// # Arguments
    ///
    /// * `manifest` - Manifest
    /// * `txn`      - Mailbox Receive Transaction
    /// * `soc_ifc`  - SoC Interface
    /// * `dma`      - DMA engine
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    fn load_image(
        manifest: &ImageManifest,
        txn: &mut MailboxRecvTxn,
        soc_ifc: &mut caliptra_drivers::SocIfc,
        dma: &mut Dma,
        staging_addr: Option<u64>,
    ) -> CaliptraResult<()> {
        if soc_ifc.subsystem_mode() {
            let addr =
                staging_addr.ok_or(CaliptraError::ROM_UPDATE_RESET_FLOW_IMAGE_NOT_IN_MCU_SRAM)?;
            Self::load_image_from_mcu(manifest, dma, addr)?;
        } else {
            Self::load_image_from_mbox(manifest, txn)?;
        }
        Ok(())
    }

    /// Load the image from mailbox SRAM to ICCM
    ///
    /// # Arguments
    ///
    /// * `manifest` - Manifest
    /// * `txn`      - Mailbox Receive Transaction
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    fn load_image_from_mbox(
        manifest: &ImageManifest,
        txn: &mut MailboxRecvTxn,
    ) -> CaliptraResult<()> {
        cprintln!(
            "[update-reset] Loading Runtime at addr 0x{:08x} len {}",
            manifest.runtime.load_addr,
            manifest.runtime.size
        );

        let mbox_sram = txn.raw_mailbox_contents();
        let runtime_dest = unsafe {
            let addr = (manifest.runtime.load_addr) as *mut u8;
            core::slice::from_raw_parts_mut(addr, manifest.runtime.size as usize)
        };
        let start = manifest.runtime.offset as usize;
        let end = start + runtime_dest.len();
        if start > end || mbox_sram.len() < end {
            Err(CaliptraError::ROM_UPDATE_RESET_FLOW_MAILBOX_ACCESS_FAILURE)?;
        }
        runtime_dest.copy_from_slice(&mbox_sram[start..end]);

        Ok(())
    }

    /// Load the image from MCU SRAM to ICCM using DMA
    ///
    /// # Arguments
    ///
    /// * `manifest` - Manifest
    /// * `soc_ifc`  - SoC Interface
    /// * `dma`      - DMA engine
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    fn load_image_from_mcu(
        manifest: &ImageManifest,
        dma: &mut Dma,
        staging_addr: u64,
    ) -> CaliptraResult<()> {
        cprintln!(
            "[update-reset] Loading Runtime at addr 0x{:08x} len {} from staging 0x{:016x}",
            manifest.runtime.load_addr,
            manifest.runtime.size,
            staging_addr
        );

        // Load Runtime from staging area
        let runtime_dest = unsafe {
            let addr = (manifest.runtime.load_addr) as *mut u8;
            core::slice::from_raw_parts_mut(addr, manifest.runtime.size as usize)
        };
        let runtime_size_words = runtime_dest.len().div_ceil(4);
        let runtime_words = unsafe {
            core::slice::from_raw_parts_mut(
                runtime_dest.as_mut_ptr() as *mut u32,
                runtime_size_words,
            )
        };
        let source_addr = AxiAddr::from(staging_addr).checked_offset(
            manifest.runtime.offset as u64,
            core::mem::size_of_val(runtime_words) as u64,
        )?;
        dma.read_buffer(source_addr, runtime_words);

        Ok(())
    }

    /// Load the manifest
    ///
    /// # Returns
    ///
    /// * `Manifest` - Caliptra Image Bundle Manifest
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    fn load_manifest(
        manifest: &mut ImageManifest,
        txn: &mut MailboxRecvTxn,
        soc_ifc: &mut caliptra_drivers::SocIfc,
        dma: &mut Dma,
        staging_addr: Option<u64>,
    ) -> CaliptraResult<()> {
        if soc_ifc.subsystem_mode() {
            let addr =
                staging_addr.ok_or(CaliptraError::ROM_UPDATE_RESET_FLOW_IMAGE_NOT_IN_MCU_SRAM)?;
            Self::load_manifest_from_mcu(manifest, dma, addr)
        } else {
            Self::load_manifest_from_mbox(manifest, txn)
        }
    }

    /// Load the manifest from mailbox SRAM
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    fn load_manifest_from_mbox(
        manifest: &mut ImageManifest,
        txn: &mut MailboxRecvTxn,
    ) -> CaliptraResult<()> {
        let mbox_sram = txn.raw_mailbox_contents();
        let manifest_buf = manifest.as_mut_bytes();
        if mbox_sram.len() < manifest_buf.len() {
            Err(CaliptraError::ROM_UPDATE_RESET_FLOW_MAILBOX_ACCESS_FAILURE)?;
        }
        manifest_buf.copy_from_slice(&mbox_sram[..manifest_buf.len()]);
        Ok(())
    }

    /// Load the manifest from MCU SRAM using DMA
    #[cfg_attr(feature = "cfi", cfi_impl_fn)]
    fn load_manifest_from_mcu(
        manifest: &mut ImageManifest,
        dma: &mut Dma,
        staging_addr: u64,
    ) -> CaliptraResult<()> {
        let manifest_buf = manifest.as_mut_bytes();

        // Read manifest from staging area using DMA directly into manifest buffer
        let manifest_size_words = manifest_buf.len().div_ceil(4); // Round up to word boundary
        let manifest_words = unsafe {
            core::slice::from_raw_parts_mut(
                manifest_buf.as_mut_ptr() as *mut u32,
                manifest_size_words,
            )
        };

        let source_addr = AxiAddr::from(staging_addr)
            .checked_offset(0, core::mem::size_of_val(manifest_words) as u64)?;
        dma.read_buffer(source_addr, manifest_words);

        Ok(())
    }

    /// Populate data vault
    ///
    /// # Arguments
    ///
    /// * `env`  - ROM Environment
    /// * `info` - Image Verification Info
    /// * `hmac` - HMAC helper
    /// * `trng` - TRNG helper
    fn populate_data_vault(
        data_vault: &mut DataVault,
        info: &ImageVerificationInfo,
        hmac: &mut Hmac,
        trng: &mut Trng,
    ) -> CaliptraResult<()> {
        data_vault.set_rt_tci(&info.runtime.digest.into());

        let old_min_svn = data_vault.fw_min_svn();
        let new_min_svn = core::cmp::min(old_min_svn, info.fw_svn);

        data_vault.set_fw_svn(info.fw_svn);
        data_vault.set_fw_min_svn(new_min_svn);
        data_vault.set_rt_entry_point(info.runtime.entry_point);

        report_boot_status(UpdateResetPopulateDataVaultComplete.into());

        // Extend the key ladder if the min-SVN is being decremented.
        let decrement_by = old_min_svn - new_min_svn;
        cprintln!("[update-reset] Extending key ladder by {}", decrement_by);

        key_ladder::extend_key_ladder(hmac, trng, decrement_by)?;
        report_boot_status(UpdateResetExtendKeyLadderComplete.into());

        Ok(())
    }
}
