/*++

Licensed under the Apache-2.0 license.

File Name:

    sha2_512_384acc.rs

Abstract:

    File contains API for SHA2 512/384 accelerator operations

--*/
use crate::wait;
use crate::CaliptraResult;
use crate::Mailbox;
use crate::{Array4x12, Array4x16};

use caliptra_error::CaliptraError;
use caliptra_registers::sha512_acc::enums::ShaCmdE;
use caliptra_registers::sha512_acc::regs::ExecuteWriteVal;
use caliptra_registers::sha512_acc::Sha512AccCsr;

pub type Sha384Digest<'a> = &'a mut Array4x12;
pub type Sha512Digest<'a> = &'a mut Array4x16;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShaAccLockState {
    AssumedLocked = 0xAAAA_AAA5,
    NotAcquired = 0x5555_555A,
}

/// Endianness mode for SHA accelerator streaming operations.
/// Note: data is reversed inside the hardware SHA engine state,
/// so this may have the opposite effect of what is expected and
/// always be tested against hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEndianness {
    /// Maintain native byte order of the data
    Native,
    /// Reorder byte endianness
    Reorder,
}

impl StreamEndianness {
    /// Returns true if endian_toggle should be set to true in the hardware (Native mode = maintain = true)
    fn should_toggle(self) -> bool {
        match self {
            StreamEndianness::Native => true,
            StreamEndianness::Reorder => false,
        }
    }
}

pub struct Sha2_512_384Acc {
    sha512_acc: Sha512AccCsr,
}

impl Sha2_512_384Acc {
    pub fn new(sha512_acc: Sha512AccCsr) -> Self {
        Self { sha512_acc }
    }
    /// Acquire the SHA384 Accelerator lock.
    ///
    /// # Arguments
    ///
    /// * assumed_lock_state - The assumed lock state of the SHA384 Accelerator.
    ///   Note: Callers should pass assumed_lock_state=ShaAccLockState::NotAcquired
    ///   unless they are the first caller to the peripheral after a cold/warm boot.
    ///
    /// # Returns
    ///
    /// * On success, either an object representing the SHA384 accelerator operation or
    ///   'None' if unable to acquire the SHA384 Accelerator lock.
    ///   On failure, an error code.
    ///
    pub fn try_start_operation(
        &mut self,
        assumed_lock_state: ShaAccLockState,
    ) -> CaliptraResult<Option<Sha2_512_384AccOp<'_>>> {
        let sha_acc = self.sha512_acc.regs();

        #[cfg(feature = "fips-test-hooks")]
        if unsafe {
            crate::FipsTestHook::hook_cmd_is_set(
                crate::FipsTestHook::SHA2_512_384_ACC_START_OP_FAILURE,
            )
        } {
            return Ok(None);
        }

        match assumed_lock_state {
            ShaAccLockState::NotAcquired => {
                if sha_acc.lock().read().lock() {
                    // Either SOC has the lock (correct state),
                    // or the uC has the lock but the caller doesn't realize it (bug).
                    Ok(None)
                } else {
                    // The uC acquired the lock just now.
                    Ok(Some(Sha2_512_384AccOp {
                        sha512_acc: &mut self.sha512_acc,
                    }))
                }
            }
            ShaAccLockState::AssumedLocked => {
                if sha_acc.lock().read().lock() {
                    // SHA Acc is locked and the caller is assuming that the uC has it.
                    Ok(Some(Sha2_512_384AccOp {
                        sha512_acc: &mut self.sha512_acc,
                    }))
                } else {
                    // Caller expected uC to already have the lock, but uC actually didn't (bug)
                    Err(CaliptraError::DRIVER_SHA2_512_384ACC_UNEXPECTED_ACQUIRED_LOCK_STATE)
                }
            }
        }
    }

    /// Zeroize the hardware registers.
    ///
    /// This is useful to call from a fatal-error-handling routine.
    ///
    /// # Safety
    ///
    /// The caller must be certain that the results of any pending cryptographic
    /// operations will not be used after this function is called.
    ///
    /// This function is safe to call from a trap handler.
    pub unsafe fn zeroize() {
        let mut sha512_acc = Sha512AccCsr::new();
        sha512_acc.regs_mut().control().write(|w| w.zeroize(true));
    }

    /// Lock the accelerator.
    ///
    /// This is useful to call from a fatal-error-handling routine.
    ///
    /// # Safety
    ///
    /// The caller must be certain that the results of any pending cryptographic
    /// operations will not be used after this function is called.
    ///
    /// This function is safe to call from a trap handler.
    pub unsafe fn lock() {
        let sha512_acc = Sha512AccCsr::new();
        while sha512_acc.regs().lock().read().lock()
            && sha512_acc.regs().status().read().soc_has_lock()
        {}
    }

    /// Like [`Self::lock`], but give up if Caliptra's own DMA holds the lock
    /// (a CM_SHA_DMA_INIT stream). The uC cannot release that lock, so
    /// [`Self::lock`] would wait forever. No SoC user can use the accelerator
    /// while the DMA holds it.
    ///
    /// # Safety
    ///
    /// The caller must be certain that the results of any pending cryptographic
    /// operations will not be used after this function is called.
    ///
    /// This function is safe to call from a trap handler.
    #[cfg(feature = "runtime")]
    pub unsafe fn lock_unless_held_by_dma() {
        let sha512_acc = Sha512AccCsr::new();
        let dma_user = caliptra_registers::soc_ifc::SocIfcReg::new()
            .regs()
            .ss_caliptra_dma_axi_user()
            .read();
        while sha512_acc.regs().lock().read().lock()
            && sha512_acc.regs().status().read().soc_has_lock()
            && sha512_acc.regs().user().read() != dma_user
        {}
    }

    /// Try to acquire the accelerator lock.
    ///
    /// This is useful to call from a fatal-error-handling routine.
    ///
    /// # Safety
    ///
    /// The caller must be certain that the results of any pending cryptographic
    /// operations will not be used after this function is called.
    ///
    /// This function is safe to call from a trap handler.
    pub unsafe fn try_lock() {
        let sha512_acc = Sha512AccCsr::new();
        sha512_acc.regs().lock().read().lock();
    }
}

pub struct Sha2_512_384AccOp<'a> {
    sha512_acc: &'a mut Sha512AccCsr,
}

impl Drop for Sha2_512_384AccOp<'_> {
    /// Release the SHA384 Accelerator lock.
    ///
    /// # Arguments
    ///
    /// * None
    fn drop(&mut self) {
        let sha_acc = self.sha512_acc.regs_mut();
        sha_acc.lock().write(|w| w.lock(true));
    }
}

impl Sha2_512_384AccOp<'_> {
    /// Write data dword by dword to the datain register
    fn write_data_to_datain(&mut self, data: &[u8]) {
        for chunk in data.chunks(4) {
            let mut dword = [0u8; 4];
            dword[..chunk.len()].copy_from_slice(chunk);
            self.sha512_acc
                .regs_mut()
                .datain()
                .write(|_| u32::from_le_bytes(dword));
        }
    }

    /// Write multiple concatenated slices dword by dword to the datain register
    /// without injecting zero padding at intermediate slice boundaries.
    fn write_slices_to_datain(&mut self, slices: &[&[u8]]) {
        let mut dword = [0u8; 4];
        let mut fill = 0usize;
        for data in slices {
            for &byte in *data {
                if let Some(slot) = dword.get_mut(fill) {
                    *slot = byte;
                }
                fill += 1;
                if fill == 4 {
                    self.sha512_acc
                        .regs_mut()
                        .datain()
                        .write(|_| u32::from_le_bytes(dword));
                    dword = [0u8; 4];
                    fill = 0;
                }
            }
        }
        if fill > 0 {
            self.sha512_acc
                .regs_mut()
                .datain()
                .write(|_| u32::from_le_bytes(dword));
        }
    }

    /// Perform SHA 384 digest on a byte slice
    ///
    /// # Arguments
    ///
    /// * `data` - byte slice to hash
    /// * `endianness` - byte endianness mode (Native or Reorder)
    /// * `digest` - buffer to populate with resulting digest
    pub fn digest_384_slice(
        &mut self,
        data: &[u8],
        endianness: StreamEndianness,
        digest: Sha384Digest,
    ) -> CaliptraResult<()> {
        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            crate::FipsTestHook::error_if_hook_set(crate::FipsTestHook::SHA384_DIGEST_FAILURE)?
        }

        let dlen = u32::try_from(data.len())
            .map_err(|_| CaliptraError::DRIVER_SHA2_512_384ACC_INDEX_OUT_OF_BOUNDS)?;

        // Start streaming
        self.stream_start_384(dlen, endianness)?;

        // Write data dword by dword to datain register
        self.write_data_to_datain(data);

        // Finish streaming and get digest
        self.stream_finish_384(digest)?;

        Ok(())
    }

    /// Perform SHA 384 digest on multiple byte slices (concatenated)
    ///
    /// # Arguments
    ///
    /// * `slices` - array of byte slices to hash (in order)
    /// * `endianness` - byte endianness mode (Native or Reorder)
    /// * `digest` - buffer to populate with resulting digest
    pub fn digest_384_slices(
        &mut self,
        slices: &[&[u8]],
        endianness: StreamEndianness,
        digest: Sha384Digest,
    ) -> CaliptraResult<()> {
        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            crate::FipsTestHook::error_if_hook_set(crate::FipsTestHook::SHA384_DIGEST_FAILURE)?
        }

        // Calculate total length
        let dlen: u32 = slices.iter().try_fold(0u32, |acc, s| {
            let len = u32::try_from(s.len())
                .map_err(|_| CaliptraError::DRIVER_SHA2_512_384ACC_INDEX_OUT_OF_BOUNDS)?;
            acc.checked_add(len)
                .ok_or(CaliptraError::DRIVER_SHA2_512_384ACC_INDEX_OUT_OF_BOUNDS)
        })?;

        // Start streaming
        self.stream_start_384(dlen, endianness)?;

        // Write data from all slices dword by dword to datain register
        self.write_slices_to_datain(slices);

        // Finish streaming and get digest
        self.stream_finish_384(digest)?;

        Ok(())
    }

    /// Perform SHA 512 digest on a byte slice
    ///
    /// # Arguments
    ///
    /// * `data` - byte slice to hash
    /// * `endianness` - byte endianness mode (Native or Reorder)
    /// * `digest` - buffer to populate with resulting digest
    pub fn digest_512_slice(
        &mut self,
        data: &[u8],
        endianness: StreamEndianness,
        digest: Sha512Digest,
    ) -> CaliptraResult<()> {
        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            crate::FipsTestHook::error_if_hook_set(
                crate::FipsTestHook::SHA2_512_384_ACC_DIGEST_512_FAILURE,
            )?
        }

        let dlen = u32::try_from(data.len())
            .map_err(|_| CaliptraError::DRIVER_SHA2_512_384ACC_INDEX_OUT_OF_BOUNDS)?;

        // Start streaming
        self.stream_start_512(dlen, endianness)?;

        // Write data dword by dword to datain register
        self.write_data_to_datain(data);

        // Finish streaming and get digest
        self.stream_finish_512(digest)?;

        Ok(())
    }

    /// Perform SHA 512 digest on multiple byte slices (concatenated)
    ///
    /// # Arguments
    ///
    /// * `slices` - array of byte slices to hash (in order)
    /// * `endianness` - byte endianness mode (Native or Reorder)
    /// * `digest` - buffer to populate with resulting digest
    pub fn digest_512_slices(
        &mut self,
        slices: &[&[u8]],
        endianness: StreamEndianness,
        digest: Sha512Digest,
    ) -> CaliptraResult<()> {
        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            crate::FipsTestHook::error_if_hook_set(
                crate::FipsTestHook::SHA2_512_384_ACC_DIGEST_512_FAILURE,
            )?
        }

        // Calculate total length
        let dlen: u32 = slices.iter().try_fold(0u32, |acc, s| {
            let len = u32::try_from(s.len())
                .map_err(|_| CaliptraError::DRIVER_SHA2_512_384ACC_INDEX_OUT_OF_BOUNDS)?;
            acc.checked_add(len)
                .ok_or(CaliptraError::DRIVER_SHA2_512_384ACC_INDEX_OUT_OF_BOUNDS)
        })?;

        // Start streaming
        self.stream_start_512(dlen, endianness)?;

        // Write data from all slices dword by dword to datain register
        self.write_slices_to_datain(slices);

        // Finish streaming and get digest
        self.stream_finish_512(digest)?;

        Ok(())
    }

    /// Prepare the SHA accelerator for streaming.
    ///
    /// # Arguments
    ///
    /// * `dlen` - length of data that will be hashed
    /// * `endianness` - byte endianness mode (Native or Reorder)
    pub fn stream_start_384(
        &mut self,
        dlen: u32,
        endianness: StreamEndianness,
    ) -> CaliptraResult<()> {
        let sha_acc = self.sha512_acc.regs_mut();

        // Set the SHA accelerator mode and set the option to maintain the DWORD
        // endianess of the data in the mailbox provided to the SHA384 engine.
        sha_acc.mode().write(|w| {
            w.mode(|_| ShaCmdE::ShaStream384)
                .endian_toggle(endianness.should_toggle())
        });

        // Set the data length to hash.
        sha_acc.dlen().write(|_| dlen);
        Ok(())
    }

    /// Execute and finish SHA accelerator streaming operation.
    pub fn stream_finish_384(&mut self, digest: Sha384Digest) -> CaliptraResult<()> {
        let sha_acc = self.sha512_acc.regs_mut();

        // signal that we are done streaming
        sha_acc.execute().write(|w| w.execute(true));

        self.stream_wait_for_done_384(digest)
    }

    /// Wait for the SHA accelerator streaming operation to finish.
    pub fn stream_wait_for_done_384(&mut self, digest: Sha384Digest) -> CaliptraResult<()> {
        let sha_acc = self.sha512_acc.regs_mut();

        // Wait for the digest operation to finish
        wait::until(|| sha_acc.status().read().valid());

        *digest = Array4x12::read_from_reg(sha_acc.digest().truncate::<12>());

        // Zeroize the hardware registers.
        self.sha512_acc
            .regs_mut()
            .control()
            .write(|w| w.zeroize(true));
        Ok(())
    }

    /// Prepare the SHA accelerator for streaming.
    ///
    /// # Arguments
    ///
    /// * `dlen` - length of data that will be hashed
    /// * `endianness` - byte endianness mode (Native or Reorder)
    pub fn stream_start_512(
        &mut self,
        dlen: u32,
        endianness: StreamEndianness,
    ) -> CaliptraResult<()> {
        let sha_acc = self.sha512_acc.regs_mut();

        // Set the SHA accelerator mode and set the option to maintain the DWORD
        // endianess of the data in the mailbox provided to the SHA512 engine.
        sha_acc.mode().write(|w| {
            w.mode(|_| ShaCmdE::ShaStream512)
                .endian_toggle(endianness.should_toggle())
        });

        // Set the data length to hash.
        sha_acc.dlen().write(|_| dlen);
        Ok(())
    }

    /// Execute and finish SHA accelerator streaming operation.
    pub fn stream_finish_512(&mut self, digest: Sha512Digest) -> CaliptraResult<()> {
        let sha_acc = self.sha512_acc.regs_mut();

        // signal that we are done streaming
        sha_acc.execute().write(|w| w.execute(true));

        self.stream_wait_for_done_512(digest)
    }

    /// Wait for the SHA accelerator streaming operation to finish.
    pub fn stream_wait_for_done_512(&mut self, digest: Sha512Digest) -> CaliptraResult<()> {
        let sha_acc = self.sha512_acc.regs_mut();

        // Wait for the digest operation to finish
        wait::until(|| sha_acc.status().read().valid());

        *digest = Array4x16::read_from_reg(sha_acc.digest());

        // Zeroize the hardware registers.
        self.sha512_acc
            .regs_mut()
            .control()
            .write(|w| w.zeroize(true));
        Ok(())
    }

    /// Perform SHA digest with a configurable mode
    ///
    /// # Arguments
    ///
    /// * `dlen` - length of data to read from the mailbox
    /// * `start_address` - start offset for the data in the mailbox
    /// * `endianness` - byte endianness mode (Native or Reorder)
    /// * `cmd` - SHA mode/command to use from ShaCmdE
    fn digest_generic(
        &mut self,
        dlen: u32,
        start_address: u32,
        endianness: StreamEndianness,
        cmd: ShaCmdE,
    ) -> CaliptraResult<()> {
        let sha_acc = self.sha512_acc.regs_mut();

        let mbox_len = Mailbox::get_mbox_size();

        if start_address >= mbox_len
            || start_address
                .checked_add(dlen)
                .is_none_or(|end| end > mbox_len)
        {
            return Err(CaliptraError::DRIVER_SHA2_512_384ACC_INDEX_OUT_OF_BOUNDS);
        }

        // Set the data length to read from the mailbox.
        sha_acc.dlen().write(|_| dlen);

        // Set the start offset of the data in the mailbox.
        sha_acc.start_address().write(|_| start_address);

        // Set the SHA accelerator mode and set the option to maintain the DWORD
        // endianess of the data in the mailbox provided to the SHA384 engine.
        sha_acc
            .mode()
            .write(|w| w.mode(|_| cmd).endian_toggle(endianness.should_toggle()));

        // Trigger the SHA operation.
        sha_acc.execute().write(|_| ExecuteWriteVal::from(1));

        // Wait for the digest operation to finish
        wait::until(|| sha_acc.status().read().valid());

        Ok(())
    }

    /// Perform SHA 384 digest
    ///
    /// # Arguments
    ///
    /// * `dlen` - length of data to read from the mailbox
    /// * `start_address` - start offset for the data in the mailbox
    /// * `endianness` - byte endianness mode (Native or Reorder)
    /// * `digest` - buffer to populate with resulting digest
    pub fn digest_384(
        &mut self,
        dlen: u32,
        start_address: u32,
        endianness: StreamEndianness,
        digest: Sha384Digest,
    ) -> CaliptraResult<()> {
        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            crate::FipsTestHook::error_if_hook_set(crate::FipsTestHook::SHA384_DIGEST_FAILURE)?
        }

        self.digest_generic(dlen, start_address, endianness, ShaCmdE::ShaMbox384)?;

        // Copy digest to buffer
        let sha_acc = self.sha512_acc.regs();
        *digest = Array4x12::read_from_reg(sha_acc.digest().truncate::<12>());

        // Zeroize the hardware registers.
        self.sha512_acc
            .regs_mut()
            .control()
            .write(|w| w.zeroize(true));

        Ok(())
    }

    /// Perform SHA 512 digest
    ///
    /// # Arguments
    ///
    /// * `dlen` - length of data to read from the mailbox
    /// * `start_address` - start offset for the data in the mailbox
    /// * `endianness` - byte endianness mode (Native or Reorder)
    /// * `digest` - buffer to populate with resulting digest
    pub fn digest_512(
        &mut self,
        dlen: u32,
        start_address: u32,
        endianness: StreamEndianness,
        digest: Sha512Digest,
    ) -> CaliptraResult<()> {
        #[cfg(feature = "fips-test-hooks")]
        unsafe {
            crate::FipsTestHook::error_if_hook_set(
                crate::FipsTestHook::SHA2_512_384_ACC_DIGEST_512_FAILURE,
            )?
        }

        self.digest_generic(dlen, start_address, endianness, ShaCmdE::ShaMbox512)?;

        // Copy digest to buffer
        let sha_acc = self.sha512_acc.regs();
        *digest = Array4x16::read_from_reg(sha_acc.digest());

        #[cfg(feature = "fips-test-hooks")]
        {
            *digest = unsafe {
                crate::FipsTestHook::corrupt_data_if_hook_set(
                    crate::FipsTestHook::SHA2_512_384_ACC_CORRUPT_DIGEST_512,
                    digest,
                )
            };
        }

        // Zeroize the hardware registers.
        self.sha512_acc
            .regs_mut()
            .control()
            .write(|w| w.zeroize(true));

        Ok(())
    }
}
