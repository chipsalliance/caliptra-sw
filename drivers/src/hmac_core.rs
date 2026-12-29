// Licensed under the Apache-2.0 license

//! Differences between the HMAC cores of the supported hardware revisions.
//!
//! Each revision has its own `HmacReg` type, so the `HmacReg` that
//! `caliptra_registers` exports selects the implementation at compile time.
//! All implementations are type-checked in every build.

use crate::{wait, HmacMode};

/// Position of a block in the message.
#[derive(Clone, Copy)]
pub(crate) struct HmacBlock {
    /// First block of the message
    pub first: bool,

    /// Final padded block of the message
    pub last: bool,
}

/// How an HMAC core processes one message block.
pub(crate) trait HmacCore {
    /// Returns true if the core outputs a tag for `block`.
    fn outputs_tag(block: HmacBlock) -> bool;

    /// Wait until the core accepts a key from the key vault.
    fn wait_for_key_load(&self);

    /// Hash the loaded block and wait for the core to finish.
    ///
    /// The caller must check the `valid` status for errors.
    fn hash_block(&mut self, block: HmacBlock, mode: HmacMode, csr_mode: bool);
}

/// Caliptra 2.1 has no `LAST` command. The core outputs a tag for every block.
impl HmacCore for caliptra_registers_rev_2_1::hmac::HmacReg {
    #[inline(always)]
    fn outputs_tag(_block: HmacBlock) -> bool {
        true
    }

    /// `hash_block` waits for the core after the key is loaded.
    #[inline(always)]
    fn wait_for_key_load(&self) {}

    #[inline(always)]
    fn hash_block(&mut self, block: HmacBlock, mode: HmacMode, csr_mode: bool) {
        let hmac = self.regs_mut();

        // Wait for the hardware to be ready
        wait::until(|| hmac.hmac512_status().read().ready());

        if block.first {
            // Submit the first block
            hmac.hmac512_ctrl().write(|w| {
                w.init(true)
                    .next(false)
                    .mode(mode == HmacMode::Hmac512)
                    .csr_mode(csr_mode)
            });
        } else {
            // Submit next block in existing hashing chain
            hmac.hmac512_ctrl().write(|w| {
                w.init(false)
                    .next(true)
                    .mode(mode == HmacMode::Hmac512)
                    .csr_mode(csr_mode)
            });
        }

        // Wait for the hmac operation to finish
        wait::until(|| {
            hmac.hmac512_status().read().valid() || hmac.hmac512_status().read().ready()
        });
    }
}

/// Caliptra 2.2 outputs a tag only for the block submitted with `LAST`. After
/// other blocks, the tag registers hold the inner digest.
impl HmacCore for caliptra_registers_latest::hmac::HmacReg {
    #[inline(always)]
    fn outputs_tag(block: HmacBlock) -> bool {
        block.last
    }

    #[inline(always)]
    fn wait_for_key_load(&self) {
        let hmac = self.regs();
        wait::until(|| hmac.hmac512_status().read().ready());
    }

    #[inline(always)]
    fn hash_block(&mut self, block: HmacBlock, mode: HmacMode, csr_mode: bool) {
        let hmac = self.regs_mut();
        hmac.hmac512_ctrl().write(|w| {
            w.init(block.first)
                .next(!block.first)
                .mode(mode == HmacMode::Hmac512)
                .csr_mode(csr_mode)
                .last(block.last)
        });

        // `valid` is also set between blocks, so only `ready` marks completion.
        wait::until(|| hmac.hmac512_status().read().ready());
    }
}
