// Licensed under the Apache-2.0 license

use caliptra_error::{CaliptraError, CaliptraResult};
use caliptra_registers::{csrng::CsrngReg, soc_ifc::SocIfcReg, soc_ifc_trng::SocIfcTrngReg};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    trng_ext::TrngExt, Array4x12, Array4x16, Csrng, EntropyRegs, MfgFlags, PersistentDataAccessor,
};

#[repr(u32)]
pub enum Trng {
    Internal(Csrng) = 0xb714a2b1,
    External(TrngExt) = 0xf3702ce3,
    MfgMode() = 0x0c702ce3,

    // Teach the compiler that "other" values are possible to encourage it not
    // to get too crazy with optimizations. Match statements should handle `_`
    // by jumping to the CFI handler.
    Invalid0 = 0x0060f20f,
    Invalid1 = 0x0a8dfe7a,
}

// Keep `Trng` a single RV32 register (all variants ZSTs) to stay within the
// 256 KiB runtime image budget.
const _: () = assert!(core::mem::size_of::<Trng>() == 4);

impl Trng {
    pub fn new(
        csrng: CsrngReg,
        entropy: EntropyRegs,
        soc_ifc_trng: SocIfcTrngReg,
        soc_ifc: &SocIfcReg,
        persistent_data: PersistentDataAccessor,
    ) -> CaliptraResult<Self> {
        Self::select_source(soc_ifc_trng, soc_ifc, || {
            Csrng::new(csrng, entropy, soc_ifc, persistent_data)
        })
    }

    /// Construct a TRNG handle assuming ROM has already configured and locked
    /// `entropy_src` (for FMC and Runtime). Does not read or mutate ROM
    /// persistent data.
    pub fn new_configured(
        csrng: CsrngReg,
        entropy: EntropyRegs,
        soc_ifc_trng: SocIfcTrngReg,
        soc_ifc: &SocIfcReg,
    ) -> CaliptraResult<Self> {
        Self::select_source(soc_ifc_trng, soc_ifc, || {
            Csrng::new_configured(csrng, entropy)
        })
    }

    fn select_source(
        soc_ifc_trng: SocIfcTrngReg,
        soc_ifc: &SocIfcReg,
        internal: impl FnOnce() -> CaliptraResult<Csrng>,
    ) -> CaliptraResult<Self> {
        // If device is unlocked for debug and RNG support is unavailable, return a fake RNG.
        let regs = soc_ifc.regs();
        let flags: MfgFlags = (regs.cptra_dbg_manuf_service_reg().read() & 0xffff).into();
        if !regs.cptra_hw_config().read().dual_i_trng_en()
            && !regs.cptra_security_state().read().debug_locked()
            && flags.contains(MfgFlags::RNG_SUPPORT_UNAVAILABLE)
        {
            Ok(Self::MfgMode())
        } else if regs.cptra_hw_config().read().i_trng_en() {
            Ok(Self::Internal(internal()?))
        } else {
            Ok(Self::External(TrngExt::new(soc_ifc_trng)))
        }
    }

    /// # Safety
    ///
    /// If the hardware itrng is enabled, the caller MUST ensure that the
    /// peripheral is in a state where new entropy is accessible via the
    /// generate command.
    pub unsafe fn assume_initialized(
        csrng: CsrngReg,
        entropy: EntropyRegs,
        soc_ifc_trng: SocIfcTrngReg,
        soc_ifc: &SocIfcReg,
    ) -> Self {
        if soc_ifc.regs().cptra_hw_config().read().i_trng_en() {
            Self::Internal(Csrng::assume_initialized(csrng, entropy))
        } else {
            Self::External(TrngExt::new(soc_ifc_trng))
        }
    }

    /// Clear DRBG and entropy state before handing off to the next boot
    /// stage. No-op for the external TRNG.
    pub fn clear_for_handoff(&mut self) -> CaliptraResult<()> {
        extern "C" {
            fn cfi_panic_handler(code: u32) -> !;
        }
        match self {
            Self::Internal(csrng) => csrng.clear_for_handoff(),
            Self::External(_) | Self::MfgMode() => Ok(()),
            _ => unsafe {
                cfi_panic_handler(CaliptraError::ROM_CFI_PANIC_UNEXPECTED_MATCH_BRANCH.into())
            },
        }
    }

    /// Stir in additional data to the internal state of the TRNG, if supported.
    /// This is analagous to the NIST update command in SP800-90A.
    pub fn stir(&mut self, additional_data: &[u32]) -> CaliptraResult<()> {
        extern "C" {
            fn cfi_panic_handler(code: u32) -> !;
        }
        match self {
            Self::Internal(csrng) => csrng.update(additional_data),
            Self::External(_) => Err(CaliptraError::DRIVER_TRNG_UPDATE_NOT_SUPPORTED)?,
            Self::MfgMode() => Ok(()),
            _ => unsafe {
                cfi_panic_handler(CaliptraError::ROM_CFI_PANIC_UNEXPECTED_MATCH_BRANCH.into())
            },
        }
    }

    // Keep the buffer wrappers out of line; inlining them at each caller overflows the FW image.
    #[inline(never)]
    pub fn generate(&mut self) -> CaliptraResult<Array4x12> {
        let mut result = Array4x12::default();
        self.generate12_into(&mut result.0)?;
        Ok(result)
    }

    fn generate12_into(&mut self, out: &mut [u32; 12]) -> CaliptraResult<()> {
        extern "C" {
            fn cfi_panic_handler(code: u32) -> !;
        }

        match self {
            Self::Internal(csrng) => csrng.generate12_into(out),
            Self::External(trng_ext) => trng_ext.generate12_into(out),
            Self::MfgMode() => {
                unsafe {
                    let soc_ifc = SocIfcReg::new();
                    if soc_ifc.regs().cptra_security_state().read().debug_locked() {
                        cfi_panic_handler(
                            CaliptraError::ROM_CFI_PANIC_FAKE_TRNG_USED_WITH_DEBUG_LOCK.into(),
                        )
                    }
                }
                out.fill(0xdeadbeef);
                Ok(())
            }
            _ => unsafe {
                cfi_panic_handler(CaliptraError::ROM_CFI_PANIC_UNEXPECTED_MATCH_BRANCH.into())
            },
        }
    }

    pub fn generate4(&mut self) -> CaliptraResult<(u32, u32, u32, u32)> {
        extern "C" {
            fn cfi_panic_handler(code: u32) -> !;
        }

        match self {
            Self::Internal(csrng) => csrng.generate4(),
            Self::External(trng_ext) => trng_ext.generate4(),
            Self::MfgMode() => {
                unsafe {
                    let soc_ifc = SocIfcReg::new();
                    if soc_ifc.regs().cptra_security_state().read().debug_locked() {
                        cfi_panic_handler(
                            CaliptraError::ROM_CFI_PANIC_FAKE_TRNG_USED_WITH_DEBUG_LOCK.into(),
                        )
                    }
                }
                Ok((0xdeadbeef, 0xdeadbeef, 0xdeadbeef, 0xdeadbeef))
            }
            _ => unsafe {
                cfi_panic_handler(CaliptraError::ROM_CFI_PANIC_UNEXPECTED_MATCH_BRANCH.into())
            },
        }
    }

    #[inline(never)]
    pub fn generate16(&mut self) -> CaliptraResult<Array4x16> {
        let mut result = Array4x16::default();
        self.generate16_into(&mut result)?;
        Ok(result)
    }

    /// Generate 16 words into `out`, clearing the entire output on error.
    pub fn generate16_into(&mut self, out: &mut Array4x16) -> CaliptraResult<()> {
        fill_words16(out, |block| self.generate12_into(block))
    }

    pub fn generate8(&mut self) -> CaliptraResult<crate::Array4x8> {
        let a = self.generate()?;
        let mut result = [0u32; 8];
        result.copy_from_slice(&a.0[..8]);
        Ok(crate::Array4x8::from(result))
    }

    pub fn zeroize(&mut self) -> CaliptraResult<()> {
        extern "C" {
            fn cfi_panic_handler(code: u32) -> !;
        }

        match self {
            Self::Internal(csrng) => csrng.zeroize(),
            Self::External(_) | Self::MfgMode() => Ok(()),
            _ => unsafe {
                cfi_panic_handler(CaliptraError::ROM_CFI_PANIC_UNEXPECTED_MATCH_BRANCH.into())
            },
        }
    }

    pub fn disable_entropy_source(&mut self) {
        if let Self::Internal(csrng) = self {
            csrng.disable_entropy_source()
        }
    }
}

fn fill_words16(
    out: &mut Array4x16,
    mut generate12: impl FnMut(&mut [u32; 12]) -> CaliptraResult<()>,
) -> CaliptraResult<()> {
    let result = (|| {
        let [first @ .., _, _, _, _] = &mut out.0;
        generate12(first)?;
        // Keep both requests at 12 words even though the second contributes only four.
        let mut block = Zeroizing::new([0; 12]);
        generate12(&mut block)?;
        out.0[12..].copy_from_slice(&block[..4]);
        Ok(())
    })();
    if result.is_err() {
        out.zeroize();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate16_into_preserves_word_order() {
        let mut out = Array4x16::default();
        let mut next = 1;
        fill_words16(&mut out, |block| {
            for word in block {
                *word = next;
                next += 1;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(out.0, core::array::from_fn(|i| (i + 1) as u32));
    }

    #[test]
    fn generate16_into_clears_output_on_partial_failure() {
        let error = CaliptraError::DRIVER_CSRNG_GENERATE;
        for fail_on in 1..=2 {
            let mut out = Array4x16::new([0xdeadbeef; 16]);
            let mut request = 0;
            let result = fill_words16(&mut out, |block| {
                request += 1;
                if request == fail_on {
                    block[0] = 1;
                    return Err(error);
                }
                block.fill(2);
                Ok(())
            });
            assert_eq!(result, Err(error));
            assert_eq!(out.0, [0; 16]);
        }
    }
}
