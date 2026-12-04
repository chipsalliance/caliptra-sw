#[doc = "++

Licensed under the Apache-2.0 license.

Abstract:

    Regenerate the template with: cargo run -p caliptra-x509-gen

--"]
#[allow(clippy::needless_lifetimes)]
pub struct InitDevIdCsrTbsEcc384Params<'a> {
    pub public_key: &'a [u8; 97usize],
    pub subject_sn: &'a [u8; 64usize],
    pub ueid: &'a [u8; 17usize],
}
impl InitDevIdCsrTbsEcc384Params<'_> {
    pub const PUBLIC_KEY_LEN: usize = 97usize;
    pub const SUBJECT_SN_LEN: usize = 64usize;
    pub const UEID_LEN: usize = 17usize;
}
pub struct InitDevIdCsrTbsEcc384 {
    tbs: [u8; Self::TBS_TEMPLATE_LEN],
}
impl InitDevIdCsrTbsEcc384 {
    const PUBLIC_KEY_OFFSET: usize = 144usize;
    const SUBJECT_SN_OFFSET: usize = 57usize;
    const UEID_OFFSET: usize = 312usize;
    const PUBLIC_KEY_LEN: usize = 97usize;
    const SUBJECT_SN_LEN: usize = 64usize;
    const UEID_LEN: usize = 17usize;
    pub const TBS_TEMPLATE_LEN: usize = 358usize;
    const TBS_TEMPLATE_LZ4: &'static [u8] = &[
        127u8, 48u8, 130u8, 1u8, 98u8, 2u8, 1u8, 0u8, 82u8, 1u8, 14u8, 28u8, 73u8, 132u8, 1u8,
        31u8, 95u8, 1u8, 0u8, 44u8, 15u8, 94u8, 1u8, 4u8, 15u8, 87u8, 0u8, 45u8, 15u8, 1u8, 0u8,
        14u8, 15u8, 82u8, 1u8, 0u8, 15u8, 46u8, 2u8, 0u8, 31u8, 7u8, 181u8, 2u8, 13u8, 14u8, 208u8,
        0u8, 14u8, 96u8, 2u8, 16u8, 6u8, 9u8, 0u8, 80u8, 5u8, 5u8, 4u8, 100u8, 12u8,
    ];
    #[cfg(test)]
    const TBS_TEMPLATE: [u8; Self::TBS_TEMPLATE_LEN] = {
        let mut result = [0u8; Self::TBS_TEMPLATE_LEN];
        crate::lz4::decompress(
            Self::TBS_TEMPLATE_LZ4,
            crate::lz4::dicts::ROM_DICT,
            &mut result,
        );
        result
    };
    pub fn new(params: &InitDevIdCsrTbsEcc384Params) -> Self {
        let mut tbs = [0u8; Self::TBS_TEMPLATE_LEN];
        crate::lz4::decompress(
            Self::TBS_TEMPLATE_LZ4,
            crate::lz4::dicts::ROM_DICT,
            &mut tbs,
        );
        let mut template = Self { tbs };
        template.apply(params);
        template
    }
    pub fn sign<Sig, Error>(
        &self,
        sign_fn: impl Fn(&[u8]) -> Result<Sig, Error>,
    ) -> Result<Sig, Error> {
        sign_fn(&self.tbs)
    }
    pub fn tbs(&self) -> &[u8] {
        &self.tbs
    }
    fn apply(&mut self, params: &InitDevIdCsrTbsEcc384Params) {
        #[inline(always)]
        fn apply_slice<const OFFSET: usize, const LEN: usize>(
            buf: &mut [u8; 358usize],
            val: &[u8; LEN],
        ) {
            buf[OFFSET..OFFSET + LEN].copy_from_slice(val);
        }
        apply_slice::<{ Self::PUBLIC_KEY_OFFSET }, { Self::PUBLIC_KEY_LEN }>(
            &mut self.tbs,
            params.public_key,
        );
        apply_slice::<{ Self::SUBJECT_SN_OFFSET }, { Self::SUBJECT_SN_LEN }>(
            &mut self.tbs,
            params.subject_sn,
        );
        apply_slice::<{ Self::UEID_OFFSET }, { Self::UEID_LEN }>(&mut self.tbs, params.ueid);
    }
}
