#[doc = "++

Licensed under the Apache-2.0 license.

Abstract:

    Regenerate the template with: cargo run -p caliptra-x509-gen

--"]
#[allow(clippy::needless_lifetimes)]
pub struct FmcAliasTbsMlDsa87Params<'a> {
    pub public_key: &'a [u8; 2592usize],
    pub subject_sn: &'a [u8; 64usize],
    pub tcb_info_owner_device_info_hash: &'a [u8; 48usize],
    pub tcb_info_vendor_device_info_hash: &'a [u8; 48usize],
    pub tcb_info_fmc_tci: &'a [u8; 48usize],
    pub ueid: &'a [u8; 17usize],
    pub tcb_info_fw_svn: &'a [u8; 1usize],
}
impl FmcAliasTbsMlDsa87Params<'_> {
    pub const PUBLIC_KEY_LEN: usize = 2592usize;
    pub const SUBJECT_SN_LEN: usize = 64usize;
    pub const TCB_INFO_OWNER_DEVICE_INFO_HASH_LEN: usize = 48usize;
    pub const TCB_INFO_VENDOR_DEVICE_INFO_HASH_LEN: usize = 48usize;
    pub const TCB_INFO_FMC_TCI_LEN: usize = 48usize;
    pub const UEID_LEN: usize = 17usize;
    pub const TCB_INFO_FW_SVN_LEN: usize = 1usize;
}
pub struct FmcAliasTbsMlDsa87 {
    tbs: [u8; Self::TBS_TEMPLATE_LEN],
}
impl FmcAliasTbsMlDsa87 {
    const PUBLIC_KEY_OFFSET: usize = 147usize;
    const SUBJECT_SN_OFFSET: usize = 61usize;
    const TCB_INFO_OWNER_DEVICE_INFO_HASH_OFFSET: usize = 2903usize;
    const TCB_INFO_VENDOR_DEVICE_INFO_HASH_OFFSET: usize = 3000usize;
    const TCB_INFO_FMC_TCI_OFFSET: usize = 3102usize;
    const UEID_OFFSET: usize = 2818usize;
    const TCB_INFO_FW_SVN_OFFSET: usize = 3084usize;
    const PUBLIC_KEY_LEN: usize = 2592usize;
    const SUBJECT_SN_LEN: usize = 64usize;
    const TCB_INFO_OWNER_DEVICE_INFO_HASH_LEN: usize = 48usize;
    const TCB_INFO_VENDOR_DEVICE_INFO_HASH_LEN: usize = 48usize;
    const TCB_INFO_FMC_TCI_LEN: usize = 48usize;
    const UEID_LEN: usize = 17usize;
    const TCB_INFO_FW_SVN_LEN: usize = 1usize;
    pub const TBS_TEMPLATE_LEN: usize = 3182usize;
    const TBS_TEMPLATE_LZ4: &'static [u8] = &[
        121u8, 48u8, 130u8, 12u8, 106u8, 2u8, 1u8, 0u8, 59u8, 0u8, 9u8, 20u8, 1u8, 4u8, 72u8, 0u8,
        61u8, 70u8, 77u8, 67u8, 134u8, 1u8, 31u8, 95u8, 1u8, 0u8, 44u8, 73u8, 48u8, 130u8, 10u8,
        50u8, 233u8, 0u8, 95u8, 3u8, 130u8, 10u8, 33u8, 0u8, 86u8, 0u8, 45u8, 15u8, 1u8, 0u8,
        255u8, 255u8, 255u8, 255u8, 255u8, 255u8, 255u8, 255u8, 255u8, 214u8, 15u8, 92u8, 12u8,
        60u8, 14u8, 150u8, 10u8, 15u8, 6u8, 12u8, 31u8, 13u8, 0u8, 13u8, 15u8, 212u8, 0u8, 29u8,
        41u8, 137u8, 28u8, 210u8, 12u8, 13u8, 219u8, 11u8, 15u8, 97u8, 0u8, 47u8, 30u8, 29u8, 97u8,
        0u8, 13u8, 82u8, 12u8, 15u8, 102u8, 0u8, 47u8, 26u8, 30u8, 102u8, 0u8, 37u8, 77u8, 67u8,
        250u8, 12u8, 80u8, 95u8, 73u8, 78u8, 70u8, 79u8,
    ];
    #[cfg(test)]
    const TBS_TEMPLATE: [u8; Self::TBS_TEMPLATE_LEN] = {
        let mut result = [0u8; Self::TBS_TEMPLATE_LEN];
        crate::lz4::decompress(
            Self::TBS_TEMPLATE_LZ4,
            crate::lz4::dicts::FMC_DICT,
            &mut result,
        );
        result
    };
    pub fn new(params: &FmcAliasTbsMlDsa87Params) -> Self {
        let mut tbs = [0u8; Self::TBS_TEMPLATE_LEN];
        crate::lz4::decompress(
            Self::TBS_TEMPLATE_LZ4,
            crate::lz4::dicts::FMC_DICT,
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
    fn apply(&mut self, params: &FmcAliasTbsMlDsa87Params) {
        #[inline(always)]
        fn apply_slice<const OFFSET: usize, const LEN: usize>(
            buf: &mut [u8; 3182usize],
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
        apply_slice::<
            { Self::TCB_INFO_OWNER_DEVICE_INFO_HASH_OFFSET },
            { Self::TCB_INFO_OWNER_DEVICE_INFO_HASH_LEN },
        >(&mut self.tbs, params.tcb_info_owner_device_info_hash);
        apply_slice::<
            { Self::TCB_INFO_VENDOR_DEVICE_INFO_HASH_OFFSET },
            { Self::TCB_INFO_VENDOR_DEVICE_INFO_HASH_LEN },
        >(&mut self.tbs, params.tcb_info_vendor_device_info_hash);
        apply_slice::<{ Self::TCB_INFO_FMC_TCI_OFFSET }, { Self::TCB_INFO_FMC_TCI_LEN }>(
            &mut self.tbs,
            params.tcb_info_fmc_tci,
        );
        apply_slice::<{ Self::UEID_OFFSET }, { Self::UEID_LEN }>(&mut self.tbs, params.ueid);
        apply_slice::<{ Self::TCB_INFO_FW_SVN_OFFSET }, { Self::TCB_INFO_FW_SVN_LEN }>(
            &mut self.tbs,
            params.tcb_info_fw_svn,
        );
    }
}
