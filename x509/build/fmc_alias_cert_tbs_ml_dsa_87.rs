#[doc = "++

Licensed under the Apache-2.0 license.

Abstract:

    Regenerate the template with: cargo run -p caliptra-x509-gen

--"]
#[allow(clippy::needless_lifetimes)]
pub struct FmcAliasCertTbsMlDsa87Params<'a> {
    pub public_key: &'a [u8; 2592usize],
    pub subject_sn: &'a [u8; 64usize],
    pub issuer_sn: &'a [u8; 64usize],
    pub pcr_signing_key_digest: &'a [u8; 48usize],
    pub tcb_info_owner_device_info_hash: &'a [u8; 48usize],
    pub tcb_info_vendor_device_info_hash: &'a [u8; 48usize],
    pub tcb_info_fmc_tci: &'a [u8; 48usize],
    pub serial_number: &'a [u8; 20usize],
    pub subject_key_id: &'a [u8; 20usize],
    pub authority_key_id: &'a [u8; 20usize],
    pub ueid: &'a [u8; 17usize],
    pub not_before: &'a [u8; 15usize],
    pub not_after: &'a [u8; 15usize],
    pub tcb_info_fw_svn: &'a [u8; 1usize],
}
impl FmcAliasCertTbsMlDsa87Params<'_> {
    pub const PUBLIC_KEY_LEN: usize = 2592usize;
    pub const SUBJECT_SN_LEN: usize = 64usize;
    pub const ISSUER_SN_LEN: usize = 64usize;
    pub const PCR_SIGNING_KEY_DIGEST_LEN: usize = 48usize;
    pub const TCB_INFO_OWNER_DEVICE_INFO_HASH_LEN: usize = 48usize;
    pub const TCB_INFO_VENDOR_DEVICE_INFO_HASH_LEN: usize = 48usize;
    pub const TCB_INFO_FMC_TCI_LEN: usize = 48usize;
    pub const SERIAL_NUMBER_LEN: usize = 20usize;
    pub const SUBJECT_KEY_ID_LEN: usize = 20usize;
    pub const AUTHORITY_KEY_ID_LEN: usize = 20usize;
    pub const UEID_LEN: usize = 17usize;
    pub const NOT_BEFORE_LEN: usize = 15usize;
    pub const NOT_AFTER_LEN: usize = 15usize;
    pub const TCB_INFO_FW_SVN_LEN: usize = 1usize;
}
pub struct FmcAliasCertTbsMlDsa87 {
    tbs: [u8; Self::TBS_TEMPLATE_LEN],
}
impl FmcAliasCertTbsMlDsa87 {
    const PUBLIC_KEY_OFFSET: usize = 335usize;
    const SUBJECT_SN_OFFSET: usize = 249usize;
    const ISSUER_SN_OFFSET: usize = 95usize;
    const PCR_SIGNING_KEY_DIGEST_OFFSET: usize = 3051usize;
    const TCB_INFO_OWNER_DEVICE_INFO_HASH_OFFSET: usize = 3138usize;
    const TCB_INFO_VENDOR_DEVICE_INFO_HASH_OFFSET: usize = 3235usize;
    const TCB_INFO_FMC_TCI_OFFSET: usize = 3337usize;
    const SERIAL_NUMBER_OFFSET: usize = 11usize;
    const SUBJECT_KEY_ID_OFFSET: usize = 3428usize;
    const AUTHORITY_KEY_ID_OFFSET: usize = 3461usize;
    const UEID_OFFSET: usize = 2987usize;
    const NOT_BEFORE_OFFSET: usize = 163usize;
    const NOT_AFTER_OFFSET: usize = 180usize;
    const TCB_INFO_FW_SVN_OFFSET: usize = 3319usize;
    const PUBLIC_KEY_LEN: usize = 2592usize;
    const SUBJECT_SN_LEN: usize = 64usize;
    const ISSUER_SN_LEN: usize = 64usize;
    const PCR_SIGNING_KEY_DIGEST_LEN: usize = 48usize;
    const TCB_INFO_OWNER_DEVICE_INFO_HASH_LEN: usize = 48usize;
    const TCB_INFO_VENDOR_DEVICE_INFO_HASH_LEN: usize = 48usize;
    const TCB_INFO_FMC_TCI_LEN: usize = 48usize;
    const SERIAL_NUMBER_LEN: usize = 20usize;
    const SUBJECT_KEY_ID_LEN: usize = 20usize;
    const AUTHORITY_KEY_ID_LEN: usize = 20usize;
    const UEID_LEN: usize = 17usize;
    const NOT_BEFORE_LEN: usize = 15usize;
    const NOT_AFTER_LEN: usize = 15usize;
    const TCB_INFO_FW_SVN_LEN: usize = 1usize;
    pub const TBS_TEMPLATE_LEN: usize = 3481usize;
    const TBS_TEMPLATE_LZ4: &'static [u8] = &[
        67u8, 48u8, 130u8, 13u8, 149u8, 50u8, 0u8, 31u8, 95u8, 1u8, 0u8, 0u8, 10u8, 237u8, 0u8,
        15u8, 169u8, 1u8, 14u8, 28u8, 76u8, 170u8, 1u8, 15u8, 84u8, 0u8, 1u8, 15u8, 1u8, 0u8, 25u8,
        75u8, 48u8, 34u8, 24u8, 15u8, 19u8, 0u8, 13u8, 17u8, 0u8, 98u8, 48u8, 116u8, 49u8, 39u8,
        48u8, 37u8, 151u8, 0u8, 31u8, 30u8, 151u8, 0u8, 2u8, 15u8, 111u8, 1u8, 1u8, 15u8, 154u8,
        0u8, 46u8, 57u8, 130u8, 10u8, 50u8, 30u8, 1u8, 95u8, 3u8, 130u8, 10u8, 33u8, 0u8, 86u8,
        0u8, 45u8, 15u8, 1u8, 0u8, 255u8, 255u8, 255u8, 255u8, 255u8, 255u8, 255u8, 255u8, 255u8,
        214u8, 143u8, 163u8, 130u8, 2u8, 38u8, 48u8, 130u8, 2u8, 34u8, 161u8, 12u8, 0u8, 31u8, 5u8,
        40u8, 13u8, 13u8, 14u8, 131u8, 10u8, 14u8, 211u8, 12u8, 20u8, 12u8, 9u8, 0u8, 10u8, 255u8,
        11u8, 95u8, 2u8, 4u8, 50u8, 4u8, 48u8, 226u8, 10u8, 31u8, 15u8, 188u8, 12u8, 1u8, 13u8,
        53u8, 13u8, 15u8, 87u8, 0u8, 29u8, 42u8, 137u8, 28u8, 103u8, 13u8, 12u8, 208u8, 12u8, 15u8,
        97u8, 0u8, 47u8, 30u8, 29u8, 97u8, 0u8, 13u8, 89u8, 13u8, 15u8, 102u8, 0u8, 47u8, 26u8,
        30u8, 102u8, 0u8, 12u8, 135u8, 13u8, 7u8, 5u8, 14u8, 15u8, 93u8, 1u8, 2u8, 8u8, 57u8, 14u8,
        11u8, 28u8, 0u8, 80u8, 95u8, 95u8, 95u8, 95u8, 95u8,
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
    pub fn new(params: &FmcAliasCertTbsMlDsa87Params) -> Self {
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
    fn apply(&mut self, params: &FmcAliasCertTbsMlDsa87Params) {
        #[inline(always)]
        fn apply_slice<const OFFSET: usize, const LEN: usize>(
            buf: &mut [u8; 3481usize],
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
        apply_slice::<{ Self::ISSUER_SN_OFFSET }, { Self::ISSUER_SN_LEN }>(
            &mut self.tbs,
            params.issuer_sn,
        );
        apply_slice::<{ Self::PCR_SIGNING_KEY_DIGEST_OFFSET }, { Self::PCR_SIGNING_KEY_DIGEST_LEN }>(
            &mut self.tbs,
            params.pcr_signing_key_digest,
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
        apply_slice::<{ Self::SERIAL_NUMBER_OFFSET }, { Self::SERIAL_NUMBER_LEN }>(
            &mut self.tbs,
            params.serial_number,
        );
        apply_slice::<{ Self::SUBJECT_KEY_ID_OFFSET }, { Self::SUBJECT_KEY_ID_LEN }>(
            &mut self.tbs,
            params.subject_key_id,
        );
        apply_slice::<{ Self::AUTHORITY_KEY_ID_OFFSET }, { Self::AUTHORITY_KEY_ID_LEN }>(
            &mut self.tbs,
            params.authority_key_id,
        );
        apply_slice::<{ Self::UEID_OFFSET }, { Self::UEID_LEN }>(&mut self.tbs, params.ueid);
        apply_slice::<{ Self::NOT_BEFORE_OFFSET }, { Self::NOT_BEFORE_LEN }>(
            &mut self.tbs,
            params.not_before,
        );
        apply_slice::<{ Self::NOT_AFTER_OFFSET }, { Self::NOT_AFTER_LEN }>(
            &mut self.tbs,
            params.not_after,
        );
        apply_slice::<{ Self::TCB_INFO_FW_SVN_OFFSET }, { Self::TCB_INFO_FW_SVN_LEN }>(
            &mut self.tbs,
            params.tcb_info_fw_svn,
        );
    }
}
