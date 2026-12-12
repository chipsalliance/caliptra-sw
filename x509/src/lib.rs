/*++

Licensed under the Apache-2.0 license.

File Name:

    lib.rs

Abstract:

    Main entry point for Caliptra X509 related functionality

--*/

#![cfg_attr(not(feature = "std"), no_std)]

mod cert_bldr;
mod der_helper;
mod fmc_alias_cert_ecc_384;
mod fmc_alias_cert_mldsa_87;
mod fmc_alias_csr_ecc_384;
mod fmc_alias_csr_mldsa_87;
mod idevid_csr_ecc_384;
mod idevid_csr_mldsa_87;
mod ldevid_cert_ecc_384;
mod ldevid_cert_mldsa_87;
mod ldevid_csr_ecc_384;
mod ldevid_csr_mldsa_87;
mod ocp_lock_hpke_certs;
mod rt_alias_cert_ecc_384;
mod rt_alias_cert_mldsa_87;
mod rt_alias_csr_ecc_384;
mod rt_alias_csr_mldsa_87;
mod test_util;

pub use cert_bldr::{
    Ecdsa384CertBuilder, Ecdsa384CsrBuilder, Ecdsa384Signature, MlDsa87CertBuilder,
    MlDsa87CsrBuilder, MlDsa87Signature,
};
pub use der_helper::{der_encode_len, der_encode_uint, der_uint_len};
pub use fmc_alias_cert_ecc_384::{FmcAliasCertTbsEcc384, FmcAliasCertTbsEcc384Params};
pub use fmc_alias_cert_mldsa_87::{FmcAliasCertTbsMlDsa87, FmcAliasCertTbsMlDsa87Params};
pub use fmc_alias_csr_ecc_384::{FmcAliasCsrTbsEcc384, FmcAliasCsrTbsEcc384Params};
pub use fmc_alias_csr_mldsa_87::{FmcAliasTbsMlDsa87, FmcAliasTbsMlDsa87Params};
pub use idevid_csr_ecc_384::{InitDevIdCsrTbsEcc384, InitDevIdCsrTbsEcc384Params};
pub use idevid_csr_mldsa_87::{InitDevIdCsrTbsMlDsa87, InitDevIdCsrTbsMlDsa87Params};
pub use ldevid_cert_ecc_384::{LocalDevIdCertTbsEcc384, LocalDevIdCertTbsEcc384Params};
pub use ldevid_cert_mldsa_87::{LocalDevIdCertTbsMlDsa87, LocalDevIdCertTbsMlDsa87Params};
pub use ldevid_csr_ecc_384::{LocalDevIdCsrTbsEcc384, LocalDevIdCsrTbsEcc384Params};
pub use ldevid_csr_mldsa_87::{LocalDevIdCsrTbsMlDsa87, LocalDevIdCsrTbsMlDsa87Params};
pub use rt_alias_cert_ecc_384::{RtAliasCertTbsEcc384, RtAliasCertTbsEcc384Params};
pub use rt_alias_cert_mldsa_87::{RtAliasCertTbsMlDsa87, RtAliasCertTbsMlDsa87Params};
pub use rt_alias_csr_ecc_384::{RtAliasCsrTbsEcc384, RtAliasCsrTbsEcc384Params};
pub use rt_alias_csr_mldsa_87::{RtAliasCsrTbsMlDsa87, RtAliasCsrTbsMlDsa87Params};

pub use ocp_lock_hpke_certs::{
    ecdh_384_ecc_348::{OcpLockEcdh384CertTbsEcc384, OcpLockEcdh384CertTbsEcc384Params},
    ecdh_384_mldsa_87::{OcpLockEcdh384CertTbsMlDsa87, OcpLockEcdh384CertTbsMlDsa87Params},
    hybrid_ecc_384::{OcpLockHybridCertTbsEcc384, OcpLockHybridCertTbsEcc384Params},
    hybrid_mldsa_87::{OcpLockHybridCertTbsMlDsa87, OcpLockHybridCertTbsMlDsa87Params},
    ml_kem_ecc_348::{OcpLockMlKemCertTbsEcc384, OcpLockMlKemCertTbsEcc384Params},
    ml_kem_mldsa_87::{OcpLockMlKemCertTbsMlDsa87, OcpLockMlKemCertTbsMlDsa87Params},
};
use zeroize::Zeroize;

/// Firmware SVN metadata encoded in `RT_Alias` `TcbInfo.vendorInfo`.
#[repr(C)]
#[derive(Debug, Default, Copy, Clone, Eq, PartialEq)]
pub struct FwSvnInfo {
    pub fw_min_svn: u8,
    pub fw_fuse_svn: u8,
    pub fw_soft_arb_svn: u8,
}

impl FwSvnInfo {
    pub const fn to_bytes(self) -> [u8; 3] {
        [self.fw_min_svn, self.fw_fuse_svn, self.fw_soft_arb_svn]
    }

    pub const fn from_bytes(bytes: [u8; 3]) -> Self {
        Self {
            fw_min_svn: bytes[0],
            fw_fuse_svn: bytes[1],
            fw_soft_arb_svn: bytes[2],
        }
    }
}

impl From<FwSvnInfo> for [u8; 3] {
    fn from(info: FwSvnInfo) -> Self {
        info.to_bytes()
    }
}

impl From<[u8; 3]> for FwSvnInfo {
    fn from(bytes: [u8; 3]) -> Self {
        Self::from_bytes(bytes)
    }
}

impl TryFrom<&[u8]> for FwSvnInfo {
    type Error = core::array::TryFromSliceError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let bytes: [u8; 3] = bytes.try_into()?;
        Ok(Self::from_bytes(bytes))
    }
}

pub const NOT_BEFORE: &str = "20230101000000Z";
pub const NOT_AFTER: &str = "99991231235959Z";

#[derive(Debug, Zeroize)]
pub struct NotBefore {
    pub value: [u8; 15],
}

impl Default for NotBefore {
    fn default() -> Self {
        let mut nb: NotBefore = NotBefore { value: [0u8; 15] };

        nb.value.copy_from_slice(NOT_BEFORE.as_bytes());
        nb
    }
}

#[derive(Debug, Zeroize)]
pub struct NotAfter {
    pub value: [u8; 15],
}

impl Default for NotAfter {
    fn default() -> Self {
        let mut nf: NotAfter = NotAfter { value: [0u8; 15] };

        nf.value.copy_from_slice(NOT_AFTER.as_bytes());
        nf
    }
}

#[cfg(test)]
mod tests {
    use super::FwSvnInfo;

    #[test]
    fn test_fw_svn_info_encoding() {
        assert_eq!(core::mem::size_of::<FwSvnInfo>(), 3);

        let info = FwSvnInfo {
            fw_min_svn: 5,
            fw_fuse_svn: 3,
            fw_soft_arb_svn: 7,
        };
        let bytes = info.to_bytes();
        assert_eq!(bytes, [5, 3, 7]);
        assert_eq!(FwSvnInfo::from_bytes(bytes), info);
        assert_eq!(FwSvnInfo::try_from(bytes.as_slice()).unwrap(), info);
        assert!(FwSvnInfo::try_from(&[5, 3][..]).is_err());
        assert!(FwSvnInfo::try_from(&[5, 3, 7, 0][..]).is_err());
    }
}
