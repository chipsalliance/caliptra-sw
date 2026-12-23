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

pub const NOT_BEFORE: &str = "20230101000000Z";
pub const NOT_AFTER: &str = "99991231235959Z";

pub const TCB_TYPE_CALIPTRA_2_X_FUSE_OWNER_INFO: &[u8] = b"CALIPTRA_2_X_FUSE_OWNER_INFO";
pub const TCB_TYPE_CALIPTRA_2_X_FUSE_VENDOR_INFO: &[u8] = b"CALIPTRA_2_X_FUSE_VENDOR_INFO";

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
