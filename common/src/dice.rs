/*++

Licensed under the Apache-2.0 license.

File Name:

    dice.rs

Abstract:

    DICE-related

--*/

use caliptra_api::mailbox::{AlgorithmType, GetLdevCertResp, MailboxRespHeader, ResponseVarSize};
use caliptra_drivers::{
    sha2_512_384::Sha2DigestOpTrait, Array4x12, CaliptraError, CaliptraResult, DataVault,
    Ecc384Signature, Mldsa87Signature, PersistentData, Sha2_512_384, SocIfc,
};
use caliptra_x509::{Ecdsa384CertBuilder, Ecdsa384Signature, MlDsa87CertBuilder};
use core::mem::offset_of;
use zerocopy::{little_endian::U32, FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::hmac_cm::mutrefbytes;

/// `vendorInfo` format version (`major[7:4] | minor[3:0]`; `0x10` = v1.0 for Caliptra 2.2).
pub const FUSE_INFO_VENDOR_INFO_VERSION: u8 = 0x10;

// For both owner and vendor TCB info, `fwids[0]` covers all measured fields.
// `vendorInfo` exposes only security-critical state that can change or ratchet
// in the field so certificate-only verifiers can check it directly:
// - Owner: anti-rollback policy, key revocations, and SVN floors.
// - Vendor: debug lock state and active ECC and PQC key indices.

/// Raw `TcbInfo.vendorInfo` payload for `CALIPTRA_2_X_FUSE_OWNER_INFO` (10 bytes, LE).
#[repr(C)]
#[derive(
    IntoBytes, FromBytes, Immutable, KnownLayout, Unaligned, Debug, Clone, Copy, PartialEq, Eq,
)]
pub struct FuseOwnerInfo {
    pub version: u8,
    pub anti_rollback_disable: u8,
    pub vendor_ecc_pub_key_revocation: u8,
    pub vendor_lms_pub_key_revocation: U32,
    pub vendor_mldsa_pub_key_revocation: u8,
    pub fw_fuse_svn: u8,
    pub soc_manifest_min_svn: u8,
}

impl FuseOwnerInfo {
    pub fn as_array(&self) -> &[u8; 10] {
        zerocopy::transmute_ref!(self)
    }
}

/// Raw `TcbInfo.vendorInfo` payload for `CALIPTRA_2_X_FUSE_VENDOR_INFO` (4 bytes, LE).
#[repr(C)]
#[derive(
    IntoBytes, FromBytes, Immutable, KnownLayout, Unaligned, Debug, Clone, Copy, PartialEq, Eq,
)]
pub struct FuseVendorInfo {
    pub version: u8,
    pub debug_locked: u8,
    pub vendor_ecc_pk_index: u8,
    pub vendor_pqc_pk_index: u8,
}

impl FuseVendorInfo {
    pub fn as_array(&self) -> &[u8; 4] {
        zerocopy::transmute_ref!(self)
    }
}

const _: () = assert!(core::mem::size_of::<FuseOwnerInfo>() == 10);
const _: () = assert!(core::mem::size_of::<FuseVendorInfo>() == 4);

/// Return the LDevId ECC cert signature
///
/// # Arguments
///
/// * `persistent_data` - PersistentData
///
/// # Returns
///
/// * `Ecc384Signature` - The formed signature
pub fn ldevid_dice_sign(persistent_data: &PersistentData) -> Ecc384Signature {
    persistent_data.rom.data_vault.ldev_dice_ecc_signature()
}

/// Return the LDevId MLDSA87 cert signature
///
/// # Arguments
///
/// * `persistent_data` - PersistentData
///
/// # Returns
///
/// * `Mldsa87Signature` - The formed signature
pub fn ldevid_dice_mldsa87_sign(persistent_data: &PersistentData) -> Mldsa87Signature {
    persistent_data.rom.data_vault.ldev_dice_mldsa_signature()
}

pub struct GetLdevCertCmd;
impl GetLdevCertCmd {
    #[inline(never)]
    pub fn execute(
        persistent_data: &PersistentData,
        alg_type: AlgorithmType,
        resp: &mut [u8],
    ) -> CaliptraResult<usize> {
        let resp = mutrefbytes::<GetLdevCertResp>(resp)?;
        resp.hdr = MailboxRespHeader::default();

        match alg_type {
            AlgorithmType::Ecc384 => {
                resp.data_size = copy_ldevid_ecc384_cert(persistent_data, &mut resp.data)? as u32;
            }
            AlgorithmType::Mldsa87 => {
                resp.data_size = copy_ldevid_mldsa87_cert(persistent_data, &mut resp.data)? as u32;
            }
        }
        resp.partial_len()
    }
}

/// Create a certificate from a tbs and a signature and write the output to `cert`
///
/// # Arguments
///
/// * `tbs` - ToBeSigned portion
/// * `sig` - Ecc384Signature
/// * `cert` - Buffer to copy LDevID certificate to
///
/// # Returns
/// * `usize` - The number of bytes written to `cert`
pub fn ecc384_cert_from_tbs_and_sig(
    tbs: Option<&[u8]>,
    sig: &Ecc384Signature,
    cert: &mut [u8],
) -> CaliptraResult<usize> {
    let Some(tbs) = tbs else {
        return Err(CaliptraError::CALIPTRA_INTERNAL);
    };

    // Convert from Ecc384Signature to Ecdsa384Signature
    let bldr_sig = Ecdsa384Signature {
        r: sig.r.into(),
        s: sig.s.into(),
    };
    let Some(builder) = Ecdsa384CertBuilder::new(tbs, &bldr_sig) else {
        return Err(CaliptraError::CALIPTRA_INTERNAL);
    };

    let Some(size) = builder.build(cert) else {
        return Err(CaliptraError::CALIPTRA_INTERNAL);
    };

    Ok(size)
}

/// Create a certificate from a tbs and a signature and write the output to `cert`
///
/// # Arguments
///
/// * `tbs` - ToBeSigned portion
/// * `sig` - MlDsa87Signature
/// * `cert` - Buffer to copy LDevID certificate to
///
/// # Returns
/// * `usize` - The number of bytes written to `cert`
pub fn mldsa87_cert_from_tbs_and_sig(
    tbs: Option<&[u8]>,
    sig: &Mldsa87Signature,
    cert: &mut [u8],
) -> CaliptraResult<usize> {
    let Some(tbs) = tbs else {
        return Err(CaliptraError::CALIPTRA_INTERNAL);
    };

    let sig_bytes = <[u8; 4628]>::from(sig)[..4627].try_into().unwrap();
    let signature = caliptra_x509::MlDsa87Signature { sig: sig_bytes };

    let Some(builder) = MlDsa87CertBuilder::new(tbs, &signature) else {
        return Err(CaliptraError::CALIPTRA_INTERNAL);
    };

    let Some(size) = builder.build(cert) else {
        return Err(CaliptraError::CALIPTRA_INTERNAL);
    };

    Ok(size)
}

/// Copy ECC LDevID certificate produced by ROM to `cert` buffer
///
/// # Arguments
///
/// * `persistent_data` - PersistentData
/// * `cert` - Buffer to copy LDevID certificate to
///
/// # Returns
///
/// * `usize` - The number of bytes written to `cert`
#[inline(never)]
pub fn copy_ldevid_ecc384_cert(
    persistent_data: &PersistentData,
    cert: &mut [u8],
) -> CaliptraResult<usize> {
    let tbs = persistent_data
        .rom
        .ecc_ldevid_tbs
        .get(..persistent_data.rom.fht.ecc_ldevid_tbs_size.into());
    let sig = ldevid_dice_sign(persistent_data);
    ecc384_cert_from_tbs_and_sig(tbs, &sig, cert).map_err(|_| CaliptraError::GET_LDEVID_CERT_FAILED)
}

/// Copy MLDSA LDevID certificate produced by ROM to `cert` buffer
///
/// # Arguments
///
/// * `persistent_data` - PersistentData
/// * `cert` - Buffer to copy LDevID certificate to
///
/// # Returns
///
/// * `usize` - The number of bytes written to `cert`
#[inline(never)]
pub fn copy_ldevid_mldsa87_cert(
    persistent_data: &PersistentData,
    cert: &mut [u8],
) -> CaliptraResult<usize> {
    let tbs = persistent_data
        .rom
        .mldsa_ldevid_tbs
        .get(..persistent_data.rom.fht.mldsa_ldevid_tbs_size.into());
    let sig = ldevid_dice_mldsa87_sign(persistent_data);
    mldsa87_cert_from_tbs_and_sig(tbs, &sig, cert)
        .map_err(|_| CaliptraError::GET_LDEVID_CERT_FAILED)
}

/// Build raw `vendorInfo` payload for `CALIPTRA_2_X_FUSE_OWNER_INFO`.
#[inline(never)]
pub fn gen_fmc_alias_owner_vendor_info(soc_ifc: &SocIfc) -> CaliptraResult<FuseOwnerInfo> {
    let (soc_manifest_min_svn, _) = soc_ifc.fuse_bank().soc_manifest_svn_measurement()?;
    Ok(FuseOwnerInfo {
        version: FUSE_INFO_VENDOR_INFO_VERSION,
        anti_rollback_disable: soc_ifc.fuse_bank().anti_rollback_disable() as u8,
        vendor_ecc_pub_key_revocation: soc_ifc.fuse_bank().vendor_ecc_pub_key_revocation().bits()
            as u8,
        vendor_lms_pub_key_revocation: U32::new(
            soc_ifc.fuse_bank().vendor_lms_pub_key_revocation(),
        ),
        vendor_mldsa_pub_key_revocation: soc_ifc.fuse_bank().vendor_mldsa_pub_key_revocation()
            as u8,
        fw_fuse_svn: soc_ifc.fuse_bank().fw_fuse_svn() as u8,
        soc_manifest_min_svn,
    })
}

/// Build raw `vendorInfo` payload for `CALIPTRA_2_X_FUSE_VENDOR_INFO`.
#[inline(never)]
pub fn gen_fmc_alias_vendor_vendor_info(
    soc_ifc: &SocIfc,
    data_vault: &DataVault,
) -> FuseVendorInfo {
    FuseVendorInfo {
        version: FUSE_INFO_VENDOR_INFO_VERSION,
        debug_locked: soc_ifc.debug_locked() as u8,
        vendor_ecc_pk_index: data_vault.vendor_ecc_pk_index() as u8,
        vendor_pqc_pk_index: data_vault.vendor_pqc_pk_index() as u8,
    }
}

/// Hash owner device info for FMC Alias Cert and CSR
///
/// # Arguments
///
/// * `soc_ifc` - SocIfc Driver
/// * `sha2_512_384` - Sha2 512/384 Driver
///
/// # Returns
///
/// * `[u8; 48]` - SHA384 hash of the owner device info
pub fn gen_fmc_alias_owner_device_info_hash(
    soc_ifc: &SocIfc,
    data_vault: &DataVault,
    sha2_512_384: &mut Sha2_512_384,
) -> CaliptraResult<[u8; 48]> {
    let (_, soc_manifest_max_svn) = soc_ifc.fuse_bank().soc_manifest_svn_measurement()?;
    let owner_vendor_info = gen_fmc_alias_owner_vendor_info(soc_ifc)?;
    // NOTE: The contents of this TCB info and FMC PCR info must stay in sync.
    //       Ordering and grouping is irrelevant but both must contain the same info

    // Owner Public Key Hash (sha-384)
    // Owner public key Hash in fuses flag (u8) // Flag to indicate whether Owner Pub Key Hash is Fused
    // Anti-rollback disable Fuse (u8)
    // ECC Key Revoke Fuse (u8)
    // LMS Key Revoke Fuse (u32)
    // ML-DSA Key Revoke Fuse (u8)
    // Image Bundle FW min SVN Fuse - min SVN value (u8)
    // Auth Manifest SoC min SVN Fuse - min SVN value (u8)
    // Auth Manifest SoC max SVN Fuse - max SVN value (u8)

    let mut fuse_owner_info_digest = Array4x12::default();
    let mut hasher = sha2_512_384.sha384_digest_init()?;
    let owner_pub_keys_digest_in_fuses: bool =
        soc_ifc.fuse_bank().owner_pub_key_hash() != Array4x12::default();

    hasher.update(&<[u8; 48]>::from(data_vault.owner_pk_hash()))?;
    hasher.update(&[owner_pub_keys_digest_in_fuses as u8])?;
    // The FWID omits the vendorInfo version and appends the maximum SVN.
    let start = offset_of!(FuseOwnerInfo, anti_rollback_disable);
    hasher.update(&owner_vendor_info.as_bytes()[start..])?;
    hasher.update(&[soc_manifest_max_svn])?;
    hasher.finalize(&mut fuse_owner_info_digest)?;

    Ok(fuse_owner_info_digest.into())
}

/// Hash vendor device info for FMC Alias Cert and CSR
///
/// # Arguments
///
/// * `soc_ifc` - SocIfc Driver
/// * `sha2_512_384` - Sha2 512/384 Driver
///
/// # Returns
///
/// * `[u8; 48]` - SHA384 hash of the vendor device info
pub fn gen_fmc_alias_vendor_device_info_hash(
    soc_ifc: &SocIfc,
    data_vault: &DataVault,
    sha2_512_384: &mut Sha2_512_384,
) -> CaliptraResult<[u8; 48]> {
    // NOTE: The contents of this TCB info and FMC PCR info must stay in sync.
    //       Ordering and grouping is irrelevant but both must contain the same info

    // Vendor Public Key Hash Fuse (sha-384)
    // PQC Type Fuse (u8)
    // Lifecycle State (u8)
    // Debug Locked (u8)
    // Image Bundle FW SVN from cold boot (u8)
    // PK Index ECC (u8)
    // PK Index PQC (u8)
    // Subsystem mode (CPTRA_HW_CONFIG.subsystem_mode_en) (u8)
    let mut fuse_vendor_info_digest = Array4x12::default();
    let mut hasher = sha2_512_384.sha384_digest_init()?;

    hasher.update(&<[u8; 48]>::from(
        soc_ifc.fuse_bank().vendor_pub_key_info_hash(),
    ))?;
    hasher.update(&[
        soc_ifc.fuse_bank().pqc_key_type() as u8,
        soc_ifc.lifecycle() as u8,
        soc_ifc.debug_locked() as u8,
        data_vault.cold_boot_fw_svn() as u8,
        data_vault.vendor_ecc_pk_index() as u8,
        data_vault.vendor_pqc_pk_index() as u8,
    ])?;

    // Subsystem mode was added to vendor device info in ROM 2.1.3.
    // For ROM, always include subsystem_mode.
    // For post-ROM firmware (FMC/runtime), check ROM version for backward
    // compatibility with older ROMs (2.1.0, 2.1.1, 2.1.2).
    const ROM_VERSION_2_1_0: u16 = 0x1040;
    const ROM_VERSION_2_1_1: u16 = 0x1041;
    const ROM_VERSION_2_1_2: u16 = 0x1042;
    let rom_with_subsystem_mode = !matches!(
        soc_ifc.rom_fw_rev_id(),
        ROM_VERSION_2_1_0 | ROM_VERSION_2_1_1 | ROM_VERSION_2_1_2
    );
    if cfg!(feature = "rom") || rom_with_subsystem_mode {
        hasher.update(&[soc_ifc.subsystem_mode() as u8])?;
    }

    hasher.finalize(&mut fuse_vendor_info_digest)?;

    Ok(fuse_vendor_info_digest.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fuse_vendor_info_encoding() {
        let owner = FuseOwnerInfo {
            version: FUSE_INFO_VENDOR_INFO_VERSION,
            anti_rollback_disable: 1,
            vendor_ecc_pub_key_revocation: 0x05,
            vendor_lms_pub_key_revocation: U32::new(0x1122_3344),
            vendor_mldsa_pub_key_revocation: 0x0A,
            fw_fuse_svn: 7,
            soc_manifest_min_svn: 3,
        };
        assert_eq!(
            owner.as_array(),
            &[0x10, 0x01, 0x05, 0x44, 0x33, 0x22, 0x11, 0x0A, 0x07, 0x03]
        );
        assert_eq!(FuseOwnerInfo::read_from_bytes(owner.as_array()), Ok(owner));

        let vendor = FuseVendorInfo {
            version: FUSE_INFO_VENDOR_INFO_VERSION,
            debug_locked: 1,
            vendor_ecc_pk_index: 2,
            vendor_pqc_pk_index: 3,
        };
        assert_eq!(vendor.as_array(), &[0x10, 0x01, 0x02, 0x03]);
        assert_eq!(
            FuseVendorInfo::read_from_bytes(vendor.as_array()),
            Ok(vendor)
        );
    }
}
