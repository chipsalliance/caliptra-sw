/*++

Licensed under the Apache-2.0 license.

File Name:

    main.rs

Abstract:

    Binary that generates X509 TBS templates used by Caliptra firmware.
    Outputs directly to x509/build/ and x509/src/.

    Usage: cargo run -p caliptra-x509-gen

--*/

mod cert;
mod code_gen;
mod csr;
mod lz4;
mod tbs;
mod x509;
mod x509_cert;

use code_gen::{CodeGen, Lz4Dict};
use tbs::TbsTemplate;
use x509::{EcdsaSha384Algo, Fwid, FwidParam, KeyUsage, MlDsa87Algo};

// Version strings
const IDEVID_ECC384: &str = "Caliptra 2.1 Ecc384 IDevID";
const IDEVID_MLDSA87: &str = "Caliptra 2.1 MlDsa87 IDevID";
const LDEVID_ECC384: &str = "Caliptra 2.1 Ecc384 LDevID";
const LDEVID_MLDSA87: &str = "Caliptra 2.1 MlDsa87 LDevID";
const FMC_ALIAS_ECC384: &str = "Caliptra 2.1 Ecc384 FMC Alias";
const FMC_ALIAS_MLDSA87: &str = "Caliptra 2.1 MlDsa87 FMC Alias";
const RT_ALIAS_ECC384: &str = "Caliptra 2.1 Ecc384 Rt Alias";
const RT_ALIAS_MLDSA87: &str = "Caliptra 2.1 MlDsa87 Rt Alias";

fn main() {
    let manifest_dir =
        std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set; run via cargo");
    let x509_dir = std::path::Path::new(&manifest_dir).parent().unwrap();
    let build_dir = x509_dir.join("build");
    let src_dir = x509_dir.join("src");
    let build_dir = build_dir.to_str().unwrap();
    let src_dir = src_dir.to_str().unwrap();

    let mut rom_templates = Vec::new();
    rom_templates.extend(build_init_devid_csr());
    rom_templates.extend(build_local_devid_cert());
    rom_templates.extend(build_fmc_alias_cert());

    let mut fmc_templates = Vec::new();
    fmc_templates.extend(build_fmc_alias_csr());
    fmc_templates.extend(build_rt_alias_cert());

    let rom_refs: Vec<&[u8]> = rom_templates.iter().map(|(_, t)| t.tbs()).collect();
    let rom_dict_bytes = lz4::build_dict(&rom_refs);
    let fmc_refs: Vec<&[u8]> = fmc_templates.iter().map(|(_, t)| t.tbs()).collect();
    let fmc_dict_bytes = lz4::build_dict(&fmc_refs);

    CodeGen::gen_dicts(
        &[
            Lz4Dict {
                name: "ROM_DICT",
                bytes: &rom_dict_bytes,
            },
            Lz4Dict {
                name: "FMC_DICT",
                bytes: &fmc_dict_bytes,
            },
        ],
        build_dir,
    );

    for (name, template) in rom_templates {
        CodeGen::gen_code_with_lz4(
            name,
            template,
            Some(Lz4Dict {
                name: "ROM_DICT",
                bytes: &rom_dict_bytes,
            }),
            build_dir,
        );
    }
    for (name, template) in fmc_templates {
        CodeGen::gen_code_with_lz4(
            name,
            template,
            Some(Lz4Dict {
                name: "FMC_DICT",
                bytes: &fmc_dict_bytes,
            }),
            build_dir,
        );
    }

    // Runtime templates are left uncompressed because runtime only links small
    // CSRs where the LZ4 decoder overhead would exceed the rodata savings.
    gen_local_devid_csr(build_dir);
    gen_rt_alias_csr(build_dir);
    gen_ocp_lock_endorsement_cert(build_dir);
    gen_ocp_lock_hybrid_endorsement_cert(build_dir, src_dir);

    eprintln!("Templates generated successfully in {build_dir}/ and {src_dir}/");
}

/// Generate Initial DeviceId Cert Signing request Template
fn build_init_devid_csr() -> [(&'static str, TbsTemplate); 2] {
    let mut usage = KeyUsage::default();
    usage.set_key_cert_sign(true);

    let bldr = csr::CsrTemplateBuilder::<EcdsaSha384Algo>::new()
        .add_basic_constraints_ext(true, 7)
        .add_key_usage_ext(usage)
        .add_ueid_ext(&[0xFF; 17])
        .add_extended_key_usage_ext(&[x509::TCG_DICE_KP_IDENTITY_INIT, x509::TCG_DICE_KP_ECA]);
    let ecc = bldr.tbs_template(IDEVID_ECC384);

    let bldr = csr::CsrTemplateBuilder::<MlDsa87Algo>::new()
        .add_basic_constraints_ext(true, 7)
        .add_key_usage_ext(usage)
        .add_ueid_ext(&[0xFF; 17])
        .add_extended_key_usage_ext(&[x509::TCG_DICE_KP_IDENTITY_INIT, x509::TCG_DICE_KP_ECA]);
    let mldsa = bldr.tbs_template(IDEVID_MLDSA87);
    [
        ("InitDevIdCsrTbsEcc384", ecc),
        ("InitDevIdCsrTbsMlDsa87", mldsa),
    ]
}

fn build_fmc_alias_csr() -> [(&'static str, TbsTemplate); 2] {
    let mut usage = KeyUsage::default();
    usage.set_key_cert_sign(true);
    let bldr = csr::CsrTemplateBuilder::<EcdsaSha384Algo>::new()
        .add_basic_constraints_ext(true, 5)
        .add_key_usage_ext(usage)
        .add_ueid_ext(&[0xFF; 17])
        .add_extended_key_usage_ext(&[x509::TCG_DICE_KP_ECA, x509::TCG_DICE_KP_ATTEST_LOC])
        .add_fmc_dice_tcb_info_ext(
            /*owner_fwids=*/
            &[FwidParam {
                name: "TCB_INFO_OWNER_DEVICE_INFO_HASH",
                fwid: Fwid {
                    hash_alg: asn1::oid!(/*sha384*/ 2, 16, 840, 1, 101, 3, 4, 2, 2),
                    digest: &[0xEF; 48],
                },
            }],
            /*vendor_fwids=*/
            &[FwidParam {
                name: "TCB_INFO_VENDOR_DEVICE_INFO_HASH",
                fwid: Fwid {
                    hash_alg: asn1::oid!(/*sha384*/ 2, 16, 840, 1, 101, 3, 4, 2, 2),
                    digest: &[0xDE; 48],
                },
            }],
            /*fmc_fwids=*/
            &[FwidParam {
                name: "TCB_INFO_FMC_TCI",
                fwid: Fwid {
                    hash_alg: asn1::oid!(/*sha384*/ 2, 16, 840, 1, 101, 3, 4, 2, 2),
                    digest: &[0xCD; 48],
                },
            }],
        );
    let ecc = bldr.tbs_template(FMC_ALIAS_ECC384);

    let bldr = csr::CsrTemplateBuilder::<MlDsa87Algo>::new()
        .add_basic_constraints_ext(true, 5)
        .add_key_usage_ext(usage)
        .add_ueid_ext(&[0xFF; 17])
        .add_extended_key_usage_ext(&[x509::TCG_DICE_KP_ECA, x509::TCG_DICE_KP_ATTEST_LOC])
        .add_fmc_dice_tcb_info_ext(
            /*owner_fwids=*/
            &[FwidParam {
                name: "TCB_INFO_OWNER_DEVICE_INFO_HASH",
                fwid: Fwid {
                    hash_alg: asn1::oid!(/*sha384*/ 2, 16, 840, 1, 101, 3, 4, 2, 2),
                    digest: &[0xEF; 48],
                },
            }],
            /*vendor_fwids=*/
            &[FwidParam {
                name: "TCB_INFO_VENDOR_DEVICE_INFO_HASH",
                fwid: Fwid {
                    hash_alg: asn1::oid!(/*sha384*/ 2, 16, 840, 1, 101, 3, 4, 2, 2),
                    digest: &[0xDE; 48],
                },
            }],
            /*fmc_fwids=*/
            &[FwidParam {
                name: "TCB_INFO_FMC_TCI",
                fwid: Fwid {
                    hash_alg: asn1::oid!(/*sha384*/ 2, 16, 840, 1, 101, 3, 4, 2, 2),
                    digest: &[0xCD; 48],
                },
            }],
        );
    let mldsa = bldr.tbs_template(FMC_ALIAS_MLDSA87);
    [("FmcAliasCsrTbsEcc384", ecc), ("FmcAliasTbsMlDsa87", mldsa)]
}

/// Generate Local DeviceId Certificate Template
fn build_local_devid_cert() -> [(&'static str, TbsTemplate); 2] {
    let mut usage = KeyUsage::default();
    usage.set_key_cert_sign(true);
    let bldr = cert::CertTemplateBuilder::<EcdsaSha384Algo, EcdsaSha384Algo>::new()
        .add_basic_constraints_ext(true, 6)
        .add_key_usage_ext(usage)
        .add_ueid_ext(&[0xFF; 17])
        .add_extended_key_usage_ext(&[x509::TCG_DICE_KP_IDENTITY_LOC, x509::TCG_DICE_KP_ECA]);
    let ecc = bldr.tbs_template(LDEVID_ECC384, IDEVID_ECC384);

    let bldr = cert::CertTemplateBuilder::<MlDsa87Algo, MlDsa87Algo>::new()
        .add_basic_constraints_ext(true, 6)
        .add_key_usage_ext(usage)
        .add_ueid_ext(&[0xFF; 17])
        .add_extended_key_usage_ext(&[x509::TCG_DICE_KP_IDENTITY_LOC, x509::TCG_DICE_KP_ECA]);
    let mldsa = bldr.tbs_template(LDEVID_MLDSA87, IDEVID_MLDSA87);
    [
        ("LocalDevIdCertTbsEcc384", ecc),
        ("LocalDevIdCertTbsMlDsa87", mldsa),
    ]
}

/// Generate Local DeviceId Certificate Template
fn gen_local_devid_csr(out_dir: &str) {
    let mut usage = KeyUsage::default();
    usage.set_key_cert_sign(true);
    let bldr = csr::CsrTemplateBuilder::<EcdsaSha384Algo>::new()
        .add_basic_constraints_ext(true, 6)
        .add_key_usage_ext(usage)
        .add_ueid_ext(&[0xFF; 17])
        .add_extended_key_usage_ext(&[x509::TCG_DICE_KP_IDENTITY_LOC, x509::TCG_DICE_KP_ECA]);
    let template = bldr.tbs_template(LDEVID_ECC384);
    CodeGen::gen_code("LocalDevIdCsrTbsEcc384", template, out_dir);

    let bldr = csr::CsrTemplateBuilder::<MlDsa87Algo>::new()
        .add_basic_constraints_ext(true, 6)
        .add_key_usage_ext(usage)
        .add_ueid_ext(&[0xFF; 17])
        .add_extended_key_usage_ext(&[x509::TCG_DICE_KP_IDENTITY_LOC, x509::TCG_DICE_KP_ECA]);
    let template = bldr.tbs_template(LDEVID_MLDSA87);
    CodeGen::gen_code("LocalDevIdCsrTbsMlDsa87", template, out_dir);
}

/// Generate FMC Alias Certificate Template
fn build_fmc_alias_cert() -> [(&'static str, TbsTemplate); 2] {
    let mut usage = KeyUsage::default();
    usage.set_key_cert_sign(true);
    let bldr = cert::CertTemplateBuilder::<EcdsaSha384Algo, EcdsaSha384Algo>::new()
        .add_basic_constraints_ext(true, 5)
        .add_key_usage_ext(usage)
        .add_ueid_ext(&[0xFF; 17])
        .add_extended_key_usage_ext(&[x509::TCG_DICE_KP_ECA, x509::TCG_DICE_KP_ATTEST_LOC])
        // ROM patches this placeholder with the ECC key binding before LDevID signs it.
        .add_pcr_signing_key_digest_ext(x509::PCR_SIGNING_ECC384_PUB_KEY_DIGEST_OID, &[0xA5; 48])
        .add_fmc_dice_tcb_info_ext(
            /*owner_fwids=*/
            &[FwidParam {
                name: "TCB_INFO_OWNER_DEVICE_INFO_HASH",
                fwid: Fwid {
                    hash_alg: asn1::oid!(/*sha384*/ 2, 16, 840, 1, 101, 3, 4, 2, 2),
                    digest: &[0xEF; 48],
                },
            }],
            /*vendor_fwids=*/
            &[FwidParam {
                name: "TCB_INFO_VENDOR_DEVICE_INFO_HASH",
                fwid: Fwid {
                    hash_alg: asn1::oid!(/*sha384*/ 2, 16, 840, 1, 101, 3, 4, 2, 2),
                    digest: &[0xDE; 48],
                },
            }],
            /*fmc_fwids=*/
            &[FwidParam {
                name: "TCB_INFO_FMC_TCI",
                fwid: Fwid {
                    hash_alg: asn1::oid!(/*sha384*/ 2, 16, 840, 1, 101, 3, 4, 2, 2),
                    digest: &[0xCD; 48],
                },
            }],
        );
    let ecc = bldr.tbs_template(FMC_ALIAS_ECC384, LDEVID_ECC384);

    let bldr = cert::CertTemplateBuilder::<MlDsa87Algo, MlDsa87Algo>::new()
        .add_basic_constraints_ext(true, 5)
        .add_key_usage_ext(usage)
        .add_ueid_ext(&[0xFF; 17])
        .add_extended_key_usage_ext(&[x509::TCG_DICE_KP_ECA, x509::TCG_DICE_KP_ATTEST_LOC])
        // Use the MLDSA-specific OID while preserving the same 48-byte binding format.
        .add_pcr_signing_key_digest_ext(x509::PCR_SIGNING_MLDSA87_PUB_KEY_DIGEST_OID, &[0xA5; 48])
        .add_fmc_dice_tcb_info_ext(
            /*owner_fwids=*/
            &[FwidParam {
                name: "TCB_INFO_OWNER_DEVICE_INFO_HASH",
                fwid: Fwid {
                    hash_alg: asn1::oid!(/*sha384*/ 2, 16, 840, 1, 101, 3, 4, 2, 2),
                    digest: &[0xEF; 48],
                },
            }],
            /*vendor_fwids=*/
            &[FwidParam {
                name: "TCB_INFO_VENDOR_DEVICE_INFO_HASH",
                fwid: Fwid {
                    hash_alg: asn1::oid!(/*sha384*/ 2, 16, 840, 1, 101, 3, 4, 2, 2),
                    digest: &[0xDE; 48],
                },
            }],
            /*fmc_fwids=*/
            &[FwidParam {
                name: "TCB_INFO_FMC_TCI",
                fwid: Fwid {
                    hash_alg: asn1::oid!(/*sha384*/ 2, 16, 840, 1, 101, 3, 4, 2, 2),
                    digest: &[0xCD; 48],
                },
            }],
        );
    let mldsa = bldr.tbs_template(FMC_ALIAS_MLDSA87, LDEVID_MLDSA87);
    [
        ("FmcAliasCertTbsEcc384", ecc),
        ("FmcAliasCertTbsMlDsa87", mldsa),
    ]
}

/// Generate Runtime Alias Certificate Template
fn build_rt_alias_cert() -> [(&'static str, TbsTemplate); 2] {
    let mut usage = KeyUsage::default();
    // Add KeyCertSign to allow signing of other certs
    usage.set_key_cert_sign(true);
    // Add DigitalSignature to allow signing of firmware
    usage.set_digital_signature(true);
    let bldr = cert::CertTemplateBuilder::<EcdsaSha384Algo, EcdsaSha384Algo>::new()
        // Basic Constraints : CA = true, PathLen = 4
        .add_basic_constraints_ext(true, 4)
        .add_key_usage_ext(usage)
        .add_ueid_ext(&[0xFF; 17])
        .add_extended_key_usage_ext(&[x509::TCG_DICE_KP_ECA])
        .add_rt_dice_tcb_info_ext(&[FwidParam {
            name: "TCB_INFO_RT_TCI",
            fwid: Fwid {
                hash_alg: asn1::oid!(/*sha384*/ 2, 16, 840, 1, 101, 3, 4, 2, 2),
                digest: &[0xCD; 48],
            },
        }]);
    let ecc = bldr.tbs_template(RT_ALIAS_ECC384, FMC_ALIAS_ECC384);

    let bldr = cert::CertTemplateBuilder::<MlDsa87Algo, MlDsa87Algo>::new()
        // Basic Constraints : CA = true, PathLen = 4
        .add_basic_constraints_ext(true, 4)
        .add_key_usage_ext(usage)
        .add_ueid_ext(&[0xFF; 17])
        .add_extended_key_usage_ext(&[x509::TCG_DICE_KP_ECA])
        .add_rt_dice_tcb_info_ext(&[FwidParam {
            name: "TCB_INFO_RT_TCI",
            fwid: Fwid {
                hash_alg: asn1::oid!(/*sha384*/ 2, 16, 840, 1, 101, 3, 4, 2, 2),
                digest: &[0xCD; 48],
            },
        }]);
    let mldsa = bldr.tbs_template(RT_ALIAS_MLDSA87, FMC_ALIAS_MLDSA87);
    [
        ("RtAliasCertTbsEcc384", ecc),
        ("RtAliasCertTbsMlDsa87", mldsa),
    ]
}

/// Generate Runtime alias Certificate Signing Request Template
fn gen_rt_alias_csr(out_dir: &str) {
    let mut usage = KeyUsage::default();
    // Add KeyCertSign to allow signing of other certs
    usage.set_key_cert_sign(true);
    // Add DigitalSignature to allow signing of firmware
    usage.set_digital_signature(true);
    let bldr = csr::CsrTemplateBuilder::<EcdsaSha384Algo>::new()
        // Basic Constraints : CA = true, PathLen = 4
        .add_basic_constraints_ext(true, 4)
        .add_key_usage_ext(usage)
        .add_ueid_ext(&[0xFF; 17])
        .add_extended_key_usage_ext(&[x509::TCG_DICE_KP_ECA])
        .add_rt_dice_tcb_info_ext(&[FwidParam {
            name: "TCB_INFO_RT_TCI",
            fwid: Fwid {
                hash_alg: asn1::oid!(/*sha384*/ 2, 16, 840, 1, 101, 3, 4, 2, 2),
                digest: &[0xCD; 48],
            },
        }]);
    let template = bldr.tbs_template(RT_ALIAS_ECC384);
    CodeGen::gen_code("RtAliasCsrTbsEcc384", template, out_dir);

    let bldr = csr::CsrTemplateBuilder::<MlDsa87Algo>::new()
        // Basic Constraints : CA = true, PathLen = 4
        .add_basic_constraints_ext(true, 4)
        .add_key_usage_ext(usage)
        .add_ueid_ext(&[0xFF; 17])
        .add_extended_key_usage_ext(&[x509::TCG_DICE_KP_ECA])
        .add_rt_dice_tcb_info_ext(&[FwidParam {
            name: "TCB_INFO_RT_TCI",
            fwid: Fwid {
                hash_alg: asn1::oid!(/*sha384*/ 2, 16, 840, 1, 101, 3, 4, 2, 2),
                digest: &[0xCD; 48],
            },
        }]);
    let template = bldr.tbs_template(RT_ALIAS_MLDSA87);
    CodeGen::gen_code("RtAliasCsrTbsMlDsa87", template, out_dir);
}

/// Generate OCP LOCK HPKE Endorsement Certificate Templates
fn gen_ocp_lock_endorsement_cert(out_dir: &str) {
    use x509::{HPKEIdentifiers, MlKem1024Algo};
    let mut usage = KeyUsage::default();
    // 4.2.2.1.3
    // In addition, the X.509 extended attributes SHALL:
    // * Indicate the key usage as keyEncipherment
    usage.set_key_encipherment(true);

    let bldr = cert::CertTemplateBuilder::<EcdsaSha384Algo, MlKem1024Algo>::new()
        .add_basic_constraints_ext(false, 0)
        .add_key_usage_ext(usage)
        .add_hpke_identifiers_ext(&HPKEIdentifiers::new(
            HPKEIdentifiers::ML_KEM_1024_IANA_CODE_POINT,
            HPKEIdentifiers::HKDF_SHA384_IANA_CODE_POINT,
            HPKEIdentifiers::AES_256_GCM_IANA_CODE_POINT,
        ));
    let template = bldr.tbs_template("OCP LOCK HPKE Endorsement ML-KEM 1024", RT_ALIAS_ECC384);
    CodeGen::gen_code("OcpLockMlKemCertTbsEcc384", template, out_dir);

    let bldr = cert::CertTemplateBuilder::<MlDsa87Algo, MlKem1024Algo>::new()
        .add_basic_constraints_ext(false, 0)
        .add_key_usage_ext(usage)
        .add_hpke_identifiers_ext(&HPKEIdentifiers::new(
            HPKEIdentifiers::ML_KEM_1024_IANA_CODE_POINT,
            HPKEIdentifiers::HKDF_SHA384_IANA_CODE_POINT,
            HPKEIdentifiers::AES_256_GCM_IANA_CODE_POINT,
        ));
    let template = bldr.tbs_template("OCP LOCK HPKE Endorsement ML-KEM 1024", RT_ALIAS_MLDSA87);
    CodeGen::gen_code("OcpLockMlKemCertTbsMlDsa87", template, out_dir);

    let bldr = cert::CertTemplateBuilder::<EcdsaSha384Algo, EcdsaSha384Algo>::new()
        .add_basic_constraints_ext(false, 0)
        .add_key_usage_ext(usage)
        .add_hpke_identifiers_ext(&HPKEIdentifiers::new(
            HPKEIdentifiers::ECDH_P384_IANA_CODE_POINT,
            HPKEIdentifiers::HKDF_SHA384_IANA_CODE_POINT,
            HPKEIdentifiers::AES_256_GCM_IANA_CODE_POINT,
        ));
    let template = bldr.tbs_template("OCP LOCK HPKE Endorsement ECDH P-384", RT_ALIAS_ECC384);
    CodeGen::gen_code("OcpLockEcdh384CertTbsEcc384", template, out_dir);

    let bldr = cert::CertTemplateBuilder::<MlDsa87Algo, EcdsaSha384Algo>::new()
        .add_basic_constraints_ext(false, 0)
        .add_key_usage_ext(usage)
        .add_hpke_identifiers_ext(&HPKEIdentifiers::new(
            HPKEIdentifiers::ECDH_P384_IANA_CODE_POINT,
            HPKEIdentifiers::HKDF_SHA384_IANA_CODE_POINT,
            HPKEIdentifiers::AES_256_GCM_IANA_CODE_POINT,
        ));
    let template = bldr.tbs_template("OCP LOCK HPKE Endorsement ECDH P-384", RT_ALIAS_MLDSA87);
    CodeGen::gen_code("OcpLockEcdh384CertTbsMlDsa87", template, out_dir);
}

/// Generate OCP LOCK HPKE Endorsement Certificate Templates with Hybrid Keys
/// This is built with the "x509-cert" crate because OpenSSL does not yet support the ML-KEM &
/// P-384 hybrid key type.
fn gen_ocp_lock_hybrid_endorsement_cert(build_dir: &str, src_dir: &str) {
    use x509::{HPKEIdentifiers, HybridP384MlKem1024Algo};
    use x509_cert::X509CertTemplateBuilder;
    // 4.2.2.1.3
    // In addition, the X.509 extended attributes SHALL:
    // * Indicate the key usage as keyEncipherment
    let mut usage = KeyUsage::default();
    usage.set_key_encipherment(true);

    let bldr = X509CertTemplateBuilder::<EcdsaSha384Algo, HybridP384MlKem1024Algo>::new()
        .add_basic_constraints_ext(false, 0)
        .add_key_usage_ext(usage)
        .add_hpke_identifiers_ext(&HPKEIdentifiers::new(
            HPKEIdentifiers::ML_KEM_1024_ECDH_P384_IANA_CODE_POINT,
            HPKEIdentifiers::HKDF_SHA384_IANA_CODE_POINT,
            HPKEIdentifiers::AES_256_GCM_IANA_CODE_POINT,
        ));
    let template = bldr.tbs_template(
        "OCP LOCK HPKE Endorsement ML-KEM-1024-ECDH-P384",
        RT_ALIAS_ECC384,
    );
    // Hybrid templates go to both build/ (for OUT_DIR path) and src/ (for include! path)
    CodeGen::gen_code("OcpLockHybridCertTbsEcc384", template, build_dir);
    std::fs::copy(
        std::path::Path::new(build_dir).join("ocp_lock_hybrid_cert_tbs_ecc_384.rs"),
        std::path::Path::new(src_dir).join("ocp_lock_hybrid_cert_tbs_ecc_384.rs"),
    )
    .unwrap();

    let bldr = X509CertTemplateBuilder::<MlDsa87Algo, HybridP384MlKem1024Algo>::new()
        .add_basic_constraints_ext(false, 0)
        .add_key_usage_ext(usage)
        .add_hpke_identifiers_ext(&HPKEIdentifiers::new(
            HPKEIdentifiers::ML_KEM_1024_ECDH_P384_IANA_CODE_POINT,
            HPKEIdentifiers::HKDF_SHA384_IANA_CODE_POINT,
            HPKEIdentifiers::AES_256_GCM_IANA_CODE_POINT,
        ));
    let template = bldr.tbs_template(
        "OCP LOCK HPKE Endorsement ML-KEM-1024-ECDH-P384",
        RT_ALIAS_MLDSA87,
    );
    CodeGen::gen_code("OcpLockHybridCertTbsMlDsa87", template, build_dir);
    std::fs::copy(
        std::path::Path::new(build_dir).join("ocp_lock_hybrid_cert_tbs_ml_dsa_87.rs"),
        std::path::Path::new(src_dir).join("ocp_lock_hybrid_cert_tbs_ml_dsa_87.rs"),
    )
    .unwrap();
}
