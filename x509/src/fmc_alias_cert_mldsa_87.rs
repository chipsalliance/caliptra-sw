/*++

Licensed under the Apache-2.0 license.

File Name:

    fmc_alias_cert.rs

Abstract:

    ML-DSA87 FMC Alias Certificate related code.

--*/

// Note: All the necessary code is auto generated
include! {"../build/fmc_alias_cert_tbs_ml_dsa_87.rs"}

#[cfg(all(test, target_family = "unix"))]
mod tests {
    use openssl::pkey_ctx::PkeyCtx;
    use openssl::pkey_ml_dsa::Variant;
    use openssl::signature::Signature;
    use openssl::x509::X509;

    use x509_parser::nom::Parser;
    use x509_parser::oid_registry::asn1_rs::oid;
    use x509_parser::oid_registry::Oid;
    use x509_parser::prelude::X509CertificateParser;
    use x509_parser::x509::X509Version;

    use super::*;
    use crate::test_util::tests::*;
    use crate::{MlDsa87CertBuilder, MlDsa87Signature, NotAfter, NotBefore};

    const TEST_UEID: &[u8] = &[0xABu8; FmcAliasCertTbsMlDsa87Params::UEID_LEN];
    const TEST_OWNER_INFO_HASH: &[u8] =
        &[0xCDu8; FmcAliasCertTbsMlDsa87Params::TCB_INFO_OWNER_DEVICE_INFO_HASH_LEN];
    const TEST_VENDOR_INFO_HASH: &[u8] =
        &[0xEFu8; FmcAliasCertTbsMlDsa87Params::TCB_INFO_VENDOR_DEVICE_INFO_HASH_LEN];
    const TEST_OWNER_VENDOR_INFO: &[u8] =
        &[0x10, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09];
    const TEST_VENDOR_VENDOR_INFO: &[u8] = &[0x10, 0x01, 0x02, 0x03];
    const TEST_FMC_HASH: &[u8] = &[0x89u8; FmcAliasCertTbsMlDsa87Params::TCB_INFO_FMC_TCI_LEN];
    const TEST_TCB_INFO_FW_SVN: &[u8] = &[0xB7];
    const TEST_PCR_SIGNING_KEY_DIGEST: &[u8] =
        &[0xA5; FmcAliasCertTbsMlDsa87Params::PCR_SIGNING_KEY_DIGEST_LEN];

    fn make_test_cert(
        subject_key: &MlDsa87AsymKey,
        issuer_key: &MlDsa87AsymKey,
    ) -> FmcAliasCertTbsMlDsa87 {
        let params = FmcAliasCertTbsMlDsa87Params {
            serial_number: &[0xABu8; FmcAliasCertTbsMlDsa87Params::SERIAL_NUMBER_LEN],
            public_key: &subject_key.pub_key().try_into().unwrap(),
            subject_sn: &subject_key
                .hex_str()
                .into_bytes()
                .as_slice()
                .try_into()
                .unwrap(),
            issuer_sn: &issuer_key
                .hex_str()
                .into_bytes()
                .as_slice()
                .try_into()
                .unwrap(),
            ueid: TEST_UEID.try_into().unwrap(),
            subject_key_id: &subject_key.sha1(),
            authority_key_id: &issuer_key.sha1(),
            tcb_info_owner_device_info_hash: &TEST_OWNER_INFO_HASH.try_into().unwrap(),
            tcb_info_vendor_device_info_hash: &TEST_VENDOR_INFO_HASH.try_into().unwrap(),
            tcb_info_owner_vendor_info: &TEST_OWNER_VENDOR_INFO.try_into().unwrap(),
            tcb_info_vendor_vendor_info: &TEST_VENDOR_VENDOR_INFO.try_into().unwrap(),
            tcb_info_fmc_tci: &TEST_FMC_HASH.try_into().unwrap(),
            tcb_info_fw_svn: &TEST_TCB_INFO_FW_SVN.try_into().unwrap(),
            pcr_signing_key_digest: &TEST_PCR_SIGNING_KEY_DIGEST.try_into().unwrap(),
            not_before: &NotBefore::default().value,
            not_after: &NotAfter::default().value,
        };

        FmcAliasCertTbsMlDsa87::new(&params)
    }

    #[test]
    fn test_cert_signing() {
        let subject_key = MlDsa87AsymKey::default();
        let issuer_key = MlDsa87AsymKey::default();
        let mldsa_key = issuer_key.priv_key();
        let cert = make_test_cert(&subject_key, &issuer_key);

        let sig = cert
            .sign(|b| {
                let mut signature = vec![];
                let mut ctx = PkeyCtx::new(mldsa_key)?;
                let mut algo = Signature::for_ml_dsa(Variant::MlDsa87)?;
                ctx.sign_message_init(&mut algo)?;
                ctx.sign_to_vec(b, &mut signature)?;
                Ok::<Vec<u8>, openssl::error::ErrorStack>(signature)
            })
            .unwrap();

        assert_ne!(cert.tbs(), FmcAliasCertTbsMlDsa87::template());
        assert_eq!(
            &cert.tbs()[FmcAliasCertTbsMlDsa87::PUBLIC_KEY_OFFSET
                ..FmcAliasCertTbsMlDsa87::PUBLIC_KEY_OFFSET
                    + FmcAliasCertTbsMlDsa87::PUBLIC_KEY_LEN],
            subject_key.pub_key(),
        );
        assert_eq!(
            &cert.tbs()[FmcAliasCertTbsMlDsa87::SUBJECT_SN_OFFSET
                ..FmcAliasCertTbsMlDsa87::SUBJECT_SN_OFFSET
                    + FmcAliasCertTbsMlDsa87::SUBJECT_SN_LEN],
            subject_key.hex_str().into_bytes(),
        );
        assert_eq!(
            &cert.tbs()[FmcAliasCertTbsMlDsa87::ISSUER_SN_OFFSET
                ..FmcAliasCertTbsMlDsa87::ISSUER_SN_OFFSET + FmcAliasCertTbsMlDsa87::ISSUER_SN_LEN],
            issuer_key.hex_str().into_bytes(),
        );
        assert_eq!(
            &cert.tbs()[FmcAliasCertTbsMlDsa87::UEID_OFFSET
                ..FmcAliasCertTbsMlDsa87::UEID_OFFSET + FmcAliasCertTbsMlDsa87::UEID_LEN],
            TEST_UEID,
        );
        assert_eq!(
            &cert.tbs()[FmcAliasCertTbsMlDsa87::SUBJECT_KEY_ID_OFFSET
                ..FmcAliasCertTbsMlDsa87::SUBJECT_KEY_ID_OFFSET
                    + FmcAliasCertTbsMlDsa87::SUBJECT_KEY_ID_LEN],
            subject_key.sha1(),
        );
        assert_eq!(
            &cert.tbs()[FmcAliasCertTbsMlDsa87::AUTHORITY_KEY_ID_OFFSET
                ..FmcAliasCertTbsMlDsa87::AUTHORITY_KEY_ID_OFFSET
                    + FmcAliasCertTbsMlDsa87::AUTHORITY_KEY_ID_LEN],
            issuer_key.sha1(),
        );
        assert_eq!(
            &cert.tbs()[FmcAliasCertTbsMlDsa87::TCB_INFO_OWNER_DEVICE_INFO_HASH_OFFSET
                ..FmcAliasCertTbsMlDsa87::TCB_INFO_OWNER_DEVICE_INFO_HASH_OFFSET
                    + FmcAliasCertTbsMlDsa87::TCB_INFO_OWNER_DEVICE_INFO_HASH_LEN],
            TEST_OWNER_INFO_HASH,
        );
        assert_eq!(
            &cert.tbs()[FmcAliasCertTbsMlDsa87::TCB_INFO_VENDOR_DEVICE_INFO_HASH_OFFSET
                ..FmcAliasCertTbsMlDsa87::TCB_INFO_VENDOR_DEVICE_INFO_HASH_OFFSET
                    + FmcAliasCertTbsMlDsa87::TCB_INFO_VENDOR_DEVICE_INFO_HASH_LEN],
            TEST_VENDOR_INFO_HASH,
        );
        assert_eq!(
            &cert.tbs()[FmcAliasCertTbsMlDsa87::TCB_INFO_OWNER_VENDOR_INFO_OFFSET
                ..FmcAliasCertTbsMlDsa87::TCB_INFO_OWNER_VENDOR_INFO_OFFSET
                    + FmcAliasCertTbsMlDsa87::TCB_INFO_OWNER_VENDOR_INFO_LEN],
            TEST_OWNER_VENDOR_INFO,
        );
        assert_eq!(
            &cert.tbs()[FmcAliasCertTbsMlDsa87::TCB_INFO_VENDOR_VENDOR_INFO_OFFSET
                ..FmcAliasCertTbsMlDsa87::TCB_INFO_VENDOR_VENDOR_INFO_OFFSET
                    + FmcAliasCertTbsMlDsa87::TCB_INFO_VENDOR_VENDOR_INFO_LEN],
            TEST_VENDOR_VENDOR_INFO,
        );
        assert_eq!(
            &cert.tbs()[FmcAliasCertTbsMlDsa87::TCB_INFO_FMC_TCI_OFFSET
                ..FmcAliasCertTbsMlDsa87::TCB_INFO_FMC_TCI_OFFSET
                    + FmcAliasCertTbsMlDsa87::TCB_INFO_FMC_TCI_LEN],
            TEST_FMC_HASH,
        );
        assert_eq!(
            &cert.tbs()[FmcAliasCertTbsMlDsa87::TCB_INFO_FW_SVN_OFFSET
                ..FmcAliasCertTbsMlDsa87::TCB_INFO_FW_SVN_OFFSET
                    + FmcAliasCertTbsMlDsa87::TCB_INFO_FW_SVN_LEN],
            TEST_TCB_INFO_FW_SVN,
        );
        assert_eq!(
            &cert.tbs()[FmcAliasCertTbsMlDsa87::PCR_SIGNING_KEY_DIGEST_OFFSET
                ..FmcAliasCertTbsMlDsa87::PCR_SIGNING_KEY_DIGEST_OFFSET
                    + FmcAliasCertTbsMlDsa87::PCR_SIGNING_KEY_DIGEST_LEN],
            TEST_PCR_SIGNING_KEY_DIGEST,
        );

        let mldsa_sig = crate::MlDsa87Signature {
            sig: sig.try_into().unwrap(),
        };

        let builder = crate::MlDsa87CertBuilder::new(cert.tbs(), &mldsa_sig).unwrap();
        let mut buf = vec![0u8; builder.len()];
        builder.build(&mut buf).unwrap();

        let cert: X509 = X509::from_der(&buf).unwrap();
        assert!(cert.verify(issuer_key.priv_key()).unwrap());
    }

    #[test]
    fn test_extensions() {
        let subject_key = MlDsa87AsymKey::default();
        let issuer_key = MlDsa87AsymKey::default();
        let mldsa_key = issuer_key.priv_key();
        let cert = make_test_cert(&subject_key, &issuer_key);

        let sig = cert
            .sign(|b| {
                let mut signature = vec![];
                let mut ctx = PkeyCtx::new(mldsa_key)?;
                let mut algo = Signature::for_ml_dsa(Variant::MlDsa87)?;
                ctx.sign_message_init(&mut algo)?;
                ctx.sign_to_vec(b, &mut signature)?;
                Ok::<Vec<u8>, openssl::error::ErrorStack>(signature)
            })
            .unwrap();

        let mldsa_sig = MlDsa87Signature {
            sig: sig.try_into().unwrap(),
        };

        let builder = MlDsa87CertBuilder::new(cert.tbs(), &mldsa_sig).unwrap();
        let mut buf = vec![0u8; builder.len()];
        builder.build(&mut buf).unwrap();

        let mut parser = X509CertificateParser::new().with_deep_parse_extensions(true);
        let parsed_cert = match parser.parse(&buf) {
            Ok((_, parsed_cert)) => parsed_cert,
            Err(e) => panic!("x509 parsing failed: {:?}", e),
        };

        assert_eq!(parsed_cert.version(), X509Version::V3);

        // Basic checks on standard extensions
        let basic_constraints = parsed_cert.basic_constraints().unwrap().unwrap();
        assert!(basic_constraints.critical);
        assert!(basic_constraints.value.ca);

        let key_usage = parsed_cert.key_usage().unwrap().unwrap();
        assert!(key_usage.critical);

        // Check that TCG extensions are present
        let ext_map = parsed_cert.extensions_map().unwrap();

        const UEID_OID: Oid = oid!(2.23.133 .5 .4 .4);
        assert!(!ext_map[&UEID_OID].critical);

        const MULTI_TCB_INFO_OID: Oid = oid!(2.23.133 .5 .4 .5);
        assert!(!ext_map[&MULTI_TCB_INFO_OID].critical);
        let (_, multi_tcb) =
            x509_parser::der_parser::parse_der(ext_map[&MULTI_TCB_INFO_OID].value).unwrap();
        let tcb_entries = multi_tcb.as_sequence().unwrap();
        assert_eq!(tcb_entries.len(), 3);
        fn find_ctx_tag<'a>(
            seq: &'a x509_parser::der_parser::ber::BerObject<'a>,
            tag: u8,
        ) -> Option<&'a [u8]> {
            seq.as_sequence()
                .unwrap()
                .iter()
                .find(|o| o.header.raw_tag() == Some(&[0x80 | tag]))
                .map(|o| o.as_slice().unwrap())
        }
        assert_eq!(
            find_ctx_tag(&tcb_entries[0], 9),
            Some(b"CALIPTRA_2_X_FUSE_OWNER_INFO".as_slice())
        );
        assert_eq!(
            find_ctx_tag(&tcb_entries[0], 8),
            Some(TEST_OWNER_VENDOR_INFO)
        );
        assert_eq!(
            find_ctx_tag(&tcb_entries[1], 9),
            Some(b"CALIPTRA_2_X_FUSE_VENDOR_INFO".as_slice())
        );
        assert_eq!(
            find_ctx_tag(&tcb_entries[1], 8),
            Some(TEST_VENDOR_VENDOR_INFO)
        );
        assert_eq!(
            find_ctx_tag(&tcb_entries[2], 9),
            Some(b"CALIPTRA_2_X_FMC_FIRMWARE_INFO".as_slice())
        );
        assert_eq!(find_ctx_tag(&tcb_entries[2], 8), None);

        const PCR_SIGNING_KEY_DIGEST_OID: Oid = oid!(1.3.6 .1 .4 .1 .42623 .2 .2);
        assert!(!ext_map[&PCR_SIGNING_KEY_DIGEST_OID].critical);
    }
}
