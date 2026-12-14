/*++

Licensed under the Apache-2.0 license.

File Name:

    cert.rs

Abstract:

    File contains generation of X509 Certificate To Be Signed (TBS) template that can be
    substituted at firmware runtime.

--*/

use crate::tbs::{get_tbs, init_param, sanitize, TbsParam, TbsTemplate};
use crate::x509::{self, AsymKey, FwidParam, KeyUsage, SigningAlgorithm};
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::stack::Stack;
use openssl::x509::{X509Builder, X509Extension, X509NameBuilder};

/// Certificate Template Param
struct CertTemplateParam {
    tbs_param: TbsParam,
    needle: Vec<u8>,
}

/// Certificate Template Builder
pub struct CertTemplateBuilder<AlgoIssuer: SigningAlgorithm, AlgoSubject: SigningAlgorithm> {
    issuer: AlgoIssuer,
    subject: AlgoSubject,
    builder: X509Builder,
    exts: Stack<X509Extension>,
    params: Vec<CertTemplateParam>,
}

impl<AlgoIssuer: SigningAlgorithm, AlgoSubject: SigningAlgorithm>
    CertTemplateBuilder<AlgoIssuer, AlgoSubject>
{
    // Create an instance of `CertificateTemplateBuilder`
    pub fn new() -> Self {
        Self {
            issuer: AlgoIssuer::default(),
            subject: AlgoSubject::default(),
            builder: X509Builder::new().unwrap(),
            exts: Stack::new().unwrap(),
            params: vec![],
        }
    }

    /// Add X509 Basic Constraints Extension
    ///
    /// # Arguments
    ///
    /// * `ca`       - Flag indicating if the certificate is a Certificate Authority
    /// * `path_len` - Certificate path length
    pub fn add_basic_constraints_ext(mut self, ca: bool, path_len: u32) -> Self {
        self.exts
            .push(x509::make_basic_constraints_ext(ca, path_len))
            .unwrap();
        self
    }

    /// Add X509 Key Usage Extension
    ///
    /// # Arguments
    ///
    /// * `usage` - Key Usage
    pub fn add_key_usage_ext(mut self, usage: KeyUsage) -> Self {
        self.exts.push(x509::make_key_usage_ext(usage)).unwrap();
        self
    }

    /// Add X509 Extended Key Usage Extension with custom OIDs
    pub fn add_extended_key_usage_ext(mut self, oids: &[&str]) -> Self {
        self.exts
            .push(x509::make_extended_key_usage_ext(oids))
            .unwrap();
        self
    }

    /// Add TCG UEID extension
    ///
    /// # Arguments
    ///
    /// * `ueid` - Unique Endpoint Identifier
    pub fn add_ueid_ext(mut self, ueid: &[u8]) -> Self {
        self.exts.push(x509::make_tcg_ueid_ext(ueid)).unwrap();

        let param = CertTemplateParam {
            tbs_param: TbsParam::new("UEID", 0, ueid.len()),
            needle: ueid.to_vec(),
        };
        self.params.push(param);

        self
    }

    /// Add the signed PCR key binding and register its digest for ROM template substitution.
    pub fn add_pcr_signing_key_digest_ext(mut self, oid: &str, digest: &[u8]) -> Self {
        self.exts
            .push(x509::make_pcr_signing_key_digest_ext(oid, digest))
            .unwrap();

        // Locate the placeholder digest in DER so ROM can replace it with the actual key binding.
        self.params.push(CertTemplateParam {
            tbs_param: TbsParam::new("PCR_SIGNING_KEY_DIGEST", 0, digest.len()),
            needle: digest.to_vec(),
        });

        self
    }

    pub fn add_fmc_dice_tcb_info_ext(
        mut self,
        owner_device_fwids: &[FwidParam],
        owner_vendor_info: Option<(&'static str, &[u8])>,
        vendor_device_fwids: &[FwidParam],
        vendor_vendor_info: Option<(&'static str, &[u8])>,
        fmc_fwids: &[FwidParam],
    ) -> Self {
        // This method of finding the offsets is fragile. Especially for the 1 byte values.
        // These may need to be updated to stay unique when the cert template is updated.
        let svn: u8 = 0xC4;

        self.exts
            .push(x509::make_fmc_dice_tcb_info_ext(
                svn,
                owner_device_fwids,
                owner_vendor_info.map(|(_, data)| data),
                vendor_device_fwids,
                vendor_vendor_info.map(|(_, data)| data),
                fmc_fwids,
            ))
            .unwrap();

        self.params.push(CertTemplateParam {
            tbs_param: TbsParam::new("tcb_info_fw_svn", 0, std::mem::size_of_val(&svn)),
            needle: svn.to_be_bytes().to_vec(),
        });

        for fwid in owner_device_fwids
            .iter()
            .chain(vendor_device_fwids.iter())
            .chain(fmc_fwids.iter())
        {
            self.params.push(CertTemplateParam {
                tbs_param: TbsParam::new(fwid.name, 0, fwid.fwid.digest.len()),
                needle: fwid.fwid.digest.to_vec(),
            });
        }

        for (name, data) in [owner_vendor_info, vendor_vendor_info]
            .into_iter()
            .flatten()
        {
            self.params.push(CertTemplateParam {
                tbs_param: TbsParam::new(name, 0, data.len()),
                needle: data.to_vec(),
            });
        }

        self
    }

    pub fn add_rt_dice_tcb_info_ext(mut self, fwids: &[FwidParam]) -> Self {
        let svn: u8 = 0xC1;
        let vendor_info: [u8; 3] = [0xC2, 0xC3, 0xC5];

        self.exts
            .push(x509::make_rt_dice_tcb_info_ext(svn, &vendor_info, fwids))
            .unwrap();

        self.params.push(CertTemplateParam {
            tbs_param: TbsParam::new("tcb_info_fw_svn", 0, std::mem::size_of_val(&svn)),
            needle: svn.to_be_bytes().to_vec(),
        });

        self.params.push(CertTemplateParam {
            tbs_param: TbsParam::new("tcb_info_vendor_info", 0, vendor_info.len()),
            needle: vendor_info.to_vec(),
        });

        for fwid in fwids.iter() {
            self.params.push(CertTemplateParam {
                tbs_param: TbsParam::new(fwid.name, 0, fwid.fwid.digest.len()),
                needle: fwid.fwid.digest.to_vec(),
            });
        }

        self
    }

    /// Add Subject Key Id Extension
    ///
    /// # Arguments
    ///
    /// * `key_id` - Key Id
    fn add_subj_key_id_ext(&mut self, key_id: &[u8]) {
        self.exts
            .push(x509::make_subj_key_id_ext(
                &self.builder.x509v3_context(None, None),
            ))
            .unwrap();

        let param = CertTemplateParam {
            tbs_param: TbsParam::new("SUBJECT_KEY_ID", 0, key_id.len()),
            needle: key_id.to_vec(),
        };
        self.params.push(param);
    }

    /// Add Authority Key Id Extension
    ///
    /// # Arguments
    ///
    /// * `key_id` - Key Id
    fn add_auth_key_id_ext(&mut self, key_id: &[u8]) {
        self.exts.push(x509::make_auth_key_id_ext(key_id)).unwrap();

        let param = CertTemplateParam {
            tbs_param: TbsParam::new("AUTHORITY_KEY_ID", 0, key_id.len()),
            needle: key_id.to_vec(),
        };
        self.params.push(param);
    }

    pub fn add_hpke_identifiers_ext(mut self, identifier: &crate::x509::HPKEIdentifiers) -> Self {
        self.exts
            .push(x509::make_hpke_identifier_ext(identifier))
            .unwrap();
        self
    }

    /// Generate To Be Signed (TBS) Template
    pub fn tbs_template(mut self, subject_cn: &str, issuer_cn: &str) -> TbsTemplate {
        // Generate key pair
        let subject_key = self.subject.gen_key();
        let issuer_key = self.issuer.gen_key();

        // Set Version
        self.builder.set_version(2).unwrap();

        // Set the valid from time
        let not_before = "20230101000000Z";
        let valid_from = Asn1Time::from_str(not_before).unwrap();
        self.builder.set_not_before(&valid_from).unwrap();
        let param = CertTemplateParam {
            tbs_param: TbsParam::new("NOT_BEFORE", 0, not_before.len()),
            needle: not_before.as_bytes().to_vec(),
        };

        self.params.push(param);

        // Set the valid to time
        let not_after = "99991231235959Z";
        let valid_to = Asn1Time::from_str(not_after).unwrap();
        self.builder.set_not_after(&valid_to).unwrap();
        let param = CertTemplateParam {
            tbs_param: TbsParam::new("NOT_AFTER", 0, not_after.len()),
            needle: not_after.as_bytes().to_vec(),
        };
        self.params.push(param);

        // Set the serial number
        let serial_number_bytes = [0x7Fu8; 20];
        let serial_number = BigNum::from_slice(&serial_number_bytes).unwrap();
        let serial_number = serial_number.to_asn1_integer().unwrap();
        self.builder.set_serial_number(&serial_number).unwrap();
        let param = CertTemplateParam {
            tbs_param: TbsParam::new("SERIAL_NUMBER", 0, serial_number_bytes.len()),
            needle: serial_number_bytes.to_vec(),
        };
        self.params.push(param);

        // Set Subject Public Key
        self.builder.set_pubkey(subject_key.priv_key()).unwrap();
        let param = CertTemplateParam {
            tbs_param: TbsParam::new("PUBLIC_KEY", 0, subject_key.pub_key().len()),
            needle: subject_key.pub_key().to_vec(),
        };
        self.params.push(param);

        // Set the subject name
        let mut subject_name = X509NameBuilder::new().unwrap();
        subject_name.append_entry_by_text("CN", subject_cn).unwrap();
        subject_name
            .append_entry_by_text("serialNumber", &subject_key.hex_str())
            .unwrap();
        let subject_name = subject_name.build();
        self.builder.set_subject_name(&subject_name).unwrap();
        let param = CertTemplateParam {
            tbs_param: TbsParam::new("SUBJECT_SN", 0, subject_key.hex_str().len()),
            needle: subject_key.hex_str().into_bytes(),
        };
        self.params.push(param);

        // Set the issuer name
        let mut issuer_name = X509NameBuilder::new().unwrap();
        issuer_name.append_entry_by_text("CN", issuer_cn).unwrap();
        issuer_name
            .append_entry_by_text("serialNumber", &issuer_key.hex_str())
            .unwrap();
        let issuer_name = issuer_name.build();
        self.builder.set_issuer_name(&issuer_name).unwrap();
        let param = CertTemplateParam {
            tbs_param: TbsParam::new("ISSUER_SN", 0, issuer_key.hex_str().len()),
            needle: issuer_key.hex_str().into_bytes(),
        };
        self.params.push(param);

        // Add Subject Key Identifier
        self.add_subj_key_id_ext(&subject_key.sha1());

        // Add Authority Key Identifier
        self.add_auth_key_id_ext(&issuer_key.sha1());

        // Add the requested extensions
        for ext in self.exts {
            self.builder.append_extension(ext).unwrap();
        }

        // Sign the Certificate
        self.builder
            .sign(issuer_key.priv_key(), self.issuer.digest())
            .unwrap();

        // Generate the Certificate
        let cert = self.builder.build();

        // Serialize the Certificate to DER
        let der = cert.to_der().unwrap();

        // Retrieve the To be signed portion from the Certificate
        let mut tbs = get_tbs(der);

        // Match long params first to ensure a subset is not sanitized by a short param.
        self.params
            .sort_by(|a, b| a.needle.len().cmp(&b.needle.len()).reverse());

        // Sort the params largest to smallest to decrease the risk of duplicate "needles" in larger fields before being sanitized
        self.params
            .sort_by_key(|p| std::cmp::Reverse(p.tbs_param.len));

        // Calculate the offset of parameters and sanitize the TBS section
        let params = self
            .params
            .iter()
            .map(|p| sanitize(init_param(&p.needle, &tbs, p.tbs_param), &mut tbs))
            .collect();

        // Create the template
        TbsTemplate::new(tbs, params)
    }
}
