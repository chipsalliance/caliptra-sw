// Licensed under the Apache-2.0 license

use crate::test_set_auth_manifest::create_auth_manifest_with_metadata_with_svn;
use anyhow::Context;
use caliptra_api::{
    mailbox::{
        AxiResponseInfo, GetFmcAliasMlDsa87CertResp, InvokeDpeMldsa87Flags, InvokeDpeMldsa87Req,
        Request,
    },
    SocManager,
};
use caliptra_auth_man_types::{
    AuthManifestImageMetadata, AuthManifestPreamble, AuthorizationManifest, ImageMetadataFlags,
};
use caliptra_builder::{
    firmware::{APP_WITH_UART_OCP_LOCK, APP_WITH_UART_OCP_LOCK_FPGA, FMC_WITH_UART},
    FwId, ImageOptions,
};
use caliptra_common::{
    mailbox_api::{
        CertifyKeyChunksFlags, CertifyKeyChunksReq, CertifyKeyChunksResp, CommandId,
        GetFmcAliasEcc384CertResp, GetLdevCertResp, GetRtAliasCertResp, GetTaggedTciReq,
        GetTaggedTciResp, InvokeDpeReq, InvokeDpeResp, MailboxReq, MailboxReqHeader, TagTciReq,
    },
    memory_layout::{ROM_ORG, ROM_SIZE, ROM_STACK_ORG, ROM_STACK_SIZE, STACK_ORG, STACK_SIZE},
    FMC_ORG, FMC_SIZE, RUNTIME_ORG, RUNTIME_SIZE,
};
use caliptra_image_types::FwVerificationPqcKeyType;

use caliptra_dpe::{
    commands::{
        CertifyKeyCommand, CertifyKeyFlags, CertifyKeyMldsa87Cmd, CertifyKeyP384Cmd, Command,
        CommandHdr, DeriveContextCmd, SignFlags, SignMldsa87Cmd, SignP384Cmd,
    },
    context::ContextHandle,
    error::DpeErrorCode,
    response::{CertifyKeyResp, Response, ResponseHdr, SignResp},
};
use caliptra_dpe_crypto::{Digest, Mu, PrecomputedSignData, Sha384};
use caliptra_drivers::{IdevidCertAttr, MfgFlags};
use caliptra_error::CaliptraError;
use caliptra_hw_model::{
    flash_image::build_flash_image_bytes, BootParams, CodeRange, DefaultHwModel, DeviceLifecycle,
    Fuses, HwModel, ImageInfo, InitParams, ModelCallback, ModelError, SecurityState, StackInfo,
    StackRange, SubsystemInitParams,
};
use caliptra_image_crypto::OsslCrypto as Crypto;
use caliptra_image_gen::{from_hw_format, ImageGeneratorCrypto};
use caliptra_image_types::ImageBundle;
use caliptra_runtime::CaliptraDpeProfile;
pub use caliptra_test::{
    default_soc_manifest_bytes, image_pk_desc_hash, test_upload_firmware, DEFAULT_MCU_FW,
};
use ml_dsa_01::{EncodedSignature, EncodedVerifyingKey, Signature, VerifyingKey};
use openssl::{
    asn1::{Asn1Integer, Asn1Time, Asn1TimeRef},
    bn::BigNum,
    ec::{EcGroup, EcKey},
    ecdsa::EcdsaSig,
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    x509::{X509Builder, X509},
    x509::{X509Name, X509NameBuilder},
};
use sha2::{Digest as Sha2DigestTrait, Sha384 as Sha384Hasher};
use std::borrow::Cow;
use std::io;
use zerocopy::{FromBytes, FromZeros, IntoBytes, TryFromBytes};

pub const TEST_LABEL: [u8; 48] = [
    48, 47, 46, 45, 44, 43, 42, 41, 40, 39, 38, 37, 36, 35, 34, 33, 32, 31, 30, 29, 28, 27, 26, 25,
    24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1,
];

pub const TEST_DIGEST: [u8; 48] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
    27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48,
];
pub const TEST_MU: [u8; 64] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
    27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50,
    51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64,
];
pub const TEST_SD_SHA384: PrecomputedSignData =
    PrecomputedSignData::Digest(Digest::Sha384(Sha384(TEST_DIGEST)));
pub const TEST_SD_MU: PrecomputedSignData = PrecomputedSignData::Mu(Mu(TEST_MU));

pub const DEFAULT_FMC_VERSION: u16 = 0xaaaa;
pub const DEFAULT_APP_VERSION: u32 = 0xbbbbbbbb;

pub const PQC_KEY_TYPE: [FwVerificationPqcKeyType; 2] = [
    FwVerificationPqcKeyType::LMS,
    FwVerificationPqcKeyType::MLDSA,
];

/// PQC key type used by `run_rt_test*` (and therefore by the default SoC
/// manifest delivered over the recovery interface) when a test does not pick
/// one explicitly.
pub const DEFAULT_PQC_KEY_TYPE: FwVerificationPqcKeyType = FwVerificationPqcKeyType::MLDSA;

fn default_soc_manifest(pqc_key_type: FwVerificationPqcKeyType, svn: u32) -> AuthorizationManifest {
    // generate a default SoC manifest if one is not provided in subsystem mode
    const IMAGE_SOURCE_IN_REQUEST: u32 = 1;
    let mut flags = ImageMetadataFlags(0);
    flags.set_image_source(IMAGE_SOURCE_IN_REQUEST);
    let crypto = Crypto::default();
    let digest = from_hw_format(&crypto.sha384_digest(&DEFAULT_MCU_FW).unwrap());
    let metadata = vec![AuthManifestImageMetadata {
        fw_id: 2,
        flags: flags.0,
        digest,
        ..Default::default()
    }];
    create_auth_manifest_with_metadata_with_svn(metadata, pqc_key_type, svn)
}

pub fn soc_manifest_measurements(manifest: &AuthorizationManifest) -> ([u8; 48], [u8; 48]) {
    let preamble = manifest.preamble.as_bytes();
    let vendor_range = AuthManifestPreamble::vendor_signed_data_range();
    let mut owner_hasher = Sha384Hasher::new();
    for range in AuthManifestPreamble::owner_signed_data_ranges() {
        owner_hasher.update(&preamble[range.start as usize..range.end as usize]);
    }
    (
        Sha384Hasher::digest(&preamble[vendor_range.start as usize..vendor_range.end as usize])
            .into(),
        owner_hasher.finalize().into(),
    )
}

pub fn default_soc_manifest_measurements(
    pqc_key_type: FwVerificationPqcKeyType,
    svn: u32,
) -> ([u8; 48], [u8; 48]) {
    let manifest = default_soc_manifest(pqc_key_type, svn);
    soc_manifest_measurements(&manifest)
}

/// SOMV/SOMO measurements of the SoC manifest that `run_rt_test*` delivers over
/// the recovery interface when the test does not supply one. Must track the key
/// type that `run_rt_test_return_fw` defaults to, otherwise the expected DPE
/// measurements will not match the ones Caliptra actually computed.
pub fn default_rt_test_soc_manifest_measurements(svn: u32) -> ([u8; 48], [u8; 48]) {
    default_soc_manifest_measurements(DEFAULT_PQC_KEY_TYPE, svn)
}

#[derive(Default)]
pub struct RuntimeProductionArgs {
    pub fmc_version: u16,
    pub app_version: u32,
    pub fw_svn: u32,
}

pub struct RuntimeTestArgs<'a> {
    pub test_fwid: Option<&'static FwId<'static>>,
    pub test_fmc_fwid: Option<&'static FwId<'static>>,
    pub test_image_options: Option<ImageOptions>,
    pub init_params: Option<InitParams<'a>>,
    pub test_mfg_flags: Option<MfgFlags>,
    // SoC manifest passed via the recovery interface
    pub soc_manifest: Option<&'a [u8]>,
    // MCU firmware image passed via the recovery interface
    pub mcu_fw_image: Option<&'a [u8]>,
    /// Initial content of the test SRAM
    pub test_sram: Option<&'a [u8]>,
    pub stop_at_rom: bool,
    pub security_state: Option<SecurityState>,
    pub wdt_timeout_cycles: Option<u64>,
    pub production_state: Option<RuntimeProductionArgs>,
    pub soc_manifest_svn: Option<u32>,
    pub soc_manifest_max_svn: Option<u32>,
    pub mcu_runtime_min_svn: Option<u32>,
    pub owner_manifest_min_svn: Option<u32>,
    pub hek_seed: Option<[u32; 8]>,
    pub ueid: Option<[u8; 17]>,
    pub subsystem_mode: bool,
    pub debug_intent: bool,
    pub successful_reach_rt: bool,
    pub ocp_lock_en: bool,
    pub stable_owner_key_en: bool,
    pub initial_ss_strap_generic_3: Option<u32>,
    pub initial_ss_fw_feature_cfg: Option<u32>,
    pub key_type: Option<FwVerificationPqcKeyType>,
    pub rom_callback: Option<ModelCallback>,
    /// Use encrypted firmware boot (RI_DOWNLOAD_ENCRYPTED_FIRMWARE instead of RI_DOWNLOAD_FIRMWARE)
    pub encrypted_boot: bool,
    // Whether or not to use external I3C host instead of soft IP.
    pub use_external_i3c_host: bool,
    // Whether or not to skip asserting end-of-stash.
    pub skip_assert_end_of_stash: bool,
    pub anti_rollback_disable: bool,
}

impl RuntimeTestArgs<'_> {
    // A handy shortcut for testing production
    pub fn test_productions_args() -> RuntimeTestArgs<'static> {
        let mut sec_state = SecurityState::default();
        sec_state.set_debug_locked(true);
        sec_state.set_device_lifecycle(DeviceLifecycle::Production);

        RuntimeTestArgs {
            security_state: Some(sec_state),
            production_state: Some(RuntimeProductionArgs {
                fmc_version: 3,
                app_version: 5,
                fw_svn: 9,
            }),
            ..Default::default()
        }
    }
}

// clippy gets confused about cfg(feature = "...")
#[allow(clippy::derivable_impls)]
impl Default for RuntimeTestArgs<'_> {
    fn default() -> Self {
        Self {
            test_fwid: None,
            test_fmc_fwid: None,
            test_image_options: None,
            init_params: None,
            test_mfg_flags: None,
            soc_manifest: None,
            mcu_fw_image: None,
            test_sram: None,
            stop_at_rom: false,
            security_state: None,
            wdt_timeout_cycles: None,
            production_state: None,
            soc_manifest_svn: None,
            soc_manifest_max_svn: None,
            mcu_runtime_min_svn: None,
            owner_manifest_min_svn: None,
            hek_seed: None,
            ueid: None,
            subsystem_mode: cfg!(feature = "fpga_subsystem"),
            debug_intent: false,
            successful_reach_rt: true,
            ocp_lock_en: cfg!(feature = "ocp-lock"),
            stable_owner_key_en: false,
            initial_ss_strap_generic_3: None,
            initial_ss_fw_feature_cfg: None,
            key_type: None,
            rom_callback: None,
            encrypted_boot: false,
            use_external_i3c_host: false,
            skip_assert_end_of_stash: false,
            anti_rollback_disable: false,
        }
    }
}

pub fn run_rt_test_pqc_return_fw(
    args: RuntimeTestArgs,
    pqc_key_type: FwVerificationPqcKeyType,
) -> (DefaultHwModel, ImageBundle) {
    let successful_reach_rt = args.successful_reach_rt;
    let (mut model, image_bundle) = start_rt_test_pqc_model(args, pqc_key_type);
    if successful_reach_rt {
        model.step_until_ready_for_runtime();
    } else {
        model.step_until(|m| {
            m.soc_ifc()
                .cptra_flow_status()
                .read()
                .ready_for_mb_processing()
        });
    }

    (model, image_bundle)
}

pub fn run_rt_test_pqc(
    args: RuntimeTestArgs,
    pqc_key_type: FwVerificationPqcKeyType,
) -> DefaultHwModel {
    let (model, _bundle) = run_rt_test_pqc_return_fw(args, pqc_key_type);
    model
}

pub const fn svn_to_bitmap(svn: u32) -> [u32; 4] {
    let n = if svn > 128 { 128 } else { svn };

    // Build a 128-bit value with the lowest `n` bits set.
    // Shifting by 128 is invalid, so handle that case explicitly.
    let val: u128 = if n == 0 {
        0
    } else if n == 128 {
        u128::MAX
    } else {
        (1u128 << n) - 1
    };

    [
        (val & 0xffff_ffff) as u32,
        ((val >> 32) & 0xffff_ffff) as u32,
        ((val >> 64) & 0xffff_ffff) as u32,
        ((val >> 96) & 0xffff_ffff) as u32,
    ]
}

pub fn rom_for_fw_integration_tests() -> io::Result<Cow<'static, [u8]>> {
    caliptra_builder::rom_for_fw_integration_tests_fpga(cfg!(feature = "fpga_subsystem"))
}

pub fn start_rt_test_pqc_model(
    args: RuntimeTestArgs,
    pqc_key_type: FwVerificationPqcKeyType,
) -> (DefaultHwModel, ImageBundle) {
    let mut idevid_cert_attr = [0u32; 24];
    if let Some(ueid) = args.ueid {
        idevid_cert_attr[IdevidCertAttr::UeidType as usize] = ueid[0] as u32;
        for (index, word) in ueid[1..].chunks_exact(4).enumerate() {
            idevid_cert_attr[IdevidCertAttr::ManufacturerSerialNumber1 as usize + index] =
                u32::from_le_bytes(word.try_into().unwrap());
        }
    }

    let fpga = cfg!(any(feature = "fpga_realtime", feature = "fpga_subsystem"));
    let ocp_lock = args.ocp_lock_en || cfg!(feature = "ocp-lock");
    let default_rt_fwid = if fpga {
        &APP_WITH_UART_OCP_LOCK_FPGA
    } else {
        &APP_WITH_UART_OCP_LOCK
    };

    let runtime_fwid = args.test_fwid.unwrap_or(default_rt_fwid);
    let fmc_fwid = args.test_fmc_fwid.unwrap_or(&FMC_WITH_UART);

    let production_state = args.production_state.unwrap_or(RuntimeProductionArgs {
        fmc_version: DEFAULT_FMC_VERSION,
        app_version: DEFAULT_APP_VERSION,
        fw_svn: Default::default(),
    });

    let image_options = args.test_image_options.unwrap_or_else(|| {
        let mut opts = ImageOptions::default();
        opts.vendor_config.pl0_pauser = Some(0x1);
        opts.fmc_version = production_state.fmc_version;
        opts.app_version = production_state.app_version;
        opts.fw_svn = production_state.fw_svn;
        opts.pqc_key_type = pqc_key_type;
        opts
    });

    let image_info = vec![
        ImageInfo::with_name(
            StackRange::new(ROM_STACK_ORG + ROM_STACK_SIZE, ROM_STACK_ORG),
            CodeRange::new(ROM_ORG, ROM_ORG + ROM_SIZE),
            "caliptra-rom".to_owned(),
        ),
        ImageInfo::with_name(
            StackRange::new(STACK_ORG + STACK_SIZE, STACK_ORG),
            CodeRange::new(FMC_ORG, FMC_ORG + FMC_SIZE),
            "caliptra-fmc".to_owned(),
        ),
        ImageInfo::with_name(
            StackRange::new(STACK_ORG + STACK_SIZE, STACK_ORG),
            CodeRange::new(RUNTIME_ORG, RUNTIME_ORG + RUNTIME_SIZE),
            "caliptra-runtime".to_owned(),
        ),
    ];

    let rom = rom_for_fw_integration_tests().unwrap();

    let image_bundle =
        caliptra_builder::build_and_sign_image(fmc_fwid, runtime_fwid, image_options).unwrap();
    let (vendor_pk_hash, owner_pk_hash) = image_pk_desc_hash(&image_bundle.manifest);

    let mut init_params = args.init_params.unwrap_or_else(|| InitParams {
        rom: &rom,
        stack_info: Some(StackInfo::new(image_info)),
        test_sram: args.test_sram,
        security_state: args.security_state.unwrap_or_default(),
        subsystem_mode: args.subsystem_mode,
        debug_intent: args.debug_intent,
        ocp_lock_en: ocp_lock,
        stable_owner_key_en: args.stable_owner_key_en,
        ss_init_params: SubsystemInitParams {
            enable_mcu_uart_log: args.subsystem_mode,
            use_external_i3c_host: args.use_external_i3c_host,
            ..Default::default()
        },
        rom_callback: args.rom_callback,
        ..Default::default()
    });
    init_params.fuses = Fuses {
        fuse_pqc_key_type: pqc_key_type as u32,
        vendor_pk_hash,
        owner_pk_hash,
        soc_manifest_svn: [
            args.soc_manifest_svn.unwrap_or(0),
            args.mcu_runtime_min_svn.unwrap_or(0),
            args.owner_manifest_min_svn.unwrap_or(0),
            0,
        ],
        soc_manifest_max_svn: u8::try_from(args.soc_manifest_max_svn.unwrap_or(127))
            .expect("SoC manifest maximum SVN must fit its register field"),
        fw_svn: svn_to_bitmap(production_state.fw_svn),
        anti_rollback_disable: args.anti_rollback_disable,
        hek_seed: args.hek_seed.unwrap_or([0xABDEu32; 8]),
        idevid_cert_attr,
        field_entropy: init_params.fuses.field_entropy,
        ..Default::default()
    };

    let boot_flags = if let Some(flags) = args.test_mfg_flags {
        flags.bits()
    } else {
        0
    };

    let image = image_bundle.to_bytes().unwrap();

    let default_manifest_bytes;
    let (soc_manifest, mcu_fw_image) = if args.subsystem_mode && args.soc_manifest.is_none() {
        default_manifest_bytes =
            default_soc_manifest_bytes(pqc_key_type, args.soc_manifest_svn.unwrap_or(0));
        (Some(&default_manifest_bytes[..]), Some(&DEFAULT_MCU_FW[..]))
    } else {
        (args.soc_manifest, args.mcu_fw_image)
    };

    let flash_image = build_flash_image_bytes(Some(&image), soc_manifest, mcu_fw_image);

    // When stop_at_rom is true the test wants to manually control firmware
    // loading (e.g. via RRI or the mailbox) after ROM is ready.  Pre-loading
    // the flash image would cause MCU ROM to load firmware automatically,
    // conflicting with the test's intent.
    let flash_image = if cfg!(feature = "flash-boot") && !args.stop_at_rom {
        Some(flash_image.as_bytes())
    } else {
        None
    };

    init_params.ss_init_params.primary_flash_initial_contents = flash_image;
    let model = caliptra_hw_model::new(
        init_params,
        BootParams {
            fw_image: if args.stop_at_rom { None } else { Some(&image) },
            wdt_timeout_cycles: args
                .wdt_timeout_cycles
                .unwrap_or(BootParams::default().wdt_timeout_cycles),
            initial_dbg_manuf_service_reg: boot_flags,
            initial_ss_strap_generic_3: args.initial_ss_strap_generic_3,
            initial_ss_fw_feature_cfg: args.initial_ss_fw_feature_cfg.map(Into::into),
            soc_manifest,
            mcu_fw_image,
            encrypted_boot: args.encrypted_boot,
            skip_assert_end_of_stash: args.skip_assert_end_of_stash,
            simulate_mcu_rom_decrypt: args.successful_reach_rt,
            ..Default::default()
        },
    )
    .unwrap();

    (model, image_bundle)
}

// Run a test which boots ROM -> FMC -> test_bin. If test_bin_name is None,
// run the production runtime image.
pub fn run_rt_test(args: RuntimeTestArgs) -> DefaultHwModel {
    let (model, _bundle) = run_rt_test_return_fw(args);
    model
}

pub fn run_rt_test_return_fw(args: RuntimeTestArgs) -> (DefaultHwModel, ImageBundle) {
    let key_type = args.key_type.unwrap_or(DEFAULT_PQC_KEY_TYPE);
    run_rt_test_pqc_return_fw(args, key_type)
}

pub struct BootDpeContextInfo {
    pub pl0_context_count: usize,
    pub tci_type: u32,
    pub fe_state_measurement: Option<[u8; 48]>,
}

/// Call once, before replacing or rotating the startup default context.
pub fn get_boot_dpe_context_info(model: &mut DefaultHwModel) -> BootDpeContextInfo {
    if !model.subsystem_mode() {
        return BootDpeContextInfo {
            pl0_context_count: 2,
            tci_type: u32::from_le_bytes(*b"CCIV"),
            fe_state_measurement: None,
        };
    }

    // Tagging reads the boot measurement without allocating or extending a context.
    // Legacy MCU ROMs leave FE state last; FE-retired ROMs leave MCU firmware last.
    const BOOT_CONTEXT_TAG: u32 = u32::from_le_bytes(*b"BOOT");
    let mut tag = MailboxReq::TagTci(TagTciReq {
        hdr: MailboxReqHeader { chksum: 0 },
        handle: [0; 16],
        tag: BOOT_CONTEXT_TAG,
    });
    tag.populate_chksum().unwrap();
    model
        .mailbox_execute(u32::from(CommandId::DPE_TAG_TCI), tag.as_bytes().unwrap())
        .unwrap()
        .expect("Expected a tag response");

    let mut get = MailboxReq::GetTaggedTci(GetTaggedTciReq {
        hdr: MailboxReqHeader { chksum: 0 },
        tag: BOOT_CONTEXT_TAG,
    });
    get.populate_chksum().unwrap();
    let resp = model
        .mailbox_execute(
            u32::from(CommandId::DPE_GET_TAGGED_TCI),
            get.as_bytes().unwrap(),
        )
        .unwrap()
        .expect("Expected a tagged TCI response");
    let resp = GetTaggedTciResp::read_from_bytes(&resp).unwrap();
    let fe_measurement: [u8; 48] = Sha384Hasher::digest(0u32.to_le_bytes()).into();
    let has_fe_measurement = resp.tci_current == fe_measurement;
    if !has_fe_measurement {
        assert_eq!(
            resp.tci_current,
            <[u8; 48]>::from(Sha384Hasher::digest(DEFAULT_MCU_FW)),
            "Unexpected MCU boot DPE measurement"
        );
    }

    BootDpeContextInfo {
        pl0_context_count: 5 + usize::from(has_fe_measurement),
        tci_type: if has_fe_measurement {
            0
        } else {
            u32::from_le_bytes(*b"MCFW")
        },
        fe_state_measurement: has_fe_measurement.then_some(fe_measurement),
    }
}

pub fn generate_test_x509_cert(private_key: &PKey<Private>) -> X509 {
    let mut cert_builder = X509Builder::new().unwrap();
    cert_builder.set_version(2).unwrap();
    cert_builder
        .set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(1).unwrap()).unwrap())
        .unwrap();
    let mut subj_name_builder: X509NameBuilder = X509Name::builder().unwrap();
    subj_name_builder
        .append_entry_by_text("CN", "example.com")
        .unwrap();
    let subject_name = X509NameBuilder::build(subj_name_builder);
    cert_builder.set_subject_name(&subject_name).unwrap();
    cert_builder.set_issuer_name(&subject_name).unwrap();
    cert_builder.set_pubkey(private_key).unwrap();
    cert_builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert_builder
        .set_not_after(&Asn1Time::days_from_now(365).unwrap())
        .unwrap();

    // Use appropriate message digest based on key type
    let digest = match private_key.id() {
        openssl::pkey::Id::EC => MessageDigest::sha384(),
        _ => MessageDigest::null(), // For MLDSA and other key types
    };

    cert_builder.sign(private_key, digest).unwrap();
    cert_builder.build()
}

pub fn check_dpe_status(resp_bytes: &[u8], expected_status: DpeErrorCode) {
    if let Ok(&ResponseHdr { status, .. }) =
        ResponseHdr::try_ref_from_bytes(&resp_bytes[..core::mem::size_of::<ResponseHdr>()])
    {
        if status != expected_status.get_error_code() {
            panic!("Unexpected DPE Status: 0x{:X}", status);
        }
    }
}

pub enum DpeResult {
    Success,
    DpeCmdFailure,
    MboxCmdFailure(CaliptraError),
}

/// Issue a mailbox command, retrying while the mailbox lock is held by another
/// agent (e.g. the MCU ROM finishing post-runtime fuse work on the FPGA
/// subsystem profile). On `UnableToLockMailbox`, step the model to let the MCU
/// make progress and try again. All other errors and successful responses are
/// returned immediately.
pub fn mailbox_execute_with_lock_retry(
    model: &mut DefaultHwModel,
    cmd: u32,
    buf: &[u8],
) -> std::result::Result<Option<Vec<u8>>, ModelError> {
    // Generous bounds: the MCU ROM's post-RT fuse work observed on FPGA
    // subsystem completes well within a few hundred thousand cycles, so up to
    // ~100 attempts of ~1000 steps each (~100k steps total) gives substantial
    // headroom without making a wedged test hang for long.
    const MAX_ATTEMPTS: u32 = 100;
    const STEPS_PER_ATTEMPT: u32 = 1000;

    for _ in 0..MAX_ATTEMPTS {
        match model.mailbox_execute(cmd, buf) {
            Err(ModelError::UnableToLockMailbox) => {
                for _ in 0..STEPS_PER_ATTEMPT {
                    model.step();
                }
            }
            other => return other,
        }
    }
    Err(ModelError::UnableToLockMailbox)
}

/// Warm reset after runtime has finished the previous mailbox command.
///
/// The host sees the response before runtime returns to its command loop.
/// A warm reset in that window counts as a reset during a command, which makes
/// runtime disable attestation.
pub fn warm_reset_when_idle(model: &mut impl HwModel) {
    model.step_until(|m| m.soc_ifc().cptra_flow_status().read().mailbox_flow_done());
    for _ in 0..1000 {
        model.step();
    }
    model.warm_reset_flow().unwrap();
}

pub fn check_header_checksum(resp: &[u8]) -> anyhow::Result<()> {
    let resp_hdr =
        MailboxReqHeader::try_read_from_bytes(&resp[..core::mem::size_of::<MailboxReqHeader>()])
            .map_err(|e| anyhow::anyhow!("Failed to get the header from the response: {e}"))?;
    if !caliptra_common::checksum::verify_checksum(
        resp_hdr.chksum,
        0x0,
        &resp[core::mem::size_of_val(&resp_hdr.chksum)..],
    ) {
        anyhow::bail!("Invalid checksum in response header");
    }
    Ok(())
}

pub fn execute_dpe_cmd(
    model: &mut DefaultHwModel,
    profile: CaliptraDpeProfile,
    dpe_cmd: &mut Command,
    expected_result: DpeResult,
) -> Option<Response> {
    // For certain commands, the DPE response is returned via an AXI write to external MCU SRAM
    // instead of the mailbox response because the response is too large for the mailbox. In those
    // cases, we need to set up the staging area and indicate to Caliptra that we want the response
    // to be written there.
    let external_response = match (model.subsystem_mode(), profile, &dpe_cmd) {
        (true, CaliptraDpeProfile::Mldsa87, Command::CertifyKey(_)) => true,
        (
            true,
            CaliptraDpeProfile::Mldsa87,
            Command::DeriveContext(DeriveContextCmd { flags, .. }),
        ) => flags.exports_cdi(),
        _ => false,
    };
    let external_response_info = if external_response {
        let addr = model.staging_physical_address().unwrap() + 1024;
        Some(AxiResponseInfo {
            addr_lo: addr as u32,
            addr_hi: (addr >> 32) as u32,
            max_size: size_of::<InvokeDpeResp>() as u32,
        })
    } else {
        None
    };
    let resp = execute_dpe_cmd_raw(model, profile, dpe_cmd, external_response_info);
    if let DpeResult::MboxCmdFailure(expected_err) = expected_result {
        assert_error(model, expected_err, resp.unwrap_err());
        return None;
    }
    let resp = resp.unwrap();

    Some(match expected_result {
        DpeResult::Success => {
            // Peek response header so we can panic with an error code in case the command failed.
            check_dpe_status(&resp.data, DpeErrorCode::NoError);
            Response::try_read_from_bytes(dpe_cmd, &resp.data).unwrap()
        },
        DpeResult::DpeCmdFailure => Response::Error(ResponseHdr::try_read_from_prefix(&resp.data).unwrap().0),
        DpeResult::MboxCmdFailure(_) => unreachable!("If MboxCmdFailure is the expected DPE result, the function would have returned None earlier."),
    })
}

pub fn execute_dpe_cmd_raw(
    model: &mut DefaultHwModel,
    profile: CaliptraDpeProfile,
    dpe_cmd: &mut Command,
    external_response_info: Option<AxiResponseInfo>,
) -> Result<InvokeDpeResp, ModelError> {
    let external_response = external_response_info.is_some();
    let (flags, axi_response) = if let Some(info) = external_response_info {
        (
            InvokeDpeMldsa87Flags::EXTERNAL_AXI_RESPONSE,
            AxiResponseInfo {
                addr_lo: info.addr_lo,
                addr_hi: info.addr_hi,
                max_size: info.max_size,
            },
        )
    } else {
        (InvokeDpeMldsa87Flags::empty(), AxiResponseInfo::default())
    };

    // Fill the request buffer with the correct info
    let mut cmd_data = [0u8; InvokeDpeMldsa87Req::DATA_MAX_SIZE];
    let cmd_hdr = CommandHdr::new(profile.into(), dpe_cmd.id());
    let cmd_hdr_buf = cmd_hdr.as_bytes();
    cmd_data[..cmd_hdr_buf.len()].copy_from_slice(cmd_hdr_buf);
    let dpe_cmd_buf = dpe_cmd.as_bytes();
    cmd_data[cmd_hdr_buf.len()..cmd_hdr_buf.len() + dpe_cmd_buf.len()].copy_from_slice(dpe_cmd_buf);

    // Get the profile specific mailbox command
    let (cmd_id, mut mbox_cmd) = match profile {
        CaliptraDpeProfile::Ecc384 => {
            let data_size = cmd_hdr_buf.len() + dpe_cmd_buf.len();
            let mut data = [0u8; InvokeDpeReq::DATA_MAX_SIZE];
            data[..data_size].copy_from_slice(&cmd_data[..data_size]);
            (
                CommandId::INVOKE_DPE_ECC384,
                MailboxReq::InvokeDpeEcc384Command(InvokeDpeReq {
                    hdr: MailboxReqHeader { chksum: 0 },
                    data,
                    data_size: data_size as u32,
                }),
            )
        }
        CaliptraDpeProfile::Mldsa87 => (
            CommandId::INVOKE_DPE_MLDSA87,
            MailboxReq::InvokeDpeMldsa87Command(InvokeDpeMldsa87Req {
                hdr: MailboxReqHeader { chksum: 0 },
                flags,
                axi_response,
                data: cmd_data,
                data_size: (cmd_hdr_buf.len() + dpe_cmd_buf.len()) as u32,
            }),
        ),
    };
    mbox_cmd.populate_chksum().unwrap();

    let resp = model.mailbox_execute(u32::from(cmd_id), mbox_cmd.as_bytes().unwrap())?;
    // The external mailbox command also sends the mailbox header so we always expect something.
    let resp = resp.expect("We should have received a response");
    check_header_checksum(&resp).unwrap();

    let mut resp_hdr = InvokeDpeResp::default();
    if !external_response {
        assert!(resp.len() <= std::mem::size_of::<InvokeDpeResp>());
        resp_hdr.as_mut_bytes()[..resp.len()].copy_from_slice(&resp);
    } else {
        let resp = model
            .read_payload_from_ss_staging_area(size_of::<InvokeDpeResp>(), 1024)
            .unwrap();
        resp_hdr.as_mut_bytes()[..resp.len()].copy_from_slice(&resp);
        check_header_checksum(resp_hdr.as_bytes_partial().unwrap()).unwrap();
    };
    Ok(resp_hdr)
}

pub fn certify_key(
    model: &mut DefaultHwModel,
    cmd: &mut CertifyKeyCommandNoRef,
) -> anyhow::Result<CertifyKeyResp> {
    if model.subsystem_mode() {
        certify_key_chunks(model, cmd, None)
    } else {
        let resp = match cmd {
            CertifyKeyCommandNoRef::P384(ref cmd) => {
                let resp = execute_dpe_cmd_raw(
                    model,
                    CaliptraDpeProfile::Ecc384,
                    &mut Command::from(cmd),
                    None,
                )?;
                check_dpe_status(&resp.data, DpeErrorCode::NoError);
                resp.data.to_vec()
            }
            CertifyKeyCommandNoRef::Mldsa(ref cmd) => {
                let resp = execute_dpe_cmd_raw(
                    model,
                    CaliptraDpeProfile::Mldsa87,
                    &mut Command::from(cmd),
                    None,
                )?;
                check_dpe_status(&resp.data, DpeErrorCode::NoError);
                resp.data.to_vec()
            }
        };
        let resp = Response::try_read_from_bytes(&Command::from(&*cmd), &resp).map_err(|e| {
            anyhow::anyhow!("Failed to convert response into DPE response. {:?}", e)
        })?;
        let Response::CertifyKey(resp) = resp else {
            anyhow::bail!("Unexpected response type for CertifyKey command");
        };
        Ok(resp)
    }
}

pub fn certify_key_chunks(
    model: &mut DefaultHwModel,
    cmd: &mut CertifyKeyCommandNoRef,
    max_chunk_size: Option<usize>,
) -> anyhow::Result<CertifyKeyResp> {
    let mut full_resp = Vec::<u8>::new();
    let mut offset = 0;

    let use_mldsa = match cmd {
        CertifyKeyCommandNoRef::P384(_) => false,
        CertifyKeyCommandNoRef::Mldsa(_) => true,
    };

    let cmd_bytes = match cmd {
        CertifyKeyCommandNoRef::P384(ref c) => c.as_bytes().to_vec(),
        CertifyKeyCommandNoRef::Mldsa(ref c) => c.as_bytes().to_vec(),
    };

    let flags = if use_mldsa {
        CertifyKeyChunksFlags::USE_MLDSA
    } else {
        CertifyKeyChunksFlags(0)
    };

    loop {
        let mut certify_key_req = [0u8; 72];
        certify_key_req[..cmd_bytes.len()].copy_from_slice(&cmd_bytes);
        let req = CertifyKeyChunksReq {
            hdr: MailboxReqHeader { chksum: 0 },
            flags,
            reserved: 0,
            max_size: max_chunk_size.unwrap_or(0) as u32,
            offset: offset as u32,
            certify_key_req,
        };
        let mut mbox_cmd = MailboxReq::CertifyKeyChunks(req);
        mbox_cmd.populate_chksum().unwrap();

        let resp_data = model
            .mailbox_execute(
                u32::from(CommandId::CERTIFY_KEY_CHUNKS),
                mbox_cmd.as_bytes().unwrap(),
            )
            .context("Failed to get chunked certify key response")?;
        let resp_data = resp_data.expect("We should have received a response");
        check_header_checksum(&resp_data).unwrap();

        let mut resp = CertifyKeyChunksResp::default();
        assert!(resp_data.len() <= size_of::<CertifyKeyChunksResp>());
        resp.as_mut_bytes()[..resp_data.len()].copy_from_slice(&resp_data);

        let chunk_len = resp.info.chunk_len as usize;
        let remaining = resp.info.remaining as usize;

        full_resp.extend_from_slice(&resp.certify_key_resp[..chunk_len]);

        match cmd {
            CertifyKeyCommandNoRef::P384(ref mut c) => c.handle.0 = resp.info.context_handle,
            CertifyKeyCommandNoRef::Mldsa(ref mut c) => c.handle.0 = resp.info.context_handle,
        }

        if remaining == 0 {
            break;
        }
        offset += chunk_len;
    }

    full_resp.resize(size_of::<Response>(), 0);
    let resp = Response::try_read_from_bytes(&Command::from(&*cmd), &full_resp)
        .map_err(|e| anyhow::anyhow!("Failed to convert response into DPE response. {:?}", e))?;
    let Response::CertifyKey(resp) = resp else {
        anyhow::bail!("Unexpected response type for CertifyKey command");
    };
    Ok(resp)
}

#[derive(Debug, PartialEq, Eq)]
pub enum CertifyKeyCommandNoRef {
    P384(CertifyKeyP384Cmd),
    Mldsa(CertifyKeyMldsa87Cmd),
}

impl CertifyKeyCommandNoRef {
    pub fn new(args: CreateCertifyKeyCmdArgs) -> Self {
        match args.profile {
            CaliptraDpeProfile::Ecc384 => CertifyKeyCommandNoRef::P384(CertifyKeyP384Cmd {
                handle: args.handle,
                label: args.label,
                flags: args.flags,
                format: args.format,
            }),
            CaliptraDpeProfile::Mldsa87 => CertifyKeyCommandNoRef::Mldsa(CertifyKeyMldsa87Cmd {
                handle: args.handle,
                label: args.label,
                flags: args.flags,
                format: args.format,
            }),
        }
    }
}

impl CertifyKeyCommandNoRef {
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            CertifyKeyCommandNoRef::P384(cmd) => cmd.as_bytes(),
            CertifyKeyCommandNoRef::Mldsa(cmd) => cmd.as_bytes(),
        }
    }
}

impl<'a> From<&'a CertifyKeyCommandNoRef> for Command<'a> {
    fn from(cmd: &'a CertifyKeyCommandNoRef) -> Command<'a> {
        match cmd {
            CertifyKeyCommandNoRef::P384(cmd) => cmd.into(),
            CertifyKeyCommandNoRef::Mldsa(cmd) => cmd.into(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum SignCommandNoRef {
    P384(SignP384Cmd),
    Mldsa(SignMldsa87Cmd),
}

impl SignCommandNoRef {
    pub fn new(args: CreateSignCmdArgs) -> Self {
        let CreateSignCmdArgs { profile, data, .. } = args;
        match (profile, data) {
            (CaliptraDpeProfile::Ecc384, PrecomputedSignData::Digest(Digest::Sha384(digest))) => {
                Self::P384(SignP384Cmd {
                    handle: args.handle,
                    label: args.label,
                    flags: args.flags,
                    digest: digest.0,
                })
            }
            (CaliptraDpeProfile::Mldsa87, PrecomputedSignData::Mu(mu)) => {
                Self::Mldsa(SignMldsa87Cmd {
                    handle: args.handle,
                    label: args.label,
                    flags: args.flags,
                    digest: mu.0,
                })
            }
            _ => panic!("Invalid combination of profile and precomputed sign data"),
        }
    }
}

impl<'a> From<&'a SignCommandNoRef> for Command<'a> {
    fn from(cmd: &'a SignCommandNoRef) -> Command<'a> {
        match cmd {
            SignCommandNoRef::P384(cmd) => cmd.into(),
            SignCommandNoRef::Mldsa(cmd) => cmd.into(),
        }
    }
}

pub struct CreateSignCmdArgs {
    pub profile: CaliptraDpeProfile,
    pub handle: ContextHandle,
    pub label: [u8; 48],
    pub flags: SignFlags,
    pub data: PrecomputedSignData,
}

impl Default for CreateSignCmdArgs {
    fn default() -> Self {
        Self {
            profile: CaliptraDpeProfile::Ecc384,
            handle: ContextHandle::default(),
            label: TEST_LABEL,
            flags: SignFlags::empty(),
            data: PrecomputedSignData::Digest([0u8; 48].into()),
        }
    }
}

#[derive(Debug)]
pub struct CreateCertifyKeyCmdArgs {
    pub profile: CaliptraDpeProfile,
    pub handle: ContextHandle,
    pub label: [u8; 48],
    pub flags: CertifyKeyFlags,
    pub format: u32,
}

impl Default for CreateCertifyKeyCmdArgs {
    fn default() -> Self {
        Self {
            profile: CaliptraDpeProfile::Ecc384,
            handle: ContextHandle::default(),
            label: TEST_LABEL,
            flags: CertifyKeyFlags::empty(),
            format: CertifyKeyCommand::FORMAT_X509,
        }
    }
}

pub fn assert_error(
    model: &mut DefaultHwModel,
    expected_err: CaliptraError,
    actual_err: ModelError,
) {
    assert_eq!(
        model.soc_ifc().cptra_fw_error_non_fatal().read(),
        u32::from(expected_err)
    );
    if let ModelError::MailboxCmdFailed(code) = actual_err {
        assert_eq!(code, u32::from(expected_err));
    } else {
        panic!("Mailbox command should have failed with MailboxCmdFailed error, instead failed with {} error", actual_err)
    }
}

pub fn get_certs<R: Request>(model: &mut DefaultHwModel) -> R::Resp {
    let payload = MailboxReqHeader {
        chksum: caliptra_common::checksum::calc_checksum(u32::from(R::ID), &[]),
    };
    let resp_data = model
        .mailbox_execute(u32::from(R::ID), payload.as_bytes())
        .unwrap()
        .unwrap();
    assert!(resp_data.len() <= std::mem::size_of::<<R as Request>::Resp>());
    let mut resp = R::Resp::new_zeroed();
    resp.as_mut_bytes()[..resp_data.len()].copy_from_slice(&resp_data);
    resp
}

pub fn get_ecc_fmc_alias_cert(model: &mut DefaultHwModel) -> GetFmcAliasEcc384CertResp {
    let payload = MailboxReqHeader {
        chksum: caliptra_common::checksum::calc_checksum(
            u32::from(CommandId::GET_FMC_ALIAS_ECC384_CERT),
            &[],
        ),
    };
    let resp = model
        .mailbox_execute(
            u32::from(CommandId::GET_FMC_ALIAS_ECC384_CERT),
            payload.as_bytes(),
        )
        .unwrap()
        .unwrap();
    assert!(resp.len() <= std::mem::size_of::<GetFmcAliasEcc384CertResp>());
    let mut fmc_resp = GetFmcAliasEcc384CertResp::default();
    fmc_resp.as_mut_bytes()[..resp.len()].copy_from_slice(&resp);
    fmc_resp
}

pub fn get_mldsa_fmc_alias_cert(model: &mut DefaultHwModel) -> GetFmcAliasMlDsa87CertResp {
    let payload = MailboxReqHeader {
        chksum: caliptra_common::checksum::calc_checksum(
            u32::from(CommandId::GET_FMC_ALIAS_MLDSA87_CERT),
            &[],
        ),
    };
    let resp = model
        .mailbox_execute(
            u32::from(CommandId::GET_FMC_ALIAS_MLDSA87_CERT),
            payload.as_bytes(),
        )
        .unwrap()
        .unwrap();
    assert!(resp.len() <= std::mem::size_of::<GetFmcAliasMlDsa87CertResp>());
    let mut fmc_resp = GetFmcAliasMlDsa87CertResp::default();
    fmc_resp.as_mut_bytes()[..resp.len()].copy_from_slice(&resp);
    fmc_resp
}

pub fn get_rt_alias_ecc384_cert(model: &mut DefaultHwModel) -> GetRtAliasCertResp {
    let payload = MailboxReqHeader {
        chksum: caliptra_common::checksum::calc_checksum(
            u32::from(CommandId::GET_RT_ALIAS_ECC384_CERT),
            &[],
        ),
    };
    let resp = model
        .mailbox_execute(
            u32::from(CommandId::GET_RT_ALIAS_ECC384_CERT),
            payload.as_bytes(),
        )
        .unwrap()
        .unwrap();
    assert!(resp.len() <= std::mem::size_of::<GetRtAliasCertResp>());
    let mut rt_resp = GetRtAliasCertResp::default();
    rt_resp.as_mut_bytes()[..resp.len()].copy_from_slice(&resp);
    rt_resp
}

pub fn get_rt_alias_mldsa87_cert(model: &mut DefaultHwModel) -> GetLdevCertResp {
    let payload = MailboxReqHeader {
        chksum: caliptra_common::checksum::calc_checksum(
            u32::from(CommandId::GET_RT_ALIAS_MLDSA87_CERT),
            &[],
        ),
    };
    let resp = model
        .mailbox_execute(
            u32::from(CommandId::GET_RT_ALIAS_MLDSA87_CERT),
            payload.as_bytes(),
        )
        .unwrap()
        .unwrap();
    assert!(resp.len() <= std::mem::size_of::<GetLdevCertResp>());
    let mut rt_resp = GetLdevCertResp::default();
    rt_resp.as_mut_bytes()[..resp.len()].copy_from_slice(&resp);
    rt_resp
}

#[allow(dead_code)]
/// Compare two X509 certs by semantic fields rather than raw bytes.
pub fn assert_x509_semantic_eq(a: &X509, b: &X509) {
    // Issuer / Subject
    assert_eq!(
        a.issuer_name().entries().count(),
        b.issuer_name().entries().count(),
        "issuer entry count mismatch"
    );
    assert_eq!(
        a.issuer_name().to_der().unwrap(),
        b.issuer_name().to_der().unwrap(),
        "issuer differs"
    );

    assert_eq!(
        a.subject_name().entries().count(),
        b.subject_name().entries().count(),
        "subject entry count mismatch"
    );
    assert_eq!(
        a.subject_name().to_der().unwrap(),
        b.subject_name().to_der().unwrap(),
        "subject differs"
    );

    // Serial number
    let a_sn = a.serial_number().to_bn().unwrap().to_vec();
    let b_sn = b.serial_number().to_bn().unwrap().to_vec();
    assert_eq!(a_sn, b_sn, "serial number differs");

    // Public key
    let a_pk = a.public_key().unwrap().public_key_to_der().unwrap();
    let b_pk = b.public_key().unwrap().public_key_to_der().unwrap();
    assert_eq!(a_pk, b_pk, "public key differs");

    // Signature algorithm OID (not the signature value)
    let a_sig_oid = a.signature_algorithm().object().nid();
    let b_sig_oid = b.signature_algorithm().object().nid();
    assert_eq!(a_sig_oid, b_sig_oid, "signature algorithm differs");

    //check validity
    assert_same_time(a.not_before(), b.not_before(), "notBefore");
    assert_same_time(a.not_after(), b.not_after(), "notAfter");
}

#[allow(dead_code)]
fn assert_same_time(a: &Asn1TimeRef, b: &Asn1TimeRef, label: &str) {
    let d = a.diff(b).expect("ASN.1 time diff failed");
    // Equal iff  day delta is 0 and second deltas is less than 10

    // Must be the same day
    assert_eq!(
        d.days, 0,
        "{label} differs by {} days, {} secs",
        d.days, d.secs
    );

    // Seconds delta allowed up to 10
    assert!(
        d.secs.abs() <= 10,
        "{label} differs by {} secs (allowed ≤ 10)",
        d.secs
    );
}

pub fn calculate_cptra_config_init_vals_hash<T: HwModel>(
    model: &mut T,
    image_bundle: &ImageBundle,
) -> [u8; 48] {
    use sha2::{Digest, Sha384};

    const PAUSER_COUNT: usize = 5;

    let mut hasher = Sha384::new();

    // Hash locked pausers
    for i in 0..PAUSER_COUNT {
        if model
            .soc_ifc()
            .cptra_mbox_axi_user_lock()
            .at(i)
            .read()
            .lock()
        {
            hasher.update(
                model
                    .soc_ifc()
                    .cptra_mbox_valid_axi_user()
                    .at(i)
                    .read()
                    .as_bytes(),
            );
        }
    }

    // Hash manifest fields
    let manifest = &image_bundle.manifest;
    hasher.update(manifest.header.pl0_pauser.as_bytes());
    hasher.update(manifest.header.flags.as_bytes());
    hasher.update(manifest.fmc.load_addr.as_bytes());
    hasher.update(manifest.fmc.entry_point.as_bytes());
    hasher.update(manifest.runtime.load_addr.as_bytes());
    hasher.update(manifest.runtime.entry_point.as_bytes());

    hasher.finalize().into()
}

pub fn verify_sign_and_certify_key(
    model: &mut DefaultHwModel,
    profile: CaliptraDpeProfile,
    sign_resp: &Response,
    certify_key_resp: &CertifyKeyResp,
    data: &[u8],
) {
    match (profile, sign_resp, certify_key_resp) {
        (
            CaliptraDpeProfile::Ecc384,
            Response::Sign(SignResp::P384(sign_resp)),
            CertifyKeyResp::P384(certify_key_resp),
        ) => {
            let sig = EcdsaSig::from_private_components(
                BigNum::from_slice(&sign_resp.sig_r).unwrap(),
                BigNum::from_slice(&sign_resp.sig_s).unwrap(),
            )
            .unwrap();

            let ecc_pub_key = EcKey::from_public_key_affine_coordinates(
                &EcGroup::from_curve_name(Nid::SECP384R1).unwrap(),
                &BigNum::from_slice(&certify_key_resp.header.derived_pubkey_x).unwrap(),
                &BigNum::from_slice(&certify_key_resp.header.derived_pubkey_y).unwrap(),
            )
            .unwrap();
            assert!(sig.verify(data, &ecc_pub_key).unwrap());

            // Verify the certificate
            let alias_cert_resp = get_rt_alias_ecc384_cert(model);
            let alias_cert_bytes = alias_cert_resp.data().unwrap();
            let alias_x509 = X509::from_der(alias_cert_bytes).unwrap();
            let alias_pubkey = alias_x509.public_key().unwrap();

            let leaf_cert_bytes =
                &certify_key_resp.cert[..certify_key_resp.header.cert_size as usize];
            let leaf_x509 = X509::from_der(leaf_cert_bytes).unwrap();
            assert!(leaf_x509.verify(&alias_pubkey).unwrap());
        }
        (
            CaliptraDpeProfile::Mldsa87,
            Response::Sign(SignResp::Mldsa87(sign_resp)),
            CertifyKeyResp::Mldsa87(certify_key_resp),
        ) => {
            let encoded_vk =
                EncodedVerifyingKey::<ml_dsa_01::MlDsa87>::from(certify_key_resp.header.pubkey);
            let vk = VerifyingKey::<ml_dsa_01::MlDsa87>::decode(&encoded_vk);
            let encoded_sig = EncodedSignature::<ml_dsa_01::MlDsa87>::from(sign_resp.sig);
            let sig = Signature::decode(&encoded_sig).unwrap();
            assert!(vk.verify_mu(&TEST_MU.into(), &sig));

            // Verify the certificate
            let alias_cert_resp = get_rt_alias_mldsa87_cert(model);
            let alias_cert_bytes = alias_cert_resp.data().unwrap();
            let alias_x509 = X509::from_der(alias_cert_bytes).unwrap();
            let alias_pubkey = alias_x509.public_key().unwrap();

            let leaf_cert_bytes =
                &certify_key_resp.cert[..certify_key_resp.header.cert_size as usize];
            let leaf_x509 = X509::from_der(leaf_cert_bytes).unwrap();
            assert!(leaf_x509.verify(&alias_pubkey).unwrap());
        }
        _ => panic!("Wrong response type!"),
    }
}
