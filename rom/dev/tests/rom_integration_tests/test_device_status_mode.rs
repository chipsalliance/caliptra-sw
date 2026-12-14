// Licensed under the Apache-2.0 license

#[cfg(not(any(
    feature = "verilator",
    feature = "fpga_realtime",
    feature = "fpga_subsystem"
)))]
use caliptra_api::SocManager;
#[cfg(not(any(
    feature = "verilator",
    feature = "fpga_realtime",
    feature = "fpga_subsystem"
)))]
use caliptra_auth_man_gen::default_test_manifest::DEFAULT_MCU_FW;
#[cfg(not(any(
    feature = "verilator",
    feature = "fpga_realtime",
    feature = "fpga_subsystem"
)))]
use caliptra_builder::firmware::FMC_WITH_UART;
use caliptra_builder::{
    firmware::{rom_tests::TEST_FMC_INTERACTIVE, APP_WITH_UART},
    ImageOptions,
};
#[cfg(not(any(
    feature = "verilator",
    feature = "fpga_realtime",
    feature = "fpga_subsystem"
)))]
use caliptra_common::dice::{FuseOwnerInfo, FuseVendorInfo, FUSE_INFO_VENDOR_INFO_VERSION};
#[cfg(not(any(
    feature = "verilator",
    feature = "fpga_realtime",
    feature = "fpga_subsystem"
)))]
use caliptra_common::mailbox_api::{GetFmcAliasEcc384CertReq, GetFmcAliasMlDsa87CertReq};
use caliptra_common::RomBootStatus::ColdResetComplete;
use caliptra_common::{PcrLogEntry, PcrLogEntryId};
use caliptra_hw_model::{BootParams, Fuses, HwModel, InitParams, SecurityState};
use caliptra_image_types::FwVerificationPqcKeyType;
#[cfg(not(any(
    feature = "verilator",
    feature = "fpga_realtime",
    feature = "fpga_subsystem"
)))]
use caliptra_test::{default_soc_manifest_bytes, x509::DiceTcbInfo};
use zerocopy::{FromBytes, IntoBytes};

const PCR_ENTRY_SIZE: usize = core::mem::size_of::<PcrLogEntry>();
const DEVICE_STATUS_LEN: usize = 18;
const DEVICE_STATUS_MODE_OFFSET: usize = 17;
const DEVICE_STATUS_MODE_PASSIVE: u8 = 0;
const DEVICE_STATUS_MODE_SUBSYSTEM: u8 = 1;

fn test_device_status_mode(subsystem_mode: bool, expected_mode: u8) {
    let fuses = Fuses {
        fuse_pqc_key_type: FwVerificationPqcKeyType::LMS as u32,
        ..Default::default()
    };
    let rom = caliptra_builder::build_firmware_rom(crate::helpers::rom_from_env()).unwrap();
    let life_cycle = fuses.life_cycle;
    let mut hw = caliptra_hw_model::new(
        InitParams {
            fuses,
            rom: &rom,
            security_state: SecurityState::from(life_cycle as u32),
            subsystem_mode,
            ..Default::default()
        },
        BootParams::default(),
    )
    .unwrap();

    let image_bundle = caliptra_builder::build_and_sign_image(
        &TEST_FMC_INTERACTIVE,
        &APP_WITH_UART,
        ImageOptions {
            pqc_key_type: FwVerificationPqcKeyType::LMS,
            ..Default::default()
        },
    )
    .unwrap();

    crate::helpers::test_upload_firmware(
        &mut hw,
        &image_bundle.to_bytes().unwrap(),
        FwVerificationPqcKeyType::LMS,
    );

    hw.step_until_boot_status(u32::from(ColdResetComplete), true);

    let pcr_entry_arr = hw.mailbox_execute(0x1000_0000, &[]).unwrap().unwrap();
    let (device_status, _) =
        PcrLogEntry::ref_from_prefix(pcr_entry_arr[0..PCR_ENTRY_SIZE].as_bytes()).unwrap();

    assert_eq!(device_status.id, PcrLogEntryId::DeviceStatus as u16);
    assert_eq!(device_status.data_len, DEVICE_STATUS_LEN as u16);
    let status = device_status.measured_data().unwrap();
    assert_eq!(status.len(), DEVICE_STATUS_LEN);
    assert_eq!(status[DEVICE_STATUS_MODE_OFFSET], expected_mode);
}

#[test]
fn test_device_status_mode_passive() {
    test_device_status_mode(false, DEVICE_STATUS_MODE_PASSIVE);
}

#[test]
fn test_device_status_mode_subsystem() {
    test_device_status_mode(true, DEVICE_STATUS_MODE_SUBSYSTEM);
}

#[test]
#[cfg(not(any(
    feature = "verilator",
    feature = "fpga_realtime",
    feature = "fpga_subsystem"
)))]
fn test_fmc_alias_cert_vendor_info_subsystem() {
    let pqc_key_type = FwVerificationPqcKeyType::MLDSA;
    let fuses = Fuses {
        anti_rollback_disable: false,
        fuse_ecc_revocation: 0x8.try_into().unwrap(),
        fuse_lms_revocation: 0x0102_0304,
        fuse_mldsa_revocation: 0x8.try_into().unwrap(),
        fw_svn: [0x7, 0, 0, 0], // fw_fuse_svn = 3
        soc_manifest_svn: [5, 0, 0, 0],
        fuse_pqc_key_type: pqc_key_type as u32,
        ..Default::default()
    };
    let rom = caliptra_builder::build_firmware_rom(crate::helpers::rom_from_env()).unwrap();
    let image_bundle = caliptra_builder::build_and_sign_image(
        &FMC_WITH_UART,
        &APP_WITH_UART,
        ImageOptions {
            pqc_key_type,
            fw_svn: 4,
            ..Default::default()
        },
    )
    .unwrap();
    let image_bytes = image_bundle.to_bytes().unwrap();

    let life_cycle = fuses.life_cycle;
    let mut hw = caliptra_hw_model::new(
        InitParams {
            fuses,
            rom: &rom,
            security_state: SecurityState::from(life_cycle as u32),
            subsystem_mode: true,
            ..Default::default()
        },
        BootParams {
            fw_image: Some(&image_bytes),
            soc_manifest: Some(&default_soc_manifest_bytes(pqc_key_type, 5)),
            mcu_fw_image: Some(&DEFAULT_MCU_FW),
            ..Default::default()
        },
    )
    .unwrap();
    hw.step_until(|m| m.soc_ifc().cptra_flow_status().read().ready_for_runtime());

    let expected_owner_info = FuseOwnerInfo {
        version: FUSE_INFO_VENDOR_INFO_VERSION,
        anti_rollback_disable: 0,
        vendor_ecc_pub_key_revocation: 0x8,
        vendor_lms_pub_key_revocation: 0x0102_0304u32.into(),
        vendor_mldsa_pub_key_revocation: 0x8,
        fw_fuse_svn: 3,
        soc_manifest_min_svn: 5,
    };
    let expected_vendor_info = FuseVendorInfo {
        version: FUSE_INFO_VENDOR_INFO_VERSION,
        debug_locked: hw.soc_ifc().cptra_security_state().read().debug_locked() as u8,
        vendor_ecc_pk_index: image_bundle.manifest.header.vendor_ecc_pub_key_idx as u8,
        vendor_pqc_pk_index: image_bundle.manifest.header.vendor_pqc_pub_key_idx as u8,
    };

    let ecc_resp = hw
        .mailbox_execute_req(GetFmcAliasEcc384CertReq::default())
        .unwrap();
    let mldsa_resp = hw
        .mailbox_execute_req(GetFmcAliasMlDsa87CertReq::default())
        .unwrap();
    for cert_der in [ecc_resp.data().unwrap(), mldsa_resp.data().unwrap()] {
        let tcb_infos = DiceTcbInfo::find_multiple_in_cert(cert_der).unwrap();
        assert_eq!(tcb_infos.len(), 3);
        assert_eq!(
            tcb_infos[0].ty.as_deref(),
            Some(b"CALIPTRA_2_X_FUSE_OWNER_INFO".as_slice())
        );
        assert_eq!(
            tcb_infos[0].vendor_info.as_deref(),
            Some(expected_owner_info.as_array().as_slice())
        );
        assert_eq!(
            tcb_infos[1].ty.as_deref(),
            Some(b"CALIPTRA_2_X_FUSE_VENDOR_INFO".as_slice())
        );
        assert_eq!(
            tcb_infos[1].vendor_info.as_deref(),
            Some(expected_vendor_info.as_array().as_slice())
        );
    }
}
