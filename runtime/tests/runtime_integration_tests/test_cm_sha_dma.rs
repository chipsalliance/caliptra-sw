// Licensed under the Apache-2.0 license

use crate::common::{assert_error, run_rt_test, start_rt_test_pqc_model, RuntimeTestArgs};
use crate::test_activate_firmware::TEST_SRAM_BASE;
use caliptra_api::{
    mailbox::{
        CmHashAlgorithm, CmShaDmaFinalReq, CmShaDmaInitReq, CmShaDmaReq, CmShaDmaResp,
        CmShaDmaUpdateReq, CommandId, FirmwareVerifyResp, FirmwareVerifyResult, MailboxReq,
        MailboxReqHeader, MailboxRespHeader, MailboxRespHeaderVarSize, ResponseVarSize,
    },
    SocManager,
};
use caliptra_builder::ImageOptions;
use caliptra_common::checksum::{calc_checksum, verify_checksum};
use caliptra_error::CaliptraError;
use caliptra_hw_model::{DefaultHwModel, HwModel, ModelError};
use caliptra_image_types::FwVerificationPqcKeyType;
use sha2::{Digest, Sha384, Sha512};
use zerocopy::{FromBytes, IntoBytes};

const ALGORITHMS: [CmHashAlgorithm; 2] = [CmHashAlgorithm::Sha384, CmHashAlgorithm::Sha512];
// Past the default MCU firmware at the start of MCU SRAM.
const STAGING_OFFSET: usize = 0x1000;
// Caliptra's AXI aperture: its size and the offsets of the SHA accelerator
// registers and the mailbox SRAM.
const APERTURE_SIZE: u64 = 0x8_0000;
const SHA_ACC_OFFSET: u64 = 0x2_1000;
const MBOX_SRAM_OFFSET: u64 = 0x4_0000;

fn subsystem_model() -> DefaultHwModel {
    run_rt_test(RuntimeTestArgs {
        subsystem_mode: true,
        ..Default::default()
    })
}

fn request(algorithm: CmHashAlgorithm, axi_addr: u64, length: u32) -> CmShaDmaReq {
    CmShaDmaReq {
        hash_algorithm: algorithm.into(),
        axi_addr_lo: axi_addr as u32,
        axi_addr_hi: (axi_addr >> 32) as u32,
        length,
        ..Default::default()
    }
}

fn cm_sha_dma(model: &mut DefaultHwModel, req: CmShaDmaReq) -> Result<Vec<u8>, ModelError> {
    let mut cmd = MailboxReq::CmShaDma(req);
    cmd.populate_chksum().unwrap();
    model
        .mailbox_execute(CommandId::CM_SHA_DMA.into(), cmd.as_bytes().unwrap())
        .map(|resp| resp.expect("CM_SHA_DMA should return a response"))
}

fn expected_digest(algorithm: CmHashAlgorithm, data: &[u8]) -> Vec<u8> {
    match algorithm {
        CmHashAlgorithm::Sha384 => Sha384::digest(data).to_vec(),
        CmHashAlgorithm::Sha512 => Sha512::digest(data).to_vec(),
        CmHashAlgorithm::Reserved => unreachable!(),
    }
}

fn assert_digest(
    model: &mut DefaultHwModel,
    algorithm: CmHashAlgorithm,
    axi_addr: u64,
    data: &[u8],
) {
    let expected = expected_digest(algorithm, data);
    let bytes = cm_sha_dma(model, request(algorithm, axi_addr, data.len() as u32)).unwrap();
    assert_eq!(
        bytes.len(),
        size_of::<MailboxRespHeaderVarSize>() + expected.len()
    );

    let mut resp = CmShaDmaResp::default();
    resp.as_mut_bytes()[..bytes.len()].copy_from_slice(&bytes);
    assert!(verify_checksum(resp.hdr.hdr.chksum, 0, &bytes[4..]));
    assert_eq!(
        resp.hdr.hdr.fips_status,
        MailboxRespHeader::FIPS_STATUS_APPROVED
    );
    assert_eq!(resp.hdr.data_len as usize, expected.len());
    assert_eq!(resp.data().unwrap(), &expected[..]);
}

fn assert_rejected(model: &mut DefaultHwModel, req: CmShaDmaReq, expected: CaliptraError) {
    let err = cm_sha_dma(model, req).unwrap_err();
    assert_error(model, expected, err);
}

fn assert_raw_rejected(model: &mut DefaultHwModel, raw: &[u8], expected: CaliptraError) {
    let err = model
        .mailbox_execute(CommandId::CM_SHA_DMA.into(), raw)
        .unwrap_err();
    assert_error(model, expected, err);
}

fn request_bytes(data: &[u8]) -> Vec<u8> {
    let header = MailboxReqHeader {
        chksum: calc_checksum(CommandId::CM_SHA_DMA.into(), data),
    };
    let mut raw = header.as_bytes().to_vec();
    raw.extend_from_slice(data);
    raw
}

fn payload(req: &CmShaDmaReq) -> Vec<u8> {
    req.as_bytes()[size_of::<MailboxReqHeader>()..].to_vec()
}

fn caliptra_base(model: &mut DefaultHwModel) -> u64 {
    let soc_ifc = model.soc_ifc();
    (u64::from(soc_ifc.ss_caliptra_base_addr_h().read()) << 32)
        | u64::from(soc_ifc.ss_caliptra_base_addr_l().read())
}

fn staged_data(model: &mut DefaultHwModel) -> (u64, Vec<u8>) {
    // Ends in a partial 128-byte block.
    let data: Vec<u8> = (0..0x404).map(|i| i as u8).collect();
    let axi_addr = model
        .write_payload_to_ss_staging_area(&data, STAGING_OFFSET)
        .unwrap();
    (axi_addr, data)
}

fn check_staged_digest(algorithm: CmHashAlgorithm) {
    let mut model = subsystem_model();
    let (axi_addr, data) = staged_data(&mut model);

    assert_digest(&mut model, algorithm, axi_addr, &data);
    // A second request succeeds only if the first released the accelerator.
    let resp = model
        .mailbox_execute_req(request(algorithm, axi_addr, data.len() as u32))
        .unwrap();
    assert_eq!(resp.data().unwrap(), &expected_digest(algorithm, &data)[..]);
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_sha384() {
    check_staged_digest(CmHashAlgorithm::Sha384);
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_sha512() {
    check_staged_digest(CmHashAlgorithm::Sha512);
}

// The DMA writes the SHA accelerator in FIXED requests of up to 16 words, so
// these lengths end a transfer with every request size from 1 to 16 words, after
// zero, one or several full requests.
#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_request_tail_lengths() {
    let mut model = subsystem_model();
    let data: Vec<u8> = (0..0x240).map(|i| (i * 7 + 3) as u8).collect();
    let axi_addr = model
        .write_payload_to_ss_staging_area(&data, STAGING_OFFSET)
        .unwrap();

    for len in (4..=136)
        .step_by(4)
        .chain([252, 256, 260, 508, 512, 516, 0x23c])
    {
        assert_digest(&mut model, CmHashAlgorithm::Sha384, axi_addr, &data[..len]);
    }
}

// Spans three DMA transfers (1 MiB, 1 MiB, remainder) from an offset start.
// test_sram exists only in the emulator.
#[cfg_attr(
    any(
        feature = "verilator",
        feature = "fpga_realtime",
        feature = "fpga_subsystem"
    ),
    ignore
)]
#[test]
fn test_cm_sha_dma_larger_than_1mib() {
    const OFFSET: usize = 4;
    const LEN: usize = 2 * 1024 * 1024 + 3 * 1024;
    // A prime period, so every 1 MiB chunk holds different data.
    let sram: Vec<u8> = (0..OFFSET + LEN).map(|i| (i % 251) as u8).collect();
    let mut model = run_rt_test(RuntimeTestArgs {
        test_sram: Some(&sram),
        subsystem_mode: true,
        ..Default::default()
    });
    let axi_addr =
        ((u64::from(TEST_SRAM_BASE.hi) << 32) | u64::from(TEST_SRAM_BASE.lo)) + OFFSET as u64;

    for algorithm in ALGORITHMS {
        assert_digest(&mut model, algorithm, axi_addr, &sram[OFFSET..]);
    }
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_rejects_zero_length() {
    let mut model = subsystem_model();
    let axi_addr = model.staging_physical_address().unwrap();
    for algorithm in ALGORITHMS {
        assert_rejected(
            &mut model,
            request(algorithm, axi_addr, 0),
            CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS,
        );
    }
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_rejects_unaligned() {
    let mut model = subsystem_model();
    let axi_addr = model.staging_physical_address().unwrap();
    for (addr, length) in [(axi_addr + 2, 64), (axi_addr, 65)] {
        assert_rejected(
            &mut model,
            request(CmHashAlgorithm::Sha384, addr, length),
            CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS,
        );
    }
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_rejects_unknown_algorithm() {
    let mut model = subsystem_model();
    let axi_addr = model.staging_physical_address().unwrap();
    for hash_algorithm in [0, 3] {
        let req = CmShaDmaReq {
            hash_algorithm,
            ..request(CmHashAlgorithm::Sha384, axi_addr, 64)
        };
        assert_rejected(
            &mut model,
            req,
            CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS,
        );
    }
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_rejects_nonzero_flags() {
    let mut model = subsystem_model();
    let axi_addr = model.staging_physical_address().unwrap();
    let req = CmShaDmaReq {
        flags: 1,
        ..request(CmHashAlgorithm::Sha384, axi_addr, 64)
    };
    assert_rejected(
        &mut model,
        req,
        CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS,
    );
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_rejects_bad_size() {
    let mut model = subsystem_model();
    let axi_addr = model.staging_physical_address().unwrap();
    let mut bytes = payload(&request(CmHashAlgorithm::Sha384, axi_addr, 64));
    bytes.extend_from_slice(&[0; 4]);
    for len in [0, bytes.len() - 8, bytes.len()] {
        assert_raw_rejected(
            &mut model,
            &request_bytes(&bytes[..len]),
            CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS,
        );
    }
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_rejects_invalid_checksum() {
    let mut model = subsystem_model();
    let axi_addr = model.staging_physical_address().unwrap();
    let mut raw = request_bytes(&payload(&request(CmHashAlgorithm::Sha384, axi_addr, 64)));
    raw[0] ^= 1;
    assert_raw_rejected(&mut model, &raw, CaliptraError::RUNTIME_INVALID_CHECKSUM);
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_rejects_4gib_crossing() {
    let mut model = subsystem_model();
    for axi_addr in [0xFFFF_F000, 0xFFFF_FFFF_FFFF_F000] {
        assert_rejected(
            &mut model,
            request(CmHashAlgorithm::Sha512, axi_addr, 0x2000),
            CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS,
        );
    }
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_rejects_caliptra_aperture() {
    let mut model = subsystem_model();
    let base = caliptra_base(&mut model);
    assert!(base as u32 >= 4, "base - 4 would cross a 4 GiB boundary");
    for (axi_addr, length) in [
        (base + SHA_ACC_OFFSET, 64),
        (base + MBOX_SRAM_OFFSET, 4),
        (base + APERTURE_SIZE - 4, 4),
        (base - 4, 8),
    ] {
        assert_rejected(
            &mut model,
            request(CmHashAlgorithm::Sha384, axi_addr, length),
            CaliptraError::RUNTIME_CM_SHA_DMA_RANGE_NOT_ALLOWED,
        );
    }

    // The rejections left the SHA accelerator unlocked.
    let (axi_addr, data) = staged_data(&mut model);
    assert_digest(&mut model, CmHashAlgorithm::Sha384, axi_addr, &data);
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_rejects_key_release_window() {
    let mut model = subsystem_model();
    let soc_ifc = model.soc_ifc();
    let base = (u64::from(soc_ifc.ss_key_release_base_addr_h().read()) << 32)
        | u64::from(soc_ifc.ss_key_release_base_addr_l().read());
    let size = u32::from(soc_ifc.ss_key_release_size().read());
    // The emulator always straps a window; FPGA bitstreams may not.
    if size == 0 && cfg!(feature = "fpga_subsystem") {
        return;
    }
    assert_rejected(
        &mut model,
        request(CmHashAlgorithm::Sha384, base, 4),
        CaliptraError::RUNTIME_CM_SHA_DMA_RANGE_NOT_ALLOWED,
    );
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_rejects_pl1() {
    let mut image_options = ImageOptions::default();
    image_options.vendor_config.pl0_pauser = None;
    let mut model = run_rt_test(RuntimeTestArgs {
        test_image_options: Some(image_options),
        subsystem_mode: true,
        ..Default::default()
    });
    let axi_addr = model.staging_physical_address().unwrap();
    assert_rejected(
        &mut model,
        request(CmHashAlgorithm::Sha384, axi_addr, 64),
        CaliptraError::RUNTIME_INCORRECT_PAUSER_PRIVILEGE_LEVEL,
    );
}

#[cfg_attr(feature = "fpga_subsystem", ignore)]
#[test]
fn test_cm_sha_dma_rejects_passive_mode() {
    let mut model = run_rt_test(RuntimeTestArgs {
        subsystem_mode: false,
        ..Default::default()
    });
    assert_rejected(
        &mut model,
        request(CmHashAlgorithm::Sha384, 0x1000, 64),
        CaliptraError::RUNTIME_CM_SHA_DMA_NOT_SUBSYSTEM_MODE,
    );
}

// CM_SHA_DMA_INIT / CM_SHA_DMA_UPDATE / CM_SHA_DMA_FINAL

fn stream_exec(model: &mut DefaultHwModel, mut cmd: MailboxReq) -> Result<Vec<u8>, ModelError> {
    cmd.populate_chksum().unwrap();
    model
        .mailbox_execute(cmd.cmd_code().into(), cmd.as_bytes().unwrap())
        .map(|resp| resp.expect("CM_SHA_DMA_* should return a response"))
}

fn stream_init(
    model: &mut DefaultHwModel,
    algorithm: CmHashAlgorithm,
    axi_addr: u64,
    length: u32,
) -> Result<Vec<u8>, ModelError> {
    stream_exec(
        model,
        MailboxReq::CmShaDmaInit(CmShaDmaInitReq {
            hash_algorithm: algorithm.into(),
            axi_addr_lo: axi_addr as u32,
            axi_addr_hi: (axi_addr >> 32) as u32,
            length,
            ..Default::default()
        }),
    )
}

fn stream_update(
    model: &mut DefaultHwModel,
    axi_addr: u64,
    length: u32,
) -> Result<Vec<u8>, ModelError> {
    stream_exec(
        model,
        MailboxReq::CmShaDmaUpdate(CmShaDmaUpdateReq {
            axi_addr_lo: axi_addr as u32,
            axi_addr_hi: (axi_addr >> 32) as u32,
            length,
            ..Default::default()
        }),
    )
}

fn stream_final(
    model: &mut DefaultHwModel,
    axi_addr: u64,
    length: u32,
) -> Result<Vec<u8>, ModelError> {
    stream_exec(
        model,
        MailboxReq::CmShaDmaFinal(CmShaDmaFinalReq {
            axi_addr_lo: axi_addr as u32,
            axi_addr_hi: (axi_addr >> 32) as u32,
            length,
            ..Default::default()
        }),
    )
}

fn assert_header_only(bytes: &[u8]) {
    assert_eq!(bytes.len(), size_of::<MailboxRespHeader>());
    let resp = MailboxRespHeader::read_from_bytes(bytes).unwrap();
    assert!(verify_checksum(resp.chksum, 0, &bytes[4..]));
    assert_eq!(resp.fips_status, MailboxRespHeader::FIPS_STATUS_APPROVED);
}

fn assert_final_digest(bytes: &[u8], algorithm: CmHashAlgorithm, data: &[u8]) {
    let expected = expected_digest(algorithm, data);
    assert_eq!(
        bytes.len(),
        size_of::<MailboxRespHeaderVarSize>() + expected.len()
    );
    let mut resp = CmShaDmaResp::default();
    resp.as_mut_bytes()[..bytes.len()].copy_from_slice(bytes);
    assert!(verify_checksum(resp.hdr.hdr.chksum, 0, &bytes[4..]));
    assert_eq!(
        resp.hdr.hdr.fips_status,
        MailboxRespHeader::FIPS_STATUS_APPROVED
    );
    assert_eq!(resp.data().unwrap(), &expected[..]);
}

/// Stage two separate regions; their concatenation is what the streams hash.
fn staged_regions(model: &mut DefaultHwModel) -> ((u64, Vec<u8>), (u64, Vec<u8>)) {
    // Neither region ends on a 128-byte block boundary.
    let a: Vec<u8> = (0..0x404).map(|i| (i * 7) as u8).collect();
    let b: Vec<u8> = (0..0x18c).map(|i| (i * 13 + 5) as u8).collect();
    let a_addr = model.write_payload_to_ss_staging_area(&a, 0x1000).unwrap();
    let b_addr = model.write_payload_to_ss_staging_area(&b, 0x2000).unwrap();
    ((a_addr, a), (b_addr, b))
}

fn check_stream(algorithm: CmHashAlgorithm) {
    let mut model = subsystem_model();
    let ((a_addr, a), (b_addr, b)) = staged_regions(&mut model);
    let all = [&a[..], &b[..]].concat();

    // INIT + UPDATE (empty) + UPDATE + FINAL with data.
    assert_header_only(&stream_init(&mut model, algorithm, a_addr, 0x84).unwrap());
    assert_header_only(&stream_update(&mut model, a_addr, 0).unwrap());
    assert_header_only(&stream_update(&mut model, a_addr + 0x84, 0x380).unwrap());
    let resp = stream_final(&mut model, b_addr, b.len() as u32).unwrap();
    assert_final_digest(&resp, algorithm, &all);

    // INIT with data + FINAL without data.
    assert_header_only(&stream_init(&mut model, algorithm, b_addr, b.len() as u32).unwrap());
    let resp = stream_final(&mut model, 0, 0).unwrap();
    assert_final_digest(&resp, algorithm, &b);

    // FINAL released the accelerator: a one-shot CM_SHA_DMA works.
    assert_digest(&mut model, algorithm, a_addr, &a);
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_stream_sha384() {
    check_stream(CmHashAlgorithm::Sha384);
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_stream_sha512() {
    check_stream(CmHashAlgorithm::Sha512);
}

// Each command feeds more than one 1 MiB DMA transfer.
#[cfg_attr(
    any(
        feature = "verilator",
        feature = "fpga_realtime",
        feature = "fpga_subsystem"
    ),
    ignore
)]
#[test]
fn test_cm_sha_dma_stream_larger_than_1mib() {
    const LEN: usize = 3 * 1024 * 1024 + 0x204;
    let sram: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();
    let mut model = run_rt_test(RuntimeTestArgs {
        test_sram: Some(&sram),
        subsystem_mode: true,
        ..Default::default()
    });
    let base = (u64::from(TEST_SRAM_BASE.hi) << 32) | u64::from(TEST_SRAM_BASE.lo);
    let first = 0x10_0104u32;
    let second = 0x14_0000u32;
    let last = LEN as u32 - first - second;

    for algorithm in ALGORITHMS {
        stream_init(&mut model, algorithm, base, first).unwrap();
        stream_update(&mut model, base + u64::from(first), second).unwrap();
        let resp = stream_final(&mut model, base + u64::from(first + second), last).unwrap();
        assert_final_digest(&resp, algorithm, &sram);
    }
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_stream_requires_init() {
    let mut model = subsystem_model();
    let axi_addr = model.staging_physical_address().unwrap();
    let err = stream_update(&mut model, axi_addr, 64).unwrap_err();
    assert_error(&mut model, CaliptraError::RUNTIME_CM_SHA_DMA_NO_STREAM, err);
    let err = stream_final(&mut model, axi_addr, 64).unwrap_err();
    assert_error(&mut model, CaliptraError::RUNTIME_CM_SHA_DMA_NO_STREAM, err);

    // FINAL ends the stream.
    stream_init(&mut model, CmHashAlgorithm::Sha384, axi_addr, 64).unwrap();
    stream_final(&mut model, 0, 0).unwrap();
    let err = stream_final(&mut model, 0, 0).unwrap_err();
    assert_error(&mut model, CaliptraError::RUNTIME_CM_SHA_DMA_NO_STREAM, err);
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_stream_init_restarts() {
    let mut model = subsystem_model();
    let ((a_addr, a), (b_addr, b)) = staged_regions(&mut model);

    stream_init(&mut model, CmHashAlgorithm::Sha512, a_addr, a.len() as u32).unwrap();
    // A second INIT drops the unfinished stream and starts a new one.
    stream_init(&mut model, CmHashAlgorithm::Sha384, b_addr, b.len() as u32).unwrap();
    let resp = stream_final(&mut model, 0, 0).unwrap();
    assert_final_digest(&resp, CmHashAlgorithm::Sha384, &b);
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_stream_empty() {
    let mut model = subsystem_model();
    let ((a_addr, a), _) = staged_regions(&mut model);

    for algorithm in ALGORITHMS {
        // Empty ranges are accepted until FINAL would end an empty stream,
        // which is rejected and leaves the stream open.
        stream_init(&mut model, algorithm, a_addr, 0).unwrap();
        assert_header_only(&stream_update(&mut model, 0, 0).unwrap());
        let err = stream_final(&mut model, 0, 0).unwrap_err();
        assert_error(
            &mut model,
            CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS,
            err,
        );
        let resp = stream_final(&mut model, a_addr, a.len() as u32).unwrap();
        assert_final_digest(&resp, algorithm, &a);
    }

    // The stream ended and released the accelerator.
    let err = stream_final(&mut model, a_addr, a.len() as u32).unwrap_err();
    assert_error(&mut model, CaliptraError::RUNTIME_CM_SHA_DMA_NO_STREAM, err);
    assert_digest(&mut model, CmHashAlgorithm::Sha384, a_addr, &a);
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_stream_holds_accelerator() {
    let mut model = subsystem_model();
    let ((a_addr, a), (b_addr, b)) = staged_regions(&mut model);
    let all = [&a[..], &b[..]].concat();

    stream_init(&mut model, CmHashAlgorithm::Sha384, a_addr, a.len() as u32).unwrap();
    // The open stream holds the accelerator, so a one-shot request fails...
    assert_rejected(
        &mut model,
        request(CmHashAlgorithm::Sha384, b_addr, b.len() as u32),
        CaliptraError::DRIVER_DMA_SHA_ACCELERATOR_NOT_LOCKED,
    );
    // ...without disturbing the stream.
    let resp = stream_final(&mut model, b_addr, b.len() as u32).unwrap();
    assert_final_digest(&resp, CmHashAlgorithm::Sha384, &all);
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_stream_rejected_range_keeps_stream() {
    let mut model = subsystem_model();
    let ((a_addr, a), (b_addr, b)) = staged_regions(&mut model);
    let all = [&a[..], &b[..]].concat();
    let base = caliptra_base(&mut model);

    stream_init(&mut model, CmHashAlgorithm::Sha512, a_addr, a.len() as u32).unwrap();
    for (axi_addr, length, expected) in [
        (
            b_addr + 2,
            64,
            CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS,
        ),
        (b_addr, 65, CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS),
        (
            base + SHA_ACC_OFFSET,
            64,
            CaliptraError::RUNTIME_CM_SHA_DMA_RANGE_NOT_ALLOWED,
        ),
        // The stream total would overflow 32 bits.
        (
            0,
            0xffff_fffc,
            CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS,
        ),
    ] {
        let err = stream_update(&mut model, axi_addr, length).unwrap_err();
        assert_error(&mut model, expected, err);
        let err = stream_final(&mut model, axi_addr, length).unwrap_err();
        assert_error(&mut model, expected, err);
    }
    let resp = stream_final(&mut model, b_addr, b.len() as u32).unwrap();
    assert_final_digest(&resp, CmHashAlgorithm::Sha512, &all);
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_stream_ended_by_firmware_update() {
    let mut model = subsystem_model();
    let ((a_addr, a), _) = staged_regions(&mut model);

    stream_init(&mut model, CmHashAlgorithm::Sha384, a_addr, a.len() as u32).unwrap();
    // A firmware update resets into the ROM, even with a bad image.
    let err = model
        .mailbox_execute(u32::from(CommandId::FIRMWARE_LOAD), &[0u8; 128])
        .unwrap_err();
    assert_eq!(
        err,
        ModelError::MailboxCmdFailed(
            CaliptraError::ROM_UPDATE_RESET_FLOW_IMAGE_NOT_IN_MCU_SRAM.into()
        )
    );
    model.step_until_ready_for_runtime();

    // The stream ended and released the accelerator.
    let err = stream_final(&mut model, 0, 0).unwrap_err();
    assert_error(&mut model, CaliptraError::RUNTIME_CM_SHA_DMA_NO_STREAM, err);
    assert_digest(&mut model, CmHashAlgorithm::Sha384, a_addr, &a);
}

/// Send a request without a payload (SELF_TEST_START, SHUTDOWN, ...).
fn send_header_only(model: &mut DefaultHwModel, cmd: CommandId) -> Result<Vec<u8>, ModelError> {
    let cmd = u32::from(cmd);
    let req = MailboxReqHeader {
        chksum: calc_checksum(cmd, &[]),
    };
    model
        .mailbox_execute(cmd, req.as_bytes())
        .map(|resp| resp.unwrap_or_default())
}

/// Wait until a self-test has run, and check that it passed.
fn wait_for_self_test(model: &mut DefaultHwModel) {
    model.step_until_or_timeout("self-test completion", 20_000_000, |m| {
        (m.cpu_halted() && m.output().peek().contains("[kat] --"))
            || m.soc_ifc().cptra_fw_error_fatal().read() != 0
    });
    assert_eq!(model.soc_ifc().cptra_fw_error_fatal().read(), 0);
    model.output().take(usize::MAX);
}

// While a stream is open, Caliptra's DMA holds the SHA accelerator lock,
// which the uC can neither take nor release. Anything else that needs the
// accelerator must end the stream first.

#[cfg_attr(
    any(
        feature = "verilator",
        feature = "fpga_realtime",
        feature = "fpga_subsystem"
    ),
    ignore
)]
#[test]
fn test_cm_sha_dma_stream_ended_by_self_test() {
    let mut model = subsystem_model();
    let ((a_addr, a), _) = staged_regions(&mut model);
    model.output().take(usize::MAX);

    stream_init(&mut model, CmHashAlgorithm::Sha384, a_addr, a.len() as u32).unwrap();
    // The SHA accelerator KAT would fail if the stream still held the lock.
    send_header_only(&mut model, CommandId::SELF_TEST_START).unwrap();
    wait_for_self_test(&mut model);
    send_header_only(&mut model, CommandId::SELF_TEST_GET_RESULTS).unwrap();

    let err = stream_final(&mut model, 0, 0).unwrap_err();
    assert_error(&mut model, CaliptraError::RUNTIME_CM_SHA_DMA_NO_STREAM, err);
    assert_digest(&mut model, CmHashAlgorithm::Sha384, a_addr, &a);
}

#[cfg_attr(
    any(
        feature = "verilator",
        feature = "fpga_realtime",
        feature = "fpga_subsystem"
    ),
    ignore
)]
#[test]
fn test_cm_sha_dma_stream_defers_autonomous_self_test() {
    // An autonomous self-test is due after every command.
    let mut model = run_rt_test(RuntimeTestArgs {
        subsystem_mode: true,
        rom_callback: Some(Box::new(|m| m.set_generic_input_wires(&[0, 1 | (1 << 1)]))),
        ..Default::default()
    });
    model.step_until(|m| m.soc_mbox().status().read().mbox_fsm_ps().mbox_idle());
    let ((a_addr, a), (b_addr, b)) = staged_regions(&mut model);
    wait_for_self_test(&mut model);

    for algorithm in ALGORITHMS {
        stream_init(&mut model, algorithm, a_addr, a.len() as u32).unwrap();
        for _ in 0..10_000 {
            model.step();
        }
        assert!(!model.output().peek().contains("[kat] ++"));
        assert_eq!(model.soc_ifc().cptra_fw_error_fatal().read(), 0);

        let resp = stream_final(&mut model, b_addr, b.len() as u32).unwrap();
        assert_final_digest(&resp, algorithm, &[&a[..], &b[..]].concat());
        wait_for_self_test(&mut model);
    }
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_stream_ended_by_shutdown() {
    let mut model = subsystem_model();
    let ((a_addr, a), _) = staged_regions(&mut model);

    stream_init(&mut model, CmHashAlgorithm::Sha384, a_addr, a.len() as u32).unwrap();
    // SHUTDOWN waits for the SHA accelerator lock.
    send_header_only(&mut model, CommandId::SHUTDOWN).unwrap();
    assert_eq!(model.soc_ifc().cptra_fw_error_fatal().read(), 0);
    let err = stream_final(&mut model, 0, 0).unwrap_err();
    assert_eq!(
        err,
        ModelError::MailboxCmdFailed(CaliptraError::RUNTIME_SHUTDOWN.into())
    );
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_stream_ended_by_firmware_verify() {
    let (mut model, image_bundle) = start_rt_test_pqc_model(
        RuntimeTestArgs {
            subsystem_mode: true,
            ..Default::default()
        },
        FwVerificationPqcKeyType::default(),
    );
    model.step_until(|m| m.soc_ifc().cptra_flow_status().read().ready_for_runtime());
    let ((a_addr, a), _) = staged_regions(&mut model);

    stream_init(&mut model, CmHashAlgorithm::Sha384, a_addr, a.len() as u32).unwrap();
    // The image verifier hashes the image with the SHA accelerator.
    let resp = model
        .mailbox_execute(
            u32::from(CommandId::FIRMWARE_VERIFY),
            &image_bundle.to_bytes().unwrap(),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        FirmwareVerifyResp::read_from_bytes(resp.as_slice())
            .unwrap()
            .verify_result,
        FirmwareVerifyResult::Success as u32
    );

    // FIRMWARE_VERIFY overwrote the staging area.
    let ((a_addr, a), _) = staged_regions(&mut model);
    let err = stream_final(&mut model, 0, 0).unwrap_err();
    assert_error(&mut model, CaliptraError::RUNTIME_CM_SHA_DMA_NO_STREAM, err);
    assert_digest(&mut model, CmHashAlgorithm::Sha384, a_addr, &a);
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_stream_rejects_bad_init() {
    let mut model = subsystem_model();
    let axi_addr = model.staging_physical_address().unwrap();
    for (flags, hash_algorithm) in [(1, 1), (0, 0), (0, 3)] {
        let err = stream_exec(
            &mut model,
            MailboxReq::CmShaDmaInit(CmShaDmaInitReq {
                flags,
                hash_algorithm,
                axi_addr_lo: axi_addr as u32,
                axi_addr_hi: (axi_addr >> 32) as u32,
                length: 64,
                ..Default::default()
            }),
        )
        .unwrap_err();
        assert_error(
            &mut model,
            CaliptraError::RUNTIME_MAILBOX_INVALID_PARAMS,
            err,
        );
    }
    let err = stream_update(&mut model, axi_addr, 64).unwrap_err();
    assert_error(&mut model, CaliptraError::RUNTIME_CM_SHA_DMA_NO_STREAM, err);
}

#[cfg_attr(any(feature = "verilator", feature = "fpga_realtime"), ignore)]
#[test]
fn test_cm_sha_dma_stream_rejects_pl1() {
    let mut image_options = ImageOptions::default();
    image_options.vendor_config.pl0_pauser = None;
    let mut model = run_rt_test(RuntimeTestArgs {
        test_image_options: Some(image_options),
        subsystem_mode: true,
        ..Default::default()
    });
    let axi_addr = model.staging_physical_address().unwrap();
    let err = stream_init(&mut model, CmHashAlgorithm::Sha384, axi_addr, 64).unwrap_err();
    assert_error(
        &mut model,
        CaliptraError::RUNTIME_INCORRECT_PAUSER_PRIVILEGE_LEVEL,
        err,
    );
}

#[cfg_attr(feature = "fpga_subsystem", ignore)]
#[test]
fn test_cm_sha_dma_stream_rejects_passive_mode() {
    let mut model = run_rt_test(RuntimeTestArgs {
        subsystem_mode: false,
        ..Default::default()
    });
    let err = stream_init(&mut model, CmHashAlgorithm::Sha384, 0x1000, 64).unwrap_err();
    assert_error(
        &mut model,
        CaliptraError::RUNTIME_CM_SHA_DMA_NOT_SUBSYSTEM_MODE,
        err,
    );
}
