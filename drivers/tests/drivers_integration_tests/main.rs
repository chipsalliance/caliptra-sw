// Licensed under the Apache-2.0 license

use caliptra_api::SocManager;
use std::error::Error;
use std::iter;

use caliptra_builder::{firmware, FwId};
use caliptra_drivers::{Array4x12, Array4xN, Ecc384PubKey};
use caliptra_drivers_test_bin::{
    DoeTestResults, OCP_LOCK_WARM_RESET_MAGIC_BOOT_STATUS, PLAINTEXT_MEK,
};
use caliptra_hw_model::{
    BootParams, CodeRange, DefaultHwModel, DeviceLifecycle, Fuses, HwModel, ImageInfo, InitParams,
    ItrngEntropyConfig0WriteVal, ItrngEntropyConfig1WriteVal, ItrngEntropyConfig2WriteVal,
    ModelError, SecurityState, StackInfo, StackRange, TrngMode,
};
use caliptra_hw_model_types::EtrngResponse;
use caliptra_registers::mbox::enums::MboxStatusE;
use caliptra_registers::soc_ifc::meta::{
    CptraItrngEntropyConfig0, CptraItrngEntropyConfig1, CptraItrngEntropyConfig2,
};
use caliptra_test::{
    crypto::derive_ecdsa_keypair,
    derive::{DoeInput, DoeOutput},
};
use caliptra_ureg::ResettableReg;
use openssl::{hash::MessageDigest, pkey::PKey};
use zerocopy::{FromBytes, IntoBytes};

const STACK_START: u32 = 0x50014F74;
const STACK_END: u32 = STACK_START - (64 * 1024);

fn default_init_params() -> InitParams<'static> {
    InitParams {
        // The test harness doesn't clear memory on startup.
        random_sram_puf: false,
        ..Default::default()
    }
}

fn start_driver_test(test_rom: &'static FwId) -> Result<DefaultHwModel, Box<dyn Error>> {
    let rom = caliptra_builder::build_firmware_rom(test_rom)?;
    let image_info = vec![ImageInfo::new(
        StackRange::new(STACK_START, STACK_END),
        // The whole binary is using the same stack.
        CodeRange::new(0, u32::MAX),
    )];
    caliptra_hw_model::new(
        InitParams {
            rom: &rom,
            subsystem_mode: true,
            stack_info: Some(StackInfo::new(image_info)),
            ..default_init_params()
        },
        BootParams::default(),
    )
}

fn run_driver_test(test_rom: &'static FwId) {
    let mut model = start_driver_test(test_rom).unwrap();
    // Wrap in a line-writer so output from different test threads doesn't multiplex within a line.
    model.step_until_exit_success().unwrap();
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DoeTestVectors {
    // The keys output by the DOE block (mostly for reference)
    doe_output: DoeOutput,

    // The expected results of the HMAC operations performed by the test.
    expected_test_results: DoeTestResults,
}
impl DoeTestVectors {
    /// A standalone implementation of the cryptographic operations necessary to
    /// generate the expected DOE test's HMAC results from fuse values and
    /// silicon secrets, using only openssl. This independent implementation is
    /// used to validate that the test-vector constants are correct.
    fn generate(input: &DoeInput) -> Self {
        use openssl::sign::Signer;

        fn swap_word_bytes(words: &[u32]) -> Vec<u32> {
            words.iter().map(|word| word.swap_bytes()).collect()
        }
        fn hmac384(key: &[u8], data: &[u8]) -> [u8; 48] {
            let pkey = PKey::hmac(key).unwrap();
            let mut signer = Signer::new(MessageDigest::sha384(), &pkey).unwrap();
            signer.update(data).unwrap();
            let mut result = [0u8; 48];
            signer.sign(&mut result).unwrap();
            result
        }
        fn ecdsa_keygen(seed: &[u8]) -> Ecc384PubKey {
            let (_, pub_x, pub_y) = derive_ecdsa_keypair(seed);
            Ecc384PubKey {
                x: Array4x12::from(pub_x),
                y: Array4x12::from(pub_y),
            }
        }

        let mut result = DoeTestVectors {
            doe_output: DoeOutput::generate(input),
            expected_test_results: Default::default(),
        };

        result.expected_test_results.hmac_uds_as_key_out_pub = ecdsa_keygen(&hmac384(
            swap_word_bytes(&result.doe_output.uds[..12]).as_bytes(),
            "Hello world!".as_bytes(),
        ));

        result.expected_test_results.hmac_uds_as_data_out_pub = ecdsa_keygen(&hmac384(
            swap_word_bytes(&caliptra_drivers_test_bin::DOE_TEST_HMAC_KEY).as_bytes(),
            swap_word_bytes(&result.doe_output.uds[..]).as_bytes(),
        ));

        result
            .expected_test_results
            .hmac_field_entropy_as_data_out_pub = ecdsa_keygen(&hmac384(
            swap_word_bytes(&caliptra_drivers_test_bin::DOE_TEST_HMAC_KEY).as_bytes(),
            swap_word_bytes(&result.doe_output.field_entropy[0..8]).as_bytes(),
        ));
        result
    }
}

const DOE_TEST_VECTORS_DEBUG_MODE: DoeTestVectors = DoeTestVectors {
    doe_output: DoeOutput {
        // The decrypted UDS as stored in the key vault
        uds: [
            0x34aa667c, 0x0a52c71f, 0x977a1de2, 0x701ef611, 0x0de19e21, 0x24b49b9d, 0xdf205ff6,
            0xa9c04303, 0x0de19e21, 0x24b49b9d, 0xdf205ff6, 0xa9c04303, 0xde19e21, 0x24b49b9d,
            0xdf205ff6, 0xa9c04303,
        ],

        // The decrypted field entropy as stored in the key vault (with padding)
        field_entropy: [
            0x34aa667c,
            0x0a52c71f,
            0x977a1de2,
            0x701ef611,
            0x0de19e21,
            0x24b49b9d,
            0xdf205ff6,
            0xa9c04303,
            0xaaaa_aaaa,
            0xaaaa_aaaa,
            0xaaaa_aaaa,
            0xaaaa_aaaa,
        ],
        hek_seed: [
            2860620551, 2304452848, 871097381, 3924343081, 1815452837, 1480756109, 2219727310,
            3486118852,
        ],
    },

    // The expected results of the HMAC operations performed by the test.
    expected_test_results: DoeTestResults {
        hmac_uds_as_key_out_pub: Ecc384PubKey {
            x: Array4xN([
                1687789458, 142258272, 2190842666, 3455247989, 3888056521, 676567898, 1336470794,
                2772318121, 1868025422, 1214582545, 729740624, 3009942988,
            ]),
            y: Array4xN([
                1187075527, 1937696016, 725517213, 1501324878, 2274800079, 3298049249, 2385708560,
                2858668788, 4158119455, 4066756829, 2930473191, 2541516328,
            ]),
        },
        hmac_uds_as_data_out_pub: Ecc384PubKey {
            x: Array4xN([
                1438431832, 91501610, 3152050518, 3849598638, 2197378185, 417619109, 77559675,
                2990865579, 2668993830, 904442065, 1785111458, 1475988172,
            ]),
            y: Array4xN([
                2923137036, 2125179915, 3914711845, 1282782339, 2731413282, 1946917941, 968766149,
                1347975894, 3058578942, 1092934175, 3697179863, 384277117,
            ]),
        },
        hmac_field_entropy_as_data_out_pub: Ecc384PubKey {
            x: Array4xN([
                16127504, 1807623126, 1448292055, 4052217305, 961911699, 747606231, 2311165349,
                1941850149, 1401263727, 2590911470, 4055801696, 960530379,
            ]),
            y: Array4xN([
                1246980440, 861204768, 2361057385, 1637522451, 1778431949, 1653325401, 3260666418,
                2934023501, 2085910263, 534236754, 4209071048, 1469026788,
            ]),
        },
    },
};

#[test]
fn test_generate_doe_vectors_when_debug_not_locked() {
    // When microcontroller debugging is possible, all the secrets are set by the hardware to
    // 0xffff_ffff words.
    let vectors = DoeTestVectors::generate(&DoeInput {
        doe_obf_key: [0xffff_ffff_u32; 8],

        doe_iv: caliptra_drivers_test_bin::DOE_TEST_IV,

        uds_seed: [0xffff_ffff_u32; 16],
        field_entropy_seed: [0xffff_ffff_u32; 8],

        // In debug mode, this defaults to 0xaaaa_aaaa
        keyvault_initial_word_value: 0xaaaa_aaaa,
        hek_seed: [0u32; 8],
    });
    assert_eq!(vectors, DOE_TEST_VECTORS_DEBUG_MODE);
}

#[test]
fn test_doe_when_debug_not_locked() {
    let rom = caliptra_builder::build_firmware_rom(&firmware::driver_tests::DOE).unwrap();
    let mut model = caliptra_hw_model::new(
        InitParams {
            rom: &rom,
            security_state: *SecurityState::from(0)
                .set_debug_locked(false)
                .set_device_lifecycle(DeviceLifecycle::Unprovisioned),
            ..default_init_params()
        },
        BootParams::default(),
    )
    .unwrap();

    let txn = model.wait_for_mailbox_receive().unwrap();
    let test_results = DoeTestResults::read_from_bytes(txn.req.data.as_slice()).unwrap();
    assert_eq!(
        test_results,
        DOE_TEST_VECTORS_DEBUG_MODE.expected_test_results
    )
}

const DOE_TEST_VECTORS: DoeTestVectors = DoeTestVectors {
    doe_output: DoeOutput {
        uds: [
            0x0b21f10f, 0x6963005e, 0x4884d93f, 0x1f91037a, 0x2d37ffe0, 0x3727b5e8, 0xb78b9608,
            0x7e0e58d2, 0x420ce5ae, 0x4b1f04f8, 0x33b7af81, 0x72156bd8, 0xf55d652c, 0xfbdb1831,
            0x58517e56, 0xfe1eab2f,
        ],
        field_entropy: [
            0x3d75d35e, 0xbc44a31e, 0xad27aee5, 0x75cdd170, 0xe51dcaf4, 0x09c096ae, 0xa70ff448,
            0x64834722, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
        ],
        hek_seed: [
            3923443814, 3838548747, 818996002, 3631880110, 795805636, 902969462, 2272616137,
            4267400515,
        ],
    },
    expected_test_results: DoeTestResults {
        hmac_uds_as_key_out_pub: Ecc384PubKey {
            x: Array4xN([
                1178783211, 2409029871, 3242977838, 333888818, 19263069, 1643510496, 1837442823,
                239210134, 2976376890, 240016293, 1829920246, 604673977,
            ]),
            y: Array4xN([
                3252295486, 3312576043, 2990063596, 1387770200, 3920640176, 2062006057, 1799980987,
                899709785, 2852029226, 637830070, 1807068751, 2015236177,
            ]),
        },
        hmac_uds_as_data_out_pub: Ecc384PubKey {
            x: Array4xN([
                3519766303, 3354676807, 3747479553, 2304531574, 2894772719, 2957721906, 1044720752,
                4106894639, 3908320550, 2380496761, 3258940448, 848924534,
            ]),
            y: Array4xN([
                22369564, 4258207111, 2470951412, 780425899, 3219800193, 2514363082, 1688427174,
                2372591398, 2334049956, 4294170300, 3076839425, 1889260056,
            ]),
        },
        hmac_field_entropy_as_data_out_pub: Ecc384PubKey {
            x: Array4xN([
                735969067, 3049012269, 857888742, 684684485, 4194103772, 1793570427, 1430366021,
                731826037, 58870749, 3416840020, 1596867363, 2600165352,
            ]),
            y: Array4xN([
                3945293618, 150193248, 768912283, 1992928474, 552325555, 2348526265, 299333051,
                253904886, 3695053587, 1856777670, 4185130766, 2902538852,
            ]),
        },
    },
};

#[test]
fn test_generate_doe_vectors_when_debug_locked() {
    let vectors = DoeTestVectors::generate(&DoeInput {
        doe_obf_key: caliptra_hw_model_types::DEFAULT_CPTRA_OBF_KEY,

        doe_iv: caliptra_drivers_test_bin::DOE_TEST_IV,

        uds_seed: caliptra_hw_model_types::DEFAULT_UDS_SEED,
        field_entropy_seed: caliptra_hw_model_types::DEFAULT_FIELD_ENTROPY,

        // in debug-locked mode, this defaults to 0
        keyvault_initial_word_value: 0x0000_0000,
        hek_seed: [0u32; 8],
    });
    assert_eq!(vectors, DOE_TEST_VECTORS);
}

#[test]
fn test_doe_when_debug_locked() {
    let rom = caliptra_builder::build_firmware_rom(&firmware::driver_tests::DOE).unwrap();
    let mut model = caliptra_hw_model::new(
        InitParams {
            rom: &rom,
            security_state: *SecurityState::from(0)
                .set_debug_locked(true)
                .set_device_lifecycle(DeviceLifecycle::Production),
            ..default_init_params()
        },
        BootParams::default(),
    )
    .unwrap();

    let txn = model.wait_for_mailbox_receive().unwrap();
    let test_results = DoeTestResults::read_from_bytes(txn.req.data.as_slice()).unwrap();
    assert_eq!(test_results, DOE_TEST_VECTORS.expected_test_results);
    txn.respond_success();
    model.step_until_exit_success().unwrap();
}

#[test]
fn test_aes() {
    run_driver_test(&firmware::driver_tests::AES);
}

#[test]
fn test_ecc384() {
    run_driver_test(&firmware::driver_tests::ECC384);
}

#[test]
fn test_ecc384_sign_validation_failure() {
    let mut model =
        start_driver_test(&firmware::driver_tests::ECC384_SIGN_VALIDATION_FAILURE).unwrap();

    model.step_until_exit_failure().unwrap();
    assert!(model
        .output()
        .take(16384)
        .contains("CFI Panic code=0x01040055"));
}

#[test]
fn test_ml_dsa87() {
    run_driver_test(&firmware::driver_tests::ML_DSA87);
}

// These are split because they don't all fit within the test ROM image
#[test]
fn test_ml_dsa87_external_mu() {
    run_driver_test(&firmware::driver_tests::ML_DSA87_EXTERNAL_MU);
}

#[test]
fn test_ml_kem() {
    run_driver_test(&firmware::driver_tests::ML_KEM);
}

#[test]
fn test_error_reporter() {
    run_driver_test(&firmware::driver_tests::ERROR_REPORTER);
}

#[test]
fn test_hmac() {
    run_driver_test(&firmware::driver_tests::HMAC);
}

#[test]
fn test_keyvault() {
    run_driver_test(
        if cfg!(any(feature = "fpga_realtime", feature = "fpga_subsystem")) {
            &firmware::driver_tests::KEYVAULT_FPGA
        } else {
            &firmware::driver_tests::KEYVAULT
        },
    );
}

#[test]
fn test_mailbox_soc_to_uc() {
    let mut model = start_driver_test(&firmware::driver_tests::MAILBOX_DRIVER_RESPONDER).unwrap();

    // Test MailboxRecvTxn::recv_request()
    {
        let resp = model
            .mailbox_execute(
                0x5000_0000,
                &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
            )
            .unwrap();

        // With recv_request(), the mailbox transaction is completed as
        // successful before the firmware as a chance to look at the buffer (!?),
        // so give the firmware a chance to print it out.
        model
            .step_until_output_and_take(
                "cmd: 0x50000000\n\
                 dlen: 8\n\
                 buf: [67452301, efcdab89, 00000000, 00000000]\n",
            )
            .unwrap();
        assert_eq!(resp, None);

        // Try again, but with a non-multiple-of-4 size
        let resp = model
            .mailbox_execute(0x5000_0000, &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd])
            .unwrap();
        model
            .step_until_output_and_take(
                "cmd: 0x50000000\n\
                 dlen: 7\n\
                 buf: [67452301, 00cdab89, 00000000, 00000000]\n",
            )
            .unwrap();
        assert_eq!(resp, None);

        // Try again, but with no data in the FIFO
        let resp = model.mailbox_execute(0x5000_0000, &[]).unwrap();
        model
            .step_until_output_and_take(
                "cmd: 0x50000000\n\
                 dlen: 0\n\
                 buf: [00000000, 00000000, 00000000, 00000000]\n",
            )
            .unwrap();
        assert_eq!(resp, None);

        // Try again, but with a non-multiple-of-4 dest buffer (0x5000_0001)
        let resp = model
            .mailbox_execute(0x5000_0001, &[0x01, 0x23, 0x45, 0x67, 0x89])
            .unwrap();
        model
            .step_until_output_and_take(
                "cmd: 0x50000001\n\
                 dlen: 5\n\
                 buf: [01, 23, 45, 67, 89]\n",
            )
            .unwrap();
        assert_eq!(resp, None);

        // Try again, but with one more byte than will fit in the dest buffer
        let resp = model
            .mailbox_execute(0x5000_0001, &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab])
            .unwrap();
        model
            .step_until_output_and_take(
                "cmd: 0x50000001\n\
                 dlen: 6\n\
                 buf: [01, 23, 45, 67, 89]\n",
            )
            .unwrap();
        assert_eq!(resp, None);

        // Try again, but with 4 more bytes than will fit in the dest buffer
        let resp = model
            .mailbox_execute(
                0x5000_0001,
                &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x11],
            )
            .unwrap();

        model
            .step_until_output_and_take(
                "cmd: 0x50000001\n\
                 dlen: 9\n\
                 buf: [01, 23, 45, 67, 89]\n",
            )
            .unwrap();
        assert_eq!(resp, None);
    }

    // Test MailboxRecvTxn::copy_request
    {
        let resp = model
            .mailbox_execute(
                0x6000_0000,
                &[
                    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44,
                    0x55, 0x66, 0x77,
                ],
            )
            .unwrap();
        model
            .step_until_output_and_take(
                "cmd: 0x60000000\n\
                 dlen: 16\n\
                 buf: [67452301, efcdab89]\n\
                 buf: [33221100, 77665544]\n",
            )
            .unwrap();
        assert_eq!(resp, None);

        // Try again, but with a non-multiple-of-4 size
        let resp = model
            .mailbox_execute(
                0x6000_0000,
                &[
                    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44,
                ],
            )
            .unwrap();
        model
            .step_until_output_and_take(
                "cmd: 0x60000000\n\
                 dlen: 13\n\
                 buf: [67452301, efcdab89]\n\
                 buf: [33221100, 00000044]\n",
            )
            .unwrap();
        assert_eq!(resp, None);

        // Try again, but where the buffer is larger than the last chunk
        let resp = model
            .mailbox_execute(
                0x6000_0000,
                &[
                    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x00, 0x11, 0x22, 0x33,
                ],
            )
            .unwrap();
        model
            .step_until_output_and_take(
                "cmd: 0x60000000\n\
                 dlen: 12\n\
                 buf: [67452301, efcdab89]\n\
                 buf: [33221100, 00000000]\n",
            )
            .unwrap();
        assert_eq!(resp, None);

        // Try again, but with no data in the FIFO
        let resp = model.mailbox_execute(0x6000_0000, &[]).unwrap();

        model
            .step_until_output_and_take(
                "cmd: 0x60000000\n\
                 dlen: 0\n",
            )
            .unwrap();
        assert_eq!(resp, None);
    }

    // Test MailboxRecvTxn completed with success without draining the FIFO
    {
        let resp = model
            .mailbox_execute(0x7000_0000, &[0x88, 0x99, 0xaa, 0xbb])
            .unwrap();

        model
            .step_until_output_and_take("cmd: 0x70000000\n")
            .unwrap();
        assert_eq!(resp, None);

        // Make sure the next command doesn't see the FIFO from the previous command
        let resp = model
            .mailbox_execute(0x6000_0000, &[0x07, 0x06, 0x05, 0x04, 0x03])
            .unwrap();

        model
            .step_until_output_and_take(
                "cmd: 0x60000000\n\
                 dlen: 5\n\
                 buf: [04050607, 00000003]\n",
            )
            .unwrap();
        assert_eq!(resp, None);
    }

    // Test MailboxRecvTxn completed with failure without draining the FIFO
    {
        assert_eq!(
            model.mailbox_execute(0x8000_0000, &[0x88, 0x99, 0xaa, 0xbb]),
            Err(ModelError::MailboxCmdFailed(0))
        );

        model
            .step_until_output_and_take("cmd: 0x80000000\n")
            .unwrap();

        // Make sure the next command doesn't see the FIFO from the previous command
        let resp = model
            .mailbox_execute(0x6000_0000, &[0x07, 0x06, 0x05, 0x04, 0x03])
            .unwrap();
        model
            .step_until_output_and_take(
                "cmd: 0x60000000\n\
                 dlen: 5\n\
                 buf: [04050607, 00000003]\n",
            )
            .unwrap();
        assert_eq!(resp, None);
    }

    // Test drop_words
    {
        let resp = model
            .mailbox_execute(
                0x9000_0000,
                &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
            )
            .unwrap();
        model
            .step_until_output_and_take(
                "cmd: 0x90000000\n\
                 dlen: 8\n\
                 buf: [08070605]\n",
            )
            .unwrap();
        assert_eq!(resp, None);
    }

    // Test 4 byte response with no request data
    {
        let resp = model.mailbox_execute(0xA000_0000, &[]).unwrap().unwrap();
        model
            .step_until_output_and_take("cmd: 0xa0000000\n")
            .unwrap();
        assert_eq!(resp, [0x12, 0x34, 0x56, 0x78]);
    }

    // Test 2 byte response with request data
    {
        let resp = model
            .mailbox_execute(0xB000_0000, &[0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0xa])
            .unwrap()
            .unwrap();
        model
            .step_until_output_and_take(
                "cmd: 0xb0000000\n\
                 dlen: 6\n\
                 buf: [0c0d0e0f, 00000a0b]\n",
            )
            .unwrap();
        assert_eq!(resp, [0x98, 0x76]);
    }

    // Test 9 byte reponse
    {
        let resp = model.mailbox_execute(0xC000_0000, &[]).unwrap().unwrap();
        model
            .step_until_output_and_take("cmd: 0xc0000000\n")
            .unwrap();
        assert_eq!(resp, [0x0A, 0x0B, 0x0C, 0x0D, 0x05, 0x04, 0x03, 0x02, 0x01]);
    }

    // Test reponse with 0 bytes (still calls copy_response)
    {
        let resp = model.mailbox_execute(0xD000_0000, &[]).unwrap().unwrap();
        model
            .step_until_output_and_take("cmd: 0xd0000000\n")
            .unwrap();
        assert_eq!(resp, [] as [u8; 0]);
    }
    // Ensure there isn't any unexpected output
    for _i in 0..100000 {
        model.step();
    }
    assert_eq!(model.output().take(usize::MAX), "");
}

#[test]
fn test_mailbox_uc_to_soc() {
    let mut model = start_driver_test(&firmware::driver_tests::MAILBOX_DRIVER_SENDER).unwrap();

    // 0 byte request
    let txn = model.wait_for_mailbox_receive().unwrap();
    assert_eq!(txn.req.cmd, 0xa000_0000);
    assert_eq!(txn.req.data, b"");
    txn.respond_success();

    // 3 byte request
    let txn = model.wait_for_mailbox_receive().unwrap();
    assert_eq!(txn.req.cmd, 0xa000_1000);
    assert_eq!(txn.req.data, b"Hi!");
    // NOTE: The current driver doesn't actually look at the result
    txn.respond_success();

    // 4 byte request
    let txn = model.wait_for_mailbox_receive().unwrap();
    assert_eq!(txn.req.cmd, 0xa000_2000);
    assert_eq!(txn.req.data, b"Hi!!");
    txn.respond_success();

    // 6 byte request
    let txn = model.wait_for_mailbox_receive().unwrap();
    assert_eq!(txn.req.cmd, 0xa000_3000);
    assert_eq!(txn.req.data, b"Hello!");
    txn.respond_success();

    // 8 byte request
    let txn = model.wait_for_mailbox_receive().unwrap();
    assert_eq!(txn.req.cmd, 0xa000_4000);
    assert_eq!(txn.req.data, b"Hello!!!");
    txn.respond_success();

    // write_cmd / write_dlen / execute_request used separately
    let txn = model.wait_for_mailbox_receive().unwrap();
    assert_eq!(txn.req.cmd, 0xb000_0000);
    assert_eq!(txn.req.data, b"");
    txn.respond_success();
}

#[test]
fn test_uc_to_soc_error_state() {
    // This test requires strict control over timing
    #![cfg_attr(any(feature = "fpga_realtime", feature = "fpga_subsystem"), ignore)]

    let mut model =
        start_driver_test(&firmware::driver_tests::MAILBOX_DRIVER_NEGATIVE_TESTS).unwrap();
    let txn = model.wait_for_mailbox_receive().unwrap();

    let cmd = txn.req.cmd;

    // Test the receiver can't change the command register when the FSM is in Exec state.
    assert!(model.soc_mbox().cmd().read() == cmd);
    model.soc_mbox().cmd().write(|_| cmd + 1);
    assert!(model.soc_mbox().cmd().read() == cmd);

    // Check we can't release the lock on the receiver side.
    model.soc_mbox().execute().write(|w| w.execute(false));

    assert!(model.soc_mbox().status().read().mbox_fsm_ps().mbox_error());

    // Try to respond...
    model
        .soc_mbox()
        .status()
        .write(|w| w.status(|_| MboxStatusE::DataReady));

    // But we're still in the error state
    assert!(model.soc_mbox().status().read().mbox_fsm_ps().mbox_error());

    // Wait for the test-case to force unlock the mailbox
    model.step_until(|m| m.soc_mbox().status().read().mbox_fsm_ps().mbox_idle());

    // The force unlock also must clear `execute` (see soc_ifc/rtl/mbox.sv:705@a2192d9)
    assert!(!model.soc_mbox().execute().read().execute());

    let _txn = model.wait_for_mailbox_receive().unwrap();
    model.soc_mbox().execute().write(|w| w.execute(true));

    assert!(model.soc_mbox().status().read().mbox_fsm_ps().mbox_error());

    // Wait for the test-case to force unlock the mailbox
    model.step_until(|m| m.soc_mbox().status().read().mbox_fsm_ps().mbox_idle());
}

#[test]
fn test_mailbox_uc_to_soc_data_ready() {
    let mut model = start_driver_test(&firmware::driver_tests::MAILBOX_DRIVER_DATA_READY).unwrap();

    // Firmware sends request with cmd 0xd000_0000 and data "Hello"
    let txn = model.wait_for_mailbox_receive().unwrap();
    assert_eq!(txn.req.cmd, 0xd000_0000);
    assert_eq!(txn.req.data, b"Hello");
    // Respond with DataReady - firmware should treat this as an error and unlock
    txn.respond_with_data(&[0x12, 0x34, 0x56, 0x78]).unwrap();

    // After error recovery, firmware retries with a second request
    let txn = model.wait_for_mailbox_receive().unwrap();
    assert_eq!(txn.req.cmd, 0xd000_1000);
    assert_eq!(txn.req.data, b"");
    txn.respond_success();
}

#[test]
fn test_pcrbank() {
    run_driver_test(&firmware::driver_tests::PCRBANK);
}

#[test]
fn test_sha1() {
    run_driver_test(&firmware::driver_tests::SHA1);
}

#[test]
fn test_sha256() {
    run_driver_test(&firmware::driver_tests::SHA256);
}

#[test]
fn test_sha384() {
    run_driver_test(&firmware::driver_tests::SHA384);
}

#[test]
fn test_sha512() {
    run_driver_test(&firmware::driver_tests::SHA512);
}

#[test]
fn test_sha2_512_384acc() {
    run_driver_test(&firmware::driver_tests::SHA2_512_384ACC);
}

#[test]
fn test_sha3() {
    run_driver_test(&firmware::driver_tests::SHA3);
}

#[test]
fn test_status_reporter() {
    run_driver_test(&firmware::driver_tests::STATUS_REPORTER);
}

#[test]
#[cfg(not(any(
    feature = "verilator",
    feature = "fpga_realtime",
    feature = "fpga_subsystem"
)))]
fn test_named_firmware_configuration_ignores_legacy_straps() {
    let rom =
        caliptra_builder::build_firmware_rom(&firmware::driver_tests::STATUS_REPORTER).unwrap();
    for subsystem_mode in [false, true] {
        for debug_intent in [false, true] {
            for ocp_lock_en in [false, true] {
                for features in [0u32, 1, 1 << 31, 0x8000_0001] {
                    let mut model = caliptra_hw_model::new_unbooted(InitParams {
                        rom: &rom,
                        subsystem_mode,
                        debug_intent,
                        ocp_lock_en,
                        otp_status_reg_offset: 0x24,
                        otp_dai_idle_bit_offset: 7,
                        otp_direct_access_cmd_reg_offset: 0x88,
                        ..default_init_params()
                    })
                    .unwrap();
                    model
                        .soc_ifc()
                        .ss_strap_generic()
                        .at(0)
                        .write(|_| 0x001e_0010);
                    model.soc_ifc().ss_strap_generic().at(1).write(|_| 0x80);
                    model
                        .boot(BootParams {
                            initial_ss_strap_generic_3: Some(!features & 0x8000_0001),
                            initial_ss_fw_feature_cfg: Some(features.into()),
                            ..Default::default()
                        })
                        .unwrap();
                    model.step_until_exit_success().unwrap();
                }
            }
        }
    }
}

#[test]
fn test_lms_24() {
    run_driver_test(&firmware::driver_tests::TEST_LMS_24);
}

#[test]
fn test_lms_32() {
    run_driver_test(&firmware::driver_tests::TEST_LMS_32);
}

#[test]
fn test_negative_lms() {
    run_driver_test(&firmware::driver_tests::TEST_NEGATIVE_LMS);
}

// Return a series of nibbles that won't fail health tests.
// Used for testing the CSRNG's "success paths".
fn trng_nibbles() -> impl Iterator<Item = u8> + Clone {
    // reversed form of
    // https://github.com/chipsalliance/caliptra-rtl/blob/fa91d66f30223899403f4e65a6f697a6f9100fd1/src/csrng/tb/csrng_tb.sv#L461
    // cycled infinitely to provide enough entropy bits for FIPS startup health checks
    const TRNG_ENTROPY: &str = "749ED7B4E3DE4E72D5CF367FD9D137113493B80AAA65CD17ABEBCE4FB4E8150105CC347E06539656786DA75F56B36F33";

    TRNG_ENTROPY
        .chars()
        .map(|b| b.to_digit(16).expect("bad nibble digit") as u8)
        .cycle()
}

/// Extra good nibbles before a fault planted after the startup windows.
///
/// On RTL, ROM's conditioner KAT enables ENTROPY_SRC in firmware-override
/// mode, which consumes some iTRNG nibbles before production startup. The
/// emulator consumes none. Place faults this far into the first continuous
/// window, so they land there for any KAT consumption up to this margin.
const CONDITIONER_KAT_NIBBLE_MARGIN: usize = 256;

// Helper function to run CSRNG test binaries with specific entropy nibbles.
fn test_csrng_with_nibbles(
    fwid: &FwId<'static>,
    itrng_nibbles: Box<dyn Iterator<Item = u8> + Send>,
) {
    test_csrng_with_boot_params(fwid, itrng_nibbles, BootParams::default());
}

fn test_csrng_with_boot_params(
    fwid: &FwId<'static>,
    itrng_nibbles: Box<dyn Iterator<Item = u8> + Send>,
    boot_params: BootParams<'static>,
) {
    let rom = caliptra_builder::build_firmware_rom(fwid).unwrap();

    let mut model = caliptra_hw_model::new(
        InitParams {
            rom: &rom,
            itrng_nibbles,
            ..default_init_params()
        },
        boot_params,
    )
    .unwrap();

    model.step_until_exit_success().unwrap();
}

/// CPTRA_iTRNG_ENTROPY_CONFIG_2 selecting single-bit mode on `lane`.
fn single_bit_config(lane: u32) -> ItrngEntropyConfig2WriteVal {
    ItrngEntropyConfig2WriteVal::from(CptraItrngEntropyConfig2::RESET_VAL)
        .single_bit_mode(true)
        .rng_bit_sel(lane)
}

/// On the FPGA subsystem, MCU ROM copies CPTRA_iTRNG_ENTROPY_CONFIG_{0,1}
/// from OTP after the host provisions them, so host overrides do not reach
/// Caliptra. CONFIG_2 is not touched by MCU ROM.
const HOST_SETS_ENTROPY_THRESHOLDS: bool = !cfg!(feature = "fpga_subsystem");

fn single_bit_params(lane: u32) -> BootParams<'static> {
    BootParams {
        initial_entropy_config_2: Some(single_bit_config(lane)),
        ..Default::default()
    }
}

#[test]
#[cfg_attr(
    all(
        any(
            feature = "verilator",
            feature = "fpga_realtime",
            feature = "fpga_subsystem"
        ),
        not(feature = "itrng")
    ),
    ignore
)]
fn test_csrng() {
    test_csrng_with_nibbles(&firmware::driver_tests::CSRNG, Box::new(trng_nibbles()));
}

#[test]
#[cfg_attr(
    all(
        any(
            feature = "verilator",
            feature = "fpga_realtime",
            feature = "fpga_subsystem"
        ),
        not(feature = "itrng")
    ),
    ignore
)]
fn test_csrng2() {
    test_csrng_with_nibbles(&firmware::driver_tests::CSRNG2, Box::new(trng_nibbles()));
}

#[test]
#[cfg_attr(
    all(
        any(
            feature = "verilator",
            feature = "fpga_realtime",
            feature = "fpga_subsystem"
        ),
        not(feature = "itrng")
    ),
    ignore
)]
fn test_csrng_repetition_count() {
    // The ROM runs REPCNTS (whole 4-bit symbol) in multi-channel mode and
    // REPCNT (selected lane) in single-bit mode. Both fail once a value
    // repeats THRESHOLD times, counting the first occurrence.
    fn test_repcnt_finite_repeats(
        test_fwid: &FwId<'static>,
        repeat: usize,
        boot_params: BootParams<'static>,
    ) {
        let itrng_nibbles = Box::new({
            // Startup health testing requires two consecutive 1024-sample
            // windows to pass or fail health tests. So let's set up our windows
            // to begin with the repeated bits followed by known good entropy.
            const NUM_TEST_WINDOW_NIBBLES: usize = 1024;
            let num_good_entropy_nibbles = NUM_TEST_WINDOW_NIBBLES.saturating_sub(repeat + 2);

            iter::repeat_n(0b1111, repeat)
                .chain(iter::once(0b0000)) // Break repetition
                .chain(trng_nibbles().take(num_good_entropy_nibbles))
                .chain(iter::once(0b0000)) // Break repetition
                .cycle()
        });
        test_csrng_with_boot_params(test_fwid, itrng_nibbles, boot_params);
    }

    // The following tests assumes the CSRNG driver will use this default threshold value.
    const THRESHOLD: usize = 108;
    const PASS: &FwId = &firmware::driver_tests::CSRNG_PASS_HEALTH_TESTS;
    const FAIL: &FwId = &firmware::driver_tests::CSRNG_FAIL_REPCNT_TESTS;

    for (mode, params) in [
        ("multi-channel", BootParams::default()),
        ("single-bit", single_bit_params(0)),
    ] {
        // Values that repeat up to (but excluding) the threshold times should PASS.
        println!("{mode}: {} repeats", THRESHOLD - 1);
        test_repcnt_finite_repeats(PASS, THRESHOLD - 1, params.clone());
        // Values that repeat at least threshold times should FAIL.
        println!("{mode}: {THRESHOLD} repeats");
        test_repcnt_finite_repeats(FAIL, THRESHOLD, params);
    }

    // One stuck lane: the third bit is stuck at zero. Multi-channel mode treats
    // the four lanes as one symbol source and does not test lanes individually;
    // single-bit mode on the stuck lane fails.
    let stuck_lane = || Box::new([0b1011, 0b1010, 0b1000, 0b0000].into_iter().cycle());
    test_csrng_with_nibbles(PASS, stuck_lane());
    test_csrng_with_boot_params(FAIL, stuck_lane(), single_bit_params(2));

    if HOST_SETS_ENTROPY_THRESHOLDS {
        // Test finite repeats again, but this time, exercise the logic to read and set thresholds from
        // SoC registers.
        const THRESHOLD: usize = 20;
        let soc_repcnt_threshold = Some(
            ItrngEntropyConfig1WriteVal::from(CptraItrngEntropyConfig1::RESET_VAL)
                .repetition_count(THRESHOLD as u32),
        );
        for entropy_config_2 in [None, Some(single_bit_config(0))] {
            let params = BootParams {
                initial_repcnt_thresh_reg: soc_repcnt_threshold,
                initial_entropy_config_2: entropy_config_2,
                ..Default::default()
            };
            test_repcnt_finite_repeats(PASS, THRESHOLD - 1, params.clone());
            test_repcnt_finite_repeats(FAIL, THRESHOLD, params);
        }
    }
}

#[test]
#[cfg_attr(
    all(
        any(
            feature = "verilator",
            feature = "fpga_realtime",
            feature = "fpga_subsystem"
        ),
        not(feature = "itrng")
    ),
    ignore
)]
fn test_csrng_adaptive_proportion() {
    // Single-bit mode: the Adaptive Proportion test (ADAPTP) counts the ones of
    // the selected lane over a 1024-sample window. The default LO and HI
    // thresholds are 9/64 and 55/64 of the window, i.e. 144 and 880. The RTL
    // cutoffs are inclusive: a count at either threshold fails.
    // The test_data/csrng/N_ones_M_zeros files carry N/4 ones on every lane
    // in each 1024-nibble window; lane 0 is selected.
    const PASS: &FwId = &firmware::driver_tests::CSRNG_PASS_HEALTH_TESTS;
    const FAIL: &FwId = &firmware::driver_tests::CSRNG_FAIL_ADAPTP_TESTS;

    fn test_window(
        fwid: &'static FwId,
        window: &'static [u8; 1024],
        thresholds: Option<ItrngEntropyConfig0WriteVal>,
    ) {
        test_csrng_with_boot_params(
            fwid,
            // Cycle the window so the FPGA iTRNG FIFO does not run dry while the
            // startup conditioner KAT briefly enables ENTROPY_SRC in FW-override mode.
            Box::new(window.iter().copied().cycle()),
            BootParams {
                initial_adaptp_thresh_reg: thresholds,
                ..single_bit_params(0)
            },
        );
    }

    test_window(
        PASS,
        include_bytes!("test_data/csrng/580_ones_3516_zeros"),
        None,
    );
    test_window(
        FAIL,
        include_bytes!("test_data/csrng/576_ones_3520_zeros"),
        None,
    );
    test_window(
        PASS,
        include_bytes!("test_data/csrng/3516_ones_580_zeros"),
        None,
    );
    test_window(
        FAIL,
        include_bytes!("test_data/csrng/3520_ones_576_zeros"),
        None,
    );

    if !HOST_SETS_ENTROPY_THRESHOLDS {
        return;
    }
    // SoC-supplied per-lane HI and LO thresholds of 612 and 412.
    let soc = Some(
        ItrngEntropyConfig0WriteVal::from(CptraItrngEntropyConfig0::RESET_VAL)
            .high_threshold(612)
            .low_threshold(412),
    );
    test_window(
        PASS,
        include_bytes!("test_data/csrng/1652_ones_2444_zeros"),
        soc,
    );
    test_window(
        FAIL,
        include_bytes!("test_data/csrng/1648_ones_2448_zeros"),
        soc,
    );
    test_window(
        PASS,
        include_bytes!("test_data/csrng/2444_ones_1652_zeros"),
        soc,
    );
    test_window(
        FAIL,
        include_bytes!("test_data/csrng/2448_ones_1648_zeros"),
        soc,
    );
}

/// One 1023-symbol cycle whose cycled stream is phase-invariant for 1024-symbol
/// ADAPTPS windows.
///
/// On RTL/FPGA the startup conditioner KAT consumes raw iTRNG nibbles before
/// production startup, shifting the starting offset `k` of the first window.
/// With a 1024-symbol period, landing on a filler symbol caused every window
/// to latch that filler and pass. Because `1024 ≡ 1 (mod 1023)`, a 1023-symbol
/// cycle with `matches - 1` copies of `0x5` and no two adjacent fillers
/// (including wrap-around) gives every window starting on `0x5` exactly
/// `matches` occurrences of `0x5`, advances the start index by `+1 (mod 1023)`
/// per window so two consecutive windows can never both start on a filler, and
/// hits two consecutive `0x5` windows within a few windows from any offset.
fn adaptps_cycle(matches: usize) -> Vec<u8> {
    const PERIOD: usize = 1023;
    const FILL: [u8; 14] = [1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    let others = 1024 - matches;
    assert!(
        others * 2 < PERIOD,
        "need >50% target symbols so fillers never sit adjacent"
    );
    let cycle: Vec<u8> = (0..PERIOD)
        .map(|i| {
            if (i + 1) * others / PERIOD != i * others / PERIOD {
                FILL[i % FILL.len()]
            } else {
                0x5
            }
        })
        .collect();
    assert_eq!((cycle[0], cycle[1]), (0x5, 0x5));
    assert_eq!(cycle.iter().filter(|&&s| s == 0x5).count(), matches - 1);
    assert!((0..PERIOD).all(|i| cycle[i] == 0x5 || cycle[(i + 1) % PERIOD] == 0x5));
    cycle
}

#[test]
#[cfg_attr(
    all(
        any(
            feature = "verilator",
            feature = "fpga_realtime",
            feature = "fpga_subsystem"
        ),
        not(feature = "itrng")
    ),
    ignore
)]
fn test_csrng_adaptive_proportion_symbol() {
    // Multi-channel mode: the Adaptive Proportion Symbol test (ADAPTPS) counts
    // how often the first 4-bit symbol of each window occurs, and fails when
    // the count reaches the threshold (55/64 of the window by default, i.e. 880).
    const PASS: &FwId = &firmware::driver_tests::CSRNG_PASS_HEALTH_TESTS;
    const FAIL: &FwId = &firmware::driver_tests::CSRNG_FAIL_ADAPTP_TESTS;
    let windows = |matches| Box::new(adaptps_cycle(matches).into_iter().cycle());

    test_csrng_with_nibbles(PASS, windows(879));
    test_csrng_with_nibbles(FAIL, windows(880));

    if !HOST_SETS_ENTROPY_THRESHOLDS {
        return;
    }
    // SoC override. CONFIG_0.low_threshold is unused in multi-channel mode.
    let params = BootParams {
        initial_adaptp_thresh_reg: Some(
            ItrngEntropyConfig0WriteVal::from(CptraItrngEntropyConfig0::RESET_VAL)
                .high_threshold(600)
                .low_threshold(1000),
        ),
        ..Default::default()
    };
    test_csrng_with_boot_params(PASS, windows(599), params.clone());
    test_csrng_with_boot_params(FAIL, windows(600), params);
}

/// Test that a repeating 4-bit symbol stream is rejected at boot by the
/// Repetition Count Symbol (REPCNTS) test, which the ROM runs in
/// multi-channel mode.
#[test]
#[cfg_attr(
    all(
        any(
            feature = "verilator",
            feature = "fpga_realtime",
            feature = "fpga_subsystem"
        ),
        not(feature = "itrng")
    ),
    ignore
)]
fn test_csrng_repcnts() {
    const FAIL: &FwId = &firmware::driver_tests::CSRNG_FAIL_REPCNTS_TESTS;

    // Constant nibble stream: 0x7, 0x7, 0x7, ...
    test_csrng_with_nibbles(FAIL, Box::new(iter::repeat(0b0111)));
}

/// Test that entropy_src configuration registers are locked in production mode (debug_locked=true).
/// After CSRNG initialization, SW_REGUPD should be cleared to prevent
/// RT firmware from reconfiguring entropy_src.
#[test]
#[cfg_attr(
    all(
        any(
            feature = "verilator",
            feature = "fpga_realtime",
            feature = "fpga_subsystem"
        ),
        not(feature = "itrng")
    ),
    ignore
)]
fn test_csrng_config_locked_in_production() {
    let rom =
        caliptra_builder::build_firmware_rom(&firmware::driver_tests::CSRNG_CONFIG_LOCK_TESTS)
            .unwrap();

    let mut model = caliptra_hw_model::new(
        InitParams {
            rom: &rom,
            itrng_nibbles: Box::new(trng_nibbles()),
            trng_mode: Some(TrngMode::Internal),
            security_state: *SecurityState::from(0)
                .set_debug_locked(true)
                .set_device_lifecycle(DeviceLifecycle::Production),
            ..default_init_params()
        },
        BootParams::default(),
    )
    .unwrap();

    model.step_until_exit_success().unwrap();
}

/// Test that entropy_src health check failures during runtime (after boot passes) are detected.
/// This verifies that the CSRNG properly detects low-entropy scenarios where the entropy source
/// initially appears healthy but degrades during operation.
#[test]
#[cfg_attr(
    all(
        any(
            feature = "verilator",
            feature = "fpga_realtime",
            feature = "fpga_subsystem"
        ),
        not(feature = "itrng")
    ),
    ignore
)]
fn test_csrng_runtime_health_failure() {
    let rom = caliptra_builder::build_firmware_rom(
        &firmware::driver_tests::CSRNG_RUNTIME_HEALTH_FAIL_TESTS,
    )
    .unwrap();

    // Provide enough good entropy for startup health testing (two 4096-bit
    // windows plus the KAT margin), then switch to bad entropy. The bad entropy (stuck at all 1s) will cause
    // the repetition count test to fail during subsequent generate operations.
    //
    // Startup health testing: 2 windows x 1024 nibbles = 2048 nibbles
    // These nibbles are stored and re-used during instantiate.
    // During generate, once stored nibbles are exhausted, bad entropy kicks in.
    const STARTUP_WINDOW_NIBBLES: usize = 4096 / 4; // 1024 nibbles per window
    const STARTUP_NIBBLES: usize = STARTUP_WINDOW_NIBBLES * 2; // Two startup windows

    let itrng_nibbles = Box::new(
        trng_nibbles()
            .take(STARTUP_NIBBLES + CONDITIONER_KAT_NIBBLE_MARGIN)
            .chain(iter::repeat(0b1111)), // Stuck at all 1s - will fail repcnt
    );

    let mut model = caliptra_hw_model::new(
        InitParams {
            rom: &rom,
            itrng_nibbles,
            trng_mode: Some(TrngMode::Internal),
            ..default_init_params()
        },
        BootParams::default(),
    )
    .unwrap();

    model.step_until_exit_success().unwrap();
}

/// Verify that `ALERT_THRESHOLD` and its 16-bit complement are programmed
/// without raising `ES_THRESH_CFG_ALERT`, and that continuous-mode health-test
/// failure reporting follows the configured threshold (default 2 vs. override 3)
/// in both multi-channel and single-bit modes.
#[test]
#[cfg_attr(
    all(
        any(
            feature = "verilator",
            feature = "fpga_realtime",
            feature = "fpga_subsystem"
        ),
        not(feature = "itrng")
    ),
    ignore
)]
fn test_csrng_alert_threshold() {
    const PASS: &FwId = &firmware::driver_tests::CSRNG_ALERT_THRESHOLD_PASS_TESTS;
    const FAIL: &FwId = &firmware::driver_tests::CSRNG_ALERT_THRESHOLD_FAIL_TESTS;

    // Portable readback + clean reseed check (runs on fpga_subsystem too,
    // against whatever CONFIG_1 MCU ROM copies from OTP).
    test_csrng_with_nibbles(PASS, Box::new(trng_nibbles()));

    if !HOST_SETS_ENTROPY_THRESHOLDS {
        return;
    }

    const STARTUP_NIBBLES: usize = 1024 * 2;
    const REPCNT_THRESHOLD: u32 = 20;

    // Two clean startup windows plus the KAT margin, then a single
    // REPCNT/REPCNTS burst in continuous window 3 bounded by 0x0 breakers so adjacent nibbles cannot
    // extend the run in single-bit mode. The repeat counter starts at 1, so
    // `T - 1 + pulses` identical nibbles produce exactly `pulses` failure events.
    let stream = |pulses: usize| {
        Box::new(
            trng_nibbles()
                .take(STARTUP_NIBBLES + CONDITIONER_KAT_NIBBLE_MARGIN)
                .chain(iter::once(0x0))
                .chain(iter::repeat_n(0xF, REPCNT_THRESHOLD as usize - 1 + pulses))
                .chain(iter::once(0x0))
                .chain(trng_nibbles()),
        )
    };

    let cases = [
        // (CONFIG_1.alert_threshold, failure_pulses, expected_fw)
        (0u32, 2usize, FAIL), // 0 selects ROM default of 2 -> 2 pulses hang
        (3, 2, PASS),         // override 3 -> 2 pulses stay below threshold, clean window recovers
        (3, 3, FAIL),         // override 3 -> 3 pulses reach threshold and hang
    ];

    for entropy_config_2 in [None, Some(single_bit_config(0))] {
        for (alert_threshold, pulses, fwid) in cases {
            let params = BootParams {
                initial_repcnt_thresh_reg: Some(
                    ItrngEntropyConfig1WriteVal::from(CptraItrngEntropyConfig1::RESET_VAL)
                        .repetition_count(REPCNT_THRESHOLD)
                        .alert_threshold(alert_threshold),
                ),
                initial_entropy_config_2: entropy_config_2,
                ..Default::default()
            };
            test_csrng_with_boot_params(fwid, stream(pulses), params);
        }
    }
}

/// Test that entropy_src configuration registers remain unlocked in debug mode (debug_locked=false).
/// This allows characterization and debugging of the entropy source.
#[test]
#[cfg_attr(
    all(
        any(
            feature = "verilator",
            feature = "fpga_realtime",
            feature = "fpga_subsystem"
        ),
        not(feature = "itrng")
    ),
    ignore
)]
fn test_csrng_config_unlocked_in_debug() {
    let rom =
        caliptra_builder::build_firmware_rom(&firmware::driver_tests::CSRNG_CONFIG_UNLOCK_TESTS)
            .unwrap();

    let mut model = caliptra_hw_model::new(
        InitParams {
            rom: &rom,
            itrng_nibbles: Box::new(trng_nibbles()),
            trng_mode: Some(TrngMode::Internal),
            security_state: *SecurityState::from(0)
                .set_debug_locked(false)
                .set_device_lifecycle(DeviceLifecycle::Unprovisioned),
            ..default_init_params()
        },
        BootParams::default(),
    )
    .unwrap();

    model.step_until_exit_success().unwrap();
}

#[test]
#[cfg_attr(
    all(
        any(
            feature = "verilator",
            feature = "fpga_realtime",
            feature = "fpga_subsystem"
        ),
        not(feature = "itrng")
    ),
    ignore
)]
fn test_trng_in_itrng_mode() {
    // To run this test under verilator, use --features=verilator,itrng
    let rom = caliptra_builder::build_firmware_rom(&firmware::driver_tests::TRNG_DRIVER_RESPONDER)
        .unwrap();

    let mut model = caliptra_hw_model::new(
        InitParams {
            rom: &rom,
            itrng_nibbles: Box::new(trng_nibbles()),
            trng_mode: Some(TrngMode::Internal),
            ..default_init_params()
        },
        BootParams::default(),
    )
    .unwrap();

    let block1 = model.mailbox_execute(0, &[]).unwrap();
    let block2 = model.mailbox_execute(0, &[]).unwrap();

    // On RTL/FPGA, the startup conditioner KAT enables ENTROPY_SRC in
    // firmware-override mode, which asserts rng_enable and consumes raw nibbles
    // from the iTRNG FIFO before production startup. That shifts the starting
    // offset in trng_nibbles(), so only the emulator sees nibble 0.
    #[cfg(not(any(
        feature = "verilator",
        feature = "fpga_realtime",
        feature = "fpga_subsystem"
    )))]
    {
        assert_eq!(
            block1,
            Some(vec![
                0x35, 0xe2, 0x22, 0x2e, 0xaa, 0xd7, 0x41, 0x41, 0x15, 0x5c, 0xb5, 0x78, 0xa1, 0x5d,
                0x25, 0x5f, 0xfb, 0xc1, 0x2c, 0xcf, 0xb9, 0xd8, 0x13, 0xaa, 0x92, 0xa6, 0x52, 0x05,
                0xc3, 0x38, 0x43, 0xb2, 0x27, 0xc3, 0x86, 0x5b, 0x42, 0xe8, 0x6c, 0x16, 0xb9, 0xba,
                0xdb, 0x30, 0xa5, 0x98, 0xd0, 0xa6,
            ])
        );
        assert_eq!(
            block2,
            Some(vec![
                0x82, 0xf8, 0x24, 0x9a, 0x31, 0x60, 0x41, 0xd2, 0x43, 0x01, 0x7a, 0x47, 0x96, 0xdc,
                0x25, 0xc8, 0x7f, 0x27, 0xc4, 0xff, 0x22, 0xe9, 0xa2, 0xf0, 0x05, 0x3d, 0xb5, 0x03,
                0xb8, 0x5d, 0x4c, 0x20, 0xb5, 0x7d, 0xa9, 0x40, 0xb7, 0x05, 0xf2, 0xf3, 0x3c, 0x57,
                0x1e, 0xd5, 0x88, 0x90, 0xce, 0x56,
            ])
        );
    }

    #[cfg(any(
        feature = "verilator",
        feature = "fpga_realtime",
        feature = "fpga_subsystem"
    ))]
    {
        let block1 = block1.expect("first TRNG block");
        let block2 = block2.expect("second TRNG block");
        assert_eq!(block1.len(), 48);
        assert_eq!(block2.len(), 48);
        assert!(block1.iter().any(|&b| b != 0));
        assert!(block2.iter().any(|&b| b != 0));
        assert_ne!(block1, block2);
    }
}

#[test]
#[cfg_attr(
    all(
        any(
            feature = "verilator",
            feature = "fpga_realtime",
            feature = "fpga_subsystem"
        ),
        feature = "itrng"
    ),
    ignore
)]
fn test_trng_in_etrng_mode() {
    let block0: [u32; 12] = [
        0x65b11c74, 0xd4bd4965, 0x5031ec6a, 0x2deaad1e, 0xc0c5508f, 0xe7258dc9, 0xa0af9e7f,
        0x43e173f0, 0xc614d147, 0x3a31be1b, 0x91227cd7, 0xfe61ed6c,
    ];
    let block1: [u32; 12] = [
        0x6e0780e0, 0x7f7e7385, 0xe43d14bb, 0x07faf8da, 0x0553a88e, 0x4b6bf699, 0x6e09b53a,
        0x5d9c55c8, 0x0303cff9, 0xb9255124, 0x91f478c5, 0xdd186bc8,
    ];

    let rom = caliptra_builder::build_firmware_rom(&firmware::driver_tests::TRNG_DRIVER_RESPONDER)
        .unwrap();

    let mut model = caliptra_hw_model::new(
        InitParams {
            rom: &rom,
            itrng_nibbles: Box::new([].iter().copied()),
            etrng_responses: Box::new(
                vec![
                    EtrngResponse {
                        delay: 10,
                        data: block0,
                    },
                    EtrngResponse {
                        delay: 20,
                        data: block1,
                    },
                ]
                .into_iter(),
            ),
            trng_mode: Some(TrngMode::External),
            ..default_init_params()
        },
        BootParams::default(),
    )
    .unwrap();

    let trng_block = model.mailbox_execute(0, &[]).unwrap();
    assert_eq!(trng_block, Some(block0.as_bytes().to_vec()));

    let trng_block = model.mailbox_execute(0, &[]).unwrap();
    assert_eq!(trng_block, Some(block1.as_bytes().to_vec()));
}

#[test]
fn test_persistent() {
    run_driver_test(&firmware::driver_tests::PERSISTENT);
}

#[test]
fn test_uart() {
    let mut model = start_driver_test(&firmware::driver_tests::TEST_UART).unwrap();

    let mut output = Vec::new();
    model.copy_output_until_exit_success(&mut output).unwrap();
    assert_eq!(&output, b"aaaaaahello");
}

#[test]
fn test_mailbox_txn_drop() {
    run_driver_test(&firmware::driver_tests::MBOX_SEND_TXN_DROP);
}

#[test]
#[cfg(not(any(
    feature = "verilator",
    feature = "fpga_realtime",
    feature = "fpga_subsystem"
)))]
fn test_dma_checked_word_recovers_from_busy_error() {
    run_driver_test(&firmware::driver_tests::DMA_CHECKED);
}

#[test]
fn test_dma_sha384() {
    if cfg!(feature = "fpga_realtime") {
        // not supported
    } else if cfg!(feature = "fpga_subsystem") {
        run_driver_test(&firmware::driver_tests::DMA_SHA384_FPGA);
    } else {
        run_driver_test(&firmware::driver_tests::DMA_SHA384);
    }
}

#[cfg_attr(not(feature = "fpga_subsystem"), ignore)]
#[test]
fn test_ocp_lock() {
    let rom = caliptra_builder::build_firmware_rom(&firmware::driver_tests::OCP_LOCK).unwrap();
    let mut model = caliptra_hw_model::new(
        InitParams {
            rom: &rom,
            subsystem_mode: true,
            security_state: *SecurityState::default()
                .set_device_lifecycle(DeviceLifecycle::Production),
            // This test should always enable ocp-lock.
            ocp_lock_en: true,
            fuses: Fuses {
                hek_seed: [0xABDE_FC82; 8],
                ..Default::default()
            },
            ..default_init_params()
        },
        BootParams::default(),
    )
    .unwrap();

    if !model.supports_ocp_lock() {
        // We add this assert to make sure this test doesn't fail open.
        assert_eq!(cfg!(feature = "ocp-lock"), model.supports_ocp_lock(),
            "The OCP LOCK feature is enabled but the HW does not support it. Is there a misconfiguration?");
        return;
    }
    model.step_until_exit_success().unwrap();

    let actual_mek = model.ocp_lock_state().unwrap();
    assert_eq!(actual_mek.mek, PLAINTEXT_MEK);
}

#[cfg_attr(not(feature = "fpga_subsystem"), ignore)]
#[test]
fn test_ocp_lock_warm_reset() {
    let rom =
        caliptra_builder::build_firmware_rom(&firmware::driver_tests::OCP_LOCK_WARM_RESET).unwrap();
    let mut model = caliptra_hw_model::new(
        InitParams {
            rom: &rom,
            subsystem_mode: true,
            security_state: *SecurityState::default()
                .set_device_lifecycle(DeviceLifecycle::Production),
            // This test should always enable ocp-lock.
            ocp_lock_en: true,
            fuses: Fuses {
                hek_seed: [0xABDE_FC82; 8],
                ..Default::default()
            },
            ..default_init_params()
        },
        BootParams::default(),
    )
    .unwrap();

    if !model.supports_ocp_lock() {
        // We add this assert to make sure this test doesn't fail open.
        assert_eq!(cfg!(feature = "ocp-lock"), model.supports_ocp_lock(),
            "The OCP LOCK feature is enabled but the HW does not support it. Is there a misconfiguration?");
        return;
    }

    // When test signals ready for reset, perform warm reset.
    model.step_until_boot_status(OCP_LOCK_WARM_RESET_MAGIC_BOOT_STATUS, true);
    model.warm_reset_flow().unwrap();
    model.step_until_exit_success().unwrap();

    let actual_mek = model.ocp_lock_state().unwrap();
    assert_eq!(actual_mek.mek, PLAINTEXT_MEK);
}

// This test only works on the subsystem FPGA for now
#[cfg_attr(not(feature = "fpga_subsystem"), ignore)]
#[test]
fn test_dma_aes() {
    run_driver_test(&firmware::driver_tests::DMA_AES);
}

#[test]
fn test_hpke() {
    run_driver_test(&firmware::driver_tests::HPKE);
}

#[test]
fn test_preconditioned_aes() {
    run_driver_test(&firmware::driver_tests::PRECONDITIONED_AES);
}

// ---------------------------------------------------------------------------
// CSRNG reseed / power-saving tests
//
// TC-1..TC-5 run with normal good entropy.
// TC-6 (health-check failure on reseed) needs bad entropy after startup.
// ---------------------------------------------------------------------------

#[test]
fn test_entropy_combiner_kat_and_lock() {
    let rom = caliptra_builder::build_firmware_rom(&firmware::driver_tests::ENTROPY_COMBINER_TESTS)
        .unwrap();
    let mut model = caliptra_hw_model::new(
        InitParams {
            rom: &rom,
            trng_mode: Some(TrngMode::Internal),
            ..default_init_params()
        },
        BootParams::default(),
    )
    .unwrap();
    model.step_until_exit_success().unwrap();
}

#[cfg(not(any(feature = "verilator", feature = "fpga_realtime")))]
#[test]
#[cfg_attr(
    feature = "fpga_subsystem",
    ignore = "requires the dual-iTRNG lab bitstream"
)]
fn test_entropy_combiner_dual_generate_reseed() {
    run_entropy_combiner_dual(false);
}

#[cfg(not(any(feature = "verilator", feature = "fpga_realtime")))]
#[test]
#[cfg_attr(
    feature = "fpga_subsystem",
    ignore = "requires the dual-iTRNG lab bitstream"
)]
fn test_entropy_combiner_reports_secondary_source_failure() {
    run_entropy_combiner_dual(true);
}

#[cfg(not(any(feature = "verilator", feature = "fpga_realtime")))]
fn run_entropy_combiner_dual(bad_es1: bool) {
    let rom = caliptra_builder::build_firmware_rom(&firmware::driver_tests::ENTROPY_COMBINER_TESTS)
        .unwrap();
    let mut model = caliptra_hw_model::new_unbooted(InitParams {
        rom: &rom,
        trng_mode: Some(TrngMode::Internal),
        subsystem_mode: true,
        itrng1_nibbles: Some(if bad_es1 {
            Box::new(core::iter::repeat(0))
        } else {
            Box::new(trng_nibbles().skip(257))
        }),
        ..default_init_params()
    })
    .unwrap();
    // The firmware skips the dual-source checks in bypass mode, so a pass is
    // only meaningful if Core sees the dual strap.
    assert!(model.soc_ifc().cptra_hw_config().read().dual_i_trng_en());
    // Asymmetric sources: ES0 single-bit on lane 2, ES1 multi-channel.
    // On the FPGA subsystem, MCU ROM later rewrites ES0 CONFIG_0/1 from OTP.
    let regs = model.soc_ifc();
    regs.cptra_i_trng_entropy_config_0()
        .write(|w| w.high_threshold(765).low_threshold(245));
    regs.cptra_i_trng_entropy_config_1()
        .write(|w| w.repetition_count(53));
    regs.cptra_i_trng_entropy_config_2().write(|w| {
        w.fips_window_size(1024)
            .single_bit_mode(true)
            .rng_bit_sel(2)
    });
    regs.cptra_i_trng1_entropy_config_0()
        .write(|w| w.high_threshold(331));
    regs.cptra_i_trng1_entropy_config_1()
        .write(|w| w.repetition_count(61));
    regs.cptra_i_trng1_entropy_config_2()
        .write(|w| w.fips_window_size(512));
    model
        .boot(BootParams {
            initial_dbg_manuf_service_reg: u32::from(bad_es1) << 15,
            ..Default::default()
        })
        .unwrap();
    model.step_until_exit_success().unwrap();
}

#[test]
#[cfg_attr(
    all(
        any(
            feature = "verilator",
            feature = "fpga_realtime",
            feature = "fpga_subsystem"
        ),
        not(feature = "itrng")
    ),
    ignore
)]
fn test_csrng_zeroize() {
    let rom =
        caliptra_builder::build_firmware_rom(&firmware::driver_tests::CSRNG_ZEROIZE_TESTS).unwrap();
    let mut model = caliptra_hw_model::new(
        InitParams {
            rom: &rom,
            trng_mode: Some(TrngMode::Internal),
            ..default_init_params()
        },
        BootParams::default(),
    )
    .unwrap();
    model.step_until_exit_success().unwrap();
    #[cfg(not(any(
        feature = "verilator",
        feature = "fpga_realtime",
        feature = "fpga_subsystem"
    )))]
    {
        let (es0, es1, comb) = model.entropy_zeroize_counts();
        assert!(es0 > 0);
        assert_eq!((es1, comb), (0, 0));
    }
}

#[cfg(not(any(
    feature = "verilator",
    feature = "fpga_realtime",
    feature = "fpga_subsystem"
)))]
#[test]
fn test_csrng_zeroize_dual() {
    let rom =
        caliptra_builder::build_firmware_rom(&firmware::driver_tests::CSRNG_ZEROIZE_TESTS).unwrap();
    let mut model = caliptra_hw_model::new_unbooted(InitParams {
        rom: &rom,
        trng_mode: Some(TrngMode::Internal),
        subsystem_mode: true,
        itrng1_nibbles: Some(Box::new(trng_nibbles().skip(257))),
        ..default_init_params()
    })
    .unwrap();
    model.boot(BootParams::default()).unwrap();
    model.step_until_exit_success().unwrap();
    let (es0, es1, comb) = model.entropy_zeroize_counts();
    assert!(es0 > 0 && es1 > 0 && comb > 0);
}

/// TC-1..TC-5: reseed/counter/interval/disable tests with good entropy.
/// Runs on all targets including FPGA itrng (TC-5 exercises auto-enable).
#[test]
fn test_csrng_reseed() {
    let rom =
        caliptra_builder::build_firmware_rom(&firmware::driver_tests::CSRNG_RESEED_TESTS).unwrap();

    let mut model = caliptra_hw_model::new(
        InitParams {
            rom: &rom,
            itrng_nibbles: Box::new(trng_nibbles()),
            trng_mode: Some(TrngMode::Internal),
            ..default_init_params()
        },
        BootParams::default(),
    )
    .unwrap();

    model.step_until_exit_success().unwrap();
}

/// TC-6: injects a reseed failure via the CSRNG_RESEED_FAILURE FIPS hook
/// (0x4D armed in `cptra_dbg_manuf_service_reg` before boot). Uses good
/// entropy — the failure comes from the hook, not the TRNG — so it runs on
/// every target including FPGA itrng.
#[test]
fn test_csrng_reseed_health_fail() {
    let rom = caliptra_builder::build_firmware_rom(
        &firmware::driver_tests::CSRNG_RESEED_HEALTH_FAIL_TESTS,
    )
    .unwrap();

    const HOOK_CODE_OFFSET: u32 = 16;
    const CSRNG_RESEED_FAILURE: u32 = 0x4D;

    let mut model = caliptra_hw_model::new(
        InitParams {
            rom: &rom,
            itrng_nibbles: Box::new(trng_nibbles()),
            trng_mode: Some(TrngMode::Internal),
            ..default_init_params()
        },
        BootParams {
            initial_dbg_manuf_service_reg: CSRNG_RESEED_FAILURE << HOOK_CODE_OFFSET,
            ..BootParams::default()
        },
    )
    .unwrap();

    model.step_until_exit_success().unwrap();
}
