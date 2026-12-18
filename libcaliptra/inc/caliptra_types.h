// Licensed under the Apache-2.0 license
#pragma once

#include <stdint.h>
#include <stdbool.h>

#include "caliptra_enums.h"

typedef uint32_t caliptra_checksum;

/**
 * caliptra_buffer
 *
 * Transfer buffer for Caliptra mailbox commands
 */
#if !defined(HWMODEL)
typedef struct caliptra_buffer
{
    uint8_t *data;       //< Pointer to a buffer with data to send/space to receive
    uintptr_t len;       //< Size of the buffer
} caliptra_buffer;
#endif

/**
 * caliptra_fuses
 *
 * Fuse data to be written to Caliptra registers
 */
struct caliptra_fuses
{
    uint32_t uds_seed[12];
    uint32_t field_entropy[8];
    uint32_t key_manifest_pk_hash[12];
    uint32_t key_manifest_pk_hash_mask : 4;
    uint32_t rsvd : 28;
    uint32_t owner_pk_hash[12];
    uint32_t fmc_key_manifest_svn;
    uint32_t runtime_svn[4];
    bool anti_rollback_disable;
    uint32_t idevid_cert_attr[24];
    uint32_t idevid_manuf_hsm_id[4];
    enum device_lifecycle life_cycle;
    bool lms_verify;
    uint32_t lms_revocation;
    uint16_t soc_stepping_id;
};

//    Request/Response fields

struct caliptra_req_header
{
    caliptra_checksum chksum;
};

struct caliptra_resp_header
{
    caliptra_checksum chksum;
    uint32_t fips_status;
};

struct caliptra_get_idev_cert_req
{
    struct caliptra_req_header hdr;
    uint32_t tbs_size;
    uint8_t signature_r[48];
    uint8_t signature_s[48];
    uint8_t tbs[916];
};

struct caliptra_get_idev_cert_resp
{
    struct caliptra_resp_header hdr;
    uint32_t cert_size;
    uint8_t cert[1024];
};

struct caliptra_get_idev_info_resp
{
    struct caliptra_resp_header hdr;
    uint8_t idev_pub_x[48];
    uint8_t idev_pub_y[48];
};

struct caliptra_populate_idev_cert_req
{
    struct caliptra_req_header hdr;
    uint32_t cert_size;
    uint8_t cert[1024];
};

struct caliptra_get_ldev_cert_resp
{
    struct caliptra_resp_header hdr;
    uint32_t data_size;
    uint8_t data[1024];
};

struct caliptra_get_fmc_alias_cert_resp
{
    struct caliptra_resp_header hdr;
    uint32_t data_size;
    uint8_t data[1024];
};

struct caliptra_get_rt_alias_cert_resp
{
    struct caliptra_resp_header hdr;
    uint32_t data_size;
    uint8_t data[1024];
};

struct caliptra_ecdsa_verify_req
{
    struct caliptra_req_header hdr;
    uint8_t pub_key_x[48];
    uint8_t pub_key_y[48];
    uint8_t signature_r[48];
    uint8_t signature_s[48];
};

struct caliptra_lms_verify_req
{
    struct caliptra_req_header hdr;
    uint32_t pub_key_tree_type;
    uint32_t pub_key_ots_type;
    uint8_t pub_key_id[16];
    uint8_t pub_key_digest[24];
    uint32_t signature_q;
    uint8_t signature_ots[1252];
    uint32_t signature_tree_type;
    uint8_t signature_tree_path[360];
};

// MLDSA87_SIGNATURE_VERIFY.
// The message digest to verify against is taken from Caliptra's SHA
// accelerator (matching ECDSA384_VERIFY and LMS_VERIFY). The caller
// must stream the message through the SHA accelerator before issuing
// this command. Carrying the raw message in-band would put hashing
// outside the FIPS module boundary and is therefore disallowed.
struct caliptra_mldsa87_signature_verify_req
{
    struct caliptra_req_header hdr;
    uint8_t pub_key[2592];
    uint8_t signature[4627];
    uint8_t _pad;
};

struct caliptra_stash_measurement_req
{
    struct caliptra_req_header hdr;
    uint8_t metadata[4];
    uint8_t measurement[48];
    uint8_t context[48];
    uint32_t svn;
};

struct caliptra_stash_measurement_resp
{
    struct caliptra_resp_header hdr;
    uint32_t dpe_result;
};

struct caliptra_fw_info_resp
{
    struct caliptra_resp_header hdr;
    uint32_t pl0_pauser;
    uint32_t runtime_svn;
    uint32_t min_runtime_svn;
    uint32_t fmc_manifest_svn;
    uint32_t attestation_disabled;
    uint8_t rom_revision[20];
    uint8_t fmc_revision[20];
    uint8_t runtime_revision[20];
    uint32_t rom_sha256_digest[8];
    uint32_t fmc_sha384_digest[12];
    uint32_t runtime_sha384_digest[12];
    uint32_t owner_pub_key_hash[12];
    uint32_t authman_sha384_digest[12];
    uint32_t vendor_ecc_pub_key_idx;
    uint32_t vendor_lms_pub_key_idx;
};

struct caliptra_dpe_tag_tci_req
{
    struct caliptra_req_header hdr;
    uint8_t handle[16];
    uint32_t tag;
};

struct caliptra_get_tagged_tci_req
{
    struct caliptra_req_header hdr;
    uint32_t tag;
};

struct caliptra_get_tagged_tci_resp
{
    struct caliptra_resp_header hdr;
    uint8_t tci_cumulative[48];
    uint8_t tci_current[48];
};

struct caliptra_increment_pcr_reset_counter_req
{
    struct caliptra_req_header hdr;
    uint32_t index;
};

struct caliptra_get_pcr_log_req
{
    struct caliptra_req_header hdr;
};

struct caliptra_get_pcr_log_resp
{
    struct caliptra_resp_header hdr;
    uint32_t data_size;
    uint8_t data[952];
};

struct pcr_log_entry {
    uint16_t id;
    uint16_t reserved;
	uint32_t pcr_ids;
	uint8_t pcr_data[48];
};

struct caliptra_quote_pcrs_req
{
    struct caliptra_req_header hdr;
    uint8_t nonce[32];
};

struct caliptra_quote_pcrs_resp
{
    struct caliptra_resp_header hdr;
    uint8_t pcrs[32][48];
    uint8_t nonce[32];
    uint8_t digest[48];
    uint32_t reset_ctrs[32];
    uint8_t signature_r[48];
    uint8_t signature_s[48];
};

struct caliptra_extend_pcr_req
{
    struct caliptra_req_header hdr;
    uint32_t pcr_idx;
    uint8_t data[48];
};

struct caliptra_add_subject_alt_name_req
{
    struct caliptra_req_header hdr;
    uint32_t dmtf_device_info_size;
    uint8_t dmtf_device_info[128];
};

struct caliptra_certify_key_extended_req
{
    struct caliptra_req_header hdr;
    uint32_t flags;
    uint8_t certify_key_req[72];
};

#define CERTIFY_KEY_RESP_SIZE 12672

struct caliptra_certify_key_extended_resp
{
    struct caliptra_resp_header hdr;
    uint32_t size;
    uint8_t certify_key_resp[CERTIFY_KEY_RESP_SIZE];
};

struct caliptra_fips_version_resp
{
    struct caliptra_resp_header hdr;
    uint32_t mode;
    uint32_t fips_rev[3];
    uint8_t name[12];
};

struct caliptra_capabilities_resp
{
    struct caliptra_resp_header hdr;
    uint8_t capabilities[16];
};

struct caliptra_set_auth_manifest_req
{
    struct caliptra_req_header hdr;
    uint32_t manifest_size;
    uint8_t manifest[14 * 1024];
};

struct caliptra_authorize_and_stash_req
{
    struct caliptra_req_header hdr;
    uint8_t fw_id[4];
    uint8_t measurement[48];
    uint8_t context[48];
    uint32_t svn;
    uint32_t flags;
    uint32_t source;
};

struct caliptra_authorize_and_stash_resp
{
    struct caliptra_resp_header hdr;
    uint32_t auth_req_result;
};

struct caliptra_get_idev_csr_resp
{
    struct caliptra_resp_header hdr;
    uint32_t data_size;
    uint8_t data[512];
};

struct caliptra_get_fmc_alias_csr_resp
{
    struct caliptra_resp_header hdr;
    uint32_t data_size;
    uint8_t data[768];
};

struct caliptra_sign_with_exported_ecdsa_req
{
    struct caliptra_req_header hdr;
    uint8_t exported_cdi_handle[32];
    uint8_t tbs[48];
};

struct caliptra_sign_with_exported_ecdsa_resp
{
    struct caliptra_resp_header hdr;
    uint8_t derived_public_key_x[48];
    uint8_t derived_public_key_y[48];
    uint8_t signature_r[48];
    uint8_t signature_s[48];
};

struct caliptra_revoke_exported_cdi_handle_req
{
    struct caliptra_req_header hdr;
    uint8_t exported_cdi_handle[32];
};

#define MLDSA87_PUB_KEY_SIZE   2592
#define MLDSA87_SIGNATURE_SIZE 4627
#define MLDSA87_SEED_SIZE      32
#define MLDSA87_MU_SIZE        64

// SET_PQ_SEED: provision the PQ.DevID (ML-DSA) seed. No response body.
struct caliptra_set_pq_seed_req
{
    struct caliptra_req_header hdr;
    uint8_t seed[MLDSA87_SEED_SIZE];
};

// GET_PQ_CSR: return the ML-DSA IDevID CSR. No command-specific request args.
#define GET_PQ_CSR_DATA_MAX_SIZE 12800
struct caliptra_get_pq_csr_resp
{
    struct caliptra_resp_header hdr;
    uint32_t data_size;
    uint8_t data[GET_PQ_CSR_DATA_MAX_SIZE]; // variable length
};

// GET_PQ_INFO: return the ML-DSA IDevID public key. No request args.
struct caliptra_get_pq_info_resp
{
    struct caliptra_resp_header hdr;
    uint8_t pq_pub_key[MLDSA87_PUB_KEY_SIZE];
};

// GET_PQ_CERT: build/return the ML-DSA IDevID cert from a caller-supplied
// TBS + signature. Variable-length request (trailing `tbs` trimmed to
// `tbs_size`) and response.
#define GET_PQ_CERT_TBS_MAX_SIZE  3553
#define GET_PQ_CERT_CERT_MAX_SIZE 8192
struct caliptra_get_pq_cert_req
{
    struct caliptra_req_header hdr;
    uint32_t tbs_size;
    uint8_t signature[MLDSA87_SIGNATURE_SIZE];
    uint8_t tbs[GET_PQ_CERT_TBS_MAX_SIZE]; // variable length
};
struct caliptra_get_pq_cert_resp
{
    struct caliptra_resp_header hdr;
    uint32_t cert_size;
    uint8_t cert[GET_PQ_CERT_CERT_MAX_SIZE]; // variable length
};

// POPULATE_PQ_CERT: store an externally-signed PQ IDevID cert into the cert
// chain. No response body. Variable-length request (`cert` trimmed to
// `cert_size`).
#define POPULATE_PQ_CERT_MAX_SIZE 8192
struct caliptra_populate_pq_cert_req
{
    struct caliptra_req_header hdr;
    uint32_t cert_size;
    uint8_t cert[POPULATE_PQ_CERT_MAX_SIZE]; // variable length
};

// CERTIFY_KEY_EXTENDED_MLDSA87: ML-DSA variant of certify-key-extended.
#define CERTIFY_KEY_EXTENDED_MLDSA87_REQ_SIZE  72
#define CERTIFY_KEY_EXTENDED_MLDSA87_RESP_SIZE 25152
struct caliptra_certify_key_extended_mldsa87_req
{
    struct caliptra_req_header hdr;
    uint32_t flags;
    uint8_t certify_key_req[CERTIFY_KEY_EXTENDED_MLDSA87_REQ_SIZE];
};
struct caliptra_certify_key_extended_mldsa87_resp
{
    struct caliptra_resp_header hdr;
    uint32_t size;
    uint8_t certify_key_resp[CERTIFY_KEY_EXTENDED_MLDSA87_RESP_SIZE]; // variable length
};

// INVOKE_DPE_MLDSA87 request/response structs are defined after the DPE
// command/response struct definitions below, since the request reuses the DPE
// command union.

// SIGN_WITH_EXPORTED_MLDSA: sign with an exported-CDI-derived ML-DSA key.
// Variable-length request (`message` trimmed to `message_size`).
#define SIGN_WITH_EXPORTED_MLDSA_CDI_MAX_SIZE 32
#define SIGN_WITH_EXPORTED_MLDSA_MSG_MAX_SIZE 1024
// sign_mode values (mirror SignWithExportedMldsaReq)
#define SIGN_WITH_EXPORTED_MLDSA_MODE_DATA        0
#define SIGN_WITH_EXPORTED_MLDSA_MODE_EXTERNAL_MU 1
struct caliptra_sign_with_exported_mldsa_req
{
    struct caliptra_req_header hdr;
    uint8_t exported_cdi_handle[SIGN_WITH_EXPORTED_MLDSA_CDI_MAX_SIZE];
    uint32_t sign_mode;
    uint32_t message_size;
    uint8_t message[SIGN_WITH_EXPORTED_MLDSA_MSG_MAX_SIZE]; // variable length
};
struct caliptra_sign_with_exported_mldsa_resp
{
    struct caliptra_resp_header hdr;
    uint8_t derived_pubkey[MLDSA87_PUB_KEY_SIZE];
    uint8_t signature[MLDSA87_SIGNATURE_SIZE];
    // Pads the struct to a 4-byte multiple (SIG_SIZE is odd). Always zero.
    uint8_t reserved[1];
};

struct caliptra_reallocate_dpe_context_limits_req
{
    struct caliptra_req_header hdr;
    uint32_t pl0_context_limit;
};

struct caliptra_reallocate_dpe_context_limits_resp
{
    struct caliptra_resp_header hdr;
    uint32_t new_pl0_context_limit;
    uint32_t new_pl1_context_limit;
};

// DPE commands

#define DPE_MAGIC 0x44504543 // "DPEC"

struct dpe_cmd_hdr
{
    uint32_t magic;
    uint32_t cmd_id;
    uint32_t profile;
};

struct dpe_resp_hdr
{
    uint32_t magic;
    uint32_t status;
    uint32_t profile;
};

#define DPE_HANDLE_SIZE 16
#define DPE_CERT_SIZE 11 * 1024

#ifndef DPE_PROFILE
#define DPE_PROFILE DPE_PROFILE_384
#endif

#if (DPE_PROFILE == DPE_PROFILE_256)
#define DPE_ECC_SIZE 32
#endif

#if (DPE_PROFILE == DPE_PROFILE_384)
#define DPE_ECC_SIZE 48
#endif

// GET_PROFILE
struct dpe_get_profile_cmd
{
    struct dpe_cmd_hdr cmd_hdr;
};

struct dpe_get_profile_response
{
    struct dpe_resp_hdr resp_hdr;
    uint16_t profile_major_version;
    uint16_t profile_minor_version;
    uint32_t vndr;
    uint32_t vndr_sku;
    uint32_t max_tci_nodes;
    uint32_t flags;
};

// INITIALIZE_CONTEXT
struct dpe_initialize_context_cmd
{
    struct dpe_cmd_hdr cmd_hdr;
    uint32_t flags;
};

struct dpe_initialize_context_response
{
    struct dpe_resp_hdr resp_hdr;
    uint8_t new_context_handle[DPE_HANDLE_SIZE];
};

// DERIVE_CONTEXT
struct dpe_derive_context_cmd
{
    struct dpe_cmd_hdr cmd_hdr;
    uint8_t context_handle[DPE_HANDLE_SIZE];
    uint8_t input_data[DPE_ECC_SIZE];
    uint32_t flags;
    uint8_t input_type[4];
    uint32_t target_locality;
    uint32_t svn;
};

struct dpe_derive_context_response
{
    struct dpe_resp_hdr resp_hdr;
    uint8_t new_context_handle[DPE_HANDLE_SIZE];
    uint8_t parent_context_handle[DPE_HANDLE_SIZE];
};

struct dpe_derive_context_exported_cdi_response
{
    struct dpe_resp_hdr resp_hdr;
    uint8_t new_context_handle[DPE_HANDLE_SIZE];
    uint8_t parent_context_handle[DPE_HANDLE_SIZE];
    uint8_t exported_cdi_handle[32];
    uint32_t certificate_size;
    uint8_t new_certificate[DPE_CERT_SIZE];
};

// CERTIFY_KEY
struct dpe_certify_key_cmd
{
    struct dpe_cmd_hdr cmd_hdr;
    uint8_t context_handle[DPE_HANDLE_SIZE];
    uint32_t flags;
    uint32_t add_format;
    uint8_t label[DPE_ECC_SIZE];
};

struct dpe_certify_key_response
{
    struct dpe_resp_hdr resp_hdr;
    uint8_t new_context_handle[DPE_HANDLE_SIZE];
    uint8_t derived_pub_key_x[DPE_ECC_SIZE];
    uint8_t derived_pub_key_y[DPE_ECC_SIZE];
    uint32_t certificate_size;
    uint8_t certificate[DPE_CERT_SIZE];
};

// SIGN
struct dpe_sign_cmd
{
    struct dpe_cmd_hdr cmd_hdr;
    uint8_t context_handle[DPE_HANDLE_SIZE];
    uint8_t label[DPE_ECC_SIZE];
    uint32_t flags;
    uint8_t to_be_signed[DPE_ECC_SIZE];
};

// SIGN (ML-DSA-87)
struct dpe_sign_mldsa87_cmd
{
    struct dpe_cmd_hdr cmd_hdr;
    uint8_t context_handle[DPE_HANDLE_SIZE];
    uint8_t label[48];
    uint32_t flags;
    uint8_t to_be_signed[MLDSA87_MU_SIZE];
};

struct dpe_sign_response
{
    struct dpe_resp_hdr resp_hdr;
    uint8_t new_context_handle[DPE_HANDLE_SIZE];
    union
    {
        uint8_t signature_r[DPE_ECC_SIZE];
        uint8_t hmac[DPE_ECC_SIZE];
    };
    uint8_t signature_s[DPE_ECC_SIZE];
};

// ROTATE_CONTEXT_HANDLE
struct dpe_rotate_context_handle_cmd
{
    struct dpe_cmd_hdr cmd_hdr;
    uint8_t context_handle[DPE_HANDLE_SIZE];
    uint32_t flags;
};

struct dpe_rotate_context_handle_response
{
    struct dpe_resp_hdr resp_hdr;
    uint8_t new_context_handle[DPE_HANDLE_SIZE];
};

// DESTROY_CONTEXT
struct dpe_destroy_context_cmd
{
    struct dpe_cmd_hdr cmd_hdr;
    uint8_t context_handle[DPE_HANDLE_SIZE];
};

struct dpe_destroy_context_response
{
    struct dpe_resp_hdr resp_hdr;
};

// GET_CERTIFICATE_CHAIN
struct dpe_get_certificate_chain_cmd
{
    struct dpe_cmd_hdr cmd_hdr;
    uint32_t offset;
    uint32_t size;
};

struct dpe_get_certificate_chain_response
{
    struct dpe_resp_hdr resp_hdr;
    uint32_t certificate_size;
    uint8_t certificate_chain[DPE_CERT_SIZE];
};

// Caliptra DPE mailbox command
struct caliptra_invoke_dpe_req
{
    struct caliptra_req_header hdr;
    uint32_t data_size;
    union
    {
        struct dpe_cmd_hdr cmd_hdr;
        struct dpe_get_profile_cmd get_profile_cmd;
        struct dpe_initialize_context_cmd initialize_context_cmd;
        struct dpe_derive_context_cmd derive_context_cmd;
        struct dpe_certify_key_cmd certify_key_cmd;
        struct dpe_sign_cmd sign_cmd;
        struct dpe_rotate_context_handle_cmd rotate_context_handle_cmd;
        struct dpe_destroy_context_cmd destroy_context_cmd;
        struct dpe_get_certificate_chain_cmd get_certificate_chain_cmd;
        uint8_t data[0];
    };
};

#define INVOKE_DPE_DATA_MAX_SIZE 512
struct caliptra_invoke_dpe_resp
{
    struct caliptra_resp_header cpl;
    uint32_t data_size;
    union
    {
        struct dpe_resp_hdr resp_hdr;
        struct dpe_get_profile_response get_profile_resp;
        struct dpe_initialize_context_response initialize_context_resp;
        struct dpe_derive_context_response derive_context_resp;
        struct dpe_derive_context_exported_cdi_response derive_context_exported_cdi_resp;
        struct dpe_certify_key_response certify_key_resp;
        struct dpe_sign_response sign_resp;
        struct dpe_rotate_context_handle_response rotate_context_handle_resp;
        struct dpe_destroy_context_response destroy_context_resp;
        struct dpe_get_certificate_chain_response get_certificate_chain_resp;
        uint8_t data[INVOKE_DPE_DATA_MAX_SIZE];
    };
};

// INVOKE_DPE_MLDSA87: invoke a DPE command using ML-DSA signing. The request
// reuses the ergonomic DPE command union (like `caliptra_invoke_dpe_req`); the
// response uses a flat buffer sized to the firmware maximum to guarantee enough
// receive space. Both are variable length (trimmed/read to `data_size`).
#define INVOKE_DPE_MLDSA87_DATA_MAX_SIZE      512
#define INVOKE_DPE_MLDSA87_RESP_DATA_MAX_SIZE 25168
struct caliptra_invoke_dpe_mldsa87_req
{
    struct caliptra_req_header hdr;
    uint32_t data_size;
    union
    {
        struct dpe_cmd_hdr cmd_hdr;
        struct dpe_get_profile_cmd get_profile_cmd;
        struct dpe_initialize_context_cmd initialize_context_cmd;
        struct dpe_derive_context_cmd derive_context_cmd;
        struct dpe_certify_key_cmd certify_key_cmd;
        struct dpe_sign_mldsa87_cmd sign_cmd;
        struct dpe_rotate_context_handle_cmd rotate_context_handle_cmd;
        struct dpe_destroy_context_cmd destroy_context_cmd;
        struct dpe_get_certificate_chain_cmd get_certificate_chain_cmd;
        uint8_t data[INVOKE_DPE_MLDSA87_DATA_MAX_SIZE];
    };
};
struct caliptra_invoke_dpe_mldsa87_resp
{
    struct caliptra_resp_header hdr;
    uint32_t data_size;
    uint8_t data[INVOKE_DPE_MLDSA87_RESP_DATA_MAX_SIZE]; // variable length
};
