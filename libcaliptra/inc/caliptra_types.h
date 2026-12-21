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
    uint32_t uds_seed[16];
    uint32_t field_entropy[8];
    uint32_t vendor_pk_hash[12];
    uint32_t ecc_revocation : 4;
    uint32_t rsvd : 28;
    uint32_t owner_pk_hash[12];
    uint32_t fw_svn[4];
    bool anti_rollback_disable;
    uint32_t idevid_cert_attr[24];
    uint32_t idevid_manuf_hsm_id[4];
    enum device_lifecycle life_cycle;
    uint32_t lms_revocation;
    uint32_t mldsa_revocation;
    uint32_t fuse_pqc_key_type;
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

struct caliptra_get_idev_ecc384_cert_req
{
    struct caliptra_req_header hdr;
    uint32_t tbs_size;
    uint8_t signature_r[48];
    uint8_t signature_s[48];
    uint8_t tbs[916];
};

struct caliptra_get_idev_ecc384_cert_resp
{
    struct caliptra_resp_header hdr;
    uint32_t cert_size;
    uint8_t cert[1024];
};

struct caliptra_get_idev_ecc384_info_resp
{
    struct caliptra_resp_header hdr;
    uint8_t idev_pub_x[48];
    uint8_t idev_pub_y[48];
};

struct caliptra_populate_idev_ecc384_cert_req
{
    struct caliptra_req_header hdr;
    uint32_t cert_size;
    uint8_t cert[1024];
};

struct caliptra_get_ldev_ecc384_cert_resp
{
    struct caliptra_resp_header hdr;
    uint32_t data_size;
    uint8_t data[1024];
};

struct caliptra_get_fmc_alias_ecc384_cert_resp
{
    struct caliptra_resp_header hdr;
    uint32_t data_size;
    uint8_t data[1024];
};

struct caliptra_get_rt_alias_ecc384_cert_resp
{
    struct caliptra_resp_header hdr;
    uint32_t data_size;
    uint8_t data[1024];
};

struct caliptra_ecdsa_verify_v2_req
{
    struct caliptra_req_header hdr;
    uint8_t pub_key_x[48];
    uint8_t pub_key_y[48];
    uint8_t signature_r[48];
    uint8_t signature_s[48];
    uint8_t hash[48];
};

struct caliptra_get_idev_mldsa87_cert_req
{
    struct caliptra_req_header hdr;
    uint32_t tbs_size;
    uint8_t signature[4628];
    uint8_t tbs[2820];
};

struct caliptra_get_idev_mldsa87_cert_resp
{
    struct caliptra_resp_header hdr;
    uint32_t data_size;
    uint8_t cert[9216];
};

struct caliptra_get_idev_mldsa87_info_resp
{
    struct caliptra_resp_header hdr;
    uint8_t idev_pub_key[2592];
};

struct caliptra_populate_idev_mldsa87_cert_req
{
    struct caliptra_req_header hdr;
    uint32_t cert_size;
    uint8_t cert[8192];
};

struct caliptra_get_ldev_mldsa87_cert_resp
{
    struct caliptra_resp_header hdr;
    uint32_t data_size;
    uint8_t data[9216];
};

struct caliptra_get_fmc_alias_mldsa87_cert_resp
{
    struct caliptra_resp_header hdr;
    uint32_t data_size;
    uint8_t data[9216];
};

struct caliptra_get_rt_alias_mldsa87_cert_resp
{
    struct caliptra_resp_header hdr;
    uint32_t data_size;
    uint8_t data[9216];
};

struct caliptra_mldsa_verify_req
{
    struct caliptra_req_header hdr;
    uint8_t pub_key[2592];
    uint8_t signature[4628];
    uint32_t message_size;
    uint8_t message[4096];
};

struct caliptra_lms_verify_v2_req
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
    uint8_t hash[48];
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
    uint32_t firmware_svn;
    uint32_t min_firmware_svn;
    uint32_t cold_boot_fw_svn;
    uint32_t attestation_disabled;
    uint8_t rom_revision[20];
    uint8_t fmc_revision[20];
    uint8_t runtime_revision[20];
    // Digest and hash fields below use big-endian word order.
    // See runtime/README.md "Byte order of cryptographic fields" for conversion details.
    uint32_t rom_sha256_digest[8];
    uint32_t fmc_sha384_digest[12];
    uint32_t runtime_sha384_digest[12];
    uint32_t owner_pub_key_hash[12];
    uint32_t authman_sha384_digest[12];
    uint32_t most_recent_fw_error;
    uint32_t vendor_pub_key_hash[12];
    uint32_t image_manifest_pqc_type;
    uint32_t vendor_ecc384_pub_key_index;
    uint32_t vendor_pqc_pub_key_index;
    uint32_t soc_manifest_current_svn;
    uint32_t soc_manifest_min_svn;
    uint32_t owner_auth_manifest_current_svn;
    uint32_t owner_auth_manifest_min_svn;
    uint32_t debug_policy;
    // Partition i occupies bits [2*i+1:2*i]; bits 31:8 are zero.
    // All partitions report error outside subsystem mode.
    uint32_t fe_status;
};

#define CALIPTRA_FW_INFO_DEBUG_FIRMWARE_ACTIVE (1U << 0)
#define CALIPTRA_FW_INFO_DEBUG_AUTH_MANIFEST_ACTIVE (1U << 1)
#define CALIPTRA_FW_INFO_FE_UNPROVISIONED 0U
#define CALIPTRA_FW_INFO_FE_PROVISIONED 1U
#define CALIPTRA_FW_INFO_FE_ZEROIZED 2U
#define CALIPTRA_FW_INFO_FE_ERROR 3U
#define CALIPTRA_FW_INFO_FE_STATUS_ERROR_ALL 0xFFU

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
    uint32_t svn;
};

struct caliptra_increment_pcr_reset_counter_req
{
    struct caliptra_req_header hdr;
    uint32_t index;
};

struct caliptra_quote_pcrs_req
{
    struct caliptra_req_header hdr;
    uint8_t nonce[32];
};

struct caliptra_quote_pcrs_ecc384_resp
{
    struct caliptra_resp_header hdr;
    uint8_t pcrs[32][48];
    uint8_t nonce[32];
    uint32_t reset_ctrs[32];
    uint8_t digest[48];
    uint8_t signature_r[48];
    uint8_t signature_s[48];
};

struct caliptra_quote_pcrs_mldsa87_resp
{
    struct caliptra_resp_header hdr;
    uint8_t pcrs[32][48];
    uint8_t nonce[32];
    uint32_t reset_ctrs[32];
    uint8_t digest[64];
    uint8_t signature[4628];
};

struct caliptra_get_image_info_req
{
    struct caliptra_req_header hdr;
    uint32_t fw_id;
    uint32_t flags;
};

struct caliptra_get_image_info_resp
{
    struct caliptra_resp_header hdr;
    uint32_t component_id;
    uint32_t flags;
    uint32_t image_load_address_high;
    uint32_t image_load_address_low;
    uint32_t image_staging_address_high;
    uint32_t image_staging_address_low;
    uint8_t digest[48];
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

struct caliptra_certify_key_extended_ecc384_req
{
    struct caliptra_req_header hdr;
    uint32_t flags;
    uint8_t certify_key_req[72];
};

struct caliptra_certify_key_extended_mldsa87_req
{
    struct caliptra_req_header hdr;
    uint32_t flags;
    uint32_t axi_addr_lo;
    uint32_t axi_addr_hi;
    uint32_t axi_max_size;
    uint8_t certify_key_req[72];
};

struct caliptra_certify_key_extended_resp
{
    struct caliptra_resp_header hdr;
    uint32_t certify_key_resp_size;
    uint8_t certify_key_resp[25152];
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
    uint8_t manifest[34 * 1024];
};

struct caliptra_set_owner_auth_manifest_req
{
    struct caliptra_req_header hdr;
    uint32_t manifest_size;
    uint8_t manifest[24 * 1024];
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
    uint32_t image_size;
};

struct caliptra_authorize_and_stash_resp
{
    struct caliptra_resp_header hdr;
    uint32_t auth_req_result;
};

struct caliptra_get_idev_ecc384_csr_resp
{
    struct caliptra_resp_header hdr;
    uint32_t data_size;
    uint8_t data[512];
};

struct caliptra_get_idev_mldsa87_csr_resp
{
    struct caliptra_resp_header hdr;
    uint32_t data_size;
    uint8_t data[9216];
};

struct caliptra_get_fmc_alias_ecc384_csr_resp
{
    struct caliptra_resp_header hdr;
    uint32_t data_size;
    uint8_t data[896];
};

struct caliptra_get_fmc_alias_mldsa87_csr_resp
{
    struct caliptra_resp_header hdr;
    uint32_t data_size;
    uint8_t data[9216];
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

#define SIGN_WITH_EXPORTED_MLDSA_TYPE_MU  0
#define SIGN_WITH_EXPORTED_MLDSA_TYPE_RAW 1

struct caliptra_sign_with_exported_mldsa_req
{
    struct caliptra_req_header hdr;
    uint8_t exported_cdi_handle[32];
    uint32_t sign_type;
    uint32_t tbs_size;
    uint8_t tbs[1024];
};

struct caliptra_sign_with_exported_mldsa_resp
{
    struct caliptra_resp_header hdr;
    uint8_t derived_pubkey[2592];
    uint8_t signature[4627];
    uint8_t reserved[1];
};

struct caliptra_revoke_exported_cdi_handle_req
{
    struct caliptra_req_header hdr;
    uint8_t exported_cdi_handle[32];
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

struct caliptra_install_owner_pk_hash_req
{
    struct caliptra_req_header hdr;
    uint32_t digest[12];
};

struct caliptra_install_owner_pk_hash_resp
{
    struct caliptra_resp_header hdr;
    uint32_t dpe_result;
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
#define DPE_CERT_SIZE 22 * 1024

#ifndef DPE_PROFILE
#define DPE_PROFILE DPE_PROFILE_384
#endif

#if (DPE_PROFILE == DPE_PROFILE_256)
#define DPE_ECC_SIZE 32
#endif

#if (DPE_PROFILE == DPE_PROFILE_384)
#define DPE_ECC_SIZE 48
#endif

#define DPE_ML_DSA87_PUB_KEY_SIZE 2592
#define DPE_ML_DSA87_SIG_SIZE 4627
#define DPE_ML_DSA87_MU_SIZE 64
#define DPE_ML_DSA87_RAW_MAX_SIZE 1024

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

struct dpe_certify_key_ecc384_response
{
    struct dpe_resp_hdr resp_hdr;
    uint8_t new_context_handle[DPE_HANDLE_SIZE];
    uint8_t derived_pub_key_x[DPE_ECC_SIZE];
    uint8_t derived_pub_key_y[DPE_ECC_SIZE];
    uint32_t certificate_size;
    uint8_t certificate[DPE_CERT_SIZE];
};

struct dpe_certify_key_mldsa87_response
{
    struct dpe_resp_hdr resp_hdr;
    uint8_t new_context_handle[DPE_HANDLE_SIZE];
    uint8_t derived_pub_key[DPE_ML_DSA87_PUB_KEY_SIZE];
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
    uint8_t to_be_signed[DPE_ML_DSA87_MU_SIZE];
};

// SIGN (ML-DSA-87) with DPE_SIGN_FLAG_IS_RAW set
struct dpe_sign_mldsa87_raw_cmd
{
    struct dpe_cmd_hdr cmd_hdr;
    uint8_t context_handle[DPE_HANDLE_SIZE];
    uint8_t label[48];
    uint32_t flags;
    uint32_t size;
    uint8_t raw_data[DPE_ML_DSA87_RAW_MAX_SIZE];
};

struct dpe_sign_ecc384_response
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

struct dpe_sign_mldsa87_response
{
    struct dpe_resp_hdr resp_hdr;
    uint8_t new_context_handle[DPE_HANDLE_SIZE];
    uint8_t signature[DPE_ML_DSA87_SIG_SIZE];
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

struct caliptra_invoke_dpe_mldsa87_req
{
    struct caliptra_req_header hdr;
    uint32_t flags;
    uint32_t axi_addr_lo;
    uint32_t axi_addr_hi;
    uint32_t axi_max_size;
    uint32_t data_size;
    union
    {
        struct dpe_cmd_hdr cmd_hdr;
        struct dpe_get_profile_cmd get_profile_cmd;
        struct dpe_initialize_context_cmd initialize_context_cmd;
        struct dpe_derive_context_cmd derive_context_cmd;
        struct dpe_certify_key_cmd certify_key_cmd;
        struct dpe_sign_mldsa87_cmd sign_cmd;
        struct dpe_sign_mldsa87_raw_cmd sign_raw_cmd;
        struct dpe_rotate_context_handle_cmd rotate_context_handle_cmd;
        struct dpe_destroy_context_cmd destroy_context_cmd;
        struct dpe_get_certificate_chain_cmd get_certificate_chain_cmd;
        uint8_t data[0];
    };
};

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
        struct dpe_certify_key_ecc384_response certify_key_ecc384_resp;
        struct dpe_certify_key_mldsa87_response certify_key_mldsa87_resp;
        struct dpe_sign_ecc384_response sign_ecc384_resp;
        struct dpe_sign_mldsa87_response sign_mldsa87_resp;
        struct dpe_rotate_context_handle_response rotate_context_handle_resp;
        struct dpe_destroy_context_response destroy_context_resp;
        struct dpe_get_certificate_chain_response get_certificate_chain_resp;
        uint8_t data[0];
    };
};

#define OCP_LOCK_MAX_HPKE_HANDLES 3
#define OCP_LOCK_MAX_HPKE_PUBKEY_LEN 1665
#define OCP_LOCK_WRAPPED_KEY_MAX_METADATA_LEN 32
#define OCP_LOCK_WRAPPED_KEY_MAX_INFO_LEN 256
#define OCP_LOCK_MAX_ENC_LEN 1665
#define OCP_LOCK_ENCRYPTION_ENGINE_METADATA_SIZE 20
#define OCP_LOCK_ENCRYPTION_ENGINE_AUX_SIZE 32
#define OCP_LOCK_ENCRYPTION_ENGINE_MAX_MEK_SIZE 64

struct caliptra_ocp_lock_hpke_handle
{
    uint32_t handle;
    uint32_t hpke_algorithm;
};

struct caliptra_ocp_lock_wrapped_key
{
    uint16_t key_type;
    uint16_t reserved;
    uint8_t salt[12];
    uint32_t metadata_len;
    uint32_t key_len;
    uint8_t iv[12];
    uint8_t metadata[OCP_LOCK_WRAPPED_KEY_MAX_METADATA_LEN];
    uint8_t ciphertext_and_auth_tag[80];
};

struct caliptra_ocp_lock_sealed_access_key
{
    struct caliptra_ocp_lock_hpke_handle hpke_handle;
    uint32_t access_key_len;
    uint32_t info_len;
    uint8_t info[OCP_LOCK_WRAPPED_KEY_MAX_INFO_LEN];
    uint8_t kem_ciphertext[OCP_LOCK_MAX_ENC_LEN];
    uint8_t _padding[3];
    uint8_t ak_ciphertext[48];
};

struct caliptra_ocp_lock_report_hek_metadata_req
{
    struct caliptra_req_header hdr;
    uint32_t reserved0;
    uint16_t total_slots;
    uint16_t active_slots;
    uint16_t seed_state;
    uint16_t padding0;
};

struct caliptra_ocp_lock_report_hek_metadata_resp
{
    struct caliptra_resp_header hdr;
    uint32_t flags;
    uint32_t reserved[3];
};

struct caliptra_ocp_lock_get_algorithms_resp
{
    struct caliptra_resp_header hdr;
    uint32_t reserved[4];
    uint32_t hpke_algorithms;
    uint32_t access_key_sizes;
};

struct caliptra_ocp_lock_initialize_mek_secret_req
{
    struct caliptra_req_header hdr;
    uint32_t reserved;
    uint8_t sek[32];
    uint8_t dpk[32];
};

struct caliptra_ocp_lock_initialize_mek_secret_resp
{
    struct caliptra_resp_header hdr;
    uint32_t reserved;
};

struct caliptra_ocp_lock_mix_mpk_req
{
    struct caliptra_req_header hdr;
    uint32_t reserved;
    struct caliptra_ocp_lock_wrapped_key enabled_mpk;
};

struct caliptra_ocp_lock_mix_mpk_resp
{
    struct caliptra_resp_header hdr;
    uint32_t reserved;
};

struct caliptra_ocp_lock_derive_mek_req
{
    struct caliptra_req_header hdr;
    uint32_t reserved;
    uint8_t mek_checksum[16];
    uint8_t metadata[20];
    uint8_t aux_metadata[32];
    uint32_t cmd_timeout;
};

struct caliptra_ocp_lock_derive_mek_resp
{
    struct caliptra_resp_header hdr;
    uint32_t reserved;
    uint8_t mek_checksum[16];
};

struct caliptra_ocp_lock_enumerate_hpke_handles_req
{
    struct caliptra_req_header hdr;
    uint32_t reserved;
};

struct caliptra_ocp_lock_enumerate_hpke_handles_resp
{
    struct caliptra_resp_header hdr;
    uint32_t reserved;
    uint32_t hpke_handle_count;
    struct caliptra_ocp_lock_hpke_handle hpke_handles[OCP_LOCK_MAX_HPKE_HANDLES];
};

struct caliptra_ocp_lock_rotate_hpke_key_req
{
    struct caliptra_req_header hdr;
    uint32_t reserved;
    uint32_t hpke_handle;
};

struct caliptra_ocp_lock_rotate_hpke_key_resp
{
    struct caliptra_resp_header hdr;
    uint32_t reserved;
    uint32_t hpke_handle;
};

struct caliptra_ocp_lock_generate_mek_req
{
    struct caliptra_req_header hdr;
    uint32_t reserved;
};

struct caliptra_ocp_lock_generate_mek_resp
{
    struct caliptra_resp_header hdr;
    uint32_t reserved;
    struct caliptra_ocp_lock_wrapped_key wrapped_mek;
};

struct caliptra_ocp_lock_get_hpke_pub_key_req
{
    struct caliptra_req_header hdr;
    uint32_t reserved;
    uint32_t hpke_handle;
};

struct caliptra_ocp_lock_get_hpke_pub_key_resp
{
    struct caliptra_resp_header hdr;
    uint32_t reserved;
    uint32_t pub_key_len;
    uint8_t pub_key[OCP_LOCK_MAX_HPKE_PUBKEY_LEN];
    uint8_t padding[3];
};

struct caliptra_ocp_lock_generate_mpk_req
{
    struct caliptra_req_header hdr;
    uint32_t reserved;
    uint8_t sek[32];
    uint32_t metadata_len;
    uint8_t metadata[OCP_LOCK_WRAPPED_KEY_MAX_METADATA_LEN];
    struct caliptra_ocp_lock_sealed_access_key sealed_access_key;
};

struct caliptra_ocp_lock_generate_mpk_resp
{
    struct caliptra_resp_header hdr;
    uint32_t reserved;
    struct caliptra_ocp_lock_wrapped_key wrapped_mek;
};

struct caliptra_ocp_lock_rewrap_mpk_req
{
    struct caliptra_req_header hdr;
    uint32_t reserved;
    uint8_t sek[32];
    struct caliptra_ocp_lock_wrapped_key current_locked_mpk;
    struct caliptra_ocp_lock_sealed_access_key sealed_access_key;
    uint8_t new_ak_ciphertext[48];
};

struct caliptra_ocp_lock_rewrap_mpk_resp
{
    struct caliptra_resp_header hdr;
    uint32_t reserved;
    struct caliptra_ocp_lock_wrapped_key wrapped_mek;
};

struct caliptra_ocp_lock_enable_mpk_req
{
    struct caliptra_req_header hdr;
    uint32_t reserved;
    uint8_t sek[32];
    struct caliptra_ocp_lock_sealed_access_key sealed_access_key;
    struct caliptra_ocp_lock_wrapped_key locked_mpk;
};

struct caliptra_ocp_lock_enable_mpk_resp
{
    struct caliptra_resp_header hdr;
    uint32_t reserved;
    struct caliptra_ocp_lock_wrapped_key enabled_mpk;
};

struct caliptra_ocp_lock_test_access_key_req
{
    struct caliptra_req_header hdr;
    uint32_t reserved;
    uint8_t sek[32];
    uint8_t nonce[32];
    struct caliptra_ocp_lock_wrapped_key locked_mpk;
    struct caliptra_ocp_lock_sealed_access_key sealed_access_key;
};

struct caliptra_ocp_lock_test_access_key_resp
{
    struct caliptra_resp_header hdr;
    uint32_t reserved;
    uint8_t digest[48];
};

struct caliptra_ocp_lock_get_status_resp
{
    struct caliptra_resp_header hdr;
    uint32_t reserved[4];
    uint32_t ctrl_register;
};

struct caliptra_ocp_lock_clear_key_cache_req
{
    struct caliptra_req_header hdr;
    uint32_t reserved;
    uint32_t cmd_timeout;
};

struct caliptra_ocp_lock_clear_key_cache_resp
{
    struct caliptra_resp_header hdr;
    uint32_t reserved;
};

struct caliptra_ocp_lock_unload_mek_req
{
    struct caliptra_req_header hdr;
    uint32_t reserved;
    uint8_t metadata[OCP_LOCK_ENCRYPTION_ENGINE_METADATA_SIZE];
    uint32_t cmd_timeout;
};

struct caliptra_ocp_lock_unload_mek_resp
{
    struct caliptra_resp_header hdr;
    uint32_t reserved;
};

struct caliptra_ocp_lock_load_mek_req
{
    struct caliptra_req_header hdr;
    uint32_t reserved;
    uint8_t metadata[OCP_LOCK_ENCRYPTION_ENGINE_METADATA_SIZE];
    uint8_t aux_metadata[OCP_LOCK_ENCRYPTION_ENGINE_AUX_SIZE];
    struct caliptra_ocp_lock_wrapped_key wrapped_mek;
    uint32_t cmd_timeout;
};

struct caliptra_ocp_lock_load_mek_resp
{
    struct caliptra_resp_header hdr;
    uint32_t reserved;
};



// Structs and constants can be found in caliptra-sw/api/src/mailbox.rs
#define MAX_CMB_DATA_SIZE       4096
#define CMB_SHA_CONTEXT_SIZE    200
#define SHA512_DIGEST_BYTE_SIZE 64

struct caliptra_cm_sha_init_req
{
    struct caliptra_req_header hdr;
    uint32_t hash_algorithm;
    uint32_t data_size;
    uint8_t data[MAX_CMB_DATA_SIZE];
};

struct caliptra_cm_sha_init_resp
{
    struct caliptra_resp_header hdr;
    uint8_t context[CMB_SHA_CONTEXT_SIZE];
};

struct caliptra_cm_sha_update_req
{
    struct caliptra_req_header hdr;
    uint8_t context[CMB_SHA_CONTEXT_SIZE];
    uint32_t data_size;
    uint8_t data[MAX_CMB_DATA_SIZE];
};

struct caliptra_cm_sha_update_resp
{
    struct caliptra_resp_header hdr;
    uint8_t context[CMB_SHA_CONTEXT_SIZE];
};

struct caliptra_cm_sha_final_req
{
    struct caliptra_req_header hdr;
    uint8_t context[CMB_SHA_CONTEXT_SIZE];
    uint32_t data_size;
    uint8_t data[MAX_CMB_DATA_SIZE];
};

struct caliptra_cm_sha_final_resp
{
    struct caliptra_resp_header hdr;
    uint32_t hash_size;
    uint8_t hash[SHA512_DIGEST_BYTE_SIZE];
};
