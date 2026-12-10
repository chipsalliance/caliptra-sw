// Licensed under the Apache-2.0 license
#pragma once

#include <stddef.h>
#include <stdint.h>

#include <caliptra_top_reg.h>
#include "caliptra_if.h"

#define CALIPTRA_MAILBOX_MAX_SIZE (256u * 1024u)
#define EXTERNAL_PERIPH_BASE 0x30000000

enum caliptra_mailbox_status {
    CALIPTRA_MBOX_STATUS_BUSY         = 0,
    CALIPTRA_MBOX_STATUS_DATA_READY   = 1,
    CALIPTRA_MBOX_STATUS_CMD_COMPLETE = 2,
    CALIPTRA_MBOX_STATUS_CMD_FAILURE  = 3,
};

enum caliptra_mailbox_fsm_states {
    CALIPTRA_MBOX_STATUS_FSM_IDLE           = 0,
    CALIPTRA_MBOX_STATUS_FSM_READY_FOR_CMD  = 1,
    CALIPTRA_MBOX_STATUS_FSM_READY_FOR_DATA = 2,
    CALIPTRA_MBOX_STATUS_FSM_READY_FOR_DLEN = 3,
    CALIPTRA_MBOX_STATUS_FSM_EXECUTE_SOC    = 4,
    CALIPTRA_MBOX_STATUS_FSM_EXECUTE_UC     = 6,
};

enum mailbox_command {
    OP_FIRMWARE_LOAD                 = 0x46574C44, // "FWLD"
    OP_GET_IDEV_ECC384_CERT          = 0x49444543, // "IDEC"
    OP_GET_IDEV_ECC384_INFO          = 0x49444549, // "IDEI"
    OP_POPULATE_IDEV_ECC384_CERT     = 0x49444550, // "IDEP"
    OP_GET_LDEV_ECC384_CERT          = 0x4C444556, // "LDEV"
    OP_GET_FMC_ALIAS_ECC384_CERT     = 0x43455246, // "CERF"
    OP_GET_RT_ALIAS_ECC384_CERT      = 0x43455252, // "CERR"
    OP_GET_IDEV_ECC384_CSR           = 0x49444352, // "IDCR"
    OP_GET_IDEV_MLDSA87_CERT         = 0x49444D43, // "IDMC"
    OP_GET_IDEV_MLDSA87_INFO         = 0x49444D49, // "IDMI"
    OP_POPULATE_IDEV_MLDSA87_CERT    = 0x49444D50, // "IDMP"
    OP_GET_LDEV_MLDSA87_CERT         = 0x4C444D43, // "LDMC"
    OP_GET_FMC_ALIAS_MLDSA87_CERT    = 0x434D4346, // "CMRF"
    OP_GET_RT_ALIAS_MLDSA87_CERT     = 0x434D4352, // "CMCR"
    OP_GET_IDEV_MLDSA87_CSR          = 0x49444D52, // "IDMR"
    OP_ECDSA384_VERIFY               = 0x45435632, // "ECV2"
    OP_MLDSA87_VERIFY                = 0x4D4C5632, // "MLV2"
    OP_LMS_VERIFY                    = 0x4C4D5632, // "LMV2"
    OP_STASH_MEASUREMENT             = 0x4D454153, // "MEAS"
    OP_INVOKE_ECC384_DPE_COMMAND     = 0x44504543, // "DPEC"
    OP_INVOKE_MLDSA87_DPE_COMMAND    = 0x4450454D, // "DPEM"
    OP_DISABLE_ATTESTATION           = 0x4453424C, // "DSBL"
    OP_FW_INFO                       = 0x494E464F, // "INFO"
    OP_DPE_TAG_TCI                   = 0x54514754, // "TAGT"
    OP_DPE_GET_TAGGED_TCI            = 0x47544744, // "GTGD"
    OP_INCREMENT_PCR_RESET_COUNTER   = 0x50435252, // "PCRR"
    OP_QUOTE_PCRS_ECC384             = 0x50435251, // "PCRQ"
    OP_QUOTE_PCRS_MLDSA87            = 0x5043524D, // "PCRM"
    OP_GET_PCR_LOG                   = 0x504C4F47, // "PLOG"
    OP_EXTEND_PCR                    = 0x50435245, // "PCRE"
    OP_ADD_SUBJECT_ALT_NAME          = 0x414C544E, // "ALTN"
    OP_CERTIFY_KEY_EXTENDED_ECC384   = 0x434B4558, // "CKEX"
    OP_CERTIFY_KEY_EXTENDED_MLDSA87  = 0x434B584D, // "CKXM"
    OP_FIPS_VERSION                  = 0x46505652, // "FPVR"
    OP_SELF_TEST_START               = 0x46504C54, // "FPST"
    OP_SELF_TEST_GET_RESULTS         = 0x46504C67, // "FPGR"
    OP_SHUTDOWN                      = 0x46505344, // "FPSD"
    OP_CAPABILITIES                  = 0x43415053, // "CAPS"
    OP_GET_FMC_ALIAS_ECC384_CSR      = 0x464D4352, // "FMCR"
    OP_GET_FMC_ALIAS_MLDSA87_CSR     = 0x464d4452, // "FMDR"
    OP_SET_AUTH_MANIFEST             = 0x41544D4E, // "ATMN"
    OP_SET_OWNER_AUTH_MANIFEST       = 0x4F414D4E, // "OAMN"
    OP_AUTHORIZE_AND_STASH           = 0x41545348, // "ATSH"
    OP_SIGN_WITH_EXPORTED_ECDSA      = 0x53574545, // "SWEE"
    OP_SIGN_WITH_EXPORTED_MLDSA      = 0x53574D4C, // "SWML"
    OP_REVOKE_EXPORTED_CDI_HANDLE    = 0x52564348, // "RVCH"
    OP_REALLOCATE_DPE_CONTEXT_LIMITS = 0x52435458, // "RCTX"
    OP_INSTALL_OWNER_PK_HASH         = 0x4F574E50, // "OWNP"
    OP_OCP_LOCK_REPORT_HEK_METADATA       = 0x52484D54, // "RHMT"
    OP_OCP_LOCK_GET_ALGORITHMS            = 0x47414C47, // "GALG"
    OP_OCP_LOCK_INITIALIZE_MEK_SECRET     = 0x494D4B53, // "IMKS"
    OP_OCP_LOCK_MIX_MPK                   = 0x4D4D504B, // "MMPK"
    OP_OCP_LOCK_DERIVE_MEK                = 0x444D454B, // "DMEK"
    OP_OCP_LOCK_ENUMERATE_HPKE_HANDLES    = 0x4548444C, // "EHDL"
    OP_OCP_LOCK_ROTATE_HPKE_KEY           = 0x5248504B, // "RHPK"
    OP_OCP_LOCK_GENERATE_MEK              = 0x474D454B, // "GMEK"
    OP_OCP_LOCK_GET_HPKE_PUB_KEY          = 0x4748504B, // "GHPK"
    OP_OCP_LOCK_GENERATE_MPK              = 0x474D504B, // "GMPK"
    OP_OCP_LOCK_REWRAP_MPK                = 0x52455750, // "REWP"
    OP_OCP_LOCK_ENABLE_MPK                = 0x524D504B, // "RMPK"
    OP_OCP_LOCK_TEST_ACCESS_KEY           = 0x5441434B, // "TACK"
    OP_OCP_LOCK_CLEAR_KEY_CACHE           = 0x434C4B43, // "CLKC"
    OP_OCP_LOCK_GET_STATUS                = 0x47535441, // "GSTA"
    OP_OCP_LOCK_UNLOAD_MEK                = 0x554D454B, // "UMEK"
    OP_OCP_LOCK_LOAD_MEK                  = 0x4C4D454B, // "LMEK"
    OP_CM_SHA_INIT                  = 0x434D5349, // CMSI
    OP_CM_SHA_UPDATE                = 0x434D5355, // CMSU
    OP_CM_SHA_FINAL                 = 0x434D5346, // CMSF
};

struct parcel {
    enum mailbox_command  command;
    uint8_t              *tx_buffer;
    size_t                tx_bytes;
    uint8_t              *rx_buffer;
    size_t                rx_bytes;
};

enum mailbox_results {
    SUCCESS        = 0x00000000,
    BAD_VENDOR_SIG = 0x56534947, // "VSIG"
    BAD_OWNER_SIG  = 0x4F534947, // "OSIG"
    BAD_SIG        = 0x42534947, // "BSIG"
    BAD_IMAGE      = 0x42494D47, // "BIMG"
    BAD_CHKSUM     = 0x4243484B, // "BCHK"
};

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Mailbox helper functions
 *
 * All of the below functions map to register reads and writes.
 *
 * TODO: Investigate interrupts for notification on mailbox
 *       command completion.
 */
static inline void caliptra_mbox_write(uint32_t offset, uint32_t data)
{
    caliptra_write_u32((offset + EXTERNAL_PERIPH_BASE + CALIPTRA_TOP_REG_MBOX_CSR_BASE_ADDR), data);
}

static inline uint32_t caliptra_mbox_read(uint32_t offset)
{
    uint32_t data;
    caliptra_read_u32((offset + EXTERNAL_PERIPH_BASE + CALIPTRA_TOP_REG_MBOX_CSR_BASE_ADDR), &data);
    return data;
}

static inline bool caliptra_mbox_is_lock()
{
    return (caliptra_mbox_read(MBOX_CSR_MBOX_LOCK) & MBOX_CSR_MBOX_LOCK_LOCK_MASK);
}

static inline void caliptra_mbox_write_cmd(uint32_t cmd)
{
    caliptra_mbox_write(MBOX_CSR_MBOX_CMD, cmd);
}

static inline uint32_t caliptra_mbox_read_execute()
{
    return caliptra_mbox_read(MBOX_CSR_MBOX_EXECUTE);
}

static inline void caliptra_mbox_write_execute(bool ex)
{
    caliptra_mbox_write(MBOX_CSR_MBOX_EXECUTE, ex);
}

static inline uint8_t caliptra_mbox_write_execute_busy_wait(bool ex)
{
    caliptra_mbox_write(MBOX_CSR_MBOX_EXECUTE, ex);
    uint8_t status;
    while((status = (uint8_t)(caliptra_mbox_read(MBOX_CSR_MBOX_STATUS) & MBOX_CSR_MBOX_STATUS_STATUS_MASK)) == CALIPTRA_MBOX_STATUS_BUSY)
    {
        caliptra_wait();
    }

    return status;
}

static inline uint8_t caliptra_mbox_read_status(void)
{
    return (uint8_t)(caliptra_mbox_read(MBOX_CSR_MBOX_STATUS) & MBOX_CSR_MBOX_STATUS_STATUS_MASK);
}

static inline bool caliptra_mbox_is_busy(void)
{
    return caliptra_mbox_read_status() == CALIPTRA_MBOX_STATUS_BUSY;
}

static inline uint8_t caliptra_mbox_read_status_fsm(void)
{
    return (uint8_t)((caliptra_mbox_read(MBOX_CSR_MBOX_STATUS) & MBOX_CSR_MBOX_STATUS_MBOX_FSM_PS_MASK) >> MBOX_CSR_MBOX_STATUS_MBOX_FSM_PS_LOW);
}

static inline uint32_t caliptra_mbox_read_dlen(void)
{
    return caliptra_mbox_read(MBOX_CSR_MBOX_DLEN);
}

static inline void caliptra_mbox_write_dlen(uint32_t dlen)
{
    caliptra_mbox_write(MBOX_CSR_MBOX_DLEN, dlen);
}

#ifdef __cplusplus
}
#endif
