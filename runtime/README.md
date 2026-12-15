# Caliptra Runtime Firmware v2.2

*Spec version: 1.0*

This specification describes the Caliptra Runtime Firmware.

## Changelog

v1.1:

* [LMS Signature Verification](#lms_signature_verify-new-in-11)

v1.2:

* [Manifest-Based Image Authorization](#manifest-based-image-authorization-new-in-12)

v2.0:

* Add support for passive mode (same as 1.x) and subsystem (or active) mode
* [MCU Runtime loading](#boot-and-initialization) (subsystem mode)
* [Cryptographic mailbox commands](#cryptographic-mailbox-commands-new-in-20)
* `ECDSA384_SIGNATURE_VERIFY` and `LMS_SIGNATURE_VERIFY`require the hash to be included in the message, as the SHA accelerator registers are no longer accessible outside Caliptra.

v2.1:

* [External mailbox commands](#external-mailbox-cmd)
* [Encrypted firmware support](#encrypted-firmware-support-21-subsystem-mode-only)
* [OCP LOCK v1.0 commands](#mailbox-commands-ocp-lock-v10)
* `ECDSA384_SIGNATURE_VERIFY` and `LMS_SIGNATURE_VERIFY` return a non-approved FIPS status because the caller supplies the digest.

v2.2 (development):

* Drain boot-time measurements from the [SoC stash register bank](#stash_measurement)
  into DPE and PCR31 before accepting mailbox commands; retain the runtime
  `STASH_MEASUREMENT` command.
* Add [CM_SHA_DMA](#cm_sha_dma) for PL0, subsystem-only SHA-384/SHA-512 hashing
  of AXI memory.
* Report non-authentication recovery failures as `Recovery failed`
  (`RECOVERY_STATUS` 0xC) with the failing image index, while preserving
  authentication-error reporting.
* Keep PCR0 through PCR5 [reserved](#extend_pcr), including hardware ICCM
  Current and Journey PCRs independently of Boot Flow Monitor enablement.
* Add [INCREASE_FW_SOFT_ARB_SVN](#increase_fw_soft_arb_svn) for volatile
  firmware soft anti-rollback SVN and encode 3-byte `FwSvnInfo` in
  `RT_Alias` certificate and attested CSR `tcg-dice-TcbInfo.vendorInfo`.

## Spec Opens

## Runtime Firmware environment

This section provides an overview of the Runtime Firmware environment.

### Boot and initialization

The Runtime Firmware main function SHALL perform the following on cold boot reset:

* Initialize the [DICE Protection Environment (DPE)](#dice-protection-environment-dpe)
* Initialize any SRAM structures used by Runtime Firmware
* Upload the firmware to the Manufacturer Control Unit (2.0, subsystem mode only)

#### Encrypted Firmware Support (2.1, subsystem mode only)

When ROM receives the `RI_DOWNLOAD_ENCRYPTED_FIRMWARE` command instead of `RI_DOWNLOAD_FIRMWARE`, it sets the boot mode to `EncryptedFirmware`. In this mode:

1. Runtime downloads the encrypted MCU firmware to MCU SRAM via the recovery interface
2. Runtime does **not** activate the MCU firmware immediately
3. The MCU ROM can then:
   - Import an AES key using `CM_IMPORT`
   - Decrypt the firmware in-place using `CM_AES_GCM_DECRYPT_DMA`
   - Send `ACTIVATE_FIRMWARE` with the `INITIAL_ACTIVATE` flag set, so Runtime publishes `FW_EXEC_CTRL[MCU]` without performing the hitless-update reload/verify dance (the firmware was already integrity-checked end-to-end by `RI_DOWNLOAD_ENCRYPTED_FIRMWARE` and `CM_AES_GCM_DECRYPT_DMA`). See [`ACTIVATE_FIRMWARE`](#activate_firmware) for the gating rules.
   - Trigger a warm reset; MCI releases MCU once `FW_EXEC_CTRL[MCU]` is asserted, and MCU FwBoot jumps into the decrypted firmware.

The `CM_AES_GCM_DECRYPT_DMA` command is intended to be used for the `EncryptedFirmware` boot mode and performs a SHA384 integrity check of the ciphertext before decryption, but can be used to decrypt other images as well in any boot mode.

For behavior during other types of reset, see [Runtime firmware updates](#runtime-firmware-updates).

If Runtime Firmware detects that Caliptra was reset during the execution of an operation, Runtime Firmware calls `DISABLE_ATTESTATION` because the internal state of Caliptra may be corrupted.

### Main loop

After booting, Caliptra Runtime Firmware is responsible for the following.

* Wait for mailbox interrupts. On mailbox interrupt, Runtime Firmware:
  * Reads command from mailbox
  * Executes command
  * Writes response to mailbox and sets necessary status registers
  * Sleeps until next interrupt
* On panic, Runtime Firmware:
  * Saves diagnostic information

Callers must wait until Caliptra is no longer busy to call a mailbox command.

### Command watchdog

On debug-locked devices, Runtime starts WDT1 before processing each mailbox
command with a timeout of `max(20_000_000, CPTRA_WDT_CFG)` cycles. Runtime reads
the full 64-bit configuration value; zero or a value below 20 million cycles
retains the existing 20-million-cycle minimum. Larger values extend the timeout.

The timeout covers the entire command, including DMA image hashing and any
measurement stashing. Platforms using single-DWORD DMA hashing must configure
enough time for their supported image sizes and worst-case AXI latency, plus the
remaining command processing. Runtime stops the watchdog after command
processing and while idle. The watchdog is not started on debug-unlocked devices.
This Runtime minimum does not change ROM's watchdog configuration policy.

### Fault handling

A mailbox command can fail to complete in the following ways:

* Hang or timeout, which result in the watchdog firing
* Unrecoverable panic

In both of these cases, the panic handler writes diagnostic panic information
to registers that are readable by the SoC. Firmware then undergoes an impactless reset.

The caller is expected to check status registers upon reading responses from the
mailbox.

Depending on the type of fault, the SoC may:

* Resubmit the mailbox command
* Attempt to update Runtime Firmware
* Perform a full SoC reset
* Some other SoC-specific behavior

### Drivers

Caliptra Runtime Firmware will share driver code with ROM and FMC where
possible; however, it will have its own copies of all of these drivers linked into
the Runtime Firmware binary.

## Cryptographic Mailbox Commands (new in 2.0)

Cryptographic mailbox (CM) commands are a flexible set of mailbox commands that provide access to Caliptra's cryptographic cabilities.
This is meant for offloaded key storage and use, supporting protocols like SPDM and OCP LOCK.

These commands are not meant to be high-performance as they are accessed via mailbox commands.

CM itself does not provide any storage for the keys: when generated, they are returned to the caller in encrypted form, and must be passed back to be used.

These mailbox commands provide SHA, HMAC, HKDF, AES, RNG, MLDSA, ECDSA, and ML-KEM services.

Note that while MLDSA and ECDSA keys can be imported, generated, and used in the cryptographic mailbox commands (i.e., `CM_*` commands) through CMKs, these keys are *NOT* tied DICE or DPE, so their use may be restricted for certain purposes.

MLDSA and ECDSA keys managed by DPE use the separate `ECDSA384_SIGNATURE_VERIFY`, `LMS_SIGNATURE_VERIFY`, and `MLDSA87_SIGNATURE_VERIFY` mailbox commands, which do not use the cryptographic mailbox system and are not managed by CMKs.


### References

* [SPDM 1.3.1 (DSP0274)](https://www.dmtf.org/sites/default/files/standards/documents/DSP0274_1.3.1.pdf), dated 2024-07-01.
* [OCP Attestation v1.1](https://docs.google.com/document/d/1wA0hbJdtCpcQ1NvsVsYr2IeCkwQbgC7e/edit)
* [RFC 5869 (HKDF)](https://www.rfc-editor.org/rfc/rfc5869.html)
* [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446) Section 7.4.2 & IEEE 1363 (TLS ECDH secret derivation)
* [NIST SP 800-56A Rev. 3](https://doi.org/10.6028/NIST.SP.800-56Ar3) Section 5.8 (key derivation from an ECDH shared secret)
* [NIST SP 800-56C Rev. 2](https://doi.org/10.6028/NIST.SP.800-56Cr2) Section 5 (extraction-then-expansion key derivation)
* [FIPS 140-3 Implementation Guidance](https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf) D.F and 2.4.B (key agreement methods and approved protocol KDFs)

### Contexts

Several of the methods, such as SHA and AES, support contexts so that multiple users can have in-flight requests at the same time.

The contexts contain the internal structures necessary to resume operations to support data that may exceed the size of a single mailbox command.

These contexts are intended to be opaque to the user, and SHALL be encrypted and authenticated if they contain sensitive internal data.

Runtime decrypts AES, AES-GCM, ECDH, and SHAKE256 contexts into temporary plaintext buffers guarded by `Zeroizing`. These guards wipe the buffers when the decryption helper returns, including on authentication failure. The SHAKE256 plaintext is an operation token rather than key material.

This cleanup does not change mailbox formats or command results. It covers only the temporary decryption buffers, not returned working contexts or other copies, and requires normal scope exit; it does not guarantee cleanup on an abort or reset.

### Keys

Cryptographic Mailbox Key (CMKs) are used to store keys. Certain commands generate and return a new CMK. Most commands that use CMKs will also return a new CMK, as it is necessary to track CMKs so that they are not used beyond any relevant limits for their key type.

They are returned from commands that generate keys and must be passed back to Caliptra to be used. These keys are encrypted and opaque to the mailbox caller.

Internally, the unecrypted CMKs have the following structure:

| **Name**      | **Bits** | **Description**                        |
| ------------- | -------- | -------------------------------------- |
| version       | 16       | CMK version. Currently always 1.       |
| length        | 16       | how many bits of key material are used |
| key usage     | 8        | represents which kind of key this is   |
|               |          | 0x80 marks the shared secret output by `CM_ECDH_FINISH` |
| id            | 24       | ID number                              |
| usage counter | 64       | how many times this key has been used  |
|               |          | This MAY only be tracked for AES keys  |
| key material  | 512      | bits used for the key material         |

The encrypted CMKs have the structure:

| **Name**        | **Bits** | **Description**                |
| --------------- | -------- | ------------------------------ |
| domain          | 32       | reserved                       |
| domain metadata | 128      | reserved                       |
| iv              | 96       |                                |
| ciphertext      | 640      | encrypted CMK data (see above) |
| GCM tag         | 128      |                                |

The total size of the CMK is therefore 128 bytes.

Only the encrypted CMKs will appear in mailbox messages.

The key used to encrypt the CMKs is randomized on reset, which means that CMKs cannot be used between resets.
The IV is a randomized 1-up counter that is incremented for every key created.

#### Key Usage

The internal CMK structure and several commands use a key usage tag to specify how a key can be used:

| **Value** | **Usage** |
| --------- | --------- |
| 0         | Reserved  |
| 1         | HMAC      |
| 2         | AES       |
| 3         | ECDSA     |
| 4         | MLDSA     |
| 5         | ML-KEM    |

#### Replay Prevention and Deletion

To prevent replay attacks, Caliptra will have a small table that maps a CMK's internal ID to its last known usage counters.
Whenever a CMK is used, this table is checked and updated.

This is necessary for AES-256-GCM in particular to ensure that keys are only used a certain number of times, as per [NIST SP 800-38D, Section 8.3](https://doi.org/10.6028/NIST.SP.800-38D).
Only AES-256-GCM keys need to be tracked in this table, but other keys MAY be tracked as well.

This requires 96 bits of storage per AES-256-GCM key. These can stored as a sorted list in the DCCM.

## Manifest-Based Image Authorization

Caliptra's goal is to enable integrators to meet standard security requirements for creating cryptographic identity and securely reporting measurements through DICE and DPE Certificate chains and Caliptra-owned private-public key pairs. In addition, Caliptra 1.0 provides an `ECDSA384_SIGNATURE_VERIFY` command to enable an SoC RoT to verify its own FW signatures so that it can develop an SoC secure boot using Caliptra cryptography. Caliptra 1.1 expanded the verify command to a PQC-safe `LMS_SIGNATURE_VERIFY` command. In each of these cases, it is left up to the vendor to ensure that they build a secure environment for introducing and verifying FW integrity and authenticity and then executing mutable FW.

The Caliptra Measurement manifest feature expands on Caliptra-provided secure verifier abilities. The Measurement Manifest feature provides a standard Caliptra-supported definition to enable the following use cases for integrators, vendors, and owners.

* Caliptra-Endorsed Aggregated Measured Boot
* Caliptra-Endorsed Local Verifier

Each of these abilities are tied to Caliptra Vendor and Owner FW signing keys and should be independent of any SoC RoT FW signing keys.

Manifest-based image authorization is implemented via three mailbox commands: [`SET_AUTH_MANIFEST`](#set_auth_manifest), [`SET_OWNER_AUTH_MANIFEST`](#set_owner_auth_manifest), and [`AUTHORIZE_AND_STASH`](#authorize_and_stash). A firmware ID identifies one platform firmware image and must be unique across the active vendor + owner and owner-only Image Metadata Collections. Both set commands reject a manifest containing an ID in the other active collection. Mailbox commands that look up a firmware ID select exactly one collection through bits `[2:1]` of their `flags` argument.

### Caliptra-Endorsed Aggregated Measured Boot

Aggregated Measured Boot is a verified boot where one signed manifest attests to FW integrity of many different FW measurements. The authenticity of the FW is tied to the trust in the public key signing the measurement manifest, which is endorsed by the Caliptra Vendor and/or Owner FW Keys.

### Caliptra-Endorsed Local Verifier

A local verifier provides an authentication of SoC FW by matching SoC FW measurements with measurements from the Caliptra measurement manifest. In this case, the SoC RoT still has its own FW public-key chain that is verified by the SoC RoT, but in addition the SoC RoT introduces the Caliptra Measurement Manifest, which is endorsed by the Caliptra FW key pair. Caliptra provides approval or disapproval of the measurement of any FW back to the SoC RoT. This effectively provides a multi-factor authentication of SoC FW.

The Caliptra-Endorsed Local Verifier could be required by the owner only or both the vendor and the owner.

The main difference between Caliptra-Endorsed Aggregated Measured Boot and Caliptra-Endorsed Local Verifier is if the SoC RoT is relying on the Measurement Manifest for SoC Secure Boot services as opposed as using it as an additional verification.

### SoC RoT Enforcement of Measurement Manifest

In both use cases, the SoC RoT chooses to provide the Caliptra Measurement Manifest and to enforce the result of the authorization. Caliptra 1.x is not capable of providing any enforcement of measurements for SoC FW execution.

### Caliptra Measurement Manifest Signing Keys Authenticity

Caliptra 1.0 and 1.1 do not put any requirements on how the SoC RoT ensures integrity and authenticity of SoC FW other than requiring the SoC RoT to provide a measurement to Caliptra of any SoC FW before execution. Caliptra Measurement Manifest enables the SoC RoT to perform the integrity check through Caliptra-authorized FW signing keys.

### Unique Measurement Manifest Signing Keys

In order to reduce usage of the Caliptra FW Signing keys, the measurement manifest will be signed by new key pairs: one for the owner and possibly one for the vendor. These new key pairs are endorsed once using a single signature within the Measurement Manifest, thus allowing the measurement manifest keys to be used independently of the Caliptra FW signing keys.

### Caliptra Measurement Manifest Vendor Public Key Authenticity

The Measurement Manifest MUST have an endorsement by the Caliptra Vendor Public Key. In order to fulfill this requirement, the Vendor has 2 options:

* Vendor signing required: The Vendor creates a new Measurement keypair which will sign the measurement manifest and endorses the new public key with the Caliptra FW Vendor Private Key. The signature covers both the new public key as well as the flags field which indicates that the new Measurement Key Pair will be enforced.
* Vendor signing **not** required: Vendor leaves the Vendor public key as all zeros, and clears the flag which enforces vendor signing and then endorses these fields with a signature in the Measurement Manifest. In this case, the Vendor releases ownership of enforcing any specific FW in execution.

### Caliptra Measurement Manifest Owner Public Key Authenticity

Caliptra will always verify the endorsement of the Measurement Manifest Owner Public key and require that it signed the measurement manifest.

This feature is accomplished by having the SoC send a manifest to Caliptra Runtime through the `SET_AUTH_MANIFEST` mailbox command. The manifest will include a set of hashes for the different SoC images. Later, the SOC will ask for authorization for its images from the Caliptra Runtime through the `AUTHORIZE_AND_STASH` new mailbox commands. Caliptra Runtime will authorize the image based on whether its hash was contained in the manifest.

#### Preamble

The manifest begins with the Preamble section, which contains new manifest ECC and either MLDSA or LMS public keys of the vendor and the owner. These public keys correspond to the private keys that sign the Image Metadata Collection (IMC) section. These signatures are included in the Preamble. The Caliptra firmware's private keys endorse the manifest's public keys and these endorsements (i.e., signatures) are part of the Preamble as well.

#### Image Metadata Collection (IMC)

The IMC is a collection of Image Metadata entries (IME). Each IME has a hash that matches one of the multiple SoC images. The manifest vendor and owner private keys sign the IMC. The Preamble holds the IMC signatures. The manifest IMC vendor signatures are optional and are validated only if the Flags field Bit 0 is set to 1. Up to 127 image hashes will be supported.

An authorization manifest may set the vendor-signed `DEBUG_IMAGE` flag to identify a vendor-authorized debug manifest. `DEBUG_IMAGE` requires `VENDOR_SIGNATURE_REQUIRED`, subsystem mode, asserted `SS_DEBUG_INTENT`, and clear `SS_FW_FEATURE_CFG.VENDOR_DEBUG_IMAGES_DIS`. Runtime evaluates this policy only after authenticating the firmware-vendor-signed preamble fields. Existing owner endorsement and IMC signature verification remain required.

#### Caliptra Measurement Manifest Keys Endorsement Verification Steps

When Caliptra receives the Measurement Manifest, Caliptra will:

* Verify the vendor endorsement using the Caliptra Vendor FW Public Key and compare with the vendor endorsement signature.
* If the vendor endorsement is invalid, the `SET_AUTH_MANIFEST` command will be rejected.
* If the vendor endorsement is valid, Caliptra will check if a vendor manifest measurement key is required:
    * If the key is required, Caliptra will trust the Vendor Public key that was just endorsed.
    * If the key is not required, Caliptra will not perform any more vendor verifications on this measurement manifest.
* Verify the owner endorsement using the Caliptra owner public key and compare with the owner endorsement signature.
    * If the owner endorsement is invalid, the `SET_AUTH_MANIFEST` command will be rejected.
    * Otherwise, the owner public key will be trusted and Caliptra will use it to verify the overall measurement manifest.

#### Measurement Manifest Version Number

A Measurement Manifest VN is used to ensure that some enforcement is possible if a progression of measurements is required. 32 bits of the existing unused `IDEVID_MANUF_IDENTIFIER` fuse (128 bits) can be repurposed for this. This can be accomplished by updating Caliptra's main specification to redefine the fuse definition and its usage from "Programming time" to "Field Programmable".

### Image Authorization Sequence

The diagram below illustrates how this feature is part of the Caliptra boot flow, and the order of operations needed to use the feature.

```mermaid
sequenceDiagram
    ROM->>FMC: Launch FMC
    FMC->>Runtime: Launch RT
    Runtime->>SOC: RDY_FOR_RT
    Note over Runtime,SOC: Manifest Load
    SOC->>Runtime: SET_MANIFEST
    Runtime-->>SOC: Success/Failure
    Note over Runtime,SOC: Image Authorization
    loop n times
        SOC->>Runtime: AUTHORIZE_AND_STASH
        Runtime-->>SOC: Success/Failure
    end

    Note over Runtime,SOC: DPE Attestation
    SOC->>Runtime: DPE Attestation
```

## Mailbox commands

All mailbox command codes are little endian.

*Table: Mailbox command result codes*

| **Name**         | **Value**              | Description                                          |
| ---------------- | ---------------------- | ---------------------------------------------------- |
| `SUCCESS`        | `0x0000_0000`          | Mailbox command succeeded                            |
| `BAD_VENDOR_SIG` | `0x5653_4947` ("VSIG") | Vendor signature check failed                        |
| `BAD_OWNER_SIG`  | `0x4F53_4947` ("OSIG") | Owner signature check failed                         |
| `BAD_SIG`        | `0x4253_4947` ("BSIG") | Generic signature check failure (for crypto offload) |
| `BAD_IMAGE`      | `0x4249_4D47` ("BIMG") | Malformed input image                                |
| `BAD_CHKSUM`     | `0x4243_484B` ("BCHK") | Checksum check failed on input arguments             |
| `CME_BAD_CMK`    | `0x434D_424B` ("CMBK") | Invalid CMK                                          |
| `CME_CMK_OFLW`   | `0x434D_424F` ("CMBO") | CMK has been used too many times                     |
| `CME_BAD_CTXT`   | `0x434D_4243` ("CMBC") | Bad context                                          |
| `CME_FULL`       | `0x434D_4546` ("CMEF") | Too many Cryptographic Mailbox usage counters in use |

Relevant registers:

* mbox\_csr -> COMMAND: Command code to execute.
* mbox\_csr -> DLEN: Number of bytes written to mailbox.
* CPTRA\_FW\_ERROR\_NON\_FATAL: Status code of mailbox command. Any result
  other than `SUCCESS` signifies a mailbox command failure.

Mailbox user 0xFFFF_FFFF is reserved for Caliptra internal use. All mailbox
commands from that user will fail.

### Byte order of cryptographic fields

Several mailbox commands include ECC P-384 and ML-DSA-87 public keys,
signatures, and SHA digest values stored as `[u32]` arrays.
The "big endian" / "little endian" labels in individual command tables describe
how the **standard byte representation** produced by cryptographic
tools maps to those `u32` words.

Generally, any fields specified as **little-endian** byte representation will match the standard byte representation of the cryptographic protocols, since the RISC-V processor is a little-endian processor.

#### ECC P-384 fields (big-endian words)

Each 4-byte group from the standard representation is byte-reversed on the
wire.

Example — suppose OpenSSL produces a 48-byte X coordinate starting with:

```
OpenSSL raw bytes:  AB CD EF 01  23 45 67 89  ...
                    ~~~~~~~~~~~  ~~~~~~~~~~~
Mailbox bytes:      01 EF CD AB  89 67 45 23  ...
```

In other words: split the tool output into 4-byte groups, then reverse each
group.

#### ML-DSA-87 fields (little-endian words)

No conversion is needed. Copy the raw bytes produced by an ML-DSA-87
implementation (e.g., OpenSSL 3.5+, the `fips204` crate, or the NIST reference
implementation) directly into the mailbox buffer.

```
openssl pkey output: AB CD EF 01  23 45 67 89  ...
Mailbox bytes:       AB CD EF 01  23 45 67 89  ...  (identical)
```

#### SHA digest fields (big-endian words)

Hash digests stored as `u32[N]` arrays use the same big-endian word convention
as ECC fields. Each 4-byte group of the standard hash output is byte-reversed
on the wire.

Example — suppose `openssl dgst -sha384` produces a digest starting with:

```
openssl output:     A1 B2 C3 D4  E5 F6 07 18  ...
                    ~~~~~~~~~~~  ~~~~~~~~~~~
Mailbox u32[12]:    D4 C3 B2 A1  18 07 F6 E5  ...
```

#### u8 byte-array fields (no conversion needed)

When ECC P-384 keys, signatures, or SHA digests are declared as `u8[48]` (rather
than `u32[12]`), they use standard big-endian byte order — the same format
produced by OpenSSL and other cryptographic tools. No byte-swapping is required.

For example, the `ECDSA384_SIGNATURE_VERIFY` input fields (`pub_key_x`,
`pub_key_y`, `signature_r`, `signature_s`, `hash`) and the `QUOTE_PCRS_ECC384`
output fields (`digest`, `signature_r`, `signature_s`) can be used directly with
`openssl` or OpenSSL's `BN_bin2bn()` without any conversion.

### FIRMWARE\_LOAD

The `FIRMWARE_LOAD` command is handled by both ROM and Runtime Firmware.

#### ROM behavior

On cold boot, ROM exposes the `FIRMWARE_LOAD` mailbox command to accept
the firmware image that ROM will boot. This image includes Manifest, FMC, and Runtime
firmware.

#### Runtime Firmware behavior

Caliptra Runtime Firmware also exposes the `FIRMWARE_LOAD` mailbox command for loading
impactless updates. For more information, see [Runtime Firmware updates](#runtime-firmware-updates).

Command Code: `0x4657_4C44` ("FWLD")

*Table: `FIRMWARE_LOAD` input arguments*

| **Name**  | **Type**      | **Description**
| --------  | --------      | ---------------
| data      | u8[...]       | Firmware image to load.

`FIRMWARE_LOAD` returns no output arguments.

### FIRMWARE\_VERIFY

The `FIRMWARE_VERIFY` command is used to verify a Caliptra Firmware Bundle.

Command Code: `0x4657_5652` ("FWVR")

*Table: `FIRMWARE_VERIFY` input arguments*

| **Name**  | **Type**      | **Description**
| --------  | --------      | ---------------
| data      | u8[...]       | Firmware image bundle to verify.

*Table: `FIRMWARE_VERIFY` output arguments*

| **Name** | **Type** | **Description**                                                      |
| -------------- | -------------- | -------------------------------------------------------------------------- |
| chksum         | u32            | Checksum over other output arguments, computed by Caliptra. Little endian. |
| fips_status    | u32            | Indicates if the command is FIPS approved or an error.                     |
| verify_result  | u32            | VERIFY_SUCCESS (0xDEADC0DE), VERIFY_FAILED (0x21523F21)                    |

### CAPABILITIES

Exposes a command to retrieve firmware capabilities

Command Code: `0x4341_5053` ("CAPS")

*Table: `CAPABILITIES` input arguments*

| **Name**  | **Type**      | **Description**
| --------  | --------      | ---------------
| chksum    | u32           | Checksum over other input arguments, computed by the caller. Little endian.

*Table: `CAPABILITIES` output arguments*

| **Name**      | **Type**   | **Description**
| --------      | --------   | ---------------
| chksum        | u32        | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status  | u32        | Indicates if the command is FIPS approved or an error.
| capabilities  | u8[16]     | Firmware capabilities. See table below for details.

*Table: Firmware Capabilities Flags*

| **Name**        | **Bit** | **Description**
| --------------- | ------- | ---------------
| `RT_BASE`       | 64      | Base capabilities for Caliptra Runtime v2.1.
| `RT_OCP_LOCK`   | 65      | Runtime firmware and hardware supports OCP LOCK.

### GET\_IDEV\_ECC384\_CERT

Exposes a command to reconstruct the ECC384 IDEV CERT.

Command Code: `0x4944_4543` ("IDEC")

*Table: `GET_IDEV_ECC384_CERT` input arguments*

| **Name**      | **Type**      | **Description**
| --------      | --------      | ---------------
| chksum        | u32           | Checksum over other input arguments, computed by the caller. Little endian.
| signature\_r  | u8[48]        | R portion of signature of the cert.
| signature\_s  | u8[48]        | S portion of signature of the cert.
| tbs\_size     | u32           | Size of the TBS.
| tbs           | u8[916]       | TBS, with a maximum size of 916. Only bytes up to tbs_size are used.

*Table: `GET_IDEV_ECC384_CERT` output arguments*

| **Name**      | **Type**   | **Description**
| --------      | --------   | ---------------
| chksum        | u32        | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status  | u32        | Indicates if the command is FIPS approved or an error.
| cert\_size    | u32        | Length in bytes of the cert field in use for the IDev ECC384 certificate.
| cert          | u8[1024]   | DER-encoded IDev ECC384 CERT.

### GET\_IDEV\_MLDSA87\_CERT

Exposes a command to reconstruct the MLDSA87 IDEV CERT.

Command Code: `0x4944_4D43` ("IDMC")

*Table: `GET_IDEV_MLDSA87_CERT` input arguments*

| **Name**      | **Type**      | **Description**
| --------      | --------      | ---------------
| chksum        | u32           | Checksum over other input arguments, computed by the caller. Little endian.
| tbs\_size     | u32           | Size of the TBS.
| signature     | u8[4628]      | MLDSA87 signature bytes.
| tbs           | u8[2820]      | TBS, with a maximum size of 2820. Only bytes up to tbs_size are used.

*Table: `GET_IDEV_MLDSA87_CERT` output arguments*

| **Name**      | **Type**   | **Description**
| --------      | --------   | ---------------
| chksum        | u32        | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status  | u32        | Indicates if the command is FIPS approved or an error.
| cert\_size    | u32        | Length in bytes of the cert field in use for the IDev MLDSA87 certificate.
| cert          | u8[...]    | DER-encoded IDev MLDSA87 CERT.

### POPULATE\_IDEV\_ECC384\_CERT

Exposes a command that allows the SoC to provide a DER-encoded
ECC384 IDev certificate on every boot. The ECC384 IDev certificate is added
to the start of the certificate chain.

Command Code: `0x4944_4550` ("IDEP")

*Table: `POPULATE_IDEV_ECC384_CERT` input arguments*

| **Name**     | **Type**      | **Description**
| --------     | --------      | ---------------
| chksum       | u32           | Checksum over other input arguments, computed by the caller. Little endian.
| cert\_size   | u32           | Size of the DER-encoded ECC384 IDevId certificate.
| cert         | u8[1024]      | DER-encoded ECC384 IDev CERT.

*Table: `POPULATE_IDEV_ECC384_CERT` output arguments*

| **Name**      | **Type** | **Description**
| --------      | -------- | ---------------
| chksum        | u32      | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status  | u32      | Indicates if the command is FIPS approved or an error.

### POPULATE\_IDEV\_MLDSA87\_CERT

Exposes a command that allows the SoC to provide a DER-encoded
MLDSA87 IDev certificate on every boot. The MLDSA87 IDev certificate is added
to the start of the certificate chain.

Command Code: `0x4944_4D50` ("IDMP")

*Table: `POPULATE_IDEV_MLDSA87_CERT` input arguments*

| **Name**     | **Type**      | **Description**
| --------     | --------      | ---------------
| chksum       | u32           | Checksum over other input arguments, computed by the caller. Little endian.
| cert\_size   | u32           | Size of the DER-encoded MLDSA87 IDev certificate.
| cert         | u8[8192]      | DER-encoded MLDSA87 IDev CERT.

*Table: `POPULATE_IDEV_MLDSA87_CERT` output arguments*

| **Name**      | **Type** | **Description**
| --------      | -------- | ---------------
| chksum        | u32      | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status  | u32      | Indicates if the command is FIPS approved or an error.

### GET\_IDEV\_ECC384\_INFO

Exposes a command to get the IDEVID ECC384 public key.

Command Code: `0x4944_4549` ("IDEI")

*Table: `GET_IDEV_ECC384_INFO` input arguments*

| **Name**  | **Type**      | **Description**
| --------  | --------      | ---------------
| chksum    | u32           | Checksum over other input arguments, computed by the caller. Little endian.

*Table: `GET_IDEV_ECC384_INFO` output arguments*

| **Name**      | **Type**   | **Description**
| --------      | --------   | ---------------
| chksum        | u32        | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status  | u32        | Indicates if the command is FIPS approved or an error.
| idev\_pub\_x  | u8[48]     | X portion of ECDSA IDevId key.
| idev\_pub\_y  | u8[48]     | Y portion of ECDSA IDevId key.

### GET\_IDEV\_MLDSA87\_INFO

Exposes a command to get the IDEVID MLDSA87 public key.

Command Code: `0x4944_4D49` ("IDMI")

*Table: `GET_IDEV_MLDSA87_INFO` input arguments*

| **Name**  | **Type**      | **Description**
| --------  | --------      | ---------------
| chksum    | u32           | Checksum over other input arguments, computed by the caller. Little endian.

*Table: `GET_IDEV_MLDSA87_INFO` output arguments*

| **Name**       | **Type**   | **Description**
| --------       | --------   | ---------------
| chksum         | u32        | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status   | u32        | Indicates if the command is FIPS approved or an error.
| idev\_pub\_key | u8[2592]   | MLDSA IDevId public key.

### GET\_LDEV\_ECC384\_CERT

Exposes a command to get an LDevID ECC384 certificate signed by ECC384 IDevID private key.

Command Code: `0x4C44_4556` ("LDEV")

*Table: `GET_LDEV_ECC384_CERT` input arguments*

| **Name**  | **Type**      | **Description**
| --------  | --------      | ---------------
| chksum    | u32           | Checksum over other input arguments, computed by the caller. Little endian.

*Table: `GET_LDEV_ECC384_CERT` output arguments*

| **Name**      | **Type**   | **Description**
| --------      | --------   | ---------------
| chksum        | u32        | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status  | u32        | Indicates if the command is FIPS approved or an error.
| data\_size    | u32        | Length in bytes of the valid data in the data field.
| data          | u8[...]    | DER-encoded ECC384 LDevID certificate.

### GET\_LDEV\_MLDSA87\_CERT

Exposes a command to get an LDevID MLDSA87 certificate signed by MLDSA87 IDevID private key.

Command Code: `0x4C44_4D43` ("LDMC")

*Table: `GET_LDEV_MLDSA87_CERT` input arguments*

| **Name**  | **Type**      | **Description**
| --------  | --------      | ---------------
| chksum    | u32           | Checksum over other input arguments, computed by the caller. Little endian.

*Table: `GET_LDEV_MLDSA87_CERT` output arguments*

| **Name**      | **Type**   | **Description**
| --------      | --------   | ---------------
| chksum        | u32        | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status  | u32        | Indicates if the command is FIPS approved or an error.
| data\_size    | u32        | Length in bytes of the valid data in the data field.
| data          | u8[...]    | DER-encoded MLDSA87 LDevID certificate.

### GET\_FMC\_ALIAS\_ECC384\_CERT

Exposes a command to get a FMC alias ECC384 certificate signed by the ECC384 LDevID private key.

Command Code: `0x4345_5246` ("CERF")

*Table: `GET_FMC_ALIAS_ECC384_CERT` input arguments*

| **Name**  | **Type**      | **Description**
| --------  | --------      | ---------------
| chksum    | u32           | Checksum over other input arguments, computed by the caller. Little endian.

*Table: `GET_FMC_ALIAS_ECC384_CERT` output arguments*

| **Name**      | **Type**   | **Description**
| --------      | --------   | ---------------
| chksum        | u32        | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status  | u32        | Indicates if the command is FIPS approved or an error.
| data\_size    | u32        | Length in bytes of the valid data in the data field.
| data          | u8[...]    | DER-encoded FMC alias ECC384 certificate.

### GET\_FMC\_ALIAS\_MLDSA87\_CERT

Exposes a command to get a FMC alias MLDSA87 certificate signed by the MLDSA87 LDevID private key.

Command Code: `0x434D_4346` ("CMCF")

*Table: `GET_FMC_ALIAS_MLDSA87_CERT` input arguments*

| **Name**  | **Type**      | **Description**
| --------  | --------      | ---------------
| chksum    | u32           | Checksum over other input arguments, computed by the caller. Little endian.

*Table: `GET_FMC_ALIAS_MLDSA87_CERT` output arguments*

| **Name**      | **Type**   | **Description**
| --------      | --------   | ---------------
| chksum        | u32        | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status  | u32        | Indicates if the command is FIPS approved or an error.
| data\_size    | u32        | Length in bytes of the valid data in the data field.
| data          | u8[...]    | DER-encoded FMC alias MLDSA87 certificate.

### GET\_RT\_ALIAS\_ECC384\_CERT

Exposes a command to get a Runtime alias ECC384 certificate signed by the ECC384 FMC alias private key.

Command Code: `0x4345_5252` ("CERR")

*Table: `GET_RT_ALIAS_ECC384_CERT` input arguments*

| **Name**  | **Type**      | **Description**
| --------  | --------      | ---------------
| chksum    | u32           | Checksum over other input arguments, computed by the caller. Little endian.

*Table: `GET_RT_ALIAS_ECC384_CERT` output arguments*

| **Name**      | **Type**   | **Description**
| --------      | --------   | ---------------
| chksum        | u32        | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status  | u32        | Indicates if the command is FIPS approved or an error.
| data\_size    | u32        | Length in bytes of the valid data in the data field.
| data          | u8[...]    | DER-encoded Runtime alias ECC384 certificate.

Starting in Caliptra 2.2, the certificate's `tcg-dice-TcbInfo` extension carries a 3-byte `vendorInfo` (`FwSvnInfo`) payload encoding `[fw_min_svn, fw_fuse_svn, fw_soft_arb_svn]`, where `fw_soft_arb_svn` is `0` when soft anti-rollback SVN is inactive or unsupported by ROM.

### GET\_RT\_ALIAS\_MLDSA87\_CERT

Exposes a command to get a Runtime alias MLDSA87 certificate signed by the MLDSA87 FMC alias private key.

Command Code: `0x434D_4352` ("CMCR")

*Table: `GET_RT_ALIAS_MLDSA87_CERT` input arguments*

| **Name**  | **Type**      | **Description**
| --------  | --------      | ---------------
| chksum    | u32           | Checksum over other input arguments, computed by the caller. Little endian.

*Table: `GET_RT_ALIAS_MLDSA87_CERT` output arguments*

| **Name**      | **Type**   | **Description**
| --------      | --------   | ---------------
| chksum        | u32        | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status  | u32        | Indicates if the command is FIPS approved or an error.
| data\_size    | u32        | Length in bytes of the valid data in the data field.
| data          | u8[...]    | DER-encoded Runtime alias MLDSA87 certificate.

Starting in Caliptra 2.2, the certificate's `tcg-dice-TcbInfo` extension carries the same 3-byte `vendorInfo` (`FwSvnInfo`) payload (`[fw_min_svn, fw_fuse_svn, fw_soft_arb_svn]`) as `GET_RT_ALIAS_ECC384_CERT`.

### ECDSA384\_SIGNATURE\_VERIFY

Verifies an ECDSA P-384 signature. The hash to be verified is taken from the input (new in 2.0).

In the event of an invalid signature, the mailbox command will report CMD_FAILURE
and the cause will be logged as a non-fatal error.

Command Code: `0x4543_5632` ("ECV2")

*Table: `ECDSA384_SIGNATURE_VERIFY` input arguments*

| **Name**     | **Type** | **Description**
| --------     | -------- | ---------------
| chksum       | u32      | Checksum over other input arguments, computed by the caller. Little endian.
| pub\_key\_x  | u8[48]   | X portion of ECDSA verification key.
| pub\_key\_y  | u8[48]   | Y portion of ECDSA verification key.
| signature\_r | u8[48]   | R portion of signature to verify.
| signature\_s | u8[48]   | S portion of signature to verify.
| hash         | u8[48]   | SHA384 digest to verify.

*Table: `ECDSA384_SIGNATURE_VERIFY` output arguments*

| **Name**      | **Type** | **Description**
| --------      | -------- | ---------------
| chksum        | u32      | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status  | u32      | `FIPS_NOT_APPROVED_USER_SUPPLIED_DIGEST`, because the caller supplies the digest.

### LMS\_SIGNATURE\_VERIFY

Verifies an LMS signature. The hash to be verified is taken from the input (new in 2.0).

In the event of an invalid signature, the mailbox command will report CMD_FAILURE
and the cause will be logged as a non-fatal error.

The supported parameter set is limited to those used for the caliptra image signature:
*Table: LMS parameters*
| **Param Name**        | **Value** | **Description**
| --------------        | --------- | ---------------
| LMS algorithm type    | 12        | 12 = LmsSha256N24H15
| LM-OTS algorithm type | 7         | 7 = LmotsSha256N24W4
| n                     | 24        | Bytes of output from sha256/192 hash function
| w                     | 4         | Width (in bits) of the Winternitz coefficient
| h                     | 15        | Height of the tree

Command Code: `0x4C4D_5632` ("LMV2")

*Table: `LMS_SIGNATURE_VERIFY` input arguments*

| **Name**              | **Type** | **Description**
| --------              | -------- | ---------------
| chksum                | u32      | Checksum over other input arguments, computed by the caller. Little endian.
| pub\_key\_tree\_type  | u8[4]    | LMS public key algorithm type. Must equal 12.
| pub\_key\_ots\_type   | u8[4]    | LM-OTS algorithm type. Must equal 7.
| pub\_key\_id          | u8[16]   | "I" Private key identifier
| pub\_key\_digest      | u8[24]   | "T[1]" Public key hash value
| signature\_q          | u8[4]    | Leaf of the Merkle tree where the OTS public key appears
| signature\_ots        | u8[1252] | LM-OTS signature
| signature\_tree\_type | u8[4]    | LMS signature Algorithm type. Must equal 12.
| signature\_tree\_path | u8[360]  | Path through the tree from the leaf associated with the LM-OTS signature to the root
| hash                  | u8[48]   | SHA384 digest to verify.

*Table: `LMS_SIGNATURE_VERIFY` output arguments*

| **Name**    | **Type** | **Description**
| --------    | -------- | ---------------
| chksum      | u32      | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status | u32      | `FIPS_NOT_APPROVED_USER_SUPPLIED_DIGEST`, because the caller supplies the digest.

### MLDSA87_SIGNATURE_VERIFY

Verifies the signature against the message and MLDSA-87 public key.

The public key and signature formats are described in [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).

The command will only return a success if the signature is valid.

Command Code: `0x4D4C_5632` ("MLV2")

*Table: `MLDSA87_SIGNATURE_VERIFY` input arguments*
| **Name**  | **Type**     | **Description**    |
| --------- | ------------ | ------------------ |
| chksum    | u32          |                    |
| pub_key   | u8[2592]     | Public key         |
| signature | u8[4627]     | Signature to check |
| padding   | u8[1]        |                    |
| data len  | u32          | Length of message  |
| data      | u8[data len] | Message to check   |


*Table: `MLDSA87_SIGNATURE_VERIFY` output arguments*
| **Name**    | **Type** | **Description**            |
| ----------- | -------- | -------------------------- |
| chksum      | u32      |                            |
| fips_status | u32      | FIPS approved or an error  |


### STASH\_MEASUREMENT

Makes a measurement into the DPE default context. This command is intended for
callers who update infrequently and cannot tolerate a changing DPE API surface.

* Call the DPE DeriveContext command with the DefaultContext in the locality of
  the PL0 PAUSER.
* Extend the measurement into PCR31 (`PCR_ID_STASH_MEASUREMENT`).
* **Note**: This command can only be called in the locality of the PL0 PAUSER.

On 2.2, boot-time measurements are submitted through the SoC stash register bank
instead of the ROM mailbox. The SoC fills slots sequentially, locks each populated
slot, then asserts `END_STASH`. When debug is locked, runtime guards its wait
with the watchdog. It drains the locked slots into DPE and PCR31, then locks the
bank before accepting mailbox commands. Non-sequential locked slots are rejected
as an invalid bank status.
Subsystem boot measurements can already have extended PCR31 before this drain;
PCR31 must not be assumed to start at zero when the bank is processed.

Command Code: `0x4D45_4153` ("MEAS")

*Table: `STASH_MEASUREMENT` input arguments*

| **Name**     | **Type** | **Description**
| --------     | -------- | ---------------
| chksum       | u32      | Checksum over other input arguments, computed by the caller. Little endian.
| metadata     | u8[4]    | 4-byte measurement identifier.
| measurement  | u8[48]   | Data to measure into DPE.
| context      | u8[48]   | Context field for `svn`; e.g., a hash of the public key that authenticated the SVN.
| svn          | u32      | SVN passed to the DPE to be used in the derived child.

*Table: `STASH_MEASUREMENT` output arguments*

| **Name**      | **Type** | **Description**
| --------      | -------- | ---------------
| chksum        | u32      | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status  | u32      | Indicates if the command is FIPS approved or an error.
| dpe\_result   | u32      | Result code of DPE DeriveContext command. Little endian.

### DISABLE\_ATTESTATION

Disables attestation by erasing the CDI and DICE key. This command is intended
for callers who update infrequently and cannot tolerate a changing DPE API
surface. It is intended for situations where Caliptra firmware cannot be loaded
and the SoC must proceed with boot.

Upon receipt of this command, Caliptra's current CDI is replaced with zeroes,
and the associated DICE key is re-derived from the zeroed CDI.

This command is intended to allow the SoC to continue booting for diagnostic
and error reporting. All attestations produced in this mode are expected to
fail certificate chain validation. Caliptra MUST undergo a cold reset in order
to re-enable attestation.

Command Code: `0x4453_424C` ("DSBL")

*Table: `DISABLE_ATTESTATION` input arguments*

| **Name**  | **Type**      | **Description**
| --------  | --------      | ---------------
| chksum    | u32           | Checksum over other input arguments, computed by the caller. Little endian.

*Table: `DISABLE_ATTESTATION` output arguments*

| **Name**      | **Type** | **Description**
| --------      | -------- | ---------------
| chksum        | u32      | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status  | u32      | Indicates if the command is FIPS approved or an error.

### INVOKE\_DPE\_ECC384

Invokes a serialized EC-P384 DPE profile command.

Command Code: `0x4450_4543` ("DPEC")

*Table: `INVOKE_DPE_ECC384` input arguments*

| **Name**     | **Type**      | **Description**
| --------     | --------      | ---------------
| chksum       | u32           | Checksum over other input arguments, computed by the caller. Little endian.
| data\_size   | u32           | Length in bytes of the valid data in the data field.
| data         | u8[...]       | DPE command structure as defined in the DPE iRoT profile.

*Table: `INVOKE_DPE_ECC384` output arguments*

| **Name**      | **Type**      | **Description**
| --------      | --------      | ---------------
| chksum        | u32           | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status  | u32           | Indicates if the command is FIPS approved or an error.
| data\_size    | u32           | Length in bytes of the valid data in the data field.
| data          | u8[...]       | DPE response structure as defined in the DPE iRoT profile.

### INVOKE\_DPE\_MLDSA87

Invokes a serialized ML-DSA-87 DPE profile command. In subsystem mode a response
can be DMA'ed to an external address. This is especially useful for large
commands like `CertifyKey` or `DeriveContext` when exporting a CDI. Both of
these responses contain a potentially large certificate/CSR. To use this
feature, set the `EXTERNAL_AXI_RESPONSE` in `flags` and set the corresponding
AXI address and size fields. The response over the mailbox will only contain a
mailbox header (`chksum` and `fips_status`). The full response including the
mailbox header will be found at the given address.

**Important restrictions for `EXTERNAL_AXI_RESPONSE` flag use:**
- This command is only available in subsystem mode, as DMA is only available in subsystem.
- This command is only available for MCU.

Command Code: `0x4450_454D` ("DPEM")

*Table: `INVOKE_DPE_MLDSA87` input arguments*

| **Name**       | **Type** | **Description**                                                             |
| -------------- | -------- | --------------------------------------------------------------------------- |
| chksum         | u32      | Checksum over other input arguments, computed by the caller. Little endian. |
| flags          | u32      | Flags to give configurations of the command.                                |
| axi\_addr\_lo  | u32      | Lower word of the destination physical address.                             |
| axi\_addr\_hi  | u32      | Upper word of the destination physical address.                             |
| axi\_max\_size | u32      | Maximum DMA response size.                                                  |
| data\_size     | u32      | Length in bytes of the valid data in the data field.                        |
| data           | u8[...]  | DPE command structure as defined in the DPE iRoT profile.                   |

*Table: `INVOKE_DPE_MLDSA87` input flags*

| **Name**                | **Value** |
| ----------------------- | --------- |
| EXTERNAL\_AXI\_RESPONSE | 1 << 31   |

*Table: `INVOKE_DPE_MLDSA87` output arguments*

| **Name**      | **Type**      | **Description**
| --------      | --------      | ---------------
| chksum        | u32           | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status  | u32           | Indicates if the command is FIPS approved or an error.
| data\_size    | u32           | Length in bytes of the valid data in the data field.
| data          | u8[...]       | DPE response structure as defined in the DPE iRoT profile.

### QUOTE\_PCRS\_ECC384

Generates a signed quote over all Caliptra hardware PCRs using the Caliptra PCR ECC384 quoting key.
All PCR values are hashed together with the nonce to produce the quote.

Command Code: `0x5043_5251` ("PCRQ")

*Table: `QUOTE_PCRS_ECC384` input arguments*

| **Name**     | **Type**      | **Description**
| --------     | --------      | ---------------
| chksum       | u32           | Checksum over other input arguments, computed by the caller. Little endian.
| nonce        | u8[32]        | Caller-supplied nonce to be included in signed data.

PcrValue is defined as u8[48]

*Table: `QUOTE_PCRS_ECC384` output arguments*

| **Name**           | **Type**     | **Description**
| --------           | --------     | ---------------
| chksum             | u32          | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status       | u32          | Indicates if the command is FIPS approved or an error.
| PCRs               | PcrValue[32] | Values of all PCRs.
| nonce              | u8[32]       | Return the nonce used as input for convenience.
| reset\_ctrs        | u32[32]      | Reset counters for all PCRs.
| digest             | u8[48]       | Return the lower 48 bytes of SHA2-512 digest over the PCR values and the nonce. See note below.
| signature\_r       | u8[48]       | ECC P-384 R portion of the signature over the `ecc_digest`. </br> The dedicated PCR signing ECC P-384 private key stored in Key Vault slot 7 is utilized for the signing operation.
| signature\_s       | u8[48]       | ECC P-384 S portion of the signature over the `ecc_digest`.
| pub\_key\_x        | u8[48]       | P-384 signing public-key affine X coordinate in big-endian byte order.
| pub\_key\_y        | u8[48]       | P-384 signing public-key affine Y coordinate in big-endian byte order.

**Hashed data:** The SHA2-512 input is the 32 PCR values as returned in `PCRs`,
PCR0 first, followed by the nonce with its eight 4-byte words in reverse order.
The bytes within each word keep their order. For example, for the nonce
`00 01 02 03  04 05 06 07  ...  1C 1D 1E 1F`, the 32 bytes hashed after the PCRs
are `1C 1D 1E 1F  18 19 1A 1B  ...  04 05 06 07  00 01 02 03`.

### QUOTE\_PCRS\_MLDSA87

Generates a signed quote over all Caliptra hardware PCRs that are using the Caliptra PCR Mldsa87 quoting key.
All PCR values are hashed together with the nonce to produce the quote.

Command Code: `0x5043_524D` ("PCRM")

*Table: `QUOTE_PCRS_MLDSA87` input arguments*

| **Name**     | **Type**      | **Description**
| --------     | --------      | ---------------
| chksum       | u32           | Checksum over other input arguments, computed by the caller. Little endian.
| nonce        | u8[32]        | Caller-supplied nonce to be included in signed data.

PcrValue is defined as u8[48]

*Table: `QUOTE_PCRS_MLDSA87` output arguments*

| **Name**           | **Type**     | **Description**
| --------           | --------     | ---------------
| chksum             | u32          | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status       | u32          | Indicates if the command is FIPS approved or an error.
| PCRs               | PcrValue[32] | Values of all PCRs.
| nonce              | u8[32]       | Return the nonce used as input for convenience.
| reset\_ctrs        | u32[32]      | Reset counters for all PCRs.
| digest             | u8[64]       | SHA2-512 digest over the PCR values and the nonce, in DWORD-reversed order with per-word byte swap. See note below.
| signature          | u8[4628]     | MLDSA-87 signature over the `digest` (4627 bytes + 1 Reserved byte). </br> The dedicated PCR signing MLDSA seed stored in Key Vault slot 8 is utilized to generate the private key, which is subsequently used for the signing operation.
| pub\_key           | u8[2592]     | Canonical ML-DSA-87 signing public key in the FIPS 204 encoding.

**Digest byte order:** The `digest` field has two transformations applied relative
to the standard `openssl dgst -sha512` output: (1) the 16 u32 words are in
reversed order, and (2) the bytes within each word are reversed. For example, if
`openssl dgst -sha512` produces `A1 B2 C3 D4  E5 F6 07 18  ...  P1 P2 P3 P4`,
the mailbox response contains `P4 P3 P2 P1  ...  18 07 F6 E5  D4 C3 B2 A1`.

To **independently recompute** this digest from PCR values and nonce, compute the
SHA2-512 hash over the same data as [QUOTE_PCRS_ECC384](#quote_pcrs_ecc384)
(the nonce is hashed with its 4-byte words in reverse order), then apply two steps:

```
openssl dgst -sha512 output (64 bytes, shown as 16 four-byte groups):
  A1 B2 C3 D4 | E5 F6 07 18 | ... | M1 M2 M3 M4 | P1 P2 P3 P4

Step 1 — reverse the bytes within each 4-byte group:
  D4 C3 B2 A1 | 18 07 F6 E5 | ... | M4 M3 M2 M1 | P4 P3 P2 P1

Step 2 — reverse the order of all 16 groups:
  P4 P3 P2 P1 | M4 M3 M2 M1 | ... | 18 07 F6 E5 | D4 C3 B2 A1
  ^^^^^^^^^^^^                                       ^^^^^^^^^^^^
  (last group from Step 1 is now first)    (first group is now last)

Mailbox digest = result of Step 2
```

To **verify the signature** with an external tool such as OpenSSL, pass the `digest`
bytes as-is as the pre-hashed message to ML-DSA-87 verification — no conversion
is needed because the signature was computed over these exact bytes.

### PCR signing public-key certificate binding

The matching ECC and MLDSA FMC Alias certificates carry non-critical extensions
with OIDs `1.3.6.1.4.1.42623.2.1` and `1.3.6.1.4.1.42623.2.2`, respectively.
Each value is a DER OCTET STRING containing a 48-byte SHA-384 public-key binding
digest. The 2.2 binding format fixes version to 1 and flags to 0; these constants
are not returned in each quote. Verifiers compute:

```
SHA384("CALIPTRA_PCR_SIGNING_PUBLIC_KEY_ECC384" || 1_u32_be ||
  0_u32_be || pub_key_x || pub_key_y)

SHA384("CALIPTRA_PCR_SIGNING_PUBLIC_KEY_MLDSA87" || 1_u32_be ||
  0_u32_be || pub_key)
```

Before accepting a quote, a verifier **must** validate the FMC Alias certificate
chain, recompute the applicable digest from the public key returned with the
quote, and compare it with the matching certificate extension. These
cryptographic checks remain authoritative across reset and debug states.

PCR keys are provisioned only by ROM during cold boot and remain write/use-locked
and unchanged across all update resets and protected warm resets. PCR quoting
after debug-unlocked warm reset is unspecified: the keys may have been wiped,
and FMC never regenerates them.
FMC Alias private keys are regenerated from retained FMC CDI
and erased before Runtime handoff; that lifecycle does not rotate the PCR keys
or move quote verification to the RT Alias identity.

### EXTEND\_PCR

Extends a Caliptra hardware PCR. This command is restricted to the PL0 PAUSER.
PCR0 through PCR5 are reserved and cannot be extended with this command. PCR4
and PCR5 are the hardware ICCM Current and Journey measurements, independent of
boot-flow monitoring. Requests targeting reserved PCRs return
`RUNTIME_PCR_RESERVED`; quote operations still include their values. PCR31 is
available to PL0 for MCU-managed SoC firmware measurements.

Command Code: `0x5043_5245` ("PCRE")

*Table: `EXTEND_PCR` input arguments*

| **Name**     | **Type**      | **Description**
| --------     | --------      | ---------------
| chksum       | u32           | Checksum over other input arguments, computed by the caller. Little endian.
| index        | u32           | Index of the PCR to extend.
| value        | u8[..]        | Value to extend into the PCR at `index`.

*Table: `EXTEND_PCR` output arguments*

| **Name**      | **Type** | **Description**
| --------      | -------- | ---------------
| chksum        | u32      | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status  | u32      | Indicates if the command is FIPS approved or an error.

Note that extensions made into Caliptra's PCRs are _not_ appended to Caliptra's internal PCR log.

### GET\_PCR\_LOG

Gets Caliptra's internal PCR log.

Command Code: `0x504C_4F47` ("PLOG")

*Table: `GET_PCR_LOG` input arguments*

| **Name**  | **Type**      | **Description**
| --------  | --------      | ---------------
| chksum    | u32           | Checksum over other input arguments, computed by the caller. Little endian.

*Table: `GET_PCR_LOG` output arguments*

| **Name**      | **Type**   | **Description**
| --------      | --------   | ---------------
| chksum        | u32        | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status  | u32        | Indicates if the command is FIPS approved or an error.
| data\_size    | u32        | Length in bytes of the valid data in the data field.
| data          | u8[...]    | Internal PCR event log.

See [pcr\_log.rs](../drivers/src/pcr_log.rs) for the format of the log.

Note: the log contents reflect PCR extensions that are made autonomously by Caliptra during boot. The log contents
are not preserved across cold or update resets. Callers who wish to verify PCRs that are autonomously
extended during update reset should cache the log before triggering an update reset.

### INCREMENT\_PCR\_RESET\_COUNTER

Increments the reset counter for a PCR.

Command Code: `0x5043_5252` ("PCRR")

*Table: `INCREMENT_PCR_RESET_COUNTER` input arguments*

| **Name**     | **Type**      | **Description**
| --------     | --------      | ---------------
| chksum       | u32           | Checksum over other input arguments, computed by the caller. Little endian.
| index        | u32           | Index of the PCR for which to increment the reset counter.

*Table: `INCREMENT_PCR_RESET_COUNTER` output arguments*

| **Name**      | **Type** | **Description**
| --------      | -------- | ---------------
| chksum        | u32      | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status  | u32      | Indicates if the command is FIPS approved or an error.

### DPE\_TAG\_TCI

Associates a unique tag with a DPE context.

Command Code: `0x5451_4754` ("TAGT")

*Table: `DPE_TAG_TCI` input arguments*

| **Name**     | **Type**      | **Description**
| --------     | --------      | ---------------
| chksum       | u32           | Checksum over other input arguments, computed by the caller. Little endian.
| handle       | u8[16]        | DPE context handle.
| tag          | u32           | A unique tag that the handle will be associated with.

*Table: `DPE_TAG_TCI` output arguments*

| **Name**      | **Type** | **Description**
| --------      | -------- | ---------------
| chksum        | u32      | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status  | u32      | Indicates if the command is FIPS approved or an error.

### DPE\_GET\_TAGGED\_TCI

Retrieves the TCI measurements corresponding to the tagged DPE context.

NOTE: Additional fields and info may be appended to the response in subsequent FW
versions. Appending changes the response length and therefore its checksum, so
the caller and firmware are expected to be updated in lockstep.

Command Code: `0x4754_4744` ("GTGD")

*Table: `DPE_GET_TAGGED_TCI` input arguments*

| **Name**     | **Type**      | **Description**
| --------     | --------      | ---------------
| chksum       | u32           | Checksum over other input arguments, computed by the caller. Little endian.
| tag          | u32           | A unique tag corresponding to a DPE context.

*Table: `DPE_GET_TAGGED_TCI` output arguments*

| **Name**         | **Type**  | **Description**
| --------         | --------  | ---------------
| chksum           | u32       | Checksum over other input arguments, computed by the caller. Little endian.
| fips\_status     | u32       | Indicates if the command is FIPS approved or an error.
| tci\_cumulative  | u8[48]    | Hash of all of the input data provided to the context.
| tci\_current     | u8[48]    | Most recent measurement made into the context.
| svn              | u32       | Security Version Number of the tagged DPE context.

### FW\_INFO

Retrieves information about the current Runtime Firmware, FMC, and ROM.

NOTE: Additional fields and info may be appended to the response in subsequent FW versions.

Command Code: `0x494E_464F` ("INFO")

*Table: `FW_INFO` input arguments*

| **Name** | **Type** | **Description**                                                             |
| -------- | -------- | --------------------------------------------------------------------------- |
| chksum   | u32      | Checksum over other input arguments, computed by the caller. Little endian. |

*Table: `FW_INFO` output arguments*

| **Name**                    | **Type** | **Description**                                                                                                                                     |
| --------------------------- | -------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| chksum                      | u32      | Checksum over other input arguments, computed by the caller. Little endian.                                                                         |
| fips\_status                | u32      | Indicates if the command is FIPS approved or an error.                                                                                              |
| pl0_pauser                  | u32      | PAUSER with PL0 privileges (from image header).                                                                                                     |
| firmware_svn                | u32      | Firmware SVN.                                                                                                                                       |
| min_firmware_svn            | u32      | Min Firmware SVN.                                                                                                                                   |
| cold_boot_fw_svn            | u32      | Cold-boot Firmware SVN.                                                                                                                             |
| attestation_disabled        | u32      | State of attestation disable.                                                                                                                       |
| rom_revision                | u8[20]   | Revision (Git commit ID) of ROM build.                                                                                                              |
| fmc_revision                | u8[20]   | Revision (Git commit ID) of FMC build.                                                                                                              |
| runtime_revision            | u8[20]   | Revision (Git commit ID) of runtime build.                                                                                                          |
| rom_sha256_digest           | u32[8]   | Digest of ROM binary. See [Byte order of cryptographic fields](#byte-order-of-cryptographic-fields).                                                |
| fmc_sha384_digest           | u32[12]  | Digest of FMC binary. See [Byte order of cryptographic fields](#byte-order-of-cryptographic-fields).                                                |
| runtime_sha384_digest       | u32[12]  | Digest of runtime binary. See [Byte order of cryptographic fields](#byte-order-of-cryptographic-fields).                                            |
| owner_pub_key_hash          | u32[12]  | Hash of the owner public keys provided in the image bundle manifest. See [Byte order of cryptographic fields](#byte-order-of-cryptographic-fields). |
| authman_sha384_digest       | u32[12]  | Hash of the authorization manifest provided by SET_AUTH_MANIFEST. See [Byte order of cryptographic fields](#byte-order-of-cryptographic-fields).    |
| most_recent_fw_error        | u32      | Most recent FW non-fatal error (shows current non-fatal error if non-zero)                                                                          |
| vendor_pub_key_hash         | u32[12]  | Hash of the vendor public key used to verify firmware. **Only present in FW 2.0.2+ and 2.1.1+.**                                                    |
| image_manifest_pqc_type     | u32      | PQC key type from image manifest. **Only present in FW 2.0.2+ and 2.1.1+.**                                                                         |
| vendor_ecc384_pub_key_index | u32      | Index of the vendor ECC public key used for verification. **Only present in FW 2.0.2+ and 2.1.1+.**                                                 |
| vendor_pqc_pub_key_index    | u32      | Index of the vendor PQC public key used for verification. **Only present in FW 2.0.2+ and 2.1.1+.**                                                 |
| soc_manifest_current_svn    | u32      | SVN of the authorization manifest accepted by `SET_AUTH_MANIFEST`, or zero if none has been accepted.                                              |
| soc_manifest_min_svn        | u32      | Numeric minimum SoC manifest SVN in `FUSE_SOC_MANIFEST_SVN[0]`, enforced by `SET_AUTH_MANIFEST` when anti-rollback checks are enabled.               |
| owner_auth_manifest_current_svn | u32   | SVN of the owner authorization manifest accepted by `SET_OWNER_AUTH_MANIFEST`, or zero if none has been accepted.                                  |
| owner_auth_manifest_min_svn | u32      | Numeric minimum owner authorization manifest SVN in `FUSE_SOC_MANIFEST_SVN[2]`, enforced by `SET_OWNER_AUTH_MANIFEST` when anti-rollback checks are enabled. |
| debug_policy                | u32      | Active vendor-authorized debug policy. Bit 0 (`DEBUG_FIRMWARE_ACTIVE`) indicates that the active firmware bundle is marked as debug. Bit 1 (`DEBUG_AUTH_MANIFEST_ACTIVE`) indicates that the installed SoC authorization manifest is marked as debug. Bits 31:2 are zero. |
| fe_status                   | u32      | Live OTP provisioning/zeroization status of all four FE partitions in subsystem mode. Partition `i` occupies bits `[2*i+1:2*i]`: `0` = unprovisioned, `1` = provisioned, `2` = zeroized, `3` = error/indeterminate. Outside subsystem mode, all partitions report error/indeterminate. Bits 31:8 are zero. |

The response is 400 bytes in both subsystem and standalone modes. The `fe_status`
field is always present; standalone mode returns `0x000000ff` because FE status is
unavailable. Callers must use the updated response layout and validate the checksum
over the full response.

FE status is read for each request, not cached at boot. A zeroization marker with
at least 58 set bits reports zeroized, regardless of the digest. A nonzero marker
with fewer than 58 set bits reports error. With a zero marker, a zero digest reports
unprovisioned and a nonzero digest reports provisioned. Locked DAI access, DMA/DAI
errors, hidden digests (on hardware with secret-digest readback masking), and
timeouts report error for the affected partition while leaving the
other firmware information available. This metadata does not establish whether
FE contributed to an existing certificate.

### VERSION

FIPS command to get version info for the module

Command Code: `0x4650_5652` ("FPVR")

Table: `VERSION` input arguments

| **Name**     | **Type**  | **Description**
| --------     | --------  | ---------------
| chksum       | u32       | Checksum over other input arguments, computed by the caller. Little endian.

Table: `VERSION` output arguments

| **Name**     | **Type**  | **Description**
| --------     | --------  | ---------------
| chksum       | u32       | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips_status  | u32       | Indicates if the command is FIPS approved or an error
| mode         | u32       | Mode identifier
| fips_rev     | u32[3]    | [31:0] HW rev ID, [47:32] ROM version, [63:48] FMC version, [95:64] FW version
| name         | u8[12]    | 12 character module name "Caliptra RTM"

### Autonomous command-count self-tests

RT can automatically run the existing FIPS self-test sequence after a configured
number of completed RT mailbox commands. This is workload-based, not time-based:
no additional commands means no additional tests.

The proposed late-binding allocation uses core `generic_input_wires[63:32]`,
exposed as `CPTRA_GENERIC_INPUT_WIRES[1]` (not the MCU's generic input wires or
`SS_STRAP_GENERIC`). Bit positions below are relative to that 32-bit word:

| Bits | Meaning |
| ---- | ------- |
| 0 | Enable autonomous self-tests. Zero preserves existing, manual-only behavior. |
| 16:1 | Nonzero base command count, from 1 to 65535. |
| 18:17 | Multiplier encoding: 0 = x1, 1 = x16, 2 = x256, 3 = x4096. |
| 31:19 | Reserved; tie to zero. |

The threshold is `base count * multiplier` (1 to 268431360 commands).
For example, `0x000207d1` selects `1000 * 16 = 16000` commands.
The input-wire binding requires corresponding integration-spec allocation.

RT snapshots the configuration once during each RT startup, including cold,
warm, and firmware-update resets. Subsequent input changes are ignored until the
next RT startup. There is no runtime disable or reconfiguration command.
An enabled configuration with a zero count, nonzero reserved bits, or a build
without `fips_self_test` support fails startup with
`RUNTIME_INVALID_SELF_TEST_CONFIG`; disabled configurations ignore the other fields.

Each completed RT mailbox command counts once, including rejected or failed
commands and manual self-test commands. ROM commands and internal self-test
execution do not count. RT finishes the active command and posts its response
before checking whether a self-test is due. This includes command-scoped long
SHA/DMA operations; a self-test never preempts their command handler.

The test remains due while the mailbox has a pending command or an unread
response. RT services pending commands first and starts the test only after
acquiring mailbox ownership, preventing new requests from racing with execution.
Autonomous tests also wait while a `CM_SHAKE256` streaming session retains live
SHA3 hardware state between commands. The due counter is preserved through
INIT/UPDATE and idle gaps; RT can sleep normally without holding the mailbox.
After FINAL ends the session and its response is released, RT can run the
pending suite without another trigger command.

Continued mailbox activity or an abandoned streaming session can postpone the
test indefinitely. A session remains active until finalized, invalidated by
another SHA3 operation, or reset. There is no timeout or forced session abort:
the configured count is a trigger threshold, not an upper bound on commands
between tests.

The suite uses the existing SHA accelerator locking behavior, runs with watchdog
protection, and resets the command counter only after a successful test.
A self-test failure follows the existing fatal-error path. Shutdown and reset
retain their normal behavior.

Manual `SELF_TEST_START` / `SELF_TEST_GET_RESULTS` remain supported. A successful
manual test also resets the autonomous counter. Autonomous execution neither
creates nor consumes a manual result, so unread manual results cannot block
future autonomous tests. No external start command or result polling is needed.

Explicit manual self-tests do not defer for a live `CM_SHAKE256` session: as
before, they use the SHA3 engine and invalidate the session. Callers must restart
such a session if UPDATE or FINAL reports `RUNTIME_CM_SHAKE256_CONTEXT_MISMATCH`.

### SELF\_TEST\_START

FIPS command to start the self tests

Command Code: `0x4650_4C54`

Table: `SELF_TEST_START` input arguments

| **Name**     | **Type**  | **Description**
| --------     | --------  | ---------------
| chksum       | u32       | Checksum over other input arguments, computed by the caller. Little endian.

Table: `SELF_TEST_START` output arguments

| **Name**     | **Type**  | **Description**
| --------     | --------  | ---------------
| chksum       | u32       | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips_status  | u32       | Indicates if the command is FIPS approved or an error

### SELF\_TEST\_GET\_RESULTS

FIPS command to get the results of the self tests. Mailbox command will return a failure if still active.

Command Code: `0x4650_4C67`

Table: `SELF_TEST_GET_RESULTS` input arguments

| **Name**     | **Type**  | **Description**
| --------     | --------  | ---------------
| chksum       | u32       | Checksum over other input arguments, computed by the caller. Little endian.

Table: `SELF_TEST_GET_RESULTS` output arguments

| **Name**     | **Type**  | **Description**
| --------     | --------  | ---------------
| chksum       | u32       | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips_status  | u32       | Indicates if the command is FIPS approved or an error

### SHUTDOWN

FIPS command to zeroize and shut down the module

Command Code: `0x4650_5344` ("FPSD")

Table: `SHUTDOWN` input arguments

| **Name**     | **Type**  | **Description**
| --------     | --------  | ---------------
| chksum       | u32       | Checksum over other input arguments, computed by the caller. Little endian.

Table: `SHUTDOWN` output arguments

| **Name**     | **Type**  | **Description**
| --------     | --------  | ---------------
| chksum       | u32       | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips_status  | u32       | Indicates if the command is FIPS approved or an error

### ADD\_SUBJECT\_ALT\_NAME

Provides a subject alternative name otherName. Whenever CERTIFY_KEY_EXTENDED is called with the
DMTF_OTHER_NAME flag after ADD_SUBJECT_ALT_NAME is called, the resulting DPE CSR or leaf certificate
will contain a subject alternative name extension containing the provided otherName, which must be a
DMTF device info. All such certificates produced by CERTIFY_KEY_EXTENDED will continue to have the
DMTF otherName subject alternative name extension until reset.

Command Code: `0x414C_544E` ("ALTN")

*Table: `ADD_SUBJECT_ALT_NAME` input arguments*

| **Name**                  | **Type** | **Description**
| --------                  | -------- | ---------------
| chksum                    | u32      | Checksum over other input arguments, computed by the caller. Little endian.
| dmtf\_device\_info\_size  | u32      | The size of the DMTF Device Info UTF8String.
| dmtf\_device\_info        | u8[128]  | The DMTF Device Info UTF8String.

*Table: `ADD_SUBJECT_ALT_NAME` output arguments*

| **Name**     | **Type** | **Description**
| --------     | -------- | ---------------
| chksum       | u32      | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status | u32      | Indicates if the command is FIPS approved or an error.

### CERTIFY\_KEY\_EXTENDED\_ECC384

Produces an ECC-P384 DPE leaf certificate or CSR containing custom extensions provided by the SoC.

Command Code: `0x434B_4558` ("CKEX")

*Table: `CERTIFY_KEY_EXTENDED_ECC384` input arguments*

| **Name**          | **Type** | **Description**                                                             |
| ----------------- | -------- | --------------------------------------------------------------------------- |
| chksum            | u32      | Checksum over other input arguments, computed by the caller. Little endian. |
| flags             | u32      | Flags determining which custom extensions to include in the certificate.    |
| certify\_key\_req | u8[72]   | Certify Key Request.                                                        |

*Table: `CERTIFY_KEY_EXTENDED_ECC384` input flags*

| **Name**          | **Offset** |
| ----------------- | ---------- |
| DMTF\_OTHER\_NAME | 1 << 31    |

*Table: `CERTIFY_KEY_EXTENDED_ECC384` output arguments*

| **Name**           | **Type**  | **Description**                                                            |
| ------------------ | --------- | -------------------------------------------------------------------------- |
| chksum             | u32       | Checksum over other output arguments, computed by Caliptra. Little endian. |
| fips\_status       | u32       | Indicates if the command is FIPS approved or an error.                     |
| size               | u32       | The size of the response in the certify\_key\_resp field.                  |
| certify\_key\_resp | u8[25152] | Certify Key Response.                                                      |

### CERTIFY\_KEY\_EXTENDED\_MLDSA87

Produces an ML-DSA-87 DPE leaf certificate or CSR containing custom extensions provided by the SoC.

Command Code: `0x434B_584D` ("CKXM")

*Table: `CERTIFY_KEY_EXTENDED_MLDSA87` input arguments*

| **Name**          | **Type** | **Description**                                                             |
| ----------------- | -------- | --------------------------------------------------------------------------- |
| chksum            | u32      | Checksum over other input arguments, computed by the caller. Little endian. |
| flags             | u32      | Flags determining which custom extensions to include in the certificate.    |
| certify\_key\_req | u8[72]   | Certify Key Request.                                                        |

*Table: `CERTIFY_KEY_EXTENDED_MLDSA87` input flags*

| **Name**                | **Offset** |
| ----------------------- | ---------- |
| DMTF\_OTHER\_NAME       | 1 << 31    |
| EXTERNAL\_AXI\_RESPONSE | 1 << 30    |

*Table: `CERTIFY_KEY_EXTENDED_MLDSA87` output arguments*

| **Name**           | **Type**  | **Description**                                                            |
| ------------------ | --------- | -------------------------------------------------------------------------- |
| chksum             | u32       | Checksum over other output arguments, computed by Caliptra. Little endian. |
| fips\_status       | u32       | Indicates if the command is FIPS approved or an error.                     |
| size               | u32       | The size of the response in the certify\_key\_resp field.                  |
| certify\_key\_resp | u8[25152] | Certify Key Response.                                                      |

### CERTIFY\_KEY\_CHUNKS

Invokes a DPE `CertifyKey` command (ECC-P384 or ML-DSA-87) and returns the response in chunks. This is useful when the DPE response (which contains a certificate or CSR) is larger than the mailbox size or larger than the caller can easily consume.

The handler re-executes the full DPE `CertifyKey` operation on every call and then returns the requested `[offset, offset+max_size)` window of the freshly generated response. Each call rotates the context handle, if needed. The new handle is returned in the per-chunk response header and must be used for the next call.

Command Code: `0x434B_4348` ("CKCH")

*Table: `CERTIFY_KEY_CHUNKS` input arguments*

| **Name**          | **Type** | **Description**                                                                       |
| ----------------- | -------- | ------------------------------------------------------------------------------------- |
| chksum            | u32      | Checksum over other input arguments, computed by the caller. Little endian.           |
| flags             | u32      | Flags.                                                                                |
| reserved          | u32      | Reserved.                                                                             |
| max\_size         | u32      | The maximum length of the chunk the caller wants to receive. If 0, defaults to 15360. |
| offset            | u32      | Offset into the full CertifyKey response to read from.                                |
| certify\_key\_req | u8[72]   | The serialized DPE `CertifyKey` command.                                              |

*Table: `CERTIFY_KEY_CHUNKS` input flags*

| **Name**  | **Offset** |
| --------- | ---------- |
| USE_MLDSA | 1 << 31    |

When `USE_MLDSA` is set, the command operates on the ML-DSA-87 DPE profile; otherwise, it operates on the ECC-P384 profile.

*Table: `CERTIFY_KEY_CHUNKS` output arguments*

| **Name**           | **Type**  | **Description**                                                            |
| ------------------ | --------- | -------------------------------------------------------------------------- |
| chksum             | u32       | Checksum over other output arguments, computed by Caliptra. Little endian. |
| fips\_status       | u32       | Indicates if the command is FIPS approved or an error.                     |
| context\_handle    | u8[16]    | The new DPE context handle returned by the `CertifyKey` command.           |
| chunk\_len         | u32       | The length of the chunk returned in `certify_key_resp`.                    |
| remaining          | u32       | The number of bytes remaining in the full response after this chunk.       |
| certify\_key\_resp | u8[15360] | The chunk of the DPE `CertifyKey` response.                                |

### SET_AUTH_MANIFEST

The SoC uses this command and `SET_IMAGE_METADTA` to program an image manifest for Manifest-Based Image Authorization to Caliptra. In response to these commands, the Caliptra Runtime will verify the manifest by authenticating the public keys and in turn using them to authenticate the IMC. On successful verification, the Runtime will store the IMEs into DCCM for future use. Every active `fw_id` must be unique within this manifest and must not appear in the installed owner-only manifest. A collision rejects the command without replacing either active collection.

The original SoC manifest may include an optional device UEID IME with the
reserved `fw_id` `0x0000_0FFF`, immediately below the vendor-defined SoC image
ID range beginning at `0x0000_1000`. Its 48-byte digest contains the 17-byte
device UEID followed by 31 zero bytes.
After authenticating the IMC, Runtime compares the complete value with the UEID
assembled from the IDevID certificate-attribute fuses. A mismatch, including
nonzero padding, rejects the command with
`RUNTIME_AUTH_MANIFEST_UEID_MISMATCH` without replacing the active manifest.
The UEID entry is excluded from normal image lookup, authorization, and
activation. This interpretation does not apply to the owner-only manifest
loaded by `SET_OWNER_AUTH_MANIFEST`.

Command Code: `0x4154_4D4E` ("ATMN")

*Table: `SET_AUTH_MANIFEST` input arguments*

| **Name**            | **Type**  | **Description** |
| --------            | --------  | --------------- |
| chksum                        | u32          | Checksum over other input arguments, computed by the caller. Little endian. |
| manifest size                 | u32          | The size of the full Authentication Manifest                                |
| preamble\_marker              | u32          | Marker needs to be 0x4154_4D4E for the preamble to be valid                 |
| preamble\_size                | u32          | Size of the preamble                                                        |
| preamble\_version             | u32          | Version of the preamble                                                     |
| preamble\_flags               | u32          | Manifest flags. See AUTH_MANIFEST_FLAGS below |
| preamble\_vendor\_ecc384\_key | u32[24]      | Vendor ECC384 key with X and Y coordinates in that order. See [Byte order of cryptographic fields](#byte-order-of-cryptographic-fields). |
| preamble\_vendor\_pqc\_key    | u32[648]       | Vendor MLDSA-87 or LMS-SHA192-H15 key. See [Byte order of cryptographic fields](#byte-order-of-cryptographic-fields). |
| preamble\_vendor\_ecc384\_sig | u32[24]      | Vendor ECC384 signature. See [Byte order of cryptographic fields](#byte-order-of-cryptographic-fields). |
| preamble\_vendor\_PQC\_sig    | u32[1157]    | Vendor MLDSA-87 or LMOTS-SHA192-W4 signature. See [Byte order of cryptographic fields](#byte-order-of-cryptographic-fields). |
| preamble\_owner\_ecc384\_key  | u32[24]      | Owner ECC384 key with X and Y coordinates in that order. See [Byte order of cryptographic fields](#byte-order-of-cryptographic-fields). |
| preamble\_owner\_pqc\_key     | u32[648]       | Owner MLDSA-87 or LMS-SHA192-H15 key. See [Byte order of cryptographic fields](#byte-order-of-cryptographic-fields). |
| preamble\_owner\_ecc384\_sig  | u32[24]      | Owner ECC384 signature. See [Byte order of cryptographic fields](#byte-order-of-cryptographic-fields). |
| preamble\_owner\_PQC\_sig     | u32[1157]    | Owner MLDSA-87 or LMOTS-SHA192-W4 signature. See [Byte order of cryptographic fields](#byte-order-of-cryptographic-fields). |
| metadata\_vendor\_ecc384\_sig | u32[24]      | Metadata Vendor ECC384 signature. See [Byte order of cryptographic fields](#byte-order-of-cryptographic-fields). |
| metadata\_vendor\_PQC\_sig    | u32[1157]    | Metadata Vendor MLDSA-87 or LMOTS-SHA192-W4 signature. See [Byte order of cryptographic fields](#byte-order-of-cryptographic-fields). |
| metadata\_owner\_ecc384\_sig  | u32[24]      | Metadata Owner ECC384 signature. See [Byte order of cryptographic fields](#byte-order-of-cryptographic-fields). |
| metadata\_owner\_PQC\_sig     | u32[1157]    | Metadata Owner MLDSA-87 or LMOTS-SHA192-W4 signature. See [Byte order of cryptographic fields](#byte-order-of-cryptographic-fields). |
| metadata\_entry\_entry\_count | u32          | number of metadata entries                                                  |
| metadata\_entries             | Metadata[80] | The max number of metadata entries is 80 but less can be used              |


*Table: `AUTH_MANIFEST_FLAGS` input flags*
| **Name**                  | **Value** |
| ------------------------- | --------- |
| VENDOR_SIGNATURE_REQUIRED | 1 << 0    |
| DEBUG_IMAGE               | 1 << 1    |

`DEBUG_IMAGE` is valid only when `VENDOR_SIGNATURE_REQUIRED` is also set. Runtime rejects an invalid combination with `RUNTIME_AUTH_MANIFEST_INVALID_FLAGS`. Runtime rejects a debug manifest unless it is running in subsystem mode with `SS_DEBUG_INTENT` asserted and `SS_FW_FEATURE_CFG.VENDOR_DEBUG_IMAGES_DIS` clear, returning `RUNTIME_AUTH_MANIFEST_DEBUG_IMAGE_NOT_ALLOWED`. Existing vendor and owner authentication remain required.

After a successful `SET_AUTH_MANIFEST`, Runtime sets `FW_INFO.debug_policy[1]` for a debug manifest and clears it for a normal manifest. Failed installations and `VERIFY_AUTH_MANIFEST` do not change the active bit. The bit survives warm and update resets, is cleared on cold reset, and is not modified by `SET_OWNER_AUTH_MANIFEST`.

*Table: `AUTH_MANIFEST_METADATA_ENTRY` digest entries*


| **Name**               | **Type** | **Description** |
|------------------------|---------|----------------|
| Image Hash              | u8[48]      | SHA2-384 hash of a SOC image. |
| Image_id                | u32            | This corresponds to the `Image Identifier` field in the [SoC Manifest](https://github.com/chipsalliance/caliptra-sw/blob/main/auth-manifest/README.md) |
| Component_id            | u32            | This corresponds to the `Component Id` field in the [SoC Manifest](https://github.com/chipsalliance/caliptra-sw/blob/main/auth-manifest/README.md) |
| flags                   | u32            | This corresponds to the `flags` field in the [SoC Manifest](https://github.com/chipsalliance/caliptra-sw/blob/main/auth-manifest/README.md). Bit 3 requests single-DWORD DMA reads when Runtime hashes the image from its load or staging address. If clear, Runtime uses burst DMA reads. |
| Image Load Address High | u32          | This corresponds to the `Image Load Address High` field in the [SoC Manifest](https://github.com/chipsalliance/caliptra-sw/blob/main/auth-manifest/README.md) |
| Image Load Address Low  | u32          | This corresponds to the `Image Load Address Low` field in the [SoC Manifest](https://github.com/chipsalliance/caliptra-sw/blob/main/auth-manifest/README.md) |
| Staging Address High    | u32          | This corresponds to the `Staging Address High` field in the [SoC Manifest](https://github.com/chipsalliance/caliptra-sw/blob/main/auth-manifest/README.md) |
| Staging Address Low     | u32          | This corresponds to the `Staging Address Low` field in the [SoC Manifest](https://github.com/chipsalliance/caliptra-sw/blob/main/auth-manifest/README.md) |
| Classification          | u32          | This corresponds to the `Classification` field in the [SoC Manifest](https://github.com/chipsalliance/caliptra-sw/blob/main/auth-manifest/README.md) |
| Version Number          | u32          | This corresponds to the `Version Number` field in the [SoC Manifest](https://github.com/chipsalliance/caliptra-sw/blob/main/auth-manifest/README.md) |
| Version String          | u8[32]       | This corresponds to the `Version String` field in the [SoC Manifest](https://github.com/chipsalliance/caliptra-sw/blob/main/auth-manifest/README.md) |

### VERIFY_AUTH_MANIFEST

This command verifies the integrity and authenticity of the provided image manifest, including the `DEBUG_IMAGE` policy described above, the optional device UEID, and the [MCU runtime SVN](../auth-manifest/README.md#mcu-runtime-svn-caliptra-22). Unlike `SET_AUTH_MANIFEST`, it performs validation only and does not persist the manifest in DCCM or modify `FW_INFO.debug_policy`. It also rejects a `fw_id` collision with the currently installed owner-only manifest.

Command Code: `0x4154_564D` ("ATVM")

The input arguments are the same as the `SET_AUTH_MANIFEST` command.


### SET_OWNER_AUTH_MANIFEST

The SoC uses this command to program an Owner Authorization Manifest, an owner-only authorization document stored independently from the manifest loaded by `SET_AUTH_MANIFEST`. The runtime parses the manifest, verifies its policy fields and Image Metadata Collection (IMC) signatures, and stores the IMC into a dedicated DCCM region. The vendor + owner collection populated by `SET_AUTH_MANIFEST` is never modified by this command.

Command Code: `0x4F41_4D4E` ("OAMN")

Verification chain:

1. The manifest's `owner_pub_keys` are signed by the firmware-image owner key (latched from FMC at boot via `manifest1.preamble.owner_pub_keys`). This signature also covers the policy fields `version`, `svn`, `flags`, and `owner_pub_keys`.
2. The manifest's IMC is signed by the manifest's own `owner_pub_keys`, which were just verified to chain to the firmware-image owner key.
3. The manifest's `svn` is checked against numeric `FUSE_SOC_MANIFEST_SVN[2]`. The check is skipped when the lifecycle is `Unprovisioned` or anti-rollback is disabled.
4. If the IMC includes an MCU runtime entry (`fw_id = 2`), its signed [MCU runtime SVN](../auth-manifest/README.md#mcu-runtime-svn-caliptra-22) is checked against the `0..=128` range and numeric `FUSE_SOC_MANIFEST_SVN[1]`.

#### Owner Authorization Manifest Minimum SVN

`FUSE_SOC_MANIFEST_SVN[2]` carries the numeric owner-manifest minimum, independent
of the SoC-manifest minimum in word `[0]`. Owner manifest SVNs retain their existing
`0..255` limit. Before fuse completion, platform firmware derives the minimum
from its monotonic storage and programs the resulting integer into word `[2]`.
`CPTRA_FUSE_WR_DONE` then locks it until a power cycle. The old strap field is ignored.

Physical OTP allocation and encoding remain platform-defined. The corresponding
MCU OTP conversion is the responsibility of platform firmware. Word `[1]` is
the independent [MCU runtime minimum](../auth-manifest/README.md#mcu-runtime-svn-caliptra-22).

The maximum IMC capacity is 32 entries. Every active `fw_id` must be unique within this manifest and must not appear in the installed vendor + owner manifest. A collision rejects the command without replacing either active collection. Each successful call replaces the existing owner-only collection.

*Table: `SET_OWNER_AUTH_MANIFEST` input arguments*

| **Name**                              | **Type**     | **Description** |
| ------------------------------------- | ------------ | --------------- |
| chksum                                | u32          | Checksum over other input arguments, computed by the caller. Little endian. |
| manifest size                         | u32          | The size of the full Owner Authorization Manifest. |
| preamble\_marker                      | u32          | Marker needs to be `0x4D4F_574F` ("OWOM" little-endian) for the preamble to be valid. |
| preamble\_size                        | u32          | Size of the Owner Authorization Manifest Preamble. |
| preamble\_version                     | u32          | Version of the preamble. |
| preamble\_svn                         | u32          | Security version, range `[0, 255]`. Checked against numeric `FUSE_SOC_MANIFEST_SVN[2]`. |
| preamble\_flags                       | u32          | Reserved. Must be zero. |
| preamble\_owner\_ecc384\_key          | u32[24]      | Owner ECC384 public key carried in the manifest. |
| preamble\_owner\_pqc\_key             | u32[648]     | Owner MLDSA-87 or LMS-SHA192-H15 public key carried in the manifest. |
| preamble\_owner\_pub\_keys\_ecc\_sig  | u32[24]      | ECC384 signature by the firmware-image owner key over `version..=owner_pub_keys`. |
| preamble\_owner\_pub\_keys\_pqc\_sig  | u32[1157]    | PQC signature by the firmware-image owner key over `version..=owner_pub_keys`. |
| preamble\_owner\_imc\_ecc\_sig        | u32[24]      | ECC384 signature by the manifest's own owner key over the IMC. |
| preamble\_owner\_imc\_pqc\_sig        | u32[1157]    | PQC signature by the manifest's own owner key over the IMC. |
| metadata\_entry\_count                | u32          | Number of metadata entries. Must be `1..=32`. |
| metadata\_entries                     | Metadata[32] | Image Metadata Entries. Per-entry layout is identical to `SET_AUTH_MANIFEST` (see `AUTH_MANIFEST_METADATA_ENTRY` above). |

The response is a `MailboxRespHeader` (no payload).

### VERIFY_OWNER_AUTH_MANIFEST

This command verifies the integrity, authenticity, policy fields, manifest SVN, [MCU runtime SVN](../auth-manifest/README.md#mcu-runtime-svn-caliptra-22) (when `fw_id = 2` is present), and firmware-ID collisions of an Owner Authorization Manifest. Unlike `SET_OWNER_AUTH_MANIFEST`, it does not replace the active owner-only metadata collection or update the owner manifest digest or current SVN.

Command Code: `0x4F41_564D` ("OAVM")

The input arguments and response are the same as the `SET_OWNER_AUTH_MANIFEST` command.


### AUTHORIZE_AND_STASH

The SoC uses this command to request authorization of its various SoC images. This command has the option to receive the image hash directly from SoC or from an external source (e.g., SHA Acc).

The SoC uses this command repeatedly to ask for authorization to run its different images. The Runtime will verify that the image hash is contained in the IMC and will allow or reject the image based on that check. The command also enables stashing of the image hash by default with an option to skip stashing if needed. The SVN field is intended for anti-rollback protection.


Command Code: `0x4154_5348` ("ATSH")

*Table: `AUTHORIZE_AND_STASH` input arguments*

| **Name**    | **Type** | **Description** |
| ------------| -------- | --------------- |
| chksum      | u32      | Checksum over other input arguments, computed by the caller. Little endian.       |
| fw_id       | u8[4]    | Firmware id of the image, in little-endian format |
| measurement | u8[48]   | Digest of the image requested for authorization. The `source` field needs to be set to '1` for InRequest, otherwise<br />this field is ignored. |
| context     | u8[48]   | Context field for `svn`; e.g., a hash of the public key that authenticated the SVN. |
| svn         | u32      | SVN passed to DPE for non-MCU images. For MCU runtime (`fw_id = 2`), Runtime uses the authenticated IME `flags[23:16]` instead. |
| flags       | u32      | See `AUTHORIZE_AND_STASH_FLAGS` below. |
| source      | u32      | This field identifies the source of the digest to be used to compare with the SoC's<br />SHA digest in the SoC Manifest<br /><br />Values<br />1 - InRequest - Use the hash in the 'measurement' field of this command<br /><br />2 - LoadAddress - The image located in the `ImageLoadAddress` will be streamed to the SHA Accelerator to <br />               retrieve the digest that will be used for authorization.<br />3 - ImageStagingAddress - The image located in the `StagingAddress` will be streamed to the SHA Accelerator to<br />               retrieve the digest that will be used for authorization |
| image_size   | u32      | The size of the image to hash. Only valid if source is `ImageLoadAddress` or `StagingAddress` |

*Table: `AUTHORIZE_AND_STASH_FLAGS` input flags*
| **Bits** | **Name**           | **Description** |
| -------- | ------------------ | --------------- |
| 0        | SKIP\_STASH        | Skip stashing the authorized measurement. |
| [2:1]    | MANIFEST\_SOURCE   | `00`: vendor + owner manifest; `01`: owner-only manifest. `10` and `11` are invalid. |

*Table: `AUTHORIZE_AND_STASH` output arguments*
| **Name**        | **Type** | **Description**                                                            |
| --------------- | -------- | -------------------------------------------------------------------------- |
| chksum          | u32      | Checksum over other output arguments, computed by Caliptra. Little endian. |
| fips_status     | u32      | Indicates if the command is FIPS approved or an error.                     |
| auth_req_result | u32      |IMAGE_AUTHORIZED_VENDOR_OWNER (0xDEADC0DE, alias of legacy `AUTHORIZE_IMAGE`/`IMAGE_AUTHORIZED`), IMAGE_AUTHORIZED_OWNER_ONLY (0xC0DEDEAD), IMAGE_NOT_AUTHORIZED (0x21523F21) or IMAGE_HASH_MISMATCH (0x8BFB95CB). The success value identifies the selected collection that produced the match. |

For MCU runtime, authorization also enforces the
[independent SVN policy](../auth-manifest/README.md#mcu-runtime-svn-caliptra-22)
against numeric `FUSE_SOC_MANIFEST_SVN[1]`, for either manifest source.
`SKIP_STASH` and the IME's `ignore_auth_check` do not bypass this check.

### GET_IMAGE_INFO

The MCU uses this command to retrieve the active Image Metadata Entry for a
firmware ID from the collection selected by bits `[2:1]` of `flags`.

Command Code: `0x494D_4530` ("IME0")

*Table: `GET_IMAGE_INFO` input arguments*

| **Name** | **Type** | **Description**                                                                                                                                                                                   |
| -------------- | -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| chksum         | u32            | Checksum over other input arguments, computed by the caller. Little endian.                                                                                                                             |
| fw_id          | u32            | Firmware id of the image, in little-endian format |
| flags          | u32            | Bits `[2:1]` select the Image Metadata Collection: `00` selects the vendor + owner manifest; `01` selects the owner-only manifest. `10` and `11` are invalid. All other bits are reserved and must be zero. |

*Table: `GET_IMAGE_INFO` output arguments*

| **Name** | **Type** | **Description**                                                                                                                                                                                         |
| -------------- | -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| chksum         | u32            | Checksum over other output arguments, computed by Caliptra. Little endian.                                                                                                                                    |
| fips_status    | u32            | Indicates if the command is FIPS approved or an error.                                                                                                                                                        |
| Component_id      | u32            | This corresponds to the `Component Id` field in the [SoC Manifest](https://github.com/chipsalliance/caliptra-sw/blob/main/auth-manifest/README.md) |
| flags          | u32            | This corresponds to the `flags` field in the [SoC Manifest](https://github.com/chipsalliance/caliptra-sw/blob/main/auth-manifest/README.md) |
| Image Load Address High | u32          | This corresponds to the `Image Load Address High` field in the [SoC Manifest](https://github.com/chipsalliance/caliptra-sw/blob/main/auth-manifest/README.md) |
| Image Load Address Low  | u32          | This corresponds to the `Image Load Address Low` field in the [SoC Manifest](https://github.com/chipsalliance/caliptra-sw/blob/main/auth-manifest/README.md) |
| Staging Address High    | u32          | This corresponds to the `Staging Address High` field in the [SoC Manifest](https://github.com/chipsalliance/caliptra-sw/blob/main/auth-manifest/README.md) |
| Staging Address Low     | u32          | This corresponds to the `Staging Address Low` field in the [SoC Manifest](https://github.com/chipsalliance/caliptra-sw/blob/main/auth-manifest/README.md) |
| digest                  | u8[48]       | SHA-384 digest of the image. **Only present in FW 2.0.2+ and 2.1.1+.** |

### GET\_MCU\_FW\_SIZE

Returns the size and SHA-384 digest of the MCU firmware image that was downloaded during the recovery flow. This command is used by MCU ROM during encrypted boot so it can issue `CM_AES_GCM_DECRYPT_DMA` with the correct size and without recomputing the digest.

Command Code: `0x474D_4653` ("GMFS")

*Table: `GET_MCU_FW_SIZE` input arguments*

| **Name** | **Type** | **Description**                                                       |
| -------------- | -------------- | --------------------------------------------------------------------------- |
| chksum         | u32            | Checksum over other input arguments, computed by the caller. Little endian. |

*Table: `GET_MCU_FW_SIZE` output arguments*

| **Name** | **Type** | **Description**                                                      |
| -------------- | -------------- | -------------------------------------------------------------------------- |
| chksum         | u32            | Checksum over other output arguments, computed by Caliptra. Little endian. |
| fips_status    | u32            | Indicates if the command is FIPS approved or an error.                     |
| size           | u32            | Size of the MCU firmware image in bytes.                                   |
| sha384         | u8[48]         | SHA-384 digest of the encrypted MCU firmware image.                        |

### CM\_SHA\_DMA

Computes the SHA-384 or SHA-512 digest of a range of AXI memory. Caliptra reads
the range with its DMA engine and streams it into the SHA accelerator, so the
data does not pass through the mailbox. This is intended for the MCU, for
example to check staged firmware against a manifest digest during an update.

**Important restrictions:**
- This command is only available in subsystem mode.
- This command is only available for PL0. PL0 is expected to be the MCU.
- `flags` must be 0.
- `axi_addr_lo` and `length` must be multiples of 4, and `length` must not be 0.
- The range must not cross a 4 GiB-aligned boundary.
- The range must not overlap Caliptra's own AXI aperture (512 KiB from
  `SS_CALIPTRA_BASE_ADDR`) or the OCP LOCK key release window
  (`SS_KEY_RELEASE_SIZE` bytes from `SS_KEY_RELEASE_BASE_ADDR`). Only these
  ranges are refused. An integration that decodes a larger window to Caliptra
  leaves aliases of Caliptra's registers reachable, and reading them has side
  effects.
- If the DMA address width is below 32 bits, a range that crosses 2^width wraps
  to address 0 and is not checked against the refused ranges. Integrators with
  such a width must not place Caliptra's aperture or the key release window
  where a wrapped read can reach them.
- MCI mailbox registers and the recovery interface are not valid sources:
  reading them changes their state.
- If the SHA accelerator is locked, the command fails with
  `DRIVER_DMA_SHA_ACCELERATOR_NOT_LOCKED` and nothing is changed.

The range must be readable by Caliptra's DMA. A read that returns an AXI error,
is not mapped, or lies beyond the DMA's address width stops the command. On
debug-locked devices the command watchdog (see
[Command watchdog](#command-watchdog)) then raises a hardware fatal error
(`nmi_pin` in `CPTRA_HW_ERROR_FATAL`). Caliptra's DMA still holds the SHA
accelerator lock, so firmware does not record a fatal error code or complete
the mailbox command. The caller needs its own timeout, and Caliptra must be
reset. Debug-unlocked devices have no command watchdog. A subordinate that
returns zeros for a denied read without an error yields the digest of zeros.
The watchdog timeout also limits how large a single range can be.

The digest is returned to the caller, so the PL0 caller can hash any memory
that Caliptra's DMA can read, down to 4-byte ranges. Integrators must not let
Caliptra's DMA (its AXI user and its AxPROT attributes) read data that the PL0
caller must not learn.

Command Code: `0x434D_5341` ("CMSA")

*Table: `CM_SHA_DMA` input arguments*

| **Name**       | **Type** | **Description**
| --------       | -------- | ---------------
| chksum         | u32      | Checksum over other input arguments, computed by the caller. Little endian.
| flags          | u32      | Reserved. Must be 0.
| hash_algorithm | u32      | 1 = SHA-384, 2 = SHA-512.
| axi_addr_lo    | u32      | Lower 32 bits of the AXI address.
| axi_addr_hi    | u32      | Upper 32 bits of the AXI address.
| length         | u32      | Number of bytes to hash.

*Table: `CM_SHA_DMA` output arguments*

| **Name**    | **Type**      | **Description**
| --------    | --------      | ---------------
| chksum      | u32           | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips_status | u32           | Indicates if the command is FIPS approved or an error.
| data_len    | u32           | Length of the digest in bytes: 48 for SHA-384, 64 for SHA-512.
| hash        | u8[data_len]  | Digest of the range.

### ACTIVATE_FIRMWARE

The MCU uses this command to 'activate' the image that has been previously downloaded through PLDM - T5.
For the full behavior of this command, refer to the [Subsystem Support for Hitless Updates](https://github.com/chipsalliance/Caliptra/blob/main/doc/Caliptra.md#subsystem-support-for-hitless-updates) specification.

Command Code: `0x4143_5446` ("ACTF")

*Table: `ACTIVATE_FIRMWARE` input arguments*

| **Name** | **Type** | **Description**                                                       |
| -------------- | -------------- | --------------------------------------------------------------------------- |
| chksum         | u32            | Checksum over other input arguments, computed by the caller. Little endian. |
| count          | u32            | Number of image_ids to activate. Item count of image_ids array parameter |
| mcu_image_size | u32            | Size of MCU image in bytes, if included in the activation. Must not exceed MCU SRAM capacity for hitless updates. |
| image_ids      | Array of u8[4] | Array of Image ids in little-endian format                           |
| flags          | u32            | Optional flags (see below). Caliptra runtime 2.1.1+ only.                  |

*Flags*

| **Bits** | **Name**            | **Description**                                                                                                          |
| -------- | ------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| 0        | `INITIAL_ACTIVATE`  | First-time MCU activation after the encrypted-boot flow. Caliptra runtime 2.1.1+ only. See below. |
| [2:1]    | `MANIFEST_SOURCE`   | `00`: vendor + owner manifest; `01`: owner-only manifest. `10` and `11` are invalid. |

Unknown flag bits are rejected with `RUNTIME_MAILBOX_INVALID_PARAMS`.

Before requesting an MCU reset or changing execution-control bits, Runtime
checks the selected MCU entry's [signed SVN](../auth-manifest/README.md#mcu-runtime-svn-caliptra-22).
A value above 128 fails with `RUNTIME_MCU_RUNTIME_SVN_GREATER_THAN_MAX`;
a value below the enforced minimum fails with
`RUNTIME_MCU_RUNTIME_SVN_LESS_THAN_MIN`. This also applies to `INITIAL_ACTIVATE`.

For MCU hitless updates (`INITIAL_ACTIVATE` clear), the MCU entry in the
selected authorization manifest must set `image_load_address` to the full
64-bit MCU SRAM address, `MCI_BASE + 0x00c00000`. The entire source and
destination byte ranges must fit in the 64-bit AXI address space without
wrapping. `mcu_image_size` must not exceed the MCU SRAM capacity reported by
MCI `HW_CONFIG1.MCU_SRAM_SIZE` (in KB, multiplied by 1024 to obtain bytes).
An image exactly equal to that capacity is permitted.

Runtime rejects a load-address mismatch, address-range overflow, or oversized
image with `IMAGE_VERIFIER_ACTIVATION_FAILED` before changing the MCU reset
reason, execution-control bits, SRAM contents, or MCU firmware DPE measurement.
These requirements apply to both vendor + owner and owner-only manifests.
The address-range checks prevent arithmetic overflow; they do not establish
that the staging memory is mapped or accessible.

Runtime copies `mcu_image_size` bytes from `image_staging_address` to that
MCU SRAM destination, then authorizes the image at `image_load_address`.
Requiring these destination addresses to match binds the post-copy digest
check to the installed firmware. After successful authorization, Runtime
updates the MCU firmware DPE SVN (and updates the DPE measurement, cumulative
journey, and PCR31 when the measurement changes), and enables execution.
SoC-only activation does not impose these MCU address and size requirements.

`INITIAL_ACTIVATE` is used exclusively by MCU ROM at the tail of the
`EncryptedFirmware` boot flow. MCU ROM has already loaded firmware into MCU
SRAM via `RI_DOWNLOAD_ENCRYPTED_FIRMWARE` and decrypted it in place via
`CM_AES_GCM_DECRYPT_DMA`. When this flag is set, Caliptra Runtime:

- Skips the hitless-update steps (set `RESET_REASON.FwHitlessUpd`, clear
  `FW_EXEC_CTRL`, wait for MCU reset request and reset assertion, DMA-reload
  from staging, re-`AuthorizeAndStash`), including the hitless load-address
  and range/size requirements above.
- Just publishes `FW_EXEC_CTRL[MCU]` (and any other requested bits) so that
  MCI's `BOOT_RST_MCU` state releases MCU from reset on the next warm reset
  that MCU ROM triggers.

Caliptra Runtime only honors `INITIAL_ACTIVATE` when **all** of the following
are true; otherwise the command fails with `IMAGE_VERIFIER_ACTIVATION_FAILED`:

1. The MCU image bit is included in the activation request.
2. The boot mode set by ROM is `EncryptedFirmware` (i.e., ROM received
   `RI_DOWNLOAD_ENCRYPTED_FIRMWARE`).
3. `FW_EXEC_CTRL[MCU]` is currently `0` — this is an initial activation,
   not a hitless update masquerading as one.

Together, these checks ensure that the MCU SRAM contents are
integrity-protected end-to-end (ciphertext digest verified during recovery;
GCM tag verified during `CM_AES_GCM_DECRYPT_DMA`) before Caliptra releases
MCU to execute them.

*Table: `ACTIVATE_FIRMWARE` output arguments*

| **Name** | **Type** | **Description**                                                      |
| -------------- | -------------- | -------------------------------------------------------------------------- |
| chksum         | u32            | Checksum over other output arguments, computed by Caliptra. Little endian. |
| fips_status    | u32            | Indicates if the command is FIPS approved or an error.                     |

## Mailbox commands: OCP LOCK v1.0

These commands are defined in the OCP LOCK v1.0 [specification](https://github.com/chipsalliance/Caliptra/blob/main/doc/ocp_lock/releases/OCP_LOCK_Specification_v1.0_RC2.pdf).

### ENUMERATE_HPKE_HANDLES
### REPORT_HEK_METADATA
### GET_ALGORITHMS
### INITIALIZE_MEK_SECRET
### ROTATE_HPKE_KEY
### GENERATE_MEK
### GENERATE_MPK
### REWRAP_MPK
### ENABLE_MPK
### MIX_MPK
### GET_HPKE_PUB_KEY
### TEST_ACCESS_KEY
### GET_STATUS
### CLEAR_KEY_CACHE
### UNLOAD_MEK
### LOAD_MEK
### DERIVE_MEK

## Mailbox commands: Cryptographic Mailbox (2.0)

These commands are used by the [Cryptograhic Mailbox](#cryptographic-mailbox-commands-new-in-20) system.

### CM_SHA_INIT

This starts the computation of a SHA hash of data, which may be larger than a single mailbox command allows. It also supports additional algorithms.

**Note:** ROM provides a simpler one-shot `CM_SHA` command for hashing data in a single operation. However, that command is ROM-only and is not available in runtime. For runtime, use these streaming commands (CM_SHA_INIT, CM_SHA_UPDATE, CM_SHA_FINAL) which support contexts and incremental hashing of large data.

The sequence to use these are:
* 1 `CM_SHA_INIT` command
* 0 or more `CM_SHA_UPDATE` commands
* 1 `CM_SHA_FINAL` command

For each command, the context from the previous command's output must be passed as an input.

The `SHA_CONTEXT_SIZE` is always exactly 200 bytes long.

The maximum supported data size for the SHA commands is 4096 bytes.

Command Code: `0x434D_5349` ("CMSI")

*Table: `CM_SHA_INIT` input arguments*

| **Name**       | **Type**      | **Description**    |
| -------------- | ------------- | ------------------ |
| chksum         | u32           |                    |
| hash algorithm | u32           | Enum.              |
|                |               | Value 0 = reserved |
|                |               | Value 1 = SHA2-384 |
|                |               | Value 2 = SHA2-512 |
| data size      | u32           |                    |
| data           | u8[data size] | Data to hash       |

*Table: `CM_SHA_INIT` output arguments*
| **Name**     | **Type**             | **Description**                            |
| ------------ | -------------------- | ------------------------------------------ |
| chksum       | u32                  |                                            |
| fips_status  | u32                  | FIPS approved or an error                  |
| context      | u8[SHA_CONTEXT_SIZE] | Passed to `CM_SHA_UPDATE` / `CM_SHA_FINAL` |

*Table: `CM_SHA_INIT` / `CM_SHA_UPDATE` / `CM_SHA_FINAL` internal context*
| **Name**          | **Type** | **Description** |
| ----------------- | -------- | --------------- |
| input buffer      | u8[128]  |                 |
| intermediate hash | u8[64]   |                 |
| length            | u32      |                 |
| hash algorithm    | u32      |                 |

### CM_SHA_UPDATE

This continues a SHA computation started by `CM_SHA_INIT` or from another `CM_SHA_UPDATE`.

The context MUST be passed in from `CM_SHA_INIT` or `CM_SHA_UPDATE`.

Command Code: `0x434D_5355` ("CMSU")

*Table: `CM_SHA_UPDATE` input arguments*
| **Name**     | **Type**             | **Description**                      |
| ------------ | -------------------- | ------------------------------------ |
| chksum       | u32                  |                                      |
| context      | u8[SHA_CONTEXT_SIZE] | From `CM_SHA_INIT` / `CM_SHA_UPDATE` |
| data size    | u32                  |                                      |
| data         | u8[data size]        | Data to hash                         |

*Table: `CM_SHA_UPDATE` output arguments*
| **Name**     | **Type**             | **Description**                            |
| ------------ | -------------------- | ------------------------------------------ |
| chksum       | u32                  |                                            |
| fips_status  | u32                  | FIPS approved or an error                  |
| context      | u8[SHA_CONTEXT_SIZE] | Passed to `CM_SHA_UPDATE` / `CM_SHA_FINAL` |

### CM_SHA_FINAL

This finalizes the computation of a SHA and produces the hash of all of the data.

The context MUST be passed in from `CM_SHA_INIT` or `CMA_SHA_UPDATE`.

Command Code: `0x434D_5346` ("CMSF")

*Table: `CM_SHA_FINAL` input arguments*
| **Name**     | **Type**             | **Description**                      |
| ------------ | -------------------- | ------------------------------------ |
| chksum       | u32                  |                                      |
| context      | u8[SHA_CONTEXT_SIZE] | From `CM_SHA_INIT` / `CM_SHA_UPDATE` |
| data size    | u32                  | May be 0                             |
| data         | u8[data size]        | Data to hash                         |

*Table: `CM_SHA_FINAL` output arguments*
| **Name**    | **Type**      | **Description**           |
| ----------- | ------------- | ------------------------- |
| chksum      | u32           |                           |
| fips_status | u32           | FIPS approved or an error |
| hash size   | u32           |                           |
| hash        | u8[hash size] |                           |

### CM\_SHAKE256\_INIT

This starts the computation of a SHAKE256 extendable-output hash, which may be larger than a single mailbox command allows.

**Note:** Unlike the CM\_SHA commands, SHAKE256 cannot save and restore hardware state between calls. Instead, the SHA3 hardware state is kept live, and the context returned to the caller is an encrypted random session token. If any other SHA3 operation occurs between INIT and FINAL, the session is invalidated and UPDATE/FINAL will return an error.

Autonomous command-count self-tests defer until the streaming session ends.
Explicit manual self-tests and other SHA3 operations can still invalidate it.

The sequence to use these are:
* 1 `CM_SHAKE256_INIT` command
* 0 or more `CM_SHAKE256_UPDATE` commands
* 1 `CM_SHAKE256_FINAL` command

For each command, the context from the previous command's output must be passed as an input.

The `SHAKE256_CONTEXT_SIZE` is always exactly 44 bytes long (encrypted session token).

The maximum supported input data size per command is 4096 bytes.

Command Code: `0x434D_5849` ("CMXI")

*Table: `CM_SHAKE256_INIT` input arguments*

| **Name**  | **Type**      | **Description** |
| --------- | ------------- | --------------- |
| chksum    | u32           |                 |
| data size | u32           |                 |
| data      | u8[data size] | Data to hash    |

*Table: `CM_SHAKE256_INIT` output arguments*

| **Name**    | **Type**                  | **Description**                                    |
| ----------- | ------------------------- | -------------------------------------------------- |
| chksum      | u32                       |                                                    |
| fips_status | u32                       | FIPS approved or an error                          |
| context     | u8[SHAKE256_CONTEXT_SIZE] | Passed to `CM_SHAKE256_UPDATE` / `CM_SHAKE256_FINAL` |

### CM\_SHAKE256\_UPDATE

This continues a SHAKE256 computation started by `CM_SHAKE256_INIT` or from another `CM_SHAKE256_UPDATE`.

The context MUST be passed in from `CM_SHAKE256_INIT` or `CM_SHAKE256_UPDATE`.

Command Code: `0x434D_5855` ("CMXU")

*Table: `CM_SHAKE256_UPDATE` input arguments*

| **Name**  | **Type**                  | **Description**                                      |
| --------- | ------------------------- | ---------------------------------------------------- |
| chksum    | u32                       |                                                      |
| context   | u8[SHAKE256_CONTEXT_SIZE] | From `CM_SHAKE256_INIT` / `CM_SHAKE256_UPDATE`       |
| data size | u32                       |                                                      |
| data      | u8[data size]             | Data to hash                                         |

*Table: `CM_SHAKE256_UPDATE` output arguments*

| **Name**    | **Type**                  | **Description**                                    |
| ----------- | ------------------------- | -------------------------------------------------- |
| chksum      | u32                       |                                                    |
| fips_status | u32                       | FIPS approved or an error                          |
| context     | u8[SHAKE256_CONTEXT_SIZE] | Passed to `CM_SHAKE256_UPDATE` / `CM_SHAKE256_FINAL` |

### CM\_SHAKE256\_FINAL

This finalizes the SHAKE256 computation and produces the hash of all of the data.

The context MUST be passed in from `CM_SHAKE256_INIT` or `CM_SHAKE256_UPDATE`.

The output is always a 64-byte SHAKE256 digest.

Command Code: `0x434D_5846` ("CMXF")

*Table: `CM_SHAKE256_FINAL` input arguments*

| **Name**    | **Type**                  | **Description**                                |
| ----------- | ------------------------- | ---------------------------------------------- |
| chksum      | u32                       |                                                |
| context     | u8[SHAKE256_CONTEXT_SIZE] | From `CM_SHAKE256_INIT` / `CM_SHAKE256_UPDATE` |
| data size   | u32                       | May be 0                                       |
| data        | u8[data size]             | Data to hash                                   |

*Table: `CM_SHAKE256_FINAL` output arguments*

| **Name**    | **Type** | **Description**           |
| ----------- | -------- | ------------------------- |
| chksum      | u32      |                           |
| fips_status | u32      | FIPS approved or an error |
| hash        | u8[64]   | SHAKE256 digest           |

### CM\_HMAC

Computes an HMAC according to [RFC 2104](https://datatracker.ietf.org/doc/html/rfc2104) with select SHA algorithm support. The data must fit into a single mailbox command.

The CMK must have been created for HMAC / HKDF usage.

Command Code: `0x434D_484D` ("CMHM")

*Table: `CM_HMAC` input arguments*
| **Name**       | **Type**      | **Description**   |
| -------------- | ------------- | ----------------- |
| chksum         | u32           |                   |
| CMK            | CMK           | CMK to use as key |
| hash algorithm | u32           | Enum.             |
|                |               | 0 = reserved      |
|                |               | 1 = SHA2-384      |
|                |               | 2 = SHA2-512      |
| data size      | u32           |                   |
| data           | u8[data size] | Data to MAC       |


*Table: `CM_HMAC` output arguments*
| **Name**    | **Type**     | **Description**           |
| ----------- | ------------ | ------------------------- |
| chksum      | u32          |                           |
| fips_status | u32          | FIPS approved or an error |
| mac size    | u32          |                           |
| mac         | u8[mac size] |                           |

### CM_HMAC_KDF_COUNTER

Implements HMAC KDF in Counter Moder as specified in  as specified in [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html) and [NIST SP800-108](https://csrc.nist.gov/pubs/sp/800/108/r1/upd1/final) Section 4.1 (KDF in Counter Mode, Section 4.1).

The CMK must have been created for HMAC usage.

The output length will be automatically chosen to match the key usage.

Command Code: `0x434D_4B43` ("CMKC")

*Table: `CM_HMAC_KDF_COUNTER` input arguments*
| **Name**       | **Type**       | **Description**           |
| -------------- | -------------- | ------------------------- |
| chksum         | u32            |                           |
| KIN CMK        | CMK            | Input key                 |
| hash algorithm | u32            | Enum.                     |
|                |                | Value 0 = reserved        |
|                |                | Value 1 = SHA2-384        |
|                |                | Value 2 = SHA2-512        |
| key usage      | u32            | usage tag of output key   |
| key size       | u32            | size (in bytes) for the output key; MUST be valid for the key usage |
| label size     | u32            |                           |
| label          | u8[label size] |                           |

*Table: `CM_HMAC_KDF_COUNTER` output arguments*
| **Name**    | **Type** | **Description**                         |
| ----------- | -------- | --------------------------------------- |
| chksum      | u32      |                                         |
| fips_status | u32      | FIPS approved or an error               |
| KOUT CMK    | CMK      | CMK that stores the output key material |

### CM_HKDF_EXTRACT

Implements HKDF-Extract as specified in [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html).

The salt CMK must have been created for HMAC usage. The IKM CMK must have been created for HMAC usage or be the shared secret output by `CM_ECDH_FINISH`. The output will be tagged for HMAC usage.

Use CM_IMPORT to import non-secret (plaintext) salt or IKMs to use
with HKDF-Extract after right-padding to 48 or 64 bytes with zeros.

Command Code: `0x434D_4B54` ("CMKT")

*Table: `CM_HKDF_EXTRACT` input arguments*
| **Name**       | **Type** | **Description**           |
| -------------- | -------- | ------------------------- |
| chksum         | u32      |                           |
| hash algorithm | u32      | Enum.                     |
|                |          | Value 0 = reserved        |
|                |          | Value 1 = SHA2-384        |
|                |          | Value 2 = SHA2-512        |
| salt CMK       | CMK      | Salt CMK.                 |
| IKM CMK        | CMK      | Input key material CMK    |

*Table: `CM_HKDF_EXTRACT` output arguments*
| **Name**    | **Type** | **Description**                         |
| ----------- | -------- | --------------------------------------- |
| chksum      | u32      |                                         |
| fips_status | u32      | FIPS approved or an error               |
| PRK CMK     | u8[32]   | CMK that stores the output (PRK) to use |
|             |          | with HKDF-Expand                        |

### CM_HKDF_EXPAND

Implements HKDF-Expand as specified in [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html).

The CMK must have been created for HMAC usage.

The output length will be automatically chosen to match the key usage.

Command Code: `0x434D_4B50` ("CMKP")

*Table: `CM_HKDF_EXPAND` input arguments*
| **Name**       | **Type**      | **Description**                 |
| -------------- | ------------- | ------------------------------- |
| chksum         | u32           |                                 |
| PRK CMK        | CMK           |                                 |
| hash algorithm | u32           | Enum.                           |
|                |               | Value 0 = reserved              |
|                |               | Value 1 = SHA2-384              |
|                |               | Value 2 = SHA2-512              |
| key usage      | u32           | usage tag of output key         |
| key size       | u32           | size (in bytes) for the OKM;    |
|                |               | MUST be valid for the key usage |
| info size      | u32           |                                 |
| info           | u8[info size] |                                 |

*Table: `CM_HKDF_EXPAND` output arguments*
Command Code: `0x434D_4B43` ("CMKC")

| **Name**    | **Type** | **Description**                         |
| ----------- | -------- | --------------------------------------- |
| chksum      | u32      |                                         |
| fips_status | u32      | FIPS approved or an error               |
| OKM CMK     | CMK      | CMK that stores the output key material |


### CM_MLDSA_PUBLIC_KEY

Returns the public key associated with the MLDSA-87 key (seed) in a CMK.

The public key format is described in [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).

Command Code: `0x434D_4D50` ("CMMP")

*Table: `CM_MLDSA_PUBLIC_KEY` input arguments*
| **Name** | **Type** | **Description**   |
| -------- | -------- | ----------------- |
| chksum   | u32      |                   |
| CMK      | CMK      | Private key seed  |

*Table: `CM_MLDSA_PUBLIC_KEY` output arguments*
| **Name**    | **Type** | **Description**            |
| ----------- | -------- | -------------------------- |
| chksum      | u32      |                            |
| fips_status | u32      | FIPS approved or an error  |
| Public key  | u8[2592] | Public key                 |

### CM_MLDSA_SIGN

Signs the message with the MLDSA-87 key.

The signature format is described in [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).

Command Code: `0x434D_4D53` ("CMMS")

*Table: `CM_MLDSA_SIGN` input arguments*
| **Name** | **Type**     | **Description**   |
| -------- | ------------ | ----------------- |
| chksum   | u32          |                   |
| CMK      | CMK          | Private key seed  |
| data len | u32          | Length of message |
| data     | u8[data len] | Message to sign   |

*Table: `CM_MLDSA_SIGN` output arguments*
| **Name**    | **Type** | **Description**            |
| ----------- | -------- | -------------------------- |
| chksum      | u32      |                            |
| fips_status | u32      | FIPS approved or an error  |
| signature   | u8[4627] | Signature                  |
| padding     | u8[1]    |                            |

### CM_MLDSA_VERIFY

Verifies the signature against the message and MLDSA-87 key.

The signature format is described in [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).

The command will only return a success if the signature is valid.

Command Code: `0x434D_4D56` ("CMMV")

*Table: `CM_MLDSA_VERIFY` input arguments*
| **Name**  | **Type**     | **Description**    |
| --------- | ------------ | ------------------ |
| chksum    | u32          |                    |
| CMK       | CMK          | Private key seed   |
| signature | u8[4627]     | Signature to check |
| padding   | u8[1]        |                    |
| data len  | u32          | Length of message  |
| data      | u8[data len] | Message to check   |

*Table: `CM_MLDSA_VERIFY` output arguments*
| **Name**    | **Type** | **Description**            |
| ----------- | -------- | -------------------------- |
| chksum      | u32      |                            |
| fips_status | u32      | FIPS approved or an error  |

### CM_ECDSA_PUBLIC_KEY

Returns the public key associated with the ECDSA-384 key seed in a CMK.

The public key consists of its `x` and `y` values described in [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final) encoded in big-endian byte order.

Command Code: `0x434D_4550` ("CMEP")

*Table: `CM_ECDSA_PUBLIC_KEY` input arguments*
| **Name** | **Type** | **Description**   |
| -------- | -------- | ----------------- |
| chksum   | u32      |                   |
| CMK      | CMK      | Private key seed  |

*Table: `CM_ECDSA_PUBLIC_KEY` output arguments*
| **Name**    | **Type** | **Description**            |
| ----------- | -------- | -------------------------- |
| chksum      | u32      |                            |
| fips_status | u32      | FIPS approved or an error  |
| pubkey_x    | u8[48]   | The X BigNum of the ECDSA public key generated from the seed  |
| pubkey_y    | u8[48]   | The Y BigNum of the ECDSA public key generated from the seed  |

### CM_ECDSA_SIGN

Signs the SHA384 hash of the message with the ECDSA-384 key.

The signature consists of its `r` and `s` values described in [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final) encoded in big-endian byte order.

Command Code: `0x434D_4553` ("CMES")

*Table: `CM_ECDSA_SIGN` input arguments*
| **Name** | **Type**     | **Description**   |
| -------- | ------------ | ----------------- |
| chksum   | u32          |                   |
| CMK      | CMK          | Private key seed  |
| data len | u32          | Length of message |
| data     | u8[data len] | Message to sign   |

*Table: `CM_ECDSA_SIGN` output arguments*
| **Name**     | **Type** | **Description**                      |
| ------------ | -------- | ------------------------------------ |
| chksum       | u32      |                                      |
| fips_status  | u32      | FIPS approved or an error            |
| signature_r  | u8[48]   | The R BigNum of the ECDSA signature  |
| signature_s  | u8[48]   | The S BigNum of the ECDSA signature  |

### CM_ECDSA_VERIFY

Verifies the signature against the SHA384 hash of the message and ECDSA-384 key.

The signature consists of its `r` and `s` values described in [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final) encoded in big-endian byte order.

The command will only return a success if the signature is valid.

Command Code: `0x434D_4556` ("CMEV")

*Table: `CM_ECDSA_VERIFY` input arguments*
| **Name**     | **Type**     | **Description**                     |
| ------------ | ------------ | ----------------------------------- |
| chksum       | u32          |                                     |
| CMK          | CMK          | Private key seed                    |
| signature_r  | u8[48]       | The R BigNum of an ECDSA signature  |
| signature_s  | u8[48]       | The S BigNum of an ECDSA signature  |
| data len     | u32          | Length of message  |
| data         | u8[data len] | Message to check   |

*Table: `CM_ECDSA_VERIFY` output arguments*
| **Name**    | **Type** | **Description**            |
| ----------- | -------- | -------------------------- |
| chksum      | u32      |                            |
| fips_status | u32      | FIPS approved or an error  |

### CM_MLKEM_KEY_GEN

Generates an ML-KEM-1024 encapsulation key from the seed (seed\_d || seed\_z, 64 bytes) stored in a CMK with key usage `Mlkem`.

The key generation algorithm is described in [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).

Command Code: `0x434D_4C4B` ("CMLK")

*Table: `CM_MLKEM_KEY_GEN` input arguments*
| **Name** | **Type** | **Description**                          |
| -------- | -------- | ---------------------------------------- |
| chksum   | u32      |                                          |
| CMK      | CMK      | ML-KEM seed (seed\_d \|\| seed\_z)       |

*Table: `CM_MLKEM_KEY_GEN` output arguments*
| **Name**    | **Type** | **Description**                          |
| ----------- | -------- | ---------------------------------------- |
| chksum      | u32      |                                          |
| fips_status | u32      | FIPS approved or an error                |
| encaps_key  | u8[1568] | ML-KEM-1024 encapsulation key            |

### CM_MLKEM_ENCAPSULATE

Performs ML-KEM-1024 encapsulation against the provided encapsulation key, producing a ciphertext and a shared key wrapped as a CMK.

The encapsulation algorithm is described in [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).

Command Code: `0x434D_4C45` ("CMLE")

*Table: `CM_MLKEM_ENCAPSULATE` input arguments*
| **Name**    | **Type** | **Description**                          |
| ----------- | -------- | ---------------------------------------- |
| chksum      | u32      |                                          |
| key_usage   | u32      | Key usage for the output CMK             |
| encaps_key  | u8[1568] | ML-KEM-1024 encapsulation key            |

*Table: `CM_MLKEM_ENCAPSULATE` output arguments*
| **Name**    | **Type** | **Description**                          |
| ----------- | -------- | ---------------------------------------- |
| chksum      | u32      |                                          |
| fips_status | u32      | FIPS approved or an error                |
| ciphertext  | u8[1568] | ML-KEM-1024 ciphertext                   |
| shared_key  | CMK      | CMK of the shared secret key             |

### CM_MLKEM_DECAPSULATE

Performs ML-KEM-1024 decapsulation using the seed in the provided CMK and the given ciphertext, recovering the shared key wrapped as a CMK. This uses the hardware's combined keygen\_decapsulate operation to avoid materializing the full 3168-byte decapsulation key in memory.

The decapsulation algorithm is described in [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).

Command Code: `0x434D_4C44` ("CMLD")

*Table: `CM_MLKEM_DECAPSULATE` input arguments*
| **Name**    | **Type** | **Description**                          |
| ----------- | -------- | ---------------------------------------- |
| chksum      | u32      |                                          |
| key_usage   | u32      | Key usage for the output CMK             |
| CMK         | CMK      | ML-KEM seed (seed\_d \|\| seed\_z)       |
| ciphertext  | u8[1568] | ML-KEM-1024 ciphertext to decapsulate    |

*Table: `CM_MLKEM_DECAPSULATE` output arguments*
| **Name**    | **Type** | **Description**                          |
| ----------- | -------- | ---------------------------------------- |
| chksum      | u32      |                                          |
| fips_status | u32      | FIPS approved or an error                |
| shared_key  | CMK      | CMK of the shared secret key             |

### CM_AES_ENCRYPT_INIT

Generic AES operation for unauthenticated AES operations.
AES GCM operations use separate commands elsewhere.

AES-256-CBC only supports using a random 128-bit IV.

For CBC, the size must be a multiple of 16 bytes.
CTR mode supports input of any size up to the maximum cryptographic mailbox size.

The CMK must have been created for AES usage.

Command Code: `0x434D_4149` ("CMAI")

*Table: `CM_AES_ENCRYPT_INIT` input arguments*
| **Name**       | **Type**           | **Description**                       |
| -------------- | ------------------ | ------------------------------------- |
| chksum         | u32                |                                       |
| CMK            | CMK                | CMK of the key to use to encrypt      |
| mode/flags     | u32                | Requested mode and flags.             |
|                |                    | 0 = Reserved                          |
|                |                    | 1 = CBC                               |
|                |                    | 2 = CTR                               |
| plaintext size | u32                | MUST be non-zero                      |
| plaintext      | u8[plaintext size] | Data to encrypt                       |

*Table: `CM_AES_ENCRYPT_INIT` output arguments*
| **Name**        | **Type**            | **Description**                  |
| --------------- | ------------------- | -------------------------------- |
| chksum          | u32                 |                                  |
| fips_status     | u32                 | FIPS approved or an error        |
| context         | AES_CONTEXT         |                                  |
| iv              | u8[16]              |                                  |
| ciphertext size | u32                 |                                  |
| ciphertext      | u8[ciphertext size] | Output encrypted data            |

The encrypted and authenticated context's internal structure will be:

*Table: internal context for CM_AES_* operations*
| **Name**       | **Type** | **Description**                |
| -------------- | -------- | ------------------------------ |
| mode           | u32      |                                |
| key            | u8[32]   |                                |
| iv             | u8[16]   |                                |
| reserved       | u8[76]   | Reserved for additional fields |

The size of the (encrypted) context is always exactly 156 bytes,
and we will use the type `AES_CONTEXT` to represent `u8[156]`.

### CM_AES_ENCRYPT_UPDATE

This continues (or finishes) an AES computation started by `CM_AES_ENCRYPT_INIT` or from another `CM_AES_ENCRYPT_UPDATE`.

There is no `CM_AES_ENCRYPT_FINISH` since unauthenticated AES modes do not output a final tag.

The context MUST be passed in from `CM_AES_ENCRYPT_INIT` or `CM_AES_ENCRYPT_UPDATE`.

For CBC, the size must be a multiple of 16 bytes.
CTR mode supports input of any size up to the maximum cryptographic mailbox size.

Command Code: `0x434D_4155` ("CMAU")

*Table: `CM_AES_ENCRYPT_UPDATE` input arguments*
| **Name**       | **Type**           | **Description**  |
| -------------- | ------------------ | ---------------- |
| chksum         | u32                |                  |
| context        | AES_CONTEXT        |                  |
| plaintext size | u32                | MUST be non-zero |
| plaintext      | u8[plaintext size] | Data to encrypt  |

*Table: `CM_AES_ENCRYPT_UPDATE` output arguments*
| **Name**       | **Type**            | **Description**           |
| -------------- | ------------------- | ------------------------- |
| chksum         | u32                 |                           |
| fips_status    | u32                 | FIPS approved or an error |
| context        | AES_CONTEXT     |                               |
| cipertext size | u32                 |                           |
| ciphertext     | u8[ciphertext size] |                           |

### CM_AES_DECRYPT_INIT

Starts an AES-256 unauthenaticed decryption computation.

The CMK must have been created for AES usage.

For CBC, the size must be a multiple of 16 bytes.
CTR mode supports input of any size up to the maximum cryptographic mailbox size.

The IV must match what was passed and returned from the initial encryption operation.

Command Code: `0x434D_414A` ("CMAJ")

*Table: `CM_AES_DECRYPT_INIT` input arguments*
| **Name**        | **Type**            | **Description**           |
| --------------- | ------------------- | ------------------------- |
| chksum          | u32                 |                           |
| CMK             | CMK                 | CMK to use for decryption |
| mode/flags      | u32                 | Requested mode and flags. |
|                 |                     | 0 = Reserved              |
|                 |                     | 1 = CBC                   |
|                 |                     | 2 = CTR                   |
| iv              | u8[16]              |                           |
| ciphertext size | u32                 | MUST be non-zero          |
| ciphertext      | u8[ciphertext size] | Data to decrypt           |

*Table: `CM_AES_DECRYPT_INIT` output arguments*
| **Name**       | **Type**           | **Description**           |
| -------------- | ------------------ | ------------------------- |
| chksum         | u32                |                           |
| fips_status    | u32                | FIPS approved or an error |
| context        | AES_CONTEXT        |                           |
| plaintext size | u32                |                           |
| plaintext      | u8[plaintext size] | Decrypted data            |

The encrypted and authenticated context's internal structure will be the same as for encryption.

### CM_AES_DECRYPT_UPDATE

This continues an AES computation started by `CM_AES_DECRYPT_INIT` or from another `CM_AES_DECRYPT_UPDATE`.

There is no `CM_AES_DECRYPT_FINISH` since unauthenticated modes do not output a final tag.

The context MUST be passed in from `CM_AES_DECRYPT_INIT` or `CM_AES_DECRYPT_UPDATE`.

For CBC, the size must be a multiple of 16 bytes.
CTR mode supports input of any size up to the maximum cryptographic mailbox size.

Command Code: `0x434D_4156` ("CMAV")

*Table: `CM_AES_DECRYPT_UPDATE` input arguments*
| **Name**        | **Type**            | **Description**  |
| --------------- | ------------------- | ---------------- |
| chksum          | u32                 |                  |
| context         | AES_CONTEXT         |                  |
| ciphertext size | u32                 | MUST be non-zero |
| ciphertext      | u8[ciphertext size] | Data to decrypt  |

*Table: `CM_AES_DECRYPT_UPDATE` output arguments*
| **Name**       | **Type**           | **Description**           |
| -------------- | ------------------ | ------------------------- |
| chksum         | u32                |                           |
| fips_status    | u32                | FIPS approved or an error |
| context        | AES_CONTEXT        |                           |
| plaintext size | u32                |                           |
| plaintext      | u8[plaintext size] | Decrypted data            |

### CM_AES_GCM_ENCRYPT_INIT

Currently only supports AES-256-GCM with a random 96-bit IV.

Additional authenticated data (AAD) can only be passed during the `INIT` command, so is limited to the maximum cryptographic mailbox data size (4096 bytes).

The CMK must have been created for AES usage, except if the SPDM mode flag has been used, in which case the CMK must have been created for HMAC usage.

Command Code: `0x434D_4749` ("CMGI")

*Table: `CM_AES_GCM_ENCRYPT_INIT` input arguments*
| **Name**       | **Type**           | **Description**                  |
| -------------- | ------------------ | -------------------------------- |
| chksum         | u32                |                                  |
| reserved       | u32                |                                  |
| CMK            | CMK                | CMK of the key to use to encrypt |
| aad size       | u32                |                                  |
| aad            | u8[aad size]       | Additional authenticated data    |

*Table: `CM_AES_GCM_ENCRYPT_INIT` output arguments*
| **Name**       | **Type**            | **Description**                  |
| -------------- | ------------------- | -------------------------------- |
| chksum         | u32                 |                                  |
| fips_status    | u32                 | FIPS approved or an error        |
| context        | AES_GCM_CONTEXT     |                                  |
| iv             | u8[12]              |                                  |

The encrypted and authenticated context's internal structure will be:

*Table: internal context for CM_AES_GCM_ENCRYPT_* operations*
| **Name**       | **Type** | **Description**             |
| -------------- | -------- | --------------------------- |
| key            | u8[32]   |                             |
| iv             | u8[12]   |                             |
| aad length     | u32      |                             |
| GHASH state    | u8[16]   |                             |
| current length | u32      | value mod 16 is buffer size |
| buffer         | u8[16]   |                             |
| reserved       | u8[16]   |                             |

The size of the (encrypted) context is always exactly 128 bytes,
and we will use the type `AES_GCM_CONTEXT` to represent `u8[128]` below.


### CM_AES_GCM_SPDM_ENCRYPT_INIT

Derives the AES key and IV following the [SPDM 1.4](https://www.dmtf.org/dsp/dsp0274) and [Secured Messages using SPDM 1.1](https://www.dmtf.org/dsp/dsp0277) specifications.

Currently only supports AES-256-GCM.

Additional authenticated data (AAD) can only be passed during the `INIT` command, so is limited to the maximum cryptographic mailbox data size (4096 bytes).

The CMK must have been created for **HMAC** usage.

The CMK passed in should be the SPDM major secret CMK created for HMAC usage. The key and IV used for encryption shall follow the [SPDM 1.4](https://www.dmtf.org/dsp/dsp0274) section 12.7 derivation with `key_length` equal to 32 bytes and `iv_length` equal to 12 bytes.

```
EncryptionKey = HKDF-Expand(major-secret, bin_str5, key_length);
IV = HKDF-Expand(major-secret, bin_str6, iv_length);
bin_str5 = BinConcat(key_length, Version, "key", null);
bin_str6 = BinConcat(iv_length, Version, "iv", null);
```

The provided 64-bit message counter will be XOR'd with the IV to produce the message IV. The Secure SPDM standard requires the counter endianness flag to be little, but big endian is also supported to aid in compatibility with some implementations.

Note that it is **critical** that the same CMK and counter never be used more than once when encrypting or decrypting in SPDM mode as doing so could compromise the plaintext of the messages.

For the update and final operations, there are not any SPDM-specific commands; `CM_AES_GCM_ENCRYPT_UPDATE` and `CM_AES_GCM_ENCRYPT_FINAL` should be used.

Command Code: `0x434D_5345` ("CMSE")

*Table: `CM_AES_GCM_SPDM_ENCRYPT_INIT` input arguments*
| **Name**           | **Type**           | **Description**                   |
| ------------------ | ------------------ | --------------------------------- |
| chksum             | u32                |                                   |
| spdm version       | u8                 | The value should be equal to the  |
|                    |                    | byte representation of the SPDM   |
|                    |                    | version, e.g., 0x13 = SPDM 1.3    |
| counter endianness | u8                 | XOR the counter with the IV using |
|                    |                    | the given endianness.             |
|                    |                    | 0 = Little endian (standard)      |
|                    |                    | 1 = Big endian                    |
| reserved           | u8[2]              | Reserved                          |
| counter            | u8[8]              | 8-byte counter in little-endian   |
|                    |                    | format that is XOR'd into the IV  |
| CMK                | CMK                | CMK of the key to use to encrypt  |
| aad size           | u32                |                                   |
| aad                | u8[aad size]       | Additional authenticated data     |

*Table: `CM_AES_GCM_SPDM_ENCRYPT_INIT` output arguments*
| **Name**       | **Type**            | **Description**                  |
| -------------- | ------------------- | -------------------------------- |
| chksum         | u32                 |                                  |
| fips_status    | u32                 | FIPS approved or an error        |
| context        | AES_GCM_CONTEXT     |                                  |

Unlike in the standard AES GCM encrypt init command, the IV is *not* returned.

The encrypted and authenticated context's internal structure will be the same as for described in [CM_AES_GCM_ENCRYPT_INIT](#CM_AES_GCM_ENCRYPT_INIT).

### CM_AES_GCM_ENCRYPT_UPDATE

This continues an AES computation started by `CM_AES_GCM_ENCRYPT_INIT` or from another `CM_AES_GCM_ENCRYPT_UPDATE`.

The context MUST be passed in from `CM_AES_GCM_ENCRYPT_INIT` or `CM_AES_GCM_ENCRYPT_UPDATE`.

Command Code: `0x434D_4755` ("CMGU")

*Table: `CM_AES_GCM_ENCRYPT_UPDATE` input arguments*
| **Name**       | **Type**           | **Description**  |
| -------------- | ------------------ | ---------------- |
| chksum         | u32                |                  |
| context        | AES_GCM_CONTEXT    |                  |
| plaintext size | u32                | MUST be non-zero |
| plaintext      | u8[plaintext size] | Data to encrypt  |

*Table: `CM_AES_GCM_ENCRYPT_UPDATE` output arguments*
| **Name**       | **Type**            | **Description**                 |
| -------------- | ------------------- | ------------------------------- |
| chksum         | u32                 |                                 |
| fips_status    | u32                 | FIPS approved or an error       |
| context        | AES_GCM_CONTEXT     |                                 |
| cipertext size | u32                 | could be greater than plaintext by 16 bytes |
| ciphertext     | u8[ciphertext size] |                                 |

### CM_AES_GCM_ENCRYPT_FINAL

This finalizes the computation of the AES GCM encryption and produces the final ciphertext and tag.

The context MUST be passed in from `CM_AES_GCM_ENCRYPT_INIT` or `CM_AES_GCM_ENCRYPT_UPDATE`.

Command Code: `0x434D_4746` ("CMGF")

*Table: `CM_AES_GCM_ENCRYPT_FINAL` input arguments*
| **Name**       | **Type**           | **Description** |
| -------------- | ------------------ | --------------- |
| chksum         | u32                |                 |
| context        | AES_GCM_CONTEXT    |                  |
| plaintext size | u32                | MAY be 0        |
| plaintext      | u8[plaintext size] | Data to encrypt |

*Table: `CM_AES_GCM_ENCRYPT_FINAL` output arguments*
| **Name**       | **Type**            | **Description**                  |
| -------------- | ------------------- | -------------------------------- |
| chksum         | u32                 |                                  |
| fips_status    | u32                 | FIPS approved or an error        |
| tag            | u8[16]              |                                  |
| cipertext size | u32                 | could be greater than plaintext by 16 bytes |
| ciphertext     | u8[ciphertext size] |                                  |

The tag returned will always be 16 bytes. Shorter tags can be constructed by truncating.

### CM_AES_GCM_DECRYPT_INIT

Starts an AES-256-GCM decryption computation.

Currently only supports AES-256-GCM with a 96-bit IV.

Additional authenticated data (AAD) can only be passed during the `INIT` command, so is limited to the maximum cryptographic mailbox data size (4096 bytes).

The AAD and IV must match what was passed and returned from the encryption operation.

The CMK must have been created for **AES** usage.

Command Code: `0x434D_4449` ("CMDI")

*Table: `CM_AES_GCM_DECRYPT_INIT` input arguments*
| **Name**        | **Type**     | **Description**                  |
| --------------- | ------------ | -------------------------------- |
| chksum          | u32          |                                  |
| reserved        | u32          | Reserved                         |
| CMK             | CMK          | CMK to use for decryption        |
| iv              | u8[12]       |                                  |
| aad size        | u32          |                                  |
| aad             | u8[aad size] | Additional authenticated data    |

*Table: `CM_AES_GCM_DECRYPT_INIT` output arguments*
| **Name**       | **Type**           | **Description**           |
| -------------- | ------------------ | ------------------------- |
| chksum         | u32                |                           |
| fips_status    | u32                | FIPS approved or an error |
| context        | AES_GCM_CONTEXT    |                           |

The encrypted and authenticated context's internal structure will be the same as for encryption.

### CM_AES_GCM_SPDM_DECRYPT_INIT

Starts an AES-256-GCM decryption computation in SPDM mode.

Currently only supports AES-256-GCM with a 96-bit IV.

Additional authenticated data (AAD) can only be passed during the `INIT` command, so is limited to the maximum cryptographic mailbox data size (4096 bytes).

The AAD must match what was passed and returned from the encryption operation.

The CMK must have been created for **HMAC** usage.

The CMK passed in should be the SPDM major secret CMK created for HMAC usage. The key and IV used for encryption shall follow the [SPDM 1.4](https://www.dmtf.org/dsp/dsp0274) section 12.7 derivation with `key_length` 256 and `iv_length` 96.

```
EncryptionKey = HKDF-Expand(major-secret, bin_str5, key_length);
IV = HKDF-Expand(major-secret, bin_str6, iv_length);
bin_str5 = BinConcat(key_length, Version, "key", null);
bin_str6 = BinConcat(iv_length, Version, "iv", null);
```

The provided 64-bit message counter will be XOR'd with the IV to produce the message IV. The Secure SPDM standard requires the counter endianness flag to be little, but big endian is also supported to aid in compatibility with some implementations.

Note that it is **critical** that the same CMK and counter never be used more than once when encrypting or decrypting in SPDM mode as doing so could compromise the plaintext of the messages.

Command Code: `0x434D_5344` ("CMSD")

*Table: `CM_AES_GCM_SPDM_DECRYPT_INIT` input arguments*
| **Name**           | **Type**           | **Description**                   |
| ------------------ | ------------------ | --------------------------------- |
| chksum             | u32                |                                   |
| spdm version       | u8                 | The value should be equal to the  |
|                    |                    | byte representation of the SPDM   |
|                    |                    | version, e.g., 0x13 = SPDM 1.3    |
| counter endianness | u8                 | XOR the counter with the IV using |
|                    |                    | the given endianness.             |
|                    |                    | 0 = Little endian (standard)      |
|                    |                    | 1 = Big endian                    |
| reserved           | u8[2]              | Reserved                          |
| counter            | u8[8]              | 8-byte counter in little-endian   |
|                    |                    | format that is XOR'd into the IV  |
| CMK                | CMK                | CMK to use for decryption         |
| aad size           | u32                |                                   |
| aad                | u8[aad size]       | Additional authenticated data     |

*Table: `CM_AES_GCM_SPDM_DECRYPT_INIT` output arguments*
| **Name**       | **Type**           | **Description**           |
| -------------- | ------------------ | ------------------------- |
| chksum         | u32                |                           |
| fips_status    | u32                | FIPS approved or an error |
| context        | AES_GCM_CONTEXT    |                           |

The encrypted and authenticated context's internal structure will be the same as for encryption.

### CM_AES_GCM_DECRYPT_UPDATE

This continues an AES computation started by `CM_AES_GCM_DECRYPT_INIT` or from another `CM_AES_GCM_DECRYPT_UPDATE`.

The context MUST be passed in from `CM_AES_GCM_DECRYPT_INIT` or `CM_AES_GCM_DECRYPT_UPDATE`.

Command Code: `0x434D_4455` ("CMDU")

*Table: `CM_AES_GCM_DECRYPT_UPDATE` input arguments*
| **Name**        | **Type**            | **Description**  |
| --------------- | ------------------- | ---------------- |
| chksum          | u32                 |                  |
| context         | AES_GCM_CONTEXT     |                  |
| ciphertext size | u32                 | MUST be non-zero |
| ciphertext      | u8[ciphertext size] | Data to decrypt  |

*Table: `CM_AES_GCM_DECRYPT_UPDATE` output arguments*
| **Name**       | **Type**           | **Description**           |
| -------------- | ------------------ | ------------------------- |
| chksum         | u32                |                           |
| fips_status    | u32                | FIPS approved or an error |
| context        | AES_GCM_CONTEXT    |                           |
| plaintext size | u32                | MAY be 0                  |
| plaintext      | u8[plaintext size] |                           |

### CM_AES_GCM_DECRYPT_FINAL

This finalizes the computation of the AES GCM decryption and produces the final ciphertext.

The context MUST be passed in from `CM_AES_GCM_DECRYPT_INIT` or `CM_AES_GCM_DECRYPT_UPDATE`.

Tags between 0 and 16 bytes are supported but must be passed (on the right) with zeroes to 16 bytes.

The caller MUST verify that the tag verified field is set to 1 before using the result.

Command Code: `0x434D_4446` ("CMDF")

*Table: `CM_AES_GCM_DECRYPT_FINAL` input arguments*
| **Name**        | **Type**            | **Description**                   |
| --------------- | ------------------- | --------------------------------- |
| chksum          | u32                 |                                   |
| context         | AES_GCM_CONTEXT     |                                   |
| tag size        | u32                 | Can be 8, 9, ..., 16              |
| tag             | u8[16]              | Right-padded with zeroes          |
| ciphertext size | u32                 | MAY be 0                          |
| ciphertext      | u8[ciphertext size] | Data to decrypt                   |

*Table: `CM_AES_GCM_DECRYPT_FINAL` output arguments*
| **Name**       | **Type**           | **Description**                      |
| -------------- | ------------------ | ------------------------------------ |
| chksum         | u32                |                                      |
| fips_status    | u32                | FIPS approved or an error            |
| tag verified   | u32                | 1 if tags matched, 0 if they did not |
| plaintext size | u32                | MAY be 0                             |
| plaintext      | u8[plaintext size] |                                      |

### CM_AES_GCM_DECRYPT_DMA

Performs in-place AES-256-GCM decryption of data at an AXI address using DMA. This command is specifically designed for decrypting MCU firmware that was downloaded via the `RI_DOWNLOAD_ENCRYPTED_FIRMWARE` command.

**Important restrictions:**
- This command is only available in subsystem mode, as DMA is only available in subsystem.
- This command is only available for MCU.
- This command is only available when the boot mode is `EncryptedFirmware`, which is set by ROM when it receives the `RI_DOWNLOAD_ENCRYPTED_FIRMWARE` command.
- The command performs a two-pass operation:
  1. First pass: Verifies the SHA384 hash of the encrypted data at the AXI address
  2. Second pass: Performs in-place AES-GCM decryption via DMA

The CMK must be an AES key (key usage = 3) that was previously imported using `CM_IMPORT`.

Command Code: `0x434D_4444` ("CMDD")

*Table: `CM_AES_GCM_DECRYPT_DMA` input arguments*
| **Name**              | **Type**  | **Description**                                      |
| --------------------- | --------- | ---------------------------------------------------- |
| chksum                | u32       | Checksum over other input arguments                  |
| cmk                   | CMK       | Encrypted CMK containing the AES-256 key             |
| iv                    | u32[3]    | AES-GCM initialization vector (12 bytes)             |
| tag                   | u32[4]    | AES-GCM authentication tag (16 bytes)                |
| encrypted_data_sha384 | u8[48]    | SHA384 hash of the encrypted data for verification   |
| axi_addr_lo           | u32       | Lower 32 bits of the AXI address                     |
| axi_addr_hi           | u32       | Upper 32 bits of the AXI address                     |
| length                | u32       | Length of data to decrypt in bytes                   |
| aad_length            | u32       | Length of AAD in bytes (0-4095)                      |
| aad                   | u8[...]   | Additional authenticated data                        |

*Table: `CM_AES_GCM_DECRYPT_DMA` output arguments*
| **Name**     | **Type** | **Description**                                       |
| ------------ | -------- | ----------------------------------------------------- |
| chksum       | u32      | Checksum over other output arguments                  |
| fips_status  | u32      | FIPS approved or an error                             |
| tag_verified | u32      | 1 if GCM tag verification succeeded, 0 if it failed   |

### CM_ECDH_GENERATE

This computes the first half of an Elliptic Curve Diffie-Hellman exchange to compute an ephemeral shared key pair with another party.

Currently only supports the NIST P-384 curve.

The returned context must be passed to the `CM_ECDH_FINISH` command. The context contains the (encrypted) secret coefficient.

The returned exchange data format is the concatenation of the x- and y-coordinates of the public point encoded as big-endian integers, padded to 48 bytes each.

Command Code: `0x434D_4547` ("CMEG")

*Table: `CM_ECDH_GENERATE` input arguments*
| **Name**    | **Type** | **Description**      |
| ----------- | -------- | -------------------- |
| chksum      | u32      |                      |

*Table: `CM_ECDH_GENERATE` output arguments*
| **Name**      | **Type** | **Description**                       |
| ------------- | -------- | ------------------------------------- |
| chksum        | u32      |                                       |
| fips_status   | u32      | FIPS approved or an error             |
| context       | u8[76]   | Used as the input to `CM_ECDH_FINISH` |
| exchange data | u8[96]   | i.e., the public point                |

*Table: `CM_ECDH_GENERATE` / `CM_ECDH_FINISH` internal context*
| **Name**           | **Type** | **Description** |
| ------------------ | -------- | --------------- |
| Secret coefficient | u8[48]   |                 |

The encrypted context size (76 bytes) is the size of the internal context (48 bytes) plus as 12-byte IV and a 16-byte authentication tag.

### CM_ECDH_FINISH

This computes the second half of an Elliptic Curve Diffie-Hellman exchange.

Currently only supports the NIST P-384 curve.

The context must be passed from the `CM_ECDH_GENERATE` command.

The incoming exchange data MUST be the concatenation of the x- and y- coordinates of the other side's public point, encoded as big-endian integers, padded to 48 bytes each.

The produced shared secret is 384 bits.

The output CMK holds the raw shared secret, which must go through a key derivation function before it is used as a key:

* [NIST SP 800-56A Rev. 3, Section 5.8](https://doi.org/10.6028/NIST.SP.800-56Ar3) requires that the shared secret is used only by an approved key-derivation method and for no other purpose.
* [NIST SP 800-56C Rev. 2, Section 5](https://doi.org/10.6028/NIST.SP.800-56Cr2) specifies the approved extraction-then-expansion method, of which HKDF ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html)) is a version.
* [FIPS 140-3 Implementation Guidance, D.F](https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf) requires the key derivation function of a key agreement scheme to comply with SP 800-56C or to be one of the protocol KDFs listed in IG 2.4.B, which includes the SPDM key schedule.

Caliptra enforces this. The key usage MUST be HMAC, and the output CMK is only accepted as the IKM of `CM_HKDF_EXTRACT`. Its output is a regular HMAC key, from which `CM_HKDF_EXPAND` derives keys for other usages. Every other command that uses a key rejects the output CMK, including `CM_HMAC`, `CM_HKDF_EXPAND`, `CM_HMAC_KDF_COUNTER`, `CM_AES_GCM_SPDM_ENCRYPT_INIT`, `CM_AES_GCM_SPDM_DECRYPT_INIT` and the salt of `CM_HKDF_EXTRACT`. `CM_DELETE` accepts it.

Command Code: `0x434D_4546` ("CMEF")

*Table: `CM_ECDH_FINISH` input arguments*
| **Name**               | **Type** | **Description**                                          |
| ---------------------- | -------- | -------------------------------------------------------- |
| chksum                   |          |                                                              |
| context                | u8[76]   | This MUST come from the output of the `CM_ECDH_GENERATE` |
| key usage              | u32      | MUST be HMAC; other key usages are rejected              |
| incoming exchange data | u8[96]   | the other side's public point              |

The context used as an input is the same as the output context from `CM_ECDH_GENERATE` above.

*Table: `CM_ECDH_FINISH` output arguments*
| **Name**    | **Type** | **Description**                 |
| ----------- | -------- | ------------------------------- |
| chksum      | u32      |                                 |
| fips_status | u32      | FIPS approved or an error       |
| output CMK  | CMK      | Output CMK of the shared secret |


### CM_RANDOM_STIR

This allows additional entropy to be added to the underlying deterministic random bit generator, if the hardware is using a CSRNG DRBG.

Command Code: `0x434D_5253` ("CMRS")

*Table: `CM_RANDOM_STIR` input arguments*

| **Name**   | **Type**       | **Description** |
| ---------- | -------------- | --------------- |
| chksum     | u32            |                 |
| input size | u32            |                 |
| input      | u8[input size] |                 |

*Table: `CM_RANDOM_STIR` output arguments*
| **Name**    | **Type** | **Description**           |
| ----------- | -------- | ------------------------- |
| chksum      | u32      |                           |
| fips_status | u32      | FIPS approved or an error |

### CM_RANDOM_GENERATE

This generates random bytes that are returned from the internal RNG.

Command Code: `0x434D_5247` ("CMRG")

*Table: `CM_RANDOM_GENERATE` input arguments*

| **Name**            | **Type** | **Description** |
| ------------------- | -------- | --------------- |
| chksum              | u32      |                 |
| data size to return | u32      |                 |


*Table: `CM_RANDOM_GENERATE` output arguments*
| **Name**    | **Type**        | **Description**           |
| ----------- | --------------- | ------------------------- |
| chksum      | u32             |                           |
| fips_status | u32             | FIPS approved or an error |
| output size | u32             | size of output            |
| output      | u8[output size] |                           |

### CM\_DERIVE\_STABLE\_KEY

Derives an HMAC key that has a stable value across resets from either
IDevId, LDevId, or the Owner Root Key (derived from HEK seed).

The (interior) value of the returned CMK will be the stable across resets as it is derived indirectly from the IDevId or LDevId CDIs, or from the HEK-seed-derived Owner Root Key.
The actual encrypted bytes of the CMK will *not* be the same, and
the encrypted CMK itself cannot be used across resets. So, the key
will always need to be re-derived after every *cold* reset.

If a key usage other than HMAC is desired, then the KDF or HKDF
mailbox functions can be used to derive a key from the returned CMK.

`key_type = OwnerKey` is only available in subsystem mode when the Stable Owner
Key configuration is enabled (`SS_FW_FEATURE_CFG.STABLE_OWNER_KEY_EN`) and OCP LOCK is not
enabled. If these requirements are not met, the command fails with
`CMB_STABLE_OWNER_KEY_NOT_AVAILABLE`.

In Runtime, this command is restricted to the PL0 PAUSER authenticated by the
firmware manifest for all key types.

For `OwnerKey`, this command derives from the ROM-populated Stable Owner Root
Key. It first runs AES-256-CMAC KDF with `info` as the input data to produce an
intermediate key, then runs HMAC-SHA512 KDF with `b"Stable Owner Key" || info`
as the domain-separation input to produce the returned 64-byte HMAC key
material. Caliptra wraps that key material as an encrypted CMK before returning
it to the caller.

The command derivation is summarized below:

![CM_DERIVE_STABLE_KEY Derivation](../rom/dev/doc/svg/cm-derive-stable-key.svg)

Command Code: `0x494D_4453` ("IMDS")

*Table: `CM_DERIVE_STABLE_KEY` input arguments*

| **Name**      | **Type** | **Description** |
| --------      | -------- | --------------- |
| chksum        | u32      | Checksum over other input arguments, computed by the caller. Little endian.  |
| key_type      | u32      | Source key to derive the stable key from. **0x0000_0001:** IDevId  <br> **0x0000_0002:** LDevId <br> **0x0000_0003:** OwnerKey (derived from HEK seed) |
| info          | u8[32]   | Data to use in the key derivation. |

*Table: `CM_DERIVE_STABLE_KEY` output arguments*
| **Name**      | **Type** | **Description** |
| --------      | -------- | --------------- |
| chksum        | u32      | Checksum over other output arguments, computed by Caliptra. Little endian. |
| cmk           | CMK      | CMK that stores the stable key material |

### CM_IMPORT

Imports the specified key and returns a CMK for it.

Usage information is required so that the key can be verified and used appropriately.

Command Code: `0x434D_494D` ("CMIM")

*Table: `CM_IMPORT` input arguments*

| **Name**   | **Type**       | **Description**                         |
| ---------- | -------------- | --------------------------------------- |
| chksum     | u32            |                                         |
| key usage  | u32            | Tag to specify how the data can be used |
| input size | u32            | This MUST agree with the key usage      |
| input      | u8[input size] |                                         |

*Table: `CM_IMPORT` output arguments*
| **Name**    | **Type** | **Description**             |
| ----------- | -------- | --------------------------- |
| chksum      | u32      |                             |
| fips_status | u32      | FIPS approved or an error   |
| CMK         | CMK      | CMK containing imported key |

### CM_KEY_GEN

Generates a key using internal TRNG and returns an encrypted CMK for it.

Usage and size information are required so that the key can be verified and used appropriately.

Command Code: `0x434D_4B47` ("CMKG")

*Table: `CM_KEY_GEN` input arguments*

| **Name**   | **Type** | **Description**                         |
| ---------- | -------- | --------------------------------------- |
| chksum     | u32      |                                         |
| key usage  | u32      | Tag to specify how the data can be used |
| key size   | u32      | Size in bytes (must agree with usage)   |

*Table: `CM_KEY_GEN` output arguments*

| **Name**    | **Type** | **Description**              |
| ----------- | -------- | ---------------------------- |
| chksum      | u32      |                              |
| fips_status | u32      | FIPS approved or an error    |
| CMK         | CMK      | CMK containing generated key |

### CM_DELETE

Deletes the object stored with the given mailbox ID.

Command Code: `0x434D_444C` ("CMDL")

*Table: `CM_DELETE` input arguments*

| **Name** | **Type** | **Description** |
| -------- | -------- | --------------- |
| chksum   | u32      |                 |
| CMK      | CMK      | CMK to delete   |

*Table: `CM_DELETE` output arguments*
| **Name**    | **Type** | **Description**           |
| ----------- | -------- | ------------------------- |
| chksum      | u32      |                           |
| fips_status | u32      | FIPS approved or an error |

### CM_CLEAR

The entire contents of the CMK storage is wiped. All known keys will be invalidated.

Command Code: `0x434D_434C` ("CMCL")

`CM_CLEAR` takes no input arguments.

*Table: `CM_CLEAR` output arguments*
| **Name**    | **Type** | **Description**           |
| ----------- | -------- | ------------------------- |
| chksum      | u32      |                           |
| fips_status | u32      | FIPS approved or an error |

### CM_STATUS

Queries the status cryptographic mailbox system.

The usage storage records the number of entries used and total for for usage tracking.
Usage tracking is only currently implemented for AES, so this is is effectively the number of AES keys used and total potential available AES keys.

Command Code: `0x434D_5354` ("CMST")

`CM_STATUS` takes no input arguments.

*Table: `CM_STATUS` output arguments*
| **Name**            | **Type** | **Description**                      |
| ------------------- | -------- | ------------------------------------ |
| chksum              | u32      |                                      |
| fips_status         | u32      | FIPS approved or an error            |
| used usage storage  | u32      | CMK usage storage (in entries)       |
| total usage storage | u32      | Total CMK usage storage (in entries) |


### GET\_IDEV\_ECC384\_CSR

Command Code: `0x4944_4352` ("IDCR")

*Table: `GET_IDEV_ECC384_CSR` input arguments*

| **Name**      | **Type** | **Description** |
| --------      | -------- | --------------- |
| chksum      | u32      | Checksum over other input arguments, computed by the caller. Little endian.  |

*Table: `GET_IDEV_ECC384_CSR` output arguments*
| **Name**      | **Type** | **Description** |
| --------      | -------- | --------------- |
| chksum        | u32      | Checksum over other output arguments, computed by Caliptra. Little endian. |
| data\_size    | u32      | Length in bytes of the valid data in the data field.                       |
| data          | u8[...]  | DER-encoded ECC384 IDevID certificate signing request.                     |

### GET\_IDEV\_MLDSA87\_CSR

Command Code: `0x4944_4d52` ("IDMR")

*Table: `GET_IDEV_MLDSA87_CSR` input arguments*

| **Name**      | **Type** | **Description** |
| --------      | -------- | --------------- |
| chksum      | u32      | Checksum over other input arguments, computed by the caller. Little endian.  |

*Table: `GET_IDEV_MLDSA87_CSR` output arguments*
| **Name**      | **Type** | **Description** |
| --------      | -------- | --------------- |
| chksum        | u32      | Checksum over other output arguments, computed by Caliptra. Little endian. |
| data\_size    | u32      | Length in bytes of the valid data in the data field.                       |
| data          | u8[...]  | DER-encoded MLDSA87 IDevID certificate signing request.                    |

The `mfg_flag_gen_idev_id_csr` manufacturing flag **MUST** have been set to generate a CSR.

When called from ROM, if the CSR was not previously provisioned this command will return `FW_PROC_MAILBOX_UNPROVISIONED_CSR(0x0102000A)`.

When called from runtime, if the CSR was not previously provisioned this command will return `RUNTIME_GET_IDEV_ID_UNPROVISIONED(0x000E0051)`. If the ROM did not support CSR generation, this command will return `RUNTIME_GET_IDEV_ID_UNSUPPORTED_ROM(0x000E0052)`.

When the `mfg_flag_gen_idev_id_csr` flag has been set, the SoC **MUST** wait for the `flow_status_set_idevid_csr_ready` bit to be set by Caliptra. Once set, the SoC **MUST** clear the `mfg_flag_gen_idev_id_csr` flag for Caliptra to progress.

### GET\_FMC\_ALIAS\_ECC384\_CSR

Command Code: `0x464D_4352` ("FMCR")

*Table: `GET_FMC_ALIAS_ECC384_CSR` input arguments*

| **Name**      | **Type** | **Description** |
| --------      | -------- | --------------- |
| chksum      | u32      | Checksum over other input arguments, computed by the caller. Little endian.  |

*Table: `GET_FMC_ALIAS_ECC384_CSR` output arguments*
| **Name**      | **Type** | **Description** |
| --------      | -------- | --------------- |
| chksum        | u32      | Checksum over other output arguments, computed by Caliptra. Little endian. |
| data\_size    | u32      | Length in bytes of the valid data in the data field.                       |
| data          | u8[...]  | DER-encoded ECC384 FMC Alias certificate signing request.                  |

### GET\_FMC\_ALIAS\_MLDSA87\_CSR

Command Code: `0x464d_4452` ("FMDR")

*Table: `GET_FMC_ALIAS_MLDSA87_CSR` input arguments*

| **Name**      | **Type** | **Description** |
| --------      | -------- | --------------- |
| chksum      | u32      | Checksum over other input arguments, computed by the caller. Little endian.  |

*Table: `GET_FMC_ALIAS_MLDSA87_CSR` output arguments*
| **Name**      | **Type** | **Description** |
| --------      | -------- | --------------- |
| chksum        | u32      | Checksum over other output arguments, computed by Caliptra. Little endian. |
| data\_size    | u32      | Length in bytes of the valid data in the data field.                       |
| data          | u8[...]  | DER-encoded MLDSA87 FMC Alias certificate signing request.                 |

### GET\_ATTESTED\_ECC384\_CSR

Generates an attested ECC384 certificate signing request (CSR) in Entity Attestation Token (EAT) format as per the [OCP Device Identity Provisioning](https://opencomputeproject.github.io/Security/device-identity-provisioning/HEAD/) specification, signed by the `RT Alias` key for the requested Device Identity Key, or returns the keypair inventory discovery token when `key_id` is 0.

Command Code: `0x4145_4352` ("AECR")

*Table: `GET_ATTESTED_ECC384_CSR` input arguments*

| **Name**      | **Type** | **Description** |
| --------      | -------- | --------------- |
| chksum        | u32      | Checksum over other input arguments, computed by the caller. Little endian.  |
| key_id        | u32      | Key ID for which CSR is requested.<br> **0x0000_0000:** Keypair inventory discovery <br> **0x0000_0001:** LDevId <br> **0x0000_0002:** FMC Alias <br> **0x0000_0003:** RT Alias |
| nonce         | u8[32]   | Nonce to be included in the CSR EAT.|

*Table: `GET_ATTESTED_ECC384_CSR` output arguments*

| **Name**      | **Type** | **Description** |
| --------      | -------- | --------------- |
| chksum        | u32      | Checksum over other output arguments, computed by Caliptra. Little endian. |
| data\_size     | u32      | Length in bytes of the valid data in the data field.                      |
| data          | u8[...]  | COSE Sign1 signed EAT token containing attested CSR (or keypair inventory when key_id = 0). |

Starting in Caliptra 2.2, when `key_id` is `0x0000_0003` (`RT Alias`), the embedded CSR's `tcg-dice-TcbInfo` extension carries the 3-byte `vendorInfo` (`FwSvnInfo`) payload `[fw_min_svn, fw_fuse_svn, fw_soft_arb_svn]`.

### GET\_ATTESTED\_MLDSA87\_CSR

Generates an attested MLDSA87 certificate signing request (CSR) in Entity Attestation Token (EAT) format as per the [OCP Device Identity Provisioning](https://opencomputeproject.github.io/Security/device-identity-provisioning/HEAD/) specification, signed by the `RT Alias` key for the requested Device Identity Key, or returns the keypair inventory discovery token when `key_id` is 0.

Command Code: `0x414D_4352` ("AMCR")

*Table: `GET_ATTESTED_MLDSA87_CSR` input arguments*

| **Name**      | **Type** | **Description** |
| --------      | -------- | --------------- |
| chksum        | u32      | Checksum over other input arguments, computed by the caller. Little endian.  |
| key_id        | u32      | Key ID for which CSR is requested.<br> **0x0000_0000:** Keypair inventory discovery <br> **0x0000_0001:** LDevId <br> **0x0000_0002:** FMC Alias <br> **0x0000_0003:** RT Alias |
| nonce         | u8[32]   | Nonce to be included in the CSR EAT. |

*Table: `GET_ATTESTED_MLDSA87_CSR` output arguments*

| **Name**      | **Type** | **Description** |
| --------      | -------- | --------------- |
| chksum        | u32      | Checksum over other output arguments, computed by Caliptra. Little endian. |
| data\_size     | u32      | Length in bytes of the valid data in the data field.                      |
| data          | u8[...]  | COSE Sign1 signed EAT token containing attested CSR (or keypair inventory when key_id = 0). |

Starting in Caliptra 2.2, when `key_id` is `0x0000_0003` (`RT Alias`), the embedded CSR's `tcg-dice-TcbInfo` extension carries the same 3-byte `vendorInfo` (`FwSvnInfo`) payload (`[fw_min_svn, fw_fuse_svn, fw_soft_arb_svn]`) as `GET_ATTESTED_ECC384_CSR`.

### SIGN\_WITH\_EXPORTED\_ECDSA

Command Code: `0x5357_4545` ("SWEE")

**Note**: This command is only available in the locality of the PL0 PAUSER.

*Table: `SIGN_WITH_EXPORTED_ECDSA` input arguments*

| **Name**             | **Type** | **Description** |
| --------             | -------- | --------------- |
| chksum               | u32      | Checksum over other input arguments, computed by the caller. Little endian.         |
| exported_cdi_handle  | u8[32]   | The exported CDI handle returned by the DPE `DeriveContext` command. Opaque byte array; copy the bytes exactly as returned. |
| tbs                  | u8[48]   | The 48-byte SHA-384 digest to be signed. Raw byte array; no byte swapping is required. |

*Table: `SIGN_WITH_EXPORTED_ECDSA` output arguments*
| **Name**           | **Type** | **Description** |
| --------           | -------- | --------------- |
| derived_pubkey_x   | u8[48]   | The X BigNum of the ECDSA public key associated with the signing key.      |
| derived_pubkey_y   | u8[48]   | The Y BigNum of the ECDSA public key associated with the signing key.      |
| signature_r        | u8[48]   | The R BigNum of an ECDSA signature.                                        |
| signature_s        | u8[48]   | The S BigNum of an ECDSA signature.                                        |

The `exported_cdi_handle` can be created by calling `DeriveContext` with the `export-cdi` and `create-certificate` flags.

### SIGN\_WITH\_EXPORTED\_MLDSA

Command Code: `0x5357_4D4C` ("SWML")

**Note**: This command is only available in the locality of the PL0 PAUSER.

*Table: `SIGN_WITH_EXPORTED_MLDSA` input arguments*

| **Name**             | **Type** | **Description** |
| --------             | -------- | --------------- |
| chksum               | u32      | Checksum over other input arguments, computed by the caller. Little endian. |
| exported_cdi_handle  | u8[32]   | The exported CDI handle returned by the DPE `DeriveContext` command. Opaque byte array; copy the bytes exactly as returned. |
| sign_type            | u32      | Signing mode selector. `0` = `Mu` (64-byte pre-hash input), `1` = `Raw` (arbitrary byte array input). |
| tbs_size             | u32      | Length of the message to be signed. For `Mu`, this must be exactly 64 bytes. For `Raw`, this may be up to 1024 bytes. |
| tbs                  | u8[1024] | The message bytes to be signed. For `Mu`, this field contains a 64-byte message digest. For `Raw`, it contains the raw input bytes to sign. |

*Table: `SIGN_WITH_EXPORTED_MLDSA` output arguments*

| **Name**           | **Type** | **Description** |
| --------           | -------- | --------------- |
| derived_pubkey     | u8[2592] | The ML-DSA public key derived from the exported CDI handle and the DPE environment. |
| signature          | u8[4627] | The ML-DSA signature produced by the derived key. |

The `exported_cdi_handle` can be created by calling `DeriveContext` with the `export-cdi` and `create-certificate` flags.

This command derives an ML-DSA key pair from the provided exported CDI handle and signs either:

- a 64-byte `Mu` message digest, or
- a `Raw` message payload of up to 1024 bytes.

The command performs the signing under PL0-only access control and returns the derived public key together with the signature.

### REVOKE\_EXPORTED\_CDI\_HANDLE

Command Code: `5256_4348` ("RVCH")

**Note**: This command is only available in the locality of the PL0 PAUSER.

*Table: `REVOKE_EXPORTED_CDI_HANDLE` input arguments*

| **Name**             | **Type** | **Description** |
| --------             | -------- | --------------- |
| chksum               | u32      | Checksum over other input arguments, computed by the caller. Little endian.         |
| exported_cdi_handle  | u8[32]   | The exported CDI handle returned by the DPE `DeriveContext` command. Opaque byte array; copy the bytes exactly as returned. |

The `exported_cdi_handle` can be created by calling `DeriveContext` with the `export-cdi` and `create-certificate` flags.

The `exported_cdi_handle` is no longer usable after calling `REVOKE_EXPORTED_CDI_HANDLE` with it. After the `exported_cdi_handle`
has been revoked, a new exported CDI handle can be created by calling `DeriveContext` with the `export-cdi` and `create-certificate` flags.

### EXTERNAL_MAILBOX_CMD

Command Code: `0x4558_544D` ("EXTM")

**Important restrictions:**
- This command is only available in subsystem mode in 2.1+.
- This command is only available for MCU.

Executes a mailbox command located at an AXI address.
This allows for executing mailbox commands that are larger than the mailbox allows.

This is currently mostly useful for FIRMWARE_LOAD (as part of an update) or SET_AUTH_MANIFEST.

The response is still written to the mailbox.

The checksum is over the EXTM command, *not* the command that is loaded over AXI.
That external command will still need its own checksum, if applicable.

*Table: `EXTERNAL_MAILBOX_CMD` input arguments*

| **Name**             | **Type** | **Description** |
| --------             | -------- | --------------- |
| chksum               | u32      | Checksum over other input arguments, computed by the caller. Little endian.       |
| command_id           | u32      | Command ID for the mailbox command to be executed. Little endian.                     |
| command_size         | u32      | Size of the mailbox command to be executed. Little endian.                               |
| axi_address_low      | u32      | Lower 32 bits of the AXI address that contains the mailbox command. Little endian. |
| axi_address_high     | u32      | High 32 bits of the AXI address that contains the mailbox command. Little endian. |

The response will be the response of the executed external command.

### REALLOCATE\_DPE\_CONTEXT\_LIMITS

Command Code: '5243_5458` ("RCTX")

**Note**: This command is only available in the locality of the PL0 PAUSER.

*Table: `REALLOCATE_DPE_CONTEXT_LIMITS` input arguments*

| **Name**           | **Type** | **Description** |
| --------           | -------- | --------------- |
| chksum             | u32      | Checksum over other input arguments, computed by the caller. Little endian.         |
| pl0_context_limit  | u32      | Number of contexts to allocate to PL0. PL1 will receive remaining contexts. |

*Table: `REALLOCATE_DPE_CONTEXT_LIMITS` output arguments*
| **Name**              | **Type** | **Description** |
| --------              | -------- | --------------- |
| chksum                | u32      | Checksum over other output arguments, computed by Caliptra. Little endian. |
| fips_status           | u32      | Indicates if the command is FIPS approved or an error.                     |
| new_pl0_context_limit | u32      | Number of contexts assigned to PL0 after the reallocation                  |
| new_pl1_context_limit | u32      | Number of contexts assigned to PL1 after the reallocation                  |

This allows the user to reallocate the 64 DPE contexts between PL0 and PL1. By default, each gets 32 contexts.

**Note**: 2 PL0 contexts are used by Caliptra itself during initialization.

### FE\_PROG

Programs Field Entropy (FE) into one of 4 FE partitions in the OTP fuse controller. This command
is typically used during device provisioning flows.

**Note**: This command is only available when the device is in the **Production** lifecycle state.

Command Code: `0x4645_5052` ("FEPR")

*Table: `FE_PROG` input arguments*

| **Name**    | **Type** | **Description**
| --------    | -------- | ---------------
| chksum      | u32      | Checksum over other input arguments, computed by the caller. Little endian.
| partition   | u32      | FE partition number (valid values: 0–3).

`FE_PROG` returns no output arguments other than the mailbox response header.

### ZEROIZE\_UDS\_FE

Permanently zeroizes the selected UDS and Field Entropy (FE) OTP partitions, including
their seeds, digests, and zeroization markers. Runtime uses the same OTP programming
flow and read-back verification as ROM.

This command is restricted to **PL0** and **subsystem mode**, where Caliptra can
access the OTP fuse controller through DMA. The caller must authorize the destructive
operation before submitting it; this command does not implement the MCU's external
challenge/signature authorization protocol.

Command Code: `0x5A45_5546` ("ZEUF")

*Table: `ZEROIZE_UDS_FE` input arguments*

| **Name** | **Type** | **Description**
| -------- | -------- | ---------------
| chksum   | u32      | Checksum over other input arguments, computed by the caller. Little endian.
| flags    | u32      | Partition-selection bitmask: bit 0 selects UDS; bits 1 through 4 select FE0 through FE3.

At least one partition must be selected. Reserved flag bits must be zero. Invalid
lengths or flags are rejected before OTP changes or shutdown. Requests from PL1 or
outside subsystem mode are also rejected without changing OTP or shutting down.

*Table: `ZEROIZE_UDS_FE` output arguments*

| **Name**    | **Type** | **Description**
| ----------- | -------- | ---------------
| chksum      | u32      | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips_status | u32      | Standard mailbox response status.
| dpe_result  | u32      | `0` if every selected partition passed zeroization read-back verification; `1` if zeroization failed.

The response is the existing 12-byte `ZeroizeUdsFeResp` used by ROM. Callers must
read and check `dpe_result`; successful mailbox transport or an 8-byte response
header alone is not proof of zeroization. A failure may follow partial, irreversible
zeroization, and unattempted or unselected partitions are not reported as zeroized.
The specific OTP error is reported in `CPTRA_FW_ERROR_NON_FATAL`.

After any valid zeroization attempt, Runtime clears its cryptographic engines,
key vault, and persistent state using the existing shutdown cleanup path. It returns
the result and enters the terminal `RUNTIME_SHUTDOWN` state even if OTP zeroization
failed. A cleanup failure causes mailbox command failure and still enters terminal
shutdown. Caliptra cannot service further Runtime requests without reset.

This command does not transition the lifecycle controller to RMA or update the
MCU's field-entropy state markers. The MCU remains responsible for those operations,
and must not request RMA unless zeroization has succeeded and the required OTP state
has been verified.

### PRODUCTION\_AUTH\_DEBUG\_UNLOCK\_REQ

Initiates the production debug unlock flow by generating a cryptographic challenge. The caller
must solve the challenge by signing it with the appropriate ECC and MLDSA keys and returning
the result via the [`PRODUCTION_AUTH_DEBUG_UNLOCK_TOKEN`](#production_auth_debug_unlock_token)
command.

This command performs the same function as the ROM's `AUTH_DEBUG_UNLOCK_REQ` command
(documented in the [ROM README](../rom/dev/README.md#debug-unlock)), but is available at
runtime.

**Note**: This command requires the device to be in the **Production** lifecycle state and the
`PROD_DEBUG_UNLOCK_REQ` bit in the `SS_DBG_MANUF_SERVICE_REG_REQ` register to be set.

Command Code: `0x5044_5552` ("PDUR")

*Table: `PRODUCTION_AUTH_DEBUG_UNLOCK_REQ` input arguments*

| **Name**      | **Type** | **Description**
| --------      | -------- | ---------------
| chksum        | u32      | Checksum over other input arguments, computed by the caller. Little endian.
| length        | u32      | Length of the payload in DWORDs.
| unlock\_level | u8       | Debug unlock level (1–8).
| reserved      | u8[3]    | Reserved.

*Table: `PRODUCTION_AUTH_DEBUG_UNLOCK_REQ` output arguments*

| **Name**                    | **Type** | **Description**
| --------                    | -------- | ---------------
| chksum                      | u32      | Checksum over other output arguments, computed by Caliptra. Little endian.
| fips\_status                | u32      | Indicates if the command is FIPS approved or an error.
| length                      | u32      | Length of the response payload in DWORDs.
| unique\_device\_identifier  | u8[32]   | Device identifier of the Caliptra device. Byte array; pass through as-is to the token command.
| challenge                   | u8[48]   | Random challenge number generated by Caliptra. Byte array; pass through as-is to the token command.

### PRODUCTION\_AUTH\_DEBUG\_UNLOCK\_TOKEN

Completes the production debug unlock handshake by validating the caller's solution to the
challenge generated by
[`PRODUCTION_AUTH_DEBUG_UNLOCK_REQ`](#production_auth_debug_unlock_req). The caller must
provide the device identifier and challenge from the previous request along with ECC-384 and
ML-DSA-87 signatures proving possession of the authorized debug unlock key.

Upon successful validation, Caliptra authorizes the debug unlock by setting the unlock level
in the `SS_SOC_DBG_UNLOCK_LEVEL` register.

This command performs the same function as the ROM's `AUTH_DEBUG_UNLOCK_TOKEN` command
(documented in the [ROM README](../rom/dev/README.md#debug-unlock)), but is available at
runtime.

**Note**: This command requires a preceding successful `PRODUCTION_AUTH_DEBUG_UNLOCK_REQ` in
the same boot session. The challenge is consumed on use and cannot be replayed.

Command Code: `0x5044_5554` ("PDUT")

*Table: `PRODUCTION_AUTH_DEBUG_UNLOCK_TOKEN` input arguments*

| **Name**                    | **Type**  | **Description**
| --------                    | --------  | ---------------
| chksum                      | u32       | Checksum over other input arguments, computed by the caller. Little endian.
| length                      | u32       | Length of the payload in DWORDs.
| unique\_device\_identifier  | u8[32]    | Device identifier (must match value from challenge response). Byte array; copied verbatim from the challenge response.
| unlock\_level               | u8        | Debug unlock level (1–8, must match the original request).
| reserved                    | u8[3]     | Reserved.
| challenge                   | u8[48]    | Challenge (must match value from challenge response). Byte array; copied verbatim from the challenge response.
| ecc\_public\_key            | u8[96]    | ECC P-384 public key (X &#124;&#124; Y, 48 bytes each). See [Byte order of cryptographic fields](#byte-order-of-cryptographic-fields).
| mldsa\_public\_key          | u8[2592]  | ML-DSA-87 public key. See [Byte order of cryptographic fields](#byte-order-of-cryptographic-fields).
| ecc\_signature              | u8[96]    | ECC P-384 signature over the SHA2-384 message digest. R (48 bytes) &#124; S (48 bytes). See [Byte order of cryptographic fields](#byte-order-of-cryptographic-fields).
| mldsa\_signature            | u8[4628]  | ML-DSA-87 signature over the SHA2-512 message digest (4627 bytes + 1 reserved byte). See [Byte order of cryptographic fields](#byte-order-of-cryptographic-fields).

The signed message for both ECC and ML-DSA signatures is the hash of the concatenation:
`unique_device_identifier || unlock_level || reserved || challenge` (all as raw bytes).
ECC uses SHA2-384; ML-DSA uses SHA2-512.

`PRODUCTION_AUTH_DEBUG_UNLOCK_TOKEN` returns no output arguments other than the mailbox
response header.

### INCREASE\_FW\_SOFT\_ARB\_SVN

Available in Caliptra 2.2+. Increases the volatile firmware soft anti-rollback SVN floor (`fw_soft_arb_svn`) enforced by ROM across subsequent `FIRMWARE_LOAD` updates and warm resets until the next cold reset.

Command Code: `0x5341_5242` ("SARB")

**Important restrictions:**
- This command is only available in the locality of the PL0 PAUSER.
- This command is accepted only via the direct mailbox (not via `EXTERNAL_MAILBOX_CMD`).
- Requires ROM support advertised via `ROM_CAP_SOFT_ARB_SVN`; otherwise Runtime returns `RUNTIME_UNIMPLEMENTED_COMMAND`.
- Rejected with `RUNTIME_SOFT_ARB_SVN_DISABLED` when the device lifecycle is `Unprovisioned` or the `anti_rollback_disable` fuse is set.

*Table: `INCREASE_FW_SOFT_ARB_SVN` input arguments*

| **Name** | **Type** | **Description** |
| -------- | -------- | --------------- |
| chksum   | u32      | Checksum over other input arguments, computed by the caller. Little endian. |
| svn      | u32      | Requested new soft anti-rollback SVN floor. Must satisfy `current_soft_arb_svn <= svn <= fw_svn`. |

Behavior:
- If `svn < current_soft_arb_svn` or `svn > fw_svn`, Runtime rejects the command with `RUNTIME_INVALID_SOFT_ARB_SVN`.
- If `svn == current_soft_arb_svn`, Runtime completes the command as a no-op (`CMD_COMPLETE`) without triggering a reset.
- If `svn > current_soft_arb_svn`, Runtime leaves the mailbox payload intact and triggers an impactless Update Reset so ROM validates and commits the new floor in protected persistent data, completes the mailbox transaction (`CMD_COMPLETE`), and hands off to FMC and Runtime. FMC re-derives the `RT_Alias` certificates with the updated `FwSvnInfo` while preserving Runtime PCRs and DPE state.

`INCREASE_FW_SOFT_ARB_SVN` returns no output arguments.

## Checksum

For every command except for FIRMWARE_LOAD, the request and response feature a checksum. This
mitigates glitches between clients and Caliptra.

The checksum is a little-endian 32-bit value, defined as:

```text
0 - (SUM(command code bytes) + SUM(request/response bytes))
```

The sum of all bytes in a request/response body, and command code, should be
zero.

If Caliptra detects an invalid checksum in input parameters, it returns
`BAD_CHKSUM` as the result.

Caliptra also computes a checksum over all of the responses and writes it to the
chksum field.

## FIPS status

For successful commands, the firmware responds with a FIPS status indicating whether the service is FIPS approved. A non-approved status is not a command error.

*Table: FIPS status codes*

| **Name**        | **Value**                   | Description                                         |
| --------------- | --------------------------- | --------------------------------------------------- |
| `FIPS_APPROVED` | `0x0000_0000`               | Status of command is FIPS approved                  |
| `FIPS_NOT_APPROVED_USER_SUPPLIED_DIGEST` | `0x5553_5244` | Command is not FIPS approved because the caller supplied the digest instead of the raw message |
| `RESERVED`      | `0x0000_0002 - 0xFFFF_FFFF` | Other values reserved, will not be sent by Caliptra |

## Runtime Firmware updates

Caliptra Runtime Firmware accepts impactless updates that update
Caliptra’s firmware without resetting other cores in the SoC.

### Applying updates

A Runtime Firmware update is triggered by the `FIRMWARE_LOAD` command. Upon
receiving this command, Runtime Firmware does the following:

1. Locks the mailbox to writes
1. Invokes impactless reset

(In Caliptra 2.2+, `INCREASE_FW_SOFT_ARB_SVN` also uses this impactless reset handoff when raising the volatile soft anti-rollback SVN floor.)

After impactless reset is invoked, FMC loads the hash of the image
from the verified Manifest into the necessary PCRs:

1. Runtime Journey PCR
1. Runtime Latest PCR

If ROM validation of the image fails:

* ROM SHALL NOT clear the Runtime Latest PCR. It SHALL still re-lock this
  PCR with the existing value.
* FMC SHALL NOT extend either of the Runtime PCRs.

### Boot process after update

After an impactless update is applied, the new Runtime Firmware is
able to sample a register to determine if it has undergone an Impactless Reset. In
this case, the new Runtime Firmware must:

1. Validate DPE state in SRAM
    1. Ensure the TCI tree is well-formed
    1. Ensure all nodes chain to the root (TYPE = RTMR, “Internal TCI” flag is set)
1. Verify that the “Latest TCI” field of the TCI Node that contains the
   Runtime PCRs (TYPE = RTMR, “Internal TCI” flag is set) matches the
   “Latest” and Journey Runtime PCR values.
    1. Ensure `SHA384_HASH(0x00..00, TCI from SRAM) == RT_FW_JOURNEY_PCR`
1. Check that retired and inactive contexts do not have tags
1. If any validations fail, Runtime Firmware executes the
   `DISABLE_ATTESTATION` command

## DICE Protection Environment (DPE)

Caliptra Runtime Firmware SHALL implement a profile of the DICE Protection
Environment (DPE) API.

### PAUSER privilege levels

Caliptra uses PAUSER as a HW mechanism to distinguish DPE Client localities.
Caliptra models PAUSER callers to its mailbox as having 1 of 2 privilege levels:

* PL0 - High privilege. Only 1 PAUSER in the SoC may be at PL0. The PL0 PAUSER
  is denoted in the signed Caliptra firmware image. The PL0 PAUSER may call any
  supported DPE commands. Only PL0 can use the CertifyKey command. Success of the
  CertifyKey command signifies to the caller that it is at PL0. Only PL0 can use
  the POPULATE\_IDEV\_ECC384\_CERT and POPULATE\_IDEV\_MLDSA87\_CERT mailbox commands.
* PL1 - Restricted privilege. All other PAUSERs in the SoC are PL1. Caliptra
  SHALL fail any calls to the DPE CertifyKey with format=X509 by PL1 callers.
  PL1 callers should use the CSR format instead.

PAUSER and Locality map 1:1. Consequently, only the single DPE Client associated
with PL0 level, is authorized to invoke CertifyKey DPE command with format=x509.
All other DPE Clients have instead restricted privileges associated to PL1 (as
described above).

#### PAUSER privilege level active context limits

Each active context in DPE is activated from either PL0 or PL1 through the
InvokeDpe mailbox command calling the DeriveContext or InitializeContext DPE
commands. However, a caller could easily exhaust space in DPE's context array
by repeatedly calling the aforementioned DPE commands with certain flags set.

To prevent this, we establish active context limits for each PAUSER
privilege level:

* PL0 - 32 active contexts
* PL1 - 32 active contexts

If a DPE command were to activate a new context such that the total number of
active contexts in a privilege level is above its active context limit, the
InvokeDpe command should fail.

At boot Caliptra Runtime FW consumes part of the PL0 active contexts (initially 32) to DeriveContext for:
   - RTFW Journey (RTFJ) Measurement (1)
   - Caliptra Configured Initialization Values digest (CCIV) (1)
   - ROM Stashed Measurements (max 8)

Further, it is not allowed for PL1 to call DeriveContext with the intent to change locality to PL0's locality; this would increase the number
of active contexts in PL0's locality, and hence allow PL1 to DOS PL0.

### Caliptra DPE Profile

Caliptra defines the **Caliptra DPE Profile**, which inherits from the [OCP DPE iRoT Profile](https://github.com/opencomputeproject/Security/tree/main/specifications/dpe-irot-profile) (`DPE_PROFILE_IROT_P384_SHA384`) with some modifications. This section describes the profile attributes and specific requirements for the Caliptra DPE implementation.

| Name                       | Value                          | Description                                                                                            |
| -------------------------- | ------------------------------ | ------------------------------------------------------------------------------------------------------ |
| Profile Variant            | `Caliptra DPE Profile`         | Derived from `DPE_PROFILE_IROT_P384_SHA384`.                                                           |
| KDF                        | SP800-108 HMAC-CTR             | KDF to use for CDI (tcg.derive.kdf-sha384) and asymmetric key (tcg.derive.kdf-sha384-p384) derivation. |
| Simulation Context Support | Yes                            | Whether Caliptra implements the optional Simulation Contexts feature.                                  |
| Supports ExtendTci         | Yes                            | Whether Caliptra implements the optional ExtendTci command.                                            |
| Supports Auto Init         | Yes                            | Whether Caliptra will automatically initialize the default DPE context.                                |
| Supports Rotate Context    | Yes                            | Whether Caliptra supports the optional RotateContextHandle command.                                    |
| CertifyKey Alias Key       | Caliptra Runtime Alias Key     | The key that will be used to sign certificates that are produced by the DPE CertifyKey command.        |
| `export-cdi-format`        | KeyVault Slot Handle           | Overrides the iRoT profile default (which returns the actual CDI) to return a 32-byte handle to a KeyVault slot instead. |

### Supported DPE commands

Caliptra DPE supports the following commands:

* GetProfile
* InitializeContext
* DeriveContext
    * **Note**: The "export-cdi" flag is only available in the locality of the PL0 PAUSER.
    * **Note**: The value returned when `export-cdi` is requested is a 32-byte handle to a KeyVault slot containing the CDI, not the actual CDI. This overrides the default iRoT profile behavior.
* CertifyKey
  * Caliptra DPE supports two formats for CertifyKey: X.509 and PKCS#10 CSR.
    X.509 is only available to PL0 PAUSERs.
* Sign
* RotateContextHandle
* DestroyContext
* GetCertificateChain

### DPE state atomicity

This implementation guarantees that no internal DPE state is changed if a
command fails for any reason. This includes context handle rotation; single-use
context handles are not rotated if a command fails.

On failure, DPE only returns a command header, with no additional
command-specific response parameters. This is in line with the CBOR-based
main DPE spec, which does not return a response payload on failure.

### Initializing DPE

Caliptra Runtime Firmware is responsible for initializing DPE’s default context.

* Runtime Firmware SHALL initialize the default context in “internal-cdi” mode.
* Perform the following initial measurements:
  * Call DeriveContext with Caliptra RT PCRs
    * INPUT\_DATA = PCRX (RT journey PCR as defined in the FHT)
    * TYPE = “RTMR”
    * CONTEXT\_HANDLE = default context
    * TARGET\_LOCALITY = Caliptra locality (0xFFFFFFFF)
  * Call DeriveContext with hash of initialization values below
    * INPUT\_DATA = Hash of:
      * [CPTRA\_VALID\_PAUSER register](https://chipsalliance.github.io/caliptra-rtl/main/internal-regs/?p=clp.soc_ifc_reg.CPTRA_MBOX_VALID_PAUSER%5B0%5D)
      * PL0 PAUSER locality
      * Flags from FW image manifest header
      * FMC load address
      * FMC entry point
      * Runtime load address
      * Runtime entry point
    * TYPE = "CCIV"
    * CONTEXT\_HANDLE = default context
    * TARGET\_LOCALITY = PL0 PAUSER
  * Call DeriveContext for each STASH\_MEASUREMENT call made during Caliptra ROM execution
    * INPUT\_DATA = `measurement` parameter to STASH\_MEASUREMENT
    * TYPE = `type` parameter to STASH\_MEASUREMENT
    * CONTEXT\_HANDLE = default context
    * TARGET\_LOCALITY = PL0 PAUSER

### CDI derivation

The DPE Sign and CertifyKey commands derive an asymmetric key for that handle.

DPE first collects measurements and concatenates them in a byte buffer,
`MEASUREMENT_DATA`:

* LABEL parameter passed to Sign or CertifyKey.
* The `TCI_NODE_DATA` structures in the path from the current TCI node to the
  root, inclusive, starting with the current node.

To derive a CDI for a given context, DPE shall use KeyVault hardware with the
following inputs:

* CDI = Runtime Firmware CDI (from KeyVault)
* Label = LABEL parameter provided to Sign or CertifyKey
* Context = `MEASUREMENT_DATA`

The CDI shall be loaded into KeyVault slot 8.

### Leaf key derivation

To derive an asymmetric key for Sign and CertifyKey, Runtime Firmware does the following:

* Derives an ECC P384 keypair from KV slot 8 CDI into KV slot 9
* For CertifyKey: Requests the public key
* For Sign: Signs passed data
* Erases KeyVault slots 8 and 9

### Internal representation of TCI nodes

| **Byte offset** | **Bits** | **Name**         | **Description**                                                                       |
| --------------- | -------- | ---------------- | ------------------------------------------------------------------------------------- |
| 0x00            | 383:0    | `TCI_CURRENT`    | Current TCI measurement value                                                         |
| 0x30            | 383:0    | `TCI_CUMULATIVE` | TCI measurement value                                                                 |
| 0x60            | 31:0     | `TYPE`           | `TYPE` parameter to the DeriveContext call that created this node                     |
| 0x64            | 31:0     | `LOCALITY`       | `TARGET_LOCALITY` parameter to the DeriveContext call that created this node (PAUSER) |

### Certificate generation

The DPE Runtime Alias Key SHALL sign DPE leaf certificates and CSRs.

The DPE `GET_CERTIFICATE_CHAIN` command shall return the following certificates:

* IDevID (optionally added by the SoC via POPULATE\_IDEV\_ECC384\_CERT)
* LDevID
* FMC Alias
* Runtime Alias

### DPE leaf certificate definition

| Field                          | Sub field          | Value
| -------------                  | ---------          | ---------
| Version                        | v3                 | 2
| Serial Number                  |                    | First 20 bytes of sha256 hash of DPE Alias public key
| Issuer Name                    | CN                 | Caliptra Runtime Alias
|                                | serialNumber       | First 20 bytes of sha384 hash of Runtime Alias public key
| Validity                       | notBefore          | notBefore from firmware manifest
|                                | notAfter           | notAfter from firmware manifest
| Subject Name                   | CN                 | Caliptra DPE Leaf
|                                | serialNumber       | SHA384 hash of Subject public key
| Subject Public Key Info        | Algorithm          | ecdsa-with-SHA384
|                                | Parameters         | Named Curve = prime384v1
|                                | Public Key         | DPE Alias Public Key value
| Signature Algorithm Identifier | Algorithm          | ecdsa-with-SHA384
|                                | Parameters         | Named Curve = prime384v1
| Signature Value                |                    | Digital signature for the certificate
| KeyUsage                       | keyCertSign        | 1
| Basic Constraints              | CA                 | False
| Policy OIDs                    |                    | id-tcg-kp-attestLoc
| tcg-dice-MultiTcbInfo\*        | FWIDs              | [0] "Current" TCI Value. Latest `INPUT_DATA` made by DeriveContext
|                                | IntegrityRegisters | [0] "Journey" TCI Value.
|                                | Type               | 4-byte TYPE field of TCI node
|                                | VendorInfo         | Locality of the caller (analog for PAUSER)

\*MultiTcbInfo contains one TcbInfo for each TCI Node in the path from the
current TCI Node to the root. Max of 32.
