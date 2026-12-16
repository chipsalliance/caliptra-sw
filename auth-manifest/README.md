## SOC Manifest

The Caliptra SOC manifest has two main components: [Preamble](#preamble) and [Image Metadata Collection](#image-metadata-collection)

### **Preamble**

  The Preamble section contains the authorization manifest **ECC** and **PQC (LMS or MLDSA)** public keys of the vendor and the owner.
  These public keys correspond to the private keys that sign the [Image Metadata Collection (IMC)](#image-metadata-collection) section.
  Those signatures are also stored in the Preamble.
  The Caliptra firmware's ECC and PQC private keys endorse the manifest's public keys, and these endorsements (signatures) are part of the Preamble as well.

  *Note: Do not treat the entire manifest as little endian. Scalar `u32` fields use little-endian layout. ECC key and signature fields are stored as big-endian `u32` words. Raw byte-array fields, such as image hashes, use the exact byte sequence produced by standard tools like OpenSSL unless a field description explicitly says otherwise.*

| Field                              | Size (bytes) | Description |
| ---------------------------------- | ------------ | ----------- |
| **Manifest Marker**                | 4            | Magic number marking the start of the manifest. The value must be `0x324D5441` (`'ATM2'` in ASCII). |
| **Preamble Size**                  | 4            | Size of the Preamble in bytes. |
| **Version**                        | 4            | Manifest version. The current version is `0x00000002`. |
| **SVN**                            | 4            | Security Version Number used for anti-rollback. The maximum value is vendor-defined and is limited by the maximum size of the Caliptra fuse allocated for anti-rollback. |
| **Flags**                          | 4            | Manifest feature flags.<br/>**Bit 0** – Vendor Signature Required. If set, the vendor public keys (ECC and PQC) will be used to verify signatures signed with the vendor private keys. If clear, vendor signatures are not used for verification.<br/>**Bit 1** – Vendor-authorized debug manifest. This bit requires Bit 0.<br/>**Bits 2–31** – Reserved. |
| **Vendor ECC Public Key**         | 96           | Vendor ECC P-384 public key used to verify the IMC signature and endorse PQC keys.<br/>**X-Coordinate:** 48 bytes<br/>**Y-Coordinate:** 48 bytes. |
| **Vendor PQC Public Key (LMS or MLDSA)** | 2592         | Vendor **PQC** public key used to verify the IMC signature and to endorse the vendor measurement keys.<br/>This field is sized to support **MLDSA87** (2592-byte public key).<br/>When:<br/>• **MLDSA87** is used, the field holds the full 2592-byte MLDSA87 public key.<br/>• **LMS** (e.g., LMS-SHA192-H15) is used, the LMS public key (e.g., 48 bytes) is stored at the beginning of the field and the remaining bytes **must be zeroed**. |
| **Vendor ECC Signature**          | 96           | Vendor ECDSA P-384 signature over the Preamble fields that are covered by policy, typically including Version, SVN, Flags, and vendor ECC/PQC public keys, hashed using SHA2-384.<br/>**R-Coordinate:** 48 bytes<br/>**S-Coordinate:** 48 bytes. |
| **Vendor PQC Signature (LMS or MLDSA)** | 4628         | Vendor PQC signature over the same Preamble fields as the ECC signature.<br/>This field is sized to support the **MLDSA87** signature (4628 bytes).<br/>When:<br/>• **MLDSA87** is used, the entire field holds the MLDSA87 signature (per FIPS-204 definition, up to 4628 bytes).<br/>• **LMS** (e.g., LMS-SHA192-H15 / LMOTS-SHA192-W4) is used, the LMS signature (e.g., ~1620 bytes) is stored at the beginning and the remaining bytes **must be zeroed**.<br/>If PQC validation is not required, this field **must be zeroed**. |
| **Owner ECC Public Key**          | 96           | Owner ECC P-384 public key used to verify the IMC signature and endorse PQC keys on behalf of the platform owner.<br/>**X-Coordinate:** 48 bytes<br/>**Y-Coordinate:** 48 bytes. |
| **Owner PQC Public Key (LMS or MLDSA)** | 2592         | Owner **PQC** public key used to verify the IMC signature and to endorse owner measurement keys.<br/>Same encoding rules as **Vendor PQC Public Key (LMS or MLDSA)**: MLDSA87 fills the field; LMS occupies the beginning and zero-pads the rest. |
| **Owner ECC Signature**           | 96           | Owner ECDSA P-384 signature, made by the firmware-image owner key, over the concatenation of the Preamble **Version**, **SVN**, and **Flags** fields followed by the **Owner ECC Public Key** and **Owner PQC Public Key**, hashed using SHA2-384. The Manifest Marker, Preamble Size, Vendor ECC/PQC Public Keys, and Vendor ECC/PQC Signatures are not covered.<br/>**R-Coordinate:** 48 bytes<br/>**S-Coordinate:** 48 bytes. |
| **Owner PQC Signature (LMS or MLDSA)**  | 4628         | Owner PQC signature over the same message as the Owner ECC signature. LMS signs the SHA2-384 digest of the message; MLDSA87 signs the message directly.<br/>Same layout rules as **Vendor PQC Signature (LMS or MLDSA)** (MLDSA87 uses full field; LMS uses prefix + zero padding).<br/>If PQC validation is not required, this field **must be zeroed**. |
| **IMC Vendor ECC Signature**      | 96           | Vendor ECDSA P-384 signature over the **Image Metadata Collection (IMC)**, hashed using SHA2-384.<br/>**R-Coordinate:** 48 bytes<br/>**S-Coordinate:** 48 bytes. |
| **IMC Vendor PQC Signature (LMS or MLDSA)** | 4628         | Vendor PQC signature over the **IMC**.<br/>Uses the same encoding as **Vendor PQC Signature (LMS or MLDSA)**, but the signed message is the serialized IMC instead of the Preamble.<br/>If PQC validation is not required, this field **must be zeroed**. |
| **IMC Owner ECC Signature**       | 96           | Owner ECDSA P-384 signature over the **IMC**, hashed using SHA2-384.<br/>**R-Coordinate:** 48 bytes<br/>**S-Coordinate:** 48 bytes. |
| **IMC Owner PQC Signature (LMS or MLDSA)** | 4628         | Owner PQC signature over the **IMC**.<br/>Same encoding rules as the other PQC signature fields (LMS or MLDSA; unused bytes zero-padded).<br/>If PQC validation is not required, this field **must be zeroed**. |

### **Image Metadata Collection**

The Image Metadata Collection (IMC) is a collection of Image Metadata Entries (IMEs).
Each IME has a digest that matches a SOC image.
The manifest vendor and owner private keys sign the IMC.
The Preamble holds the IMC signatures.
The manifest IMC vendor signatures are optional and are validated only if the **Flags Bit 0 = 1**.

When Flags Bit 1 (`DEBUG_IMAGE`) is set, Runtime requires Flags Bit 0, subsystem mode, asserted `SS_DEBUG_INTENT`, and clear `SS_STRAP_GENERIC[3][31]` (`DISABLE_VENDOR_DEBUG_IMAGES`). Vendor and owner authentication remain required, along with all SVN, metadata, digest, duplicate-ID, and authorization checks.
Up to 127 image metadata entries are supported.

| Field                            | Size (bytes) | Description                             |
| -------------------------------- | ------------ | --------------------------------------- |
| **Image Metadata Entry (IME) Count** | 4        | Number of IME(s) in the IMC.            |
| **Image Metadata Entry (N)**     | Variable     | List of 80-byte Image Metadata Entry structures |
#### **Image Metadata Entry**

The serialized IME layout follows `AuthManifestImageMetadata` in
`auth-manifest/types/src/lib.rs`. Multi-word addresses are encoded as the low
32-bit word followed by the high 32-bit word.

| Field                   | Size (bytes) | Description |
| ----------------------- | ------------ | ----------- |
| **Firmware ID (`fw_id`)** | 4           | Platform-wide identifier for a firmware image. It must be unique across the active vendor + owner and owner-only Image Metadata Collections. |
| **Component ID (`component_id`)** | 4   | Identifies the image component to be loaded. This corresponds to the `ComponentIdentifier` field defined in the DMTF PLDM Firmware Update Specification (DSP0267). |
| **Classification (`classification`)** | 4 | Component classification value associated with the image. |
| **Flags (`flags`)**     | 4            | Image-specific flags.<br/>**Bits 1:0:** Image source.<br/>**Bit 2:** If set, the image digest will **not** be verified; otherwise, the metadata image digest will be compared against the calculated digest of the image.<br/>**Bit 3:** If set, Runtime streams the image into SHA-384 using one four-byte DMA command per word instead of burst reads. The image address and size must be four-byte aligned.<br/>**Bits 8–14:** Firmware execution control bit mapped to this image.<br/>**Bits 23:16:** MCU runtime SVN for `fw_id = 2` (Caliptra 2.2); reserved for other images.<br/>Other bits: reserved. |
| **Image Load Address Low (`image_load_address.lo`)** | 4 | Low 4 bytes of the 64-bit AXI address where the image will be loaded for verification and execution. |
| **Image Load Address High (`image_load_address.hi`)** | 4 | High 4 bytes of the 64-bit AXI address where the image will be loaded for verification and execution. |
| **Image Staging Address Low (`image_staging_address.lo`)** | 4 | Low 4 bytes of the 64-bit AXI address where the image will be temporarily written during firmware update download and verification. |
| **Image Staging Address High (`image_staging_address.hi`)** | 4 | High 4 bytes of the 64-bit AXI address where the image will be temporarily written during firmware update download and verification. |
| **Image Digest (`digest`)** | 48       | SHA2-384 digest of the SOC image. |

For both vendor + owner and owner-only manifests, the `dma_single_dword_read`
boolean in each TOML `image_metadata_list` entry is optional and defaults to
`false` (burst DMA) when omitted. Set it to `true` to opt in to single-DWORD DMA
hashing from the image's load or staging address by setting IME flag bit 3.
Existing TOML configurations do not need to add this field.

For MCU hitless activation (`fw_id = 2`), set `image_load_address` to the full
64-bit MCU SRAM address, `MCI_BASE + 0x00c00000`. Runtime copies the staged
image to this fixed destination and authorizes it there. `ACTIVATE_FIRMWARE`
rejects a different load address, a source or destination range that overflows
the 64-bit AXI address space, or an image larger than the hardware-reported
MCU SRAM capacity before requesting an MCU reset or copying the image.
This applies to both vendor + owner and owner-only manifests; encrypted-boot
`INITIAL_ACTIVATE` does not use these hitless-update checks.
See [ACTIVATE_FIRMWARE](../runtime/README.md#activate_firmware).

#### **MCU Runtime SVN (Caliptra 2.2)**

The MCU runtime entry (`fw_id = 2`) stores an independent 8-bit SVN in IME
`flags[23:16]`, with valid values from `0` through `128`. A value of `0`
represents MCU runtime SVN `0` and does not inherit the SoC manifest header's
`svn`, so manifests that leave this field at `0` will be rejected once the
fused MCU runtime SVN floor is non-zero.

The authorization manifest tool (`caliptra-auth-manifest-app` in
`auth-manifest/app`) accepts an optional `mcu_runtime_svn` field in the TOML
configuration for the `fw_id = 2` entry, defaulting to `0` if omitted. The
tool rejects this field on other firmware IDs and rejects values outside
`0..=128`. Callers generating manifests programmatically can set this field
using `ImageMetadataFlags::set_mcu_runtime_svn`.

`FUSE_SOC_MANIFEST_SVN[1]` holds the numeric MCU runtime SVN floor, programmed
by MCU ROM before asserting `CPTRA_FUSE_WR_DONE`. This floor is independent of
the SoC and owner manifest SVN floors, and the SoC manifest maximum SVN does
not apply to the MCU runtime SVN.

Runtime validates the `fw_id = 2` entry's SVN against the `0..=128` range and
the `FUSE_SOC_MANIFEST_SVN[1]` floor during `VERIFY_AUTH_MANIFEST`,
`SET_AUTH_MANIFEST`, `VERIFY_OWNER_AUTH_MANIFEST`, `SET_OWNER_AUTH_MANIFEST`,
`AUTHORIZE_AND_STASH`, and `ACTIVATE_FIRMWARE` (including `INITIAL_ACTIVATE`).
A failing manifest is rejected without replacing active metadata. The floor
check is skipped in the `Unprovisioned` lifecycle or when anti-rollback is
disabled, while the `0..=128` range always applies. Neither `ignore_auth_check`
nor `SKIP_STASH` bypasses these checks.

After image authorization and SVN validation succeed, recovery boot and hitless
activation record the IME `flags[23:16]` value as the current MCU runtime SVN in
the MCU runtime DPE context (cumulative journey measurement and PCR31 are only
extended when the authorized MCU runtime measurement changes). Installing a
manifest alone does not change the running MCU's DPE SVN.

#### **Optional Device UEID Entry**

The original SoC manifest can be bound to a device without changing the
manifest layout. An active IME with `fw_id = 0x00000FFF` is reserved for this
purpose. This value is allocated immediately below the vendor-defined SoC image
ID range, which begins at `0x00001000`. This entry is optional, counts toward
`entry_count`, and is covered by the existing IMC signatures.

The entry's 48-byte `digest` field has the following encoding:

| Digest bytes | Contents |
| ------------ | -------- |
| `0..=16` | Device UEID: the UEID type byte followed by the four 32-bit manufacturer serial-number fuse words in little-endian byte order. |
| `17..=47` | Zero padding. |

The other IME fields are not interpreted for device binding and should retain
their default values. `AuthManifestImageMetadata::new_ueid` constructs the
canonical entry for programmatic manifest generation. The authorization
manifest app can encode the same entry through its existing
`image_metadata_list` configuration.

After authenticating the IMC, Runtime compares all 48 digest bytes with the
device UEID and canonical zero padding. A mismatch rejects
`SET_AUTH_MANIFEST` or `VERIFY_AUTH_MANIFEST` with
`RUNTIME_AUTH_MANIFEST_UEID_MISMATCH`. Omission preserves the existing
device-independent behavior. The UEID entry cannot be retrieved or used for
image authorization or activation.

The reserved ID has no special meaning in an Owner Authorization Manifest and
does not trigger device UEID validation in `SET_OWNER_AUTH_MANIFEST`.

## Owner Authorization Manifest

The Owner Authorization Manifest is a smaller, owner-only manifest loaded with
[`SET_OWNER_AUTH_MANIFEST`](../runtime/README.md#set_owner_auth_manifest). It
carries owner public keys, owner signatures, and an owner-only Image Metadata
Collection. Runtime stores these entries separately from the vendor + owner
collection loaded by `SET_AUTH_MANIFEST` and searches the owner-only collection
only if the vendor + owner collection has no matching firmware ID. Runtime
rejects either manifest if one of its active firmware IDs is already present in
the other active collection.

The `OwnerAuthorizationManifest` uses the same encoding rules described for the
SOC Manifest: scalar `u32` fields are little-endian, ECC key and signature
scalars are stored as big-endian `u32` words, and PQC fields contain their
algorithm-defined byte encoding.

### **Owner Preamble**

| Offset | Field | Size (bytes) | Description |
| ------ | ----- | ------------ | ----------- |
| `0x0000` | **Manifest Marker (`marker`)** | 4 | Magic number identifying an Owner Authorization Manifest. It must be `0x4D4F574F`, which serializes as `OWOM`. |
| `0x0004` | **Preamble Size (`size`)** | 4 | Size of the Owner Authorization Manifest Preamble. It must be 12,156 bytes (`0x2F7C`). |
| `0x0008` | **Version (`version`)** | 4 | Owner manifest format version. This field is covered by the owner public-key endorsement signatures. |
| `0x000C` | **SVN (`svn`)** | 4 | Security Version Number used for anti-rollback. The generator accepts values from 0 through 255. When the check is enabled, Runtime requires this value to be at least the binary value in `SS_STRAP_GENERIC[3][15:8]`; see the [Owner Authorization Manifest minimum SVN contract](../runtime/README.md#owner-authorization-manifest-minimum-svn). |
| `0x0010` | **Reserved (`flags`)** | 4 | Reserved. Must be zero. |
| `0x0014` | **Owner ECC Public Key (`owner_pub_keys.ecc_pub_key`)** | 96 | Owner ECDSA P-384 public key carried by this manifest.<br/>**X-Coordinate:** 48 bytes.<br/>**Y-Coordinate:** 48 bytes. |
| `0x0074` | **Owner PQC Public Key (`owner_pub_keys.pqc_pub_key`)** | 2592 | Owner MLDSA87 or LMS-SHA192-H15 public key. MLDSA87 uses all 2,592 bytes. An LMS key occupies the first 48 bytes and the remaining bytes are zero. |
| `0x0A94` | **Owner Public-Keys ECC Signature (`owner_pub_keys_signatures.ecc_sig`)** | 96 | ECDSA P-384 signature made by the firmware-image owner key over the owner signed-data range.<br/>**R-Coordinate:** 48 bytes.<br/>**S-Coordinate:** 48 bytes. |
| `0x0AF4` | **Owner Public-Keys PQC Signature (`owner_pub_keys_signatures.pqc_sig`)** | 4628 | MLDSA87 or LMS signature made by the firmware-image owner key over the owner signed-data range. MLDSA87 uses all 4,628 bytes. An LMS signature occupies the first 1,620 bytes and the remaining bytes are zero. |
| `0x1D08` | **IMC Owner ECC Signature (`owner_image_metdata_signatures.ecc_sig`)** | 96 | ECDSA P-384 signature made by this manifest's owner key over the Image Metadata Collection.<br/>**R-Coordinate:** 48 bytes.<br/>**S-Coordinate:** 48 bytes. |
| `0x1D68` | **IMC Owner PQC Signature (`owner_image_metdata_signatures.pqc_sig`)** | 4628 | MLDSA87 or LMS signature made by this manifest's owner key over the Image Metadata Collection. It uses the same fixed-field encoding as the Owner Public-Keys PQC Signature. |

The Owner Authorization Manifest does not contain a PQC algorithm selector.
Runtime obtains the algorithm from the loaded Caliptra firmware image and, in a
provisioned lifecycle, requires it to match the fused PQC key type. Runtime
verifies both ECC and the selected PQC algorithm for each signature pair.

Signature coverage and trust chaining are as follows:

1. `owner_pub_keys_signatures` covers the serialized bytes from `version`
  through the end of `owner_pub_keys`, inclusive. The marker and Preamble size
  are excluded from this signed range and are instead checked against their
  required values. Runtime verifies these signatures with the owner keys from
  the loaded Caliptra firmware image.
2. `owner_image_metdata_signatures` covers the serialized owner-only Image
  Metadata Collection. Runtime verifies these signatures with the
  `owner_pub_keys` carried in this manifest, after those keys have been chained
  to the firmware-image owner keys in step 1.

For ECDSA and LMS, the signature input is the SHA2-384 digest of the covered
bytes. MLDSA87 signs the covered bytes directly.

### **Owner Image Metadata Collection**

| Offset | Field | Size (bytes) | Description |
| ------ | ----- | ------------ | ----------- |
| `0x2F7C` | **Image Metadata Entry Count (`entry_count`)** | 4 | Number of active entries. It must be from 1 through 32. |
| `0x2F80` | **Image Metadata Entries (`image_metadata_list`)** | 2560 | Fixed-capacity array of 32 80-byte entries. Each entry uses the [Image Metadata Entry](#image-metadata-entry) layout described above. |

The canonical encoding generated by the authorization manifest app serializes
all 32 entry slots, including unused slots, and signs the complete 2,564-byte
collection. Unused slots retain the default encoding: `fw_id` and
`component_id` are `0xFFFFFFFF`, and all other fields are zero. The app output
contains exactly the serialized `OwnerAuthorizationManifest` with no trailing
padding.

Incoming active entries must have unique `fw_id` values, both within this
manifest and across the installed vendor + owner manifest. A collision rejects
the command without modifying either active collection. After verification,
Runtime replaces the existing owner-only collection with the incoming
collection.

### **Generating an Owner Authorization Manifest**

Generate one with the authorization manifest app:

```bash
cargo run -p caliptra-auth-manifest-app -- create-owner-auth-man \
  --version 1 \
  --svn 0 \
  --pqc-key-type 3 \
  --key-dir path/to/key-files \
  --config auth-manifest/app/src/auth-man.toml \
  --out owner-auth-man.bin
```

The command uses `owner_fw_key_config`, `owner_man_key_config`, and
`image_metadata_list` from the TOML configuration. `owner_fw_key_config` supplies
the firmware-image owner private keys that endorse the manifest's owner public
keys. `owner_man_key_config` supplies the owner public keys carried in the
manifest and the corresponding private keys used to sign the Image Metadata
Collection. Vendor key sections are ignored for owner-only manifest generation.

`--pqc-key-type 1` selects MLDSA87 and `--pqc-key-type 3` selects
LMS-SHA192-H15.
