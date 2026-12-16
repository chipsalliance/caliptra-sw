/*++

Licensed under the Apache-2.0 license.

File Name:

    uds_fe_programming.rs

Abstract:

    File contains the implementation of UDS/FE programming flow that can be
    used by both ROM and Runtime.

--*/

use crate::cprintln;
#[cfg(feature = "runtime")]
use crate::mailbox_api::FePartitionStatus;
use caliptra_drivers::{
    Array4x16, AxiAddr, CaliptraError, CaliptraResult, Dma, DmaOtpCtrl, SocIfc, Trng,
};
use zeroize::{Zeroize, Zeroizing};

/// UDS/FE Programming Flow
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum UdsFeProgrammingFlow {
    /// UDS (Unique Device Secret) programming mode - 64 bytes
    Uds,
    /// FE (Field Entropy) programming mode - 8 bytes per partition
    /// Valid partition numbers: 0, 1, 2, 3 (4 total partitions)
    Fe { partition: u32 },
}

const UDS_SEED_SIZE_BYTES: usize = 64;
const DIGEST_SIZE_BYTES: usize = 8;
const FE_PARTITION_SEED_SIZE_BYTES: usize = 8;
const ZEROIZATION_MARKER_SIZE_BYTES: usize = 8;
#[cfg(feature = "runtime")]
const ZEROIZATION_MARKER_THRESHOLD: u32 = 58;
#[cfg(feature = "runtime")]
const DAI_READ_TIMEOUT_CYCLES: u64 = 1_000_000;
const FE_PARTITION_SIZE_BYTES: usize =
    FE_PARTITION_SEED_SIZE_BYTES + DIGEST_SIZE_BYTES + ZEROIZATION_MARKER_SIZE_BYTES;
pub const FE_MAX_PARTITIONS: u32 = 4;
#[cfg(feature = "runtime")]
const DIRECT_ACCESS_REGWEN_MASK: u32 = 1 << 0;
// OTP Direct Access Register Offsets (relative to DIRECT_ACCESS_CMD)
const DIRECT_ACCESS_ADDRESS_OFFSET: u64 = 0x4;
const DIRECT_ACCESS_WDATA_0_OFFSET: u64 = 0x8;
const DIRECT_ACCESS_WDATA_1_OFFSET: u64 = 0xC;
const DIRECT_ACCESS_RDATA_0_OFFSET: u64 = 0x10;
const DIRECT_ACCESS_RDATA_1_OFFSET: u64 = 0x14;
#[cfg(feature = "runtime")]
const SECRET_DIGEST_READ_LOCK_OFFSET: u64 = 0xec;

struct ProgrammingSeed<'a> {
    words: &'a mut Array4x16,
}

impl Zeroize for ProgrammingSeed<'_> {
    fn zeroize(&mut self) {
        self.words.zeroize();
    }
}

impl<'a> ProgrammingSeed<'a> {
    fn stage(
        words: &'a mut Array4x16,
        generated: &mut CaliptraResult<Array4x16>,
    ) -> CaliptraResult<Zeroizing<Self>> {
        let mut seed = Zeroizing::new(Self { words });
        let generated_seed = generated.as_mut().map_err(|err| *err)?;
        // Copy into the guarded storage in place and wipe the TRNG return buffer.
        seed.words.0.copy_from_slice(&generated_seed.0);
        generated_seed.zeroize();
        Ok(seed)
    }
}

#[derive(Default)]
struct SeedConfig {
    address: u32,
    length_bytes: u32,
}
/// OTP Controller configuration for UDS/FE programming operations
#[derive(Default)]
struct OtpCtrlConfig {
    uds_fuse_row_granularity_64: bool,
    fuse_controller_base_addr: u64,
    seed_config: SeedConfig,
    dai_idle_bit_num: u32,
    status_reg_addr: u64,
    direct_access_cmd_reg_addr: u64,
    direct_access_address_reg_addr: u64,
    direct_access_wdata_0_reg_addr: u64,
    direct_access_wdata_1_reg_addr: u64,
    direct_access_rdata_0_reg_addr: u64,
    direct_access_rdata_1_reg_addr: u64,
}

#[cfg(feature = "runtime")]
impl OtpCtrlConfig {
    fn read_metadata(&self, soc_ifc: &SocIfc, dma: &Dma, address: u32) -> Option<[u32; 2]> {
        let idle_mask = 1u32.checked_shl(self.dai_idle_bit_num)?;
        let regwen_addr = self.direct_access_cmd_reg_addr.checked_sub(4)?;
        let read_reg = |addr| dma.read_dword_checked(AxiAddr::from(addr), soc_ifc).ok();
        let is_dai_locked = || Some(read_reg(regwen_addr)? & DIRECT_ACCESS_REGWEN_MASK == 0);
        let wait_idle = || {
            let start = soc_ifc.get_timestamp();
            loop {
                let status = read_reg(self.status_reg_addr)?;
                if status & idle_mask != 0 {
                    return Some(status);
                }
                if soc_ifc.get_timestamp().wrapping_sub(start) >= DAI_READ_TIMEOUT_CYCLES {
                    return None;
                }
            }
        };

        wait_idle()?;
        if is_dai_locked()? {
            return None;
        }
        dma.write_dword_checked(
            AxiAddr::from(self.direct_access_address_reg_addr),
            address & 0xFFF,
            soc_ifc,
        )
        .ok()?;
        dma.write_dword_checked(
            AxiAddr::from(self.direct_access_cmd_reg_addr),
            0b0001,
            soc_ifc,
        )
        .ok()?;
        let status = caliptra_registers::otp_ctrl::regs::StatusReadVal::from(wait_idle()?);
        if status.dai_error() || is_dai_locked()? {
            return None;
        }

        // Digests and zeroization markers are 64-bit, independent of seed-row granularity.
        Some([
            read_reg(self.direct_access_rdata_0_reg_addr)?,
            read_reg(self.direct_access_rdata_1_reg_addr)?,
        ])
    }
}

impl UdsFeProgrammingFlow {
    /// Read live FE metadata; inaccessible or invalid metadata is never unprovisioned.
    #[cfg(feature = "runtime")]
    pub fn fe_status(partition: u32, soc_ifc: &SocIfc, dma: &Dma) -> FePartitionStatus {
        let read_status = || {
            let flow = Self::Fe { partition };
            flow.validate().ok()?;
            if !soc_ifc.subsystem_mode() {
                return None;
            }
            let metadata_end = UDS_SEED_SIZE_BYTES
                + DIGEST_SIZE_BYTES
                + ZEROIZATION_MARKER_SIZE_BYTES
                + FE_MAX_PARTITIONS as usize * FE_PARTITION_SIZE_BYTES;
            soc_ifc
                .uds_seed_dest_base_addr_low()
                .checked_add(metadata_end as u32)?;
            soc_ifc
                .fuse_controller_base_addr()
                .checked_add(u16::MAX as u64 + DIRECT_ACCESS_RDATA_1_OFFSET)?;
            let config = flow.init_otp_config(soc_ifc);
            let digest_address = config.seed_config.address + config.seed_config.length_bytes;
            let marker =
                config.read_metadata(soc_ifc, dma, digest_address + DIGEST_SIZE_BYTES as u32)?;
            match marker[0].count_ones() + marker[1].count_ones() {
                ZEROIZATION_MARKER_THRESHOLD..=64 => Some(FePartitionStatus::Zeroized),
                0 => {
                    let digest = config.read_metadata(soc_ifc, dma, digest_address)?;
                    // Caliptra 2.2 hides secret digests by returning zero without a DAI error.
                    if soc_ifc.ss_debug_intent()
                        || dma
                            .read_dword_checked(
                                AxiAddr::from(
                                    config.fuse_controller_base_addr
                                        + SECRET_DIGEST_READ_LOCK_OFFSET,
                                ),
                                soc_ifc,
                            )
                            .ok()?
                            & 1
                            != 0
                    {
                        return None;
                    }
                    Some(if digest == [0; 2] {
                        FePartitionStatus::Unprovisioned
                    } else {
                        FePartitionStatus::Provisioned
                    })
                }
                _ => Some(FePartitionStatus::Error),
            }
        };
        read_status().unwrap_or(FePartitionStatus::Error)
    }

    /// Initialize OTP controller configuration from SoC interface
    fn init_otp_config(&self, soc_ifc: &SocIfc) -> OtpCtrlConfig {
        let uds_fuse_row_granularity_64 = soc_ifc.uds_fuse_row_granularity_64();
        let fuse_controller_base_addr = soc_ifc.fuse_controller_base_addr();
        let seed_config = self.get_seed_config(soc_ifc);
        let dai_idle_bit_num = soc_ifc.otp_dai_idle_bit_num();
        let status_reg_offset = soc_ifc.otp_status_reg_offset();
        let status_reg_addr = fuse_controller_base_addr + status_reg_offset as u64;
        let direct_access_cmd_reg_addr =
            fuse_controller_base_addr + soc_ifc.otp_direct_access_cmd_reg_offset() as u64;
        let direct_access_address_reg_addr =
            direct_access_cmd_reg_addr + DIRECT_ACCESS_ADDRESS_OFFSET;
        let direct_access_wdata_0_reg_addr =
            direct_access_cmd_reg_addr + DIRECT_ACCESS_WDATA_0_OFFSET;
        let direct_access_wdata_1_reg_addr =
            direct_access_cmd_reg_addr + DIRECT_ACCESS_WDATA_1_OFFSET;
        let direct_access_rdata_0_reg_addr =
            direct_access_cmd_reg_addr + DIRECT_ACCESS_RDATA_0_OFFSET;
        let direct_access_rdata_1_reg_addr =
            direct_access_cmd_reg_addr + DIRECT_ACCESS_RDATA_1_OFFSET;

        OtpCtrlConfig {
            uds_fuse_row_granularity_64,
            fuse_controller_base_addr,
            seed_config,
            dai_idle_bit_num,
            status_reg_addr,
            direct_access_cmd_reg_addr,
            direct_access_address_reg_addr,
            direct_access_wdata_0_reg_addr,
            direct_access_wdata_1_reg_addr,
            direct_access_rdata_0_reg_addr,
            direct_access_rdata_1_reg_addr,
        }
    }

    /// Validates the programming flow parameters
    pub fn validate(self) -> CaliptraResult<()> {
        match self {
            UdsFeProgrammingFlow::Uds => Ok(()),
            UdsFeProgrammingFlow::Fe { partition } => {
                if partition >= FE_MAX_PARTITIONS {
                    Err(CaliptraError::RUNTIME_FE_PROG_INVALID_PARTITION)
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Returns true if this is UDS programming mode
    fn is_uds(self) -> bool {
        matches!(self, UdsFeProgrammingFlow::Uds)
    }

    /// Returns the seed length in 32-bit words for this mode
    fn seed_length_words(self) -> usize {
        match self {
            UdsFeProgrammingFlow::Uds => UDS_SEED_SIZE_BYTES / size_of::<u32>(), // 64 bytes = 16 u32 words
            UdsFeProgrammingFlow::Fe { partition: _ } => {
                FE_PARTITION_SEED_SIZE_BYTES / size_of::<u32>()
            } // 8 bytes = 2 u32 words
        }
    }

    /// Returns the prefix string for logging
    fn prefix(self) -> &'static str {
        match self {
            UdsFeProgrammingFlow::Uds => "uds",
            UdsFeProgrammingFlow::Fe { partition: _ } => "fe",
        }
    }

    //
    //         OTP Controller Memory Map
    //
    // +-------------------------------------+ <- uds_seed_dest_base_addr_low()
    // |        UDS Region (64 bytes)        |
    // +-------------------------------------+
    // |        UDS Digest (8 bytes)         |
    // +-------------------------------------+
    // |    Zeroization Marker (8 bytes)     |
    // +-------------------------------------+
    // +-------------------------------------+ <- FE Base = uds_seed_dest_base_addr_low() + UDS Region + UDS Digest + Zeroization Marker
    // |    FE Partition 0  (8 bytes)        |
    // +-------------------------------------+ <- FE Base + 8
    // |   FE Partition 0 Digest (8 bytes)   |
    // +-------------------------------------+ <- FE Base + 16
    // |    Zeroization Marker (8 bytes)     |
    // +-------------------------------------+
    // +-------------------------------------+ <- FE Base + (1 * 24)
    // |    FE Partition 1  (8 bytes)        |
    // +-------------------------------------+ <- FE Base + (1 * 24) + 8
    // |   FE Partition 1 Digest (8 bytes)   |
    // +-------------------------------------+ <- FE Base + (1 * 24) + 16
    // |    Zeroization Marker (8 bytes)     |
    // +-------------------------------------+
    // +-------------------------------------+ <- FE Base + (2 * 24)
    // |    FE Partition 2  (8 bytes)        |
    // +-------------------------------------+ <- FE Base + (2 * 24) + 8
    // |   FE Partition 2 Digest (8 bytes)   |
    // +-------------------------------------+ <- FE Base + (2 * 24) + 16
    // |    Zeroization Marker (8 bytes)     |
    // +-------------------------------------+
    // +-------------------------------------+ <- FE Base + (3 * 24)
    // |    FE Partition 3  (8 bytes)        |
    // +-------------------------------------+ <- FE Base + (3 * 24) + 8
    // |   FE Partition 3 Digest (8 bytes)   |
    // +-------------------------------------+ <- FE Base + (3 * 24) + 16
    // |    Zeroization Marker (8 bytes)     |
    // +-------------------------------------+

    fn get_seed_config(&self, soc_ifc: &SocIfc) -> SeedConfig {
        let uds_seed_dest = soc_ifc.uds_seed_dest_base_addr_low();

        match self {
            Self::Uds => SeedConfig {
                address: uds_seed_dest,
                length_bytes: UDS_SEED_SIZE_BYTES as u32,
            },
            Self::Fe { partition } => SeedConfig {
                address: uds_seed_dest
                    + UDS_SEED_SIZE_BYTES as u32
                    + DIGEST_SIZE_BYTES as u32
                    + ZEROIZATION_MARKER_SIZE_BYTES as u32
                    + (partition * FE_PARTITION_SIZE_BYTES as u32),
                length_bytes: FE_PARTITION_SEED_SIZE_BYTES as u32,
            },
        }
    }

    /// Programs either UDS (64 bytes) or FE (32 bytes) based on the enum variant
    ///
    /// # Arguments
    /// * `soc_ifc` - SoC interface for accessing fuse controller and related registers
    /// * `trng` - TRNG for generating random seeds
    /// * `dma` - DMA engine for OTP control
    pub fn program(&self, soc_ifc: &mut SocIfc, trng: &mut Trng, dma: &Dma) -> CaliptraResult<()> {
        // Validate parameters first
        self.validate()?;

        cprintln!("[{}] ++", self.prefix());

        if self.is_uds() {
            // Update the programming state.
            soc_ifc.set_uds_programming_flow_state(true);
        }

        let result = {
            let mut seed_words = Array4x16::default();
            let mut generated = trng.generate16();
            let seed = ProgrammingSeed::stage(&mut seed_words, &mut generated)?;
            let config = self.init_otp_config(soc_ifc);
            let otp_ctrl = DmaOtpCtrl::new(AxiAddr::from(config.fuse_controller_base_addr), dma);

            let _ = otp_ctrl.with_regs_mut(|_| {
                // Helper function to check if DAI is idle using the configurable bit number
                let is_dai_idle = || -> bool {
                    let status = dma.read_dword(AxiAddr::from(config.status_reg_addr));
                    (status & (1 << config.dai_idle_bit_num)) != 0
                };

                let seed = &seed.words.0[..self.seed_length_words()];
                let chunk_size = if config.uds_fuse_row_granularity_64 {
                    2
                } else {
                    1
                };
                let chunked_seed = seed.chunks(chunk_size);
                for (index, seed_part) in chunked_seed.enumerate() {
                    let dest =
                        config.seed_config.address + (index * chunk_size * size_of::<u32>()) as u32;

                    // Poll the STATUS register until the DAI state returns to idle
                    while !is_dai_idle() {}

                    // Write seed data to WDATA registers using DMA
                    let wdata_0 = seed_part[0];
                    dma.write_dword(
                        AxiAddr::from(config.direct_access_wdata_0_reg_addr),
                        wdata_0,
                    );

                    if let Some(&wdata_1) = seed_part.get(1) {
                        dma.write_dword(
                            AxiAddr::from(config.direct_access_wdata_1_reg_addr),
                            wdata_1,
                        );
                    }

                    // Write the Seed destination address to the DIRECT_ACCESS_ADDRESS register
                    dma.write_dword(
                        AxiAddr::from(config.direct_access_address_reg_addr),
                        dest & 0xFFF,
                    );

                    // Trigger the seed write command
                    dma.write_dword(AxiAddr::from(config.direct_access_cmd_reg_addr), 0b10);
                    // bit 1 = 1 for WR
                }

                // Trigger the partition digest operation
                // Poll the STATUS register until the DAI state returns to idle
                while !is_dai_idle() {}

                // Write the Seed base address to the DIRECT_ACCESS_ADDRESS register for digest operation.
                dma.write_dword(
                    AxiAddr::from(config.direct_access_address_reg_addr),
                    config.seed_config.address & 0xFFF,
                );

                // Trigger the digest calculation command
                dma.write_dword(AxiAddr::from(config.direct_access_cmd_reg_addr), 0b100); // bit 2 = 1 for DIGEST

                // Poll the STATUS register until the DAI state returns to idle
                while !is_dai_idle() {}

                Ok::<(), CaliptraError>(())
            })?;

            Ok(())
        };

        if self.is_uds() {
            // Set the programming result.
            soc_ifc.set_uds_programming_flow_status(result.is_ok());

            // Update the programming state.
            soc_ifc.set_uds_programming_flow_state(false);
        }

        cprintln!(
            "[{}] Programming flow completed with status: {}",
            self.prefix(),
            if result.is_ok() { "SUCCESS" } else { "FAILURE" }
        );

        cprintln!("[{}] --", self.prefix());

        result
    }

    /// Zeroize either UDS (64 bytes) or an FE partition (8 bytes) based on the enum variant
    ///
    /// # Arguments
    /// * `soc_ifc` - SoC interface for accessing fuse controller and related registers
    /// * `dma` - DMA engine for OTP control
    pub fn zeroize(&self, soc_ifc: &mut SocIfc, dma: &Dma) -> CaliptraResult<()> {
        let mut result: CaliptraResult<()> = Ok(());

        // Validate parameters first
        self.validate()?;

        cprintln!("[{}] ++ Zeroization", self.prefix());

        const DAI_CMD_ZEROIZE: u32 = 0b1000;

        let config = self.init_otp_config(soc_ifc);
        let otp_ctrl = DmaOtpCtrl::new(AxiAddr::from(config.fuse_controller_base_addr), dma);

        let digest_address = config.seed_config.address + config.seed_config.length_bytes;
        let zeroization_marker_address = digest_address + DIGEST_SIZE_BYTES as u32;
        let granularity_step_bytes = if config.uds_fuse_row_granularity_64 {
            8
        } else {
            4
        };

        let verify_result = otp_ctrl.with_regs_mut(|_| {
            // Helper to wait for DAI idle state
            let wait_dai_idle = || loop {
                let status = dma.read_dword(AxiAddr::from(config.status_reg_addr));
                if (status & (1 << config.dai_idle_bit_num)) != 0 {
                    break;
                }
            };

            // Helper to write address and execute DAI command
            let execute_dai_cmd = |address: u32, cmd: u32| {
                wait_dai_idle();
                dma.write_dword(
                    AxiAddr::from(config.direct_access_address_reg_addr),
                    address & 0xFFF,
                );
                dma.write_dword(AxiAddr::from(config.direct_access_cmd_reg_addr), cmd);
                wait_dai_idle();
            };

            // Helper to verify both rdata registers are 0xFFFFFFFF
            let verify_cleared = |error: CaliptraError| -> CaliptraResult<()> {
                let rdata_0 = dma.read_dword(AxiAddr::from(config.direct_access_rdata_0_reg_addr));
                let rdata_1 = dma.read_dword(AxiAddr::from(config.direct_access_rdata_1_reg_addr));

                if rdata_0 != 0xFFFFFFFF || rdata_1 != 0xFFFFFFFF {
                    Err(error)
                } else {
                    Ok(())
                }
            };

            // Step 1: Clear the Partition Zeroization Marker (64-bit)
            // This step is critical - it masks potential ECC or integrity errors
            // if the process is interrupted by a power failure
            execute_dai_cmd(zeroization_marker_address, DAI_CMD_ZEROIZE);
            verify_cleared(CaliptraError::UDS_FE_ZEROIZATION_MARKER_NOT_CLEARED)?;

            // Step 2: Zeroize all data words in the partition
            let start_addr = config.seed_config.address;
            let end_addr = start_addr + config.seed_config.length_bytes;

            for addr in (start_addr..end_addr).step_by(granularity_step_bytes) {
                execute_dai_cmd(addr, DAI_CMD_ZEROIZE);

                // Verify zeroization - should return 0xFFFFFFFF for all bits
                let rdata_0 = dma.read_dword(AxiAddr::from(config.direct_access_rdata_0_reg_addr));
                if rdata_0 != 0xFFFFFFFF {
                    result = Err(CaliptraError::UDS_FE_ZEROIZATION_SEED_NOT_CLEARED);
                    // Continue even if error to attempt full zeroization
                }

                if config.uds_fuse_row_granularity_64 {
                    let rdata_1 =
                        dma.read_dword(AxiAddr::from(config.direct_access_rdata_1_reg_addr));
                    if rdata_1 != 0xFFFFFFFF {
                        result = Err(CaliptraError::UDS_FE_ZEROIZATION_SEED_NOT_CLEARED);
                        // Continue even if error to attempt full zeroization
                    }
                }
            }

            // Step 3: Clear the partition digest (always 64-bit)
            execute_dai_cmd(digest_address, DAI_CMD_ZEROIZE);
            verify_cleared(CaliptraError::UDS_FE_ZEROIZATION_DIGEST_NOT_CLEARED)?;

            // Return the accumulated result
            result
        })?;

        // The closure's return value carries the read-back-verification verdict
        // (`with_regs_mut`'s own Result only reports DMA transport errors). Propagate it so a
        // failed UDS/FE zeroization is reported to the caller instead of being discarded.
        verify_result?;

        cprintln!("[{}] -- Zeroization completed", self.prefix());

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_seed_cleanup(
        flow: UdsFeProgrammingFlow,
        expected_words: usize,
        programming_result: CaliptraResult<()>,
    ) {
        let input = core::array::from_fn(|i| (i + 1) as u32);
        let mut generated = Ok(Array4x16::new(input));
        let mut storage = Array4x16::default();

        let result = (|| {
            let seed = ProgrammingSeed::stage(&mut storage, &mut generated)?;
            assert_eq!(generated.as_ref().unwrap().0, [0; 16]);
            assert_eq!(seed.words.0, input);
            assert_eq!(
                &seed.words.0[..flow.seed_length_words()],
                &input[..expected_words]
            );
            programming_result?;
            Ok(())
        })();

        assert_eq!(result, programming_result);
        assert_eq!(storage.0, [0; 16]);
    }

    #[test]
    fn seed_cleanup_on_success() {
        check_seed_cleanup(UdsFeProgrammingFlow::Uds, 16, Ok(()));
        check_seed_cleanup(UdsFeProgrammingFlow::Fe { partition: 0 }, 2, Ok(()));
    }

    #[test]
    fn seed_cleanup_on_programming_error() {
        check_seed_cleanup(
            UdsFeProgrammingFlow::Fe { partition: 0 },
            2,
            Err(CaliptraError::DRIVER_DMA_TRANSACTION_ERROR),
        );
    }
}
