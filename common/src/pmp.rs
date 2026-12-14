/*++

Licensed under the Apache-2.0 license.

File Name:

    pmp.rs

Abstract:

    PMP support routine for locking the DataVault.

--*/
use riscv::register::{pmpaddr0, pmpaddr1, pmpaddr2, pmpaddr3, pmpcfg0, Permission, Range};

#[derive(Clone, Copy)]
pub enum DataVaultPmpRegion {
    ColdReset,
    WarmReset,
}

/// Lock the DataVault region using PMP configuration.
///
/// # Arguments
/// * `region` - DataVault region to lock
/// * `base_address` - Base address of the region
/// * `region_size` - Size of the region
///
/// Note: If a PMP entry is locked, writes to the configuration register and
/// associated address registers are ignored.
///
pub fn lock_datavault_region(region: DataVaultPmpRegion, base_address: usize, region_size: usize) {
    // PMP address registers encode bits 33:2 of a 34-bit physical address.
    let end_address = (base_address + region_size) >> 2;
    let base_address = base_address >> 2;

    unsafe {
        match region {
            DataVaultPmpRegion::ColdReset => {
                pmpaddr0::write(base_address);
                pmpaddr1::write(end_address);
                pmpcfg0::set_pmp(1, Range::TOR, Permission::R, true);
            }
            DataVaultPmpRegion::WarmReset => {
                pmpaddr2::write(base_address);
                pmpaddr3::write(end_address);
                pmpcfg0::set_pmp(3, Range::TOR, Permission::R, true);
            }
        }
    }
}
