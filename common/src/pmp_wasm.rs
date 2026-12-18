// Licensed under the Apache-2.0 license

//! Stands in for `pmp.rs` on wasm, where the `riscv` crate does not build.
//! `cargo test` links the ROM for the tests' target, so the ROM's call has to
//! resolve there.

pub fn lock_datavault_region(_base_address: usize, _region_size: usize, _cold_reset_region: bool) {
    unimplemented!()
}
