# C and Rust bindings for Caliptra RTL (verilated)

## Prerequisites:

### Verilator 5.004 or later

Install the prerequisites for verilator as documented in the [Verilator install instructions](https://verilator.org/guide/latest/install.html#git-quick-install).

Next, build and install verilator:

```shell
git clone https://github.com/verilator/verilator
cd verilator
git checkout v5.006
autoconf
./configure
make -j10
sudo make install
```

## Rust integration tests:

```shell
git submodule update --init --recursive hw/latest/caliptra-ss  # Needed the first time
(cd hw/verilated && cargo test --features verilator)
(cd hw-model && cargo test --features verilator)
```

Cargo will compile the RTL into verilated C++, compile the generated C++ into a
static library, and link to this library from the Rust crate.

These environment variables change how the library is built:

- `CALIPTRA_VERILATOR_TRACE=1`: add VCD trace support. This roughly doubles the
  C++ build time and raises its peak memory use. Without it, asking for a VCD
  trace returns `TraceError::NotSupported`.
- `CALIPTRA_VERILATOR_THREADS=N`: evaluate the model with N threads
  (default 1). With Verilator 5.006, a 4-thread build ran out of memory on the
  CI Verilator runner with 4 compile jobs. Verilator 5.032 builds it.
- `CALIPTRA_VERILATOR_JOBS=N`: number of parallel C++ compile jobs.
