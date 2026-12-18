// Licensed under the Apache-2.0 license

use std::{
    ffi::OsStr,
    fs::File,
    io::{BufRead, BufReader},
    iter,
    path::{Path, PathBuf},
    process,
};

static DEP_FILES: &[&str] = &[
    "caliptra_verilated.cpp",
    "caliptra_verilated.h",
    "caliptra_verilated.sv",
    "Makefile",
];

fn cmd_args(cmd: &mut process::Command) -> Vec<&OsStr> {
    iter::once(cmd.get_program())
        .chain(cmd.get_args())
        .collect()
}

fn run_command(cmd: &mut process::Command) {
    match cmd.status() {
        Err(err) => {
            eprintln!("Command {:?} failed: {}", cmd_args(cmd), err);
            std::process::exit(1);
        }
        Ok(status) => {
            if !status.success() {
                eprintln!("Command {:?} exit code {:?}", cmd_args(cmd), status.code());
                eprintln!("Please ensure that you have verilator 5.004 or later installed");
                std::process::exit(1);
            }
        }
    }
}

fn add_filename(filename: &Path) -> impl FnOnce(std::io::Error) -> std::io::Error + '_ {
    move |e| std::io::Error::new(e.kind(), format!("{filename:?}: {e}"))
}

fn hw_subdir_for_rev(hw_rev: &str) -> &'static str {
    if hw_rev == "2.1" {
        "rev-2_1"
    } else {
        "latest"
    }
}

fn sv_files(manifest_dir: &Path, hw_subdir: &str) -> Result<Vec<String>, std::io::Error> {
    let caliptra_root = format!("../{hw_subdir}/caliptra-ss/third_party/caliptra-rtl");
    let prim_root = format!("{caliptra_root}/src/caliptra_prim_generic");
    let vf_rel = format!("{caliptra_root}/src/integration/config/caliptra_top_tb.vf");
    let filename = manifest_dir.join(&vf_rel);
    let mut result = vec![vf_rel];
    for line in BufReader::new(File::open(&filename).map_err(add_filename(&filename))?).lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('+')
            || trimmed.starts_with('-')
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
        {
            continue;
        }
        let expanded = trimmed
            .replace("${CALIPTRA_ROOT}", &caliptra_root)
            .replace("${CALIPTRA_PRIM_ROOT}", &prim_root)
            .replace("${CALIPTRA_PRIM_MODULE_PREFIX}", "caliptra_prim_generic")
            .replace("${CALIPTRA_AXI4PC_DIR}", ".")
            .replace("${WORKSPACE}/Caliptra", "../../..");
        if manifest_dir.join(&expanded).exists() {
            result.push(expanded);
        }
    }
    Ok(result)
}

fn main() {
    if std::env::var_os("CARGO_FEATURE_VERILATOR").is_none() {
        return;
    }
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let hw_rev = std::env::var("CALIPTRA_HW_REV").unwrap_or_else(|_| "latest".to_string());
    let hw_subdir = hw_subdir_for_rev(&hw_rev);
    for var in [
        "CALIPTRA_HW_REV",
        "EXTRA_VERILATOR_FLAGS",
        "VERILATOR_TRACE_FLAGS",
        "VERILATOR_MAKE_FLAGS",
    ] {
        println!("cargo:rerun-if-env-changed={var}");
    }

    let files = match sv_files(&manifest_dir, hw_subdir) {
        Ok(files) => files,
        Err(e) => panic!(
            "{e}; run \"git submodule update --init --recursive hw/{hw_subdir}/caliptra-ss\" \
             to ensure the Caliptra-SS hardware dependencies are populated."
        ),
    };

    let mut make_cmd = process::Command::new("make");
    make_cmd.current_dir(&manifest_dir);
    make_cmd.arg(format!("CALIPTRA_HW_REV={hw_rev}"));
    let mut extra_flags = std::env::var("EXTRA_VERILATOR_FLAGS").unwrap_or_default();
    if std::env::var_os("CARGO_FEATURE_ITRNG").is_some() {
        if !extra_flags.is_empty() {
            extra_flags.push(' ');
        }
        extra_flags.push_str("-DCALIPTRA_INTERNAL_TRNG");
    }
    if !extra_flags.is_empty() {
        make_cmd.arg(format!("EXTRA_VERILATOR_FLAGS={extra_flags}"));
    }

    run_command(&mut make_cmd);

    for p in DEP_FILES {
        println!("cargo:rerun-if-changed={}", manifest_dir.join(p).display());
    }
    for p in files {
        println!("cargo:rerun-if-changed={}", manifest_dir.join(p).display());
    }

    println!("cargo:rustc-link-search={}/out", manifest_dir.display());
    println!("cargo:rustc-link-lib=static=caliptra_verilated");
    // Link the Verilator runtime library (contains VlDynamicTriggerScheduler, etc.)
    println!("cargo:rustc-link-lib=static=verilated");
    println!("cargo:rustc-link-lib=dylib=stdc++");
}
