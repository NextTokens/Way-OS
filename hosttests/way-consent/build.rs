// SPDX-License-Identifier: GPL-3.0-or-later

//! Finds the consent logic files in the kernel tree and writes the `mod`
//! lines that pull them into this crate, so the host tests and the kernel are
//! built from the same source.
//!
//! The kernel tree is `$WL_KERNEL_SRC` if set, otherwise `linux/` at the top
//! of this repository, otherwise the unit's worktree under `.worktrees/`.

use std::{env, fs, path::PathBuf};

const FILES: [&str; 7] = ["limits", "token", "witness", "rate", "request", "audit", "table"];

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("cargo sets this"));
    let top = manifest.join("../..");
    let mut candidates = Vec::new();
    if let Ok(src) = env::var("WL_KERNEL_SRC") {
        candidates.push(PathBuf::from(src));
    }
    candidates.push(top.join("linux"));
    candidates.push(top.join(".worktrees/way-consent"));

    let consent = candidates
        .iter()
        .map(|tree| tree.join("security/way/consent"))
        .find(|dir| FILES.iter().all(|f| dir.join(format!("{f}.rs")).is_file()))
        .unwrap_or_else(|| {
            panic!("no kernel tree with security/way/consent found; set WL_KERNEL_SRC")
        });
    let consent = consent.canonicalize().expect("the directory exists");

    let mut out = String::new();
    for file in FILES {
        let path = consent.join(format!("{file}.rs"));
        println!("cargo:rerun-if-changed={}", path.display());
        out.push_str(&format!(
            "#[path = {:?}]\npub mod {file};\n",
            path.display().to_string()
        ));
    }
    println!("cargo:rerun-if-env-changed=WL_KERNEL_SRC");
    println!("cargo:rustc-env=WAY_CONSENT_SRC={}", consent.display());
    let dest = PathBuf::from(env::var("OUT_DIR").expect("cargo sets this")).join("consent_src.rs");
    fs::write(dest, out).expect("OUT_DIR is writable");
}
