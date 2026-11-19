// SPDX-License-Identifier: GPL-3.0-or-later
use std::{env, path::PathBuf};
fn main() {
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("../..");
    let src = env::var_os("WL_KERNEL_SRC").map(PathBuf::from)
        .unwrap_or_else(|| root.join("linux"));
    let path = src.join("drivers/way/store/logic.rs").canonicalize().unwrap();
    println!("cargo:rustc-env=WAY_STORE_LOGIC={}", path.display());
    println!("cargo:rerun-if-changed={}", path.display());
    std::fs::write(PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("logic.rs"),
        format!("#[path = {path:?}] pub mod logic;\n")).unwrap();
}
