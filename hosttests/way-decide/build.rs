// SPDX-License-Identifier: GPL-3.0-or-later
use std::{env, fs, path::PathBuf};
fn main() {
    let top = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("../..");
    let tree = env::var("WL_KERNEL_SRC")
        .map(PathBuf::from)
        .unwrap_or_else(|_| top.join(".worktrees/way-decide"));
    let dir = tree.join("drivers/way/decide").canonicalize().unwrap();
    let mut modules = String::new();
    for name in ["logic", "queue"] {
        let file = dir.join(format!("{name}.rs"));
        println!("cargo:rerun-if-changed={}", file.display());
        modules.push_str(&format!("#[path = {file:?}] pub mod {name};\n"));
    }
    for name in ["fixed", "format", "infer"] {
        let file = tree
            .join(format!("drivers/way/engine/{name}.rs"))
            .canonicalize()
            .unwrap();
        println!("cargo:rerun-if-changed={}", file.display());
        modules.push_str(&format!("#[path = {file:?}] pub mod {name};\n"));
    }
    println!("cargo:rerun-if-env-changed=WL_KERNEL_SRC");
    fs::write(
        PathBuf::from(env::var("OUT_DIR").unwrap()).join("sources.rs"),
        modules,
    )
    .unwrap();
}
