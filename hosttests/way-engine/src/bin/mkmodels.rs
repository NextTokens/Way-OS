// SPDX-License-Identifier: GPL-3.0-or-later

//! Writes the model files, golden vectors and malformed files the tests use.
//!
//! Usage: `mkmodels <small-dir> <out-dir>`
//!
//! `<small-dir>` receives the old project's scorers (`models/small` in the
//! repository, where they are tracked). `<out-dir>` receives everything else,
//! which is derived and not tracked: the edge models, the envelope
//! perceptrons, the malformed files, and `manifest.txt`, which lists every
//! file for the guest test:
//!
//! ```text
//! model <name> <params> <in_dim> <out_dim>     <name>.waym and <name>.wayv
//! bad <file> <errno>                           a file the kernel must refuse
//! ```

use std::{env, fs, path::Path, process::ExitCode};
use way_engine_host::catalog::{self, Entry};
use way_engine_host::vectors::Vectors;

fn write_entry(dir: &Path, entry: &Entry, manifest: &mut String) -> std::io::Result<()> {
    let bytes = entry.spec.to_bytes();
    let vectors = Vectors::golden(&entry.spec, &entry.inputs);
    fs::write(dir.join(format!("{}.waym", entry.name)), &bytes)?;
    fs::write(dir.join(format!("{}.wayv", entry.name)), vectors.to_text())?;
    manifest.push_str(&format!(
        "model {} {} {} {}\n",
        entry.name,
        entry.spec.params(),
        entry.spec.in_dim(),
        entry.spec.out_dim()
    ));
    println!(
        "{:<22} {:>9} parameters {:>9} bytes {:>4} cases",
        entry.name,
        entry.spec.params(),
        bytes.len(),
        vectors.cases.len()
    );
    Ok(())
}

fn run(small: &Path, out: &Path) -> std::io::Result<()> {
    fs::create_dir_all(small)?;
    fs::create_dir_all(out)?;
    let mut manifest = String::new();
    for entry in catalog::scorers() {
        write_entry(small, &entry, &mut manifest)?;
    }
    for entry in catalog::edges().iter().chain(&catalog::envelope()) {
        write_entry(out, entry, &mut manifest)?;
    }
    for bad in catalog::malformed() {
        let file = format!("bad-{}.bin", bad.name);
        fs::write(out.join(&file), &bad.bytes)?;
        manifest.push_str(&format!("bad {file} {}\n", catalog::errno_name(bad.error)));
    }
    fs::write(out.join("manifest.txt"), manifest)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: mkmodels <small-dir> <out-dir>");
        return ExitCode::from(2);
    }
    match run(Path::new(&args[1]), Path::new(&args[2])) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("mkmodels: {error}");
            ExitCode::FAILURE
        }
    }
}
