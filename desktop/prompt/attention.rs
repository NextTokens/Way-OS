// SPDX-License-Identifier: GPL-3.0-or-later
// Only the kernel's virtio receive path can produce records on this device.
use std::{fs::File, io::{self, Read}, process::Command};

fn run() -> io::Result<()> {
    let mut source = File::open("/dev/way-sak")?;
    let mut sequence = 0u64;
    loop {
        let mut count = [0u8; 8];
        source.read_exact(&mut count)?;
        let count = u64::from_ne_bytes(count);
        sequence = sequence.saturating_add(count);
        println!("WAY-SAK trusted input count={count} sequence={sequence}");
        let result = Command::new("/usr/lib/way-prompt/session-control")
            .arg("attention").status()?;
        if !result.success() { eprintln!("secure attention display failed: {result}"); }
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("secure attention listener stopped: {error}");
        std::process::exit(1);
    }
}
