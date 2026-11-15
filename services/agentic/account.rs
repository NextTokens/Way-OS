// SPDX-License-Identifier: GPL-3.0-or-later
//! Bind private rate state to a root-owned marker inside this account's home.
//! Removing and recreating an account removes that marker with its home; an
//! old UID state then fails closed until an administrator explicitly repairs it.
use crate::config::Result;
use std::{fs::{self, File, OpenOptions}, io::{Read, Write}, os::unix::fs::{MetadataExt, OpenOptionsExt}, path::Path};

extern "C" { fn ag_open_flags(nonblock: i32) -> i32; }

fn checked_dir(path: &Path, uid: u32, mode: Option<u32>) -> Result<()> {
    let m = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !m.is_dir() || m.uid() != uid || m.mode() & 0o022 != 0 ||
        mode.is_some_and(|mode| m.mode() & 0o777 != mode) {
        return Err("unsafe account identity directory".into());
    }
    Ok(())
}

fn marker(path: &Path) -> Result<Option<String>> {
    let file = match OpenOptions::new().read(true)
        .custom_flags(unsafe { ag_open_flags(0) }).open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let m = file.metadata().map_err(|e| e.to_string())?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o777 != 0o600 || m.nlink() != 1 {
        return Err("unsafe account identity marker".into());
    }
    let mut data = String::new();
    file.take(256).read_to_string(&mut data).map_err(|e| e.to_string())?;
    if data.len() > 200 || !data.ends_with('\n') { return Err("invalid account identity marker".into()); }
    Ok(Some(data))
}

fn create(path: &Path, value: &str) -> Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600)
        .custom_flags(unsafe { ag_open_flags(0) }).open(path).map_err(|e| e.to_string())?;
    file.write_all(value.as_bytes()).and_then(|()| file.sync_all()).map_err(|e| e.to_string())?;
    File::open(path.parent().ok_or("identity parent missing")?)
        .and_then(|f| f.sync_all()).map_err(|e| e.to_string())
}

pub fn bind(name: &str, uid: u32, home: &Path, state: &Path) -> Result<()> {
    if name.is_empty() || name.len() > 32 || !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-') {
        return Err("invalid account name".into());
    }
    checked_dir(home.parent().ok_or("home parent missing")?, 0, None)?;
    checked_dir(home, uid, None)?;
    checked_dir(state, 0, Some(0o700))?;
    let home_marker = home.join(".way-agentic-account");
    let state_marker = state.join("account.v1");
    let in_home = marker(&home_marker)?;
    let in_state = marker(&state_marker)?;
    match (in_home, in_state) {
        (Some(a), Some(b)) if a == b && a.starts_with(&format!("WAYACCOUNT1 {name} {uid} ")) => Ok(()),
        (None, None) if !state.join("rates.v1").exists() => {
            let mut random = [0u8; 32];
            File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut random)).map_err(|e| e.to_string())?;
            let token: String = random.iter().map(|b| format!("{b:02x}")).collect();
            let value = format!("WAYACCOUNT1 {name} {uid} {token}\n");
            create(&home_marker, &value)?;
            create(&state_marker, &value)
        }
        _ => Err("account identity changed; administrator must remove old private state".into()),
    }
}
