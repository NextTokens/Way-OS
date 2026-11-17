// SPDX-License-Identifier: GPL-3.0-or-later
mod collect;
mod journal;
mod measured;
mod verify;
use std::{fs::File, os::fd::AsRawFd};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
extern "C" {
    fn wa_sha256_pair(a: *const u8, an: usize, b: *const u8, bn: usize, out: *mut u8);
    fn al_drop(rights: u64) -> i32;
    fn al_drop_audit_write() -> i32;
    fn al_status(fd: i32, out: *mut u8) -> i32;
    fn al_read(fd: i32, seq: u64, out: *mut u8, first: *mut u64) -> i32;
    fn al_emit(fd: i32, data: *const u8, len: u32) -> i32;
    fn al_pcr(index: u32, out: *mut u8) -> i32;
    fn al_lock(fd: i32) -> i32;
    fn al_collector_running(fd: i32) -> i32;
    fn al_signals() -> i32;
    fn al_stopped() -> i32;
    fn al_ak_public(out: *mut u8) -> i32;
    fn al_ak_cached() -> i32;
    fn al_quote(nonce: *const u8, mask: u32, attest: *mut u8, len: *mut u16, sig: *mut u8) -> i32;
    fn al_verify_quote(pubkey: *const u8, attest: *const u8, len: u16, sig: *const u8,
                       nonce: *const u8, mask: u32, pcrs: *const u8, count: u32) -> i32;
    fn al_secure_boot() -> i32;
    fn al_open_enrolment(path: *const std::ffi::c_char, writable: i32) -> i32;
    fn al_lock_wait(fd: i32) -> i32;
    fn geteuid() -> u32;
}
fn check(rc: i32) -> Result<i32> {
    if rc < 0 {
        Err(std::io::Error::from_raw_os_error(-rc).into())
    } else {
        Ok(rc)
    }
}
fn hash(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = [0; 32];
    unsafe { wa_sha256_pair(a.as_ptr(), a.len(), b.as_ptr(), b.len(), h.as_mut_ptr()) };
    h
}
fn u16at(b: &[u8], p: usize) -> u16 {
    u16::from_le_bytes(b[p..p + 2].try_into().unwrap())
}
fn u32at(b: &[u8], p: usize) -> u32 {
    u32::from_le_bytes(b[p..p + 4].try_into().unwrap())
}
fn u64at(b: &[u8], p: usize) -> u64 {
    u64::from_le_bytes(b[p..p + 8].try_into().unwrap())
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}
#[derive(Clone, Debug, PartialEq)]
struct Status([u8; 192]);
impl Status {
    fn get(dev: &File) -> Result<Self> {
        let mut s = Self([0; 192]);
        check(unsafe { al_status(dev.as_raw_fd(), s.0.as_mut_ptr()) })?;
        s.validate()?;
        Ok(s)
    }
    fn validate(&self) -> Result<()> {
        if u32at(&self.0, 0) != 1
            || u32at(&self.0, 4) != 320
            || self.head() < self.oldest()
            || self.oldest() == 0
            || u32at(&self.0, 16) >= 24
        {
            return Err("invalid kernel status".into());
        }
        Ok(())
    }
    fn boot(&self) -> [u8; 16] {
        self.0[24..40].try_into().unwrap()
    }
    fn head(&self) -> u64 {
        u64at(&self.0, 40)
    }
    fn oldest(&self) -> u64 {
        u64at(&self.0, 48)
    }
}
fn pcr(index: u32) -> (i32, [u8; 32]) {
    let mut value = [0; 32];
    let rc = unsafe { al_pcr(index, value.as_mut_ptr()) };
    (rc, value)
}
fn parse_digest(s: &str) -> Result<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err("SHA-256 pin must have 64 lowercase hex digits".into());
    }
    let mut out = [0; 32];
    for (i, v) in out.iter_mut().enumerate() {
        *v = u8::from_str_radix(std::str::from_utf8(&s.as_bytes()[i * 2..i * 2 + 2])?, 16)?;
    }
    Ok(out)
}
fn usage(message: &str) -> Result<i32> {
    eprintln!("way-auditlog: usage: {message}");
    Ok(64)
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let rc = match args.get(1).map(String::as_str) {
        Some("collect") if args.len() == 3 => collect::run(&args[2]).map(|_| 0),
        Some("link") if args.len() == 3 => collect::link(&args[2]).map(|_| 0),
        Some("enrol-boot") if args.len() == 3 => verify::enrol_boot(&args[2]).map(|_| 0),
        Some("check-measured") if args.len() == 4 => verify::check_measured(&args[2], &args[3]).map(|_| 0),
        Some("verify") if args.len() >= 3 => {
            let mut live = false;
            let mut pins = Vec::new();
            let mut boot_enrolment = None;
            let mut require_quoted = false;
            let mut require_enrolled = false;
            let mut option_error = None;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--live" if !live => live = true,
                    "--require-quoted" if !require_quoted => require_quoted = true,
                    "--require-enrolled" if !require_enrolled => require_enrolled = true,
                    "--ak-sha256" => {
                        if i + 1 == args.len() {
                            option_error = Some("SHA-256 pins require 64 lowercase hex digits");
                            break;
                        }
                        i += 1;
                        match parse_digest(&args[i]) {
                            Ok(v) if pins.contains(&v) => {
                                option_error = Some("duplicate pin");
                                break;
                            }
                            Ok(_) if pins.len() == 64 => {
                                option_error = Some("at most 64 attestation key pins are allowed");
                                break;
                            }
                            Ok(v) => pins.push(v),
                            Err(_) => {
                                option_error = Some("SHA-256 pins require 64 lowercase hex digits");
                                break;
                            }
                        }
                    }
                    "--boot-enrolment" if boot_enrolment.is_none() && i + 1 < args.len() => {
                        i += 1;
                        boot_enrolment = Some(args[i].clone());
                    }
                    _ => { option_error = Some("invalid verify option"); break; }
                }
                i += 1;
            }
            if let Some(reason) = option_error { usage(reason) }
            else if require_enrolled && boot_enrolment.is_none() {
                usage("--require-enrolled needs --boot-enrolment FILE")
            } else { verify::run(&args[2], live, (!pins.is_empty()).then_some(pins.as_slice()), boot_enrolment.as_deref(), require_quoted, require_enrolled) }
        }
        _ => usage("way-auditlog collect|link LOG; way-auditlog enrol-boot FILE; way-auditlog check-measured EVENTLOG PCRS; way-auditlog verify LOG [--live] [--ak-sha256 HEX ...] [--boot-enrolment FILE] [--require-quoted] [--require-enrolled]"),
    };
    match rc {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("way-auditlog: FAILED: {e}");
            std::process::exit(1);
        }
    }
}
