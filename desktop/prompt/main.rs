// SPDX-License-Identifier: GPL-3.0-or-later
// Session lifecycle and bounded wire handling; no fetched crates.
use std::{ffi::{c_char, CStr, CString}, fs, io::{self, Read, Write},
    os::{fd::AsRawFd, unix::{fs::PermissionsExt, net::{UnixListener, UnixStream}}},
    process::{Child, Command, Stdio}, thread, time::{Duration, Instant}};
#[repr(C)]
struct Card { task: u32, corr: u32, tier: u32, remaining: u32, noun: [u8; 33], text: [u8; 225] }
impl Default for Card {
    fn default() -> Self { Self { task: 0, corr: 0, tier: 0, remaining: 0, noun: [0; 33], text: [0; 225] } }
}
unsafe extern "C" {
    fn wp_init() -> i32;
    fn wp_auth(fd: i32) -> i32;
    fn wd_open(card: *mut Card) -> i32;
    fn wd_shown();
    fn wd_age() -> u64;
    fn wd_armed() -> i32;
    fn wd_tick() -> i32;
    fn wd_answer(yes: i32, noun: *const c_char, status: *mut c_char) -> i32;
}
fn hex(bytes: &[u8]) -> String {
    let s: String = bytes.iter().take_while(|b| **b != 0).map(|b| format!("{b:02x}")).collect();
    if s.is_empty() { "-".into() } else { s }
}
fn unhex(s: &str) -> Option<CString> {
    if s == "-" { return CString::new("").ok(); }
    if s.len() > 64 || s.len() % 2 != 0 || !s.is_ascii() { return None; }
    let bytes: Option<Vec<u8>> = (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i+2], 16).ok()).collect();
    CString::new(bytes?).ok()
}
fn control(action: &str) -> bool {
    Command::new("/usr/lib/way-w1/way-launch").args(["ordinary", "/usr/bin/timeout", "-k", "1", "12",
        "/usr/lib/way-prompt/session-control", action]).status().is_ok_and(|s| s.success())
}
struct SessionChecker { child: Child, stream: UnixStream }
impl SessionChecker {
    fn start() -> io::Result<Self> {
        let (stream, helper) = UnixStream::pair()?;
        stream.set_read_timeout(Some(Duration::from_secs(14)))?;
        stream.set_write_timeout(Some(Duration::from_secs(1)))?;
        // The launcher drops to zero Way rights once. Its descendants inherit
        // that ceiling for every check while the presenter keeps PRESENT only.
        let child = Command::new("/usr/lib/way-w1/way-launch")
            .args(["ordinary", "/usr/lib/way-prompt/session-control", "check-loop"])
            .stdin(Stdio::from(std::os::fd::OwnedFd::from(helper.try_clone()?)))
            .stdout(Stdio::from(std::os::fd::OwnedFd::from(helper)))
            .spawn()?;
        Ok(Self { child, stream })
    }
    fn check(&mut self) -> bool {
        if self.stream.write_all(b"CHECK\n").is_err() { return false; }
        let mut reply = [0; 3];
        self.stream.read_exact(&mut reply).is_ok() && reply == *b"OK\n"
    }
}
impl Drop for SessionChecker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn answer(yes: bool, noun: &CStr, c: &Card) -> i32 {
    let mut status = [0 as c_char; 160];
    let rc = unsafe { wd_answer(i32::from(yes), noun.as_ptr(), status.as_mut_ptr()) };
    println!("decision task={} action={} result={} age_ms={} status={}", c.task,
        if yes { "APPROVE" } else { "DENY" }, rc, unsafe { wd_age() },
        unsafe { CStr::from_ptr(status.as_ptr()) }.to_string_lossy());
    rc
}
fn attend(mut s: UnixStream, c: &Card, checker: &mut SessionChecker) -> io::Result<()> {
    s.set_nonblocking(true)?;
    writeln!(s, "CARD {} {} {} {} {} {}", c.task, c.corr, c.tier, c.remaining, hex(&c.noun), hex(&c.text))?;
    let mut input = Vec::new();
    let mut shown = false;
    let mut armed = false;
    let start = Instant::now();
    let mut check = Instant::now();
    loop {
        if check.elapsed() >= Duration::from_millis(100) {
            check = Instant::now();
            if unsafe { wd_tick() } != 0 { return Ok(()); }
            if !checker.check() { return Err(io::Error::other("prompt session lost display")); }
        }
        if !shown && start.elapsed() > Duration::from_secs(5) {
            return Err(io::Error::other("UI did not paint"));
        }
        if shown && !armed && unsafe { wd_armed() } != 0 {
            writeln!(s, "ARMED {} {}", c.task, c.corr)?;
            armed = true;
        }
        let mut buf = [0; 128];
        match s.read(&mut buf) {
            Ok(0) => return Err(io::Error::other("UI disconnected")),
            Ok(n) => input.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {},
            Err(e) => return Err(e),
        }
        if input.len() > 512 { return Err(io::Error::other("oversize input")); }
        while let Some(end) = input.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = input.drain(..=end).collect();
            let p: Vec<&str> = std::str::from_utf8(&line).map_err(io::Error::other)?.split_whitespace().collect();
            if p.len() < 3 || p[1].parse::<u32>() != Ok(c.task) || p[2].parse::<u32>() != Ok(c.corr) { continue; }
            if p[0] == "SHOWN" && p.len() == 3 && !shown {
                if !checker.check() { return Err(io::Error::other("inactive at SHOWN")); }
                unsafe { wd_shown() }; shown = true;
                println!("shown task={} corr={}", c.task, c.corr);
                continue;
            }
            let yes = p[0] == "APPROVE";
            let noun = if p[0] == "DENY" && p.len() == 3 { CString::new("").unwrap() }
                else if yes && p.len() == 4 && shown {
                    let Some(n) = unhex(p[3]) else { continue; }; n
                } else { continue; };
            if !checker.check() { return Err(io::Error::other("inactive at ANSWER")); }
            if answer(yes, &noun, c) != 0 {
                let _ = writeln!(s, "CLOSED {} {}", c.task, c.corr);
                return Ok(());
            }
            writeln!(s, "STATUS {} {}", c.task, c.corr)?;
        }
        thread::sleep(Duration::from_millis(10));
    }
}
fn present(c: &Card) -> io::Result<()> {
    let path = "/run/way-prompt/ui.sock";
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    // The root-owned directory grants traversal only to the dedicated account.
    fs::set_permissions(path, fs::Permissions::from_mode(0o666))?;
    listener.set_nonblocking(true)?;
    if !control("start") { return Err(io::Error::other("prompt session failed to start")); }
    let mut checker = SessionChecker::start()?;
    let start = Instant::now();
    loop {
        match listener.accept() {
            Ok((s, _)) if unsafe { wp_auth(s.as_raw_fd()) } != 0 => return attend(s, c, &mut checker),
            Ok(_) => eprintln!("refused non-prompt peer"),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {},
            Err(e) => return Err(e),
        }
        if start.elapsed() > Duration::from_secs(5) { return Err(io::Error::other("no UI connection")); }
        thread::sleep(Duration::from_millis(20));
    }
}
fn main() -> io::Result<()> {
    if unsafe { wp_init() } != 0 { return Err(io::Error::other("PRESENT-only authority required")); }
    loop {
        let mut c = Card::default();
        if unsafe { wd_open(&mut c) } == 1 {
            if let Err(e) = present(&c) {
                eprintln!("prompt failure task={}: {e}", c.task);
                // The plane records the kernel denial; failures never become approvals.
                for _ in 0..20 {
                    if answer(false, c"", &c) != 0 || unsafe { wd_tick() } != 0 { break; }
                    thread::sleep(Duration::from_millis(100));
                }
                control("failure");
            }
            if !control("leave") { return Err(io::Error::other("desktop restore failed")); }
            let _ = fs::remove_file("/run/way-prompt/ui.sock");
        }
        thread::sleep(Duration::from_millis(100));
    }
}
