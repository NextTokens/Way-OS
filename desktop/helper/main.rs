// SPDX-License-Identifier: GPL-3.0-or-later
// No external crates. A single authenticated Shell connection, bounded frames,
// and the existing C prompt rules; never an executor or a session-bus service.
use std::{env, ffi::{c_char, CStr, CString}, fs, io::{self, Read, Write},
    os::{fd::AsRawFd, unix::{fs::PermissionsExt, net::{UnixListener, UnixStream}}},
    thread, time::{Duration, Instant}};
#[repr(C)]
struct Card { task: u32, corr: u32, tier: u32, remaining: u32, noun: [u8; 33], text: [u8; 225] }
impl Default for Card {
    fn default() -> Self { Self { task: 0, corr: 0, tier: 0, remaining: 0, noun: [0; 33], text: [0; 225] } }
}
unsafe extern "C" {
    fn wd_init(pid: u32, uid: u32) -> i32;
    fn wd_alive() -> i32;
    fn wd_auth(fd: i32) -> i32;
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
fn send(s: &mut UnixStream, line: String) -> io::Result<()> { s.write_all(line.as_bytes()) }
fn attend(mut stream: UnixStream) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    let mut pending: Option<Card> = None;
    let mut shown = false;
    let mut armed = false;
    let mut input = Vec::new();
    let mut poll = Instant::now() - Duration::from_secs(1);
    loop {
        if unsafe { wd_alive() } == 0 { return Ok(()); }
        if poll.elapsed() >= Duration::from_millis(100) {
            poll = Instant::now();
            if let Some(c) = &pending {
                if unsafe { wd_tick() } != 0 {
                    send(&mut stream, format!("CLOSED {} {}\n", c.task, c.corr))?;
                    pending = None;
                }
            } else {
                let mut c = Card::default();
                if unsafe { wd_open(&mut c) } == 1 {
                    send(&mut stream, format!("CARD {} {} {} {} {} {}\n", c.task, c.corr, c.tier, c.remaining, hex(&c.noun), hex(&c.text)))?;
                    println!("offered task={} corr={}", c.task, c.corr);
                    shown = false; armed = false; pending = Some(c);
                }
            }
        }
        if shown && !armed && unsafe { wd_armed() } != 0 {
            if let Some(c) = &pending {
                send(&mut stream, format!("ARMED {} {}\n", c.task, c.corr))?;
                armed = true;
            }
        }
        let mut buf = [0; 128];
        match stream.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => input.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {},
            Err(e) => return Err(e),
        }
        if input.len() > 512 { return Err(io::Error::other("oversize input")); }
        while let Some(end) = input.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = input.drain(..=end).collect();
            let line = std::str::from_utf8(&line).map_err(io::Error::other)?;
            let p: Vec<&str> = line.split_whitespace().collect();
            let Some(c) = &pending else { continue; };
            if p.len() < 3 || p[1].parse::<u32>() != Ok(c.task) || p[2].parse::<u32>() != Ok(c.corr) { continue; }
            if p[0] == "SHOWN" && p.len() == 3 && !shown {
                unsafe { wd_shown() }; shown = true;
                println!("shown task={} corr={}", c.task, c.corr);
                continue;
            }
            let noun = if p[0] == "DENY" && p.len() == 3 { CString::new("").unwrap() }
                else if p[0] == "APPROVE" && p.len() == 4 && shown {
                    let Some(n) = unhex(p[3]) else { continue; }; n
                } else { continue; };
            let mut status = [0 as c_char; 160];
            let rc = unsafe { wd_answer(i32::from(p[0] == "APPROVE"), noun.as_ptr(), status.as_mut_ptr()) };
            let bytes = unsafe { CStr::from_ptr(status.as_ptr()) }.to_bytes();
            println!("decision task={} action={} result={} age_ms={} status={}", c.task, p[0], rc, unsafe { wd_age() }, String::from_utf8_lossy(bytes));
            send(&mut stream, format!("STATUS {} {} {}\n", c.task, c.corr, hex(bytes)))?;
            if rc != 0 {
                send(&mut stream, format!("CLOSED {} {}\n", c.task, c.corr))?;
                pending = None;
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
}
fn main() -> io::Result<()> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 4 { return Err(io::Error::other("usage: way-desktop-presenter SOCKET SHELL_PID SHELL_UID")); }
    let pid = args[2].parse().map_err(io::Error::other)?;
    let uid = args[3].parse().map_err(io::Error::other)?;
    if unsafe { wd_init(pid, uid) } != 0 { return Err(io::Error::other("presenter right or Shell identity unavailable")); }
    // Parent directory is root-owned, provisioned by the guest supervisor.
    if let Err(e) = fs::remove_file(&args[1]) { if e.kind() != io::ErrorKind::NotFound { return Err(e); } }
    let socket = UnixListener::bind(&args[1])?;
    fs::set_permissions(&args[1], fs::Permissions::from_mode(0o666))?;
    socket.set_nonblocking(true)?;
    while unsafe { wd_alive() } != 0 {
        match socket.accept() {
            Ok((stream, _)) => {
                if unsafe { wd_auth(stream.as_raw_fd()) } != 0 {
                    // Disconnect ends the nominee, withdrawing its waiting cards.
                    // A supervisor must establish a fresh nomination to reconnect.
                    let result = attend(stream);
                    let _ = fs::remove_file(&args[1]);
                    return result;
                }
                eprintln!("refused non-Shell peer");
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(20)),
            Err(e) => return Err(e),
        }
    }
    let _ = fs::remove_file(&args[1]);
    Ok(())
}
