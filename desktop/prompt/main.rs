// SPDX-License-Identifier: GPL-3.0-or-later
// Session lifecycle and bounded wire handling; no fetched crates.
mod card_state;
mod card_exit;
use card_exit::hex;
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
    fn wp_open(card: *mut Card, principal: *mut u64, acts_for: *mut u32, user: *mut c_char) -> i32;
    fn wd_shown();
    fn wd_age() -> u64;
    fn wd_armed() -> i32;
    fn wd_tick() -> i32;
    fn wp_plane(left_ms: *mut u32) -> i32;
    fn wp_kernel(state: *mut u32, remaining_ms: *mut u32) -> i32;
    fn wd_answer(yes: i32, noun: *const c_char, status: *mut c_char) -> i32;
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
fn answer(yes: bool, noun: &CStr, c: &Card) -> (i32, String) {
    let mut status = [0 as c_char; 160];
    let rc = unsafe { wd_answer(i32::from(yes), noun.as_ptr(), status.as_mut_ptr()) };
    let message = unsafe { CStr::from_ptr(status.as_ptr()) }.to_string_lossy().into_owned();
    println!("decision task={} action={} result={} age_ms={} status={}", c.task,
        if yes { "APPROVE" } else { "DENY" }, rc, unsafe { wd_age() }, message);
    (rc, message)
}
// The card's two sources, read now: the plane's offer and the kernel ticket.
fn look() -> card_state::Tick {
    let (mut plane_left, mut state, mut kernel_left) = (0u32, 0u32, 0u32);
    let plane = (unsafe { wp_plane(&mut plane_left) } != 0).then_some(plane_left);
    let kernel = (unsafe { wp_kernel(&mut state, &mut kernel_left) } != 0).then_some((state, kernel_left));
    card_state::tick(plane, kernel)
}
// The card's state line and deadline line (card_state.rs). The UI shows
// them as they are; a final state is the last frame before CLOSED.
fn state(s: &mut UnixStream, c: &Card, line: &str, deadline: &str, last: bool) -> io::Result<()> {
    card_exit::state(s, c.task, c.corr, line, deadline, last)
}
type Failed = card_exit::Failed;
fn failure(kind: card_state::Failure, why: &str) -> Failed { (kind, io::Error::other(why.to_string())) }
fn screen(e: io::Error) -> Failed { (card_state::Failure::Screen, e) }
// Every card the presenter shows ends here (card_exit::run), in exactly one final state sent to
// the UI before CLOSED: its answer, its tickets' final word, or the class of the presenter's
// failure, a failed setup of the connection included. A final frame that cannot be written is
// recorded in the journal; a failure stays a failure, and the caller denies through the plane.
fn attend(mut s: UnixStream, c: &Card, identity: &[String; 2],
          checker: &mut SessionChecker) -> io::Result<()> {
    let setup = s.set_nonblocking(true);
    let ended = card_exit::run(&mut s, c.task, c.corr, setup, |s| show(s, c, identity, checker));
    println!("state task={} final {}", c.task, ended.line);
    if let Err(e) = &ended.sent {
        eprintln!("final frame task={} not sent ({}): {e}", c.task, ended.line);
    }
    ended.result
}
fn show(s: &mut UnixStream, c: &Card, identity: &[String; 2],
        checker: &mut SessionChecker) -> Result<&'static str, Failed> {
    use card_state::{Failure, Tick};
    writeln!(s, "CARD {} {} {} {} {} {} {} {}", c.task, c.corr, c.tier,
        c.remaining, hex(&c.noun), hex(&c.text), hex(identity[0].as_bytes()), hex(identity[1].as_bytes()))
        .map_err(screen)?;
    let mut deadline = match look() {
        Tick::Final(line) => return Ok(line),
        Tick::Pending(left) => card_state::deadline(left),
    };
    println!("state task={} {} {deadline}", c.task, card_state::PENDING);
    state(s, c, card_state::PENDING, &deadline, false).map_err(screen)?;
    let mut input = Vec::new();
    let mut shown = false;
    let mut armed = false;
    let start = Instant::now();
    let mut check = Instant::now();
    loop {
        if let Some(signum) = card_exit::terminated() {
            return Err(failure(Failure::Terminated, &format!("terminated by signal {signum}")));
        }
        if check.elapsed() >= Duration::from_millis(100) {
            check = Instant::now();
            match look() {
                Tick::Final(line) => return Ok(line),
                Tick::Pending(left) => {
                    let now = card_state::deadline(left);
                    if now != deadline {
                        deadline = now;
                        state(s, c, card_state::PENDING, &deadline, false).map_err(screen)?;
                    }
                }
            }
            if !checker.check() { return Err(failure(Failure::Session, "prompt session lost display")); }
        }
        if !shown && start.elapsed() > Duration::from_secs(5) {
            return Err(failure(Failure::Paint, "UI did not paint"));
        }
        if shown && !armed && unsafe { wd_armed() } != 0 {
            writeln!(s, "ARMED {} {}", c.task, c.corr).map_err(screen)?;
            armed = true;
        }
        let mut buf = [0; 128];
        match s.read(&mut buf) {
            Ok(0) => return Err(failure(Failure::Screen, "UI disconnected")),
            Ok(n) => input.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {},
            Err(e) => return Err(screen(e)),
        }
        if input.len() > 512 { return Err(failure(Failure::Input, "oversize input")); }
        while let Some(end) = input.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = input.drain(..=end).collect();
            let text = std::str::from_utf8(&line).map_err(|_| failure(Failure::Input, "input is not UTF-8"))?;
            let p: Vec<&str> = text.split_whitespace().collect();
            if p.len() < 3 || p[1].parse::<u32>() != Ok(c.task) || p[2].parse::<u32>() != Ok(c.corr) { continue; }
            if p[0] == "SHOWN" && p.len() == 3 && !shown {
                if !checker.check() { return Err(failure(Failure::Session, "inactive at SHOWN")); }
                unsafe { wd_shown() }; shown = true;
                println!("shown task={} corr={}", c.task, c.corr);
                continue;
            }
            let yes = p[0] == "APPROVE";
            let noun = if p[0] == "DENY" && p.len() == 3 { CString::new("").unwrap() }
                else if yes && p.len() == 4 && shown {
                    let Some(n) = unhex(p[3]) else { continue; }; n
                } else { continue; };
            if !checker.check() { return Err(failure(Failure::Session, "inactive at ANSWER")); }
            let (result, status) = answer(yes, &noun, c);
            if result != 0 {
                // The plane took the answer, or the card was gone: the kernel's word then.
                return Ok(card_state::answered(yes, result).unwrap_or_else(|| match look() {
                    Tick::Final(line) => line,
                    Tick::Pending(_) => card_state::CLOSED,
                }));
            }
            writeln!(s, "STATUS {} {} {}", c.task, c.corr, hex(status.as_bytes())).map_err(screen)?;
        }
        thread::sleep(Duration::from_millis(10));
    }
}
fn present(c: &Card, identity: &[String; 2]) -> io::Result<()> {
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
            Ok((s, _)) if unsafe { wp_auth(s.as_raw_fd()) } != 0 =>
                return attend(s, c, identity, &mut checker),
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
    card_exit::catch_termination();
    loop {
        if let Some(signum) = card_exit::terminated() {
            println!("terminated by signal {signum} with no card up");
            return Ok(());
        }
        let mut c = Card::default();
        let mut principal = 0u64;
        let mut acts_for = 0u32;
        let mut user = [0 as c_char; 64];
        if unsafe { wp_open(&mut c, &mut principal, &mut acts_for, user.as_mut_ptr()) } == 1 {
            let raw = unsafe { CStr::from_ptr(user.as_ptr()) }.to_bytes();
            println!("identity task={} principal={} acts_for={} user={}", c.task,
                principal, acts_for, card_state::account(raw));
            let identity = card_state::identity(principal, acts_for, raw);
            if let Err(e) = present(&c, &identity) {
                eprintln!("prompt failure task={}: {e}", c.task);
                // The plane records the kernel denial; failures never become approvals.
                for _ in 0..20 {
                    if answer(false, c"", &c).0 != 0 || unsafe { wd_tick() } != 0 { break; }
                    thread::sleep(Duration::from_millis(100));
                }
                if let Some(signum) = card_exit::terminated() {
                    // Denied above; the service's stop hook restores the desktop.
                    return Err(io::Error::other(format!("terminated by signal {signum}; card denied")));
                }
                control("failure");
            }
            if !control("leave") { return Err(io::Error::other("desktop restore failed")); }
            let _ = fs::remove_file("/run/way-prompt/ui.sock");
        }
        thread::sleep(Duration::from_millis(100));
    }
}
