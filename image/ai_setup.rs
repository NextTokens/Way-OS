// SPDX-License-Identifier: GPL-3.0-or-later
// System-wide provider setup. Test builds redirect paths only inside their private fixture.
//
// Two ways in (docs/interfaces/way-ai-modes.md):
// - `way-ai-setup serve`: the setup service (way-ai-setup@.service, started by
//   way-ai-setup.socket outside every login session). fd 0 is one owner connection; the peer
//   code (image/ai_setup_peer.c) binds it to one live process and its terminal, polkit
//   authorises that process, and the prompts are read from that terminal here.
// - `way-ai-setup set|replace|remove`: direct, from a root context that already holds the
//   audit authority (a guest payload, a recovery shell started by the system manager).
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant};

#[cfg(not(way_ai_setup_test))]
unsafe extern "C" {
    fn geteuid() -> u32;
    fn way_audit_emit(category: u32, severity: u32, key: *const i8, value: *const i8) -> i32;
}
unsafe extern "C" {
    fn getuid() -> u32;
    fn fchown(fd: i32, uid: u32, gid: u32) -> i32;
    fn tcgetattr(fd: i32, state: *mut Termios) -> i32;
    fn tcsetattr(fd: i32, action: i32, state: *const Termios) -> i32;
    fn siginterrupt(number: i32, interrupt: i32) -> i32;
    fn raise(number: i32) -> i32;
    fn signal(number: i32, handler: usize) -> usize;
    fn flock(fd: i32, operation: i32) -> i32;
    fn prctl(option: i32, ...) -> i32;
    fn setrlimit(resource: i32, limit: *const Limit) -> i32;
    fn umask(mask: u32) -> u32;
    fn read(fd: i32, buf: *mut std::ffi::c_void, count: usize) -> isize;
    fn write(fd: i32, buf: *const std::ffi::c_void, count: usize) -> isize;
}
// image/ai_setup_peer.c
unsafe extern "C" {
    fn way_ai_accept(sock: i32, owner: u32, timeout_ms: i32, out: *mut Bound) -> i32;
    fn way_ai_recheck(bound: *const Bound) -> i32;
    fn way_ai_wait(bound: *const Bound, fd: i32, timeout_ms: i32) -> i32;
    fn way_ai_reply(sock: i32, status: i32, text: *const u8, len: usize) -> i32;
    fn way_ai_child_strip() -> i32;
    fn way_ai_refusal(code: i32) -> *const std::ffi::c_char;
}
#[repr(C)]
struct Limit { current: u64, maximum: u64 }
#[repr(C)]
#[derive(Clone, Copy)]
struct Termios {
    iflag: u32, oflag: u32, cflag: u32, lflag: u32,
    line: u8, cc: [u8; 32], ispeed: u32, ospeed: u32,
}
const _: [(); 60] = [(); std::mem::size_of::<Termios>()];
/// One bound request (struct way_ai_bound of image/ai_setup_peer.c).
#[repr(C)]
#[derive(Clone, Copy)]
struct Bound {
    sock: i32, pidfd: i32, tty: i32, op: i32,
    pid: i32, uid: u32,
    start: u64, rdev: u64,
    principal_id: u64,
    principal_flags: u32, principal_acts_for: u32,
}
const _: [(); 56] = [(); std::mem::size_of::<Bound>()];
/// Who the records name and where the prompts are: the actor is the bound peer's uid in the
/// service and the caller's real uid when run directly; never a request or environment field.
struct Context { actor: u32, served: Option<Bound> }

static TTY_FD: AtomicI32 = AtomicI32::new(-1);
static INTERRUPTED: AtomicBool = AtomicBool::new(false);
// A request that never arrives, an owner who never answers the dialog or a prompt: each ends
// the request (way-ai-setup@.service bounds the whole run as well).
const REQUEST_MS: i32 = 5000;
const AUTH_SECONDS: u64 = 120;
const PROMPT_SECONDS: u64 = 120;
const LOCK_SECONDS: u64 = 300;
/// The broker's own launcher, the program its unit runs, wherever the broker is installed: the
/// image's (image/debian/root.sh: way-launch ordinary over the broker linked in the image) and the
/// instance payload's (its private loader). tests/way-ask/units-test.sh holds the three together.
#[cfg(not(way_ai_setup_test))]
const BROKER: &str = "/usr/local/bin/wayllm-broker";
#[cfg(way_ai_setup_test)]
extern "C" fn test_interruption(_number: i32) {
    INTERRUPTED.store(true, Ordering::SeqCst);
}
#[cfg(way_ai_setup_test)]
struct TestSignalGuard(usize);
#[cfg(way_ai_setup_test)]
impl Drop for TestSignalGuard {
    fn drop(&mut self) { unsafe { signal(10, self.0); } }
}
static mut SAVED_TTY: Termios = Termios {
    iflag: 0, oflag: 0, cflag: 0, lflag: 0, line: 0, cc: [0; 32], ispeed: 0, ospeed: 0,
};
extern "C" fn restore_on_signal(number: i32) {
    INTERRUPTED.store(true, Ordering::SeqCst);
    let fd = TTY_FD.load(Ordering::SeqCst);
    if fd >= 0 { unsafe { tcsetattr(fd, 0, &raw const SAVED_TTY); } }
    // Synchronous faults cannot safely return to the faulting instruction.
    if matches!(number, 4 | 5 | 6 | 7 | 8 | 11 | 16 | 31) {
        unsafe { signal(number, 0); raise(number); }
    }
}
struct HiddenTty { tty: File, saved: Termios, handlers: Vec<(i32, usize)> }
impl HiddenTty {
    fn on(tty: File) -> io::Result<Self> {
        let mut saved = unsafe { std::mem::zeroed::<Termios>() };
        if unsafe { tcgetattr(tty.as_raw_fd(), &mut saved) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut guard = Self { tty, saved, handlers: Vec::new() };
        unsafe { std::ptr::write(&raw mut SAVED_TTY, saved); }
        INTERRUPTED.store(false, Ordering::SeqCst);
        TTY_FD.store(guard.tty.as_raw_fd(), Ordering::SeqCst);
        // All catchable Linux x86_64 signals whose default action can end a
        // foreground process. Stop/ignore signals do not end the prompt.
        for number in [1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15,
                       16, 24, 25, 26, 27, 29, 30, 31].into_iter().chain(34..=64) {
            let prior = unsafe { signal(number, restore_on_signal as *const () as usize) };
            if prior == usize::MAX { return Err(io::Error::last_os_error()); }
            guard.handlers.push((number, prior));
            if unsafe { siginterrupt(number, 1) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if INTERRUPTED.load(Ordering::SeqCst) {
            return Err(io::Error::other("input interrupted"));
        }
        let mut hidden = saved;
        hidden.lflag &= !0x00000008; // Linux ECHO on the x86_64 guest.
        if unsafe { tcsetattr(guard.tty.as_raw_fd(), 0, &hidden) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if INTERRUPTED.load(Ordering::SeqCst) {
            return Err(io::Error::other("input interrupted"));
        }
        Ok(guard)
    }
}
impl Drop for HiddenTty {
    fn drop(&mut self) {
        unsafe { tcsetattr(self.tty.as_raw_fd(), 0, &self.saved); }
        TTY_FD.store(-1, Ordering::SeqCst);
        for (number, prior) in self.handlers.drain(..).rev() {
            unsafe { signal(number, prior); }
        }
    }
}

fn base() -> io::Result<PathBuf> {
    #[cfg(way_ai_setup_test)]
    { return std::env::var_os("WAY_AI_SETUP_TEST_ROOT").map(PathBuf::from)
        .ok_or_else(|| io::Error::other("test root is required")); }
    #[cfg(not(way_ai_setup_test))]
    { Ok(PathBuf::from("/")) }
}
fn location(base: &Path, path: &str) -> PathBuf { base.join(path.trim_start_matches('/')) }
/// The lock file, in its own root-only folder (/run/way-ai-setup, made by tmpfiles and the
/// only /run path the service may write).
fn lock_file(base: &Path) -> io::Result<File> {
    let folder = location(base, "/run/way-ai-setup");
    fs::create_dir_all(location(base, "/run"))?;
    match fs::DirBuilder::new().mode(0o700).create(&folder) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error),
    }
    let owner = fs::metadata(base)?.uid();
    let meta = fs::symlink_metadata(&folder)?;
    if !meta.is_dir() || meta.mode() & 0o077 != 0 || meta.uid() != owner {
        return Err(io::Error::other("unsafe setup lock"));
    }
    let file = OpenOptions::new().read(true).write(true).create(true).mode(0o600)
        .custom_flags(0o400000).open(folder.join("lock"))?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.mode() & 0o077 != 0 || meta.uid() != owner {
        return Err(io::Error::other("unsafe setup lock"));
    }
    Ok(file)
}
fn setup_lock(base: &Path, context: &Context) -> io::Result<File> {
    let file = lock_file(base)?;
    if unsafe { flock(file.as_raw_fd(), 2 | 4) } == 0 { return Ok(file); }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(11) { return Err(error); }
    let Some(bound) = &context.served else {
        eprintln!("way-ai-setup: another setup is in progress; waiting");
        if unsafe { flock(file.as_raw_fd(), 2) } != 0 { return Err(io::Error::last_os_error()); }
        return Ok(file);
    };
    // The service waits without blocking, so that a requester who leaves is noticed.
    tty_write(bound.tty, b"way-ai-setup: another setup is in progress; waiting\n")?;
    let deadline = Instant::now() + Duration::from_secs(LOCK_SECONDS);
    loop {
        if unsafe { flock(file.as_raw_fd(), 2 | 4) } == 0 { return Ok(file); }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(11) { return Err(error); }
        if Instant::now() >= deadline { return Err(io::Error::other("another setup is still in progress")); }
        let rc = unsafe { way_ai_wait(bound, -1, 100) };
        if rc < 0 { return Err(refusal(rc)); }
    }
}
fn broker_ids(base: &Path) -> io::Result<(u32, u32)> {
    #[cfg(way_ai_setup_test)]
    { let meta = fs::metadata(base)?; Ok((meta.uid(), meta.gid())) }
    #[cfg(not(way_ai_setup_test))]
    {
        let _ = base;
        passwd_ids("way-ask").ok_or_else(|| io::Error::other("broker account absent"))?
    }
}
#[cfg(not(way_ai_setup_test))]
fn passwd_ids(name: &str) -> Option<io::Result<(u32, u32)>> {
    let text = match fs::read_to_string("/etc/passwd") { Ok(text) => text, Err(error) => return Some(Err(error)) };
    for line in text.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() >= 4 && fields[0] == name {
            let parsed = fields[2].parse().and_then(|uid| fields[3].parse().map(|gid| (uid, gid)))
                .map_err(|_| io::Error::other("invalid account entry"));
            return Some(parsed);
        }
    }
    None
}
/// The machine owner, the only account the service serves (image/firstboot.rs).
fn owner_uid() -> io::Result<u32> {
    #[cfg(way_ai_setup_test)]
    let uid: u32 = std::env::var("WAY_AI_SETUP_TEST_OWNER_UID").ok().and_then(|v| v.parse().ok())
        .ok_or_else(|| io::Error::other("test owner is required"))?;
    #[cfg(not(way_ai_setup_test))]
    let uid = passwd_ids("wayuser").ok_or_else(|| io::Error::other("the machine owner does not exist yet"))??.0;
    if uid == 0 { return Err(io::Error::other("invalid machine owner")); }
    Ok(uid)
}
fn own_descriptor(file: &File, ids: (u32, u32)) -> io::Result<()> {
    if unsafe { fchown(file.as_raw_fd(), ids.0, ids.1) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
fn check_guest() -> io::Result<()> {
    #[cfg(not(way_ai_setup_test))]
    {
        if unsafe { geteuid() } != 0 || !Path::new("/etc/way/image-version").exists() {
            return Err(io::Error::other("run as administrator inside an installed Way guest"));
        }
    }
    // A piped core_pattern ignores RLIMIT_CORE. The kernel skips core
    // collection entirely when this process is non-dumpable.
    if unsafe { prctl(4, 0usize, 0usize, 0usize, 0usize) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { setrlimit(4, &Limit { current: 0, maximum: 0 }) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
fn fixed_directory(path: &Path, mode: u32) -> io::Result<()> {
    fs::create_dir_all(path)?;
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(io::Error::other("unsafe setup directory"));
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}
fn refusal(code: i32) -> io::Error {
    let text = unsafe { std::ffi::CStr::from_ptr(way_ai_refusal(code)) };
    io::Error::other(text.to_string_lossy().into_owned())
}
/// The bound requester is still the same live, non-agent process of the owner, in the
/// foreground of the same terminal, and still connected (image/ai_setup_peer.c).
fn peer_check(bound: &Bound) -> io::Result<()> {
    let rc = unsafe { way_ai_recheck(bound) };
    if rc < 0 { return Err(refusal(rc)); }
    Ok(())
}
fn tty_write(fd: i32, text: &[u8]) -> io::Result<()> {
    let mut done = 0;
    while done < text.len() {
        let n = unsafe { write(fd, text[done..].as_ptr().cast(), text.len() - done) };
        if n < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted { continue; }
            return Err(error);
        }
        done += n as usize;
    }
    Ok(())
}
fn prompt_limit() -> Duration {
    #[cfg(way_ai_setup_test)]
    if let Some(ms) = std::env::var("WAY_AI_SETUP_TEST_PROMPT_MS").ok().and_then(|v| v.parse().ok()) {
        return Duration::from_millis(ms);
    }
    Duration::from_secs(PROMPT_SECONDS)
}
// Shared interface with the broker credential reader (docs/interfaces/way-ask.md).
const PROVIDER_KEY_MAX: usize = 1024;

fn input_limit(secret: bool) -> usize {
    // Allow one optional CR before the LF, including at the maximum key length.
    if secret { PROVIDER_KEY_MAX + 1 } else { 255 }
}

/// A prompt on the requester's terminal, read here: the client never sees the bytes.
fn served_line(bound: &Bound, prompt: &str, secret: bool) -> io::Result<String> {
    peer_check(bound)?;
    let guard = if secret {
        let own = unsafe { BorrowedFd::borrow_raw(bound.tty) }.try_clone_to_owned()?;
        Some(HiddenTty::on(File::from(own))?)
    } else { None };
    let limit = input_limit(secret);
    let mut bytes = [0u8; PROVIDER_KEY_MAX + 1];
    let mut byte = [0u8];
    let result = (|| -> io::Result<String> {
        tty_write(bound.tty, prompt.as_bytes())?;
        let deadline = Instant::now() + prompt_limit();
        let mut len = 0;
        loop {
            if INTERRUPTED.load(Ordering::SeqCst) && secret {
                return Err(io::Error::other("input interrupted"));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() { return Err(io::Error::other("input timed out")); }
            let ready = unsafe { way_ai_wait(bound, bound.tty, left.as_millis().min(200) as i32) };
            if ready < 0 { return Err(refusal(ready)); }
            // Each tick: still the same requester, still in the foreground of its terminal (a
            // stopped requester would let its shell read what is typed next).
            if ready == 0 { peer_check(bound)?; continue; }
            let n = unsafe { read(bound.tty, byte.as_mut_ptr().cast(), 1) };
            if n == 0 { return Err(io::Error::other("input ended")); }
            if n < 0 {
                let error = io::Error::last_os_error();
                match error.raw_os_error() {
                    Some(4) | Some(11) => continue,
                    Some(5) => return Err(refusal(-14)),
                    _ => return Err(error),
                }
            }
            if byte[0] == b'\n' { break; }
            if len == limit { return Err(io::Error::other("input exceeded its bound")); }
            bytes[len] = byte[0];
            len += 1;
        }
        if secret && INTERRUPTED.load(Ordering::SeqCst) {
            return Err(io::Error::other("input interrupted"));
        }
        if len != 0 && bytes[len - 1] == b'\r' { len -= 1; }
        let value = std::str::from_utf8(&bytes[..len])
            .map_err(|_| io::Error::other("invalid input encoding"))?;
        Ok(value.to_owned())
    })();
    wipe(&mut bytes);
    wipe(&mut byte);
    drop(guard);
    if secret { let _ = tty_write(bound.tty, b"\n"); }
    if secret && INTERRUPTED.load(Ordering::SeqCst) {
        let mut result = result;
        if let Ok(value) = &mut result { erase(value); }
        return Err(io::Error::other("input interrupted"));
    }
    result
}
fn line(context: &Context, prompt: &str, secret: bool) -> io::Result<String> {
    if let Some(bound) = &context.served { return served_line(bound, prompt, secret); }
    #[cfg(way_ai_setup_test)]
    let late_marker = if secret { std::env::var_os("WAY_AI_SETUP_TEST_LATE_SIGNAL_MARKER") }
        else { None };
    #[cfg(way_ai_setup_test)]
    let post_string_marker = if secret { std::env::var_os("WAY_AI_SETUP_TEST_POST_STRING_MARKER") }
        else { None };
    #[cfg(way_ai_setup_test)]
    let test_guard = if late_marker.is_some() || post_string_marker.is_some() {
        INTERRUPTED.store(false, Ordering::SeqCst);
        let prior = unsafe { signal(10, test_interruption as *const () as usize) };
        if prior == usize::MAX { return Err(io::Error::last_os_error()); }
        Some(TestSignalGuard(prior))
    } else { None };
    #[cfg(way_ai_setup_test)]
    let mut input: Box<dyn Read> = Box::new(io::stdin());
    #[cfg(not(way_ai_setup_test))]
    let guard = if secret { Some(HiddenTty::on(File::open("/dev/tty")?)?) } else { None };
    #[cfg(not(way_ai_setup_test))]
    let mut input: Box<dyn Read> = Box::new(match guard.as_ref() {
        Some(hidden) => hidden.tty.try_clone()?,
        None => File::open("/dev/tty")?,
    });
    let limit = input_limit(secret);
    let mut bytes = [0u8; PROVIDER_KEY_MAX + 1];
    let mut byte = [0u8];
    let mut result = (|| -> io::Result<String> {
        print!("{prompt}"); io::stdout().flush()?;
        let mut len = 0;
        loop {
            #[cfg(not(way_ai_setup_test))]
            if INTERRUPTED.load(Ordering::SeqCst) {
                return Err(io::Error::other("input interrupted"));
            }
            match input.read(&mut byte) {
                Ok(0) => return Err(io::Error::other("input ended")),
                Ok(_) if byte[0] == b'\n' => break,
                Ok(_) if len == limit => return Err(io::Error::other("input exceeded its bound")),
                Ok(_) => { bytes[len] = byte[0]; len += 1; }
                Err(error) => return Err(error),
            }
        }
        #[cfg(way_ai_setup_test)]
        if let Some(marker) = &late_marker {
            fs::write(marker, b"ready")?;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !INTERRUPTED.load(Ordering::SeqCst) {
                if std::time::Instant::now() >= deadline {
                    return Err(io::Error::other("late signal test timed out"));
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
        if secret && INTERRUPTED.load(Ordering::SeqCst) {
            return Err(io::Error::other("input interrupted"));
        }
        if len != 0 && bytes[len - 1] == b'\r' { len -= 1; }
        let value = std::str::from_utf8(&bytes[..len])
            .map_err(|_| io::Error::other("invalid input encoding"))?;
        Ok(value.to_owned())
    })();
    wipe(&mut bytes);
    wipe(&mut byte);
    #[cfg(way_ai_setup_test)]
    if let Some(marker) = &post_string_marker {
        if result.is_ok() {
            if let Err(error) = fs::write(marker, b"ready") {
                if let Ok(value) = &mut result { erase(value); }
                return Err(error);
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !INTERRUPTED.load(Ordering::SeqCst) {
                if std::time::Instant::now() >= deadline {
                    if let Ok(value) = &mut result { erase(value); }
                    return Err(io::Error::other("post-string signal test timed out"));
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
    }
    #[cfg(not(way_ai_setup_test))]
    { drop(input); drop(guard); if secret { println!(); } }
    #[cfg(way_ai_setup_test)]
    drop(test_guard);
    if secret && INTERRUPTED.load(Ordering::SeqCst) {
        if let Ok(value) = &mut result { erase(value); }
        return Err(io::Error::other("input interrupted"));
    }
    result
}
fn endpoint_host(url: &str) -> io::Result<&str> {
    let rest = url.strip_prefix("https://").ok_or_else(|| io::Error::other("endpoint must use HTTPS"))?;
    if url.len() > 191 || !url.bytes().all(|b| b.is_ascii_alphanumeric() ||
        matches!(b, b'-' | b'.' | b'_' | b'~' | b':' | b'/' | b'?' | b'&' | b'=' |
                    b'%' | b'+' | b',' | b';' | b'!')) {
        return Err(io::Error::other("invalid endpoint"));
    }
    let authority = rest.split('/').next().unwrap_or("");
    let (host, port) = authority.split_once(':').unwrap_or((authority, ""));
    if host.is_empty() || host.len() > 95 || host.starts_with('-') || host.ends_with('-') ||
        !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') ||
        (!port.is_empty() && (port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()))) ||
        authority.ends_with(':') {
        return Err(io::Error::other("invalid endpoint host"));
    }
    Ok(host)
}
/// A child of the helper (the validator, systemctl, pkcheck) holds no Way right and no
/// capability, and cannot regain either (image/ai_setup_peer.c way_ai_child_strip). A
/// strip that fails stops the child before it runs.
fn confined(command: &mut Command) -> &mut Command {
    #[cfg(way_ai_setup_test)]
    if std::env::var_os("WAY_AI_SETUP_TEST_NO_STRIP").is_some() { return command; }
    unsafe {
        command.pre_exec(|| {
            let rc = way_ai_child_strip();
            if rc != 0 { return Err(io::Error::from_raw_os_error(-rc)); }
            Ok(())
        });
    }
    command
}
fn validate_staged(path: &Path) -> io::Result<()> {
    #[cfg(way_ai_setup_test)]
    let mut command = Command::new(std::env::var_os("WAY_AI_SETUP_TEST_BROKER")
        .ok_or_else(|| io::Error::other("test broker is required"))?);
    #[cfg(not(way_ai_setup_test))]
    let mut command = Command::new(BROKER);
    let status = confined(command.arg("--check-config-file").arg(path)
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())).status()
        .map_err(|_| io::Error::other("provider configuration refused"))?;
    if !status.success() { return Err(io::Error::other("provider configuration refused")); }
    Ok(())
}
fn model_valid(model: &str) -> bool {
    !model.is_empty() && model.len() <= 47 && model.bytes().all(|b|
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}
fn key_valid(key: &str) -> bool {
    !key.is_empty() && key.len() <= PROVIDER_KEY_MAX && key.bytes().all(|b| (0x21..=0x7e).contains(&b))
}
/// Zero bytes with writes the compiler may not drop as dead stores.
fn wipe(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() { unsafe { std::ptr::write_volatile(byte, 0); } }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}
fn erase(secret: &mut String) {
    // The String remains allocated until drop; clear its bytes before that.
    unsafe { wipe(secret.as_mut_vec()); }
    secret.clear();
}
fn audit(base: &Path, context: &Context, operation: &str, phase: &str, host: &str, result: &str) -> io::Result<()> {
    let name = format!("provider.key.{operation}.{phase}");
    let actor = context.actor;
    #[cfg(way_ai_setup_test)]
    {
        if std::env::var("WAY_AI_SETUP_TEST_AUDIT_FAIL").is_ok_and(|fail| fail == name) {
            return Err(io::Error::other("audit refused provider change"));
        }
        let mut file = OpenOptions::new().append(true).create(true).mode(0o600)
            .open(location(base, "/audit.log"))?;
        writeln!(file, "{name} actor_uid={actor} host={host} result={result}")?;
        return file.sync_all();
    }
    #[cfg(not(way_ai_setup_test))]
    {
        let _ = base;
        let key = std::ffi::CString::new(name)?;
        let value = std::ffi::CString::new(format!("actor_uid={actor} host={host} result={result}"))?;
        let result = unsafe { way_audit_emit(1, 0, key.as_ptr(), value.as_ptr()) };
        if result <= 0 { return Err(io::Error::other("audit refused provider change")); }
        Ok(())
    }
}
/// Test builds stop at a named point of the transaction until killed or released
/// (tests/way-ask/serve_test.py: the crash windows of the contract's item 6).
fn test_pause(stage: &str) {
    #[cfg(way_ai_setup_test)]
    if let Some(spec) = std::env::var_os("WAY_AI_SETUP_TEST_PAUSE") {
        let spec = spec.to_string_lossy().into_owned();
        if let Some((name, marker)) = spec.split_once(':') {
            if name == stage {
                let _ = fs::write(marker, b"paused");
                let release = PathBuf::from(format!("{marker}.release"));
                let deadline = Instant::now() + Duration::from_secs(10);
                while !release.exists() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }
    #[cfg(not(way_ai_setup_test))]
    let _ = stage;
}
fn configured_host(config: &Path) -> String {
    fs::read_to_string(config).ok().and_then(|text| text.lines()
        .find_map(|line| line.strip_prefix("base_url = ")
            .and_then(|url| endpoint_host(url).ok().map(str::to_owned))))
        .unwrap_or_else(|| "none".into())
}
fn recover_staging(base: &Path, context: &Context, config_dir: &Path, key_dir: &Path, config: &Path) -> io::Result<()> {
    let staged = config_dir.join("primary.conf.new");
    let active_name = match fs::symlink_metadata(config) {
        Ok(meta) if meta.file_type().is_file() => {
            let text = fs::read_to_string(config)?;
            let name = text.lines().find_map(|line| line.strip_prefix("key_name = "))
                .ok_or_else(|| io::Error::other("active provider has no managed key"))?;
            if !managed_key(name) { return Err(io::Error::other("active provider has an unsafe key name")); }
            Some(name.to_owned())
        }
        Ok(_) => return Err(io::Error::other("unsafe active provider entry")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    match fs::symlink_metadata(&staged) {
        Ok(meta) if meta.file_type().is_file() || meta.file_type().is_symlink() => {
            let staged_name = if meta.file_type().is_file() {
                fs::read_to_string(&staged).ok().and_then(|text| text.lines()
                    .find_map(|line| line.strip_prefix("key_name = ").map(str::to_owned)))
                    .filter(|name| managed_key(name))
            } else { None };
            let remove_key = staged_name.filter(|name| Some(name) != active_name.as_ref());
            audit(base, context, "recover", "intent", "none", "pending")?;
            // Unlink the named entry; remove_file never follows a symlink.
            let mut removed_config = false;
            let mut removed_key = false;
            let mut first_error = None;
            match fs::remove_file(&staged) {
                Ok(()) => removed_config = true,
                Err(error) => first_error = Some(error),
            }
            if removed_config {
                if let Err(error) = File::open(config_dir).and_then(|dir| dir.sync_all()) {
                    first_error.get_or_insert(error);
                }
                if let Some(name) = remove_key {
                    match fs::remove_file(key_dir.join(name)) {
                        Ok(()) => {
                            removed_key = true;
                            if let Err(error) = File::open(key_dir).and_then(|dir| dir.sync_all()) {
                                first_error.get_or_insert(error);
                            }
                        }
                        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                        Err(error) => { first_error.get_or_insert(error); }
                    }
                }
            }
            let result = match (removed_config, removed_key, first_error.is_some()) {
                (false, _, _) => "unchanged",
                (true, false, false) => "config-only",
                (true, true, false) => "config-and-key",
                (true, false, true) => "config-only-incomplete",
                (true, true, true) => "config-and-key-incomplete",
            };
            let recorded = audit(base, context, "recover", "outcome", "none", result);
            if let Some(error) = first_error { return Err(error); }
            recorded?;
        }
        Ok(_) => return Err(io::Error::other("unsafe staged provider entry")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    Ok(())
}
fn new_key_name() -> io::Result<String> {
    let mut random = [0u8; 8];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    Ok(format!("primary-{:016x}", u64::from_be_bytes(random)))
}
fn managed_key(name: &str) -> bool {
    name == "primary" || name.strip_prefix("primary-").is_some_and(|suffix|
        suffix.len() == 16 && suffix.bytes().all(|b| b.is_ascii_hexdigit()))
}
fn cleanup_keys(directory: &Path, keep: Option<&str>) -> io::Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_str().ok_or_else(|| io::Error::other("invalid credential filename"))?;
        if managed_key(name) && Some(name) != keep {
            fs::remove_file(entry.path())?;
        }
    }
    File::open(directory)?.sync_all()
}
fn restart() -> io::Result<()> {
    #[cfg(way_ai_setup_test)]
    if std::env::var_os("WAY_AI_SETUP_TEST_RESTART_FAIL").is_some() {
        return Err(io::Error::other("broker restart failed"));
    }
    #[cfg(not(way_ai_setup_test))]
    {
        // A deliberate sequence of key rotations must not consume the daemon's
        // crash-loop start budget. Only this authenticated helper resets it.
        let reset = confined(Command::new("/usr/bin/systemctl").args([
            "reset-failed", "wayllm-broker.service", "way-ask.service"
        ]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())).status()?;
        if !reset.success() { return Err(io::Error::other("broker start limit could not be cleared")); }
        let status = confined(Command::new("/usr/bin/systemctl").args([
            "restart", "wayllm-broker.service", "way-ask.service"
        ]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())).status()?;
        if !status.success() { return Err(io::Error::other("broker restart failed")); }
    }
    Ok(())
}
/// The polkit check of the bound process: pid, start time and uid of the very process that
/// connected, and an interactive authentication by the owner's own password (AUTH_SELF, never
/// kept). Afterwards the same live process must still be there.
fn authorize(bound: &Bound) -> io::Result<()> {
    #[cfg(way_ai_setup_test)]
    let program = std::env::var_os("WAY_AI_SETUP_TEST_PKCHECK")
        .ok_or_else(|| io::Error::other("test polkit check is required"))?;
    #[cfg(not(way_ai_setup_test))]
    let program = "/usr/bin/pkcheck";
    let subject = format!("{},{},{}", bound.pid, bound.start, bound.uid);
    tty_write(bound.tty, b"way-ai-setup: confirm with your password in the dialog on the screen\n")?;
    let mut command = Command::new(program);
    command.args(["--action-id", "org.waylinux.ai-setup", "--process", &subject,
                  "--allow-user-interaction"])
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    let mut child = confined(&mut command).spawn()
        .map_err(|_| io::Error::other("the authorization could not be asked"))?;
    let deadline = Instant::now() + Duration::from_secs(AUTH_SECONDS);
    let status = loop {
        if let Some(status) = child.try_wait()? { break status; }
        let rc = unsafe { way_ai_wait(bound, -1, 100) };
        if rc < 0 || Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            if rc < 0 { return Err(refusal(rc)); }
            return Err(io::Error::other("the authorization was not given in time"));
        }
    };
    match status.code() {
        Some(0) => (),
        Some(2) => return Err(io::Error::other("not authorized (no authentication dialog in this session)")),
        Some(3) => return Err(io::Error::other("not authorized (the authentication was dismissed)")),
        _ => return Err(io::Error::other("not authorized")),
    }
    peer_check(bound)
}
fn transaction(base: &Path, context: &Context, requested: &str) -> io::Result<&'static str> {
    // The provider file is read by the broker's account: its mode never follows a caller's umask.
    unsafe { umask(0o022); }
    let _lock = setup_lock(base, context)?;
    // A wait for the lock can be long: the requester must still be the same before any record.
    if let Some(bound) = &context.served { peer_check(bound)?; }
    audit(base, context, "prepare", "intent", "none", "pending")?;
    let config_dir = location(base, "/etc/wayllm/providers.d");
    let key_dir = location(base, "/etc/wayllm/keys");
    let config = config_dir.join("primary.conf");
    let prepared = (|| -> io::Result<((u32, u32), bool)> {
        let ids = broker_ids(base)?;
        fixed_directory(&config_dir, 0o755)?;
        fixed_directory(&key_dir, 0o700)?;
        own_descriptor(&File::open(&key_dir)?, ids)?;
        recover_staging(base, context, &config_dir, &key_dir, &config)?;
        let exists = config.exists() || fs::read_dir(&key_dir)?.next().is_some();
        Ok((ids, exists))
    })();
    let (ids, exists) = match prepared {
        Ok(values) => { audit(base, context, "prepare", "outcome", "none", "ready")?; values }
        Err(error) => {
            let _ = audit(base, context, "prepare", "outcome", "none", "failed");
            return Err(error);
        }
    };
    let operation = if requested == "remove" { "remove" }
        else if config.exists() { "replace" } else { "set" };
    let mut host = if operation == "remove" { configured_host(&config) } else { "none".into() };
    let mut result_state = "unchanged";
    let outcome = (|| -> io::Result<&'static str> {
        if operation == "remove" {
            if let Some(bound) = &context.served { peer_check(bound)?; }
            audit(base, context, operation, "intent", &host, "pending")?;
            if !exists {
                result_state = "noop";
                return Ok("AI is already not configured.");
            }
            if config.exists() { fs::remove_file(&config)?; }
            result_state = "partial-remove";
            File::open(&config_dir)?.sync_all()?;
            cleanup_keys(&key_dir, None)?;
            result_state = "removed-restart-failed";
            restart()?;
            result_state = "removed";
            return Ok("AI not configured. Provider and credential removed.");
        }
        let endpoint = line(context, "HTTPS provider endpoint: ", false)?;
        let proposed_host = match endpoint_host(&endpoint) {
            Ok(value) => value.to_owned(),
            Err(error) => { host = "invalid".into(); result_state = "invalid-endpoint"; return Err(error); }
        };
        let model = line(context, "Provider model name: ", false)?;
        if !model_valid(&model) { return Err(io::Error::other("invalid model name")); }
        let mut secret = line(context, "Provider key (input hidden): ", true)?;
        if !key_valid(&secret) { erase(&mut secret); return Err(io::Error::other("invalid credential")); }
        let changed = (|| -> io::Result<()> {
            let key_name = new_key_name()?;
            let config_text = format!("name = primary\nbase_url = {endpoint}\ndefault_model = {model}\nrequest_template = {{\"model\":\"${{MODEL}}\",\"messages\":[{{\"role\":\"user\",\"content\":\"${{PROMPT}}\"}}],\"max_tokens\":${{MAX_TOKENS}},\"temperature\":${{TEMPERATURE}}}}\nresponse_path = choices[0].message.content\nmax_output_tokens = 256\nallowed_hosts = {proposed_host}\nkey_name = {key_name}\nauth_header = Authorization: Bearer ${{API_KEY}}\n");
            let new_key = key_dir.join(&key_name);
            let new_config = config_dir.join("primary.conf.new");
            let mut activated = false;
            let mut created_key = false;
            let mut created_config = false;
            let staged = (|| -> io::Result<()> {
                let mut key_file = OpenOptions::new().write(true).create_new(true)
                    .mode(0o600).open(&new_key)?;
                created_key = true;
                own_descriptor(&key_file, ids)?;
                key_file.write_all(secret.as_bytes())?;
                key_file.sync_all()?;
                drop(key_file);
                test_pause("key-created");
                let mut config_file = OpenOptions::new().write(true).create_new(true)
                    .mode(0o644).open(&new_config)?;
                created_config = true;
                config_file.write_all(config_text.as_bytes())?;
                config_file.sync_all()?;
                drop(config_file);
                validate_staged(&new_config)?;
                File::open(&key_dir)?.sync_all()?;
                test_pause("staged");
                // The requester must still be there, the same, just before the change.
                if let Some(bound) = &context.served { peer_check(bound)?; }
                host = proposed_host.clone();
                if let Err(error) = audit(base, context, operation, "intent", &host, "pending") {
                    host = "none".into();
                    return Err(error);
                }
                // The old broker retains its old key name until restart. This
                // rename switches endpoint and key name together for a new one.
                if let Err(error) = fs::rename(&new_config, &config) {
                    host = "none".into();
                    return Err(error);
                }
                activated = true;
                result_state = "active-unsynced";
                File::open(&config_dir)?.sync_all()?;
                test_pause("renamed");
                result_state = "activated-restart-failed";
                restart()?;
                result_state = "activated-cleanup-failed";
                cleanup_keys(&key_dir, Some(&key_name))?;
                result_state = "activated";
                Ok(())
            })();
            let mut cleanup_incomplete = false;
            if !activated && created_key {
                if fs::remove_file(&new_key).is_err() { cleanup_incomplete = true; }
                if File::open(&key_dir).and_then(|dir| dir.sync_all()).is_err() {
                    cleanup_incomplete = true;
                }
            }
            if !activated && created_config {
                if fs::remove_file(&new_config).is_err() { cleanup_incomplete = true; }
                if File::open(&config_dir).and_then(|dir| dir.sync_all()).is_err() {
                    cleanup_incomplete = true;
                }
            }
            if cleanup_incomplete { result_state = "stage-cleanup-incomplete"; }
            staged
        })();
        erase(&mut secret);
        changed?;
        Ok("AI provider configured. Questions use model output labelled unvalidated.")
    })();
    match outcome {
        Ok(message) => {
            audit(base, context, operation, "outcome", &host, result_state)?;
            Ok(message)
        }
        Err(error) => {
            let _ = audit(base, context, operation, "outcome", &host, result_state);
            Err(error)
        }
    }
}
fn run() -> io::Result<()> {
    check_guest()?;
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 || !matches!(args[1].as_str(), "set" | "replace" | "remove") {
        return Err(io::Error::other("usage: way-ai-setup set|replace|remove"));
    }
    let base = base()?;
    let context = Context { actor: unsafe { getuid() }, served: None };
    let message = transaction(&base, &context, &args[1])?;
    println!("{message}");
    Ok(())
}
/// One owner request on fd 0. Everything before the lock refuses without a record.
fn serve(bound: &mut Bound) -> io::Result<&'static str> {
    check_guest()?;
    let owner = owner_uid()?;
    let rc = unsafe { way_ai_accept(0, owner, REQUEST_MS, bound) };
    if rc < 0 { return Err(refusal(rc)); }
    let requested = match bound.op { 1 => "set", 2 => "replace", 3 => "remove", _ => return Err(refusal(-3)) };
    authorize(bound)?;
    let base = base()?;
    let context = Context { actor: bound.uid, served: Some(*bound) };
    transaction(&base, &context, requested)
}
fn serve_main() -> i32 {
    let mut bound = Bound { sock: 0, pidfd: -1, tty: -1, op: 0, pid: 0, uid: 0, start: 0, rdev: 0,
                            principal_id: 0, principal_flags: 0, principal_acts_for: 0 };
    let (status, text) = match serve(&mut bound) {
        Ok(message) => (0, message.to_owned()),
        Err(error) => {
            // The journal line names the request, never an input.
            eprintln!("way-ai-setup: request op={} pid={} uid={}: {error}", bound.op, bound.pid, bound.uid);
            (1, format!("way-ai-setup: {error}"))
        }
    };
    unsafe { way_ai_reply(0, status, text.as_ptr(), text.len()); }
    status
}
fn main() {
    if std::env::args().nth(1).as_deref() == Some("serve") && std::env::args().len() == 2 {
        std::process::exit(serve_main());
    }
    if let Err(error) = run() {
        eprintln!("way-ai-setup: {error}");
        std::process::exit(1);
    }
}
