// SPDX-License-Identifier: GPL-3.0-or-later
// System-wide provider setup. Test builds redirect paths only inside their private fixture.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::fs::MetadataExt;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(not(way_ai_setup_test))]
use std::sync::atomic::AtomicI32;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(not(way_ai_setup_test))]
unsafe extern "C" {
    fn geteuid() -> u32;
    fn way_audit_emit(category: u32, severity: u32, key: *const i8, value: *const i8) -> i32;
    fn fchown(fd: i32, uid: u32, gid: u32) -> i32;
    fn tcgetattr(fd: i32, state: *mut Termios) -> i32;
    fn tcsetattr(fd: i32, action: i32, state: *const Termios) -> i32;
    fn siginterrupt(number: i32, interrupt: i32) -> i32;
    fn raise(number: i32) -> i32;
}
#[cfg(way_ai_setup_test)]
unsafe extern "C" { fn fchown(fd: i32, uid: u32, gid: u32) -> i32; }
unsafe extern "C" { fn signal(number: i32, handler: usize) -> usize; }
unsafe extern "C" { fn flock(fd: i32, operation: i32) -> i32; }
unsafe extern "C" {
    fn prctl(option: i32, ...) -> i32;
    fn setrlimit(resource: i32, limit: *const Limit) -> i32;
}
#[repr(C)]
struct Limit { current: u64, maximum: u64 }
#[cfg(not(way_ai_setup_test))]
#[repr(C)]
#[derive(Clone, Copy)]
struct Termios {
    iflag: u32, oflag: u32, cflag: u32, lflag: u32,
    line: u8, cc: [u8; 32], ispeed: u32, ospeed: u32,
}
#[cfg(not(way_ai_setup_test))]
const _: [(); 60] = [(); std::mem::size_of::<Termios>()];
#[cfg(not(way_ai_setup_test))]
static TTY_FD: AtomicI32 = AtomicI32::new(-1);
static INTERRUPTED: AtomicBool = AtomicBool::new(false);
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
#[cfg(not(way_ai_setup_test))]
static mut SAVED_TTY: Termios = Termios {
    iflag: 0, oflag: 0, cflag: 0, lflag: 0, line: 0, cc: [0; 32], ispeed: 0, ospeed: 0,
};
#[cfg(not(way_ai_setup_test))]
extern "C" fn restore_on_signal(number: i32) {
    INTERRUPTED.store(true, Ordering::SeqCst);
    let fd = TTY_FD.load(Ordering::SeqCst);
    if fd >= 0 { unsafe { tcsetattr(fd, 0, &raw const SAVED_TTY); } }
    // Synchronous faults cannot safely return to the faulting instruction.
    if matches!(number, 4 | 5 | 6 | 7 | 8 | 11 | 16 | 31) {
        unsafe { signal(number, 0); raise(number); }
    }
}
#[cfg(not(way_ai_setup_test))]
struct HiddenTty { tty: File, saved: Termios, handlers: Vec<(i32, usize)> }
#[cfg(not(way_ai_setup_test))]
impl HiddenTty {
    fn new() -> io::Result<Self> {
        let tty = File::open("/dev/tty")?;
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
#[cfg(not(way_ai_setup_test))]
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
fn setup_lock(base: &Path) -> io::Result<File> {
    let run = location(base, "/run");
    fs::create_dir_all(&run)?;
    let file = OpenOptions::new().read(true).write(true).create(true).mode(0o600)
        .custom_flags(0o400000).open(run.join("way-ai-setup.lock"))?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.mode() & 0o077 != 0 || meta.uid() != fs::metadata(base)?.uid() {
        return Err(io::Error::other("unsafe setup lock"));
    }
    if unsafe { flock(file.as_raw_fd(), 2 | 4) } != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(11) { return Err(error); }
        eprintln!("way-ai-setup: another setup is in progress; waiting");
        if unsafe { flock(file.as_raw_fd(), 2) } != 0 { return Err(io::Error::last_os_error()); }
    }
    Ok(file)
}
fn broker_ids(base: &Path) -> io::Result<(u32, u32)> {
    #[cfg(way_ai_setup_test)]
    { let meta = fs::metadata(base)?; Ok((meta.uid(), meta.gid())) }
    #[cfg(not(way_ai_setup_test))]
    {
        let _ = base;
        for line in fs::read_to_string("/etc/passwd")?.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() >= 4 && fields[0] == "way-ask" {
                let uid = fields[2].parse().map_err(|_| io::Error::other("invalid broker uid"))?;
                let gid = fields[3].parse().map_err(|_| io::Error::other("invalid broker gid"))?;
                return Ok((uid, gid));
            }
        }
        Err(io::Error::other("broker account absent"))
    }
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
fn line(prompt: &str, secret: bool) -> io::Result<String> {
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
    let guard = if secret { Some(HiddenTty::new()?) } else { None };
    #[cfg(not(way_ai_setup_test))]
    let mut input: Box<dyn Read> = Box::new(match guard.as_ref() {
        Some(hidden) => hidden.tty.try_clone()?,
        None => File::open("/dev/tty")?,
    });
    let mut bytes = [0u8; 256];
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
                Ok(_) if len == 255 => return Err(io::Error::other("input exceeded its bound")),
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
    bytes.fill(0);
    byte.fill(0);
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
fn validate_staged(path: &Path) -> io::Result<()> {
    #[cfg(way_ai_setup_test)]
    let mut command = Command::new(std::env::var_os("WAY_AI_SETUP_TEST_BROKER")
        .ok_or_else(|| io::Error::other("test broker is required"))?);
    #[cfg(not(way_ai_setup_test))]
    let mut command = {
        let mut command = Command::new("/opt/way-ask/lib/ld-linux-x86-64.so.2");
        command.args(["--library-path", "/opt/way-ask/lib", "/opt/way-ask/bin/wayllm-broker"]);
        command
    };
    let status = command.arg("--check-config-file").arg(path)
        .stdout(Stdio::null()).stderr(Stdio::null()).status()?;
    if !status.success() { return Err(io::Error::other("provider configuration refused")); }
    Ok(())
}
fn model_valid(model: &str) -> bool {
    !model.is_empty() && model.len() <= 47 && model.bytes().all(|b|
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}
fn key_valid(key: &str) -> bool {
    !key.is_empty() && key.len() <= 128 && key.bytes().all(|b| (0x21..=0x7e).contains(&b))
}
fn erase(secret: &mut String) {
    // The String remains allocated until drop; clear its bytes before that.
    unsafe { secret.as_mut_vec().fill(0); }
    secret.clear();
}
fn audit(base: &Path, operation: &str, phase: &str, host: &str, result: &str) -> io::Result<()> {
    let name = format!("provider.key.{operation}.{phase}");
    #[cfg(way_ai_setup_test)]
    {
        let mut file = OpenOptions::new().append(true).create(true).mode(0o600)
            .open(location(base, "/audit.log"))?;
        writeln!(file, "{name} actor_uid={} host={host} result={result}", fs::metadata(base)?.uid())?;
        return file.sync_all();
    }
    #[cfg(not(way_ai_setup_test))]
    {
        let _ = base;
        let key = std::ffi::CString::new(name)?;
        let actor = std::env::var("PKEXEC_UID").unwrap_or_else(|_| "0".into());
        if !actor.bytes().all(|b| b.is_ascii_digit()) || actor.len() > 10 {
            return Err(io::Error::other("invalid administrator identity"));
        }
        let value = std::ffi::CString::new(format!("actor_uid={actor} host={host} result={result}"))?;
        let result = unsafe { way_audit_emit(1, 0, key.as_ptr(), value.as_ptr()) };
        if result <= 0 { return Err(io::Error::other("audit refused provider change")); }
        Ok(())
    }
}
fn configured_host(config: &Path) -> String {
    fs::read_to_string(config).ok().and_then(|text| text.lines()
        .find_map(|line| line.strip_prefix("base_url = ")
            .and_then(|url| endpoint_host(url).ok().map(str::to_owned))))
        .unwrap_or_else(|| "none".into())
}
fn recover_staging(base: &Path, config_dir: &Path, key_dir: &Path, config: &Path) -> io::Result<()> {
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
            audit(base, "recover", "intent", "none", "pending")?;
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
            let recorded = audit(base, "recover", "outcome", "none", result);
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
        let reset = Command::new("/usr/bin/systemctl").args([
            "reset-failed", "wayllm-broker.service", "way-ask.service"
        ])
            .stdout(Stdio::null()).stderr(Stdio::null()).status()?;
        if !reset.success() { return Err(io::Error::other("broker start limit could not be cleared")); }
        let status = Command::new("/usr/bin/systemctl").args([
            "restart", "wayllm-broker.service", "way-ask.service"
        ])
            .stdout(Stdio::null()).stderr(Stdio::null()).status()?;
        if !status.success() { return Err(io::Error::other("broker restart failed")); }
    }
    Ok(())
}
fn run() -> io::Result<()> {
    check_guest()?;
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 || !matches!(args[1].as_str(), "set" | "replace" | "remove") {
        return Err(io::Error::other("usage: way-ai-setup set|replace|remove"));
    }
    let base = base()?;
    let _lock = setup_lock(&base)?;
    audit(&base, "prepare", "intent", "none", "pending")?;
    let config_dir = location(&base, "/etc/wayllm/providers.d");
    let key_dir = location(&base, "/etc/wayllm/keys");
    let config = config_dir.join("primary.conf");
    let prepared = (|| -> io::Result<((u32, u32), bool)> {
        let ids = broker_ids(&base)?;
        fixed_directory(&config_dir, 0o755)?;
        fixed_directory(&key_dir, 0o700)?;
        own_descriptor(&File::open(&key_dir)?, ids)?;
        recover_staging(&base, &config_dir, &key_dir, &config)?;
        let exists = config.exists() || fs::read_dir(&key_dir)?.next().is_some();
        Ok((ids, exists))
    })();
    let (ids, exists) = match prepared {
        Ok(values) => { audit(&base, "prepare", "outcome", "none", "ready")?; values }
        Err(error) => {
            let _ = audit(&base, "prepare", "outcome", "none", "failed");
            return Err(error);
        }
    };
    let operation = if args[1] == "remove" { "remove" }
        else if config.exists() { "replace" } else { "set" };
    let mut host = if operation == "remove" { configured_host(&config) } else { "none".into() };
    let mut result_state = "unchanged";
    let outcome = (|| -> io::Result<&'static str> {
        if operation == "remove" {
            audit(&base, operation, "intent", &host, "pending")?;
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
        let endpoint = line("HTTPS provider endpoint: ", false)?;
        let proposed_host = match endpoint_host(&endpoint) {
            Ok(value) => value.to_owned(),
            Err(error) => { host = "invalid".into(); result_state = "invalid-endpoint"; return Err(error); }
        };
        let model = line("Provider model name: ", false)?;
        if !model_valid(&model) { return Err(io::Error::other("invalid model name")); }
        let mut secret = line("Provider key (input hidden): ", true)?;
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
                let mut config_file = OpenOptions::new().write(true).create_new(true)
                    .mode(0o644).open(&new_config)?;
                created_config = true;
                config_file.write_all(config_text.as_bytes())?;
                config_file.sync_all()?;
                drop(config_file);
                validate_staged(&new_config)?;
                File::open(&key_dir)?.sync_all()?;
                host = proposed_host.clone();
                if let Err(error) = audit(&base, operation, "intent", &host, "pending") {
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
            audit(&base, operation, "outcome", &host, result_state)?;
            println!("{message}");
            Ok(())
        }
        Err(error) => {
            let _ = audit(&base, operation, "outcome", &host, result_state);
            Err(error)
        }
    }
}
fn main() {
    if let Err(error) = run() {
        eprintln!("way-ai-setup: {error}");
        std::process::exit(1);
    }
}
