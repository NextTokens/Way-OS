// SPDX-License-Identifier: GPL-3.0-or-later
// System-wide provider setup. Test builds redirect paths only inside their private fixture.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
#[cfg(way_ai_setup_test)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
#[cfg(not(way_ai_setup_test))]
use std::process::{Command, Stdio};

#[cfg(not(way_ai_setup_test))]
unsafe extern "C" {
    fn geteuid() -> u32;
    fn setrlimit(resource: i32, limit: *const Limit) -> i32;
    fn way_audit_emit(category: u32, severity: u32, key: *const i8, value: *const i8) -> i32;
}
#[cfg(not(way_ai_setup_test))]
#[repr(C)]
struct Limit { current: u64, maximum: u64 }

fn base() -> io::Result<PathBuf> {
    #[cfg(way_ai_setup_test)]
    { return std::env::var_os("WAY_AI_SETUP_TEST_ROOT").map(PathBuf::from)
        .ok_or_else(|| io::Error::other("test root is required")); }
    #[cfg(not(way_ai_setup_test))]
    { Ok(PathBuf::from("/")) }
}
fn location(base: &Path, path: &str) -> PathBuf { base.join(path.trim_start_matches('/')) }
fn check_guest() -> io::Result<()> {
    #[cfg(not(way_ai_setup_test))]
    {
        if unsafe { geteuid() } != 0 || !Path::new("/etc/way/image-version").exists() {
            return Err(io::Error::other("run as administrator inside an installed Way guest"));
        }
        if unsafe { setrlimit(4, &Limit { current: 0, maximum: 0 }) } != 0 {
            return Err(io::Error::last_os_error());
        }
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
    let _ = secret;
    #[cfg(way_ai_setup_test)]
    let mut input: Box<dyn Read> = Box::new(io::stdin());
    #[cfg(not(way_ai_setup_test))]
    let mut input: Box<dyn Read> = {
        let tty = File::open("/dev/tty")?;
        if secret {
            let status = Command::new("/usr/bin/stty").arg("-echo")
                .stdin(tty.try_clone()?).stdout(Stdio::null()).stderr(Stdio::null()).status()?;
            if !status.success() { return Err(io::Error::other("cannot hide credential input")); }
        }
        Box::new(tty)
    };
    print!("{prompt}"); io::stdout().flush()?;
    let mut bytes = Vec::new();
    let mut byte = [0u8];
    let result = loop {
        match input.read(&mut byte) {
            Ok(0) => break Err(io::Error::other("input ended")),
            Ok(_) if byte[0] == b'\n' => break Ok(()),
            Ok(_) if bytes.len() >= 255 => break Err(io::Error::other("input exceeded its bound")),
            Ok(_) => bytes.push(byte[0]),
            Err(error) => break Err(error),
        }
    };
    byte.fill(0);
    #[cfg(not(way_ai_setup_test))]
    if secret {
        let tty = File::open("/dev/tty")?;
        let status = Command::new("/usr/bin/stty").arg("echo")
            .stdin(tty).stdout(Stdio::null()).stderr(Stdio::null()).status()?;
        println!();
        if !status.success() { return Err(io::Error::other("cannot restore terminal echo")); }
    }
    if let Err(error) = result { bytes.fill(0); return Err(error); }
    if bytes.last() == Some(&b'\r') { bytes.pop(); }
    if std::str::from_utf8(&bytes).is_err() {
        bytes.fill(0);
        return Err(io::Error::other("invalid input encoding"));
    }
    Ok(String::from_utf8(bytes).expect("validated UTF-8"))
}
fn endpoint_host(url: &str) -> io::Result<&str> {
    let rest = url.strip_prefix("https://").ok_or_else(|| io::Error::other("endpoint must use HTTPS"))?;
    if url.len() > 191 || url.contains(['@', '#', '\\', '\n', '\r', ' ']) {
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
fn model_valid(model: &str) -> bool {
    !model.is_empty() && model.len() <= 47 && model.bytes().all(|b|
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}
fn key_valid(key: &str) -> bool {
    !key.is_empty() && key.len() <= 128 && key.bytes().all(|b| (0x21..=0x7e).contains(&b))
}
fn save(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).mode(mode).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}
fn erase(secret: &mut String) {
    // The String remains allocated until drop; clear its bytes before that.
    unsafe { secret.as_mut_vec().fill(0); }
    secret.clear();
}
fn audit(base: &Path, operation: &str) -> io::Result<()> {
    #[cfg(way_ai_setup_test)]
    {
        let mut file = OpenOptions::new().append(true).create(true).mode(0o600)
            .open(location(base, "/audit.log"))?;
        writeln!(file, "provider.key.{operation} actor_uid={}", fs::metadata(base)?.uid())?;
        return file.sync_all();
    }
    #[cfg(not(way_ai_setup_test))]
    {
        let _ = base;
        let key = std::ffi::CString::new(format!("provider.key.{operation}"))?;
        let actor = std::env::var("PKEXEC_UID").unwrap_or_else(|_| "0".into());
        if !actor.bytes().all(|b| b.is_ascii_digit()) || actor.len() > 10 {
            return Err(io::Error::other("invalid administrator identity"));
        }
        let value = std::ffi::CString::new(format!("actor_uid={actor}"))?;
        let result = unsafe { way_audit_emit(1, 0, key.as_ptr(), value.as_ptr()) };
        if result <= 0 { return Err(io::Error::other("audit refused provider change")); }
        Ok(())
    }
}
fn owner(path: &Path) -> io::Result<()> {
    #[cfg(not(way_ai_setup_test))]
    {
        let status = Command::new("/usr/bin/chown").arg("way-ask:way-ask").arg(path)
            .stdout(Stdio::null()).stderr(Stdio::null()).status()?;
        if !status.success() { return Err(io::Error::other("cannot assign broker ownership")); }
    }
    #[cfg(way_ai_setup_test)] { let _ = path; }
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
    let config_dir = location(&base, "/etc/wayllm/providers.d");
    let key_dir = location(&base, "/etc/wayllm/keys");
    fixed_directory(&config_dir, 0o755)?;
    fixed_directory(&key_dir, 0o700)?;
    owner(&key_dir)?;
    let config = config_dir.join("primary.conf");
    let exists = config.exists() || fs::read_dir(&key_dir)?.next().is_some();
    let operation = if args[1] == "remove" { "remove" }
        else if exists { "replace" } else { "set" };
    if operation == "remove" {
        if !exists { println!("AI is already not configured."); return Ok(()); }
        audit(&base, operation)?;
        if config.exists() { fs::remove_file(&config)?; }
        cleanup_keys(&key_dir, None)?;
        restart()?;
        println!("AI not configured. Provider and credential removed.");
        return Ok(());
    }
    let endpoint = line("HTTPS provider endpoint: ", false)?;
    let host = endpoint_host(&endpoint)?;
    let model = line("Provider model name: ", false)?;
    if !model_valid(&model) { return Err(io::Error::other("invalid model name")); }
    let mut secret = line("Provider key (input hidden): ", true)?;
    if !key_valid(&secret) { erase(&mut secret); return Err(io::Error::other("invalid credential")); }
    let key_name = new_key_name()?;
    let config_text = format!("name = primary\nbase_url = {endpoint}\ndefault_model = {model}\nrequest_template = {{\"model\":\"${{MODEL}}\",\"messages\":[{{\"role\":\"user\",\"content\":\"${{PROMPT}}\"}}],\"max_tokens\":${{MAX_TOKENS}},\"temperature\":${{TEMPERATURE}}}}\nresponse_path = choices[0].message.content\nmax_output_tokens = 256\nallowed_hosts = {host}\nkey_name = {key_name}\nauth_header = Authorization: Bearer ${{API_KEY}}\n");
    let new_key = key_dir.join(&key_name);
    let new_config = config_dir.join("primary.conf.new");
    let staged = (|| -> io::Result<()> {
        save(&new_key, secret.as_bytes(), 0o600)?;
        owner(&new_key)?;
        save(&new_config, config_text.as_bytes(), 0o644)?;
        File::open(&key_dir)?.sync_all()?;
        audit(&base, operation)?;
        // The old broker retains its old key name until restart. This single
        // config rename switches endpoint and key name together for a new one.
        fs::rename(&new_config, &config)?;
        File::open(&config_dir)?.sync_all()?;
        restart()?;
        cleanup_keys(&key_dir, Some(&key_name))
    })();
    erase(&mut secret);
    if new_config.exists() && new_key.exists() { let _ = fs::remove_file(&new_key); }
    if new_config.exists() { let _ = fs::remove_file(&new_config); }
    staged?;
    println!("AI provider configured. Questions use model output labelled unvalidated.");
    Ok(())
}
fn main() {
    if let Err(error) = run() {
        eprintln!("way-ai-setup: {error}");
        std::process::exit(1);
    }
}
