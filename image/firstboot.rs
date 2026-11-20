// SPDX-License-Identifier: GPL-3.0-or-later
// Consent questions and record format from WayOS
// userland/coreutils/firstboot.c:400-466 at a581659e. Linux provisioning is new.
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::process::{Command, Stdio};

fn command(name: &str, args: &[&str]) -> io::Result<()> {
    if Command::new(name).args(args).status()?.success() { Ok(()) }
    else { Err(io::Error::other(format!("{name} failed"))) }
}
fn question(prompt: &str) -> io::Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut answer = String::new();
    if io::stdin().lock().take(1024).read_line(&mut answer)? == 0 || answer.len() >= 1024 {
        return Err(io::Error::other("input ended or exceeded its bound"));
    }
    Ok(answer.trim_end_matches(['\r', '\n']).to_owned())
}
fn yes_no(prompt: &str) -> io::Result<bool> {
    loop {
        match question(prompt)?.as_str() {
            "yes" => return Ok(true), "no" => return Ok(false),
            _ => println!("Please type yes or no; there is no default."),
        }
    }
}
struct Echo;
impl Drop for Echo {
    fn drop(&mut self) { let _ = command("/usr/bin/stty", &["echo"]); }
}
fn password(user: &str) -> io::Result<String> {
    command("/usr/bin/stty", &["-echo"])?;
    let echo = Echo;
    loop {
        let first = question(&format!("Choose a password for {user} (12+ characters): "))?;
        println!();
        let again = question("Repeat password: ")?;
        println!();
        if first.len() >= 12 && first.len() <= 128 && first == again &&
            first.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b':') {
            drop(echo);
            return Ok(first);
        }
        println!("Use 12–128 printable characters, without spaces or colons, and repeat them exactly.");
    }
}
fn set_password(user: &str, secret: &mut String) -> io::Result<()> {
    let mut child = Command::new("/usr/sbin/chpasswd").stdin(Stdio::piped()).spawn()?;
    child.stdin.take().ok_or_else(|| io::Error::other("password pipe"))?
        .write_all(format!("{user}:{secret}\n").as_bytes())?;
    secret.clear();
    if !child.wait()?.success() { return Err(io::Error::other("password was not stored")); }
    Ok(())
}
fn valid_user(user: &str) -> bool {
    !user.is_empty() && user.len() <= 32 &&
        user.starts_with(|c: char| c.is_ascii_lowercase()) &&
        user.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}
fn available_user(user: &str) -> io::Result<bool> {
    if !valid_user(user) { return Ok(false); }
    Ok(!Command::new("/usr/bin/id").arg(user).stdout(Stdio::null())
        .stderr(Stdio::null()).status()?.success())
}
fn add_user(user: &str) -> io::Result<()> {
    if !valid_user(user) { return Err(io::Error::other("invalid account name")); }
    if Command::new("/usr/bin/id").arg(user).stdout(Stdio::null()).stderr(Stdio::null()).status()?.success() {
        return Err(io::Error::other("account already exists"));
    }
    let mut secret = password(user)?;
    if let Err(error) = command("/usr/sbin/useradd", &["--create-home", "--shell", "/bin/bash", user]) {
        if Command::new("/usr/bin/id").arg(user).stdout(Stdio::null())
            .stderr(Stdio::null()).status()?.success() {
            command("/usr/sbin/userdel", &["--remove", user])?;
        }
        return Err(error);
    }
    let created = (|| -> io::Result<()> {
        set_password(user, &mut secret)?;
        command("/usr/bin/chage", &["-d", "0", user])?;
        command("/usr/sbin/usermod", &["-a", "-G", "way-prompt-desktop", user])
    })();
    if let Err(error) = created {
        command("/usr/sbin/userdel", &["--remove", user])?;
        return Err(error);
    }
    println!("Local user {user} must change the password at first login, then set a private phrase with Ctrl+Alt+F10.");
    Ok(())
}
fn run() -> io::Result<()> {
    if !fs::exists("/etc/way/image-version")? ||
        Command::new("/usr/bin/id").arg("-u").output()?.stdout != b"0\n" {
        return Err(io::Error::other("first boot runs only in the installed guest as root"));
    }
    if let Ok(record) = fs::read_to_string("/etc/way/setup") {
        let valid = ["enabled", "disabled"].iter().any(|ai|
            ["enabled", "disabled"].iter().any(|agents|
                record == format!("recorded=1\nai={ai}\nagents={agents}\n")));
        if !valid { return Err(io::Error::other("invalid setup record; refusing startup")); }
        let args: Vec<String> = std::env::args().collect();
        if args.len() == 3 && args[1] == "--add-user" { return add_user(&args[2]); }
        if args.len() != 1 { return Err(io::Error::other("usage: way-firstboot [--add-user NAME]")); }
        println!("Way setup already complete.");
        return Ok(());
    }
    println!("=== Way test image first-boot setup ===");
    println!("Create the local login wayuser. No password is supplied with this image.");
    println!("AI is not configured. Questions are unavailable until you set up a provider with way-ai-setup set.");
    if std::env::args().len() != 1 { return Err(io::Error::other("setup is incomplete")); }
    let mut secret = password("wayuser")?;
    let ai = yes_no("Enable AI questions when a provider is configured? [yes/no]: ")?;
    let agents = yes_no("Enable agent automation? [yes/no]: ")?;
    let second = yes_no("Add a second local user now? [yes/no]: ")?;
    if !Command::new("/usr/bin/id").arg("wayuser").stdout(Stdio::null())
        .stderr(Stdio::null()).status()?.success() {
        // --user-group: the setup socket (way-ai-setup.socket) belongs to the owner's own group.
        command("/usr/sbin/useradd", &["--create-home", "--user-group", "--groups", "adm,way-prompt-desktop", "--shell", "/bin/bash", "wayuser"])?;
    }
    set_password("wayuser", &mut secret)?;
    if second {
        let name = loop {
            let candidate = question("Second local user name: ")?;
            if available_user(&candidate)? { break candidate; }
            println!("Use an unused name of 1–32 lowercase letters, digits, _ or -, beginning with a letter.");
        };
        add_user(&name)?;
    }
    File::open("/etc/way-prompt")?.sync_all()?;
    let word = |yes| if yes { "enabled" } else { "disabled" };
    let record = format!("recorded=1\nai={}\nagents={}\n", word(ai), word(agents));
    match fs::remove_file("/etc/way/setup.new") {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o644)
        .open("/etc/way/setup.new")?;
    file.write_all(record.as_bytes())?;
    file.sync_all()?;
    fs::rename("/etc/way/setup.new", "/etc/way/setup")?;
    File::open("/etc/way")?.sync_all()?;
    println!("Way setup complete. Your choices are stored. Log in as wayuser.");
    Ok(())
}
fn main() {
    if let Err(error) = run() {
        eprintln!("Way setup incomplete: {error}");
        std::process::exit(1);
    }
}
