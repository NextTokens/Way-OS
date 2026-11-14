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
fn password() -> io::Result<String> {
    command("/usr/bin/stty", &["-echo"])?;
    let echo = Echo;
    loop {
        let first = question("Choose a password for wayuser (12+ characters): ")?;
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
fn indicator() -> io::Result<String> {
    command("/usr/bin/stty", &["-echo"])?;
    let echo = Echo;
    loop {
        let first = question("Choose a private prompt phrase (8–40 printable ASCII characters): ")?;
        println!();
        let again = question("Repeat private phrase: ")?;
        println!();
        if (8..=40).contains(&first.len()) && first == again &&
            first.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            drop(echo);
            return Ok(first);
        }
        println!("Use 8–40 printable characters and repeat them exactly.");
    }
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
        println!("Way setup already complete.");
        return Ok(());
    }
    println!("=== Way test image first-boot setup ===");
    println!("Create the local login wayuser. No password is supplied with this image.");
    println!("This test image answers AI questions with a labelled mock provider.");
    let mut secret = password()?;
    println!("Memorize a private phrase shown only in the trusted prompt session.");
    let phrase = indicator()?;
    let ai = yes_no("Enable local AI features? [yes/no]: ")?;
    let agents = yes_no("Enable agent automation? [yes/no]: ")?;
    if !Command::new("/usr/bin/id").arg("wayuser").stdout(Stdio::null())
        .stderr(Stdio::null()).status()?.success() {
        command("/usr/sbin/useradd", &["--create-home", "--groups", "adm,way-prompt-desktop", "--shell", "/bin/bash", "wayuser"])?;
    }
    let mut child = Command::new("/usr/sbin/chpasswd").stdin(Stdio::piped()).spawn()?;
    child.stdin.take().ok_or_else(|| io::Error::other("password pipe"))?
        .write_all(format!("wayuser:{secret}\n").as_bytes())?;
    secret.clear();
    if !child.wait()?.success() { return Err(io::Error::other("password was not stored")); }
    let phrase_path = "/etc/way-prompt/indicator.new";
    match fs::remove_file(phrase_path) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let mut indicator_file = OpenOptions::new().write(true).create_new(true).mode(0o640)
        .open(phrase_path)?;
    indicator_file.write_all(phrase.as_bytes())?;
    indicator_file.sync_all()?;
    command("/usr/bin/chown", &["root:way-prompt", phrase_path])?;
    fs::rename(phrase_path, "/etc/way-prompt/indicator")?;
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
