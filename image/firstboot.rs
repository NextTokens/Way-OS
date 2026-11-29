// SPDX-License-Identifier: GPL-3.0-or-later
// Consent questions and record format from WayOS
// userland/coreutils/firstboot.c:400-466 at a581659e. Linux provisioning, the setup screen's
// protocol and the session that serves the screen and the serial console at once are new.
//
// One root process owns every answer and the durable record. The serial console and the setup
// screen (way-firstboot-screen.service, a kiosk of the way-prompt account) are two frontends of
// the same questions; the first complete, valid set of answers is provisioned and the other
// frontend is told it is done. Nothing has a default; the record exists only after success.
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::mem::ManuallyDrop;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};

const OWNER: &str = "wayuser";
const SCREEN_UNIT: &str = "way-firstboot-screen.service";
const READY: &str = "WAYSETUP1 ready\n";
// The kiosk account (image/guest/provision-prompt.sh: useradd --uid 61200 way-prompt).
const SCREEN_ACCOUNT: &str = "way-prompt";
const LINE_BOUND: usize = 1024;
const REQUEST_BOUND: usize = 4096;

// Paths and programs: the installed system's, or, in the test build (tests/way-image/
// firstboot_test.py, --cfg way_firstboot_test), the same names relative to the working directory,
// a fixture root with stand-ins under bin/ (relative: a fixture's socket path can exceed the
// length a socket address holds).
#[cfg(not(way_firstboot_test))]
fn at(path: &str) -> PathBuf { PathBuf::from(path) }
#[cfg(way_firstboot_test)]
fn at(path: &str) -> PathBuf { PathBuf::from(path.trim_start_matches('/')) }
#[cfg(not(way_firstboot_test))]
fn tool(path: &str) -> PathBuf { PathBuf::from(path) }
#[cfg(way_firstboot_test)]
fn tool(path: &str) -> PathBuf { PathBuf::from("./bin").join(path.rsplit('/').next().unwrap_or(path)) }
// How long the screen shows its last answer before it is stopped.
#[cfg(not(way_firstboot_test))]
const HOLD_SECONDS: u64 = 2;
#[cfg(way_firstboot_test)]
const HOLD_SECONDS: u64 = 0;

fn command(name: &str, args: &[&str]) -> io::Result<()> {
    if Command::new(tool(name)).args(args).status()?.success() { Ok(()) }
    else { Err(io::Error::other(format!("{name} failed"))) }
}
fn exists_user(user: &str) -> io::Result<bool> {
    Ok(Command::new(tool("/usr/bin/id")).arg(user).stdout(Stdio::null())
        .stderr(Stdio::null()).status()?.success())
}
fn question(prompt: &str) -> io::Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut answer = String::new();
    if io::stdin().lock().take(LINE_BOUND as u64).read_line(&mut answer)? == 0 || answer.len() >= LINE_BOUND {
        return Err(io::Error::other("input ended or exceeded its bound"));
    }
    Ok(answer.trim_end_matches(['\r', '\n']).to_owned())
}
struct Echo;
impl Drop for Echo {
    fn drop(&mut self) { let _ = command("/usr/bin/stty", &["echo"]); }
}

// The rules, one place for both frontends.
fn valid_password(secret: &str) -> bool {
    secret.len() >= 12 && secret.len() <= 128 &&
        secret.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b':')
}
fn valid_user(user: &str) -> bool {
    !user.is_empty() && user.len() <= 32 &&
        user.starts_with(|c: char| c.is_ascii_lowercase()) &&
        user.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}
// The owner is created only once the answers are complete, so its name is never free for a
// second account, whether or not an interrupted setup created it already.
fn available_user(user: &str) -> io::Result<bool> {
    if !valid_user(user) || user == OWNER { return Ok(false); }
    Ok(!exists_user(user)?)
}
const PASSWORD_RULE: &str = "Use 12–128 printable characters, without spaces or colons, and repeat them exactly.";
const NAME_RULE: &str = "Use an unused name of 1–32 lowercase letters, digits, _ or -, beginning with a letter.";

struct Answers {
    password: String,
    ai: bool,
    agents: bool,
    second: Option<(String, String)>,
}

// ---- The serial console: the questions and words as before, one line at a time. ----
enum Out { Text(String), Echo(bool) }
enum Step { Password, Repeat(String), Ai, Agents, Second, Name, SecondPassword, SecondRepeat(String) }
struct Serial {
    step: Step,
    password: Option<String>,
    ai: Option<bool>,
    agents: Option<bool>,
    name: Option<String>,
}
fn password_prompt(user: &str) -> Vec<Out> {
    vec![Out::Echo(false), Out::Text(format!("Choose a password for {user} (12+ characters): "))]
}
fn yes_no(line: &str) -> Option<bool> {
    match line { "yes" => Some(true), "no" => Some(false), _ => None }
}
const AI_QUESTION: &str = "Enable AI questions when a provider is configured? [yes/no]: ";
const AGENTS_QUESTION: &str = "Enable agent automation? [yes/no]: ";
const SECOND_QUESTION: &str = "Add a second local user now? [yes/no]: ";
const NO_DEFAULT: &str = "Please type yes or no; there is no default.\n";
impl Serial {
    fn start() -> (Serial, Vec<Out>) {
        (Serial { step: Step::Password, password: None, ai: None, agents: None, name: None },
         password_prompt(OWNER))
    }
    // One complete line in; what to show, and the answers once the last one is given.
    fn feed(&mut self, line: &str, available: &mut dyn FnMut(&str) -> io::Result<bool>)
        -> io::Result<(Vec<Out>, Option<Answers>)> {
        let mut out = Vec::new();
        let step = std::mem::replace(&mut self.step, Step::Password);
        let next = match step {
            Step::Password => { out.push(Out::Text("\nRepeat password: ".into())); Step::Repeat(line.to_owned()) }
            Step::Repeat(first) => {
                out.push(Out::Text("\n".into()));
                if valid_password(&first) && first == line {
                    self.password = Some(first);
                    out.push(Out::Echo(true));
                    out.push(Out::Text(AI_QUESTION.into()));
                    Step::Ai
                } else {
                    out.push(Out::Text(format!("{PASSWORD_RULE}\n")));
                    out.extend(password_prompt(OWNER));
                    Step::Password
                }
            }
            Step::Ai | Step::Agents | Step::Second => match (yes_no(line), &step) {
                (None, _) => {
                    let again = match step { Step::Ai => AI_QUESTION, Step::Agents => AGENTS_QUESTION, _ => SECOND_QUESTION };
                    out.push(Out::Text(format!("{NO_DEFAULT}{again}")));
                    step
                }
                (Some(choice), Step::Ai) => { self.ai = Some(choice); out.push(Out::Text(AGENTS_QUESTION.into())); Step::Agents }
                (Some(choice), Step::Agents) => { self.agents = Some(choice); out.push(Out::Text(SECOND_QUESTION.into())); Step::Second }
                (Some(true), _) => { out.push(Out::Text("Second local user name: ".into())); Step::Name }
                (Some(false), _) => return Ok((out, Some(self.answers(None)))),
            },
            Step::Name => {
                if available(line)? {
                    self.name = Some(line.to_owned());
                    out.extend(password_prompt(line));
                    Step::SecondPassword
                } else {
                    out.push(Out::Text(format!("{NAME_RULE}\nSecond local user name: ")));
                    Step::Name
                }
            }
            Step::SecondPassword => { out.push(Out::Text("\nRepeat password: ".into())); Step::SecondRepeat(line.to_owned()) }
            Step::SecondRepeat(first) => {
                out.push(Out::Text("\n".into()));
                let name = self.name.clone().unwrap_or_default();
                if valid_password(&first) && first == line {
                    out.push(Out::Echo(true));
                    return Ok((out, Some(self.answers(Some((name, first))))));
                }
                out.push(Out::Text(format!("{PASSWORD_RULE}\n")));
                out.extend(password_prompt(&name));
                Step::SecondPassword
            }
        };
        self.step = next;
        Ok((out, None))
    }
    fn answers(&mut self, second: Option<(String, String)>) -> Answers {
        Answers { password: self.password.take().unwrap_or_default(), ai: self.ai == Some(true),
                  agents: self.agents == Some(true), second }
    }
}

// ---- The setup screen's request: one line with every answer, judged here and nowhere else. ----
//   SETUP<TAB>password<TAB>repeat<TAB>ai<TAB>agents<TAB>second<TAB>name<TAB>password2<TAB>repeat2
// ai, agents and second are exactly yes or no (no default, no other word); for second=no the
// last three fields are empty. A refusal names one rule: protocol, choices, password, mismatch,
// name, second-password, second-mismatch.
fn parse_screen(line: &str, available: &mut dyn FnMut(&str) -> io::Result<bool>)
    -> io::Result<Result<Answers, &'static str>> {
    let fields: Vec<&str> = line.split('\t').collect();
    if fields.len() != 9 || fields[0] != "SETUP" { return Ok(Err("protocol")); }
    let (Some(ai), Some(agents), Some(second)) = (yes_no(fields[3]), yes_no(fields[4]), yes_no(fields[5]))
        else { return Ok(Err("choices")) };
    if !valid_password(fields[1]) { return Ok(Err("password")); }
    if fields[1] != fields[2] { return Ok(Err("mismatch")); }
    let second = if second {
        if !available(fields[6])? { return Ok(Err("name")); }
        if !valid_password(fields[7]) { return Ok(Err("second-password")); }
        if fields[7] != fields[8] { return Ok(Err("second-mismatch")); }
        Some((fields[6].to_owned(), fields[7].to_owned()))
    } else {
        if !fields[6..].iter().all(|f| f.is_empty()) { return Ok(Err("protocol")); }
        None
    };
    Ok(Ok(Answers { password: fields[1].to_owned(), ai, agents, second }))
}

// ---- Provisioning: the commands of the serial-only wizard, in its order. ----
fn set_password(user: &str, secret: &mut String) -> io::Result<()> {
    let mut child = Command::new(tool("/usr/sbin/chpasswd")).stdin(Stdio::piped()).spawn()?;
    let written = child.stdin.take().ok_or_else(|| io::Error::other("password pipe"))
        .and_then(|mut pipe| pipe.write_all(format!("{user}:{secret}\n").as_bytes()));
    secret.clear();
    let status = child.wait()?;
    written?;
    if !status.success() { return Err(io::Error::other("password was not stored")); }
    Ok(())
}
fn create_user(user: &str, secret: &mut String) -> io::Result<()> {
    if !valid_user(user) { return Err(io::Error::other("invalid account name")); }
    if exists_user(user)? { return Err(io::Error::other("account already exists")); }
    if let Err(error) = command("/usr/sbin/useradd", &["--create-home", "--shell", "/bin/bash", user]) {
        if exists_user(user)? { command("/usr/sbin/userdel", &["--remove", user])?; }
        return Err(error);
    }
    let created = (|| -> io::Result<()> {
        set_password(user, secret)?;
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
fn add_user(user: &str) -> io::Result<()> {
    if !valid_user(user) { return Err(io::Error::other("invalid account name")); }
    if exists_user(user)? { return Err(io::Error::other("account already exists")); }
    command("/usr/bin/stty", &["-echo"])?;
    let echo = Echo;
    let mut secret = loop {
        let first = question(&format!("Choose a password for {user} (12+ characters): "))?;
        println!();
        let again = question("Repeat password: ")?;
        println!();
        if valid_password(&first) && first == again { break first; }
        println!("{PASSWORD_RULE}");
    };
    drop(echo);
    create_user(user, &mut secret)
}
fn provision(answers: &mut Answers) -> io::Result<()> {
    if !exists_user(OWNER)? {
        // --user-group: the setup socket (way-ai-setup.socket) belongs to the owner's own group.
        command("/usr/sbin/useradd", &["--create-home", "--user-group", "--groups", "adm,way-prompt-desktop", "--shell", "/bin/bash", OWNER])?;
    }
    set_password(OWNER, &mut answers.password)?;
    if let Some((name, secret)) = answers.second.as_mut() { create_user(name, secret)?; }
    File::open(at("/etc/way-prompt"))?.sync_all()?;
    let word = |yes| if yes { "enabled" } else { "disabled" };
    let record = format!("recorded=1\nai={}\nagents={}\n", word(answers.ai), word(answers.agents));
    let (new, done) = (at("/etc/way/setup.new"), at("/etc/way/setup"));
    match fs::remove_file(&new) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o644).open(&new)?;
    file.write_all(record.as_bytes())?;
    file.sync_all()?;
    fs::rename(&new, &done)?;
    File::open(at("/etc/way"))?.sync_all()?;
    Ok(())
}

// ---- The session: the serial console and the setup screen in one poll loop. ----
#[repr(C)]
struct PollFd { fd: i32, events: i16, revents: i16 }
#[repr(C)]
struct Ucred { pid: i32, uid: u32, gid: u32 }
unsafe extern "C" {
    fn poll(fds: *mut PollFd, count: u64, timeout: i32) -> i32;
    fn getsockopt(fd: i32, level: i32, name: i32, value: *mut Ucred, length: *mut u32) -> i32;
}
const POLLIN: i16 = 0x1;
const SOL_SOCKET: i32 = 1;
const SO_PEERCRED: i32 = 17;

fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut cred = Ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
    let mut length = std::mem::size_of::<Ucred>() as u32;
    if unsafe { getsockopt(stream.as_raw_fd(), SOL_SOCKET, SO_PEERCRED, &mut cred, &mut length) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cred.uid)
}
// An account's uid and gid from /etc/passwd itself: exactly one entry, or an error.
fn account(name: &str) -> io::Result<(u32, u32)> {
    let passwd = fs::read_to_string(at("/etc/passwd"))?;
    let mut found = passwd.lines().filter(|l| l.split(':').next() == Some(name)).map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.get(2).and_then(|v| v.parse().ok()), f.get(3).and_then(|v| v.parse().ok()))
    });
    match (found.next(), found.next()) {
        (Some((Some(uid), Some(gid))), None) => Ok((uid, gid)),
        _ => Err(io::Error::other(format!("no single account {name}"))),
    }
}
#[cfg(not(way_firstboot_test))]
fn screen_peer() -> io::Result<u32> { Ok(account(SCREEN_ACCOUNT)?.0) }
#[cfg(way_firstboot_test)]
fn screen_peer() -> io::Result<u32> {
    std::env::var("WAY_FIRSTBOOT_TEST_PEER_UID").map_err(io::Error::other)?.parse().map_err(io::Error::other)
}

// /run/way-firstboot: root, the kiosk account's group, 0710; the socket 0660 in it. Only the kiosk
// account traverses it, and each connection's peer uid is checked again on accept.
fn listen() -> io::Result<UnixListener> {
    let dir = at("/run/way-firstboot");
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_dir() => (),
        Ok(_) => return Err(io::Error::other("/run/way-firstboot is not a directory")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => fs::create_dir(&dir)?,
        Err(e) => return Err(e),
    }
    let gid = account(SCREEN_ACCOUNT)?.1;
    #[cfg(not(way_firstboot_test))]
    std::os::unix::fs::chown(&dir, Some(0), Some(gid))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o710))?;
    let socket = dir.join("screen.sock");
    match fs::remove_file(&socket) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(&socket)?;
    #[cfg(not(way_firstboot_test))]
    std::os::unix::fs::chown(&socket, Some(0), Some(gid))?;
    #[cfg(way_firstboot_test)]
    let _ = gid;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o660))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}
fn unlisten() {
    let _ = fs::remove_file(at("/run/way-firstboot/screen.sock"));
    let _ = fs::remove_dir(at("/run/way-firstboot"));
}

struct Screen { stream: UnixStream, buffer: Vec<u8> }
impl Screen {
    fn reply(&mut self, line: &str) -> bool { self.stream.write_all(line.as_bytes()).is_ok() }
}
enum Source { Serial, Screen }

struct Session {
    serial: Serial,
    tty: Option<ManuallyDrop<File>>,
    tty_buffer: Vec<u8>,
    echo_off: bool,
    listener: Option<UnixListener>,
    screen: Option<Screen>,
    peer: u32,
}
impl Session {
    fn show(&mut self, out: Vec<Out>) -> io::Result<()> {
        for item in out {
            match item {
                Out::Text(text) => print!("{text}"),
                Out::Echo(on) if on == self.echo_off => {
                    command("/usr/bin/stty", &[if on { "echo" } else { "-echo" }])?;
                    self.echo_off = !on;
                }
                Out::Echo(_) => (),
            }
        }
        io::stdout().flush()
    }
    fn restore_echo(&mut self) {
        if self.echo_off { let _ = command("/usr/bin/stty", &["echo"]); self.echo_off = false; }
    }
    // Serial input: Some(answers) once complete. The line bound stays fatal, as it always was;
    // the console's end is fatal only when there is no screen to answer on.
    fn serial_input(&mut self) -> io::Result<Option<Answers>> {
        let mut chunk = [0u8; LINE_BOUND];
        let Some(tty) = self.tty.as_mut() else { return Ok(None) };
        let count = match tty.read(&mut chunk) {
            Ok(count) => count,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return Ok(None),
            Err(e) => return Err(e),
        };
        if count == 0 {
            self.tty = None;
            if self.listener.is_none() { return Err(io::Error::other("input ended or exceeded its bound")); }
            return Ok(None);
        }
        self.tty_buffer.extend_from_slice(&chunk[..count]);
        while let Some(end) = self.tty_buffer.iter().position(|&b| b == b'\n') {
            let raw: Vec<u8> = self.tty_buffer.drain(..=end).collect();
            if raw.len() >= LINE_BOUND { return Err(io::Error::other("input ended or exceeded its bound")); }
            let line = String::from_utf8_lossy(&raw).trim_end_matches(['\r', '\n']).to_owned();
            let (out, done) = self.serial.feed(&line, &mut available_user)?;
            self.show(out)?;
            if done.is_some() { return Ok(done); }
        }
        if self.tty_buffer.len() >= LINE_BOUND { return Err(io::Error::other("input ended or exceeded its bound")); }
        Ok(None)
    }
    // One screen connection at a time, from the kiosk account only.
    fn accept(&mut self) {
        let Some(listener) = self.listener.as_ref() else { return };
        let Ok((stream, _)) = listener.accept() else { return };
        match peer_uid(&stream) {
            Ok(uid) if uid == self.peer && self.screen.is_none() => (),
            Ok(uid) => { eprintln!("way-firstboot: refused a screen connection (uid {uid})"); return; }
            Err(error) => { eprintln!("way-firstboot: refused a screen connection: {error}"); return; }
        }
        let mut screen = Screen { stream, buffer: Vec::new() };
        if screen.stream.set_nonblocking(true).is_ok() && screen.reply(READY) {
            self.screen = Some(screen);
        }
    }
    // Screen input: a refusal is answered and the screen may ask again; a broken or oversized
    // request ends the connection (the screen may connect again).
    fn screen_input(&mut self) -> io::Result<Option<Answers>> {
        let Some(screen) = self.screen.as_mut() else { return Ok(None) };
        let mut chunk = [0u8; REQUEST_BOUND];
        let count = match screen.stream.read(&mut chunk) {
            Ok(count) => count,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => return Ok(None),
            Err(_) => 0,
        };
        if count == 0 { self.screen = None; return Ok(None); }
        screen.buffer.extend_from_slice(&chunk[..count]);
        let Some(end) = screen.buffer.iter().position(|&b| b == b'\n') else {
            if screen.buffer.len() >= REQUEST_BOUND {
                screen.reply("REFUSED protocol\n");
                self.screen = None;
            }
            return Ok(None);
        };
        let raw: Vec<u8> = screen.buffer.drain(..=end).collect();
        let parsed = match std::str::from_utf8(&raw[..raw.len() - 1]) {
            Ok(line) if raw.len() <= REQUEST_BOUND => parse_screen(line, &mut available_user)?,
            _ => Err("protocol"),
        };
        match parsed {
            Ok(answers) => Ok(Some(answers)),
            Err(code) => {
                if !screen.reply(&format!("REFUSED {code}\n")) { self.screen = None; }
                Ok(None)
            }
        }
    }
    fn wait(&mut self) -> io::Result<(Answers, Source)> {
        loop {
            let mut fds = Vec::with_capacity(3);
            if let Some(tty) = self.tty.as_ref() { fds.push(PollFd { fd: tty.as_raw_fd(), events: POLLIN, revents: 0 }); }
            if let Some(l) = self.listener.as_ref() { fds.push(PollFd { fd: l.as_raw_fd(), events: POLLIN, revents: 0 }); }
            if let Some(s) = self.screen.as_ref() { fds.push(PollFd { fd: s.stream.as_raw_fd(), events: POLLIN, revents: 0 }); }
            if fds.is_empty() { return Err(io::Error::other("input ended or exceeded its bound")); }
            if unsafe { poll(fds.as_mut_ptr(), fds.len() as u64, -1) } < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted { continue; }
                return Err(error);
            }
            let ready = |fd: i32| fds.iter().any(|p| p.fd == fd && p.revents != 0);
            if self.tty.as_ref().is_some_and(|t| ready(t.as_raw_fd())) {
                if let Some(answers) = self.serial_input()? { return Ok((answers, Source::Serial)); }
            }
            if self.screen.as_ref().is_some_and(|s| ready(s.stream.as_raw_fd())) {
                if let Some(answers) = self.screen_input()? { return Ok((answers, Source::Screen)); }
            }
            if self.listener.as_ref().is_some_and(|l| ready(l.as_raw_fd())) { self.accept(); }
        }
    }
}

fn setup() -> io::Result<()> {
    println!("=== Way test image first-boot setup ===");
    println!("Create the local login {OWNER}. No password is supplied with this image.");
    println!("AI is not configured. Questions are unavailable until you set up a provider with way-ai-setup set.");
    // A boot splash holds the display; the screen's kiosk cannot take it while it runs.
    if fs::exists(tool("/usr/bin/plymouth"))? { let _ = command("/usr/bin/plymouth", &["quit"]); }
    let listener = match listen() {
        Ok(listener) if command("/usr/bin/systemctl", &["start", "--no-block", SCREEN_UNIT]).is_ok() => Some(listener),
        Ok(_) => None,
        Err(error) => { eprintln!("way-firstboot: no setup screen: {error}"); None }
    };
    let screened = listener.is_some();
    if screened {
        println!("The same questions are on the VM's screen. Answer them there or here; the first complete answers are kept.");
    } else {
        unlisten();
        println!("The setup screen is unavailable. Answer here.");
    }
    let peer = if screened { screen_peer()? } else { u32::MAX };
    let (serial, first) = Serial::start();
    // The service's standard input is the serial console; read unbuffered, never closed here.
    let tty = ManuallyDrop::new(unsafe { File::from_raw_fd(0) });
    let mut session = Session { serial, tty: Some(tty), tty_buffer: Vec::new(), echo_off: false,
                                listener, screen: None, peer };
    let result = (|| -> io::Result<()> {
        session.show(first)?;
        let (mut answers, source) = session.wait()?;
        session.restore_echo();
        session.listener = None;
        if matches!(source, Source::Screen) { println!("\nThe answers were given on the setup screen."); }
        let provisioned = provision(&mut answers);
        if let Some(screen) = session.screen.as_mut() {
            screen.reply(match (&provisioned, source) {
                (Ok(()), Source::Screen) => "DONE\n",
                (Ok(()), Source::Serial) => "ELSEWHERE\n",
                (Err(_), _) => "FAILED\n",
            });
        }
        provisioned
    })();
    session.restore_echo();
    unlisten();
    // After a failure a connected screen keeps showing it (nothing starts after a failed setup);
    // otherwise the screen is stopped, after it has shown its last answer.
    if screened && (result.is_ok() || session.screen.is_none()) {
        if session.screen.is_some() { std::thread::sleep(std::time::Duration::from_secs(HOLD_SECONDS)); }
        if command("/usr/bin/systemctl", &["stop", SCREEN_UNIT]).is_err() {
            eprintln!("way-firstboot: the setup screen did not stop");
        }
    }
    result?;
    println!("Way setup complete. Your choices are stored. Log in as {OWNER}.");
    Ok(())
}

fn run() -> io::Result<()> {
    if !fs::exists(at("/etc/way/image-version"))? ||
        Command::new(tool("/usr/bin/id")).arg("-u").output()?.stdout != b"0\n" {
        return Err(io::Error::other("first boot runs only in the installed guest as root"));
    }
    if let Ok(record) = fs::read_to_string(at("/etc/way/setup")) {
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
    if std::env::args().len() != 1 { return Err(io::Error::other("setup is incomplete")); }
    setup()
}
fn main() {
    if let Err(error) = run() {
        eprintln!("Way setup incomplete: {error}");
        std::process::exit(1);
    }
}
