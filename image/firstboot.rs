// SPDX-License-Identifier: GPL-3.0-or-later
// Consent questions and record format from WayOS
// userland/coreutils/firstboot.c:400-466 at a581659e. Linux provisioning, the setup screen's
// protocol and the session that serves the screen and the serial console at once are new.
//
// One root process owns every answer and the durable record. The serial console and the setup
// screen (way-firstboot-screen.service, a kiosk of the way-prompt account) are two frontends of
// the same questions; the first complete, valid set of answers is provisioned and the other
// frontend is told it is done. Nothing has a default; the record exists only after success.
// The screen's channel is its standard output, which the service manager connects, as root, to
// a socket only root can reach; no process of the kiosk account can open a channel of its own.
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
// Provisioning is journaled in this marker, in two phases: every account is first "planned" (its
// name and the uid it gets, both checked free), then, after its useradd succeeded, "created",
// with evidence that can be checked again (its uid, its home folder's device, inode and birth
// time, and its shadow entry's last-change day, noted again after each step that changes it).
// The record is
// committed last; then the marker is removed. A start without a record validates the whole
// marker before it deletes anything, deletes only "created" accounts that still match their
// evidence, and on any doubt refuses startup and deletes nothing.
const PENDING: &str = "/etc/way/setup.pending";
const MARKER_HEAD: &str = "way-setup-pending 2";
const DESKTOP_GROUP: &str = "way-prompt-desktop";
const LINE_BOUND: usize = 1024;
const REQUEST_BOUND: usize = 4096;
// Requests one channel may make: a refused one can be corrected and sent again, this many times.
const MAX_REQUESTS: u32 = 10;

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
// How long a query of the service manager may take before it counts as unanswered.
#[cfg(not(way_firstboot_test))]
const QUERY_SECONDS: u64 = 10;
#[cfg(way_firstboot_test)]
const QUERY_SECONDS: u64 = 2;
// The test build can be killed at each step of provisioning (WAY_FIRSTBOOT_TEST_KILL=<step>), to
// show that every interruption is rolled back; the product build has no such point.
#[cfg(not(way_firstboot_test))]
fn checkpoint(_step: &str) {}
#[cfg(way_firstboot_test)]
fn checkpoint(step: &str) {
    unsafe extern "C" { fn kill(pid: i32, signal: i32) -> i32; }
    if std::env::var("WAY_FIRSTBOOT_TEST_KILL").as_deref() == Ok(step) {
        let _ = io::stdout().flush();
        unsafe { kill(std::process::id() as i32, 9); }
    }
}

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
// An added account's settings after its useradd (--add-user): a password, expired, and the
// desktop group. Setup does the same steps itself, noting the evidence after each.
fn second_settings(user: &str, secret: &mut String) -> io::Result<()> {
    set_password(user, secret)?;
    command("/usr/bin/chage", &["-d", "0", user])?;
    command("/usr/sbin/usermod", &["-a", "-G", DESKTOP_GROUP, user])?;
    println!("Local user {user} must change the password at first login, then set a private phrase with Ctrl+Alt+F10.");
    Ok(())
}
// The later administrator's path (--add-user, after setup). A failed useradd deletes nothing: an
// account of that name that exists then is not shown to be this run's. Only after useradd
// succeeded, for this account's uid, does a later failure remove what this run made.
fn create_user(user: &str, secret: &mut String) -> io::Result<()> {
    if !valid_user(user) { return Err(io::Error::other("invalid account name")); }
    if exists_user(user)? { return Err(io::Error::other("account already exists")); }
    command("/usr/sbin/useradd", &["--create-home", "--shell", "/bin/bash", user])?;
    let made = account_uid(user)?.ok_or_else(|| io::Error::other("the account useradd made is not there"))?;
    if let Err(error) = second_settings(user, secret) {
        if account_uid(user)? == Some(made) { command("/usr/sbin/userdel", &["--remove", user])?; }
        return Err(error);
    }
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
// A file of /etc/way written whole and fsynced under its final name's .new, then renamed (when
// commit) with the folder fsynced.
fn stage(path: &str, data: &str, mode: u32) -> io::Result<PathBuf> {
    let new = at(&format!("{path}.new"));
    match fs::remove_file(&new) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let mut file = OpenOptions::new().write(true).create_new(true).mode(mode).open(&new)?;
    file.write_all(data.as_bytes())?;
    file.sync_all()?;
    Ok(new)
}
fn commit(new: &PathBuf, path: &str) -> io::Result<()> {
    fs::rename(new, at(path))?;
    File::open(at("/etc/way"))?.sync_all()
}
fn remove_synced(path: &str) -> io::Result<()> {
    match fs::remove_file(at(path)) {
        Ok(()) => File::open(at("/etc/way"))?.sync_all(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}
// The members of a group, from /etc/group itself: its one entry, or an error.
fn group_members(name: &str) -> io::Result<Vec<String>> {
    let groups = fs::read_to_string(at("/etc/group"))?;
    let entries: Vec<&str> = groups.lines().filter(|l| l.split(':').next() == Some(name)).collect();
    let [entry] = entries[..] else { return Err(io::Error::other(format!("no single group {name}"))) };
    let members = entry.splitn(4, ':').nth(3).ok_or_else(|| io::Error::other(format!("a malformed group {name}")))?;
    Ok(members.split(',').filter(|m| !m.is_empty()).map(str::to_owned).collect())
}
// A program's exit and standard output, within QUERY_SECONDS; no answer in time is an error.
fn bounded(name: &str, args: &[&str]) -> io::Result<(bool, String)> {
    let mut child = Command::new(tool(name)).args(args).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(QUERY_SECONDS);
    loop {
        if let Some(status) = child.try_wait()? {
            let mut out = String::new();
            child.stdout.take().ok_or_else(|| io::Error::other("no output pipe"))?.read_to_string(&mut out)?;
            return Ok((status.success(), out));
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other(format!("{name} gave no answer in {QUERY_SECONDS} s")));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}
// An account's uid, or None when there is no such account.
fn account_uid(user: &str) -> io::Result<Option<u32>> {
    let out = Command::new(tool("/usr/bin/id")).args(["-u", user]).stderr(Stdio::null()).output()?;
    if !out.status.success() { return Ok(None); }
    String::from_utf8_lossy(&out.stdout).trim().parse().map(Some)
        .map_err(|_| io::Error::other(format!("an unreadable uid for {user}")))
}
// The lowest free uids of the local range, free as gids too (so --user-group gives the same).
fn free_uids(count: usize) -> io::Result<Vec<u32>> {
    let mut used = Vec::new();
    for file in ["/etc/passwd", "/etc/group"] {
        for line in fs::read_to_string(at(file))?.lines() {
            if let Some(id) = line.split(':').nth(2).and_then(|v| v.parse::<u32>().ok()) { used.push(id); }
        }
    }
    let free: Vec<u32> = (1000..60000).filter(|id| !used.contains(id)).take(count).collect();
    if free.len() != count { return Err(io::Error::other("no free uid for the accounts")); }
    Ok(free)
}
fn refused(why: String) -> io::Error {
    io::Error::other(format!("{why}; refusing startup and keeping every account (docs/preview-recovery.md, \"First boot refused\")"))
}
// Is a uid any account's (getent: local files and whatever else the system resolves).
fn uid_in_use(uid: u32) -> io::Result<bool> {
    Ok(Command::new(tool("/usr/bin/getent")).args(["passwd", &uid.to_string()]).stdout(Stdio::null())
        .stderr(Stdio::null()).status()?.success())
}
// statx(2), for the birth time std does not promise: the struct of the kernel's UAPI.
#[repr(C)]
struct StatxTime { sec: i64, nsec: u32, reserved: i32 }
#[repr(C)]
struct Statx {
    mask: u32, blksize: u32, attributes: u64, nlink: u32, uid: u32, gid: u32, mode: u16, spare0: u16,
    ino: u64, size: u64, blocks: u64, attributes_mask: u64, atime: StatxTime, btime: StatxTime,
    ctime: StatxTime, mtime: StatxTime, rdev_major: u32, rdev_minor: u32, dev_major: u32, dev_minor: u32,
    spare: [u64; 14],
}
unsafe extern "C" {
    fn statx(dirfd: i32, path: *const std::ffi::c_char, flags: i32, mask: u32, buf: *mut Statx) -> i32;
}
const AT_FDCWD: i32 = -100;
const AT_SYMLINK_NOFOLLOW: i32 = 0x100;
const STATX_BASIC: u32 = 0x7ff;
const STATX_BTIME: u32 = 0x800;
// What shows an account is the one this attempt made: its home folder's device, inode and birth
// time (a folder made later in its place has another birth time, even when its inode number is
// used again) and its shadow entry's last-change day.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Evidence { major: u32, minor: u32, ino: u64, birth: (i64, u32), day: i64 }
#[cfg(not(way_firstboot_test))]
fn birth_hidden() -> bool { false }
#[cfg(way_firstboot_test)]
fn birth_hidden() -> bool { std::env::var_os("WAY_FIRSTBOOT_TEST_NO_BTIME").is_some() }
// The account's home folder (as its passwd entry names it) by statx, and its shadow day. None when
// any part is missing: no account or home folder, a home that is not a folder, no birth time.
fn evidence(user: &str) -> io::Result<Option<Evidence>> {
    let out = Command::new(tool("/usr/bin/getent")).args(["passwd", user]).stderr(Stdio::null()).output()?;
    if !out.status.success() { return Ok(None); }
    let entry = String::from_utf8_lossy(&out.stdout).trim_end().to_owned();
    let Some(home) = entry.split(':').nth(5).filter(|h| h.starts_with('/')) else { return Ok(None) };
    let path = std::ffi::CString::new(at(home).into_os_string().into_encoded_bytes()).map_err(io::Error::other)?;
    let mut buf: Statx = unsafe { std::mem::zeroed() };
    if unsafe { statx(AT_FDCWD, path.as_ptr(), AT_SYMLINK_NOFOLLOW, STATX_BASIC | STATX_BTIME, &mut buf) } != 0 {
        let error = io::Error::last_os_error();
        return if error.kind() == io::ErrorKind::NotFound { Ok(None) } else { Err(error) };
    }
    if buf.mode & 0o170000 != 0o040000 || buf.mask & STATX_BTIME == 0 || birth_hidden() { return Ok(None); }
    let Some(day) = shadow_day(user)? else { return Ok(None) };
    Ok(Some(Evidence { major: buf.dev_major, minor: buf.dev_minor, ino: buf.ino,
                       birth: (buf.btime.sec, buf.btime.nsec), day }))
}
// The last-change day of an account's shadow entry (its third field), read from /etc/shadow.
fn shadow_day(user: &str) -> io::Result<Option<i64>> {
    let shadow = fs::read_to_string(at("/etc/shadow"))?;
    let entries: Vec<&str> = shadow.lines().filter(|l| l.split(':').next() == Some(user)).collect();
    let [entry] = entries[..] else { return Ok(None) };
    Ok(entry.split(':').nth(2).and_then(|d| d.parse().ok()))
}
// The marker: its head, then "planned <name> <uid>" for each account (at least one, names and
// uids distinct), then in order "created <name> <uid> <major>:<minor> <inode> <birth s>.<ns> <day>"
// for planned accounts whose useradd succeeded (the evidence as last noted), and "removed
// <name>" for created accounts recovery has removed.
#[derive(Default)]
struct Marker { planned: Vec<(String, u32)>, created: Vec<(String, u32, Evidence)>, removed: Vec<String> }
impl Marker {
    fn text(&self) -> String {
        let mut text = format!("{MARKER_HEAD}\n");
        for (name, uid) in &self.planned { text.push_str(&format!("planned {name} {uid}\n")); }
        for (name, uid, e) in &self.created {
            text.push_str(&format!("created {name} {uid} {}:{} {} {}.{:09} {}\n", e.major, e.minor, e.ino, e.birth.0, e.birth.1, e.day));
        }
        for name in &self.removed { text.push_str(&format!("removed {name}\n")); }
        text
    }
    fn write(&self) -> io::Result<()> {
        let staged = stage(PENDING, &self.text(), 0o600)?;
        commit(&staged, PENDING)
    }
    fn parse(text: &str) -> Option<Marker> {
        let mut marker = Marker::default();
        let mut lines = text.strip_suffix('\n')?.split('\n');
        if lines.next()? != MARKER_HEAD { return None; }
        for line in lines {
            let fields: Vec<&str> = line.split(' ').collect();
            let uid = |field: &str| field.parse::<u32>().ok().filter(|u| (1000..60000).contains(u));
            match fields[..] {
                ["planned", name, id] if marker.created.is_empty() && marker.removed.is_empty() && valid_user(name) => {
                    let id = uid(id)?;
                    if marker.planned.iter().any(|(n, u)| n == name || *u == id) { return None; }
                    marker.planned.push((name.to_owned(), id));
                }
                ["created", name, id, device, ino, birth, day] if marker.removed.is_empty() => {
                    let id = uid(id)?;
                    let (major, minor) = device.split_once(':')?;
                    let (sec, nsec) = birth.split_once('.')?;
                    if nsec.len() != 9 { return None; }
                    let evidence = Evidence { major: digits(major)?.parse().ok()?, minor: digits(minor)?.parse().ok()?,
                                              ino: digits(ino)?.parse().ok()?,
                                              birth: (digits(sec)?.parse().ok()?, digits(nsec)?.parse().ok()?),
                                              day: digits(day)?.parse().ok()? };
                    if !marker.planned.contains(&(name.to_owned(), id)) || marker.created.iter().any(|c| c.0 == name) { return None; }
                    marker.created.push((name.to_owned(), id, evidence));
                }
                ["removed", name] => {
                    if !marker.created.iter().any(|c| c.0 == name) || marker.removed.iter().any(|r| r == name) { return None; }
                    marker.removed.push(name.to_owned());
                }
                _ => return None,
            }
        }
        if marker.planned.is_empty() { return None; }
        Some(marker)
    }
}
// A field of plain decimal digits (no sign, no space), or None.
fn digits(text: &str) -> Option<&str> {
    Some(text).filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
}
fn read_marker() -> io::Result<Option<Marker>> {
    let bytes = match fs::read(at(PENDING)) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(refused(format!("the setup marker cannot be read ({e})"))),
    };
    String::from_utf8(bytes).ok().and_then(|text| Marker::parse(&text)).map(Some)
        .ok_or_else(|| refused("an unreadable setup marker".into()))
}
// Before any question, without a record. Phase one validates the whole marker against the
// accounts as they are: a created account still there with its uid and home folder is the
// attempt's own and will be removed; a planned account never created must have neither its name
// nor its uid taken; a removed one must be gone. Anything else is doubt: startup is refused and
// nothing is deleted. Phase two removes the created accounts, noting each removal in the marker,
// then removes the marker. Last, no account of a setup may remain without a record.
fn recover() -> io::Result<()> {
    if let Some(mut marker) = read_marker()? {
        let mut doomed = Vec::new();
        for (name, uid) in &marker.planned {
            let created = marker.created.iter().find(|c| c.0 == *name).map(|c| c.2);
            let removed = marker.removed.contains(name);
            let now = account_uid(name)?;
            match (created, removed, now) {
                (Some(_), true, None) if !uid_in_use(*uid)? => (),
                (Some(noted), false, Some(found)) if found == *uid && evidence(name)? == Some(noted) => doomed.push(name.clone()),
                (None, false, None) if !uid_in_use(*uid)? => (),
                _ => return Err(refused(format!(
                    "the setup marker does not show that the account {name} (uid {uid}) is the interrupted setup's own"))),
            }
        }
        for name in doomed {
            if command("/usr/sbin/userdel", &["--remove", &name]).is_err() || exists_user(&name)? {
                return Err(refused(format!("the account {name} could not be removed")));
            }
            println!("Removed the account {name}, made by an interrupted setup.");
            marker.removed.push(name);
            marker.write()?;
        }
        remove_synced(PENDING)?;
    }
    let mut kept: Vec<String> = Vec::new();
    for name in std::iter::once(OWNER.to_owned()).chain(group_members(DESKTOP_GROUP)?) {
        if !kept.contains(&name) && exists_user(&name)? { kept.push(name); }
    }
    if !kept.is_empty() {
        return Err(refused(format!("accounts of a setup exist without a setup record ({})", kept.join(", "))));
    }
    remove_synced("/etc/way/setup.new")
}
// One account of setup: useradd with its planned uid, then, only once it succeeded and the
// account is there with that uid, "created" with its evidence in the marker. A failed useradd
// deletes nothing (recovery then finds the account planned only, and refuses if it exists).
// After a step that changes an account (its password, its expiry), its evidence is noted again.
fn note_again(marker: &mut Marker, user: &str) -> io::Result<()> {
    let noted = evidence(user)?.ok_or_else(|| io::Error::other(format!("the account {user} lost its evidence")))?;
    let entry = marker.created.iter_mut().find(|c| c.0 == user).ok_or_else(|| io::Error::other("an account not noted"))?;
    entry.2 = noted;
    marker.write()
}
fn make_account(marker: &mut Marker, user: &str, uid: u32, args: &[&str], step: &str) -> io::Result<()> {
    command("/usr/sbin/useradd", args)?;
    checkpoint(&format!("{step}-useradd"));
    if account_uid(user)? != Some(uid) { return Err(io::Error::other(format!("the account {user} is not the one useradd was asked to make"))); }
    let noted = evidence(user)?.ok_or_else(|| io::Error::other(format!(
        "the account {user} has no home folder with a birth time, or no shadow entry: it cannot be shown to be this setup's")))?;
    marker.created.push((user.to_owned(), uid, noted));
    marker.write()?;
    checkpoint(&format!("{step}-account"));
    Ok(())
}
// The screen's end: stopped, and its state then read as exactly inactive or failed. A stop that
// fails, a query that fails, times out or says anything else is not a confirmed stop.
fn stop_screen() -> io::Result<()> {
    match bounded("/usr/bin/systemctl", &["stop", SCREEN_UNIT]) {
        Ok((true, _)) => (),
        Ok((false, _)) => return Err(io::Error::other("the setup screen did not stop")),
        Err(error) => return Err(io::Error::other(format!("the setup screen's stop is not confirmed: {error}"))),
    }
    match bounded("/usr/bin/systemctl", &["show", "-p", "ActiveState", "--value", SCREEN_UNIT]) {
        Ok((true, state)) if state == "inactive\n" || state == "failed\n" => Ok(()),
        Ok((_, state)) => Err(io::Error::other(format!("the setup screen's stop is not confirmed (state {:?})", state.trim_end()))),
        Err(error) => Err(io::Error::other(format!("the setup screen's stop is not confirmed: {error}"))),
    }
}
// The plan checked and written first (no planned name or uid may exist; else nothing is made),
// then each account made and noted, with the commands and order of the serial-only wizard, the
// record staged; `finish` (the frontends told, the screen stopped and seen stopped) before the
// record is committed; the marker last.
fn provision(answers: &mut Answers, finish: &mut dyn FnMut() -> io::Result<()>) -> io::Result<()> {
    let uids = free_uids(1 + answers.second.is_some() as usize)?;
    let mut marker = Marker { planned: vec![(OWNER.to_owned(), uids[0])], ..Marker::default() };
    if let Some((name, _)) = answers.second.as_ref() { marker.planned.push((name.clone(), uids[1])); }
    for (name, uid) in &marker.planned {
        if exists_user(name)? || uid_in_use(*uid)? {
            return Err(io::Error::other(format!("the account {name} or the uid {uid} exists before setup; nothing was made")));
        }
    }
    marker.write()?;
    checkpoint("marker");
    // --user-group: the setup socket (way-ai-setup.socket) belongs to the owner's own group.
    let owner_uid = uids[0].to_string();
    make_account(&mut marker, OWNER, uids[0], &["--create-home", "--user-group", "--groups", "adm,way-prompt-desktop",
                                                 "--shell", "/bin/bash", "--uid", &owner_uid, OWNER], "owner")?;
    set_password(OWNER, &mut answers.password)?;
    note_again(&mut marker, OWNER)?;
    checkpoint("owner-password");
    if let Some((name, secret)) = answers.second.as_mut() {
        let uid = uids[1].to_string();
        make_account(&mut marker, name, uids[1], &["--create-home", "--shell", "/bin/bash", "--uid", &uid, name], "second")?;
        set_password(name, secret)?;
        note_again(&mut marker, name)?;
        checkpoint("second-password");
        command("/usr/bin/chage", &["-d", "0", name])?;
        note_again(&mut marker, name)?;
        checkpoint("second-expiry");
        command("/usr/sbin/usermod", &["-a", "-G", DESKTOP_GROUP, name])?;
        checkpoint("second-group");
        println!("Local user {name} must change the password at first login, then set a private phrase with Ctrl+Alt+F10.");
    }
    File::open(at("/etc/way-prompt"))?.sync_all()?;
    let word = |yes| if yes { "enabled" } else { "disabled" };
    let record = format!("recorded=1\nai={}\nagents={}\n", word(answers.ai), word(answers.agents));
    let staged = stage("/etc/way/setup", &record, 0o644)?;
    checkpoint("record-staged");
    finish()?;
    checkpoint("screen-stopped");
    commit(&staged, "/etc/way/setup")?;
    checkpoint("record");
    remove_synced(PENDING)
}

// ---- The session: the serial console and the setup screen in one poll loop. ----
#[repr(C)]
struct PollFd { fd: i32, events: i16, revents: i16 }
#[repr(C)]
struct Ucred { pid: i32, uid: u32, gid: u32 }
unsafe extern "C" {
    fn poll(fds: *mut PollFd, count: u64, timeout: i32) -> i32;
    fn getsockopt(fd: i32, level: i32, name: i32, value: *mut std::ffi::c_void, length: *mut u32) -> i32;
}
const POLLIN: i16 = 0x1;
const SOL_SOCKET: i32 = 1;
const SO_PEERCRED: i32 = 17;
const SO_PEERPIDFD: i32 = 77;

fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut cred = Ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
    let mut length = std::mem::size_of::<Ucred>() as u32;
    if unsafe { getsockopt(stream.as_raw_fd(), SOL_SOCKET, SO_PEERCRED, (&raw mut cred).cast(), &mut length) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cred.uid)
}
// The connecting process itself, as the kernel pinned it at connect: a pidfd (SO_PEERPIDFD).
fn peer_pidfd(stream: &UnixStream) -> io::Result<std::os::fd::OwnedFd> {
    let mut fd: i32 = -1;
    let mut length = std::mem::size_of::<i32>() as u32;
    if unsafe { getsockopt(stream.as_raw_fd(), SOL_SOCKET, SO_PEERPIDFD, (&raw mut fd).cast(), &mut length) } != 0 || fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}
// The process a pidfd names, now: its pid, or None once it has ended (this process's own
// /proc/self/fdinfo, never a fixture).
fn pidfd_pid(fd: &std::os::fd::OwnedFd) -> io::Result<Option<u32>> {
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()))?;
    let pid = info.lines().find_map(|l| l.strip_prefix("Pid:")).map(str::trim)
        .ok_or_else(|| io::Error::other("a pidfd without a pid"))?;
    Ok(pid.parse::<u32>().ok().filter(|&p| p > 0))
}
// The setup screen's main process, as the service manager has it (0: none yet).
fn screen_main_pid() -> io::Result<u32> {
    match bounded("/usr/bin/systemctl", &["show", "-p", "MainPID", "--value", SCREEN_UNIT])? {
        (true, out) => out.trim().parse().map_err(|_| io::Error::other("an unreadable main process of the setup screen")),
        (false, _) => Err(io::Error::other("no main process of the setup screen")),
    }
}
// Who connects the screen's channel: the service manager, as root (StandardOutput=file: on the
// socket, made before the unit's processes take the kiosk account).
#[cfg(not(way_firstboot_test))]
fn screen_connector() -> io::Result<u32> { Ok(0) }
#[cfg(way_firstboot_test)]
fn screen_connector() -> io::Result<u32> {
    std::env::var("WAY_FIRSTBOOT_TEST_PEER_UID").map_err(io::Error::other)?.parse().map_err(io::Error::other)
}

// /run/way-firstboot: root, 0700; the socket 0600 in it. Only root can connect: the service
// manager does so for each process of the screen's unit (its start steps and the screen itself),
// connecting that process's standard output. The socket is removed once the screen is connected.
fn listen() -> io::Result<UnixListener> {
    let dir = at("/run/way-firstboot");
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_dir() => (),
        Ok(_) => return Err(io::Error::other("/run/way-firstboot is not a directory")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => fs::create_dir(&dir)?,
        Err(e) => return Err(e),
    }
    #[cfg(not(way_firstboot_test))]
    std::os::unix::fs::chown(&dir, Some(0), Some(0))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    let socket = dir.join("screen.sock");
    match fs::remove_file(&socket) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}
fn unlisten() {
    let _ = fs::remove_file(at("/run/way-firstboot/screen.sock"));
    let _ = fs::remove_dir(at("/run/way-firstboot"));
}
// The screen's replies (never secret: READY, REFUSED <rule>, DONE, ELSEWHERE, FAILED) go the
// other way, through /run/way-firstboot-reply/reply, "<number> <reply>": root's folder, group of
// the kiosk account, 0750, the file 0640, replaced whole for each reply. The kiosk account reads
// it and can change nothing there; root never writes into the socket the screen writes to.
const REPLIES: &str = "/run/way-firstboot-reply";
fn open_replies() -> io::Result<()> {
    let dir = at(REPLIES);
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_dir() => (),
        Ok(_) => return Err(io::Error::other("/run/way-firstboot-reply is not a directory")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => fs::create_dir(&dir)?,
        Err(e) => return Err(e),
    }
    #[cfg(not(way_firstboot_test))]
    std::os::unix::fs::chown(&dir, Some(0), Some(group_gid("way-prompt")?))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o750))?;
    for name in ["reply", "reply.new"] {
        match fs::remove_file(dir.join(name)) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
fn close_replies() {
    let _ = fs::remove_file(at(&format!("{REPLIES}/reply")));
    let _ = fs::remove_file(at(&format!("{REPLIES}/reply.new")));
    let _ = fs::remove_dir(at(REPLIES));
}
#[cfg(not(way_firstboot_test))]
fn group_gid(name: &str) -> io::Result<u32> {
    let groups = fs::read_to_string(at("/etc/group"))?;
    let entries: Vec<&str> = groups.lines().filter(|l| l.split(':').next() == Some(name)).collect();
    let [entry] = entries[..] else { return Err(io::Error::other(format!("no single group {name}"))) };
    entry.split(':').nth(2).and_then(|g| g.parse().ok()).ok_or_else(|| io::Error::other(format!("a malformed group {name}")))
}

struct Screen { stream: UnixStream, buffer: Vec<u8>, number: u64, requests: u32 }
impl Screen {
    // Up to MAX_REQUESTS requests per channel, each judged by the serial console's rules: a
    // refused one can be corrected. Once one is taken (or the bound is reached, or a request is
    // broken) the channel is shut both ways and nothing more is read from it (replies go through
    // the reply file).
    fn close_channel(&mut self) { let _ = self.stream.shutdown(std::net::Shutdown::Both); }
    fn reply(&mut self, line: &str) -> bool {
        self.number += 1;
        let new = at(&format!("{REPLIES}/reply.new"));
        let written = (|| -> io::Result<()> {
            let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
            #[cfg(not(way_firstboot_test))]
            std::os::unix::fs::chown(&new, Some(0), Some(group_gid("way-prompt")?))?;
            // Set the kiosk group's read access even when the service inherits umask 0077.
            file.set_permissions(fs::Permissions::from_mode(0o640))?;
            file.write_all(format!("{} {line}", self.number).as_bytes())?;
            fs::rename(&new, at(&format!("{REPLIES}/reply")))
        })();
        if written.is_err() { let _ = fs::remove_file(&new); }
        written.is_ok()
    }
}
enum Source { Serial, Screen }

struct Session {
    serial: Serial,
    tty: Option<ManuallyDrop<File>>,
    tty_buffer: Vec<u8>,
    echo_off: bool,
    listener: Option<UnixListener>,
    screen: Option<Screen>,
    // Connections of the unit's start steps (their output): read and discarded until they end.
    steps: Vec<UnixStream>,
    peer: u32,
}
// What a connection to the socket is.
enum Peer { Screen, Step, Refused(String) }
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
            if self.listener.is_none() && self.screen.is_none() { return Err(io::Error::other("input ended or exceeded its bound")); }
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
    // Only root reaches the socket (its folder is root's, 0700), and the service manager connects
    // the standard output of each process of the screen's unit to it. A second layer here: the
    // connector's uid (root), and the screen is the connection whose process (the pidfd it
    // pinned, still that process afterwards) is the unit's main process; one of root's that is
    // not is a start step's output, read and discarded.
    fn judge(&self, stream: &UnixStream) -> io::Result<Peer> {
        let uid = peer_uid(stream)?;
        if uid != self.peer { return Ok(Peer::Refused(format!("uid {uid}"))); }
        let pidfd = peer_pidfd(stream)?;
        let Some(pid) = pidfd_pid(&pidfd)? else { return Ok(Peer::Refused("a process that has ended".into())) };
        let main = screen_main_pid()?;
        if pidfd_pid(&pidfd)? != Some(pid) { return Ok(Peer::Refused("a process that has ended".into())); }
        Ok(if main != 0 && pid == main { Peer::Screen } else { Peer::Step })
    }
    // The screen, once: then the socket is closed and removed, and nothing else can connect.
    fn accept(&mut self) {
        let Some(listener) = self.listener.as_ref() else { return };
        let Ok((stream, _)) = listener.accept() else { return };
        match self.judge(&stream) {
            Ok(Peer::Screen) if self.screen.is_none() => (),
            Ok(Peer::Screen) => { eprintln!("way-firstboot: refused a second screen connection"); return; }
            Ok(Peer::Step) => {
                if self.steps.len() < 8 && stream.set_nonblocking(true).is_ok() { self.steps.push(stream); }
                return;
            }
            Ok(Peer::Refused(why)) => { eprintln!("way-firstboot: refused a screen connection ({why})"); return; }
            Err(error) => { eprintln!("way-firstboot: refused a screen connection: {error}"); return; }
        }
        let mut screen = Screen { stream, buffer: Vec::new(), number: 0, requests: 0 };
        if screen.stream.set_nonblocking(true).is_ok() && screen.reply(READY) {
            self.screen = Some(screen);
            self.listener = None;
            unlisten();
        }
    }
    fn drain(&mut self, index: usize) {
        let mut chunk = [0u8; 1024];
        match self.steps[index].read(&mut chunk) {
            Ok(0) => { self.steps.remove(index); }
            Ok(_) => (),
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => (),
            Err(_) => { self.steps.remove(index); }
        }
    }
    // Screen input: a refusal is answered and the screen may ask again, up to MAX_REQUESTS
    // requests; then, or after a broken or oversized request, the channel ends, and with it the
    // screen (the serial console remains).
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
        // A request is its bytes up to and including its line end, however many reads bring them:
        // one longer than REQUEST_BOUND (its line end not within the bound) ends the channel.
        let end = screen.buffer.iter().position(|&b| b == b'\n');
        if end.map_or(screen.buffer.len() >= REQUEST_BOUND, |end| end + 1 > REQUEST_BOUND) {
            screen.reply("REFUSED oversize\n");
            screen.close_channel();
            self.screen = None;
            return Ok(None);
        }
        let Some(end) = end else { return Ok(None) };
        let raw: Vec<u8> = screen.buffer.drain(..=end).collect();
        let parsed = match std::str::from_utf8(&raw[..raw.len() - 1]) {
            Ok(line) => parse_screen(line, &mut available_user)?,
            Err(_) => Err("protocol"),
        };
        screen.requests += 1;
        match parsed {
            Ok(answers) => Ok(Some(answers)),
            Err(_) if screen.requests >= MAX_REQUESTS => {
                screen.reply("REFUSED limit\n");
                screen.close_channel();
                self.screen = None;
                Ok(None)
            }
            Err(code) => {
                if !screen.reply(&format!("REFUSED {code}\n")) { self.screen = None; }
                Ok(None)
            }
        }
    }
    fn wait(&mut self) -> io::Result<(Answers, Source)> {
        loop {
            let mut fds = Vec::with_capacity(3 + self.steps.len());
            if let Some(tty) = self.tty.as_ref() { fds.push(PollFd { fd: tty.as_raw_fd(), events: POLLIN, revents: 0 }); }
            if let Some(l) = self.listener.as_ref() { fds.push(PollFd { fd: l.as_raw_fd(), events: POLLIN, revents: 0 }); }
            if let Some(s) = self.screen.as_ref() { fds.push(PollFd { fd: s.stream.as_raw_fd(), events: POLLIN, revents: 0 }); }
            for step in &self.steps { fds.push(PollFd { fd: step.as_raw_fd(), events: POLLIN, revents: 0 }); }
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
            if let Some(index) = self.steps.iter().position(|s| ready(s.as_raw_fd())) { self.drain(index); }
            if self.listener.as_ref().is_some_and(|l| ready(l.as_raw_fd())) { self.accept(); }
        }
    }
}

fn setup() -> io::Result<()> {
    // The brand package supplies a single plain-text release name in this file.
    let banner = fs::read_to_string(at("/etc/issue.net")).unwrap_or_default();
    let system = banner.trim();
    if !system.is_empty() && system.len() <= 80 && !system.chars().any(char::is_control) {
        println!("=== {system} first-boot setup ===");
    } else {
        println!("=== First-boot setup ===");
    }
    println!("Create the local login {OWNER}. No password is supplied with this image.");
    println!("AI is not configured. Questions are unavailable until you set up a provider with way-ai-setup set.");
    // A boot splash holds the display; the screen's kiosk cannot take it while it runs.
    if fs::exists(tool("/usr/bin/plymouth"))? { let _ = command("/usr/bin/plymouth", &["quit"]); }
    let listener = match listen().and_then(|l| open_replies().map(|()| l)) {
        Ok(listener) if command("/usr/bin/systemctl", &["start", "--no-block", SCREEN_UNIT]).is_ok() => Some(listener),
        Ok(_) => None,
        Err(error) => { eprintln!("way-firstboot: no setup screen: {error}"); None }
    };
    let screened = listener.is_some();
    if screened {
        println!("The same questions are on the VM's screen. Answer them there or here; the first complete answers are kept.");
    } else {
        unlisten();
        close_replies();
        println!("The setup screen is unavailable. Answer here.");
    }
    let peer = if screened { screen_connector()? } else { u32::MAX };
    let (serial, first) = Serial::start();
    // The service's standard input is the serial console; read unbuffered, never closed here.
    let tty = ManuallyDrop::new(unsafe { File::from_raw_fd(0) });
    let mut session = Session { serial, tty: Some(tty), tty_buffer: Vec::new(), echo_off: false,
                                listener, screen: None, steps: Vec::new(), peer };
    let result = (|| -> io::Result<()> {
        session.show(first)?;
        let (mut answers, source) = session.wait()?;
        session.restore_echo();
        session.listener = None;
        if let Some(screen) = session.screen.as_mut() { screen.close_channel(); }
        if matches!(source, Source::Screen) { println!("\nThe answers were given on the setup screen."); }
        let screen = &mut session.screen;
        let mut finish = || -> io::Result<()> {
            if let Some(connected) = screen.as_mut() {
                connected.reply(if matches!(source, Source::Screen) { "DONE\n" } else { "ELSEWHERE\n" });
                std::thread::sleep(std::time::Duration::from_secs(HOLD_SECONDS));
            }
            if screened { stop_screen() } else { Ok(()) }
        };
        let provisioned = provision(&mut answers, &mut finish);
        if provisioned.is_err() {
            // A connected screen that was not yet told otherwise shows the failure.
            if let Some(connected) = session.screen.as_mut() { connected.reply("FAILED\n"); }
            if let Err(error) = recover() { eprintln!("way-firstboot: {error}"); }
        }
        provisioned
    })();
    session.restore_echo();
    unlisten();
    // After a failure a connected screen still reads its FAILED reply.
    if result.is_ok() || session.screen.is_none() { close_replies(); }
    // After a failure a connected screen keeps showing it (nothing starts after a failed setup);
    // a screen that never connected is stopped.
    if result.is_err() && screened && session.screen.is_none() { let _ = stop_screen(); }
    result?;
    println!("Setup complete. Your choices are stored. Log in as {OWNER}.");
    Ok(())
}

fn run() -> io::Result<()> {
    if !fs::exists(at("/etc/way/image-version"))? ||
        Command::new(tool("/usr/bin/id")).arg("-u").output()?.stdout != b"0\n" {
        return Err(io::Error::other("first boot runs only in the installed guest as root"));
    }
    // A record that exists but cannot be read is never taken for a missing one.
    let record = match fs::read(at("/etc/way/setup")) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(refused(format!("the setup record cannot be read ({e})"))),
    };
    if let Some(record) = record {
        let valid = ["enabled", "disabled"].iter().any(|ai|
            ["enabled", "disabled"].iter().any(|agents|
                record == format!("recorded=1\nai={ai}\nagents={agents}\n").as_bytes()));
        if !valid { return Err(io::Error::other("invalid setup record; refusing startup")); }
        // The record is committed before the marker is removed: a marker left beside it is done.
        remove_synced(PENDING)?;
        let args: Vec<String> = std::env::args().collect();
        if args.len() == 3 && args[1] == "--add-user" { return add_user(&args[2]); }
        if args.len() != 1 { return Err(io::Error::other("usage: way-firstboot [--add-user NAME]")); }
        println!("Setup already complete.");
        return Ok(());
    }
    if std::env::args().len() != 1 { return Err(io::Error::other("setup is incomplete")); }
    recover()?;
    setup()
}
fn main() {
    if let Err(error) = run() {
        eprintln!("Setup incomplete: {error}");
        std::process::exit(1);
    }
}
