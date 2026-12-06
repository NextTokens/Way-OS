// SPDX-License-Identifier: GPL-3.0-or-later
//! Durable rate reservations. The checksum detects torn or damaged state;
//! private ownership is the authority boundary, as for the audit journal.
use crate::config::{Result, Trigger};
use std::{
    collections::{BTreeMap, VecDeque},
    env,
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{fd::AsRawFd, raw::c_char, unix::fs::{MetadataExt, OpenOptionsExt}},
    path::{Path, PathBuf},
};

extern "C" {
    fn geteuid() -> u32;
    fn renameat2(olddir: i32, old: *const c_char, newdir: i32, new: *const c_char, flags: u32) -> i32;
    fn ag_open_flags(nonblock: i32) -> i32;
    fn wa_sha256_pair(a: *const u8, an: usize, b: *const u8, bn: usize, out: *mut u8);
}

// Never a kernel boot UUID. Only a new, unused factory ledger may carry this tag.
const UNBOOTED_IMAGE: &str = "unbooted-image";
const RENAME_NOREPLACE: u32 = 1;

#[derive(Clone, Default, PartialEq, Eq)]
struct Rate {
    recent: VecDeque<u64>,
    blocked: Option<u64>,
}

pub enum Admission {
    Allowed,
    Throttled,
    Broken,
}

pub struct State {
    dir: PathBuf,
    boot: String,
    rates: BTreeMap<String, Rate>,
    broken: bool,
}

fn digest(data: &[u8]) -> String {
    let mut out = [0u8; 32];
    unsafe { wa_sha256_pair(data.as_ptr(), data.len(), [].as_ptr(), 0, out.as_mut_ptr()) };
    out.iter().map(|b| format!("{b:02x}")).collect()
}

fn private_dir(dir: &Path) -> Result<()> {
    let m = fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
    if !m.is_dir() || m.uid() != unsafe { geteuid() } || m.mode() & 0o777 != 0o700 {
        return Err("rate directory must be owned by daemon and mode 0700".into());
    }
    Ok(())
}

fn open_private_dir(dir: &Path) -> Result<File> {
    private_dir(dir)?;
    let file = OpenOptions::new().read(true)
        .custom_flags(unsafe { ag_open_flags(1) })
        .open(dir).map_err(|e| e.to_string())?;
    let m = file.metadata().map_err(|e| e.to_string())?;
    if !m.is_dir() || m.uid() != unsafe { geteuid() } || m.mode() & 0o777 != 0o700 {
        return Err("rate directory must be owned by daemon and mode 0700".into());
    }
    Ok(file)
}

fn state_dir() -> PathBuf {
    env::var_os("WAY_AGENTIC_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/way-agentic"))
}

fn is_boot_id(id: &str) -> bool {
    id.len() == 36 && id.bytes().enumerate().all(|(i, b)| {
        if [8, 13, 18, 23].contains(&i) { b == b'-' } else { b.is_ascii_hexdigit() }
    })
}

fn boot_id() -> Result<String> {
    let id = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|e| e.to_string())?;
    let id = id.trim();
    if !is_boot_id(id) {
        return Err("invalid boot identity".into());
    }
    Ok(id.into())
}

fn file_path(dir: &Path) -> PathBuf { dir.join("rates.v1") }

fn encode(boot: &str, rates: &BTreeMap<String, Rate>) -> Vec<u8> {
    let mut body = format!("WAYRATE1\nboot {boot}\n");
    for (name, rate) in rates {
        let blocked = rate.blocked.map_or("-".into(), |n| n.to_string());
        let recent = if rate.recent.is_empty() { "-".into() } else {
            rate.recent.iter().map(u64::to_string).collect::<Vec<_>>().join(",")
        };
        body.push_str(&format!("trigger {name} {blocked} {recent}\n"));
    }
    let check = digest(body.as_bytes());
    body.push_str(&format!("sha256 {check}\n"));
    body.into_bytes()
}

fn decode(bytes: &[u8]) -> Result<(String, BTreeMap<String, Rate>)> {
    let text = std::str::from_utf8(bytes).map_err(|_| "rate state is not UTF-8")?;
    let (body, tail) = text.rsplit_once("sha256 ").ok_or("rate checksum missing")?;
    if text.contains('\r') || !body.ends_with('\n') {
        return Err("rate line ending invalid".into());
    }
    if tail.len() != 65 || !tail.ends_with('\n') || digest(body.as_bytes()) != tail[..64] {
        return Err("rate checksum mismatch".into());
    }
    let mut lines = body.lines();
    if lines.next() != Some("WAYRATE1") { return Err("rate version mismatch".into()); }
    let boot = lines.next().and_then(|s| s.strip_prefix("boot ")).ok_or("rate boot missing")?;
    if boot != UNBOOTED_IMAGE && !is_boot_id(boot) { return Err("rate boot invalid".into()); }
    let mut rates = BTreeMap::new();
    for line in lines {
        let mut parts = line.split(' ');
        if parts.next() != Some("trigger") { return Err("rate record invalid".into()); }
        let name = parts.next().ok_or("rate name missing")?;
        let blocked = parts.next().ok_or("rate deadline missing")?;
        let recent = parts.next().ok_or("rate reservations missing")?;
        if parts.next().is_some() || !crate::config::name(name) || rates.len() >= 16 {
            return Err("rate record invalid".into());
        }
        let blocked = if blocked == "-" { None } else {
            Some(blocked.parse::<u64>().map_err(|_| "rate deadline invalid")?)
        };
        let mut history = VecDeque::new();
        if recent != "-" {
            for entry in recent.split(',') {
                let n = entry.parse::<u64>().map_err(|_| "rate reservation invalid")?;
                if history.back().is_some_and(|last| *last > n) || history.len() >= 32 {
                    return Err("rate reservation order invalid".into());
                }
                history.push_back(n);
            }
        }
        if rates.insert(name.into(), Rate { recent: history, blocked }).is_some() {
            return Err("duplicate rate record".into());
        }
    }
    if boot == UNBOOTED_IMAGE && (rates.is_empty() || rates.values().any(|r| *r != Rate::default())) {
        return Err("factory rate state must be unused".into());
    }
    Ok((boot.into(), rates))
}

fn read_state(dir: &Path) -> Result<(String, BTreeMap<String, Rate>)> {
    private_dir(dir)?;
    let mut file = OpenOptions::new().read(true).custom_flags(unsafe { ag_open_flags(0) }).open(file_path(dir))
        .map_err(|e| e.to_string())?;
    let m = file.metadata().map_err(|e| e.to_string())?;
    if !m.is_file() || m.uid() != unsafe { geteuid() } || m.mode() & 0o777 != 0o600 || m.nlink() != 1 {
        return Err("rate file must be private regular 0600 with one link".into());
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file).take(4097).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.len() > 4096 { return Err("rate file too large".into()); }
    decode(&bytes)
}

fn remove_stale_temp(path: &Path) -> Result<()> {
    let m = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.to_string()),
    };
    if !m.is_file() || m.uid() != unsafe { geteuid() } || m.mode() & 0o777 != 0o600 || m.nlink() != 1 {
        return Err("unsafe stale rate temporary".into());
    }
    fs::remove_file(path).map_err(|e| e.to_string())
}

enum Publication { Create, Replace }

fn write_state(dir: &Path, boot: &str, rates: &BTreeMap<String, Rate>, how: Publication) -> Result<()> {
    let directory = open_private_dir(dir)?;
    let bytes = encode(boot, rates);
    if bytes.len() > 4096 { return Err("rate state too large".into()); }
    let tmp_name = format!("rates.v1.{}.new", std::process::id());
    let tmp = dir.join(&tmp_name);
    // A crash can leave this exact name behind until the PID is reused.
    // Only our private, single-link regular temporary may be discarded.
    remove_stale_temp(&tmp)?;
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600)
            .custom_flags(unsafe { ag_open_flags(0) }).open(&tmp).map_err(|e| e.to_string())?;
        file.write_all(&bytes).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        let flags = match how {
            Publication::Create => RENAME_NOREPLACE,
            Publication::Replace => 0,
        };
        let temp = CString::new(tmp_name).map_err(|e| e.to_string())?;
        let fd = directory.as_raw_fd();
        if unsafe { renameat2(fd, temp.as_ptr(), fd, c"rates.v1".as_ptr(), flags) } != 0 {
            let e = std::io::Error::last_os_error();
            if matches!(how, Publication::Create) && e.kind() == std::io::ErrorKind::AlreadyExists {
                return Err("rate state already exists".into());
            }
            return Err(e.to_string());
        }
        directory.sync_all().map_err(|e| e.to_string())
    })();
    if result.is_err() { let _ = fs::remove_file(&tmp); }
    result
}

impl State {
    /// Explicit provisioning only. A lost file is never recreated by the loop.
    pub fn provision(triggers: &[Trigger], image: bool) -> Result<()> {
        let dir = state_dir();
        private_dir(&dir)?;
        match fs::symlink_metadata(file_path(&dir)) {
            Ok(_) => return Err("rate state already exists".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
        if triggers.is_empty() { return Err("no triggers configured".into()); }
        let boot = if image { UNBOOTED_IMAGE.into() } else { boot_id()? };
        let rates = triggers.iter().map(|t| (t.name.clone(), Rate::default())).collect();
        write_state(&dir, &boot, &rates, Publication::Create)
    }

    pub fn open(triggers: &[Trigger], now: u64) -> (Self, Option<String>) {
        let dir = state_dir();
        let current = boot_id();
        let loaded = read_state(&dir);
        let mut state = Self { dir, boot: String::new(), rates: BTreeMap::new(), broken: true };
        match (current, loaded) {
            (Ok(boot), Ok((stored_boot, rates))) => {
                let different_boot = stored_boot != boot;
                let next: BTreeMap<_, _> = triggers.iter().map(|t| {
                    let existing = rates.get(&t.name);
                    let mut rate = existing.cloned().unwrap_or_else(|| Rate {
                        recent: VecDeque::new(), blocked: Some(now),
                    });
                    // A new name has no history, so it starts with a full
                    // cooldown. Existing activity on a new boot does too.
                    if different_boot && existing.is_some()
                        && (!rate.recent.is_empty() || rate.blocked.is_some()) {
                        rate.recent.clear();
                        rate.blocked = Some(now);
                    }
                    (t.name.clone(), rate)
                }).collect();
                if !different_boot && next.values().any(|r| r.blocked.is_some_and(|b| b > now)
                    || r.recent.iter().any(|n| *n > now)) {
                    return (state, Some("rate monotonic clock moved backwards".into()));
                }
                state.boot = boot;
                state.rates = next;
                if different_boot || state.rates != rates {
                    if let Err(e) = write_state(&state.dir, &state.boot, &state.rates, Publication::Replace) {
                        return (state, Some(format!("rate startup transition: {e}")));
                    }
                }
                state.broken = false;
                (state, None)
            }
            (Err(e), _) | (_, Err(e)) => (state, Some(format!("rate state unavailable: {e}"))),
        }
    }

    pub fn reconcile(&mut self, triggers: &[Trigger], now: u64) -> Result<()> {
        if self.broken { return Err("rate state unavailable".into()); }
        self.verify_current()?;
        let next: BTreeMap<_, _> = triggers.iter().map(|t| {
            let rate = self.rates.get(&t.name).cloned().unwrap_or_else(|| Rate {
                recent: VecDeque::new(), blocked: Some(now),
            });
            (t.name.clone(), rate)
        }).collect();
        if next != self.rates {
            write_state(&self.dir, &self.boot, &next, Publication::Replace)?;
            self.rates = next;
        }
        Ok(())
    }

    pub fn reserve(&mut self, trigger: &Trigger, now: u64) -> Admission {
        if self.broken { return Admission::Broken; }
        if self.verify_current().is_err() {
            self.broken = true;
            return Admission::Broken;
        }
        let Some(rate) = self.rates.get(&trigger.name) else { return Admission::Broken; };
        let mut next = rate.clone();
        if next.blocked.is_some_and(|start| now.saturating_sub(start) < trigger.cooldown) {
            return Admission::Throttled;
        }
        while next.recent.front().is_some_and(|n| now.saturating_sub(*n) > trigger.window) {
            next.recent.pop_front();
        }
        let admitted = next.recent.len() < trigger.max;
        if admitted { next.recent.push_back(now); } else { next.blocked = Some(now); }
        let mut all = self.rates.clone();
        all.insert(trigger.name.clone(), next);
        if write_state(&self.dir, &self.boot, &all, Publication::Replace).is_err() {
            self.broken = true;
            return Admission::Broken;
        }
        self.rates = all;
        if admitted { Admission::Allowed } else { Admission::Throttled }
    }

    fn verify_current(&self) -> Result<()> {
        let (boot, rates) = read_state(&self.dir)?;
        if boot != self.boot || rates != self.rates {
            return Err("rate file changed outside daemon".into());
        }
        Ok(())
    }
}
