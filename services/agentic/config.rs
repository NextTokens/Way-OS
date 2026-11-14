// SPDX-License-Identifier: GPL-3.0-or-later
// Formats from WayOS a581659e: userland/servers/wayagent/{runbook,tool}.c
// and userland/servers/wayloop/trigger.c. Parsing is strict and bounded here;
// malformed files never become a shorter executable prefix.
use std::{
    collections::{BTreeMap, VecDeque},
    fs::{self, OpenOptions},
    io::Read,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};

pub type Result<T> = std::result::Result<T, String>;
pub fn name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
pub fn fields(path: &Path) -> Result<BTreeMap<String, String>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(0x20000 | 0x800)
        .open(path)
        .map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    extern "C" {
        fn geteuid() -> u32;
    }
    if !meta.is_file()
        || meta.uid() != unsafe { geteuid() }
        || meta.mode() & 0o022 != 0
        || meta.nlink() != 1
    {
        return Err("configuration must be an owned regular file, not writable by others".into());
    }
    // A protected file in a writable directory is still replaceable.
    for parent in path.ancestors().skip(1).take(1) {
        if parent.as_os_str().as_bytes().is_empty() {
            continue;
        }
        let m = fs::symlink_metadata(parent).map_err(|e| e.to_string())?;
        if !m.is_dir() || m.mode() & 0o022 != 0 {
            return Err("unsafe configuration directory".into());
        }
    }
    let mut bytes = Vec::new();
    file.by_ref()
        .take(4097)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > 4096
        || bytes
            .iter()
            .any(|b| *b != b'\n' && *b != b'\t' && !(32..=126).contains(b))
    {
        return Err("invalid configuration bytes or length".into());
    }
    let text = String::from_utf8(bytes).map_err(|e| e.to_string())?;
    let mut out = BTreeMap::new();
    for line in text.lines() {
        if line.len() > 255 {
            return Err("configuration line too long".into());
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let (k, v) = line.split_once('=').ok_or("missing equals")?;
        let (k, v) = (k.trim(), v.trim());
        if k.is_empty() || v.is_empty() || out.insert(k.to_string(), v.to_string()).is_some() {
            return Err("empty or duplicate field".into());
        }
    }
    Ok(out)
}
fn number(f: &mut BTreeMap<String, String>, k: &str, default: u64, max: u64) -> Result<u64> {
    let n = match f.remove(k) {
        None => default,
        Some(v) => v.parse::<u64>().map_err(|_| "invalid number")?,
    };
    if n > max {
        return Err("number out of range".into());
    }
    Ok(n)
}
fn named(f: &mut BTreeMap<String, String>, k: &str) -> Result<String> {
    let s = f.remove(k).ok_or_else(|| format!("missing {k}"))?;
    if !name(&s) {
        return Err(format!("invalid {k}"));
    }
    Ok(s)
}
pub fn risk(verb: &str) -> Option<u32> {
    match verb {
        "fs.read" | "fs.list" | "fs.stat" | "proc.list" | "log.read" | "sys.uptime"
        | "sys.meminfo" | "kstats.read" | "pkg.list" | "audit.read" => Some(0),
        "fs.write" | "fs.mkdir" | "llm.chat" => Some(1),
        "service.restart" => Some(2),
        "proc.kill" => Some(3),
        _ => None,
    }
}
#[derive(Clone)]
pub struct Step {
    pub verb: String,
    pub arg: String,
}
pub struct Book {
    pub name: String,
    pub budget: u32,
    pub steps: Vec<Step>,
}
impl Book {
    pub fn load(path: &Path, binding: Option<(&str, &str)>) -> Result<Self> {
        let mut f = fields(path)?;
        let name = named(&mut f, "name")?;
        f.remove("summary");
        let budget = number(&mut f, "risk_budget", 1, 3)? as u32;
        if let Some(kind) = f.remove("kind") {
            if kind != "chain" {
                return Err("only literal chain tools are supported; model/synth tools cannot supply arguments".into());
            }
        }
        if let Some(hint) = f.remove("input.SERVICE") {
            if hint != "service" {
                return Err("input.SERVICE must be service".into());
            }
        }
        let ret = f.remove("return");
        let mut steps = Vec::new();
        for i in 1..=8 {
            let Some(line) = f.remove(&format!("step.{i}")) else {
                break;
            };
            let (verb, raw) = line.split_once(' ').unwrap_or((&line, ""));
            let r = risk(verb).ok_or("unknown verb")?;
            if r > budget {
                return Err("step exceeds risk budget".into());
            }
            // A binding replaces a complete argument only. Neither verbs nor
            // substrings nor earlier model outputs can become later arguments.
            let arg = if raw.starts_with("${") {
                let (key, value) = binding.ok_or("unbound argument")?;
                if raw != format!("${{{key}}}") || !name_valid_binding(key, value) {
                    return Err("invalid binding".into());
                }
                value.to_string()
            } else {
                raw.to_string()
            };
            if arg.len() > 52 || arg.contains("${") || !arg.bytes().all(|b| (32..=126).contains(&b))
            {
                return Err("argument cannot be displayed whole".into());
            }
            if verb == "service.restart"
                && (arg.is_empty() || arg.len() > 20 || !crate::config::name(&arg))
            {
                return Err("invalid service argument".into());
            }
            steps.push(Step {
                verb: verb.into(),
                arg,
            });
        }
        if steps.is_empty() || !f.is_empty() {
            return Err("unknown field, missing step or too many steps".into());
        }
        // Output interpolation is presentation only, never executable input.
        if let Some(ret) = ret {
            if ret != format!("${{OUTPUT_{}}}", steps.len()) {
                return Err("chain return must name its final output".into());
            }
        }
        Ok(Self {
            name,
            budget,
            steps,
        })
    }
}
fn name_valid_binding(key: &str, value: &str) -> bool {
    key == "SERVICE" && name(value) && value.len() <= 20
}
pub struct Trigger {
    pub name: String,
    pub event: String,
    pub action: String,
    pub tool: bool,
    pub filter: String,
    pub key: Option<String>,
    pub budget: u32,
    max: usize,
    window: u64,
    cooldown: u64,
    recent: VecDeque<u64>,
    blocked: Option<u64>,
}
impl Trigger {
    pub fn load(path: &Path) -> Result<Self> {
        let mut f = fields(path)?;
        let name = named(&mut f, "name")?;
        let event = f.remove("event").ok_or("missing event")?;
        if !["service.failed", "memory.pressure", "audit.refusal-burst"].contains(&event.as_str()) {
            return Err("unknown event".into());
        }
        let action = named(&mut f, "action")?;
        let tool = match f.remove("action_kind").as_deref().unwrap_or("runbook") {
            "runbook" => false,
            "tool" => true,
            _ => return Err("unknown action kind".into()),
        };
        let filter = f.remove("filter").unwrap_or_default();
        if filter.len() > 64 || filter.trim_matches('*').contains('*') {
            return Err("only *substring* filters supported".into());
        }
        let key = f.remove("payload_key");
        if key.as_deref().is_some_and(|s| s != "SERVICE")
            || (key.is_some() && event != "service.failed")
        {
            return Err("only service events may bind SERVICE".into());
        }
        f.remove("summary");
        let budget = number(&mut f, "risk_budget", 1, 3)? as u32;
        let max = number(&mut f, "max_invocations", 3, 32)? as usize;
        let window = number(&mut f, "window_seconds", 60, 86400)? * 1000;
        let cooldown = number(&mut f, "cooldown_seconds", 60, 86400)? * 1000;
        if max == 0 || window == 0 || cooldown == 0 || !f.is_empty() {
            return Err("limits must be positive; unknown fields refused".into());
        }
        Ok(Self {
            name,
            event,
            action,
            tool,
            filter,
            key,
            budget,
            max,
            window,
            cooldown,
            recent: VecDeque::new(),
            blocked: None,
        })
    }
    pub fn matches(&self, event: &str, value: &str) -> bool {
        self.event == event && value.contains(self.filter.trim_matches('*'))
    }
    pub fn reserve(&mut self, now: u64) -> bool {
        if self
            .blocked
            .is_some_and(|t| now.saturating_sub(t) < self.cooldown)
        {
            return false;
        }
        while self
            .recent
            .front()
            .is_some_and(|t| now.saturating_sub(*t) > self.window)
        {
            self.recent.pop_front();
        }
        if self.recent.len() >= self.max {
            self.blocked = Some(now);
            return false;
        }
        self.recent.push_back(now);
        true
    }
}
