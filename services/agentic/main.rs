// SPDX-License-Identifier: GPL-3.0-or-later
mod config;
mod state;
use config::{Book, Result, Trigger};
use state::{Admission, State};
use std::{
    env,
    ffi::{CStr, CString},
    fs,
    path::{Path, PathBuf},
    process::{Child, Command},
    thread,
    time::Duration,
};
extern "C" {
    fn ag_init(role: i32) -> i32;
    fn ag_stopping() -> i32;
    fn ag_take_reload() -> i32;
    fn ag_now() -> u64;
    fn ag_audit(k: *const i8, v: *const i8) -> i32;
    fn ag_dispatch(v: *const i8, a: *const i8, b: u32) -> i32;
    fn ag_listen() -> i32;
    fn ag_receive(b: *mut i8, n: u32) -> i32;
    fn ag_reply(status: i32);
    fn ag_close();
    fn ag_event(s: *const i8) -> i32;
    fn ag_refusals() -> i32;
}
fn cs(s: &str) -> Result<CString> {
    CString::new(s).map_err(|_| "NUL refused".into())
}
fn audit(k: &str, v: &str) -> Result<()> {
    if v.len() > 159 {
        return Err("audit value too long".into());
    }
    if unsafe { ag_audit(cs(k)?.as_ptr(), cs(v)?.as_ptr()) } <= 0 {
        return Err("audit admission refused".into());
    }
    Ok(())
}
fn init(role: i32) -> Result<()> {
    if unsafe { ag_init(role) } != 0 {
        Err("required kernel rights unavailable".into())
    } else {
        Ok(())
    }
}
fn run(book: Book) -> Result<()> {
    audit(
        "wayloop.run.begin",
        &format!("book={} steps={}", book.name, book.steps.len()),
    )?;
    for (i, s) in book.steps.iter().enumerate() {
        if unsafe { ag_stopping() } != 0 {
            return Err("stopped".into());
        }
        let value = format!("book={} step={} verb={}", book.name, i + 1, s.verb);
        audit("wayloop.step.begin", &value)?;
        let result =
            unsafe { ag_dispatch(cs(&s.verb)?.as_ptr(), cs(&s.arg)?.as_ptr(), book.budget) };
        audit("wayloop.step.end", &format!("{value} result={result}"))?;
        if result != 0 {
            return Err(format!("step {} refused ({result})", i + 1));
        }
    }
    audit("wayloop.run.end", &format!("book={} result=0", book.name))
}
fn config_path(dir: &Path, name: &str, tool: bool) -> Result<PathBuf> {
    if !config::name(name) {
        return Err("invalid configuration name".into());
    }
    Ok(dir.join(format!("{name}.{}", if tool { "tool" } else { "run" })))
}
fn binding(s: Option<&String>) -> Result<Option<(&str, &str)>> {
    s.map(|s| {
        s.split_once('=')
            .ok_or_else(|| "binding must be SERVICE=value".into())
    })
    .transpose()
}
fn event(s: &str) -> Result<(&str, &str)> {
    let (kind, value) = s
        .strip_prefix("WAYEVENT1 ")
        .and_then(|s| s.split_once(' '))
        .ok_or("invalid event frame")?;
    let valid = match kind {
        "service.failed" => config::name(value) && value.len() <= 20,
        "memory.pressure" | "audit.refusal-burst" => value == "high",
        _ => false,
    };
    if !valid {
        return Err("invalid event or payload".into());
    }
    Ok((kind, value))
}
fn send(kind: &str, value: &str) -> Result<()> {
    let frame = format!("WAYEVENT1 {kind} {value}");
    event(&frame)?;
    let rc = unsafe { ag_event(cs(&frame)?.as_ptr()) };
    if rc != 0 {
        Err(format!("event refused ({rc})"))
    } else {
        Ok(())
    }
}
fn load_triggers(dir: &Path) -> Result<Vec<Trigger>> {
    use std::os::unix::fs::MetadataExt;
    extern "C" { fn geteuid() -> u32; }
    let meta = fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
    if !meta.is_dir() || meta.uid() != unsafe { geteuid() } || meta.mode() & 0o022 != 0 {
        return Err("trigger directory must be owned by daemon and not writable by others".into());
    }
    let mut triggers = Vec::new();
    let mut files = fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .take(129)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    if files.len() > 128 {
        return Err("too many configuration entries".into());
    }
    files.sort_by_key(|f| f.file_name());
    for f in files {
        if f.path().extension().is_some_and(|e| e == "trigger") {
            if triggers.len() >= 16 {
                return Err("too many triggers".into());
            }
            let t = Trigger::load(&f.path())?;
            if triggers.iter().any(|old: &Trigger| old.name == t.name) {
                return Err("duplicate trigger name".into());
            }
            // Validate every downstream file before opening the event endpoint.
            let b = Book::load(
                &config_path(dir, &t.action, t.tool)?,
                t.key.as_deref().map(|k| (k, "way-w1-harmless")),
            )?;
            if b.budget > t.budget {
                return Err("runbook exceeds trigger risk budget".into());
            }
            triggers.push(t);
        }
    }
    if triggers.is_empty() {
        return Err("no triggers configured".into());
    }
    Ok(triggers)
}
fn serve(dir: &Path, image_session: bool) -> Result<()> {
    let mut triggers = load_triggers(dir)?;
    let (mut rates, state_error) = State::open(&triggers, unsafe { ag_now() });
    if let Some(error) = state_error {
        eprintln!("way-agentic: {error}");
        audit("wayloop.state.refused", &error.chars().take(150).collect::<String>())?;
    }
    audit("wayloop.start", &format!("triggers={}", triggers.len()))?;
    if unsafe { ag_listen() } != 0 {
        return Err("event endpoint unavailable".into());
    }
    let mut worker: Option<Child> = None;
    let result = (|| -> Result<()> {
        while unsafe { ag_stopping() } == 0 {
            if unsafe { ag_take_reload() } != 0 {
                match load_triggers(dir).and_then(|next| {
                    rates.reconcile(&next, unsafe { ag_now() })?;
                    Ok(next)
                }) {
                    Ok(next) => {
                        triggers = next;
                        audit("wayloop.reload", &format!("triggers={}", triggers.len()))?;
                    }
                    Err(error) => {
                        eprintln!("way-agentic: reload refused: {error}");
                        audit("wayloop.reload.refused", &error.chars().take(150).collect::<String>())?;
                    }
                }
            }
            if let Some(child) = worker.as_mut() {
                if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                    audit(
                        "wayloop.worker.end",
                        &format!("pid={} success={}", child.id(), status.success()),
                    )?;
                    worker = None;
                }
            }
            let mut buf = [0i8; 256];
            let n = unsafe { ag_receive(buf.as_mut_ptr(), buf.len() as u32) };
            if n < 0 {
                return Err("event transport failed".into());
            }
            if n == 0 {
                continue;
            }
            let parsed = unsafe { CStr::from_ptr(buf.as_ptr()) }
                .to_str()
                .ok()
                .and_then(|s| event(s).ok());
            let Some((kind, value)) = parsed else {
                audit("wayloop.event.invalid", "invalid event frame")?;
                unsafe { ag_reply(-22) };
                continue;
            };
            audit("wayloop.event", &format!("event={kind} value={value}"))?;
            let mut status = -2;
            for t in &triggers {
                if !t.matches(kind, value) {
                    continue;
                }
                // Reserve before starting work, including denied/failed actions.
                match rates.reserve(t, unsafe { ag_now() }) {
                    Admission::Allowed => {}
                    Admission::Broken => {
                        audit("wayloop.state.refused", &format!("trigger={}", t.name))?;
                        if status != 0 { status = -74; }
                        continue;
                    }
                    Admission::Throttled => {
                    audit("wayloop.throttle", &format!("trigger={}", t.name))?;
                    if status != 0 {
                        status = -11;
                    }
                    continue;
                    }
                }
                if worker.is_some() {
                    audit("wayloop.busy", &format!("trigger={}", t.name))?;
                    if status != 0 {
                        status = -16;
                    }
                    continue;
                }
                audit(
                    "wayloop.fire",
                    &format!("trigger={} action={} origin={}", t.name, t.action,
                        if image_session { "system-trigger" } else { "local-trigger" }),
                )?;
                let mut command = Command::new(env::current_exe().map_err(|e| e.to_string())?);
                command.env("WAY_TRIGGER_BUDGET", t.budget.to_string());
                command
                    .arg(if image_session {
                        if t.tool {
                            "session-tool"
                        } else {
                            "session-runbook"
                        }
                    } else if t.tool {
                        "tool"
                    } else {
                        "runbook"
                    })
                    .arg(dir)
                    .arg(&t.action);
                if let Some(key) = &t.key {
                    command.arg(format!("{key}={value}"));
                }
                worker = Some(command.spawn().map_err(|e| e.to_string())?);
                status = 0;
            }
            unsafe { ag_reply(status) };
        }
        Ok(())
    })();
    unsafe { ag_close() };
    if let Some(mut child) = worker {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}
fn watch() -> Result<()> {
    let mut refusal_times = std::collections::VecDeque::new();
    let mut pressure_high = false;
    let mut audit_high = false;
    while unsafe { ag_stopping() } == 0 {
        let now = unsafe { ag_now() };
        let psi = fs::read_to_string("/proc/pressure/memory").map_err(|e| e.to_string())?;
        let avg = psi
            .lines()
            .find(|s| s.starts_with("some "))
            .and_then(|s| s.split_whitespace().find_map(|v| v.strip_prefix("avg10=")))
            .and_then(|s| s.parse::<f64>().ok())
            .ok_or("invalid memory pressure data")?;
        let high = avg >= 10.0;
        if high && !pressure_high {
            if let Err(e) = send("memory.pressure", "high") {
                eprintln!("{e}");
            }
        }
        pressure_high = high;
        let n = unsafe { ag_refusals() };
        if n < 0 {
            return Err(format!("audit source failed ({n})"));
        }
        for _ in 0..n {
            refusal_times.push_back(now);
        }
        while refusal_times
            .front()
            .is_some_and(|t| now.saturating_sub(*t) > 10000)
        {
            refusal_times.pop_front();
        }
        let high = refusal_times.len() >= 5;
        if high && !audit_high {
            if let Err(e) = send("audit.refusal-burst", "high") {
                eprintln!("{e}");
            }
        }
        audit_high = high;
        thread::sleep(Duration::from_millis(250));
    }
    Ok(())
}
fn main_work(args: &[String]) -> Result<()> {
    match args.get(1).map(String::as_str) {
        Some("action") if args.len()==4 => {
            // This is a direct gate client, never an authority-granting wrapper.
            let risk=config::risk(&args[2]).ok_or("unknown verb")?;
            // Preserve an agent's existing ISSUE-only role; ag_init is for the
            // trusted automation daemons, not a demand for an extra audit right.
            let rc=unsafe {ag_dispatch(cs(&args[2])?.as_ptr(),cs(&args[3])?.as_ptr(),risk)};
            if rc==0 {Ok(())} else {Err(format!("action refused ({rc})"))}
        },
        Some("runbook"|"tool"|"session-runbook"|"session-tool"|"check") if (4..=5).contains(&args.len()) => {
            let b=Book::load(&config_path(Path::new(&args[2]),&args[3],args[1].ends_with("tool"))?,binding(args.get(4))?)?;
            // A file edit after startup cannot raise the admitted risk ceiling.
            if let Ok(value) = env::var("WAY_TRIGGER_BUDGET") {
                let ceiling = value.parse::<u32>().map_err(|_| "invalid trigger budget")?;
                if ceiling > 3 || b.budget > ceiling {
                    return Err("book exceeds admitted trigger budget".into());
                }
            }
            if args[1]=="check" { println!("valid {} steps={}",b.name,b.steps.len()); Ok(()) } else { init(if args[1].starts_with("session-") {4} else {1})?; run(b) }
        },
        Some("loop") if args.len()==3 || (args.len()==4 && args[3]=="--image-session") => {init(if args.len()==4 {5} else {1})?; serve(Path::new(&args[2]),args.len()==4)},
        Some("state-init") if args.len()==3 => State::provision(&load_triggers(Path::new(&args[2]))?),
        Some("event") if args.len()==4 => {init(3)?; send(&args[2],&args[3])},
        Some("watch") if args.len()==2 => {init(2)?; watch()},
        _=>Err("usage: way-agentic action VERB ARG | runbook|tool|check DIR NAME [SERVICE=value] | loop DIR | state-init DIR | event KIND VALUE | watch".into())
    }
}
fn main() {
    if let Err(e) = main_work(&env::args().collect::<Vec<_>>()) {
        eprintln!("way-agentic: {e}");
        std::process::exit(1);
    }
}
