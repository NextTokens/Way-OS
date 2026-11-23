// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{journal::*, measured, *};
use std::{collections::BTreeMap, ffi::CString, fs::{self, OpenOptions}, io::{Read, Write}, os::{fd::{AsRawFd, FromRawFd}, unix::fs::{MetadataExt, OpenOptionsExt}}, path::Path, thread::sleep, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};
pub const LINK: &[u8; 8] = b"WALINK01";
fn open_nofollow(path: &str, writable: bool) -> Result<File> {
    let name = CString::new(path)?;
    let fd = check(unsafe { al_open_enrolment(name.as_ptr(), i32::from(writable)) })?;
    let file = unsafe { File::from_raw_fd(fd) };
    if !file.metadata()?.is_file() { return Err("boot enrolment must be a regular file".into()); }
    Ok(file)
}
fn actor(record: &[u8]) -> [u8; 28] {
    let mut identity = [0; 28];
    identity[..20].copy_from_slice(&record[40..60]); // subject and pid
    identity[20..].copy_from_slice(&record[64..72]); // uid and euid
    identity
}
fn read_boot_enrolment(path: &str) -> Result<Vec<[u8; 32]>> {
    let before = fs::symlink_metadata(path)?;
    if !before.file_type().is_file() { return Err("boot enrolment must be a regular file".into()); }
    // O_NONBLOCK prevents a replacement FIFO from hanging open; O_NOFOLLOW
    // prevents a symlink substitution after symlink_metadata.
    let file = open_nofollow(path, false)?;
    let mut bytes = Vec::new();
    file.take(8193).read_to_end(&mut bytes)?;
    if bytes.len() > 8192 { return Err("boot enrolment exceeds 8192 bytes".into()); }
    if bytes.contains(&b'\r') { return Err("boot enrolment must not contain carriage returns".into()); }
    let text = std::str::from_utf8(&bytes)?;
    let mut lines = text.lines();
    if lines.next() != Some("WAYBOOT01") { return Err("invalid boot enrolment header".into()); }
    let mut digests = Vec::new();
    for line in lines {
        if line.is_empty() { continue; }
        let digest = parse_digest(line).map_err(|_| "invalid boot enrolment digest")?;
        if digests.contains(&digest) { return Err("duplicate boot enrolment digest".into()); }
        digests.push(digest);
        if digests.len() > 64 { return Err("boot enrolment has more than 64 digests".into()); }
    }
    if digests.is_empty() { return Err("boot enrolment has no digests".into()); }
    Ok(digests)
}
const BOOT_PCR_MASK: u32 = (1 << 0) | (1 << 2) | (1 << 4) | (1 << 7) |
    (1 << 8) | (1 << 9) | (1 << 11) | (1 << 12);
const EVENT_LOG: &str = "/sys/kernel/security/tpm0/binary_bios_measurements";
fn read_bounded(file: File, limit: usize, what: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit { return Err(format!("{what} exceeds {limit} bytes").into()); }
    Ok(bytes)
}
/// A file named on the command line, opened as the enrolment file is: O_NONBLOCK so that a
/// FIFO cannot hang the open, no symbolic link, and nothing but a regular file is read.
fn open_input(path: &str, what: &str) -> Result<File> {
    let name = CString::new(path)?;
    let fd = check(unsafe { al_open_enrolment(name.as_ptr(), 0) })?;
    let file = unsafe { File::from_raw_fd(fd) };
    if !file.metadata()?.is_file() { return Err(format!("{what} must be a regular file").into()); }
    Ok(file)
}
/// The eight boot-chain registers, read twice so a value in motion is not recorded.
fn stable_boot_pcrs() -> Result<[u8; 256]> {
    let mut first = [0u8; 256];
    for pass in 0..2 {
        for (at, index) in measured::BOOT_PCRS.into_iter().enumerate() {
            let (rc, value) = pcr(index);
            check(rc)?;
            if pass == 0 { first[at * 32..at * 32 + 32].copy_from_slice(&value); }
            else if first[at * 32..at * 32 + 32] != value {
                return Err("boot-chain PCRs moved during enrolment".into());
            }
        }
    }
    Ok(first)
}
/// A boot the firmware did not measure is not enrolled: its registers do not bind what
/// was loaded after the firmware stopped. Decided before any file is created.
fn measured_boot_pcrs() -> Result<[u8; 256]> {
    let pcrs = stable_boot_pcrs()?;
    let log = match File::open(EVENT_LOG) {
        Ok(file) => read_bounded(file, measured::MAX_EVENT_LOG, "firmware event log")?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // securityfs always holds this file once it is mounted.
            if !Path::new("/sys/kernel/security/lsm").exists() {
                return Err("boot enrolment needs securityfs mounted at /sys/kernel/security to read the firmware event log".into());
            }
            return Err("boot enrolment requires a measured boot: the kernel was handed no firmware event log".into());
        }
        Err(e) => return Err(e.into()),
    };
    measured::evidence(&log, &pcrs)
        .map_err(|reason| format!("boot enrolment requires a measured boot: {reason}"))?;
    Ok(pcrs)
}
/// The same decision for a saved event log and a 256-byte file of the eight registers, as an
/// offline enrolment workstation holds them. Prints the digest an enrolment line carries.
pub fn check_measured(log_path: &str, pcrs_path: &str) -> Result<()> {
    let log = read_bounded(open_input(log_path, "firmware event log")?,
                           measured::MAX_EVENT_LOG, "firmware event log")?;
    let pcrs: [u8; 256] = read_bounded(open_input(pcrs_path, "boot PCR file")?, 256, "boot PCR file")?
        .try_into()
        .map_err(|_| "boot PCR file must hold the eight SHA-256 registers, 256 bytes")?;
    measured::evidence(&log, &pcrs)
        .map_err(|reason| format!("boot enrolment requires a measured boot: {reason}"))?;
    println!("measured boot_pcr_sha256={}", hex(&hash(&pcrs, &[])));
    Ok(())
}
pub fn enrol_boot(path: &str) -> Result<()> {
    if unsafe { geteuid() } != 0 { return Err("boot enrolment requires root".into()); }
    if check(unsafe { al_secure_boot() })? != 1 {
        return Err("boot enrolment requires enabled Secure Boot".into());
    }
    let first = measured_boot_pcrs()?;
    let parent = Path::new(path).parent().ok_or("boot enrolment needs a parent directory")?;
    let dir = fs::metadata(parent)?;
    if !dir.is_dir() || dir.uid() != 0 || dir.mode() & 0o022 != 0 {
        return Err("boot enrolment parent must be root-owned and not writable by others".into());
    }
    // Lock a stable sibling, then inspect and replace the target while holding it.
    let lock_path = format!("{path}.lock");
    let lock = match OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&lock_path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => open_nofollow(&lock_path, true)?,
        Err(e) => return Err(e.into()),
    };
    let lock_meta = lock.metadata()?;
    if !lock_meta.is_file() || lock_meta.uid() != 0 || lock_meta.mode() & 0o077 != 0 {
        return Err("boot enrolment lock must be a root-only regular file".into());
    }
    check(unsafe { al_lock_wait(lock.as_raw_fd()) })?;
    let mut existing = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.uid() != 0 || meta.mode() & 0o077 != 0 {
                return Err("existing boot enrolment must be a root-only regular file".into());
            }
            read_boot_enrolment(path)?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e.into()),
    };
    let digest = hash(&first, &[]);
    if existing.contains(&digest) { return Ok(()); }
    if existing.len() == 64 { return Err("boot enrolment is full (64 digests)".into()); }
    existing.push(digest);
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let temporary = format!("{path}.{}.{}.tmp", std::process::id(), stamp);
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temporary)?;
        write!(file, "WAYBOOT01\n")?;
        for value in &existing { writeln!(file, "{}", hex(value))?; }
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() { let _ = fs::remove_file(&temporary); }
    result?;
    Ok(())
}
pub fn boot_pcr_digest(mask: u32, values: &[u8]) -> Option<[u8; 32]> {
    if mask & BOOT_PCR_MASK == 0 || values.len() != mask.count_ones() as usize * 32 {
        return None;
    }
    let mut selected = Vec::with_capacity(8 * 32);
    let mut at = 0;
    for i in 0..24 {
        if mask & (1 << i) != 0 {
            if BOOT_PCR_MASK & (1 << i) != 0 {
                selected.extend_from_slice(&values[at..at + 32]);
            }
            at += 32;
        }
    }
    Some(hash(&selected, &[]))
}
pub fn quote_clock(attest: &[u8]) -> Result<(u32, u64)> {
    // This endorsement-hierarchy key uses unobfuscated clockInfo and firmware
    // fields. A signing key under another hierarchy can obfuscate those fields.
    if attest.len() < 8 { return Err("short quote attestation".into()); }
    let signer = u16::from_be_bytes(attest[6..8].try_into()?) as usize;
    let extra_at = 8 + signer;
    if attest.len() < extra_at + 2 { return Err("short quote signer".into()); }
    let extra = u16::from_be_bytes(attest[extra_at..extra_at + 2].try_into()?) as usize;
    let clock = extra_at + 2 + extra;
    if attest.len() < clock + 25 { return Err("short quote clock".into()); }
    Ok((u32::from_be_bytes(attest[clock + 8..clock + 12].try_into()?),
        u64::from_be_bytes(attest[clock + 17..clock + 25].try_into()?)))
}
#[derive(Clone)]
pub struct Boot {
    pub id: [u8; 16],
    pub seq: u64,
    pub head: [u8; 32],
    pub pcr: u32,
    pub expected: [u8; 32],
    pub observed: [u8; 32],
    pub anchored: u64,
    pub anchors: u32,
    pub breaks: u32,
    pub missing: u64,
    pub dropped: u64,
    pub drop_subjects: BTreeMap<[u8; 16], u64>,
    pub unstated: u64,
    pub kernel_dropped: u64,
    pub checkpoints: u64,
    pub observations: u64,
    pub failures: u64,
    pub first_user: bool,
    pub link_unknown: bool,
    pub link_mismatch: bool,
    pub link_helper_actor: Option<[u8; 28]>,
    pub link_helper_ambiguous: bool,
    pub link: Vec<u8>,
    pub pending: u64,
    pub start: bool,
    pub closed: bool,
    pub anchor_unknown: bool,
    pub power_loss_tail: bool,
    pub torn_tail: bool,
    pub ak: Option<[u8; 256]>,
    pub quoted: u64,
    pub needs_quote: bool,
    pub pending_quote: Option<(u32, Vec<u8>, [u8; 32])>,
    pub pcr_mismatch: bool,
    pub reset_count: Option<u32>,
    pub firmware_version: Option<u64>,
    pub boot_pcr_digest: Option<[u8; 32]>,
    pub boot_pcr_moved: bool,
    /// A quote of this boot shows a register every measured boot extends at its reset value.
    pub boot_pcr_reset: bool,
    pub quote_mask: Option<u32>,
}
impl Boot {
    fn new(id: [u8; 16], link: Vec<u8>) -> Self {
        Self {
            id,
            seq: 0,
            head: [0; 32],
            pcr: 13,
            expected: [0; 32],
            observed: [0; 32],
            anchored: 0,
            anchors: 0,
            breaks: 0,
            missing: 0,
            dropped: 0,
            drop_subjects: BTreeMap::new(),
            unstated: 0,
            kernel_dropped: 0,
            checkpoints: 0,
            observations: 0,
            failures: 0,
            first_user: false,
            link_unknown: false,
            link_mismatch: false,
            link_helper_actor: None,
            link_helper_ambiguous: false,
            link,
            pending: 0,
            start: false,
            closed: false,
            anchor_unknown: false,
            power_loss_tail: false,
            torn_tail: false,
            ak: None,
            quoted: 0,
            needs_quote: false,
            pending_quote: None,
            pcr_mismatch: false,
            reset_count: None,
            firmware_version: None,
            boot_pcr_digest: None,
            boot_pcr_moved: false,
            boot_pcr_reset: false,
            quote_mask: None,
        }
    }
    pub fn complete(&self) -> bool {
        self.start && self.missing == 0 && self.first_user && !self.link_unknown &&
            !self.link_mismatch && !self.anchor_unknown && !self.power_loss_tail && !self.torn_tail
    }
}
#[derive(Default)]
pub struct History {
    pub boots: Vec<Boot>,
    pub tip: [u8; 32],
    pub recoveries: u64,
    pub ak: Option<[u8; 256]>,
    zero_tail_replay: Option<([u8; 16], u64)>,
    zero_tail_before_boot: bool,
    torn_tail_before_boot: bool,
}
impl History {
    pub fn last(&self) -> Option<&Boot> {
        self.boots.last()
    }
    pub fn next_link(&self) -> Vec<u8> {
        let mut p = LINK.to_vec();
        if let Some(b) = self.last() {
            p.extend_from_slice(&b.id);
            p.extend_from_slice(&b.seq.to_le_bytes());
            p.extend_from_slice(&b.head);
            p.extend_from_slice(&b.observed);
            p.extend_from_slice(&self.tip);
        } else {
            p.resize(128, 0);
        }
        p
    }
    fn select(&mut self, id: [u8; 16]) -> Result<()> {
        if self.last().is_some_and(|b| b.id == id) {
            return Ok(());
        }
        if self.boots.iter().any(|b| b.id == id) {
            return Err("boot appears twice out of order".into());
        }
        let link = self.next_link();
        let mut boot = Boot::new(id, link);
        if self.zero_tail_before_boot {
            boot.power_loss_tail = true;
            self.zero_tail_before_boot = false;
        }
        if self.torn_tail_before_boot {
            boot.torn_tail = true;
            self.torn_tail_before_boot = false;
        }
        self.boots.push(boot);
        Ok(())
    }
    pub fn accept(&mut self, f: &File, frame: Frame) -> Result<()> {
        let d = &frame.data;
        // Only the immediately following record can prove that the recovered
        // slots lost no kernel records from this boot.
        let zero_tail_replay = self.zero_tail_replay.take();
        // A complete PCRS can survive a crash before QUOTE. Its checkpoint
        // remains unquoted; the next frame starts an independent transition.
        if frame.kind != QUOTE {
            if let Some(b) = self.boots.last_mut() {
                if b.pending_quote.take().is_some() { b.needs_quote = false; }
            }
        }
        match frame.kind {
            RECORD => {
                if d.len() != 352 || u16at(d, 0) != 1 || u16at(d, 2) != 320 || u16at(d, 78) > 240 {
                    return Err("bad kernel record header".into());
                }
                let id: [u8; 16] = d[16..32].try_into().unwrap();
                self.select(id)?;
                let b = self.boots.last_mut().unwrap();
                let seq = u64at(d, 8);
                if seq != b.seq.checked_add(1).ok_or("sequence overflow")?
                    || hash(&b.head, &d[..320]) != d[320..]
                {
                    return Err(
                        format!("boot {} record {seq}: kernel chain break", hex(&id)).into(),
                    );
                }
                if zero_tail_replay == Some((id, seq)) {
                    b.power_loss_tail = false;
                }
                let kind = u32at(d, 4);
                let p = &d[80..80 + u16at(d, 78) as usize];
                match kind {
                    17 => {
                        // The link helper drops to AUDIT_READ|AUDIT_WRITE before EMIT.
                        // The kernel stamps this DROP and its later USER with the
                        // same subject, pid, uid and euid.
                        if !b.first_user && p.len() == 16 && u64at(p, 8) == 0x180 {
                            let candidate = actor(d);
                            if let Some(old) = b.link_helper_actor {
                                if old[..16] != candidate[..16] || old[20..] != candidate[20..] {
                                    b.link_helper_ambiguous = true;
                                }
                            }
                            // A restarted helper retains its subject and uid, but gets
                            // a new pid. The last such DROP precedes its first USER.
                            b.link_helper_actor = Some(candidate);
                        }
                    }
                    1 => {
                        if seq != 1 || p.len() != 80 {
                            return Err("bad CHAIN_START".into());
                        }
                        b.start = true;
                        b.pcr = u32at(p, 12);
                        if b.pcr >= 24 {
                            return Err("invalid start PCR".into());
                        }
                    }
                    2 => {
                        if p.len() != 88 || u32at(p, 12) != b.pcr {
                            return Err("bad ANCHOR".into());
                        }
                        let target = u64at(p, 0);
                        let index = u32at(p, 8);
                        let flags = u32at(p, 16);
                        let breaks = u32at(p, 20);
                        if target == 0
                            || target >= seq
                            || target <= b.anchored
                            || index <= b.anchors
                            || flags > 1
                        {
                            return Err("anchor sequence break".into());
                        }
                        if b.missing == 0
                            && (index != b.anchors + 1
                                || (index == 1 && (flags != 1 || breaks != 0))
                                || (index > 1
                                    && (breaks != b.breaks + flags
                                        || (flags == 0 && p[24..56] != b.expected))))
                        {
                            return Err("anchor history/base/break count mismatch".into());
                        }
                        if index == 1 && p[24..56] != [0; 32] {
                            b.anchor_unknown = true;
                        }
                        match prior_hash(f, frame.index, &id, target)? {
                            Some(h) if hash(&p[24..56], &h) == p[56..88] => (),
                            Some(_) => {
                                return Err("PCR extension does not match covered record".into())
                            }
                            None if b.missing > 0 => b.anchor_unknown = true,
                            None => return Err("anchor target absent without gap".into()),
                        }
                        b.expected.copy_from_slice(&p[56..88]);
                        b.anchored = target;
                        b.anchors = index;
                        b.breaks = breaks;
                    }
                    3 => {
                        if p.len() != 16 {
                            return Err("bad ANCHOR_FAILED".into());
                        }
                        b.failures += 1;
                    }
                    4 => {
                        if p.len() != 32 {
                            return Err("bad kernel GAP".into());
                        }
                        let count = u64at(p, 0);
                        b.dropped = b
                            .dropped
                            .checked_add(count)
                            .ok_or("gap count overflow")?;
                        let subject: [u8; 16] = d[40..56].try_into().unwrap();
                        let total = b.drop_subjects.entry(subject).or_default();
                        *total = total.checked_add(count).ok_or("subject gap count overflow")?;
                    }
                    256 => {
                        if !b.first_user {
                            let from_helper = !b.link_helper_ambiguous &&
                                b.link_helper_actor == Some(actor(d));
                            if p != b.link {
                                if p.len() == 128 && p.starts_with(LINK) && from_helper {
                                    b.link_mismatch = true;
                                } else {
                                    // Another AUDIT_WRITE holder may win the startup race.
                                    b.link_unknown = true;
                                }
                            } else if b.link_helper_ambiguous ||
                                (b.link_helper_actor.is_some() && !from_helper) {
                                b.link_unknown = true;
                            }
                            b.first_user = true;
                        }
                    }
                    _ => (),
                }
                if seq == 1 && kind != 1 {
                    return Err("boot does not start with CHAIN_START".into());
                }
                if kind != 2 && kind != 3 {
                    b.pending = seq;
                }
                b.seq = seq;
                b.head.copy_from_slice(&d[320..]);
                b.closed = false;
                b.needs_quote = false;
            }
            GAP => {
                if d.len() != 200 {
                    return Err("bad collector GAP".into());
                }
                let st = Status(d[8..].try_into().unwrap());
                st.validate()?;
                self.select(st.boot())?;
                let b = self.boots.last_mut().unwrap();
                let from = u64at(d, 0);
                if from != b.seq + 1 || st.oldest() <= from {
                    return Err("invalid lost-record interval".into());
                }
                b.missing += st.oldest() - from;
                b.seq = st.oldest() - 1;
                b.head.copy_from_slice(&st.0[128..160]);
                b.pcr = u32at(&st.0, 16);
                b.unstated = u64at(&st.0, 88);
                b.kernel_dropped = u64at(&st.0, 80);
                b.closed = false;
                b.needs_quote = false;
            }
            CHECKPOINT => {
                if d.len() != 232 {
                    return Err("bad checkpoint".into());
                }
                let st = Status(d[..192].try_into().unwrap());
                st.validate()?;
                let b = self.boots.last_mut().ok_or("checkpoint before chain")?;
                if st.boot() != b.id
                    || st.head() != b.seq
                    || st.0[96..128] != b.head
                    || u32at(&st.0, 16) != b.pcr
                    || (b.missing == 0 && (u64at(&st.0, 56) != b.anchored
                        || u64at(&st.0, 64) != b.anchors as u64
                        || u64at(&st.0, 72) != b.breaks as u64
                        || st.0[160..192] != b.expected))
                {
                    return Err("checkpoint disagrees with kernel records".into());
                }
                if b.missing > 0 {
                    // The gap may contain ANCHOR records. Status can recover
                    // the cursor, but never restore a fully intact verdict.
                    b.anchored = u64at(&st.0, 56);
                    b.anchors = u64at(&st.0, 64).try_into()?;
                    b.breaks = u64at(&st.0, 72).try_into()?;
                    b.expected.copy_from_slice(&st.0[160..192]);
                    b.anchor_unknown = true;
                }
                let total = u64at(&st.0, 80);
                b.unstated = u64at(&st.0, 88);
                if total < b.kernel_dropped {
                    return Err("kernel dropped count went backwards".into());
                }
                b.kernel_dropped = total;
                if total < b.dropped
                    || b.unstated > total
                    || (b.missing == 0 && total != b.dropped + b.unstated)
                {
                    return Err("checkpoint disagrees with kernel drop counts".into());
                }
                if u32at(d, 224) == 0 {
                    b.observed.copy_from_slice(&d[192..224]);
                    if b.observed != b.expected {
                        b.pcr_mismatch = true;
                    } else if b.anchors > 0 && u32at(&st.0, 12) == 2 {
                        b.observations += 1;
                    }
                }
                let reason = u32at(d, 228);
                if reason > 1 {
                    return Err("bad checkpoint reason".into());
                }
                b.closed = reason == 1;
                b.checkpoints += 1;
                b.needs_quote = u32at(d, 224) == 0 && u32at(&st.0, 12) == 2 && !b.pcr_mismatch;
            }
            KEY => {
                let b = self.boots.last_mut().ok_or("attestation key before boot")?;
                if d.len() != 256 || b.ak.is_some() || d.iter().all(|v| *v == 0) {
                    return Err("invalid or duplicate attestation key".into());
                }
                let key = d.as_slice().try_into().unwrap();
                b.ak = Some(key);
                self.ak = Some(key);
            }
            PCRS => {
                let b = self.boots.last_mut().ok_or("PCRs before boot")?;
                if !b.needs_quote || b.ak.is_none() || d.len() < 36 {
                    return Err("PCR snapshot without quotable checkpoint".into());
                }
                let mask = u32at(d, 0);
                if mask >> 24 != 0 || mask & (1 << b.pcr) == 0 ||
                    d.len() != 4 + mask.count_ones() as usize * 32 {
                    return Err("invalid quote PCR selection".into());
                }
                let offset = 4 + (mask & ((1u32 << b.pcr) - 1)).count_ones() as usize * 32;
                if d[offset..offset + 32] != b.expected {
                    return Err("quote audit PCR does not match replayed chain".into());
                }
                b.pending_quote = Some((mask, d[4..].to_vec(), frame.tip));
            }
            QUOTE => {
                if self.boots.is_empty() { return Err("quote before boot".into()); }
                let current_key = self.boots.last().and_then(|b| b.ak);
                let prior_reset = self.boots[..self.boots.len() - 1].iter().rev()
                    .filter(|old| old.ak == current_key).find_map(|old| old.reset_count);
                let b = self.boots.last_mut().ok_or("quote before boot")?;
                let key = b.ak.ok_or("quote without attestation key")?;
                let (mask, values, tip) = b.pending_quote.take().ok_or("quote without PCR snapshot")?;
                if d.len() < 6 + 256 || u32at(d, 0) != mask {
                    return Err("bad quote frame".into());
                }
                let len = u16at(d, 4) as usize;
                if len > 160 || d.len() != 6 + len + 256 {
                    return Err("bad quote attestation size".into());
                }
                let nonce = hash(b"WAYQUOTE01", &tip);
                check(unsafe { al_verify_quote(key.as_ptr(), d[6..].as_ptr(), len as u16,
                    d[6 + len..].as_ptr(), nonce.as_ptr(), mask, values.as_ptr(),
                    mask.count_ones()) }).map_err(|_| "quote signature, nonce or PCR digest mismatch")?;
                let (reset, firmware) = quote_clock(&d[6..6 + len])?;
                if b.reset_count.is_some_and(|old| old != reset) ||
                    b.firmware_version.is_some_and(|old| old != firmware) {
                    return Err("quote reset count or firmware changed within boot".into());
                }
                if b.reset_count.is_none() && prior_reset.is_some_and(|old| reset <= old) {
                    return Err("quote reset count did not advance across boots".into());
                }
                b.reset_count = Some(reset);
                b.firmware_version = Some(firmware);
                let audit_mask = 1u32 << b.pcr;
                if mask != audit_mask && (b.pcr != 13 || mask != audit_mask | BOOT_PCR_MASK) {
                    return Err("quote PCR selection is not audit-only or the Secure Boot set".into());
                }
                if b.quote_mask.is_some_and(|old| old != mask) {
                    return Err("quote PCR selection changed within boot".into());
                }
                b.quote_mask = Some(mask);
                if measured::reset_register(mask, &values).is_some() { b.boot_pcr_reset = true; }
                if let Some(digest) = boot_pcr_digest(mask, &values) {
                    if b.boot_pcr_digest.is_some_and(|old| old != digest) {
                        b.boot_pcr_moved = true;
                    } else {
                        b.boot_pcr_digest = Some(digest);
                    }
                } else if b.boot_pcr_digest.is_some() {
                    return Err("quote dropped boot-chain PCRs within boot".into());
                }
                b.quoted += 1;
                b.needs_quote = false;
            }
            RECOVERY => {
                self.recoveries += 1;
                if d.len() == 24 && d.starts_with(b"WALZERO1") {
                    if let Some(b) = self.boots.last_mut() {
                        b.power_loss_tail = true;
                        self.zero_tail_replay = Some((b.id, b.seq.checked_add(1)
                            .ok_or("sequence overflow")?));
                    } else {
                        // A first batch can be lost before CHAIN_START survives.
                        // Attribute that uncertainty to the next visible boot.
                        self.zero_tail_before_boot = true;
                    }
                } else if matches!(d.len(), 36 | 40) {
                    if let Some(b) = self.boots.last_mut() {
                        b.torn_tail = true;
                    } else {
                        self.torn_tail_before_boot = true;
                    }
                }
            }
            _ => return Err("unknown journal frame type".into()),
        }
        self.tip = frame.tip;
        Ok(())
    }
}
pub fn load(f: &File, allow_tail: bool) -> Result<(History, u64, [u8; 32], Vec<u8>)> {
    load_with_repair(f, allow_tail, None)
}
pub fn load_with_repair(f: &File, allow_tail: bool, forced_tail_at: Option<u64>)
    -> Result<(History, u64, [u8; 32], Vec<u8>)> {
    let mut h = History::default();
    let (n, tip, tail) = walk(f, |r| h.accept(f, r), allow_tail, forced_tail_at)?;
    Ok((h, n, tip, tail))
}
#[derive(Debug, PartialEq)]
enum LiveDecision {
    Retry,
    Fail(&'static str),
    // The running collector stayed behind the kernel head for the whole wait and
    // the kernel's own state shows nothing wrong. Never a pass: exit LIVE_LAG_EXIT
    // when nothing else weakens or refuses the journal. `anchored`: the kernel has
    // extended the register this boot; `failing`: its last extension failed;
    // `breaks` and `drops`: the kernel counts anchor breaks or dropped events the
    // journal has not reached, which a caught-up journal would record as weak.
    Lag { anchored: bool, failing: bool, breaks: bool, drops: bool },
    // As Lag, but the register differs from what the kernel expects. An extension
    // between the two status reads looks like this for a moment; run() samples
    // again and refuses if it stays.
    LagMismatch,
    Ready { matches: bool, ok: bool },
}
const LIVE_IDLE: Duration = Duration::from_secs(5);
const LIVE_MAX: Duration = Duration::from_secs(60);
/// Exit status of a live check that ended inconclusive because of collector lag. Anyone who
/// can add audit records can cause it, or a moving-chain failure, until LIVE_MAX; never a pass.
pub const LIVE_LAG_EXIT: i32 = 3;
pub const LIVE_LAG_REASON: &str = "inconclusive: collector lag: the collector did not catch up with the kernel head";
const LIVE_MISMATCH_SAMPLES: u32 = 10;
const WAY_AUDIT_ANCHORED: u32 = 2;
const WAY_AUDIT_ANCHOR_FAILING: u32 = 3;
/// What the kernel's status shows that the journal has not reached, caught up or not: its last
/// TPM extension failed, it counts more anchor breaks or dropped events than the journal, or
/// it has dropped events that no GAP record states yet (dropped_unstated: the kernel counts a
/// rate-limited event without appending a record, so the head does not move and a caught-up
/// journal cannot hold them either).
#[derive(Debug, Default, Clone, Copy, PartialEq)]
struct Unreached { failing: bool, breaks: bool, drops: bool }
fn kernel_unreached(last: &Boot, st: &Status) -> Unreached {
    let journal_dropped = last.kernel_dropped.max(last.dropped + last.unstated);
    Unreached {
        failing: u32at(&st.0, 12) == WAY_AUDIT_ANCHOR_FAILING,
        breaks: u64at(&st.0, 72) > u64::from(last.breaks),
        drops: u64at(&st.0, 80) > journal_dropped || u64at(&st.0, 88) > 0,
    }
}
/// A lagging journal is a prefix of the kernel's history, so its own head and PCR cannot be
/// compared. The kernel's anchor count and expected register value still must agree with it.
fn lag_decision(last: &Boot, st: &Status, pcr_rc: i32, value: &[u8; 32]) -> LiveDecision {
    let kernel_anchors = u64at(&st.0, 64);
    let state = u32at(&st.0, 12);
    if kernel_anchors < u64::from(last.anchors) {
        return LiveDecision::Fail("live anchor count is below the journal's: log is not this boot's history");
    }
    if last.anchors > 0 && kernel_anchors == u64::from(last.anchors) && st.0[160..192] != last.expected {
        return LiveDecision::Fail("journal anchor disagrees with the kernel's expected PCR: rewritten history");
    }
    // Both counters only grow within a boot. A journal ahead of the kernel was rewritten.
    if u64at(&st.0, 72) < u64::from(last.breaks) {
        return LiveDecision::Fail("live anchor break count is below the journal's: rewritten history");
    }
    if state == WAY_AUDIT_ANCHORED {
        if pcr_rc < 0 { return LiveDecision::Fail("live TPM read failed"); }
        if value[..] != st.0[160..192] { return LiveDecision::LagMismatch; }
    }
    let Unreached { failing, breaks, drops } = kernel_unreached(last, st);
    LiveDecision::Lag { anchored: kernel_anchors > 0, failing, breaks, drops }
}
type LiveProgress = ([u8; 16], u64, u64);
struct LiveWait {
    started: Instant,
    last_progress: Instant,
    previous: Option<LiveProgress>,
}
impl LiveWait {
    fn new(now: Instant) -> Self {
        Self { started: now, last_progress: now, previous: None }
    }
    fn can_retry(&mut self, now: Instant, progress: Option<LiveProgress>) -> bool {
        if now.saturating_duration_since(self.started) >= LIVE_MAX { return false; }
        if let Some(current) = progress {
            if self.previous.is_some_and(|previous|
                current.0 != previous.0 || current.1 > previous.1 || current.2 > previous.2) {
                self.last_progress = now;
            }
            self.previous = Some(current);
        }
        now.saturating_duration_since(self.last_progress) < LIVE_IDLE
    }
    fn remaining(&self, now: Instant) -> Duration {
        LIVE_MAX.saturating_sub(now.saturating_duration_since(self.started))
            .min(LIVE_IDLE.saturating_sub(now.saturating_duration_since(self.last_progress)))
    }
}
fn live_decision(last: &Boot, before: &Status, after: &Status,
                 pcr_rc: i32, value: &[u8; 32], collector_running: bool,
                 can_retry: bool) -> LiveDecision {
    if before != after {
        return if can_retry { LiveDecision::Retry } else {
            LiveDecision::Fail("live chain moved during verification; quiesce writers and retry")
        };
    }
    if before.boot() != last.id { return LiveDecision::Fail("log is from another boot"); }
    // The kernel's dropped count covers every GAP it wrote, including those after the last
    // checkpoint (which leave last.kernel_dropped behind): a journal stating more was rewritten.
    let kernel_dropped = u64at(&before.0, 80);
    if kernel_dropped < last.kernel_dropped || kernel_dropped < last.dropped {
        return LiveDecision::Fail("live dropped count is below the journal's: rewritten history");
    }
    if !can_retry && collector_running && before.head() > last.seq {
        return lag_decision(last, before, pcr_rc, value);
    }
    // These are transient only while the journal writer still owns its lock.
    if can_retry && before.head() > last.seq && collector_running {
        return LiveDecision::Retry;
    }
    if can_retry && last.pending > last.anchored && collector_running {
        return LiveDecision::Retry;
    }
    if can_retry && pcr_rc == 0 && value != &last.expected &&
        crate::collect::anchor_in_flight(u32at(&before.0, 12), last.pending, last.anchored) {
        return LiveDecision::Retry;
    }
    let mut matches = false;
    let mut ok = false;
    if last.anchors > 0 {
        if pcr_rc < 0 { return LiveDecision::Fail("live TPM read failed"); }
        if value != &last.expected && !last.pcr_mismatch {
            if crate::collect::anchor_in_flight(u32at(&before.0, 12), last.pending, last.anchored) {
                return if can_retry { LiveDecision::Retry } else {
                    LiveDecision::Fail("live chain moved while an anchor is pending; retry")
                };
            }
            return LiveDecision::Fail("live TPM mismatch: truncation or rewritten history");
        }
        matches = value == &last.expected;
        ok = matches && last.complete() && last.breaks == 0 && last.failures == 0 &&
            last.pending <= last.anchored && !last.pcr_mismatch;
    }
    if before.head() != last.seq || before.0[96..128] != last.head {
        return LiveDecision::Fail("live head mismatch: log truncated or stale (including unanchored suffix)");
    }
    LiveDecision::Ready { matches, ok }
}
fn live_error(reason: &str, last: &Boot, before: &Status, pcr_rc: i32,
              value: &[u8; 32]) -> Box<dyn std::error::Error> {
    format!("{reason}; journal_seq={} kernel_head={} pending={} anchored={} expected_pcr={} live_pcr={} pcr_rc={}",
        last.seq, before.head(), last.pending, last.anchored, hex(&last.expected), hex(value), pcr_rc).into()
}
fn verdict_error(reason: &str, live_sample: Option<&(Status, i32, [u8; 32], LiveDecision)>,
                 last: &Boot) -> Box<dyn std::error::Error> {
    if let Some((before, rc, value, _)) = live_sample {
        live_error(reason, last, before, *rc, value)
    } else {
        reason.into()
    }
}
fn note_reason(reasons: &mut Vec<&'static str>, reason: &'static str) {
    if !reasons.contains(&reason) { reasons.push(reason); }
}
fn key_trust(key: Option<[u8; 256]>, live_key: Option<[u8; 256]>,
             pins: Option<&[[u8; 32]]>) -> (bool, Option<&'static str>) {
    let pinned = key.is_some_and(|value| pins.is_some_and(|set| set.contains(&hash(&value, &[]))));
    let mismatch = pins.is_some() && key.is_some() && !pinned;
    let trusted = key.is_some_and(|value| (live_key == Some(value) || pinned) && !mismatch);
    (trusted, mismatch.then_some("attestation key does not match supplied pin"))
}
/// What a live check reads from the running system. Tests supply their own.
pub(crate) trait LiveSource {
    fn status(&self) -> Result<Status>;
    fn pcr(&self, index: u32) -> (i32, [u8; 32]);
    /// 1 running, 0 not, a negative errno when the probe failed.
    fn collector_running(&self, journal: &File) -> i32;
    fn ak_public(&self, out: &mut [u8; 256]) -> i32;
    fn secure_boot(&self) -> Result<bool>;
    fn now(&self) -> Instant { Instant::now() }
    fn sleep(&self, d: Duration) { sleep(d) }
}
struct KernelLive(File);
impl LiveSource for KernelLive {
    fn status(&self) -> Result<Status> { Status::get(&self.0) }
    fn pcr(&self, index: u32) -> (i32, [u8; 32]) { pcr(index) }
    fn collector_running(&self, journal: &File) -> i32 {
        unsafe { al_collector_running(journal.as_raw_fd()) }
    }
    fn ak_public(&self, out: &mut [u8; 256]) -> i32 { unsafe { al_ak_public(out.as_mut_ptr()) } }
    fn secure_boot(&self) -> Result<bool> { Ok(check(unsafe { al_secure_boot() })? == 1) }
}
pub fn run(path: &str, live: bool, pins: Option<&[[u8; 32]]>,
           enrolment_path: Option<&str>, require_quoted: bool, require_enrolled: bool) -> Result<i32> {
    let enrolment = enrolment_path.map(read_boot_enrolment).transpose()?;
    match std::fs::symlink_metadata(format!("{path}.repair")) {
        Ok(_) => return Err("unfinished journal repair; restart collector".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    let file = File::open(path)?;
    let source = if live { Some(KernelLive(File::open("/dev/way")?)) } else { None };
    run_with(&file, source.as_ref().map(|s| s as &dyn LiveSource), pins, enrolment.as_ref(),
             require_quoted, require_enrolled)
}
/// Exit statuses: 0 verified, 2 incomplete or unattested, LIVE_LAG_EXIT when collector lag is
/// the only reason the live check did not verify; an error (exit 1) for every refusal.
pub(crate) fn run_with(file: &File, source: Option<&dyn LiveSource>, pins: Option<&[[u8; 32]]>,
                       enrolment: Option<&Vec<[u8; 32]>>, require_quoted: bool,
                       require_enrolled: bool) -> Result<i32> {
    let live = source.is_some();
    let mut wait = LiveWait::new(source.map_or_else(Instant::now, |s| s.now()));
    let mut backoff = Duration::from_millis(20);
    let mut mismatch_samples = 0;
    let (mut h, mut frames, mut tip, _) = load(file, false)?;
    let mut first_sample = true;
    let (h, sample) = loop {
        if !first_sample {
            (frames, tip) = walk_since(file, frames, tip, |r| h.accept(file, r))?;
        }
        first_sample = false;
        let last = h.last().ok_or("empty log")?;
        let Some(dev) = source else { break (h, None); };
        let before = dev.status()?;
        let (rc, value) = dev.pcr(last.pcr);
        let after = dev.status()?;
        let running = if before.boot() == last.id && after.boot() == last.id &&
            (before.head().max(after.head()) > last.seq || last.pending > last.anchored) {
            let result = dev.collector_running(file);
            if result < 0 {
                return Err(live_error(&format!("collector lock probe failed: {}",
                    std::io::Error::from_raw_os_error(-result)), last, &before, rc, &value));
            }
            result == 1
        } else { false };
        let progress = running.then_some((last.id, last.seq, last.anchored));
        let mut decision = live_decision(last, &before, &after, rc, &value, running,
            wait.can_retry(dev.now(), progress));
        if decision == LiveDecision::LagMismatch {
            mismatch_samples += 1;
            if mismatch_samples < LIVE_MISMATCH_SAMPLES {
                dev.sleep(Duration::from_millis(100));
                continue;
            }
            decision = LiveDecision::Fail(
                "live TPM mismatch: the register holds what the kernel's chain did not extend");
        }
        if decision != LiveDecision::Retry { break (h, Some((before, rc, value, decision))); }
        eprintln!("way-auditlog: live check retrying; journal_seq={} kernel_head={} pending={} anchored={}",
            last.seq, before.head(), last.pending, last.anchored);
        dev.sleep(backoff.min(wait.remaining(dev.now())));
        backoff = (backoff * 2).min(Duration::from_millis(500));
    };
    // A writer with disk access might have changed an already read prefix
    // during the wait. Recheck that exact prefix once; a concurrent append
    // cannot turn a settled verdict into a torn-frame refusal.
    if live {
        let mut checked = History::default();
        let checked_tip = walk_prefix(file, frames, |r| checked.accept(file, r))?;
        if checked_tip != tip { return Err("journal changed during live verification".into()); }
    }
    let last = h.last().ok_or("empty log")?;
    let mut live_ok = false;
    let mut live_matches = false;
    let mut live_key: Option<[u8; 256]> = None;
    let mut live_key_reason = None;
    let mut live_key_error = None;
    let mut secure_boot = false;
    let mut lag = None;
    let mut unreached = Unreached::default();
    if let Some(dev) = source {
        secure_boot = dev.secure_boot()?;
        let (before, rc, value, decision) = sample.as_ref().ok_or("missing live sample")?;
        if let LiveDecision::Fail(reason) = decision {
            return Err(live_error(reason, last, before, *rc, value));
        }
        if let LiveDecision::Lag { anchored, failing, breaks, drops } = decision {
            lag = Some(*anchored);
            unreached = Unreached { failing: *failing, breaks: *breaks, drops: *drops };
        }
        if let Some(saved) = last.ak {
            let mut current = [0u8; 256];
            let key_rc = dev.ak_public(&mut current);
            if key_rc < 0 || current != saved {
                let reason = if key_rc < 0 { "live attestation key read failed" }
                    else { "attestation key changed from live TPM" };
                live_key_reason = Some(reason);
                live_key_error = Some(if key_rc < 0 {
                    format!("{reason}: {}", std::io::Error::from_raw_os_error(-key_rc))
                } else { reason.to_string() });
            } else { live_key = Some(current); }
        }
        if let LiveDecision::Ready { matches, ok } = decision {
            live_matches = *matches;
            live_ok = *ok;
            unreached = kernel_unreached(last, before);
        }
    }
    // Lag explains only what a caught-up collector would have recorded. Everything that would
    // weaken or refuse the journal without lag is judged first.
    let mut evidence_degraded = false;
    let mut degraded_reasons = Vec::new();
    if let Some(reason) = live_key_reason {
        evidence_degraded = true;
        note_reason(&mut degraded_reasons, reason);
    }
    // What the kernel shows beyond the journal weakens a lagging and a caught-up journal alike.
    if unreached.failing {
        evidence_degraded = true;
        note_reason(&mut degraded_reasons, "the kernel's last TPM extension failed");
    }
    if unreached.breaks {
        evidence_degraded = true;
        note_reason(&mut degraded_reasons, "the kernel counts anchor breaks the journal has not reached");
    }
    if unreached.drops {
        evidence_degraded = true;
        note_reason(&mut degraded_reasons, "the kernel dropped events the journal has not reached");
    }
    if let Some(anchored) = lag {
        if !anchored {
            evidence_degraded = true;
            note_reason(&mut degraded_reasons, "current boot has no anchored checkpoint");
        }
    } else if live && !live_ok {
        if last.anchors == 0 { note_reason(&mut degraded_reasons, "current boot has no anchored checkpoint"); }
        if last.anchors > 0 && !live_matches {
            note_reason(&mut degraded_reasons, "live PCR does not match journal");
        }
        if last.pending > last.anchored {
            note_reason(&mut degraded_reasons, "journal anchor confirmation is pending");
        }
    }
    let mut quote_required_missing = false;
    let mut enrolled_required_missing = false;
    let mut quote_coverage_missing = false;
    for (i, b) in h.boots.iter().enumerate() {
        let active = live && i + 1 == h.boots.len();
        let (key_trusted, pin_reason) = key_trust(b.ak, live_key, pins);
        // An enrolled digest of registers that were never extended binds nothing: such a
        // boot is not called quoted, whoever wrote the enrolment.
        let boot_pcr_trusted = !b.boot_pcr_reset &&
            if secure_boot || b.boot_pcr_digest.is_some() || enrolment.is_some() {
            b.boot_pcr_digest.is_some_and(|digest| enrolment.as_ref().is_some_and(|set| set.contains(&digest)))
        } else { true };
        // With no enrolment, live verification retains its kernel/TPM verdict
        // across boots. Offline archives and explicitly wrong files remain weak.
        // The collector quotes the boot-chain PCRs on every Secure Boot boot
        // (collect.rs), so an active boot under live Secure Boot whose quote lacks
        // them contradicts what was read, with or without an enrolment.
        let secure_quote_lacks_boot_pcrs = active && secure_boot && b.boot_pcr_digest.is_none();
        if b.boot_pcr_reset {
            evidence_degraded = true;
            note_reason(&mut degraded_reasons, "quoted boot-chain PCRs show a boot that was not measured");
        } else if b.quoted > 0 && !boot_pcr_trusted &&
            (!live || enrolment.is_some() || secure_quote_lacks_boot_pcrs) {
            evidence_degraded = true;
            if b.boot_pcr_digest.is_some() {
                note_reason(&mut degraded_reasons, "boot PCR digest is absent from supplied enrolment");
            } else {
                note_reason(&mut degraded_reasons, "quoted boot has no boot PCR digest");
            }
        }
        if let Some(reason) = pin_reason {
            evidence_degraded = true;
            note_reason(&mut degraded_reasons, reason);
        }
        let quoted_prefix = key_trusted && boot_pcr_trusted && b.complete() && b.quoted > 0 &&
            b.quoted == b.checkpoints && b.breaks == 0 && b.failures == 0 &&
            !b.pcr_mismatch && !b.boot_pcr_moved &&
            b.kernel_dropped == 0 && b.dropped == 0 &&
            b.unstated == 0 && (b.closed || active);
        let fully_quoted = quoted_prefix && b.pending <= b.anchored;
        let anchored = if fully_quoted && (!active || live_ok) {
            "quoted"
        } else if active && live_ok {
            "live"
        } else if active && live_matches {
            "live-partial"
        } else if b.observations > 0 {
            "recorded-unquoted"
        } else {
            "none"
        };
        // A pending anchor can follow a verified quote in the active prefix. When the
        // collector is still behind at the retry cap, only that unfinished suffix is
        // unknown; a missing quote for an already recorded checkpoint is not excused.
        let quoted = anchored == "quoted" || (lag.is_some() && active && quoted_prefix);
        if !quoted { quote_required_missing = true; }
        if !fully_quoted { quote_coverage_missing = true; }
        if !quoted || b.boot_pcr_digest.is_none() || !boot_pcr_trusted {
            enrolled_required_missing = true;
        }
        let link = if !b.first_user || b.link_unknown { "unknown" }
            else if b.link_mismatch { "mismatch" } else { "ok" };
        println!("boot={} intact={} anchored={} records={} gaps={} dropped={} unstated={} breaks={} anchor_failures={} checkpoints={} quotes={} pcr_mismatch={} boot_pcr_moved={} reset_count={} boot_key_sha256={} boot_pcr_sha256={} shutdown={} link={}",
            hex(&b.id), if b.complete() {"yes"} else {"partial"}, anchored, b.seq,
            b.missing, b.kernel_dropped.max(b.dropped+b.unstated), b.unstated, b.breaks, b.failures,
            b.checkpoints, b.quoted, b.pcr_mismatch, b.boot_pcr_moved,
            b.reset_count.map_or_else(|| "none".to_string(), |n| n.to_string()),
            b.ak.map_or_else(|| "none".to_string(), |key| hex(&hash(&key, &[]))),
            b.boot_pcr_digest.map_or_else(|| "none".to_string(), |v| hex(&v)),
            b.closed, link);
        for (subject, count) in &b.drop_subjects {
            let id = u64at(subject, 0);
            let uid = u32at(subject, 8);
            let flags = u32at(subject, 12);
            println!("drop_subject id={id} uid={uid} flags={flags} dropped={count} pool={}",
                id == 0 && flags & 1 != 0);
        }
        if b.missing > 0
            || b.kernel_dropped > 0
            || b.dropped > 0
            || b.unstated > 0
            || b.breaks > 0
            || b.failures > 0
            || b.pcr_mismatch
            || b.boot_pcr_moved
            || !b.complete()
        {
            evidence_degraded = true;
            if b.missing > 0 { note_reason(&mut degraded_reasons, "journal has missing records"); }
            if b.kernel_dropped > 0 || b.dropped > 0 || b.unstated > 0 {
                note_reason(&mut degraded_reasons, "journal has dropped or unstated records");
            }
            if b.breaks > 0 { note_reason(&mut degraded_reasons, "journal has chain breaks"); }
            // A failed extension may leave no break (a failed first anchor, then a good one):
            // the register missed an extension the chain recorded, in every mode.
            if b.failures > 0 {
                note_reason(&mut degraded_reasons, "journal records failed TPM anchor extensions");
            }
            if b.pcr_mismatch { note_reason(&mut degraded_reasons, "journal records a PCR mismatch"); }
            if b.boot_pcr_moved { note_reason(&mut degraded_reasons, "boot PCRs moved during verification"); }
            if b.power_loss_tail { note_reason(&mut degraded_reasons, "power-loss tail recovered"); }
            if b.torn_tail { note_reason(&mut degraded_reasons, "torn WAL tail recovered"); }
            if !b.complete() { note_reason(&mut degraded_reasons, "journal chain or boot link is incomplete"); }
        }
    }
    // Evidence is gathered above. Mode and requirements map that evidence to one exit
    // policy here, so a live anchor cannot erase a contradictory quote or key.
    let degraded = evidence_degraded || (live && !live_ok && lag.is_none()) ||
        (!live && quote_coverage_missing);
    if !live && quote_coverage_missing {
        note_reason(&mut degraded_reasons, "trusted quoted coverage is missing");
    }
    if last.quoted == last.checkpoints {
        if let Some(reason) = live_key_error {
            return Err(verdict_error(&reason, sample.as_ref(), last));
        }
    }
    println!(
        "way-auditlog: {} boots={} recoveries={} ak_sha256={}",
        if degraded {
            "INCOMPLETE/UNATTESTED"
        } else if lag.is_some() {
            "INCONCLUSIVE"
        } else {
            "VERIFIED"
        },
        h.boots.len(),
        h.recoveries,
        h.ak.map(|key| hex(&hash(&key, &[]))).unwrap_or_else(|| "none".to_string())
    );
    if degraded && lag.is_some() { note_reason(&mut degraded_reasons, "collector lag"); }
    if lag.is_some() && !degraded {
        // The verdict itself, on stdout with the summary line it explains.
        let (before, rc, value, _) = sample.as_ref().ok_or("missing live sample")?;
        println!("way-auditlog: {}", live_error(LIVE_LAG_REASON, last, before, *rc, value));
    }
    if degraded && !degraded_reasons.is_empty() {
        let reason = format!("verification incomplete/unattested: {}", degraded_reasons.join("; "));
        if live {
            let (before, rc, value, _) = sample.as_ref().ok_or("missing live sample")?;
            eprintln!("way-auditlog: {}", live_error(&format!("live {reason}"),
                last, before, *rc, value));
        } else {
            eprintln!("way-auditlog: {reason}");
        }
    }
    if require_quoted && quote_required_missing {
        return Err(verdict_error("required quoted coverage is missing",
            sample.as_ref(), last));
    }
    if require_enrolled && enrolled_required_missing {
        return Err(verdict_error("required enrolled quoted coverage is missing",
            sample.as_ref(), last));
    }
    Ok(if degraded { 2 } else if lag.is_some() { LIVE_LAG_EXIT } else { 0 })
}
#[cfg(test)]
mod live_tests {
    use super::*;

    fn fixture() -> (Boot, Status) {
        let mut boot = Boot::new([1; 16], Vec::new());
        boot.seq = 10;
        boot.head = [3; 32];
        boot.expected = [2; 32];
        boot.anchors = 1;
        boot.pending = 10;
        boot.anchored = 10;
        boot.start = true;
        boot.first_user = true;
        let mut status = Status([0; 192]);
        status.0[12..16].copy_from_slice(&1u32.to_le_bytes());
        status.0[24..40].copy_from_slice(&boot.id);
        status.0[40..48].copy_from_slice(&boot.seq.to_le_bytes());
        status.0[96..128].copy_from_slice(&boot.head);
        (boot, status)
    }

    #[test]
    fn stale_running_collector_waits_then_verifies() {
        let (mut boot, mut status) = fixture();
        status.0[40..48].copy_from_slice(&11u64.to_le_bytes());
        assert_eq!(live_decision(&boot, &status, &status, 0, &[4; 32], true, true), LiveDecision::Retry);
        boot.seq = 11;
        status.0[40..48].copy_from_slice(&boot.seq.to_le_bytes());
        assert_eq!(live_decision(&boot, &status, &status, 0, &boot.expected, true, true),
            LiveDecision::Ready { matches: true, ok: true });
    }

    #[test]
    fn stale_stopped_collector_gets_existing_failure() {
        let (boot, mut status) = fixture();
        status.0[40..48].copy_from_slice(&11u64.to_le_bytes());
        assert_eq!(live_decision(&boot, &status, &status, 0, &[4; 32], false, true),
            LiveDecision::Fail("live TPM mismatch: truncation or rewritten history"));
        assert_eq!(live_decision(&boot, &status, &status, 0, &[4; 32], false, false),
            LiveDecision::Fail("live TPM mismatch: truncation or rewritten history"));
    }

    #[test]
    fn progressing_collector_extends_idle_window_but_not_hard_cap() {
        let start = Instant::now();
        let id = [1; 16];
        let mut wait = LiveWait::new(start);
        assert!(wait.can_retry(start, Some((id, 10, 8))));
        for step in 1..=23 {
            assert!(wait.can_retry(start + Duration::from_millis(step * 400),
                Some((id, 10 + step, 8))));
        }
        // Anchor confirmation alone also counts as collector progress.
        assert!(wait.can_retry(start + Duration::from_secs(13), Some((id, 33, 9))));
        assert!(!wait.can_retry(start + Duration::from_secs(18), Some((id, 33, 9))));

        let mut wait = LiveWait::new(start);
        assert!(wait.can_retry(start, Some((id, 10, 8))));
        for step in 1..150 {
            assert!(wait.can_retry(start + Duration::from_millis(step * 400),
                Some((id, 10 + step, 8))));
        }
        assert!(!wait.can_retry(start + Duration::from_secs(60), Some((id, 160, 8))));
    }

    #[test]
    fn running_collector_lag_expires_as_lag_even_with_an_anchor_race() {
        let (mut boot, mut status) = fixture();
        status.0[40..48].copy_from_slice(&12u64.to_le_bytes());
        status.0[64..72].copy_from_slice(&1u64.to_le_bytes());
        status.0[160..192].copy_from_slice(&boot.expected);
        for pending in [10, 11] {
            boot.pending = pending;
            assert_eq!(live_decision(&boot, &status, &status, 0, &[4; 32], true, false),
                LiveDecision::Lag { anchored: true, failing: false, breaks: false, drops: false });
        }
        // Anchored: the register must hold what the kernel expects.
        status.0[12..16].copy_from_slice(&WAY_AUDIT_ANCHORED.to_le_bytes());
        assert_eq!(live_decision(&boot, &status, &status, 0, &boot.expected, true, false),
            LiveDecision::Lag { anchored: true, failing: false, breaks: false, drops: false });
        assert_eq!(live_decision(&boot, &status, &status, 0, &[4; 32], true, false),
            LiveDecision::LagMismatch);
        // The kernel extended past the journal: its own expected value is what counts.
        status.0[64..72].copy_from_slice(&2u64.to_le_bytes());
        status.0[160..192].copy_from_slice(&[9; 32]);
        assert_eq!(live_decision(&boot, &status, &status, 0, &[9; 32], true, false),
            LiveDecision::Lag { anchored: true, failing: false, breaks: false, drops: false });
    }

    #[test]
    fn lag_refuses_a_journal_whose_counters_are_ahead_of_the_kernel() {
        let (mut boot, mut status) = fixture();
        status.0[40..48].copy_from_slice(&12u64.to_le_bytes());
        status.0[64..72].copy_from_slice(&1u64.to_le_bytes());
        status.0[160..192].copy_from_slice(&boot.expected);
        boot.breaks = 1;
        assert!(matches!(live_decision(&boot, &status, &status, 0, &boot.expected, true, false),
            LiveDecision::Fail(_)));
        boot.breaks = 0;
        boot.kernel_dropped = 5;
        status.0[80..88].copy_from_slice(&3u64.to_le_bytes());
        assert!(matches!(live_decision(&boot, &status, &status, 0, &boot.expected, true, false),
            LiveDecision::Fail(_)));
        // Equal counters are lag alone; higher kernel counters are lag the journal will record.
        status.0[80..88].copy_from_slice(&5u64.to_le_bytes());
        assert_eq!(live_decision(&boot, &status, &status, 0, &boot.expected, true, false),
            LiveDecision::Lag { anchored: true, failing: false, breaks: false, drops: false });
        status.0[72..80].copy_from_slice(&2u64.to_le_bytes());
        status.0[80..88].copy_from_slice(&9u64.to_le_bytes());
        assert_eq!(live_decision(&boot, &status, &status, 0, &boot.expected, true, false),
            LiveDecision::Lag { anchored: true, failing: false, breaks: true, drops: true });
    }

    #[test]
    fn lag_does_not_hide_a_journal_that_disagrees_with_the_kernel() {
        let (boot, mut status) = fixture();
        status.0[40..48].copy_from_slice(&12u64.to_le_bytes());
        status.0[12..16].copy_from_slice(&WAY_AUDIT_ANCHORED.to_le_bytes());
        // Fewer kernel anchors than the journal has: not this boot's history.
        assert!(matches!(live_decision(&boot, &status, &status, 0, &boot.expected, true, false),
            LiveDecision::Fail(_)));
        // Same anchor count, different expected value: rewritten.
        status.0[64..72].copy_from_slice(&1u64.to_le_bytes());
        status.0[160..192].copy_from_slice(&[9; 32]);
        assert!(matches!(live_decision(&boot, &status, &status, 0, &[9; 32], true, false),
            LiveDecision::Fail(_)));
        // A failed TPM read with an anchored kernel is a failure, not lag.
        status.0[160..192].copy_from_slice(&boot.expected);
        assert!(matches!(live_decision(&boot, &status, &status, -5, &boot.expected, true, false),
            LiveDecision::Fail(_)));
    }

    #[test]
    fn caught_up_anchor_in_flight_waits() {
        let (mut boot, mut status) = fixture();
        boot.pending = 11;
        status.0[12..16].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(live_decision(&boot, &status, &status, 0, &[4; 32], false, true), LiveDecision::Retry);
        assert_eq!(live_decision(&boot, &status, &status, 0, &[4; 32], false, false),
            LiveDecision::Fail("live chain moved while an anchor is pending; retry"));
    }

    #[test]
    fn caught_up_pending_coverage_waits_for_running_collector() {
        let (mut boot, status) = fixture();
        boot.pending = 11;
        assert_eq!(live_decision(&boot, &status, &status, 0, &boot.expected, true, true),
            LiveDecision::Retry);
        assert_eq!(live_decision(&boot, &status, &status, 0, &boot.expected, false, true),
            LiveDecision::Ready { matches: true, ok: false });
        assert_eq!(live_decision(&boot, &status, &status, 0, &boot.expected, true, false),
            LiveDecision::Ready { matches: true, ok: false });
        boot.anchored = 11;
        assert_eq!(live_decision(&boot, &status, &status, 0, &boot.expected, true, true),
            LiveDecision::Ready { matches: true, ok: true });
    }

    #[test]
    fn first_anchor_in_flight_waits_even_without_recorded_anchor() {
        let (mut boot, mut status) = fixture();
        boot.anchors = 0;
        boot.pending = 1;
        boot.anchored = 0;
        status.0[12..16].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(live_decision(&boot, &status, &status, 0, &[4; 32], false, true), LiveDecision::Retry);
    }

    #[test]
    fn plain_truncation_fails_without_waiting() {
        let (boot, status) = fixture();
        assert_eq!(live_decision(&boot, &status, &status, 0, &[4; 32], false, true),
            LiveDecision::Fail("live TPM mismatch: truncation or rewritten history"));
    }

    struct FakeLive {
        status: std::cell::RefCell<Status>,
        value: std::cell::Cell<[u8; 32]>,
        ak: Option<[u8; 256]>,
        clock: std::cell::Cell<Instant>,
        // After this many status reads the register is set to `value_later`.
        settle_after: Option<(u32, [u8; 32])>,
        reads: std::cell::Cell<u32>,
        expire_on_sleep: bool,
        running: i32,
        secure: bool,
    }
    impl FakeLive {
        fn new(status: Status, value: [u8; 32]) -> Self {
            Self { status: std::cell::RefCell::new(status), value: std::cell::Cell::new(value), ak: None,
                   clock: std::cell::Cell::new(Instant::now()), settle_after: None,
                   reads: std::cell::Cell::new(0), expire_on_sleep: false, running: 1,
                   secure: false }
        }
    }
    impl LiveSource for FakeLive {
        fn status(&self) -> Result<Status> {
            self.reads.set(self.reads.get() + 1);
            if let Some((n, later)) = self.settle_after {
                if self.reads.get() > n { self.value.set(later); }
            }
            Ok(self.status.borrow().clone())
        }
        fn pcr(&self, _index: u32) -> (i32, [u8; 32]) { (0, self.value.get()) }
        fn collector_running(&self, _journal: &File) -> i32 { self.running }
        fn ak_public(&self, out: &mut [u8; 256]) -> i32 {
            if let Some(key) = self.ak { *out = key; 0 } else { -2 }
        }
        fn secure_boot(&self) -> Result<bool> { Ok(self.secure) }
        fn now(&self) -> Instant { self.clock.get() }
        fn sleep(&self, d: Duration) {
            self.clock.set(self.clock.get() + if self.expire_on_sleep { LIVE_MAX } else { d });
        }
    }

    const ID: [u8; 16] = [3; 16];
    fn record(seq: u64, kind: u32, payload: &[u8], prev: &[u8; 32]) -> ([u8; 352], [u8; 32]) {
        let mut r = [0; 352];
        r[0..2].copy_from_slice(&1u16.to_le_bytes());
        r[2..4].copy_from_slice(&320u16.to_le_bytes());
        r[4..8].copy_from_slice(&kind.to_le_bytes());
        r[8..16].copy_from_slice(&seq.to_le_bytes());
        r[16..32].copy_from_slice(&ID);
        r[78..80].copy_from_slice(&(payload.len() as u16).to_le_bytes());
        r[80..80 + payload.len()].copy_from_slice(payload);
        let head = hash(prev, &r[..320]);
        r[320..].copy_from_slice(&head);
        (r, head)
    }
    /// CHAIN_START, the first USER record, and an ANCHOR covering it. `link` false writes a
    /// first USER that is not the boot link (an incomplete boot); `break_chain` writes the
    /// anchor on a wrong previous hash.
    fn journal(name: &str, link: bool, break_chain: bool) -> (std::path::PathBuf, File, [u8; 32]) {
        journal_with(name, link, break_chain, true)
    }
    fn journal_with(name: &str, link: bool, break_chain: bool, anchor_it: bool)
        -> (std::path::PathBuf, File, [u8; 32]) {
        let (base, file, after, _, _) = journal_around(name, link, break_chain, anchor_it, &[], &[]);
        (base, file, after)
    }
    /// As journal_with, with kernel records of (kind, payload) written just before the anchor
    /// and just after it. Also returns the journal's last sequence number and head.
    fn journal_around(name: &str, link: bool, break_chain: bool, anchor_it: bool,
                      before: &[(u32, Vec<u8>)], after_anchor: &[(u32, Vec<u8>)])
        -> (std::path::PathBuf, File, [u8; 32], u64, [u8; 32]) {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("audit-lag-{name}-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let path = base.join("journal.wal");
        let _ = fs::remove_file(&path);
        let mut j = Journal::open(path.to_str().unwrap()).unwrap();
        let mut start = [0; 80];
        start[12..16].copy_from_slice(&13u32.to_le_bytes());
        let (first, head) = record(1, 1, &start, &[0; 32]);
        j.append(RECORD, &first).unwrap();
        let mut user = LINK.to_vec();
        user.resize(128, 0);
        if !link { user = b"not the boot link".to_vec(); }
        let (second, covered) = record(2, 256, &user, &head);
        j.append(RECORD, &second).unwrap();
        let (mut seq, mut tip) = (2, covered);
        for (kind, payload) in before {
            seq += 1;
            let (r, h) = record(seq, *kind, payload, &tip);
            j.append(RECORD, &r).unwrap();
            tip = h;
        }
        let after = hash(&[0; 32], &covered);
        let mut anchor = [0; 88];
        anchor[0..8].copy_from_slice(&2u64.to_le_bytes());
        anchor[8..12].copy_from_slice(&1u32.to_le_bytes());
        anchor[12..16].copy_from_slice(&13u32.to_le_bytes());
        anchor[16..20].copy_from_slice(&1u32.to_le_bytes());
        anchor[56..88].copy_from_slice(&after);
        let prev = if break_chain { [0xee; 32] } else { tip };
        if anchor_it {
            seq += 1;
            let (r, h) = record(seq, 2, &anchor, &prev);
            j.append(RECORD, &r).unwrap();
            tip = h;
        }
        for (kind, payload) in after_anchor {
            seq += 1;
            let (r, h) = record(seq, *kind, payload, &tip);
            j.append(RECORD, &r).unwrap();
            tip = h;
        }
        j.sync().unwrap();
        drop(j);
        let file = File::open(&path).unwrap();
        (base, file, after, seq, tip)
    }
    /// The kernel caught up with a journal ending at `seq` with head `head`.
    fn caught_up(mut st: Status, seq: u64, head: &[u8; 32]) -> Status {
        st.0[40..48].copy_from_slice(&seq.to_le_bytes());
        st.0[96..128].copy_from_slice(head);
        st
    }
    fn anchor_failed() -> (u32, Vec<u8>) { (3, vec![0; 16]) }
    fn kernel_gap(count: u64) -> (u32, Vec<u8>) {
        let mut p = vec![0; 32];
        p[0..8].copy_from_slice(&count.to_le_bytes());
        (4, p)
    }
    /// The kernel is two records ahead of the journal, with `anchors` extensions made and
    /// `expected` in the register.
    fn kernel(anchors: u64, expected: &[u8; 32]) -> Status {
        let mut st = Status([0; 192]);
        st.0[0..4].copy_from_slice(&1u32.to_le_bytes());
        st.0[4..8].copy_from_slice(&320u32.to_le_bytes());
        st.0[12..16].copy_from_slice(&WAY_AUDIT_ANCHORED.to_le_bytes());
        st.0[16..20].copy_from_slice(&13u32.to_le_bytes());
        st.0[24..40].copy_from_slice(&ID);
        st.0[40..48].copy_from_slice(&5u64.to_le_bytes());
        st.0[48..56].copy_from_slice(&1u64.to_le_bytes());
        st.0[64..72].copy_from_slice(&anchors.to_le_bytes());
        st.0[160..192].copy_from_slice(expected);
        st
    }
    // A real signed, pinned checkpoint followed by a USER record whose anchor has not
    // completed. Only the live source is simulated; the WAL and quote use the normal parser.
    fn quoted_pending(name: &str, bad_signature: bool, extra_checkpoint: bool)
        -> (std::path::PathBuf, File, Status, [u8; 32], [u8; 256], [u8; 32]) {
        quoted_pending_with_pcrs(name, bad_signature, extra_checkpoint, None)
    }
    fn quoted_pending_with_pcrs(name: &str, bad_signature: bool, extra_checkpoint: bool,
                                boot_pcrs: Option<[u8; 256]>)
        -> (std::path::PathBuf, File, Status, [u8; 32], [u8; 256], [u8; 32]) {
        use std::process::Command;
        let (base, file, expected) = journal(name, true, false);
        let (history, frames, tip, _) = load(&file, false).unwrap();
        let boot = history.last().unwrap();
        let mut writer = Journal::open(base.join("journal.wal").to_str().unwrap()).unwrap();
        writer.frames = frames;
        writer.tip = tip;
        let mut st = caught_up(kernel(1, &expected), boot.seq, &boot.head);
        st.0[56..64].copy_from_slice(&boot.anchored.to_le_bytes());
        let mut checkpoint = st.0.to_vec();
        checkpoint.extend_from_slice(&expected);
        checkpoint.extend_from_slice(&0u32.to_le_bytes());
        checkpoint.extend_from_slice(&0u32.to_le_bytes());
        writer.append(CHECKPOINT, &checkpoint).unwrap();

        let key_path = base.join("test-key.pem");
        let status = Command::new("openssl").args(["genpkey", "-algorithm", "RSA",
            "-pkeyopt", "rsa_keygen_bits:2048", "-out"]).arg(&key_path).output().unwrap();
        assert!(status.status.success(), "key generation failed");
        let modulus = Command::new("openssl").args(["rsa", "-in"]).arg(&key_path)
            .args(["-modulus", "-noout"]).output().unwrap();
        assert!(modulus.status.success(), "public modulus failed");
        let hex_modulus = std::str::from_utf8(&modulus.stdout).unwrap().trim()
            .strip_prefix("Modulus=").unwrap();
        assert_eq!(hex_modulus.len(), 512);
        let mut public = [0u8; 256];
        for (i, byte) in public.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex_modulus[i * 2..i * 2 + 2], 16).unwrap();
        }
        writer.append(KEY, &public).unwrap();
        let mask = (1u32 << 13) | if boot_pcrs.is_some() { BOOT_PCR_MASK } else { 0 };
        let mut values = Vec::new();
        if let Some(pcrs) = boot_pcrs { values.extend_from_slice(&pcrs); }
        values.extend_from_slice(&expected);
        let mut pcrs = mask.to_le_bytes().to_vec();
        pcrs.extend_from_slice(&values);
        writer.append(PCRS, &pcrs).unwrap();
        let nonce = hash(b"WAYQUOTE01", &writer.tip);
        let mut attest = vec![0xff, 0x54, 0x43, 0x47, 0x80, 0x18, 0, 0];
        attest.extend_from_slice(&32u16.to_be_bytes());
        attest.extend_from_slice(&nonce);
        attest.extend_from_slice(&[0; 8]);
        attest.extend_from_slice(&1u32.to_be_bytes());
        attest.extend_from_slice(&[0; 5]);
        attest.extend_from_slice(&[0; 8]);
        attest.extend_from_slice(&1u32.to_be_bytes());
        attest.extend_from_slice(&11u16.to_be_bytes());
        attest.push(3);
        attest.extend_from_slice(&mask.to_le_bytes()[..3]);
        attest.extend_from_slice(&32u16.to_be_bytes());
        attest.extend_from_slice(&hash(&values, &[]));
        let attest_path = base.join("attest.bin");
        fs::write(&attest_path, &attest).unwrap();
        let signature = Command::new("openssl").args(["dgst", "-sha256", "-sign"])
            .arg(&key_path).arg(&attest_path).output().unwrap();
        assert!(signature.status.success(), "quote signing failed");
        assert_eq!(signature.stdout.len(), 256);
        let mut quote = mask.to_le_bytes().to_vec();
        quote.extend_from_slice(&(attest.len() as u16).to_le_bytes());
        quote.extend_from_slice(&attest);
        quote.extend_from_slice(&signature.stdout);
        if bad_signature { *quote.last_mut().unwrap() ^= 1; }
        writer.append(QUOTE, &quote).unwrap();
        let (pending_record, head) = record(boot.seq + 1, 256, b"anchor in flight", &boot.head);
        writer.append(RECORD, &pending_record).unwrap();
        let pending_seq = boot.seq + 1;
        if extra_checkpoint {
            st = caught_up(st, pending_seq, &head);
            let mut missing_quote = st.0.to_vec();
            missing_quote.extend_from_slice(&expected);
            missing_quote.extend_from_slice(&0u32.to_le_bytes());
            missing_quote.extend_from_slice(&0u32.to_le_bytes());
            writer.append(CHECKPOINT, &missing_quote).unwrap();
        }
        writer.sync().unwrap();
        drop(writer);
        let lag = kernel(1, &expected);
        let pin = hash(&public, &[]);
        (base, file, lag, expected, public, pin)
    }
    fn cleanup(base: std::path::PathBuf) { fs::remove_dir_all(base).unwrap(); }

    #[test]
    fn live_quote_showing_reset_boot_pcr_is_incomplete_without_enrolment() {
        let mut boot_pcrs = [7; 256];
        boot_pcrs[..32].fill(0);
        let (base, file, status, expected, key, _) =
            quoted_pending_with_pcrs("reset-boot-pcr-live", false, false, Some(boot_pcrs));
        // Remove the fixture's in-flight record so live status is fully caught up.
        fs::OpenOptions::new().write(true).open(base.join("journal.wal")).unwrap()
            .set_len(file.metadata().unwrap().len() - SIZE as u64).unwrap();
        let (history, _, _, _) = load(&file, false).unwrap();
        let boot = history.last().unwrap();
        assert!(boot.boot_pcr_reset);
        let mut live = FakeLive::new(caught_up(status, boot.seq, &boot.head), expected);
        live.ak = Some(key);
        assert_eq!(run_with(&file, Some(&live), None, None, false, false).unwrap(), 2);
        live.ak = Some([9; 256]);
        assert!(run_with(&file, Some(&live), None, None, false, false)
            .unwrap_err().to_string().contains("attestation key changed from live TPM"));
        cleanup(base);
    }

    #[test]
    fn changed_live_key_is_incomplete_with_a_later_unquoted_checkpoint() {
        let (base, file, _, expected, saved, _) =
            quoted_pending("changed-key-partial-quote", false, false);
        let (history, frames, tip, _) = load(&file, false).unwrap();
        let boot = history.last().unwrap();
        let mut writer = Journal::open(base.join("journal.wal").to_str().unwrap()).unwrap();
        writer.frames = frames;
        writer.tip = tip;
        let target = boot.seq;
        let covered = boot.head;
        let next_expected = hash(&expected, &covered);
        let mut anchor = [0; 88];
        anchor[0..8].copy_from_slice(&target.to_le_bytes());
        anchor[8..12].copy_from_slice(&2u32.to_le_bytes());
        anchor[12..16].copy_from_slice(&13u32.to_le_bytes());
        anchor[24..56].copy_from_slice(&expected);
        anchor[56..88].copy_from_slice(&next_expected);
        let (record, head) = record(target + 1, 2, &anchor, &covered);
        writer.append(RECORD, &record).unwrap();
        let mut status = caught_up(kernel(2, &next_expected), target + 1, &head);
        status.0[56..64].copy_from_slice(&target.to_le_bytes());
        let mut checkpoint = status.0.to_vec();
        checkpoint.extend_from_slice(&next_expected);
        checkpoint.extend_from_slice(&0u32.to_le_bytes());
        checkpoint.extend_from_slice(&0u32.to_le_bytes());
        writer.append(CHECKPOINT, &checkpoint).unwrap();
        writer.sync().unwrap();
        drop(writer);
        let (history, _, _, _) = load(&file, false).unwrap();
        let boot = history.last().unwrap();
        assert_eq!((boot.quoted, boot.checkpoints), (1, 2));
        assert_eq!(boot.ak, Some(saved));
        let mut live = FakeLive::new(status.clone(), next_expected);
        live.ak = Some([9; 256]);
        assert_eq!(run_with(&file, Some(&live), None, None, false, false).unwrap(), 2);
        let unreadable = FakeLive::new(status, next_expected);
        assert_eq!(run_with(&file, Some(&unreadable), None, None, false, false).unwrap(), 2);
        cleanup(base);
    }

    /// A signed quote (boot-chain PCRs when given) with the live status caught up with the
    /// journal's head, the live register and key matching: the clean case verifies.
    fn caught_up_quote(name: &str, boot_pcrs: Option<[u8; 256]>)
        -> (std::path::PathBuf, File, Status, [u8; 32], [u8; 256], [u8; 32], Option<[u8; 32]>) {
        let (base, file, status, expected, key, pin) =
            quoted_pending_with_pcrs(name, false, false, boot_pcrs);
        // Remove the fixture's in-flight record so live status is fully caught up.
        fs::OpenOptions::new().write(true).open(base.join("journal.wal")).unwrap()
            .set_len(file.metadata().unwrap().len() - SIZE as u64).unwrap();
        let (history, _, _, _) = load(&file, false).unwrap();
        let boot = history.last().unwrap();
        assert_eq!((boot.quoted, boot.checkpoints), (1, 1));
        let status = caught_up(status, boot.seq, &boot.head);
        (base, file, status, expected, key, pin, boot.boot_pcr_digest)
    }
    fn live_with(status: &Status, expected: [u8; 32], key: [u8; 256]) -> FakeLive {
        let mut live = FakeLive::new(status.clone(), expected);
        live.ak = Some(key);
        live
    }

    #[test]
    fn caught_up_kernel_drops_the_journal_lacks_are_incomplete_in_every_mode() {
        let (base, file, status, expected, key, pin, digest) =
            caught_up_quote("caught-up-unstated", Some([7; 256]));
        let enrolment = vec![digest.unwrap()];
        let pins = [pin];
        let strict = |st: &Status| run_with(&file, Some(&live_with(st, expected, key)),
            Some(&pins), Some(&enrolment), true, true);
        assert_eq!(run_with(&file, Some(&live_with(&status, expected, key)), None, None, false, false)
            .unwrap(), 0);
        assert_eq!(strict(&status).unwrap(), 0);
        // Rate-limited events counted and not yet stated by a GAP record: the head did not move.
        let mut unstated = status.clone();
        unstated.0[80..88].copy_from_slice(&5u64.to_le_bytes());
        unstated.0[88..96].copy_from_slice(&5u64.to_le_bytes());
        // A kernel drop count above what the journal states, with nothing left unstated.
        let mut beyond = status.clone();
        beyond.0[80..88].copy_from_slice(&5u64.to_le_bytes());
        // Unstated drops alone.
        let mut only_unstated = status.clone();
        only_unstated.0[88..96].copy_from_slice(&1u64.to_le_bytes());
        let (history, _, _, _) = load(&file, false).unwrap();
        let last = history.last().unwrap();
        for st in [&unstated, &beyond, &only_unstated] {
            // Caught up: live_decision passes it as Ready; the drops are read beside it.
            assert_eq!(live_decision(last, st, st, 0, &expected, false, false),
                LiveDecision::Ready { matches: true, ok: true });
            assert!(kernel_unreached(last, st).drops);
            assert_eq!(run_with(&file, Some(&live_with(st, expected, key)), None, None, false, false)
                .unwrap(), 2);
            assert_eq!(run_with(&file, Some(&live_with(st, expected, key)), Some(&pins), None,
                false, false).unwrap(), 2);
            assert_eq!(strict(st).unwrap(), 2);
        }
        cleanup(base);
    }

    #[test]
    fn caught_up_kernel_anchor_failure_or_break_the_journal_lacks_is_incomplete() {
        let (base, file, status, expected, key, _, _) = caught_up_quote("caught-up-anchor", None);
        let mut failing = status.clone();
        failing.0[12..16].copy_from_slice(&WAY_AUDIT_ANCHOR_FAILING.to_le_bytes());
        let mut broken = status.clone();
        broken.0[72..80].copy_from_slice(&1u64.to_le_bytes());
        for st in [&failing, &broken] {
            assert_eq!(run_with(&file, Some(&live_with(st, expected, key)), None, None, false, false)
                .unwrap(), 2);
        }
        cleanup(base);
    }

    #[test]
    fn lagging_kernel_unstated_drops_count_as_drops() {
        let (boot, mut status) = fixture();
        status.0[40..48].copy_from_slice(&(boot.seq + 1).to_le_bytes());
        status.0[64..72].copy_from_slice(&1u64.to_le_bytes());
        status.0[160..192].copy_from_slice(&boot.expected);
        assert_eq!(lag_decision(&boot, &status, 0, &boot.expected),
            LiveDecision::Lag { anchored: true, failing: false, breaks: false, drops: false });
        status.0[88..96].copy_from_slice(&1u64.to_le_bytes());
        assert_eq!(lag_decision(&boot, &status, 0, &boot.expected),
            LiveDecision::Lag { anchored: true, failing: false, breaks: false, drops: true });
    }

    #[test]
    fn live_secure_boot_quote_without_boot_pcrs_is_incomplete_without_enrolment() {
        let (base, file, status, expected, key, pin, digest) =
            caught_up_quote("secure-audit-only", None);
        assert!(digest.is_none());
        let pins = [pin];
        let mut live = live_with(&status, expected, key);
        assert_eq!(run_with(&file, Some(&live), None, None, false, false).unwrap(), 0);
        live.secure = true;
        assert_eq!(run_with(&file, Some(&live), None, None, false, false).unwrap(), 2);
        assert_eq!(run_with(&file, Some(&live), Some(&pins), None, false, false).unwrap(), 2);
        cleanup(base);
        // A Secure Boot quote that carries the boot-chain PCRs, without an enrolment, has
        // nothing to contradict: it stays anchored=live and verifies.
        let (base, file, status, expected, key, _, digest) =
            caught_up_quote("secure-boot-pcrs", Some([7; 256]));
        assert!(digest.is_some());
        let mut live = live_with(&status, expected, key);
        live.secure = true;
        assert_eq!(run_with(&file, Some(&live), None, None, false, false).unwrap(), 0);
        cleanup(base);
    }

    #[test]
    fn lag_alone_is_inconclusive() {
        let (base, file, expected) = journal("alone", true, false);
        let live = FakeLive::new(kernel(1, &expected), expected);
        assert_eq!(run_with(&file, Some(&live), None, None, false, false).unwrap(), LIVE_LAG_EXIT);
        // A kernel that extended once more: the register holds its newer value.
        let live = FakeLive::new(kernel(2, &[9; 32]), [9; 32]);
        assert_eq!(run_with(&file, Some(&live), None, None, false, false).unwrap(), LIVE_LAG_EXIT);
        // An extension caught between status reads settles; still only lag.
        let mut live = FakeLive::new(kernel(1, &expected), [7; 32]);
        live.settle_after = Some((40, expected));
        assert_eq!(run_with(&file, Some(&live), None, None, false, false).unwrap(), LIVE_LAG_EXIT);
        cleanup(base);
    }

    #[test]
    fn quoted_anchor_in_flight_at_cap_is_lag_in_plain_strict_and_pinned_modes() {
        let (base, file, status, expected, key, pin) = quoted_pending("quoted-pending", false, false);
        let (history, _, _, _) = load(&file, false).unwrap();
        let boot = history.last().unwrap();
        assert_eq!((boot.quoted, boot.checkpoints), (1, 1));
        assert!(boot.pending > boot.anchored);
        let pins = [pin];
        for (strict, supplied_pins) in [(false, None), (true, None),
                                        (false, Some(pins.as_slice())),
                                        (true, Some(pins.as_slice()))] {
            let mut live = FakeLive::new(status.clone(), expected);
            live.ak = Some(key);
            live.expire_on_sleep = true;
            assert_eq!(run_with(&file, Some(&live), supplied_pins, None, strict, false).unwrap(),
                LIVE_LAG_EXIT, "strict={strict} pinned={}", supplied_pins.is_some());
            assert!(live.reads.get() >= 4, "the retry cap was not reached");
        }
        // The same pending record with a caught-up kernel is an incomplete local
        // anchor, not collector lag. Strict policy still refuses its missing cover.
        let caught = caught_up(status, boot.seq, &boot.head);
        let mut live = FakeLive::new(caught.clone(), expected);
        live.ak = Some(key);
        live.expire_on_sleep = true;
        assert_eq!(run_with(&file, Some(&live), Some(&pins), None, false, false).unwrap(), 2);
        let mut live = FakeLive::new(caught, expected);
        live.ak = Some(key);
        live.expire_on_sleep = true;
        assert!(run_with(&file, Some(&live), Some(&pins), None, true, false)
            .unwrap_err().to_string().contains("required quoted coverage is missing"));
        cleanup(base);
    }

    #[test]
    fn audit_only_quote_cannot_use_lag_to_satisfy_required_enrolment() {
        let (base, file, status, expected, key, pin) =
            quoted_pending("audit-only-enrolment", false, false);
        let enrolment = vec![hash(&[7; 256], &[])];
        let mut live = FakeLive::new(status, expected);
        live.ak = Some(key);
        live.expire_on_sleep = true;
        let error = run_with(&file, Some(&live), Some(&[pin]), Some(&enrolment), false, true)
            .unwrap_err();
        assert!(error.to_string().contains("required enrolled quoted coverage is missing"),
            "{error}");
        cleanup(base);
    }

    #[test]
    fn enrolled_quote_with_pending_anchor_returns_lag_at_cap() {
        let boot_pcrs = [7; 256];
        let (base, file, status, expected, key, pin) =
            quoted_pending_with_pcrs("enrolled-pending", false, false, Some(boot_pcrs));
        let enrolment = vec![hash(&boot_pcrs, &[])];
        let mut live = FakeLive::new(status, expected);
        live.ak = Some(key);
        live.expire_on_sleep = true;
        assert_eq!(run_with(&file, Some(&live), Some(&[pin]), Some(&enrolment), false, true).unwrap(),
            LIVE_LAG_EXIT);
        cleanup(base);
    }

    #[test]
    fn in_flight_lag_does_not_excuse_bad_quote_unpinned_key_or_stable_missing_quote() {
        let (base, file, status, expected, key, pin) = quoted_pending("bad-quote", true, false);
        let mut live = FakeLive::new(status, expected);
        live.ak = Some(key);
        live.expire_on_sleep = true;
        assert!(run_with(&file, Some(&live), Some(&[pin]), None, true, false)
            .unwrap_err().to_string().contains("quote signature"));
        cleanup(base);

        let (base, file, status, expected, key, _) = quoted_pending("wrong-pin", false, false);
        let wrong = [hash(&[8; 256], &[])];
        let mut live = FakeLive::new(status.clone(), expected);
        live.ak = Some(key);
        live.expire_on_sleep = true;
        assert_eq!(run_with(&file, Some(&live), Some(&wrong), None, false, false).unwrap(), 2);
        let mut live = FakeLive::new(status, expected);
        live.ak = Some(key);
        live.expire_on_sleep = true;
        assert!(run_with(&file, Some(&live), Some(&wrong), None, true, false)
            .unwrap_err().to_string().contains("required quoted coverage is missing"));
        cleanup(base);

        let (base, file, status, expected, key, pin) = quoted_pending("missing-quote", false, true);
        let mut live = FakeLive::new(status, expected);
        live.ak = Some(key);
        live.expire_on_sleep = true;
        assert!(run_with(&file, Some(&live), Some(&[pin]), None, true, false)
            .unwrap_err().to_string().contains("required quoted coverage is missing"));
        cleanup(base);
    }

    #[test]
    fn in_flight_lag_preserves_break_gap_rewrite_and_stale_journal_refusals() {
        let (base, file, mut status, expected, key, pin) =
            quoted_pending("kernel-break", false, false);
        status.0[72..80].copy_from_slice(&1u64.to_le_bytes());
        let mut live = FakeLive::new(status.clone(), expected);
        live.ak = Some(key);
        live.expire_on_sleep = true;
        assert_eq!(run_with(&file, Some(&live), Some(&[pin]), None, false, false).unwrap(), 2);
        let mut live = FakeLive::new(status, expected);
        live.ak = Some(key);
        live.expire_on_sleep = true;
        assert_eq!(run_with(&file, Some(&live), Some(&[pin]), None, true, false).unwrap(), 2);
        cleanup(base);

        let (base, file, mut status, expected, key, pin) =
            quoted_pending("kernel-drop", false, false);
        status.0[80..88].copy_from_slice(&1u64.to_le_bytes());
        let mut live = FakeLive::new(status, expected);
        live.ak = Some(key);
        live.expire_on_sleep = true;
        assert_eq!(run_with(&file, Some(&live), Some(&[pin]), None, true, false).unwrap(), 2);
        cleanup(base);

        let (base, file, mut status, expected, key, pin) = quoted_pending("gap", false, false);
        let (history, frames, tip, _) = load(&file, false).unwrap();
        let boot = history.last().unwrap();
        let mut writer = Journal::open(base.join("journal.wal").to_str().unwrap()).unwrap();
        writer.frames = frames;
        writer.tip = tip;
        let (gap, _) = record(boot.seq + 1, 4, &kernel_gap(1).1, &boot.head);
        writer.append(RECORD, &gap).unwrap();
        writer.sync().unwrap();
        drop(writer);
        status.0[40..48].copy_from_slice(&(boot.seq + 2).to_le_bytes());
        status.0[80..88].copy_from_slice(&1u64.to_le_bytes());
        let mut live = FakeLive::new(status.clone(), expected);
        live.ak = Some(key);
        live.expire_on_sleep = true;
        assert_eq!(run_with(&file, Some(&live), Some(&[pin]), None, false, false).unwrap(), 2);
        let mut live = FakeLive::new(status, expected);
        live.ak = Some(key);
        live.expire_on_sleep = true;
        assert!(run_with(&file, Some(&live), Some(&[pin]), None, true, false)
            .unwrap_err().to_string().contains("required quoted coverage is missing"));
        cleanup(base);

        let (base, file, expected) = journal("broken-anchor", true, true);
        let live = FakeLive::new(kernel(1, &expected), expected);
        assert!(run_with(&file, Some(&live), None, None, false, false).is_err());
        cleanup(base);

        let (base, file, status, expected, key, pin) = quoted_pending("rewritten", false, false);
        let path = base.join("journal.wal");
        let mut bytes = fs::read(&path).unwrap();
        bytes[100] ^= 1;
        fs::write(&path, bytes).unwrap();
        let mut live = FakeLive::new(status, expected);
        live.ak = Some(key);
        assert!(run_with(&file, Some(&live), Some(&[pin]), None, true, false).is_err());
        cleanup(base);

        let (base, file, status, expected, key, pin) = quoted_pending("shortened", false, false);
        let size = file.metadata().unwrap().len();
        fs::OpenOptions::new().write(true).open(base.join("journal.wal")).unwrap()
            .set_len(size - SIZE as u64).unwrap();
        let mut live = FakeLive::new(status, expected);
        live.ak = Some(key);
        live.running = 0;
        assert!(run_with(&file, Some(&live), Some(&[pin]), None, true, false)
            .unwrap_err().to_string().contains("live head mismatch"));
        cleanup(base);
    }

    #[test]
    fn live_key_does_not_override_a_supplied_pin_set() {
        let (base, file, expected) = journal("live-pins", true, false);
        let key = [7; 256];
        let (_, frames, tip, _) = load(&file, false).unwrap();
        let mut journal = Journal::open(base.join("journal.wal").to_str().unwrap()).unwrap();
        journal.frames = frames;
        journal.tip = tip;
        journal.append(KEY, &key).unwrap();
        journal.sync().unwrap();
        drop(journal);
        let (history, _, _, _) = load(&file, false).unwrap();
        let boot = history.last().unwrap();
        let mut live = FakeLive::new(caught_up(kernel(1, &expected), boot.seq, &boot.head), expected);
        live.ak = Some(key);

        let wrong = [hash(&[8; 256], &[])];
        assert_eq!(key_trust(Some(key), Some(key), Some(&wrong)),
            (false, Some("attestation key does not match supplied pin")));
        assert_eq!(run_with(&file, Some(&live), Some(&wrong), None, false, false).unwrap(), 2);

        let allowed = [hash(&key, &[])];
        assert_eq!(key_trust(Some(key), Some(key), Some(&allowed)), (true, None));
        assert_eq!(run_with(&file, Some(&live), Some(&allowed), None, false, false).unwrap(), 0);
        cleanup(base);
    }

    #[test]
    fn live_retries_do_not_rescan_the_unchanged_journal() {
        let (base, file, expected) = journal("suffix-only", true, false);
        let live = FakeLive::new(kernel(1, &expected), expected);
        crate::journal::FRAME_READS.with(|reads| reads.set(0));
        assert_eq!(run_with(&file, Some(&live), None, None, false, false).unwrap(), LIVE_LAG_EXIT);
        let reads = crate::journal::FRAME_READS.with(std::cell::Cell::get);
        let frames = file.metadata().unwrap().len() / SIZE as u64;
        assert!(live.reads.get() > 4, "fixture did not retry");
        // Two scans each read the next frame as lookahead: 4 * frames is tight
        // here, while another full scan on every retry exceeds it.
        assert!(reads <= 4 * frames, "{reads} frame reads across live retries");
        cleanup(base);
    }

    #[test]
    fn lag_with_an_incomplete_journal_is_incomplete() {
        let (base, file, expected) = journal("incomplete", false, false);
        let live = FakeLive::new(kernel(1, &expected), expected);
        assert_eq!(run_with(&file, Some(&live), None, None, false, false).unwrap(), 2);
        // The kernel's last extension failed: weak whatever the collector does.
        let (base2, file2, expected2) = journal("failing", true, false);
        let mut st = kernel(1, &expected2);
        st.0[12..16].copy_from_slice(&WAY_AUDIT_ANCHOR_FAILING.to_le_bytes());
        let live = FakeLive::new(st, [0; 32]);
        assert_eq!(run_with(&file2, Some(&live), None, None, false, false).unwrap(), 2);
        // No TPM, so nothing anchored this boot: weak whatever the collector does.
        let (base3, file3, _) = journal_with("unanchored", true, false, false);
        let mut st = kernel(0, &[0; 32]);
        st.0[12..16].copy_from_slice(&0u32.to_le_bytes());
        let live = FakeLive::new(st, [0; 32]);
        assert_eq!(run_with(&file3, Some(&live), None, None, false, false).unwrap(), 2);
        cleanup(base);
        cleanup(base2);
        cleanup(base3);
    }

    #[test]
    fn lag_with_kernel_breaks_or_drops_the_journal_has_not_reached_is_incomplete() {
        let (base, file, expected) = journal("counters", true, false);
        // A newer anchor that broke the chain: the register already matches the new value.
        let mut st = kernel(2, &[9; 32]);
        st.0[72..80].copy_from_slice(&1u64.to_le_bytes());
        let live = FakeLive::new(st, [9; 32]);
        assert_eq!(run_with(&file, Some(&live), None, None, false, false).unwrap(), 2);
        // Events dropped after the journal's last record.
        let mut st = kernel(1, &expected);
        st.0[80..88].copy_from_slice(&3u64.to_le_bytes());
        st.0[88..96].copy_from_slice(&3u64.to_le_bytes());
        let live = FakeLive::new(st, expected);
        assert_eq!(run_with(&file, Some(&live), None, None, false, false).unwrap(), 2);
        cleanup(base);
    }

    #[test]
    fn lag_with_tampering_is_a_failure() {
        // A broken hash chain is refused before the live check.
        let (base, file, expected) = journal("break", true, true);
        let live = FakeLive::new(kernel(1, &expected), expected);
        assert!(run_with(&file, Some(&live), None, None, false, false).is_err());
        cleanup(base);
        // A register extended outside the chain, stable across every resample.
        let (base, file, expected) = journal("foreign", true, false);
        let live = FakeLive::new(kernel(1, &expected), [7; 32]);
        let error = run_with(&file, Some(&live), None, None, false, false).unwrap_err();
        assert!(error.to_string().contains("live TPM mismatch"), "{error}");
        // The kernel's expected value for the journal's last anchor differs: rewritten.
        let live = FakeLive::new(kernel(1, &[9; 32]), [9; 32]);
        assert!(run_with(&file, Some(&live), None, None, false, false).is_err());
        // The kernel has fewer anchors than the journal.
        let live = FakeLive::new(kernel(0, &expected), expected);
        assert!(run_with(&file, Some(&live), None, None, false, false).is_err());

        cleanup(base);
    }
    #[test]
    fn a_recorded_anchor_failure_is_weak_caught_up_or_lagging() {
        // Control: the same journal without the failure verifies once caught up.
        let (base, file, expected, seq, head) = journal_around("nofail", true, false, true, &[], &[]);
        let live = FakeLive::new(caught_up(kernel(1, &expected), seq, &head), expected);
        assert_eq!(run_with(&file, Some(&live), None, None, false, false).unwrap(), 0);
        cleanup(base);
        // A failed first anchor, then a good one: the kernel counts no break.
        let (base, file, expected, seq, head) =
            journal_around("firstfail", true, false, true, &[anchor_failed()], &[]);
        let (h, _, _, _) = load(&file, false).unwrap();
        let last = h.last().unwrap();
        assert_eq!((last.failures, last.breaks), (1, 0));
        let live = FakeLive::new(caught_up(kernel(1, &expected), seq, &head), expected);
        assert_eq!(run_with(&file, Some(&live), None, None, false, false).unwrap(), 2);
        // Lagging: weak, never lag alone.
        let live = FakeLive::new(kernel(1, &expected), expected);
        assert_eq!(run_with(&file, Some(&live), None, None, false, false).unwrap(), 2);
        // Offline: weak too.
        assert_eq!(run_with(&file, None, None, None, false, false).unwrap(), 2);
        cleanup(base);
    }

    #[test]
    fn a_journal_stating_more_drops_than_the_kernel_is_refused() {
        // A GAP after the last checkpoint: last.dropped moves, last.kernel_dropped does not.
        let (base, file, expected, seq, head) =
            journal_around("gapahead", true, false, true, &[], &[kernel_gap(4)]);
        let (h, _, _, _) = load(&file, false).unwrap();
        let last = h.last().unwrap();
        assert_eq!((last.dropped, last.kernel_dropped), (4, 0));
        for st in [kernel(1, &expected), caught_up(kernel(1, &expected), seq, &head)] {
            let mut st = st;
            st.0[80..88].copy_from_slice(&2u64.to_le_bytes());
            let live = FakeLive::new(st, expected);
            let error = run_with(&file, Some(&live), None, None, false, false).unwrap_err();
            assert!(error.to_string().contains("live dropped count is below the journal's"), "{error}");
        }
        // A kernel that counts those drops is not refused, only weak.
        let mut st = kernel(1, &expected);
        st.0[80..88].copy_from_slice(&4u64.to_le_bytes());
        let live = FakeLive::new(st, expected);
        assert_eq!(run_with(&file, Some(&live), None, None, false, false).unwrap(), 2);
        cleanup(base);
    }
}
