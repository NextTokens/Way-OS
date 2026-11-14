// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{journal::*, *};
use std::{ffi::CString, fs::{self, OpenOptions}, io::{Read, Write}, os::{fd::{AsRawFd, FromRawFd}, unix::fs::{MetadataExt, OpenOptionsExt}}, path::Path, time::{SystemTime, UNIX_EPOCH}};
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
pub fn enrol_boot(path: &str) -> Result<()> {
    if unsafe { geteuid() } != 0 { return Err("boot enrolment requires root".into()); }
    if check(unsafe { al_secure_boot() })? != 1 {
        return Err("boot enrolment requires enabled Secure Boot".into());
    }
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
    let mut first = [0u8; 256];
    for pass in 0..2 {
        let mut at = 0;
        for index in 0..24 {
            if BOOT_PCR_MASK & (1 << index) == 0 { continue; }
            let (rc, value) = pcr(index);
            check(rc)?;
            if pass == 0 { first[at..at + 32].copy_from_slice(&value); }
            else if first[at..at + 32] != value {
                return Err("boot-chain PCRs moved during enrolment".into());
            }
            at += 32;
        }
    }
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
    pub ak: Option<[u8; 256]>,
    pub quoted: u64,
    pub needs_quote: bool,
    pub pending_quote: Option<(u32, Vec<u8>, [u8; 32])>,
    pub pcr_mismatch: bool,
    pub reset_count: Option<u32>,
    pub firmware_version: Option<u64>,
    pub boot_pcr_digest: Option<[u8; 32]>,
    pub boot_pcr_moved: bool,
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
            ak: None,
            quoted: 0,
            needs_quote: false,
            pending_quote: None,
            pcr_mismatch: false,
            reset_count: None,
            firmware_version: None,
            boot_pcr_digest: None,
            boot_pcr_moved: false,
            quote_mask: None,
        }
    }
    pub fn complete(&self) -> bool {
        self.start && self.missing == 0 && self.first_user && !self.link_unknown &&
            !self.link_mismatch && !self.anchor_unknown
    }
}
#[derive(Default)]
pub struct History {
    pub boots: Vec<Boot>,
    pub tip: [u8; 32],
    pub recoveries: u64,
    pub ak: Option<[u8; 256]>,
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
        self.boots.push(Boot::new(id, link));
        Ok(())
    }
    pub fn accept(&mut self, f: &File, frame: Frame) -> Result<()> {
        let d = &frame.data;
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
                        b.dropped = b
                            .dropped
                            .checked_add(u64at(p, 0))
                            .ok_or("gap count overflow")?;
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
            RECOVERY => self.recoveries += 1,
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
pub fn run(path: &str, live: bool, pin: Option<[u8; 32]>,
           enrolment_path: Option<&str>, require_quoted: bool, require_enrolled: bool) -> Result<i32> {
    let enrolment = enrolment_path.map(read_boot_enrolment).transpose()?;
    match std::fs::symlink_metadata(format!("{path}.repair")) {
        Ok(_) => return Err("unfinished journal repair; restart collector".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    let file = File::open(path)?;
    let (h, _, _, _) = load(&file, false)?;
    let last = h.last().ok_or("empty log")?;
    let mut live_ok = false;
    let mut live_matches = false;
    let mut live_key: Option<[u8; 256]> = None;
    let mut secure_boot = false;
    if live {
        secure_boot = check(unsafe { al_secure_boot() })? == 1;
        let dev = File::open("/dev/way")?;
        let before = Status::get(&dev)?;
        let (rc, value) = pcr(last.pcr);
        let after = Status::get(&dev)?;
        if before != after {
            return Err("live chain moved during verification; quiesce writers and retry".into());
        }
        if before.boot() != last.id {
            return Err("log is from another boot".into());
        }
        if let Some(saved) = last.ak {
            let mut current = [0u8; 256];
            let key_rc = unsafe { al_ak_public(current.as_mut_ptr()) };
            if key_rc < 0 || current != saved {
                if last.quoted == last.checkpoints {
                    check(key_rc)?;
                    return Err("attestation key changed from live TPM".into());
                }
            } else { live_key = Some(current); }
        }
        if last.anchors > 0 {
            check(rc)?;
            if value != last.expected && !last.pcr_mismatch {
                if crate::collect::anchor_in_flight(u32at(&before.0, 12), last.pending, last.anchored) {
                    return Err("live chain moved while an anchor is pending; retry".into());
                }
                return Err("live TPM mismatch: truncation or rewritten history".into());
            }
            live_matches = value == last.expected;
            live_ok = live_matches && last.complete() && last.breaks == 0 &&
                last.pending <= last.anchored && !last.pcr_mismatch;
        }
        if before.head() != last.seq || before.0[96..128] != last.head {
            return Err(
                "live head mismatch: log truncated or stale (including unanchored suffix)".into(),
            );
        }
    }
    let mut degraded = live && !live_ok;
    let mut quote_required_missing = false;
    let mut enrolled_required_missing = false;
    for (i, b) in h.boots.iter().enumerate() {
        let active = live && i + 1 == h.boots.len();
        let key_trusted = b.ak.is_some_and(|key| live_key == Some(key) || pin == Some(hash(&key, &[])));
        let boot_pcr_trusted = if secure_boot || b.boot_pcr_digest.is_some() || enrolment.is_some() {
            b.boot_pcr_digest.is_some_and(|digest| enrolment.as_ref().is_some_and(|set| set.contains(&digest)))
        } else { true };
        // With no enrolment, live verification retains its kernel/TPM verdict
        // across boots. Offline archives and explicitly wrong files remain weak.
        if b.quoted > 0 && !boot_pcr_trusted && (!live || enrolment.is_some()) {
            degraded = true;
        }
        if pin.is_some() && b.ak.is_some() && !key_trusted { degraded = true; }
        let fully_quoted = key_trusted && boot_pcr_trusted && b.complete() && b.quoted > 0 &&
            b.quoted == b.checkpoints && b.breaks == 0 && b.failures == 0 &&
            !b.pcr_mismatch && !b.boot_pcr_moved &&
            b.pending <= b.anchored && b.kernel_dropped == 0 && b.dropped == 0 &&
            b.unstated == 0 && (b.closed || active);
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
        if anchored != "quoted" { quote_required_missing = true; }
        if anchored != "quoted" || b.boot_pcr_digest.is_none() || !boot_pcr_trusted {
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
        if !live && !fully_quoted { degraded = true; }
        if b.missing > 0
            || b.kernel_dropped > 0
            || b.dropped > 0
            || b.unstated > 0
            || b.breaks > 0
            || b.pcr_mismatch
            || b.boot_pcr_moved
            || !b.complete()
        {
            degraded = true;
        }
    }
    println!(
        "way-auditlog: {} boots={} recoveries={} ak_sha256={}",
        if degraded {
            "INCOMPLETE/UNATTESTED"
        } else {
            "VERIFIED"
        },
        h.boots.len(),
        h.recoveries,
        h.ak.map(|key| hex(&hash(&key, &[]))).unwrap_or_else(|| "none".to_string())
    );
    if require_quoted && quote_required_missing {
        return Err("required quoted coverage is missing".into());
    }
    if require_enrolled && enrolled_required_missing {
        return Err("required enrolled quoted coverage is missing".into());
    }
    Ok(if degraded { 2 } else { 0 })
}
