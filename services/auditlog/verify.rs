// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{journal::*, *};
pub const LINK: &[u8; 8] = b"WALINK01";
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
    pub link: Vec<u8>,
    pub pending: u64,
    pub start: bool,
    pub closed: bool,
    pub anchor_unknown: bool,
    pub ak: Option<[u8; 256]>,
    pub quoted: u64,
    pub needs_quote: bool,
    pub pending_quote: Option<(u32, Vec<u8>, [u8; 32])>,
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
            link,
            pending: 0,
            start: false,
            closed: false,
            anchor_unknown: false,
            ak: None,
            quoted: 0,
            needs_quote: false,
            pending_quote: None,
        }
    }
    pub fn complete(&self) -> bool {
        self.start && self.missing == 0 && self.first_user && !self.anchor_unknown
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
        if frame.kind != QUOTE {
            if let Some(b) = self.boots.last_mut() {
                if b.pending_quote.is_some() && frame.kind != RECOVERY {
                    return Err("quote missing after PCR snapshot".into());
                }
                if frame.kind == RECOVERY { b.pending_quote = None; }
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
                                || (index == 1
                                    && (flags != 1 || breaks != 0 || p[24..56] != [0; 32]))
                                || (index > 1
                                    && (breaks != b.breaks + flags
                                        || (flags == 0 && p[24..56] != b.expected))))
                        {
                            return Err("anchor history/base/break count mismatch".into());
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
                            if p != b.link {
                                return Err(
                                    "first USER record is not the expected previous-boot link"
                                        .into(),
                                );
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
                    || u64at(&st.0, 56) != b.anchored
                    || u64at(&st.0, 64) != b.anchors as u64
                    || u64at(&st.0, 72) != b.breaks as u64
                    || st.0[160..192] != b.expected
                {
                    return Err("checkpoint disagrees with kernel records".into());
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
                    if b.anchors > 0 && u32at(&st.0, 12) == 2 {
                        b.observations += 1;
                    }
                    if b.observed != b.expected {
                        return Err("checkpoint TPM mismatch".into());
                    }
                }
                let reason = u32at(d, 228);
                if reason > 1 {
                    return Err("bad checkpoint reason".into());
                }
                b.closed = reason == 1;
                b.checkpoints += 1;
                b.needs_quote = u32at(d, 224) == 0 && u32at(&st.0, 12) == 2;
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
    let mut h = History::default();
    let (n, tip, tail) = walk(f, |r| h.accept(f, r), allow_tail)?;
    Ok((h, n, tip, tail))
}
pub fn run(path: &str, live: bool, pin: Option<[u8; 32]>) -> Result<i32> {
    let file = File::open(path)?;
    let (h, _, _, _) = load(&file, false)?;
    let last = h.last().ok_or("empty log")?;
    if let Some(pin) = pin {
        for b in &h.boots {
            if let Some(key) = b.ak {
                if hash(&key, &[]) != pin {
                    return Err("attestation key does not match trusted pin".into());
                }
            }
        }
    }
    let mut live_ok = false;
    let mut live_matches = false;
    let mut live_key: Option<[u8; 256]> = None;
    if live {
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
            check(unsafe { al_ak_public(current.as_mut_ptr()) })?;
            if current != saved { return Err("attestation key changed from live TPM".into()); }
            live_key = Some(current);
        }
        if last.anchors > 0 {
            check(rc)?;
            if value != last.expected {
                return Err("live TPM mismatch: truncation or rewritten history".into());
            }
            live_matches = true;
            live_ok = last.complete() && last.breaks == 0 && last.pending <= last.anchored;
        }
        if before.head() != last.seq || before.0[96..128] != last.head {
            return Err(
                "live head mismatch: log truncated or stale (including unanchored suffix)".into(),
            );
        }
    }
    let mut degraded = live && !live_ok;
    for (i, b) in h.boots.iter().enumerate() {
        let active = live && i + 1 == h.boots.len();
        let key_trusted = b.ak.is_some_and(|key| live_key == Some(key) || pin == Some(hash(&key, &[])));
        let fully_quoted = key_trusted && b.complete() && b.quoted > 0 &&
            b.quoted == b.checkpoints && b.breaks == 0 && b.failures == 0 &&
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
        println!("boot={} intact={} anchored={} records={} gaps={} dropped={} unstated={} breaks={} anchor_failures={} checkpoints={} quotes={} shutdown={} link={}",
            hex(&b.id), if b.complete() {"yes"} else {"partial"}, anchored, b.seq,
            b.missing, b.kernel_dropped.max(b.dropped+b.unstated), b.unstated, b.breaks, b.failures, b.checkpoints, b.quoted, b.closed, b.first_user);
        if !live && !fully_quoted { degraded = true; }
        if b.missing > 0
            || b.kernel_dropped > 0
            || b.dropped > 0
            || b.unstated > 0
            || b.breaks > 0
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
    Ok(if degraded { 2 } else { 0 })
}
