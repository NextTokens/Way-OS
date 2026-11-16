// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{journal::*, verify::*, *};
use std::{
    thread::sleep,
    time::{Duration, Instant},
};
const EAGAIN: i32 = 11;
const EBUSY: i32 = 16;
#[derive(Debug)]
enum QuoteRefusal {
    KeyChanged,
    SelectionChanged,
    BootPcrMoved,
    ClockChanged,
    ResetNotAdvanced,
    WrongAuditPcr,
}
impl std::fmt::Display for QuoteRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::KeyChanged => "TPM attestation key changed from journal key",
            Self::SelectionChanged => "quote PCR selection changed within boot",
            Self::BootPcrMoved => "boot-chain PCRs moved within boot",
            Self::ClockChanged => "quote TPM clock changed within boot",
            Self::ResetNotAdvanced => "quote reset count did not advance across boots",
            Self::WrongAuditPcr => "Secure Boot audit PCR must be 13",
        })
    }
}
impl std::error::Error for QuoteRefusal {}
pub(crate) fn anchor_in_flight(state: u32, pending: u64, anchored: u64) -> bool {
    matches!(state, 0 | 2) && pending > anchored
}
fn permanent_quote_refusal(e: &(dyn std::error::Error + 'static)) -> bool {
    e.downcast_ref::<QuoteRefusal>().is_some()
}
fn read(dev: &File, seq: u64) -> Result<(u64, Vec<[u8; 352]>)> {
    let mut data = [[0; 352]; 64];
    let mut first = 0;
    let n = check(unsafe { al_read(dev.as_raw_fd(), seq, data.as_mut_ptr().cast(), &mut first) })?
        as usize;
    Ok((first, data[..n].to_vec()))
}
fn put(j: &mut Journal, h: &mut History, kind: u32, data: &[u8]) -> Result<()> {
    let index = j.frames;
    let tip = j.next_tip(kind, data)?;
    // Reject invalid transitions before they can become durable. A failed
    // append ends this process; restart reconstructs state from disk.
    h.accept(
        &j.file,
        Frame {
            kind,
            data: data.to_vec(),
            tip,
            index,
        },
    )?;
    j.append(kind, data)
}
fn resume(path: &str) -> Result<(Journal, History)> {
    let mut j = Journal::open(path)?;
    let forced = j.pending_repair()?.map(|(start, _, _, _)| start)
        .or(j.pending_zero_repair()?.map(|(start, _, _)| start));
    let (h, n, tip, tail) = load_with_repair(&j.file, true, forced)?;
    j.resume(n, tip, tail)?;
    // Recovery is rare. Re-walk it so the verifier sees the descriptor and
    // clears any pending quote state exactly as it does on a later restart.
    if j.frames != n {
        let (replayed, _, _, _) = load(&j.file, false)?;
        Ok((j, replayed))
    } else {
        Ok((j, h))
    }
}
fn drain(dev: &File, j: &mut Journal, h: &mut History) -> Result<()> {
    for _ in 0..256 {
        let st = Status::get(dev)?;
        let next = h
            .last()
            .filter(|b| b.id == st.boot())
            .map_or(1, |b| b.seq + 1);
        if next > st.head() + 1 {
            return Err("disk cursor is ahead of kernel".into());
        }
        if next == st.head() + 1 {
            return Ok(());
        }
        if next < st.oldest() {
            let mut data = next.to_le_bytes().to_vec();
            data.extend_from_slice(&st.0);
            eprintln!(
                "way-auditlog: GAP missing={} from={} to={} kernel_dropped={} unstated={}",
                st.oldest() - next,
                next,
                st.oldest() - 1,
                u64at(&st.0, 80),
                u64at(&st.0, 88)
            );
            put(j, h, GAP, &data)?;
            j.sync()?;
            continue;
        }
        let (first, records) = read(dev, next)?;
        if first != next {
            continue;
        } // ring wrapped during the read; take its own status next
        if records.is_empty() {
            return Ok(());
        }
        for r in records {
            put(j, h, RECORD, &r)?;
        }
        // The next checkpoint can only follow a durable drained batch.
        j.sync()?;
    }
    Ok(())
}
fn settled_sample(dev: &File, j: &mut Journal, h: &mut History, shutdown: bool)
    -> Result<Option<(Status, i32, [u8; 32])>> {
    // The kernel extends before publishing its new expected PCR. Every retry
    // drains records and takes a fresh STATUS/PCR/STATUS sample. A pending
    // anchor is an in-flight worker, not evidence of out-of-band tampering.
    for attempt in 0..3 {
        drain(dev, j, h)?;
        let st = Status::get(dev)?;
        let Some(b) = h.last() else { return Ok(None); };
        if b.id != st.boot() || b.seq != st.head() { return Ok(None); }
        let (rc, value) = pcr(b.pcr);
        if Status::get(dev)? != st { return Ok(None); }
        if rc == -EAGAIN {
            if !shutdown { return Ok(None); }
            if attempt < 2 {
                sleep(Duration::from_millis(20 << attempt));
                continue;
            }
        }
        if shutdown && rc == 0 && anchor_in_flight(u32at(&st.0, 12), b.pending, b.anchored) {
            return Ok(None);
        }
        if rc == 0 && value != st.0[160..192] {
            if anchor_in_flight(u32at(&st.0, 12), b.pending, b.anchored) { return Ok(None); }
            if attempt < 2 {
                sleep(Duration::from_millis(20 << attempt));
                continue;
            }
        }
        return Ok(Some((st, rc, value)));
    }
    Ok(None)
}
fn checkpoint(dev: &File, j: &mut Journal, h: &mut History, shutdown: bool,
              quote_disabled: &mut Option<[u8; 16]>) -> Result<bool> {
    let Some((st, rc, value)) = settled_sample(dev, j, h, shutdown)? else {
        return Ok(false);
    };
    let b = h.last().ok_or("settled sample has no boot")?;
    if quote_disabled.is_some_and(|id| id != b.id) { *quote_disabled = None; }
    let pcr_mismatch = rc == 0 && value != st.0[160..192];
    let audit_pcr = b.pcr;
    let mut data = st.0.to_vec();
    data.extend_from_slice(&value);
    data.extend_from_slice(&rc.to_le_bytes());
    data.extend_from_slice(&(shutdown as u32).to_le_bytes());
    if rc == 0 && !pcr_mismatch && !b.pcr_mismatch && u32at(&st.0, 12) == 2 &&
        (!shutdown || unsafe { al_ak_cached() } != 0) && *quote_disabled != Some(b.id) {
        let quote_once = || -> Result<Option<(bool, [u8; 256], Vec<u8>, Vec<u8>)>> {
            let mut pubkey = [0u8; 256];
            check(unsafe { al_ak_public(pubkey.as_mut_ptr()) })?;
            let new_key = h.last().and_then(|b| b.ak).is_none();
            if let Some(saved) = h.last().and_then(|b| b.ak) {
                if saved != pubkey {
                    return Err(QuoteRefusal::KeyChanged.into());
                }
            }
            let mut mask = 1u32 << audit_pcr;
            let secure = check(unsafe { al_secure_boot() })?;
            if secure == 1 {
                if audit_pcr != 13 { return Err(QuoteRefusal::WrongAuditPcr.into()); }
                for i in [0, 2, 4, 7, 8, 9, 11, 12] { mask |= 1 << i; }
            }
            if h.last().and_then(|b| b.quote_mask).is_some_and(|old| old != mask) {
                return Err(QuoteRefusal::SelectionChanged.into());
            }
            let mut values = Vec::with_capacity(4 + mask.count_ones() as usize * 32);
            values.extend_from_slice(&mask.to_le_bytes());
            for i in 0..24 {
                if mask & (1 << i) != 0 {
                    let (read_rc, pcr_value) = pcr(i);
                    check(read_rc)?;
                    values.extend_from_slice(&pcr_value);
                }
            }
            if let (Some(old), Some(current)) =
                (h.last().and_then(|b| b.boot_pcr_digest), boot_pcr_digest(mask, &values[4..])) {
                if old != current {
                    return Err(QuoteRefusal::BootPcrMoved.into());
                }
            }
            let audit_off = 4 + (mask & ((1u32 << audit_pcr) - 1)).count_ones() as usize * 32;
            if values[audit_off..audit_off + 32] != st.0[160..192] {
                return Ok(None);
            }
            let mut index = j.frames + 1;
            let mut tip = j.next_tip(CHECKPOINT, &data)?;
            if new_key {
                tip = frame_tip(KEY, index, &tip, &pubkey)?;
                index += 1;
            }
            let tip = frame_tip(PCRS, index, &tip, &values)?;
            let nonce = hash(b"WAYQUOTE01", &tip);
            let mut attest = [0u8; 160];
            let mut len = 0u16;
            let mut sig = [0u8; 256];
            check(unsafe { al_quote(nonce.as_ptr(), mask, attest.as_mut_ptr(), &mut len, sig.as_mut_ptr()) })?;
            if len as usize > attest.len() || Status::get(dev)? != st {
                return Ok(None);
            }
            let mut off = 4;
            for i in 0..24 {
                if mask & (1 << i) != 0 {
                    let (read_rc, pcr_value) = pcr(i);
                    check(read_rc)?;
                    if values[off..off + 32] != pcr_value {
                        return Ok(None);
                    }
                    off += 32;
                }
            }
            check(unsafe { al_verify_quote(pubkey.as_ptr(), attest.as_ptr(), len, sig.as_ptr(),
                nonce.as_ptr(), mask, values[4..].as_ptr(), mask.count_ones()) })?;
            let (reset, firmware) = quote_clock(&attest[..len as usize])?;
            if h.last().and_then(|b| b.reset_count).is_some_and(|old| old != reset) ||
               h.last().and_then(|b| b.firmware_version).is_some_and(|old| old != firmware) {
                return Err(QuoteRefusal::ClockChanged.into());
            }
            if h.last().and_then(|b| b.reset_count).is_none() && h.boots[..h.boots.len()-1]
                .iter().rev().filter(|old| old.ak == Some(pubkey))
                .find_map(|old| old.reset_count).is_some_and(|old| reset <= old) {
                return Err(QuoteRefusal::ResetNotAdvanced.into());
            }
            let mut quote = mask.to_le_bytes().to_vec();
            quote.extend_from_slice(&len.to_le_bytes());
            quote.extend_from_slice(&attest[..len as usize]);
            quote.extend_from_slice(&sig);
            Ok(Some((new_key, pubkey, values, quote)))
        };
        let mut quoted = quote_once();
        for attempt in 0..2 {
            let transient_tpm = matches!(&quoted, Err(e) if e.downcast_ref::<std::io::Error>()
                .is_some_and(|io| matches!(io.raw_os_error(), Some(EAGAIN | EBUSY))));
            if !transient_tpm { break; }
            sleep(Duration::from_millis(20 << attempt));
            if Status::get(dev)? != st { return Ok(false); }
            quoted = quote_once();
        }
        match quoted {
            Ok(None) if !shutdown => return Ok(false),
            Ok(Some((new_key, pubkey, values, quote))) => {
                put(j, h, CHECKPOINT, &data)?;
                if new_key { put(j, h, KEY, &pubkey)?; }
                put(j, h, PCRS, &values)?;
                put(j, h, QUOTE, &quote)?;
            }
            other => {
                if !shutdown && matches!(&other, Err(e) if e.downcast_ref::<std::io::Error>()
                    .is_some_and(|io| matches!(io.raw_os_error(), Some(EAGAIN | EBUSY)))) {
                    return Ok(false);
                }
                if let Err(e) = other {
                    eprintln!("way-auditlog: quote unavailable; saving unquoted checkpoint: {e}");
                    if permanent_quote_refusal(e.as_ref()) {
                        *quote_disabled = Some(b.id);
                    }
                }
                let (fallback_rc, fallback_value) = pcr(audit_pcr);
                if Status::get(dev)? != st { return Ok(false); }
                if fallback_rc == 0 && fallback_value != st.0[160..192] {
                    return Ok(false);
                }
                data[192..224].copy_from_slice(&fallback_value);
                data[224..228].copy_from_slice(&fallback_rc.to_le_bytes());
                put(j, h, CHECKPOINT, &data)?;
            }
        }
    } else {
        if pcr_mismatch {
            eprintln!("way-auditlog: audit PCR disagrees with kernel chain; saving unquoted checkpoint");
        }
        put(j, h, CHECKPOINT, &data)?;
    }
    // A quote may leave an orphan PCRS after a crash. Complete frames from
    // either side of this sync are replayed and validated on restart.
    j.sync()?;
    Ok(true)
}
pub fn run(path: &str) -> Result<()> {
    check(unsafe { al_drop(0x80) })?;
    // Only the link helper writes; the collector keeps CAP_AUDIT_READ alone.
    check(unsafe { al_drop_audit_write() })?;
    check(unsafe { al_signals() })?;
    let dev = File::open("/dev/way")?;
    let (mut j, mut h) = resume(path)?;
    let mut last_attempt = Instant::now() - Duration::from_secs(2);
    let mut quote_disabled = None;
    eprintln!("way-auditlog: collecting with rights=0x80");
    while unsafe { al_stopped() } == 0 {
        drain(&dev, &mut j, &mut h)?;
        if last_attempt.elapsed() >= Duration::from_secs(1) {
            last_attempt = Instant::now();
            checkpoint(&dev, &mut j, &mut h, false, &mut quote_disabled)?;
        }
        sleep(Duration::from_millis(10));
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut backoff = Duration::from_millis(20);
    while !checkpoint(&dev, &mut j, &mut h, true, &mut quote_disabled)? {
        if Instant::now() >= deadline {
            return Err("shutdown checkpoint did not settle within 5 seconds".into());
        }
        sleep(backoff);
        backoff = (backoff * 2).min(Duration::from_millis(500));
    }
    eprintln!("way-auditlog: shutdown checkpoint durable");
    Ok(())
}
pub fn link(path: &str) -> Result<()> {
    // The short-lived startup helper is separate from the read-only daemon.
    // It exits before ExecStart; its write right is never inherited by it.
    check(unsafe { al_drop(0x180) })?;
    let dev = File::open("/dev/way")?;
    let (_j, h) = resume(path)?;
    let st = Status::get(&dev)?;
    let expected = if let Some(b) = h.last().filter(|b| b.id == st.boot()) {
        if b.first_user {
            return Ok(());
        }
        b.link.clone()
    } else {
        h.next_link()
    };
    // An EMIT whose process died before collecting its result must not be
    // emitted twice. Search the kernel first, and refuse if the evidence aged out.
    if st.oldest() != 1 {
        eprintln!("way-auditlog: first USER may have wrapped; collector will retain a partial boot");
        return Ok(());
    }
    let mut next = 1;
    while next <= st.head() {
        let (first, records) = read(&dev, next)?;
        if first != next || records.is_empty() {
            eprintln!("way-auditlog: ring moved while finding first USER; collector will retain a partial boot");
            return Ok(());
        }
        for r in records {
            if u32at(&r, 4) == 256 {
                if u16at(&r, 78) == 128 && r[80..208] == expected {
                    return Ok(());
                }
                eprintln!("way-auditlog: another writer emitted first USER; collector will retain a weak link verdict");
                return Ok(());
            }
            next = u64at(&r, 8) + 1;
        }
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let rc = unsafe { al_emit(dev.as_raw_fd(), expected.as_ptr(), expected.len() as u32) };
        if rc != -11 {
            check(rc)?;
            break;
        }
        if Instant::now() >= deadline {
            return Err("boot link admission timeout".into());
        }
        sleep(Duration::from_millis(100));
    }
    // Detect a startup ordering violation, including one racing EMIT.
    let mut next = 1;
    loop {
        let (first, records) = read(&dev, next)?;
        if first != next || records.is_empty() {
            eprintln!("way-auditlog: cannot confirm boot link; collector will verify retained records");
            return Ok(());
        }
        for r in records {
            if u32at(&r, 4) == 256 {
                if u16at(&r, 78) == 128 && r[80..208] == expected {
                    return Ok(());
                }
                eprintln!("way-auditlog: boot link was not first USER; collector will retain a weak link verdict");
                return Ok(());
            }
            next = u64at(&r, 8) + 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Write, os::unix::fs::PermissionsExt};

    #[test]
    fn resume_keeps_a_zero_tail_mark_across_restarts() {
        let base = std::env::temp_dir().join(format!("audit-zero-resume-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let path = base.join("journal.wal");
        let mut j = Journal::open(path.to_str().unwrap()).unwrap();
        let mut record = [0; 352];
        record[0..2].copy_from_slice(&1u16.to_le_bytes());
        record[2..4].copy_from_slice(&320u16.to_le_bytes());
        record[4..8].copy_from_slice(&1u32.to_le_bytes());
        record[8..16].copy_from_slice(&1u64.to_le_bytes());
        record[16..32].copy_from_slice(&[8; 16]);
        record[78..80].copy_from_slice(&80u16.to_le_bytes());
        record[92..96].copy_from_slice(&13u32.to_le_bytes());
        let head = hash(&[0; 32], &record[..320]);
        record[320..].copy_from_slice(&head);
        j.append(RECORD, &record).unwrap();
        j.sync().unwrap();
        j.file.write_all(&[0; SIZE]).unwrap();
        drop(j);
        let (j, h) = resume(path.to_str().unwrap()).unwrap();
        assert_eq!(j.frames, 2);
        assert_eq!(h.recoveries, 1);
        assert!(h.last().unwrap().power_loss_tail);
        assert_eq!(h.last().unwrap().seq, 1);
        drop(j);
        let (j, h) = resume(path.to_str().unwrap()).unwrap();
        assert_eq!(h.recoveries, 1);
        assert!(h.last().unwrap().power_loss_tail);
        drop(j);
        fs::remove_file(path).unwrap();
        fs::remove_dir(base).unwrap();
    }

    #[test]
    fn refused_put_does_not_change_journal() {
        let base = std::env::temp_dir().join(format!("audit-put-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let path = base.join("journal.wal");
        let mut j = Journal::open(path.to_str().unwrap()).unwrap();
        for populated in [false, true] {
            if populated {
                let mut record = [0; 352];
                record[0..2].copy_from_slice(&1u16.to_le_bytes());
                record[2..4].copy_from_slice(&320u16.to_le_bytes());
                record[4..8].copy_from_slice(&1u32.to_le_bytes());
                record[8..16].copy_from_slice(&1u64.to_le_bytes());
                record[16..32].copy_from_slice(&[1; 16]);
                record[78..80].copy_from_slice(&80u16.to_le_bytes());
                let head = hash(&[0; 32], &record[..320]);
                record[320..].copy_from_slice(&head);
                j.append(RECORD, &record).unwrap();
            }
            let (mut h, _, _, _) = crate::verify::load(&j.file, false).unwrap();
            let before = fs::read(&path).unwrap();
            assert!(put(&mut j, &mut h, CHECKPOINT, &[0; 232]).is_err());
            assert_eq!(fs::read(&path).unwrap(), before);
        }
        drop(j);
        fs::remove_file(path).unwrap();
        fs::remove_dir(base).unwrap();
    }

    #[test]
    fn shaped_bad_link_remains_collectable_and_weak() {
        fn record(seq: u64, kind: u32, payload: &[u8], prev: &[u8; 32])
            -> ([u8; 352], [u8; 32]) {
            let mut r = [0; 352];
            r[0..2].copy_from_slice(&1u16.to_le_bytes());
            r[2..4].copy_from_slice(&320u16.to_le_bytes());
            r[4..8].copy_from_slice(&kind.to_le_bytes());
            r[8..16].copy_from_slice(&seq.to_le_bytes());
            r[16..32].copy_from_slice(&[3; 16]);
            r[78..80].copy_from_slice(&(payload.len() as u16).to_le_bytes());
            r[80..80 + payload.len()].copy_from_slice(payload);
            let head = hash(prev, &r[..320]);
            r[320..].copy_from_slice(&head);
            (r, head)
        }
        let base = std::env::temp_dir().join(format!("audit-bad-link-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let path = base.join("journal.wal");
        let mut j = Journal::open(path.to_str().unwrap()).unwrap();
        let mut start = [0; 80];
        start[12..16].copy_from_slice(&13u32.to_le_bytes());
        let (first, head) = record(1, 1, &start, &[0; 32]);
        j.append(RECORD, &first).unwrap();
        let mut bad_link = [7; 128];
        bad_link[..8].copy_from_slice(LINK);
        let (second, head) = record(2, 256, &bad_link, &head);
        j.append(RECORD, &second).unwrap();
        assert!(crate::verify::load(&j.file, false).unwrap().0.last().unwrap().link_unknown);
        drop(j);
        let (mut j, mut h) = resume(path.to_str().unwrap()).unwrap();
        assert!(h.last().unwrap().link_unknown);
        let (third, _) = record(3, 256, b"later record", &head);
        put(&mut j, &mut h, RECORD, &third).unwrap();
        assert_eq!(h.last().unwrap().seq, 3);
        assert!(crate::verify::load(&j.file, false).unwrap().0.last().unwrap().link_unknown);
        drop(j);
        fs::remove_file(path).unwrap();
        fs::remove_dir(base).unwrap();
    }

    #[test]
    fn transient_tpm_errors_do_not_disable_quotes() {
        for errno in [5, EBUSY, EAGAIN] {
            assert!(!permanent_quote_refusal(&std::io::Error::from_raw_os_error(errno)));
        }
        assert!(permanent_quote_refusal(&QuoteRefusal::KeyChanged));
        assert!(!permanent_quote_refusal(&std::io::Error::other(
            "TPM attestation key changed from journal key")));
    }
    #[test]
    fn first_anchor_counts_as_in_flight() {
        assert!(anchor_in_flight(0, 2, 0));
        assert!(anchor_in_flight(2, 3, 2));
        assert!(!anchor_in_flight(0, 0, 0));
        assert!(!anchor_in_flight(1, 2, 0));
    }
}
