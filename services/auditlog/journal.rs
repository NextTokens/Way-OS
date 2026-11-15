// SPDX-License-Identifier: GPL-3.0-or-later
use crate::*;
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{FileExt, MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
};
pub const SIZE: usize = 512;
pub const RECORD: u32 = 1;
pub const GAP: u32 = 2;
pub const CHECKPOINT: u32 = 3;
pub const RECOVERY: u32 = 4;
pub const KEY: u32 = 5;
pub const PCRS: u32 = 6;
pub const QUOTE: u32 = 7;
const MAGIC: &[u8; 8] = b"WAYLOG01";
pub struct Journal {
    pub file: File,
    pub frames: u64,
    pub tip: [u8; 32],
    repair_path: PathBuf,
}
pub struct Frame {
    pub kind: u32,
    pub data: Vec<u8>,
    pub tip: [u8; 32],
    pub index: u64,
}
fn encode(kind: u32, index: u64, prev: &[u8; 32], data: &[u8]) -> Result<[u8; SIZE]> {
    if data.len() > 424 {
        return Err("oversize journal frame".into());
    }
    let mut b = [0; SIZE];
    b[..8].copy_from_slice(MAGIC);
    b[8..12].copy_from_slice(&kind.to_le_bytes());
    b[12..16].copy_from_slice(&(data.len() as u32).to_le_bytes());
    b[16..24].copy_from_slice(&index.to_le_bytes());
    b[24..56].copy_from_slice(prev);
    b[56..56 + data.len()].copy_from_slice(data);
    let tip = hash(&b[..480], &[]);
    b[480..].copy_from_slice(&tip);
    Ok(b)
}
fn read_at(f: &File, offset: u64) -> Result<[u8; SIZE]> {
    let mut b = [0; SIZE];
    f.read_exact_at(&mut b, offset)?;
    Ok(b)
}
fn decode(b: &[u8; SIZE], index: u64, prev: &[u8; 32]) -> Result<Frame> {
    let len = u32at(b, 12) as usize;
    if &b[..8] != MAGIC
        || len > 424
        || u64at(b, 16) != index
        || &b[24..56] != prev
        || b[56 + len..480].iter().any(|v| *v != 0)
        || hash(&b[..480], &[]) != b[480..]
    {
        return Err(format!("journal frame {index}: header/hash/sequence break").into());
    }
    Ok(Frame {
        kind: u32at(b, 8),
        data: b[56..56 + len].to_vec(),
        tip: b[480..].try_into().unwrap(),
        index,
    })
}
fn recovery_at(f: &File, start: u64, full: u64, prev: &[u8; 32]) -> Result<Option<(Frame, u64)>> {
    for end in start + 1..(start + 2).min(full) {
        let raw = read_at(f, end * SIZE as u64)?;
        let Ok(r) = decode(&raw, end, prev) else { continue; };
        if r.kind != RECOVERY { continue; }
        // Old single-slot descriptors had no separate torn-length field.
        if r.data.len() != 36 && r.data.len() != 40 {
            return Err("bad recovery descriptor".into());
        }
        let n = u32at(&r.data, 0) as usize;
        let original = if r.data.len() == 40 { u32at(&r.data, 4) as usize } else { n };
        if !(1..SIZE).contains(&original) || n != original {
            return Err("bad recovery byte count".into());
        }
        let mut bytes = [0; SIZE];
        f.read_exact_at(&mut bytes, start * SIZE as u64)?;
        let digest = if r.data.len() == 40 { &r.data[8..] } else { &r.data[4..] };
        if bytes[n..].iter().any(|v| *v != 0) || hash(&bytes[..n], &[]) != digest[..] {
            return Err("recovery does not describe preserved torn bytes".into());
        }
        return Ok(Some((r, end)));
    }
    Ok(None)
}
// Walk without loading the log into memory. A recovery frame authenticates the
// preserved bytes of one torn slot; it never advances the kernel record cursor.
pub fn walk(
    f: &File,
    mut visit: impl FnMut(Frame) -> Result<()>,
    allow_tail: bool,
    forced_tail_at: Option<u64>,
) -> Result<(u64, [u8; 32], Vec<u8>)> {
    let len = f.metadata()?.len();
    let full = len / SIZE as u64;
    let mut prev = [0; 32];
    let mut i = 0;
    while i < full {
        if forced_tail_at == Some(i) {
            if len - i * SIZE as u64 > (2 * SIZE) as u64 {
                return Err("journal repair suffix exceeds two slots".into());
            }
            let mut tail = vec![0; (len - i * SIZE as u64) as usize];
            f.read_exact_at(&mut tail, i * SIZE as u64)?;
            return Ok((i, prev, tail));
        }
        let raw = read_at(f, i * SIZE as u64)?;
        let decoded = decode(&raw, i, &prev);
        // A zero-padded torn frame may itself decode. Look for its recovery
        // before accepting it, including after a prior repair was torn.
        let next_prev = decoded.as_ref().map_or(&prev, |r| &r.tip);
        let next_bad = i + 1 < full &&
            decode(&read_at(f, (i + 1) * SIZE as u64)?, i + 1, next_prev).is_err();
        let recovery = if decoded.is_err() || next_bad {
            recovery_at(f, i, full, &prev)?
        } else { None };
        let frame = if let Some((r, end)) = recovery {
            i = end;
            r
        } else if let Ok(r) = decoded {
            if r.kind == RECOVERY { return Err("recovery without a torn slot".into()); }
            r
        } else { return Err(format!("journal frame {i}: header/hash/sequence break").into()); };
        prev = frame.tip;
        visit(frame)?;
        i += 1;
    }
    let mut tail = vec![0; (len % SIZE as u64) as usize];
    f.read_exact_at(&mut tail, full * SIZE as u64)?;
    if forced_tail_at == Some(full) { return Ok((full, prev, tail)); }
    if !allow_tail && !tail.is_empty() {
        return Err("incomplete final journal frame".into());
    }
    Ok((full, prev, tail))
}
impl Journal {
    pub fn pending_repair(&self) -> Result<Option<(u64, usize, [u8; 32], [u8; 32])>> {
        let mut intent = match OpenOptions::new().read(true).custom_flags(0x20000 /* O_NOFOLLOW */)
            .open(&self.repair_path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let m = intent.metadata()?;
        if !m.is_file() || m.uid() != self.file.metadata()?.uid() ||
            m.mode() & 0o777 != 0o600 || m.nlink() != 1 || m.len() != 116 {
            return Err("invalid journal repair intent file".into());
        }
        let mut bytes = [0; 116];
        intent.read_exact(&mut bytes)?;
        if &bytes[..8] != b"WAYREP01" || hash(&bytes[..84], &[]) != bytes[84..] {
            return Err("invalid journal repair intent".into());
        }
        let start = u64at(&bytes, 8);
        let original_len = u32at(&bytes, 16) as usize;
        let original_end = start.checked_mul(SIZE as u64)
            .and_then(|offset| offset.checked_add(original_len as u64));
        let file_len = self.file.metadata()?.len();
        if !(1..SIZE).contains(&original_len) || original_end.is_none_or(|end| end > file_len) ||
            file_len.checked_sub(start.checked_mul(SIZE as u64)
                .ok_or("invalid journal repair intent offset")?).is_none_or(|n| n > (2 * SIZE) as u64) {
            return Err("invalid journal repair intent offset".into());
        }
        Ok(Some((start, original_len,
            bytes[20..52].try_into().unwrap(), bytes[52..84].try_into().unwrap())))
    }
    fn save_repair_intent(&self, tail: &[u8]) -> Result<()> {
        let mut bytes = b"WAYREP01".to_vec();
        bytes.extend_from_slice(&self.frames.to_le_bytes());
        bytes.extend_from_slice(&u32::try_from(tail.len())?.to_le_bytes());
        bytes.extend_from_slice(&self.tip);
        bytes.extend_from_slice(&hash(tail, &[]));
        bytes.extend_from_slice(&hash(&bytes, &[]));
        let staging = self.repair_path.with_extension("repair.new");
        // A crash before rename cannot have started the journal append.
        match fs::remove_file(&staging) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        let mut intent = OpenOptions::new().write(true).create_new(true).mode(0o600)
            .open(&staging)?;
        intent.write_all(&bytes)?;
        intent.sync_all()?;
        fs::rename(staging, &self.repair_path)?;
        File::open(self.repair_path.parent().ok_or("repair intent has no parent")?)?.sync_all()?;
        Ok(())
    }
    pub fn next_tip(&self, kind: u32, data: &[u8]) -> Result<[u8; 32]> {
        frame_tip(kind, self.frames, &self.tip, data)
    }
}
pub fn frame_tip(kind: u32, index: u64, prev: &[u8; 32], data: &[u8]) -> Result<[u8; 32]> {
        let frame = encode(kind, index, prev, data)?;
        Ok(frame[480..].try_into().unwrap())
}
impl Journal {
    pub fn open(path: &str) -> Result<Self> {
        // The service manager creates this private directory before dropping uid.
        let parent = Path::new(path).parent().ok_or("log has no parent")?;
        let m = fs::symlink_metadata(parent)?;
        extern "C" {
            fn geteuid() -> u32;
        }
        let uid = unsafe { geteuid() };
        if !m.is_dir() || m.uid() != uid || m.mode() & 0o077 != 0 {
            return Err("log directory must be owned by collector and mode 0700".into());
        }
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(0x20000 /* O_NOFOLLOW */)
            .open(path)?;
        let m = file.metadata()?;
        if !m.is_file() || m.uid() != uid || m.mode() & 0o777 != 0o600 || m.nlink() != 1 {
            return Err("log must be a private regular 0600 file with one link".into());
        }
        check(unsafe { al_lock(file.as_raw_fd()) })?;
        File::open(parent)?.sync_all()?;
        Ok(Self {
            file,
            frames: 0,
            tip: [0; 32],
            repair_path: PathBuf::from(format!("{path}.repair")),
        })
    }
    pub fn resume(&mut self, frames: u64, tip: [u8; 32], tail: Vec<u8>) -> Result<()> {
        self.frames = frames;
        self.tip = tip;
        if !tail.is_empty() {
            let pending = self.pending_repair()?;
            let original_len = if let Some((start, original_len, original_tip, original_hash)) = pending {
                if start != frames || original_tip != tip || original_len > tail.len() ||
                    hash(&tail[..original_len], &[]) != original_hash {
                    return Err("journal repair intent disagrees with preserved bytes".into());
                }
                original_len
            } else {
                if !(1..SIZE).contains(&tail.len()) {
                    return Err("invalid torn journal slot length".into());
                }
                self.save_repair_intent(&tail)?;
                tail.len()
            };
            eprintln!(
                "way-auditlog: recovering {} torn tail bytes; replaying from durable record",
                original_len
            );
            let mut data = u32::try_from(original_len)?.to_le_bytes().to_vec();
            data.extend_from_slice(&u32::try_from(original_len)?.to_le_bytes());
            data.extend_from_slice(&hash(&tail[..original_len], &[]));
            let frame = encode(RECOVERY, self.frames + 1, &self.tip, &data)?;
            let mut repair = vec![0; SIZE - original_len];
            repair.extend_from_slice(&frame);
            let written = tail.len() - original_len;
            if written == repair.len() && tail[original_len..] == repair {
                // The append completed before the intent could be removed.
                self.file.sync_data()?;
            } else if pending.is_some() {
                // A crash can leave any suffix shape. The intent authenticates
                // the preserved bytes, so discard only the attempted repair.
                self.file.set_len(frames.checked_mul(SIZE as u64)
                    .and_then(|n| n.checked_add(original_len as u64))
                    .ok_or("journal repair offset overflow")?)?;
                self.file.sync_data()?;
                self.file.write_all(&repair)?;
                self.file.sync_data()?;
            } else {
                self.file.write_all(&repair)?;
                self.file.sync_data()?;
            }
            self.tip.copy_from_slice(&frame[480..]);
            self.frames += 2;
            fs::remove_file(&self.repair_path)?;
            File::open(self.repair_path.parent().ok_or("repair intent has no parent")?)?.sync_all()?;
        }
        Ok(())
    }
    pub fn append(&mut self, kind: u32, data: &[u8]) -> Result<()> {
        let b = encode(kind, self.frames, &self.tip, data)?;
        self.file.write_all(&b)?;
        self.tip.copy_from_slice(&b[480..]);
        self.frames += 1;
        Ok(())
    }
    pub fn sync(&self) -> Result<()> {
        self.file.sync_data()?;
        Ok(())
    }
}
// Anchor targets can predate the ring. Search earlier durable frames without an
// unbounded in-memory sequence->hash index. Usually the target is adjacent.
pub fn prior_hash(file: &File, frame: u64, boot: &[u8; 16], seq: u64) -> Result<Option<[u8; 32]>> {
    for i in (0..frame).rev() {
        let b = read_at(file, i * SIZE as u64)?;
        if &b[..8] != MAGIC
            || u32at(&b, 8) != RECORD
            || u32at(&b, 12) != 352
            || hash(&b[..480], &[]) != b[480..]
        {
            continue;
        }
        let r = &b[56..408];
        if r[16..32] != *boot {
            return Ok(None);
        }
        let n = u64at(r, 8);
        if n == seq {
            return Ok(Some(r[320..352].try_into().unwrap()));
        }
        if n < seq {
            return Ok(None);
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn crash_at_batch_boundary_replays_only_surviving_records() {
        let base = std::env::temp_dir().join(format!("audit-batch-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let mut records = Vec::new();
        let mut head = [0; 32];
        for seq in 1u64..=128 {
            let mut record = [0; 352];
            record[0..2].copy_from_slice(&1u16.to_le_bytes());
            record[2..4].copy_from_slice(&320u16.to_le_bytes());
            record[4..8].copy_from_slice(&(if seq == 1 { 1u32 } else { 256u32 }).to_le_bytes());
            record[8..16].copy_from_slice(&seq.to_le_bytes());
            record[16..32].copy_from_slice(&[9; 16]);
            if seq == 1 {
                record[78..80].copy_from_slice(&80u16.to_le_bytes());
                record[92..96].copy_from_slice(&13u32.to_le_bytes());
            } else {
                record[78..80].copy_from_slice(&1u16.to_le_bytes());
                record[80] = b'x';
            }
            head = hash(&head, &record[..320]);
            record[320..].copy_from_slice(&head);
            records.push(record);
        }
        for torn in [false, true] {
            let path = base.join(if torn { "torn.wal" } else { "boundary.wal" });
            let mut j = Journal::open(path.to_str().unwrap()).unwrap();
            for record in &records[..64] { j.append(RECORD, record).unwrap(); }
            j.sync().unwrap();
            if torn {
                j.append(RECORD, &records[64]).unwrap();
                let partial = encode(RECORD, j.frames, &j.tip, &records[65]).unwrap();
                j.file.write_all(&partial[..211]).unwrap();
            }
            drop(j); // process crash, including a possible partial next batch
            let mut j = Journal::open(path.to_str().unwrap()).unwrap();
            let forced = j.pending_repair().unwrap().map(|(start, _, _, _)| start);
            let (mut h, frames, tip, tail) = verify::load_with_repair(&j.file, true, forced).unwrap();
            assert_eq!(h.last().unwrap().seq, if torn { 65 } else { 64 });
            j.resume(frames, tip, tail).unwrap();
            h.tip = j.tip;
            for record in &records[if torn { 65 } else { 64 }..] {
                let index = j.frames;
                let tip = j.next_tip(RECORD, record).unwrap();
                h.accept(&j.file, Frame { kind: RECORD, data: record.to_vec(), tip, index }).unwrap();
                j.append(RECORD, record).unwrap();
            }
            j.sync().unwrap();
            let (replayed, _, _, tail) = verify::load(&j.file, false).unwrap();
            assert!(tail.is_empty());
            assert_eq!(replayed.last().unwrap().seq, 128);
            assert_eq!(replayed.last().unwrap().missing, 0);
            assert_eq!(replayed.recoveries, u64::from(torn));
            drop(j);
            fs::remove_file(path).unwrap();
        }
        fs::remove_dir(base).unwrap();
    }

    #[test]
    fn collector_retries_a_verifier_lock_and_opens_after_release() {
        extern "C" { fn flock(fd: i32, operation: i32) -> i32; }
        let base = std::env::temp_dir().join(format!("audit-lock-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let path = base.join("journal.wal");
        let held = OpenOptions::new().read(true).write(true).create_new(true)
            .mode(0o600).open(&path).unwrap();
        assert_eq!(unsafe { flock(held.as_raw_fd(), 1 /* LOCK_SH */) }, 0);
        let contender = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        let start = std::time::Instant::now();
        let rc = unsafe { al_lock(contender.as_raw_fd()) };
        assert!(rc < 0);
        assert_eq!(std::io::Error::from_raw_os_error(-rc).kind(), std::io::ErrorKind::WouldBlock);
        assert!(start.elapsed() >= std::time::Duration::from_millis(50));
        drop(held);
        let journal = Journal::open(path.to_str().unwrap()).unwrap();
        drop(journal);
        drop(contender);
        fs::remove_file(path).unwrap();
        fs::remove_dir(base).unwrap();
    }

    #[test]
    fn every_interrupted_repair_cut_resumes_exactly_once() {
        let base = std::env::temp_dir().join(format!("audit-repair-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let original = encode(CHECKPOINT, 0, &[0; 32], &[1; 232]).unwrap();
        for len in [1, 100, 411, 412, 511] {
            for cut in 0..=2 * SIZE - len {
                let path = base.join(format!("{len}-{cut}.wal"));
                let mut j = Journal::open(path.to_str().unwrap()).unwrap();
                let first = &original[..len];
                j.file.write_all(first).unwrap();
                j.save_repair_intent(first).unwrap();
                let mut descriptor = (first.len() as u32).to_le_bytes().to_vec();
                descriptor.extend_from_slice(&(first.len() as u32).to_le_bytes());
                descriptor.extend_from_slice(&hash(first, &[]));
                let recovery = encode(RECOVERY, 1, &[0; 32], &descriptor).unwrap();
                let mut repair = vec![0; SIZE - first.len()];
                repair.extend_from_slice(&recovery);
                j.file.write_all(&repair[..cut]).unwrap();
                j.file.sync_data().unwrap();
                let (h, n, tip, tail) = verify::load_with_repair(&j.file, true, Some(0)).unwrap();
                assert_eq!(n, 0, "len={len} cut={cut}");
                assert_eq!(h.recoveries, 0, "len={len} cut={cut}");
                j.resume(n, tip, tail).unwrap();
                let (h, _, _, tail) = verify::load(&j.file, false).unwrap();
                assert_eq!(h.recoveries, 1, "len={len} cut={cut}");
                assert!(tail.is_empty());
                let mut expected = first.to_vec();
                expected.extend_from_slice(&repair);
                assert_eq!(fs::read(&path).unwrap(), expected, "len={len} cut={cut}");
                assert!(!base.join(format!("{len}-{cut}.wal.repair")).exists());
                drop(j);
                fs::remove_file(path).unwrap();
            }
        }
        fs::remove_dir(base).unwrap();
    }

    #[test]
    fn durable_intent_rewrites_nonprefix_suffix() {
        let base = std::env::temp_dir().join(format!("audit-repair-mismatch-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let original = encode(CHECKPOINT, 0, &[0; 32], &[1; 232]).unwrap();
        for len in [1, 100, 411, 412, 511] {
            for (shape, suffix) in [
                ("zero", vec![0; 2 * SIZE - len]),
                ("garbage", (0..2 * SIZE - len)
                    .map(|i| (i as u8).wrapping_mul(73).wrapping_add(41)).collect()),
                ("short", vec![0x5a; 17]),
            ] {
                let path = base.join(format!("{len}-{shape}.wal"));
                let mut j = Journal::open(path.to_str().unwrap()).unwrap();
                let first = &original[..len];
                j.file.write_all(first).unwrap();
                j.save_repair_intent(first).unwrap();
                // The intent authenticates the original prefix even when a
                // subsequent repair suffix is unrelated or shorter than a slot.
                j.file.write_all(&suffix).unwrap();
                j.file.sync_data().unwrap();
                let (_, n, tip, tail) = verify::load_with_repair(&j.file, true, Some(0)).unwrap();
                j.resume(n, tip, tail).unwrap();
                let (h, _, _, tail) = verify::load(&j.file, false).unwrap();
                assert_eq!(h.recoveries, 1, "len={len}");
                assert!(tail.is_empty());
                let mut descriptor = (len as u32).to_le_bytes().to_vec();
                descriptor.extend_from_slice(&(len as u32).to_le_bytes());
                descriptor.extend_from_slice(&hash(first, &[]));
                let recovery = encode(RECOVERY, 1, &[0; 32], &descriptor).unwrap();
                let mut expected = first.to_vec();
                expected.extend_from_slice(&vec![0; SIZE - len]);
                expected.extend_from_slice(&recovery);
                assert_eq!(fs::read(&path).unwrap(), expected, "len={len}");
                assert!(!base.join(format!("{len}-{shape}.wal.repair")).exists());
                drop(j);
                fs::remove_file(path).unwrap();
            }
        }
        fs::remove_dir(base).unwrap();
    }

    #[test]
    fn repair_intent_disambiguates_valid_zero_padded_frame() {
        let base = std::env::temp_dir().join(format!("audit-intent-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let path = base.join("journal.wal");
        let mut j = Journal::open(path.to_str().unwrap()).unwrap();
        let candidate = (0u32..10000).find_map(|n| {
            let frame = encode(CHECKPOINT, 0, &[0; 32], &n.to_le_bytes()).unwrap();
            (frame[511] == 0).then_some(frame)
        }).unwrap();
        let original = &candidate[..511];
        j.file.write_all(original).unwrap();
        j.save_repair_intent(original).unwrap();
        j.file.write_all(&[0]).unwrap();
        j.file.sync_data().unwrap();
        assert!(verify::run(path.to_str().unwrap(), false, None, None, false, false)
            .unwrap_err().to_string().contains("unfinished journal repair"));
        let (h, frames, tip, tail) = verify::load_with_repair(&j.file, true, Some(0)).unwrap();
        assert_eq!(h.recoveries, 0);
        assert_eq!(frames, 0);
        j.resume(frames, tip, tail).unwrap();
        let (h, _, _, _) = verify::load(&j.file, false).unwrap();
        assert_eq!(h.recoveries, 1);
        drop(j);
        fs::remove_file(path).unwrap();
        fs::remove_dir(base).unwrap();
    }

    #[test]
    fn oversized_repair_intent_suffix_is_refused_before_loading() {
        let base = std::env::temp_dir().join(format!("audit-repair-bound-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let path = base.join("journal.wal");
        let mut j = Journal::open(path.to_str().unwrap()).unwrap();
        j.file.write_all(&[1]).unwrap();
        j.save_repair_intent(&[1]).unwrap();
        j.file.write_all(&[0; 2 * SIZE]).unwrap();
        assert!(j.pending_repair().unwrap_err().to_string().contains("offset"));
        drop(j);
        fs::remove_file(base.join("journal.wal.repair")).unwrap();
        fs::remove_file(path).unwrap();
        fs::remove_dir(base).unwrap();
    }
}
