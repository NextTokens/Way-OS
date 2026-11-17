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
// A read drains at most 64 records; a checkpoint adds at most four frames.
const MAX_UNSYNCED_BYTES: usize = (64 + 4) * SIZE;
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
    #[cfg(test)]
    FRAME_READS.with(|reads| reads.set(reads.get() + 1));
    let mut b = [0; SIZE];
    f.read_exact_at(&mut b, offset)?;
    Ok(b)
}
#[cfg(test)]
thread_local! {
    pub(crate) static FRAME_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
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
fn zero_recovery_data(start: u64, bytes: usize) -> Result<Vec<u8>> {
    let mut data = b"WALZERO1".to_vec();
    data.extend_from_slice(&start.to_le_bytes());
    data.extend_from_slice(&u32::try_from(bytes)?.to_le_bytes());
    data.extend_from_slice(&u32::try_from(bytes.div_ceil(SIZE))?.to_le_bytes());
    Ok(data)
}
fn is_zero_recovery(frame: &Frame) -> bool {
    let d = &frame.data;
    d.len() == 24 && &d[..8] == b"WALZERO1" &&
        u64at(d, 8) == frame.index &&
        (1..=MAX_UNSYNCED_BYTES).contains(&(u32at(d, 16) as usize)) &&
        u32at(d, 20) as usize == (u32at(d, 16) as usize).div_ceil(SIZE)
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
    let mut checkpoint = None;
    while i < full {
        if forced_tail_at == Some(i) {
            if len - i * SIZE as u64 > (MAX_UNSYNCED_BYTES + SIZE) as u64 {
                return Err("journal repair suffix exceeds bounded batch".into());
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
            if r.kind == RECOVERY && !is_zero_recovery(&r) {
                return Err("recovery without a torn slot".into());
            }
            r
        } else {
            // A power cut can leave allocated, zero-filled slots after the
            // last synced prefix. Never discard nonzero or valid-looking data.
            let remaining = (len - i * SIZE as u64) as usize;
            if allow_tail && raw.iter().all(|v| *v == 0) &&
                remaining <= MAX_UNSYNCED_BYTES &&
                (checkpoint.is_some() || i < 64)
            {
                let mut tail = vec![0; remaining];
                f.read_exact_at(&mut tail, i * SIZE as u64)?;
                if tail.iter().all(|v| *v == 0) { return Ok((i, prev, tail)); }
            }
            return Err(format!("journal frame {i}: header/hash/sequence break").into());
        };
        prev = frame.tip;
        if frame.kind == CHECKPOINT { checkpoint = Some(i); }
        visit(frame)?;
        i += 1;
    }
    let mut tail = vec![0; (len % SIZE as u64) as usize];
    f.read_exact_at(&mut tail, full * SIZE as u64)?;
    if forced_tail_at == Some(full) { return Ok((full, prev, tail)); }
    if !tail.is_empty() && tail.iter().all(|v| *v == 0) &&
        checkpoint.is_none() && full >= 64 {
        return Err("zero tail is not after a durable checkpoint".into());
    }
    if !allow_tail && !tail.is_empty() {
        return Err("incomplete final journal frame".into());
    }
    Ok((full, prev, tail))
}
// A live retry already verified the prefix through `start`. Decode only frames
// appended since then; the caller rechecks that prefix once at exit.
pub fn walk_since(f: &File, start: u64, mut prev: [u8; 32],
                  mut visit: impl FnMut(Frame) -> Result<()>) -> Result<(u64, [u8; 32])> {
    let len = f.metadata()?.len();
    if len < start.checked_mul(SIZE as u64).ok_or("journal offset overflow")? {
        return Err("journal shortened during live verification".into());
    }
    if len % SIZE as u64 != 0 { return Err("incomplete final journal frame".into()); }
    let full = len / SIZE as u64;
    walk_frames(f, start, &mut prev, full, &mut visit)
}
pub fn walk_prefix(f: &File, end: u64,
                   mut visit: impl FnMut(Frame) -> Result<()>) -> Result<[u8; 32]> {
    if f.metadata()?.len() < end.checked_mul(SIZE as u64).ok_or("journal offset overflow")? {
        return Err("journal shortened during live verification".into());
    }
    let mut prev = [0; 32];
    walk_frames(f, 0, &mut prev, end, &mut visit).map(|(_, tip)| tip)
}
fn walk_frames(f: &File, start: u64, prev: &mut [u8; 32], full: u64,
               visit: &mut impl FnMut(Frame) -> Result<()>) -> Result<(u64, [u8; 32])> {
    let mut i = start;
    while i < full {
        let raw = read_at(f, i * SIZE as u64)?;
        let decoded = decode(&raw, i, prev);
        let next_prev = decoded.as_ref().map_or(&*prev, |r| &r.tip);
        let next_bad = i + 1 < full &&
            decode(&read_at(f, (i + 1) * SIZE as u64)?, i + 1, next_prev).is_err();
        let recovery = if decoded.is_err() || next_bad {
            recovery_at(f, i, full, prev)?
        } else { None };
        let frame = if let Some((r, end)) = recovery {
            i = end;
            r
        } else if let Ok(r) = decoded {
            if r.kind == RECOVERY && !is_zero_recovery(&r) {
                return Err("recovery without a torn slot".into());
            }
            r
        } else {
            return Err(format!("journal frame {i}: header/hash/sequence break").into());
        };
        *prev = frame.tip;
        visit(frame)?;
        i += 1;
    }
    Ok((i, *prev))
}
impl Journal {
    fn repair_intent(&self) -> Result<Option<[u8; 116]>> {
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
        if !matches!(&bytes[..8], b"WAYREP01" | b"WAYREP02") ||
            hash(&bytes[..84], &[]) != bytes[84..] {
            return Err("invalid journal repair intent".into());
        }
        Ok(Some(bytes))
    }
    pub fn pending_repair(&self) -> Result<Option<(u64, usize, [u8; 32], [u8; 32])>> {
        let Some(bytes) = self.repair_intent()? else { return Ok(None); };
        if &bytes[..8] == b"WAYREP02" { return Ok(None); }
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
    pub fn pending_zero_repair(&self) -> Result<Option<(u64, usize, [u8; 32])>> {
        let Some(bytes) = self.repair_intent()? else { return Ok(None); };
        if &bytes[..8] == b"WAYREP01" { return Ok(None); }
        let start = u64at(&bytes, 8);
        let original_len = u32at(&bytes, 16) as usize;
        let offset = start.checked_mul(SIZE as u64).ok_or("invalid zero repair offset")?;
        let file_len = self.file.metadata()?.len();
        if original_len == 0 || original_len > MAX_UNSYNCED_BYTES ||
            offset > file_len || file_len - offset > original_len.max(SIZE) as u64 ||
            hash(&vec![0; original_len], &[]) != bytes[52..84] {
            return Err("invalid zero repair intent".into());
        }
        Ok(Some((start, original_len, bytes[20..52].try_into().unwrap())))
    }
    fn save_intent(&self, magic: &[u8; 8], tail: &[u8]) -> Result<()> {
        let mut bytes = magic.to_vec();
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
    fn save_repair_intent(&self, tail: &[u8]) -> Result<()> {
        self.save_intent(b"WAYREP01", tail)
    }
    fn save_zero_repair_intent(&self, tail: &[u8]) -> Result<()> {
        self.save_intent(b"WAYREP02", tail)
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
        let pending_zero = self.pending_zero_repair()?;
        if pending_zero.is_some() || (!tail.is_empty() && tail.iter().all(|v| *v == 0)) {
            let (start, original_len, original_tip) = if let Some(intent) = pending_zero {
                intent
            } else {
                if tail.len() > MAX_UNSYNCED_BYTES {
                    return Err("zero tail exceeds one unsynced batch".into());
                }
                self.save_zero_repair_intent(&tail)?;
                (frames, tail.len(), tip)
            };
            if start != frames || original_tip != tip {
                return Err("zero repair intent disagrees with journal prefix".into());
            }
            let data = zero_recovery_data(start, original_len)?;
            let frame = encode(RECOVERY, frames, &tip, &data)?;
            let repair_limit = original_len.max(SIZE);
            let frame_prefix = tail.iter().take(SIZE).zip(frame.iter())
                .take_while(|(saved, expected)| saved == expected).count();
            if tail == frame {
                self.file.sync_data()?;
            } else if tail.len() <= repair_limit &&
                (tail.iter().all(|v| *v == 0) ||
                    (frame_prefix > 0 && tail[frame_prefix..].iter().all(|v| *v == 0))) {
                // The intent survives a cut before truncation, after it, or
                // during the replacement frame, including a torn sector.
                // Retry only that bounded suffix.
                self.file.set_len(frames.checked_mul(SIZE as u64)
                    .ok_or("zero repair offset overflow")?)?;
                self.file.sync_data()?;
                self.file.write_all(&frame)?;
                self.file.sync_data()?;
            } else {
                return Err("zero repair intent disagrees with preserved suffix".into());
            }
            self.tip.copy_from_slice(&frame[480..]);
            self.frames += 1;
            fs::remove_file(&self.repair_path)?;
            File::open(self.repair_path.parent().ok_or("repair intent has no parent")?)?.sync_all()?;
            eprintln!("way-auditlog: recovered {} zero-filled WAL bytes (up to {} record slots); replaying from durable record",
                original_len, original_len.div_ceil(SIZE));
            return Ok(());
        }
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

    #[test]
    fn live_retry_reads_appended_frames_and_final_scan_catches_prefix_edits() {
        let base = std::env::temp_dir().join(format!("audit-live-suffix-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        let path = base.join("journal.wal");
        let mut file = OpenOptions::new().read(true).write(true).create_new(true).open(&path).unwrap();
        let first = encode(RECORD, 0, &[0; 32], &[1]).unwrap();
        file.write_all(&first).unwrap();
        let tip: [u8; 32] = first[480..].try_into().unwrap();
        let second = encode(RECORD, 1, &tip, &[2]).unwrap();
        file.write_all(&second).unwrap();
        let mut seen = Vec::new();
        let (end, suffix_tip) = walk_since(&file, 1, tip, |frame| {
            seen.push(frame.data);
            Ok(())
        }).unwrap();
        assert_eq!((end, suffix_tip), (2, second[480..].try_into().unwrap()));
        assert_eq!(seen, vec![vec![2]]);
        file.write_all(&[7]).unwrap(); // a writer started the next frame
        assert_eq!(walk_prefix(&file, 2, |_| Ok(())).unwrap(), suffix_tip);
        file.write_all_at(&[9], 56).unwrap();
        assert!(walk_prefix(&file, 2, |_| Ok(())).is_err());
        drop(file);
        fs::remove_file(path).unwrap();
        fs::remove_dir(base).unwrap();
    }
    use crate::verify;
    use std::os::unix::fs::PermissionsExt;

    fn batch_records() -> Vec<[u8; 352]> {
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
        records
    }

    #[test]
    fn crash_at_batch_boundary_replays_only_surviving_records() {
        let base = std::env::temp_dir().join(format!("audit-batch-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let records = batch_records();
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
    fn power_cut_in_unsynced_batch_recovers_only_bounded_zero_suffix() {
        let base = std::env::temp_dir().join(format!("audit-power-{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        let records = batch_records();
        let source = base.join("source.wal");
        let mut j = Journal::open(source.to_str().unwrap()).unwrap();
        for record in &records[..64] { j.append(RECORD, record).unwrap(); }
        let mut checkpoint = vec![0; 232];
        checkpoint[0..4].copy_from_slice(&1u32.to_le_bytes());
        checkpoint[4..8].copy_from_slice(&320u32.to_le_bytes());
        checkpoint[16..20].copy_from_slice(&13u32.to_le_bytes());
        checkpoint[24..40].copy_from_slice(&[9; 16]);
        checkpoint[40..48].copy_from_slice(&64u64.to_le_bytes());
        checkpoint[48..56].copy_from_slice(&1u64.to_le_bytes());
        checkpoint[96..128].copy_from_slice(&records[63][320..352]);
        checkpoint[224..228].copy_from_slice(&(-11i32).to_le_bytes());
        j.append(CHECKPOINT, &checkpoint).unwrap();
        j.sync().unwrap();
        for record in &records[64..] { j.append(RECORD, record).unwrap(); }
        let complete = fs::read(&source).unwrap();
        drop(j);
        fs::remove_file(&source).unwrap();
        let durable = 65 * SIZE;
        let mut cuts = (0..=64).map(|slot| durable + slot * SIZE).collect::<Vec<_>>();
        for slot in [0, 1, 31, 63] {
            for byte in [1, 37, 255, 511] { cuts.push(durable + slot * SIZE + byte); }
        }
        for (case, cut) in cuts.into_iter().enumerate() {
            let path = base.join(format!("truncate-{case}.wal"));
            fs::write(&path, &complete[..cut]).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            let mut j = Journal::open(path.to_str().unwrap()).unwrap();
            let (h, n, tip, tail) = verify::load(&j.file, true).unwrap();
            let survived = h.last().unwrap().seq;
            j.resume(n, tip, tail).unwrap();
            for record in &records[survived as usize..] { j.append(RECORD, record).unwrap(); }
            j.sync().unwrap();
            let (replayed, _, _, tail) = verify::load(&j.file, false).unwrap();
            assert!(tail.is_empty());
            assert_eq!(replayed.last().unwrap().seq, 128, "cut {cut}");
            assert_eq!(replayed.last().unwrap().missing, 0, "cut {cut}");
            drop(j);
            fs::remove_file(path).unwrap();
        }
        for start in [65, 66, 96, 128] {
            let path = base.join(format!("zero-{start}.wal"));
            let mut image = complete.clone();
            image[start * SIZE..].fill(0);
            fs::write(&path, image).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            let mut j = Journal::open(path.to_str().unwrap()).unwrap();
            let (h, n, tip, tail) = verify::load(&j.file, true).unwrap();
            assert_eq!(h.last().unwrap().seq, (start - 1) as u64);
            assert_eq!(tail.len(), (129 - start) * SIZE);
            let lost_bytes = tail.len();
            j.resume(n, tip, tail).unwrap();
            let mut descriptor = None;
            walk(&j.file, |frame| {
                if frame.kind == RECOVERY { descriptor = Some(frame.data); }
                Ok(())
            }, false, None).unwrap();
            assert_eq!(descriptor.unwrap(), zero_recovery_data(n, lost_bytes).unwrap());
            for record in &records[start - 1..] { j.append(RECORD, record).unwrap(); }
            j.sync().unwrap();
            let (replayed, _, _, tail) = verify::load(&j.file, false).unwrap();
            assert!(tail.is_empty());
            assert_eq!(replayed.last().unwrap().seq, 128);
            assert_eq!(replayed.last().unwrap().missing, 0);
            assert_eq!(replayed.recoveries, 1);
            drop(j);
            fs::remove_file(path).unwrap();
        }
        for zero_len in [91, (129 - 96) * SIZE] {
            for stage in 0..6 {
                let path = base.join(format!("repair-stage-{zero_len}-{stage}.wal"));
                let mut image = complete.clone();
                image.truncate(96 * SIZE + zero_len);
                image[96 * SIZE..].fill(0);
                fs::write(&path, image).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
                let mut j = Journal::open(path.to_str().unwrap()).unwrap();
                let (_, n, tip, tail) = verify::load(&j.file, true).unwrap();
                j.frames = n;
                j.tip = tip;
                j.save_zero_repair_intent(&tail).unwrap();
                if stage > 0 {
                    j.file.set_len(n * SIZE as u64).unwrap();
                    j.sync().unwrap();
                }
                if stage > 1 && stage != 4 {
                    let frame = encode(RECOVERY, n, &tip, &zero_recovery_data(n, tail.len()).unwrap()).unwrap();
                    // The interrupted descriptor is longer than a 91-byte
                    // original tail, exercising the minimum one-slot bound.
                    match stage {
                        2 => j.file.write_all(&frame[..211]).unwrap(),
                        3 => j.file.write_all(&frame).unwrap(),
                        5 => {
                            let mut torn = vec![0; zero_len.max(SIZE)];
                            torn[..211].copy_from_slice(&frame[..211]);
                            j.file.write_all(&torn).unwrap();
                        }
                        _ => unreachable!(),
                    }
                }
                if stage == 4 { j.file.write_all(&[0; SIZE]).unwrap(); }
                drop(j);
                let mut j = Journal::open(path.to_str().unwrap()).unwrap();
                let forced = j.pending_zero_repair().unwrap().map(|(start, _, _)| start);
                let (h, n, tip, tail) = verify::load_with_repair(&j.file, true, forced).unwrap();
                assert_eq!(h.last().unwrap().seq, 95);
                j.resume(n, tip, tail).unwrap();
                let (replayed, _, _, _) = verify::load(&j.file, false).unwrap();
                assert_eq!(replayed.recoveries, 1, "zero_len={zero_len} stage={stage}");
                for record in &records[95..] { j.append(RECORD, record).unwrap(); }
                j.sync().unwrap();
                assert_eq!(verify::load(&j.file, false).unwrap().0.last().unwrap().seq, 128);
                drop(j);
                fs::remove_file(path).unwrap();
            }
        }
        let path = base.join("nonprefix.wal");
        let mut image = complete.clone();
        image[96 * SIZE..97 * SIZE].fill(0);
        fs::write(&path, image).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let j = Journal::open(path.to_str().unwrap()).unwrap();
        assert!(verify::load(&j.file, true).is_err());
        drop(j);
        fs::remove_file(path).unwrap();
        let path = base.join("unbounded.wal");
        let mut image = complete;
        image.extend(vec![0; MAX_UNSYNCED_BYTES + SIZE]);
        fs::write(&path, image).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let j = Journal::open(path.to_str().unwrap()).unwrap();
        assert!(verify::load(&j.file, true).is_err());
        drop(j);
        fs::remove_file(path).unwrap();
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
