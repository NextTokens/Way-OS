// SPDX-License-Identifier: GPL-3.0-or-later
use crate::*;
use std::{fs::{self, OpenOptions}, io::Write, os::unix::{fs::{FileExt, MetadataExt, OpenOptionsExt}, io::AsRawFd}, path::Path};
pub const SIZE: usize = 512;
pub const RECORD: u32 = 1;
pub const GAP: u32 = 2;
pub const CHECKPOINT: u32 = 3;
pub const RECOVERY: u32 = 4;
const MAGIC: &[u8;8] = b"WAYLOG01";
pub struct Journal { pub file: File, pub frames: u64, pub tip: [u8;32] }
pub struct Frame { pub kind: u32, pub data: Vec<u8>, pub tip: [u8;32], pub index: u64 }
fn read_at(f: &File, offset: u64) -> Result<[u8;SIZE]> {
    let mut b = [0;SIZE];
    f.read_exact_at(&mut b, offset)?;
    Ok(b)
}
fn decode(b: &[u8;SIZE], index: u64, prev: &[u8;32]) -> Result<Frame> {
    let len = u32at(b,12) as usize;
    if &b[..8] != MAGIC || len > 424 || u64at(b,16) != index || &b[24..56] != prev ||
        b[56+len..480].iter().any(|v| *v != 0) || hash(&b[..480], &[]) != b[480..] {
        return Err(format!("journal frame {index}: header/hash/sequence break").into());
    }
    Ok(Frame { kind: u32at(b,8), data: b[56..56+len].to_vec(), tip: b[480..].try_into().unwrap(), index })
}
// Walk without loading the log into memory. A recovery frame authenticates the
// preserved bytes of a torn slot; it never advances the kernel record cursor.
pub fn walk(f: &File, mut visit: impl FnMut(Frame) -> Result<()>, allow_tail: bool) -> Result<(u64,[u8;32],Vec<u8>)> {
    let len = f.metadata()?.len();
    let full = len / SIZE as u64;
    let mut prev = [0;32];
    let mut i = 0;
    while i < full {
        let raw = read_at(f, i * SIZE as u64)?;
        let frame = match decode(&raw, i, &prev) {
            Ok(v) => v,
            Err(e) => {
                if i + 1 >= full { return Err(e); }
                let next = read_at(f, (i+1) * SIZE as u64)?;
                let r = decode(&next, i+1, &prev)?;
                if r.kind != RECOVERY || r.data.len() != 36 { return Err(e); }
                let n = u32at(&r.data,0) as usize;
                if n == 0 || n >= SIZE || raw[n..].iter().any(|v| *v != 0) || hash(&raw[..n], &[]) != r.data[4..] { return Err(e); }
                i += 1;
                r
            }
        };
        if frame.kind == RECOVERY && frame.index == i && u32at(&raw,8) == RECOVERY {
            return Err("recovery without a torn slot".into());
        }
        prev = frame.tip;
        visit(frame)?;
        i += 1;
    }
    let mut tail = vec![0; (len % SIZE as u64) as usize];
    f.read_exact_at(&mut tail, full * SIZE as u64)?;
    if !allow_tail && !tail.is_empty() { return Err("incomplete final journal frame".into()); }
    Ok((full,prev,tail))
}
impl Journal {
    pub fn open(path: &str) -> Result<Self> {
        // The service manager creates this private directory before dropping uid.
        let parent = Path::new(path).parent().ok_or("log has no parent")?;
        let m = fs::symlink_metadata(parent)?;
        extern "C" { fn geteuid() -> u32; }
        let uid = unsafe { geteuid() };
        if !m.is_dir() || m.uid() != uid || m.mode() & 0o077 != 0 {
            return Err("log directory must be owned by collector and mode 0700".into());
        }
        let file = OpenOptions::new().read(true).append(true).create(true).mode(0o600)
            .custom_flags(0x20000 /* O_NOFOLLOW */).open(path)?;
        let m = file.metadata()?;
        if !m.is_file() || m.uid() != uid || m.mode() & 0o777 != 0o600 || m.nlink() != 1 {
            return Err("log must be a private regular 0600 file with one link".into());
        }
        check(unsafe { al_lock(file.as_raw_fd()) })?;
        File::open(parent)?.sync_all()?;
        Ok(Self {file, frames:0, tip:[0;32]})
    }
    pub fn resume(&mut self, frames: u64, tip: [u8;32], tail: Vec<u8>) -> Result<()> {
        self.frames = frames;
        self.tip = tip;
        if !tail.is_empty() {
            eprintln!("way-auditlog: recovering {} torn tail bytes; replaying from durable record", tail.len());
            self.file.write_all(&vec![0; SIZE-tail.len()])?;
            self.file.sync_data()?;
            self.frames += 1;
            let mut data = (tail.len() as u32).to_le_bytes().to_vec();
            data.extend_from_slice(&hash(&tail, &[]));
            self.append(RECOVERY, &data)?;
        }
        Ok(())
    }
    pub fn append(&mut self, kind: u32, data: &[u8]) -> Result<()> {
        if data.len() > 424 { return Err("oversize journal frame".into()); }
        let mut b = [0;SIZE];
        b[..8].copy_from_slice(MAGIC);
        b[8..12].copy_from_slice(&kind.to_le_bytes());
        b[12..16].copy_from_slice(&(data.len() as u32).to_le_bytes());
        b[16..24].copy_from_slice(&self.frames.to_le_bytes());
        b[24..56].copy_from_slice(&self.tip);
        b[56..56+data.len()].copy_from_slice(data);
        let tip = hash(&b[..480], &[]);
        b[480..].copy_from_slice(&tip);
        self.file.write_all(&b)?;
        // A checkpoint/cursor is never advanced ahead of durable kernel records.
        self.file.sync_data()?;
        self.tip = tip;
        self.frames += 1;
        Ok(())
    }
}
// Anchor targets can predate the ring. Search earlier durable frames without an
// unbounded in-memory sequence->hash index. Usually the target is adjacent.
pub fn prior_hash(file: &File, frame: u64, boot: &[u8;16], seq: u64) -> Result<Option<[u8;32]>> {
    for i in (0..frame).rev() {
        let b = read_at(file, i * SIZE as u64)?;
        if &b[..8] != MAGIC || u32at(&b,8) != RECORD || u32at(&b,12) != 352 { continue; }
        let r = &b[56..408];
        if r[16..32] != *boot { return Ok(None); }
        let n = u64at(r,8);
        if n == seq { return Ok(Some(r[320..352].try_into().unwrap())); }
        if n < seq { return Ok(None); }
    }
    Ok(None)
}
