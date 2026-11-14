// SPDX-License-Identifier: GPL-3.0-or-later
use crate::*;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::{
        fs::{FileExt, MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::Path,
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
// Walk without loading the log into memory. A recovery frame authenticates the
// preserved bytes of a torn slot; it never advances the kernel record cursor.
pub fn walk(
    f: &File,
    mut visit: impl FnMut(Frame) -> Result<()>,
    allow_tail: bool,
) -> Result<(u64, [u8; 32], Vec<u8>)> {
    let len = f.metadata()?.len();
    let full = len / SIZE as u64;
    let mut prev = [0; 32];
    let mut i = 0;
    while i < full {
        let raw = read_at(f, i * SIZE as u64)?;
        // Check for a recovery pair first: zero-padding a torn frame can
        // accidentally finish its true digest (for example a missing zero byte).
        // The durable recovery descriptor still requires replay of that slot.
        let recovery = if i + 1 < full {
            let next = read_at(f, (i + 1) * SIZE as u64)?;
            decode(&next, i + 1, &prev)
                .ok()
                .filter(|r| r.kind == RECOVERY)
        } else {
            None
        };
        let frame = if let Some(r) = recovery {
            if r.data.len() != 36 {
                return Err("bad recovery descriptor".into());
            }
            let n = u32at(&r.data, 0) as usize;
            if n == 0
                || n >= SIZE
                || raw[n..].iter().any(|v| *v != 0)
                || hash(&raw[..n], &[]) != r.data[4..]
            {
                return Err("recovery does not describe preserved torn bytes".into());
            }
            i += 1;
            r
        } else {
            let r = decode(&raw, i, &prev)?;
            if r.kind == RECOVERY {
                return Err("recovery without a torn slot".into());
            }
            r
        };
        prev = frame.tip;
        visit(frame)?;
        i += 1;
    }
    let mut tail = vec![0; (len % SIZE as u64) as usize];
    f.read_exact_at(&mut tail, full * SIZE as u64)?;
    if !allow_tail && !tail.is_empty() {
        return Err("incomplete final journal frame".into());
    }
    Ok((full, prev, tail))
}
impl Journal {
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
        })
    }
    pub fn resume(&mut self, frames: u64, tip: [u8; 32], tail: Vec<u8>) -> Result<()> {
        self.frames = frames;
        self.tip = tip;
        if !tail.is_empty() {
            eprintln!(
                "way-auditlog: recovering {} torn tail bytes; replaying from durable record",
                tail.len()
            );
            let mut data = (tail.len() as u32).to_le_bytes().to_vec();
            data.extend_from_slice(&hash(&tail, &[]));
            let frame = encode(RECOVERY, self.frames + 1, &self.tip, &data)?;
            let mut repair = vec![0; SIZE - tail.len()];
            repair.extend_from_slice(&frame);
            // One small append closes the process-death window between padding
            // and its descriptor. A short write/disk failure remains fail-closed.
            self.file.write_all(&repair)?;
            self.file.sync_data()?;
            self.tip.copy_from_slice(&frame[480..]);
            self.frames += 2;
        }
        Ok(())
    }
    pub fn append(&mut self, kind: u32, data: &[u8]) -> Result<()> {
        let b = encode(kind, self.frames, &self.tip, data)?;
        self.file.write_all(&b)?;
        // A checkpoint/cursor is never advanced ahead of durable kernel records.
        self.file.sync_data()?;
        self.tip.copy_from_slice(&b[480..]);
        self.frames += 1;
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
