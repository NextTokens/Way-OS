// SPDX-License-Identifier: GPL-3.0-or-later
// Deterministic CPU work; all measured threads contend on guest CPU 0.
// No external crates. The binary is executed only in the scheduling guest.
use std::hint::black_box;
use std::sync::{Arc, Barrier};
use std::thread;

#[repr(C)]
struct Timespec { sec: i64, nsec: i64 }
unsafe extern "C" {
    fn sched_setaffinity(pid: i32, size: usize, mask: *const u64) -> i32;
    fn prctl(option: i32, ...) -> i32;
    fn clock_gettime(clock: i32, ts: *mut Timespec) -> i32;
    fn clock_nanosleep(clock: i32, flags: i32, req: *const Timespec, rem: *mut Timespec) -> i32;
}
fn now() -> u64 {
    let mut ts = Timespec { sec: 0, nsec: 0 };
    assert_eq!(unsafe { clock_gettime(1, &mut ts) }, 0);
    ts.sec as u64 * 1_000_000_000 + ts.nsec as u64
}
fn sleep_until(ns: u64) {
    let ts = Timespec { sec: (ns / 1_000_000_000) as i64, nsec: (ns % 1_000_000_000) as i64 };
    loop {
        let rc = unsafe { clock_nanosleep(1, 1, &ts, std::ptr::null_mut()) };
        if rc == 0 { break; }
        assert_eq!(rc, 4); // EINTR
    }
}
fn setup(name: &[u8], cpu: usize) {
    let mut mask = [0u64; 16];
    mask[cpu / 64] |= 1u64 << (cpu % 64);
    assert_eq!(unsafe { sched_setaffinity(0, std::mem::size_of_val(&mask), mask.as_ptr()) }, 0);
    assert_eq!(unsafe { prctl(15, name.as_ptr()) }, 0); // PR_SET_NAME
}
fn batch(x: &mut u64) {
    for _ in 0..16384 {
        *x ^= *x << 13;
        *x ^= *x >> 7;
        *x ^= *x << 17;
    }
    black_box(*x);
}
fn inference(matrix: &[i32; 4096], vector: &mut [i32; 64]) {
    let mut out = [0i32; 64];
    for row in 0..64 {
        let mut sum = 0i64;
        for col in 0..64 {
            sum += i64::from(matrix[row * 64 + col]) * i64::from(vector[col]);
        }
        out[row] = (sum >> 8).clamp(-32768, 32767) as i32;
    }
    *vector = black_box(out);
}
fn main() {
    assert!(std::fs::read_to_string("/proc/cmdline").unwrap().contains("way.sched_guest=1"));
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(args.len(), 4, "workload MODE PASS SECONDS");
    let seconds: u64 = args[3].parse().unwrap();
    assert!((1..=30).contains(&seconds));
    setup(b"ws-control\0", 1);
    let barrier = Arc::new(Barrier::new(6));
    // Common absolute interval, after a half-second warmup. Barrier makes all
    // threads ready before that interval; don't count warmup completions.
    let start = now() + 1_000_000_000;
    let end = start + seconds * 1_000_000_000;
    let mut workers = Vec::new();
    for i in 0..4 {
        let b = barrier.clone();
        workers.push(thread::spawn(move || {
            let ai = i < 2;
            setup(if ai { b"ws-ai\0" } else { b"ws-batch\0" }, 0);
            let matrix = std::array::from_fn(|j| ((j * 17 + 11) % 127) as i32 - 63);
            let mut vector = std::array::from_fn(|j| j as i32 * 31 + 1);
            let mut x = 0x123456789abcdefu64 + i;
            b.wait();
            sleep_until(start - 500_000_000);
            let mut count = 0u64;
            loop {
                let before = now();
                if before >= end { break; }
                if ai { inference(&matrix, &mut vector); } else { batch(&mut x); }
                // Exclude work crossing either boundary.
                if before >= start && now() <= end { count += 1; }
            }
            count
        }));
    }
    let b = barrier.clone();
    let ui = thread::spawn(move || {
        setup(b"ws-ui\0", 0);
        let mut lateness = Vec::with_capacity((seconds * 200) as usize);
        b.wait();
        for tick in 0..seconds * 200 {
            let deadline = start + tick * 5_000_000;
            sleep_until(deadline);
            lateness.push(now().saturating_sub(deadline));
            let mut x = black_box(tick + 1);
            for _ in 0..1000 { x = x.wrapping_mul(6364136223846793005).wrapping_add(1); }
            black_box(x);
        }
        lateness
    });
    barrier.wait();
    let counts: Vec<u64> = workers.into_iter().map(|w| w.join().unwrap()).collect();
    let samples = ui.join().unwrap();
    let mut sorted = samples.clone();
    sorted.sort_unstable();
    let n = sorted.len();
    let late = samples.iter().filter(|&&ns| ns >= 5_000_000).count();
    println!("WAY-MEASURE mode={} pass={} seconds={} samples={} p50_ns={} p99_ns={} max_ns={} late={} batch={} inference={}",
        args[1], args[2], seconds, n, sorted[n / 2], sorted[(99 * n).div_ceil(100) - 1],
        sorted[n - 1], late, counts[2] + counts[3], counts[0] + counts[1]);
    // Retain every wake-up sample in deadline order for independent percentiles.
    print!("WAY-SAMPLES mode={} pass={} ns=", args[1], args[2]);
    for (i, ns) in samples.iter().enumerate() {
        if i != 0 { print!(","); }
        print!("{ns}");
    }
    println!();
    assert!(counts.iter().all(|&c| c > 0));
}
