// SPDX-License-Identifier: GPL-3.0-or-later

//! Host check of the engine interrupt case's long model.
//!
//! `engine_src.rs`, written by host-test.sh, pulls in the kernel module's own
//! `fixed.rs`, `format.rs` and `infer.rs`. The model bytes come from the
//! guest program's builder. Checked here, with the code the guest's kernel
//! runs: the validator accepts the model; one row passes a reschedule point
//! every 4096 multiply-accumulates and answers what the guest case expects;
//! a run whose pause hook says stop ends there (what `EINTR` is in the
//! module); and a batch of 256 rows takes long enough that a signal 100 ms
//! into it arrives while it runs.
//!
//! Usage: long_model <model file> <in_dim> <out_dim> <rows>

include!(env!("RT_ENGINE_SRC"));

use std::time::Instant;

/// The module's default: multiply-accumulates between two reschedule points.
const SLICE: usize = 4096;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let number = |n: usize| args[n].parse::<usize>().expect("a number");
    let (in_dim, out_dim, rows) = (number(2), number(3), number(4));
    let bytes = std::fs::read(&args[1]).expect("the model file");

    let model = match format::Model::new(&bytes[..], &mut || {}) {
        Ok(model) => model,
        Err(why) => {
            println!("long-model: FAIL the validator refuses the model: {why:?}");
            std::process::exit(1);
        }
    };
    assert_eq!((model.in_dim(), model.out_dim(), model.layer_count()), (in_dim, out_dim, 1));
    assert_eq!(model.byte_len(), bytes.len());
    assert!(rows <= infer::MAX_ROWS);

    let input = vec![0i32; in_dim];
    let mut output = vec![0i64; out_dim];
    let (mut a, mut b) = (vec![0i32; model.hidden_width()], vec![0i32; model.hidden_width()]);

    // One row, to the end.
    let mut pacer = infer::Pacer::new(SLICE, || true);
    let started = Instant::now();
    infer::run_row(&model, &input, &mut a, &mut b, &mut output, &mut pacer).expect("one row");
    let row = started.elapsed();
    let pauses = pacer.pauses() as usize;
    assert!(pauses >= in_dim * out_dim / SLICE - 1, "{pauses} pauses");
    // Zero inputs: every output is its bias, the largest the last.
    let best = output.iter().enumerate().max_by_key(|(_, v)| **v).map(|(n, v)| (n, *v));
    assert_eq!(best, Some((out_dim - 1, out_dim as i64)));

    // A hook that says stop after ten pauses: the run ends there.
    let mut left = 10;
    let mut pacer = infer::Pacer::new(SLICE, || {
        left -= 1;
        left > 0
    });
    let stopped = infer::run_row(&model, &input, &mut a, &mut b, &mut output, &mut pacer);
    assert_eq!(stopped, Err(infer::RunError::Stopped));
    assert_eq!(pacer.pauses(), 10);

    let batch_ms = row.as_secs_f64() * 1000.0 * rows as f64;
    println!(
        "long-model: accepted ({} bytes, {in_dim} x {out_dim}); one row {:.1} ms on this machine, {pauses} reschedule points; a batch of {rows} rows about {batch_ms:.0} ms",
        bytes.len(),
        row.as_secs_f64() * 1000.0
    );
    // The guest sends its signal 100 ms into the batch (then 10, then 1). This
    // build may use vector instructions, which the kernel's does not, so the
    // guest's batch is no shorter than this one.
    if batch_ms < 300.0 {
        println!("long-model: FAIL a batch of {batch_ms:.0} ms is too short to be sure of interrupting it 100 ms in");
        std::process::exit(1);
    }
}
