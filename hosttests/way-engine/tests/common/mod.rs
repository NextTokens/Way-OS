// SPDX-License-Identifier: GPL-3.0-or-later

//! Helpers shared by the test files.

#![allow(dead_code)]

use way_engine_host::builder::ModelSpec;
use way_engine_host::format::{FormatError, Model};
use way_engine_host::infer::{run_rows, Best, Pacer, RunError};

/// Validates `bytes` the way the kernel does.
pub fn validate(bytes: &[u8]) -> Result<Model<&[u8]>, FormatError> {
    Model::new(bytes, &mut || {})
}

/// Runs `inputs` (whole rows) through the engine with the given slice
/// length. Returns the outputs, the winner and the number of pauses.
pub fn run_sliced(
    model: &Model<&[u8]>,
    inputs: &[i32],
    slice: usize,
) -> Result<(Vec<i64>, Best, u32), RunError> {
    let rows = inputs.len() / model.in_dim().max(1);
    let mut outputs = vec![0i64; rows * model.out_dim()];
    let mut a = vec![0i32; model.hidden_width()];
    let mut b = vec![0i32; model.hidden_width()];
    let mut pacer = Pacer::new(slice, || true);
    let best = run_rows(model, inputs, &mut a, &mut b, &mut outputs, &mut pacer)?;
    Ok((outputs, best, pacer.pauses()))
}

/// Runs `inputs` through the engine with the kernel's default slice.
pub fn run(model: &Model<&[u8]>, inputs: &[i32]) -> Result<(Vec<i64>, Best), RunError> {
    run_sliced(model, inputs, 4096).map(|(outputs, best, _)| (outputs, best))
}

/// Multiply-accumulates of one row through `spec`.
pub fn macs(spec: &ModelSpec) -> usize {
    spec.layers.iter().map(|l| l.in_dim * l.out_dim).sum()
}
