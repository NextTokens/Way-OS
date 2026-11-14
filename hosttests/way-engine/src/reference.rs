// SPDX-License-Identifier: GPL-3.0-or-later

//! Reference implementations the engine is compared against. Host only.
//!
//! Two of them, both written from the description of the arithmetic and not
//! from the engine's code:
//!
//! - [`exact`]: 128-bit integers, so no intermediate can overflow. This is
//!   what the golden vectors are made with.
//! - [`float`]: double-precision floating point, the form a model has before
//!   it is quantised. It is exact while every value stays below 2^53, and it
//!   reports when one does not.

use crate::builder::ModelSpec;
use crate::infer::Best;

fn saturate64(value: i128) -> i128 {
    value.clamp(i128::from(i64::MIN), i128::from(i64::MAX))
}

/// One row through the model in exact integer arithmetic.
pub fn exact(spec: &ModelSpec, input: &[i32]) -> Vec<i64> {
    assert_eq!(input.len(), spec.in_dim());
    let mut x: Vec<i128> = input.iter().map(|&v| i128::from(v)).collect();
    let last = spec.layers.len() - 1;
    for (index, layer) in spec.layers.iter().enumerate() {
        let mut y = Vec::with_capacity(layer.out_dim);
        for j in 0..layer.out_dim {
            let row = &layer.weights[j * layer.in_dim..(j + 1) * layer.in_dim];
            let sum: i128 = row.iter().zip(&x).map(|(&w, &v)| i128::from(w) * v).sum();
            let biased = saturate64(saturate64(sum) + i128::from(layer.biases[j]));
            // floor(biased / 2^shift + 1/2)
            let mut value = if layer.shift == 0 {
                biased
            } else {
                let unit = 1i128 << layer.shift;
                (biased + unit / 2).div_euclid(unit)
            };
            if let Some((lo, hi)) = layer.clamp {
                value = value.clamp(i128::from(lo), i128::from(hi));
            }
            if index != last {
                value = value.clamp(i128::from(i32::MIN), i128::from(i32::MAX));
            }
            y.push(value);
        }
        x = y;
    }
    x.into_iter().map(|v| v as i64).collect()
}

/// Every row of `inputs` through [`exact`], with the largest output.
pub fn exact_rows(spec: &ModelSpec, inputs: &[i32]) -> (Vec<i64>, Best) {
    let mut outputs = Vec::new();
    for row in inputs.chunks_exact(spec.in_dim()) {
        outputs.extend(exact(spec, row));
    }
    let mut best = Best {
        index: 0,
        value: outputs[0],
    };
    for (index, &value) in outputs.iter().enumerate() {
        if value > best.value {
            best = Best {
                index: index as u32,
                value,
            };
        }
    }
    (outputs, best)
}

/// One row through the model in double-precision floating point.
///
/// Returns the outputs and whether every intermediate stayed small enough
/// (below 2^53 in magnitude) for the floating-point result to be exact.
pub fn float(spec: &ModelSpec, input: &[i32]) -> (Vec<f64>, bool) {
    const EXACT_LIMIT: f64 = 9_007_199_254_740_992.0;
    let mut exact = true;
    let mut x: Vec<f64> = input.iter().map(|&v| f64::from(v)).collect();
    let last = spec.layers.len() - 1;
    for (index, layer) in spec.layers.iter().enumerate() {
        let mut y = Vec::with_capacity(layer.out_dim);
        for j in 0..layer.out_dim {
            let row = &layer.weights[j * layer.in_dim..(j + 1) * layer.in_dim];
            let mut sum = 0.0f64;
            let mut magnitude = 0.0f64;
            for (&w, &v) in row.iter().zip(&x) {
                sum += f64::from(w) * v;
                magnitude += (f64::from(w) * v).abs();
            }
            sum += f64::from(layer.biases[j]);
            magnitude += f64::from(layer.biases[j]).abs();
            if magnitude >= EXACT_LIMIT {
                exact = false;
            }
            let scale = (2.0f64).powi(i32::from(layer.shift));
            let mut value = (sum / scale + 0.5).floor();
            if let Some((lo, hi)) = layer.clamp {
                value = value.clamp(f64::from(lo), f64::from(hi));
            }
            if index != last {
                value = value.clamp(f64::from(i32::MIN), f64::from(i32::MAX));
            }
            y.push(value);
        }
        x = y;
    }
    (x, exact)
}
