// SPDX-License-Identifier: GPL-3.0-or-later

//! Synthetic perceptrons for finding the engine's envelope. Host only.
//!
//! The weights are pseudo-random, from a fixed seed, so every build makes the
//! same files. They are not trained and decide nothing; they have the size
//! and shape of a real model, which is what the timing and the harm
//! measurement need.

use crate::builder::{LayerSpec, ModelSpec};

/// SplitMix64: small, fast, and the same on every machine.
pub struct Rng(pub u64);

impl Rng {
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A value in `-limit..=limit`.
    pub fn symmetric(&mut self, limit: i64) -> i64 {
        (self.next_u64() % (2 * limit as u64 + 1)) as i64 - limit
    }
}

/// A perceptron with the layer widths `dims` (input first), hidden layers
/// clamped to 0..=127 and an unclamped last layer.
///
/// The shift of a hidden layer brings its accumulator back to the range of
/// the clamp, so the activations neither all die nor all saturate.
pub fn mlp(dims: &[usize], wide: bool, seed: u64) -> ModelSpec {
    let mut rng = Rng(seed);
    let weight_limit: i64 = if wide { 32767 } else { 127 };
    let last = dims.len() - 2;
    let layers = dims
        .windows(2)
        .enumerate()
        .map(|(index, pair)| {
            let (in_dim, out_dim) = (pair[0], pair[1]);
            let hidden = index != last;
            let shift = if hidden {
                (in_dim.isqrt() as i64 * weight_limit).ilog2() as u8
            } else {
                0
            };
            let bias_limit = 8i64 << shift;
            LayerSpec {
                in_dim,
                out_dim,
                wide,
                shift,
                clamp: if hidden { Some((0, 127)) } else { None },
                weights: (0..in_dim * out_dim)
                    .map(|_| rng.symmetric(weight_limit) as i16)
                    .collect(),
                biases: (0..out_dim)
                    .map(|_| rng.symmetric(bias_limit) as i32)
                    .collect(),
            }
        })
        .collect();
    ModelSpec { layers }
}

/// `cases` single-row inputs for `spec`: small random values first, then all
/// zeros, the largest and the smallest 32-bit values.
pub fn inputs(spec: &ModelSpec, cases: usize, seed: u64) -> Vec<Vec<i32>> {
    let mut rng = Rng(seed);
    let n = spec.in_dim();
    let mut all: Vec<Vec<i32>> = (0..cases)
        .map(|_| (0..n).map(|_| rng.symmetric(128) as i32).collect())
        .collect();
    all.push(vec![0; n]);
    all.push(vec![i32::MAX; n]);
    all.push(vec![i32::MIN; n]);
    all
}
