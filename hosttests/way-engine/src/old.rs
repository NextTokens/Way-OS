// SPDX-License-Identifier: GPL-3.0-or-later

//! The old project's kernel scorers, as they were computed there. Host only.
//!
//! The old tree scored candidates in two ways:
//!
//! - `oom_argmax_fixedpoint` (`kernel/core/process.c`): an exact 64-bit
//!   integer dot product per candidate row, used when the out-of-memory path
//!   could not allocate. [`argmax_fixedpoint`] is that function.
//! - `ai_score_argmax` and `ai_score_dot` (`kernel/ai/backend_cpu.c`): the
//!   same linear model in single-precision floating point, through the tensor
//!   matmul. [`argmax_float`] and [`score_dot_float`] are those, kept here as
//!   the floating-point reference; floating point exists nowhere in the
//!   engine.
//!
//! The floating-point path is exact, and so identical to the integer one,
//! while the sum of the absolute products of a row stays below 2^24 (in Q8.8
//! units) and every feature is below 2^24. Beyond that single precision
//! rounds and the two can pick different rows; [`float_is_exact`] tells the
//! cases apart.

use crate::builder::{LayerSpec, ModelSpec};
use crate::old_data as data;

/// `oom_argmax_fixedpoint`: row with the largest exact dot product; the
/// first of equal rows wins.
pub fn argmax_fixedpoint(feats: &[i32], n: usize, fd: usize, w: &[i32]) -> usize {
    if n == 0 {
        return 0;
    }
    let mut best = 0;
    let mut best_score: i64 = 0;
    for k in 0..fd {
        best_score += i64::from(feats[k]) * i64::from(w[k]);
    }
    for r in 1..n {
        let mut dot: i64 = 0;
        for k in 0..fd {
            dot += i64::from(feats[r * fd + k]) * i64::from(w[k]);
        }
        if dot > best_score {
            best_score = dot;
            best = r;
        }
    }
    best
}

/// `ai_score_argmax_fp`: features and Q8.8 weights converted to `f32`, the
/// weights divided by 256, one `f32` dot product per row, first maximum wins.
pub fn argmax_float(feats: &[i32], n: usize, fd: usize, w: &[i32]) -> usize {
    let score = |r: usize| -> f32 {
        let mut sum = 0.0f32;
        for k in 0..fd {
            sum += feats[r * fd + k] as f32 * (w[k] as f32 / 256.0f32);
        }
        sum
    };
    let mut best = 0;
    let mut best_value = score(0);
    for r in 1..n {
        let value = score(r);
        if value > best_value {
            best_value = value;
            best = r;
        }
    }
    best
}

/// `ai_score_dot`: one `f32` dot product, negative results raised to zero,
/// then rounded to the nearest integer with halves going up.
pub fn score_dot_float(feats: &[i32], w: &[i32]) -> i32 {
    let mut v = 0.0f32;
    for (&f, &weight) in feats.iter().zip(w) {
        v += f as f32 * (weight as f32 / 256.0f32);
    }
    if v < 0.0 {
        v = 0.0;
    }
    (v + 0.5f32) as i32
}

/// True if single precision computes every row of `feats` exactly: every
/// feature and every partial sum is an integer below 2^24 in Q8.8 units.
pub fn float_is_exact(feats: &[i32], fd: usize, w: &[i32]) -> bool {
    const LIMIT: i64 = 1 << 24;
    feats.chunks(fd).all(|row| {
        let magnitude: i64 = row
            .iter()
            .zip(w)
            .map(|(&f, &weight)| (i64::from(f) * i64::from(weight)).abs())
            .sum();
        magnitude < LIMIT && row.iter().all(|&f| i64::from(f).abs() < LIMIT)
    })
}

/// A linear scorer as a model: one layer, one output, 16-bit Q8.8 weights, no
/// bias, no shift and no clamp. Its 64-bit output is the exact dot product,
/// which is the number the old integer scorer compared.
pub fn linear_scorer(weights_q8_8: &[i32]) -> ModelSpec {
    ModelSpec {
        layers: vec![LayerSpec {
            in_dim: weights_q8_8.len(),
            out_dim: 1,
            wide: true,
            shift: 0,
            clamp: None,
            weights: weights_q8_8
                .iter()
                .map(|&w| i16::try_from(w).expect("Q8.8 weight fits 16 bits"))
                .collect(),
            biases: vec![0],
        }],
    }
}

/// Features per telemetry probe.
pub const SECTEL_FEAT_DIM: usize = 5;
/// The old telemetry anomaly weights, Q8.8 (`g_sectel_weights`).
pub const SECTEL_WEIGHTS: [i32; SECTEL_FEAT_DIM] = [77, 333, 384, 384, 77];
/// The uniform weights the old A/B self-test compared against.
pub const SECTEL_UNIFORM: [i32; SECTEL_FEAT_DIM] = [256; SECTEL_FEAT_DIM];
/// A score at or above this was an anomaly.
pub const SECTEL_THRESHOLD: i64 = 50;

/// The telemetry scorer as a model. The old probe took `ai_score_dot`, which
/// rounds the Q8.8 sum to an integer and raises negatives to zero, and then
/// capped the score at 100; a shift of 8 and a clamp to 0..=100 is the same.
pub fn sectel_model(weights_q8_8: &[i32; SECTEL_FEAT_DIM]) -> ModelSpec {
    let mut spec = linear_scorer(weights_q8_8);
    spec.layers[0].shift = 8;
    spec.layers[0].clamp = Some((0, 100));
    spec
}

/// The old probe's score for one feature vector: `ai_score_dot`, capped.
pub fn sectel_score_float(feats: &[i32], w: &[i32]) -> i32 {
    score_dot_float(feats, w).min(100)
}

/// Every feature vector the old `sectel_features` could produce: each signal
/// contributes nothing, its lower step or its upper step.
pub fn sectel_domain() -> Vec<Vec<i32>> {
    let steps: [&[i32]; SECTEL_FEAT_DIM] = [
        &[0, 15, 50],
        &[0, 60],
        &[0, 15, 40],
        &[0, 10, 35],
        &[0, 10, 30],
    ];
    let mut all = vec![Vec::new()];
    for values in steps {
        all = all
            .iter()
            .flat_map(|prefix: &Vec<i32>| {
                values.iter().map(move |&v| {
                    let mut next = prefix.clone();
                    next.push(v);
                    next
                })
            })
            .collect();
    }
    all
}

/// The labelled set of the old telemetry A/B self-test: features and whether
/// the case is a threat.
pub const SECTEL_LABELLED: [([i32; SECTEL_FEAT_DIM], bool); 6] = [
    ([50, 0, 0, 0, 0], false),
    ([50, 0, 0, 0, 30], false),
    ([0, 0, 0, 0, 30], false),
    ([0, 60, 0, 0, 0], true),
    ([0, 0, 40, 35, 0], true),
    ([0, 0, 40, 0, 0], true),
];

/// One of the four scenario sets copied from the old tree.
pub struct ScenarioSet {
    pub name: &'static str,
    pub max_rows: usize,
    pub handtuned: [i32; 4],
    pub trained: [i32; 4],
    pub handtuned_permille: i32,
    pub trained_permille: i32,
    pub count: &'static [i32],
    pub oracle: &'static [i32],
    pub feats: &'static [i32],
}

impl ScenarioSet {
    /// The real rows of scenario `s`, row after row.
    pub fn rows(&self, s: usize) -> &'static [i32] {
        let block = self.max_rows * data::FEAT_DIM;
        let rows = self.count[s] as usize;
        &self.feats[s * block..s * block + rows * data::FEAT_DIM]
    }

    /// All scenarios as engine inputs.
    pub fn inputs(&self) -> Vec<Vec<i32>> {
        (0..data::SCENARIOS)
            .map(|s| self.rows(s).to_vec())
            .collect()
    }
}

/// The scheduler governor, out-of-memory victim, memory placement and
/// compositor focus sets.
pub fn scenario_sets() -> [ScenarioSet; 4] {
    [
        ScenarioSet {
            name: "sched",
            max_rows: data::SCHED_MAX_ROWS,
            handtuned: data::SCHED_HANDTUNED,
            trained: data::SCHED_TRAINED,
            handtuned_permille: data::SCHED_HANDTUNED_PERMILLE,
            trained_permille: data::SCHED_TRAINED_PERMILLE,
            count: &data::SCHED_COUNT,
            oracle: &data::SCHED_ORACLE,
            feats: &data::SCHED_FEATS,
        },
        ScenarioSet {
            name: "oom",
            max_rows: data::OOM_MAX_ROWS,
            handtuned: data::OOM_HANDTUNED,
            trained: data::OOM_TRAINED,
            handtuned_permille: data::OOM_HANDTUNED_PERMILLE,
            trained_permille: data::OOM_TRAINED_PERMILLE,
            count: &data::OOM_COUNT,
            oracle: &data::OOM_ORACLE,
            feats: &data::OOM_FEATS,
        },
        ScenarioSet {
            name: "placement",
            max_rows: data::PLACEMENT_MAX_ROWS,
            handtuned: data::PLACEMENT_HANDTUNED,
            trained: data::PLACEMENT_TRAINED,
            handtuned_permille: data::PLACEMENT_HANDTUNED_PERMILLE,
            trained_permille: data::PLACEMENT_TRAINED_PERMILLE,
            count: &data::PLACEMENT_COUNT,
            oracle: &data::PLACEMENT_ORACLE,
            feats: &data::PLACEMENT_FEATS,
        },
        ScenarioSet {
            name: "compositor",
            max_rows: data::COMPOSITOR_MAX_ROWS,
            handtuned: data::COMPOSITOR_HANDTUNED,
            trained: data::COMPOSITOR_TRAINED,
            handtuned_permille: data::COMPOSITOR_HANDTUNED_PERMILLE,
            trained_permille: data::COMPOSITOR_TRAINED_PERMILLE,
            count: &data::COMPOSITOR_COUNT,
            oracle: &data::COMPOSITOR_ORACLE,
            feats: &data::COMPOSITOR_FEATS,
        },
    ]
}
