// SPDX-License-Identifier: GPL-3.0-or-later

//! The engine against a floating-point forward pass. Floating point exists
//! only here, in test code: it is how a model is computed before it is
//! quantised, and the integer engine must give the same numbers.

mod common;

use way_engine_host::builder::{LayerSpec, ModelSpec};
use way_engine_host::catalog;
use way_engine_host::reference;
use way_engine_host::synth::{self, Rng};

/// Compares every row of every input of `spec` with the double-precision
/// reference. Returns how many rows the reference could vouch for.
fn compare(name: &str, spec: &ModelSpec, inputs: &[Vec<i32>]) -> usize {
    let bytes = spec.to_bytes();
    let model = common::validate(&bytes).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    let mut vouched = 0;
    for input in inputs {
        let (outputs, _) = common::run(&model, input).unwrap();
        for (row, got) in input
            .chunks(spec.in_dim())
            .zip(outputs.chunks(spec.out_dim()))
        {
            let (expected, exact) = reference::float(spec, row);
            if !exact {
                continue;
            }
            vouched += 1;
            let got: Vec<f64> = got.iter().map(|&v| v as f64).collect();
            assert_eq!(got, expected, "{name}: input {row:?}");
        }
    }
    vouched
}

#[test]
fn envelope_models_equal_the_float_forward_pass() {
    for entry in catalog::envelope() {
        // Only the small random inputs: the 32-bit extremes leave the range
        // in which double precision is exact, and the integer reference
        // covers those.
        let vouched = compare(&entry.name, &entry.spec, &entry.inputs[..8]);
        assert_eq!(vouched, 8, "{}", entry.name);
    }
}

#[test]
fn scorers_equal_the_float_forward_pass() {
    for entry in catalog::scorers() {
        let vouched = compare(&entry.name, &entry.spec, &entry.inputs);
        assert!(vouched >= 200, "{}: {vouched}", entry.name);
    }
}

fn random_model(rng: &mut Rng) -> ModelSpec {
    let layers = 1 + (rng.next_u64() % 4) as usize;
    let mut width = 1 + (rng.next_u64() % 24) as usize;
    let mut specs = Vec::new();
    for index in 0..layers {
        let out_dim = 1 + (rng.next_u64() % 24) as usize;
        let wide = rng.next_u64().is_multiple_of(2);
        let limit = if wide { 32767 } else { 127 };
        let clamp = match rng.next_u64() % 3 {
            0 => None,
            1 => Some((0, i32::MAX)),
            _ => Some((
                -((rng.next_u64() % 500) as i32),
                (rng.next_u64() % 500) as i32,
            )),
        };
        specs.push(LayerSpec {
            in_dim: width,
            out_dim,
            wide,
            shift: if index + 1 == layers {
                (rng.next_u64() % 3) as u8
            } else {
                (rng.next_u64() % 20) as u8
            },
            clamp,
            weights: (0..width * out_dim)
                .map(|_| rng.symmetric(limit) as i16)
                .collect(),
            biases: (0..out_dim)
                .map(|_| rng.symmetric(1 << 20) as i32)
                .collect(),
        });
        width = out_dim;
    }
    ModelSpec { layers: specs }
}

/// Many random shapes, shifts, clamps and weight widths. Each is compared
/// with the floating-point pass where that is exact, and with the 128-bit
/// integer reference always.
#[test]
fn random_models_equal_both_references() {
    let mut rng = Rng(0xF10A7);
    let mut vouched = 0;
    for round in 0..400 {
        let spec = random_model(&mut rng);
        let mut inputs = synth::inputs(&spec, 4, round);
        inputs.push(
            (0..spec.in_dim() * 3)
                .map(|_| rng.symmetric(1 << 20) as i32)
                .collect(),
        );
        vouched += compare("random", &spec, &inputs);

        let bytes = spec.to_bytes();
        let model = common::validate(&bytes).unwrap();
        for input in &inputs {
            let (outputs, best) = common::run(&model, input).unwrap();
            let (expected, expected_best) = reference::exact_rows(&spec, input);
            assert_eq!(outputs, expected, "round {round}");
            assert_eq!(best, expected_best, "round {round}");
        }
    }
    assert!(
        vouched > 1500,
        "the float reference vouched for only {vouched} rows"
    );
}
