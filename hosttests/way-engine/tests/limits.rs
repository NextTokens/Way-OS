// SPDX-License-Identifier: GPL-3.0-or-later

//! The engine's argument checks, its row limit, stopping, and the bound on
//! the work done between two pauses.

mod common;

use way_engine_host::builder::crc32_bitwise;
use way_engine_host::catalog;
use way_engine_host::fixed;
use way_engine_host::format::crc32;
use way_engine_host::infer::{run_row, run_rows, BestTracker, Pacer, RunError, MAX_ROWS};
use way_engine_host::old;
use way_engine_host::synth::Rng;

#[test]
fn wrong_buffer_sizes_are_errors() {
    let entries = catalog::envelope();
    let spec = &entries[0].spec; // 11 -> 256 -> 4
    let bytes = spec.to_bytes();
    let model = common::validate(&bytes).unwrap();
    assert_eq!(model.hidden_width(), 256);
    let mut a = vec![0i32; 256];
    let mut b = vec![0i32; 256];
    let mut out = vec![0i64; 4];
    let mut pacer = Pacer::new(0, || true);

    let run =
        |input: &[i32], a: &mut [i32], b: &mut [i32], out: &mut [i64], pacer: &mut Pacer<_>| {
            run_row(&model, input, a, b, out, pacer)
        };
    assert_eq!(run(&[0; 11], &mut a, &mut b, &mut out, &mut pacer), Ok(()));
    assert_eq!(
        run(&[0; 10], &mut a, &mut b, &mut out, &mut pacer),
        Err(RunError::BadInput)
    );
    assert_eq!(
        run(&[0; 12], &mut a, &mut b, &mut out, &mut pacer),
        Err(RunError::BadInput)
    );
    assert_eq!(
        run(&[0; 11], &mut a, &mut b, &mut out[..3], &mut pacer),
        Err(RunError::BadOutput)
    );
    assert_eq!(
        run(&[0; 11], &mut a[..255], &mut b, &mut out, &mut pacer),
        Err(RunError::BadScratch)
    );
    assert_eq!(
        run(&[0; 11], &mut a, &mut b[..0], &mut out, &mut pacer),
        Err(RunError::BadScratch)
    );

    let mut outs = vec![0i64; 8];
    assert_eq!(
        run_rows(&model, &[], &mut a, &mut b, &mut outs[..0], &mut pacer),
        Err(RunError::BadInput)
    );
    assert_eq!(
        run_rows(&model, &[0; 21], &mut a, &mut b, &mut outs, &mut pacer),
        Err(RunError::BadInput)
    );
    assert_eq!(
        run_rows(&model, &[0; 22], &mut a, &mut b, &mut outs[..7], &mut pacer),
        Err(RunError::BadOutput)
    );
    assert!(run_rows(&model, &[0; 22], &mut a, &mut b, &mut outs, &mut pacer).is_ok());
}

#[test]
fn the_row_limit_holds() {
    let bytes = old::linear_scorer(&[1, 2, 3, 4]).to_bytes();
    let model = common::validate(&bytes).unwrap();
    assert_eq!(model.hidden_width(), 0);
    let most = vec![1i32; MAX_ROWS * 4];
    assert!(common::run(&model, &most).is_ok());
    let more = vec![1i32; (MAX_ROWS + 1) * 4];
    assert_eq!(common::run(&model, &more).err(), Some(RunError::BadInput));
}

/// The hook can stop an inference; nothing is reported as a result then.
#[test]
fn the_hook_can_stop_a_run() {
    let entries = catalog::envelope();
    let spec = &entries[0].spec;
    let bytes = spec.to_bytes();
    let model = common::validate(&bytes).unwrap();
    let mut a = vec![0i32; 256];
    let mut b = vec![0i32; 256];
    let mut out = vec![0i64; 4];
    let mut calls = 0;
    let mut pacer = Pacer::new(100, || {
        calls += 1;
        calls < 5
    });
    let stopped = run_row(&model, &[1; 11], &mut a, &mut b, &mut out, &mut pacer);
    assert_eq!(stopped, Err(RunError::Stopped));
    assert_eq!(pacer.pauses(), 5);
}

/// Between two pauses the engine does at most one slice of work. Checked by
/// timing nothing: the pause count times the slice must cover all the work.
#[test]
fn no_stretch_of_work_exceeds_the_slice() {
    for entry in catalog::envelope().iter().take(3) {
        let bytes = entry.spec.to_bytes();
        let model = common::validate(&bytes).unwrap();
        let work = common::macs(&entry.spec);
        for slice in [1usize, 3, 1000, 4096] {
            let (_, _, pauses) = common::run_sliced(&model, &entry.inputs[0], slice).unwrap();
            assert!(
                (pauses as usize + 1) * slice >= work,
                "{} slice {slice}",
                entry.name
            );
            assert_eq!(
                pauses as usize,
                (work - 1) / slice,
                "{} slice {slice}",
                entry.name
            );
        }
    }
}

#[test]
fn the_first_of_equal_outputs_wins() {
    let mut tracker = BestTracker::new();
    assert_eq!(tracker.best(), None);
    tracker.feed(&[5, 9, 9]);
    tracker.feed(&[9, 2, 10]);
    tracker.feed(&[10]);
    let best = tracker.best().unwrap();
    assert_eq!((best.index, best.value), (5, 10));

    let mut tracker = BestTracker::new();
    tracker.feed(&[i64::MIN, i64::MIN]);
    assert_eq!(tracker.best().unwrap().index, 0);
}

#[test]
fn fixed_point_helpers_match_plain_arithmetic() {
    let mut rng = Rng(7);
    let mut values = vec![
        i64::MIN,
        i64::MIN + 1,
        -3,
        -2,
        -1,
        0,
        1,
        2,
        3,
        i64::MAX - 1,
        i64::MAX,
    ];
    values.extend((0..5000).map(|_| rng.next_u64() as i64 >> (rng.next_u64() % 64)));
    for &value in &values {
        assert_eq!(fixed::shift_round(value, 0), value);
        for shift in 1..=63u32 {
            let unit = 1i128 << shift;
            let expected = (i128::from(value) + unit / 2).div_euclid(unit) as i64;
            assert_eq!(
                fixed::shift_round(value, shift),
                expected,
                "{value} >> {shift}"
            );
        }
        assert_eq!(fixed::shift_round(value, 64), fixed::shift_round(value, 63));
        assert_eq!(
            fixed::shift_round(value, u32::MAX),
            fixed::shift_round(value, 63)
        );
        assert_eq!(
            i64::from(fixed::narrow(value)),
            value.clamp(i64::from(i32::MIN), i64::from(i32::MAX))
        );
        assert_eq!(fixed::clamp(value, -100, 100), value.clamp(-100, 100));
    }
    // An inverted clamp is refused by the validator; here it must only not panic.
    let _ = fixed::clamp(0, 5, -5);
}

/// The engine's table-driven checksum against the standard check value and
/// against an independent bit-by-bit implementation.
#[test]
fn checksum_is_crc32() {
    assert_eq!(crc32(b"123456789", &mut || {}), 0xCBF4_3926);
    assert_eq!(crc32(b"", &mut || {}), 0);
    let mut rng = Rng(32);
    for len in [1usize, 2, 255, 16383, 16384, 16385, 100_000] {
        let bytes: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
        let mut pauses = 0;
        assert_eq!(
            crc32(&bytes, &mut || pauses += 1),
            crc32_bitwise(&bytes),
            "length {len}"
        );
        assert_eq!(pauses, (len - 1) / 16384, "length {len}");
    }
}

/// The layers a model hands out are the ones in the file, and there are no
/// more of them than the header says.
#[test]
fn layers_decode_as_written() {
    for entry in catalog::edges().iter().chain(&catalog::envelope()[..2]) {
        let bytes = entry.spec.to_bytes();
        let model = common::validate(&bytes).unwrap();
        assert_eq!(model.layer_count(), entry.spec.layers.len(), "{}", entry.name);
        for (index, spec) in entry.spec.layers.iter().enumerate() {
            let layer = model.layer(index).expect("a layer of the model");
            assert_eq!(layer.in_dim(), spec.in_dim);
            assert_eq!(layer.out_dim(), spec.out_dim);
            assert_eq!(layer.wide(), spec.wide);
            assert_eq!(layer.shift(), u32::from(spec.shift));
            assert_eq!(layer.clamp(), spec.clamp);
            let weight_bytes = if spec.wide { 2 } else { 1 };
            assert_eq!(model.weights(&layer).unwrap().len(), spec.weights.len() * weight_bytes);
            assert_eq!(model.biases(&layer).unwrap().len(), spec.biases.len() * 4);
        }
        assert!(model.layer(entry.spec.layers.len()).is_none());
        assert!(model.layer(usize::MAX).is_none());
    }
}
