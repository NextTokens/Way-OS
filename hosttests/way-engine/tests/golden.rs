// SPDX-License-Identifier: GPL-3.0-or-later

//! The engine against the golden vectors of every model in the catalog, and
//! the tracked files in `models/small` against what the catalog generates.

mod common;

use std::{fs, path::PathBuf};
use way_engine_host::catalog::{self, Entry};
use way_engine_host::format::MAX_MODEL_BYTES;
use way_engine_host::vectors::Vectors;

fn check(entry: &Entry) {
    let bytes = entry.spec.to_bytes();
    let model = common::validate(&bytes).unwrap_or_else(|e| panic!("{}: {e:?}", entry.name));
    assert_eq!(model.in_dim(), entry.spec.in_dim(), "{}", entry.name);
    assert_eq!(model.out_dim(), entry.spec.out_dim(), "{}", entry.name);
    assert_eq!(
        model.params() as usize,
        entry.spec.params(),
        "{}",
        entry.name
    );
    assert_eq!(model.byte_len(), bytes.len(), "{}", entry.name);

    let golden = Vectors::golden(&entry.spec, &entry.inputs);
    assert!(!golden.cases.is_empty(), "{}", entry.name);
    for (number, case) in golden.cases.iter().enumerate() {
        let (outputs, best) = common::run(&model, &case.inputs)
            .unwrap_or_else(|e| panic!("{} case {number}: {e:?}", entry.name));
        assert_eq!(
            outputs, case.outputs,
            "{} case {number}: outputs",
            entry.name
        );
        assert_eq!(best, case.best, "{} case {number}: winner", entry.name);
    }
}

#[test]
fn scorers_match_their_golden_vectors() {
    let entries = catalog::scorers();
    assert_eq!(entries.len(), 10);
    entries.iter().for_each(check);
}

#[test]
fn edge_models_match_their_golden_vectors() {
    catalog::edges().iter().for_each(check);
}

#[test]
fn envelope_models_match_their_golden_vectors() {
    let entries = catalog::envelope();
    let weights = |name: &str| {
        let entry = entries.iter().find(|e| e.name == name).expect(name);
        common::macs(&entry.spec)
    };
    assert_eq!(weights("mlp-3840"), 3840);
    assert_eq!(weights("mlp-100k"), 98_816);
    assert_eq!(weights("mlp-1m"), 999_936);
    assert_eq!(weights("mlp-4m"), 4_047_360);
    assert_eq!(weights("mlp-8m"), 7_979_520);
    assert_eq!(weights("mlp-16m-w8"), 15_958_528);
    // The largest two nearly fill the size limit.
    for name in ["mlp-8m", "mlp-16m-w8"] {
        let entry = entries.iter().find(|e| e.name == name).expect(name);
        let bytes = entry.spec.to_bytes().len();
        assert!(bytes > MAX_MODEL_BYTES * 9 / 10 && bytes <= MAX_MODEL_BYTES, "{name}: {bytes}");
    }
    entries.iter().for_each(check);
}

/// The golden outputs must say something: a model whose outputs never change
/// would pass any comparison.
#[test]
fn envelope_outputs_vary_with_the_input() {
    for entry in catalog::envelope() {
        let golden = Vectors::golden(&entry.spec, &entry.inputs);
        let first = &golden.cases[0].outputs;
        assert!(
            golden.cases.iter().any(|c| &c.outputs != first),
            "{}",
            entry.name
        );
        let winners: std::collections::BTreeSet<u32> =
            golden.cases.iter().take(8).map(|c| c.best.index).collect();
        assert!(
            winners.len() > 1,
            "{}: every input picks class {winners:?}",
            entry.name
        );
    }
}

/// The arithmetic the edge models exist to pin down, spelled out.
#[test]
fn edge_values_are_the_documented_ones() {
    let edges = catalog::edges();
    let golden = |name: &str| {
        let entry = edges.iter().find(|e| e.name == name).expect(name);
        Vectors::golden(&entry.spec, &entry.inputs)
    };

    // Divide by two, halves up: inputs are MIN, MIN+1, -3, -2, -1, 0, 1, 2, 3, MAX-1, MAX.
    let round: Vec<i64> = golden("edge-round")
        .cases
        .iter()
        .map(|c| c.outputs[0])
        .collect();
    assert_eq!(
        round,
        [
            -1073741824,
            -1073741823,
            -1,
            -1,
            0,
            0,
            1,
            1,
            2,
            1073741823,
            1073741824
        ]
    );

    // Hidden values saturate at the 32-bit limits, the output keeps 64 bits.
    let saturate = golden("edge-saturate");
    let max = i64::from(i32::MAX);
    let min = i64::from(i32::MIN);
    assert_eq!(
        saturate.cases[0].outputs,
        [32767 * max - 32768 * min - 7, max + min + 7]
    );
    assert_eq!(
        saturate.cases[1].outputs,
        [32767 * min - 32768 * max - 7, min + max + 7]
    );
}

/// Same answers whatever the slice length, and the number of pauses is the
/// work divided by the slice.
#[test]
fn slicing_changes_nothing_but_the_pauses() {
    let entries = catalog::envelope();
    let entry = entries.iter().find(|e| e.name == "mlp-100k").unwrap();
    let bytes = entry.spec.to_bytes();
    let model = common::validate(&bytes).unwrap();
    let input = &entry.inputs[0];
    let work = common::macs(&entry.spec);
    let (expected, expected_best, pauses) = common::run_sliced(&model, input, 0).unwrap();
    assert_eq!(pauses, 0, "slice 0 means no pauses");
    for slice in [1usize, 7, 100, 4096, 16384, work - 1, work, work + 1] {
        let (outputs, best, pauses) = common::run_sliced(&model, input, slice).unwrap();
        assert_eq!(outputs, expected, "slice {slice}");
        assert_eq!(best, expected_best, "slice {slice}");
        assert_eq!(pauses as usize, (work - 1) / slice, "slice {slice}");
    }
}

fn small_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../models/small")
}

/// `models/small` is tracked. It must be exactly what `mkmodels` writes, so
/// the files cannot drift from the source they are generated from.
#[test]
fn tracked_scorer_files_are_current() {
    for entry in catalog::scorers() {
        let model = small_dir().join(format!("{}.waym", entry.name));
        let vectors = small_dir().join(format!("{}.wayv", entry.name));
        let on_disk =
            fs::read(&model).unwrap_or_else(|e| panic!("{}: {e}; run mkmodels", model.display()));
        assert_eq!(
            on_disk,
            entry.spec.to_bytes(),
            "{} is stale; run mkmodels",
            model.display()
        );
        let text = fs::read_to_string(&vectors)
            .unwrap_or_else(|e| panic!("{}: {e}; run mkmodels", vectors.display()));
        let golden = Vectors::golden(&entry.spec, &entry.inputs);
        assert_eq!(
            text,
            golden.to_text(),
            "{} is stale; run mkmodels",
            vectors.display()
        );
        assert_eq!(
            Vectors::from_text(&text).unwrap(),
            golden,
            "{} does not read back",
            vectors.display()
        );
    }
}
