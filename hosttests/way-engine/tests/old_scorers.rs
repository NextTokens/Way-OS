// SPDX-License-Identifier: GPL-3.0-or-later

//! The old project's scorers, re-expressed as engine models, against the old
//! code itself: its integer scorer, its floating-point scorer and the
//! accuracies it recorded.

mod common;

use way_engine_host::old::{self, ScenarioSet};
use way_engine_host::old_data::SCENARIOS;

/// The row the engine picks for scenario `s` of `set` under `weights`.
fn engine_pick(weights: &[i32; 4], rows: &[i32]) -> usize {
    let bytes = old::linear_scorer(weights).to_bytes();
    let model = common::validate(&bytes).unwrap();
    let (outputs, best) = common::run(&model, rows).unwrap();
    assert_eq!(outputs.len(), rows.len() / 4);
    best.index as usize
}

fn each_weighting(set: &ScenarioSet) -> [(&'static str, [i32; 4], i32); 2] {
    [
        ("handtuned", set.handtuned, set.handtuned_permille),
        ("trained", set.trained, set.trained_permille),
    ]
}

/// Bit for bit the old integer scorer, on every held-out scenario.
#[test]
fn engine_equals_the_old_integer_scorer() {
    for set in old::scenario_sets() {
        for (kind, weights, _) in each_weighting(&set) {
            for s in 0..SCENARIOS {
                let rows = set.rows(s);
                let n = rows.len() / 4;
                assert_eq!(
                    engine_pick(&weights, rows),
                    old::argmax_fixedpoint(rows, n, 4, &weights),
                    "{} {kind} scenario {s}",
                    set.name
                );
            }
        }
    }
}

/// The engine's 64-bit outputs are the old scorer's dot products themselves.
#[test]
fn engine_outputs_are_the_exact_dot_products() {
    let weights = [64, 256, 256, 32];
    let rows = [
        3,
        20,
        1979,
        10,
        i32::MAX,
        i32::MAX,
        i32::MAX,
        i32::MAX,
        i32::MIN,
        0,
        i32::MIN,
        0,
    ];
    let bytes = old::linear_scorer(&weights).to_bytes();
    let model = common::validate(&bytes).unwrap();
    let (outputs, best) = common::run(&model, &rows).unwrap();
    let dot = |r: usize| -> i64 {
        (0..4)
            .map(|k| i64::from(rows[r * 4 + k]) * i64::from(weights[k]))
            .sum()
    };
    assert_eq!(outputs, [dot(0), dot(1), dot(2)]);
    assert_eq!(best.index, 1);
    assert_eq!(best.value, 608 * i64::from(i32::MAX));
}

/// On the held-out sets single precision is exact, so the engine also equals
/// the old floating-point scorer there: the path the old kernel normally took.
#[test]
fn engine_equals_the_old_float_scorer_where_float_is_exact() {
    for set in old::scenario_sets() {
        for (kind, weights, _) in each_weighting(&set) {
            for s in 0..SCENARIOS {
                let rows = set.rows(s);
                let n = rows.len() / 4;
                assert!(
                    old::float_is_exact(rows, 4, &weights),
                    "{} {kind} scenario {s} leaves the exact range of f32",
                    set.name
                );
                assert_eq!(
                    engine_pick(&weights, rows),
                    old::argmax_float(rows, n, 4, &weights),
                    "{} {kind} scenario {s}",
                    set.name
                );
            }
        }
    }
}

/// The accuracies the old tree recorded against its oracle come out the same.
/// They were measured there, so this ties the copied data, the weights and
/// the engine's arithmetic to the old results in one number each.
#[test]
fn engine_reproduces_the_recorded_accuracies() {
    for set in old::scenario_sets() {
        for (kind, weights, recorded) in each_weighting(&set) {
            let hits = (0..SCENARIOS)
                .filter(|&s| engine_pick(&weights, set.rows(s)) as i32 == set.oracle[s])
                .count();
            let permille = hits as i32 * 1000 / SCENARIOS as i32;
            assert_eq!(
                permille, recorded,
                "{} {kind}: {hits} of {SCENARIOS}",
                set.name
            );
        }
    }
}

/// Where exactness against the floating-point path is impossible: once a
/// feature or a sum passes 2^24, single precision rounds and can no longer
/// tell two candidates apart. The engine, like the old integer scorer, still
/// can.
#[test]
fn float_scorer_diverges_beyond_its_exact_range() {
    let weights = [64, 256, 256, 32];
    // Two processes that differ by one resident page above 2^24 pages.
    let rows = [1, 10, 16_777_216, 2, 1, 10, 16_777_217, 2];
    assert!(!old::float_is_exact(&rows, 4, &weights));
    assert_eq!(old::argmax_fixedpoint(&rows, 2, 4, &weights), 1);
    assert_eq!(engine_pick(&weights, &rows), 1);
    assert_eq!(
        old::argmax_float(&rows, 2, 4, &weights),
        0,
        "f32 sees a tie and keeps the first row"
    );
}

/// The old self-tests' own cases.
#[test]
fn old_self_test_cases_hold() {
    // process_oom_ai_ablation_self_test
    let feats = [1, 1, 1000, 2, 1, 50, 10, 2];
    assert_eq!(engine_pick(&[0, 0, 256, 0], &feats), 0);
    assert_eq!(engine_pick(&[0, 256, 0, 0], &feats), 1);
    // process_oom_alloc_free_self_test
    let feats = [1, 2, 10, 3, 1, 2, 100, 3, 1, 2, 50, 3];
    assert_eq!(engine_pick(&[0, 0, 4, 0], &feats), 1);
    // scheduler_ai_governor_ablation_self_test
    let feats = [10, 0, 6, 16, 100, 0, 1, 16];
    assert_eq!(engine_pick(&[0, 0, 256, 0], &feats), 0);
    assert_eq!(engine_pick(&[256, 0, 0, 0], &feats), 1);
    // scheduler_ai_governor_trained_ab_self_test
    let feats = [10, 0, 4, 16, 10, 0, 4, 4];
    assert_eq!(engine_pick(&[-64, 256, 192, -32], &feats), 1);
    assert_eq!(engine_pick(&[-64, 256, 192, 0], &feats), 0);
    // placement_ai_ablation_self_test
    let feats = [100, 0, 0, 0, 0, 100, 0, 0];
    assert_eq!(engine_pick(&[256, 0, 0, 0], &feats), 0);
    assert_eq!(engine_pick(&[0, 256, 0, 0], &feats), 1);
}

fn sectel_score(weights: &[i32; 5], feats: &[i32]) -> i64 {
    let bytes = old::sectel_model(weights).to_bytes();
    let model = common::validate(&bytes).unwrap();
    let (outputs, _) = common::run(&model, feats).unwrap();
    outputs[0]
}

/// The telemetry score equals the old probe's, for every feature vector the
/// old feature extractor could produce.
#[test]
fn telemetry_score_equals_the_old_probe() {
    let domain = old::sectel_domain();
    assert_eq!(domain.len(), 3 * 2 * 3 * 3 * 3);
    for weights in [old::SECTEL_WEIGHTS, old::SECTEL_UNIFORM] {
        for feats in &domain {
            assert!(old::float_is_exact(feats, 5, &weights));
            assert_eq!(
                sectel_score(&weights, feats),
                i64::from(old::sectel_score_float(feats, &weights)),
                "{weights:?} {feats:?}"
            );
        }
    }
}

/// With uniform weights the model is the old hand-written rule: the sum of
/// the point contributions, capped at 100.
#[test]
fn telemetry_uniform_weights_are_the_old_rule() {
    for feats in old::sectel_domain() {
        let rule = i64::from(feats.iter().sum::<i32>().min(100));
        assert_eq!(
            sectel_score(&old::SECTEL_UNIFORM, &feats),
            rule,
            "{feats:?}"
        );
    }
}

/// The labelled set of the old A/B self-test: the trained weights classify
/// all six cases, the uniform ones three.
#[test]
fn telemetry_labelled_set_decides_as_recorded() {
    let correct = |weights: &[i32; 5]| {
        old::SECTEL_LABELLED
            .iter()
            .filter(|(feats, threat)| {
                (sectel_score(weights, feats) >= old::SECTEL_THRESHOLD) == *threat
            })
            .count()
    };
    assert_eq!(correct(&old::SECTEL_WEIGHTS), 6);
    assert_eq!(correct(&old::SECTEL_UNIFORM), 3);
    // security_telemetry_ai_ablation_self_test
    let feats = [0, 0, 40, 35, 0];
    assert_eq!(sectel_score(&[256; 5], &feats), 75);
    assert_eq!(sectel_score(&[256, 256, 0, 0, 256], &feats), 0);
}
