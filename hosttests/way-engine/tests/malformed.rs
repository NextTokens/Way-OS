// SPDX-License-Identifier: GPL-3.0-or-later

//! Malformed model files: every one is refused with the right error, and no
//! byte string of any kind makes the validator or the engine panic.

mod common;

use way_engine_host::builder::set_checksum;
use way_engine_host::catalog;
use way_engine_host::format::{FormatError, MAX_MODEL_BYTES};
use way_engine_host::old;
use way_engine_host::synth::Rng;

fn refusal(bytes: &[u8]) -> Option<FormatError> {
    common::validate(bytes).err()
}

#[test]
fn each_malformed_file_is_refused_for_its_own_reason() {
    let bad = catalog::malformed();
    assert!(bad.len() >= 45);
    for case in &bad {
        assert_eq!(refusal(&case.bytes), Some(case.error), "{}", case.name);
    }
    // Every kind of refusal is exercised by at least one file.
    use FormatError::*;
    for error in [
        TooShort,
        BadMagic,
        BadVersion,
        BadLength,
        BadLayerCount,
        BadFlags,
        BadDimension,
        BadChain,
        BadWeightBits,
        BadShift,
        BadClamp,
        BadOffset,
        BadParamCount,
        BadChecksum,
    ] {
        assert!(
            bad.iter().any(|case| case.error == error),
            "no file for {error:?}"
        );
    }
}

#[test]
fn a_file_above_the_size_limit_is_refused() {
    let bytes = catalog::too_long();
    assert_eq!(bytes.len(), MAX_MODEL_BYTES + 1);
    assert_eq!(refusal(&bytes), Some(FormatError::TooLong));
}

fn valid_models() -> Vec<Vec<u8>> {
    let mut models = vec![old::linear_scorer(&[64, 256, 256, 32]).to_bytes()];
    models.extend(catalog::edges().iter().map(|e| e.spec.to_bytes()));
    models
}

/// Cut a valid file at every length: always an error, never a panic.
#[test]
fn every_truncation_is_refused() {
    for bytes in valid_models() {
        assert!(refusal(&bytes).is_none());
        for len in 0..bytes.len() {
            assert!(
                refusal(&bytes[..len]).is_some(),
                "length {len} of {}",
                bytes.len()
            );
        }
    }
}

/// Flip each bit of a valid file in turn. The checksum catches every one, so
/// a model damaged in storage or transit is never run.
#[test]
fn every_single_bit_flip_is_refused() {
    for bytes in valid_models() {
        for bit in 0..bytes.len() * 8 {
            let mut damaged = bytes.clone();
            damaged[bit / 8] ^= 1 << (bit % 8);
            assert!(refusal(&damaged).is_some(), "bit {bit}");
        }
    }
}

/// Runs whatever the validator lets through and checks that the engine
/// finishes without a panic, whatever the outputs are.
fn exercise(bytes: &[u8], rng: &mut Rng) -> bool {
    let Ok(model) = common::validate(bytes) else {
        return false;
    };
    for kind in 0..3 {
        let input: Vec<i32> = (0..model.in_dim())
            .map(|_| match kind {
                0 => rng.symmetric(1000) as i32,
                1 => i32::MAX,
                _ => i32::MIN,
            })
            .collect();
        common::run(&model, &input).expect("a validated model runs");
    }
    true
}

/// Damage a valid file and then repair its checksum, so the damage reaches
/// the structural checks. Tens of thousands of variants: none may panic, in
/// the validator or, if it is accepted, in the engine. The test harness
/// builds with overflow checks, so a wrapped addition would fail here too.
#[test]
fn damaged_files_with_a_good_checksum_never_panic() {
    let mut rng = Rng(0x57A7);
    let mut accepted = 0;
    let mut refused = 0;
    for bytes in valid_models() {
        for _ in 0..6000 {
            let mut damaged = bytes.clone();
            let changes = 1 + rng.next_u64() % 3;
            for _ in 0..changes {
                let at = (rng.next_u64() % damaged.len() as u64) as usize;
                damaged[at] = match rng.next_u64() % 4 {
                    0 => 0,
                    1 => 0xFF,
                    2 => damaged[at].wrapping_add(1),
                    _ => rng.next_u64() as u8,
                };
            }
            set_checksum(&mut damaged);
            if exercise(&damaged, &mut rng) {
                accepted += 1;
            } else {
                refused += 1;
            }
        }
    }
    // Changing a weight gives another valid model; changing the structure
    // must not. Both must have happened for the test to mean anything.
    assert!(accepted > 1000, "accepted {accepted}");
    assert!(refused > 1000, "refused {refused}");
}

/// Bytes with no structure at all, some with the magic and version in place.
#[test]
fn random_bytes_never_panic() {
    let mut rng = Rng(0xBAD);
    for round in 0..20000 {
        let len = (rng.next_u64() % 300) as usize;
        let mut bytes: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
        if round % 2 == 0 && len >= 12 {
            bytes[..4].copy_from_slice(b"WAYM");
            bytes[4..6].copy_from_slice(&1u16.to_le_bytes());
            bytes[8..12].copy_from_slice(&(len as u32).to_le_bytes());
            set_checksum(&mut bytes);
        }
        exercise(&bytes, &mut rng);
    }
}
