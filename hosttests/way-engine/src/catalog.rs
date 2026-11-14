// SPDX-License-Identifier: GPL-3.0-or-later

//! Every model the tests use, with its inputs, and the malformed files the
//! validator must refuse. Host only.

use crate::builder::{poke_u16, poke_u32, set_checksum, LayerSpec, ModelSpec};
use crate::format::{FormatError, HEADER_LEN, MAX_MODEL_BYTES};
use crate::infer::MAX_ROWS;
use crate::old;
use crate::synth;

/// A model and the inputs its golden vectors are made from. Each input is one
/// call: one or more rows.
pub struct Entry {
    pub name: String,
    pub spec: ModelSpec,
    pub inputs: Vec<Vec<i32>>,
}

/// Inputs that a four-feature linear scorer must also get right, beyond the
/// old scenario sets: equal rows, the largest call the engine takes, values
/// where single precision can no longer tell rows apart, and the 32-bit
/// limits, where only a 64-bit score is exact.
fn scorer_edges() -> Vec<Vec<i32>> {
    let mut many = Vec::new();
    for row in 0..MAX_ROWS as i32 {
        many.extend_from_slice(&[row % 7, 50 - row % 50, 1000 + (row * 37) % 900, row % 20]);
    }
    vec![
        vec![3, 20, 1979, 10],
        vec![5, 10, 300, 4, 5, 10, 300, 4],
        vec![1, 10, 16_777_216, 2, 1, 10, 16_777_217, 2],
        vec![i32::MAX - 1, 0, i32::MAX, 0, i32::MAX, 0, i32::MAX, 0],
        vec![
            i32::MIN,
            i32::MIN,
            i32::MIN,
            i32::MIN,
            i32::MAX,
            i32::MAX,
            i32::MAX,
            i32::MAX,
        ],
        vec![0, 0, 0, 0, -1, -1, -1, -1, 0, 0, 0, 0],
        many,
    ]
}

/// The old project's scorers: for each scenario set its hand-tuned and its
/// trained weights, and the telemetry scorer with its trained and its uniform
/// weights.
pub fn scorers() -> Vec<Entry> {
    let mut entries = Vec::new();
    for set in old::scenario_sets() {
        for (kind, weights) in [("handtuned", set.handtuned), ("trained", set.trained)] {
            let mut inputs = set.inputs();
            inputs.extend(scorer_edges());
            entries.push(Entry {
                name: format!("{}-{kind}", set.name),
                spec: old::linear_scorer(&weights),
                inputs,
            });
        }
    }
    for (name, weights) in [
        ("sectel", old::SECTEL_WEIGHTS),
        ("sectel-uniform", old::SECTEL_UNIFORM),
    ] {
        let mut inputs = old::sectel_domain();
        inputs.extend(old::SECTEL_LABELLED.iter().map(|(f, _)| f.to_vec()));
        // One call with every possible feature vector as a row.
        inputs.push(old::sectel_domain().concat());
        inputs.push(vec![-50, -60, -40, -35, -30]);
        inputs.push(vec![i32::MAX; old::SECTEL_FEAT_DIM]);
        inputs.push(vec![i32::MIN; old::SECTEL_FEAT_DIM]);
        entries.push(Entry {
            name: name.to_string(),
            spec: old::sectel_model(&weights),
            inputs,
        });
    }
    entries
}

fn layer(
    in_dim: usize,
    out_dim: usize,
    wide: bool,
    shift: u8,
    clamp: Option<(i32, i32)>,
    weights: &[i16],
    biases: &[i32],
) -> LayerSpec {
    LayerSpec {
        in_dim,
        out_dim,
        wide,
        shift,
        clamp,
        weights: weights.to_vec(),
        biases: biases.to_vec(),
    }
}

/// Small models that pin down the arithmetic at its edges.
pub fn edges() -> Vec<Entry> {
    let limits = [
        i32::MIN,
        i32::MIN + 1,
        -3,
        -2,
        -1,
        0,
        1,
        2,
        3,
        i32::MAX - 1,
        i32::MAX,
    ];
    let singles = |values: &[i32]| values.iter().map(|&v| vec![v]).collect::<Vec<_>>();

    // Halves round up: -3/2 -> -1, -1/2 -> 0, 1/2 -> 1, 3/2 -> 2.
    let round = Entry {
        name: "edge-round".into(),
        spec: ModelSpec {
            layers: vec![layer(1, 1, false, 1, None, &[1], &[0])],
        },
        inputs: singles(&limits),
    };

    // The largest shift, the largest weights and biases at both limits.
    let shift = Entry {
        name: "edge-shift62".into(),
        spec: ModelSpec {
            layers: vec![layer(
                2,
                3,
                true,
                62,
                None,
                &[32767, 32767, -32768, -32768, 32767, -32768],
                &[i32::MAX, i32::MIN, 0],
            )],
        },
        inputs: vec![
            vec![i32::MAX, i32::MAX],
            vec![i32::MIN, i32::MIN],
            vec![i32::MAX, i32::MIN],
            vec![0, 0],
        ],
    };

    // A hidden layer without clamp must saturate at the 32-bit limits, and
    // the last layer must keep 64 bits.
    let saturate = Entry {
        name: "edge-saturate".into(),
        spec: ModelSpec {
            layers: vec![
                layer(
                    2,
                    2,
                    true,
                    0,
                    None,
                    &[32767, 32767, -32768, -32768],
                    &[0, 0],
                ),
                layer(2, 2, true, 0, None, &[32767, -32768, 1, 1], &[-7, 7]),
            ],
        },
        inputs: vec![
            vec![i32::MAX, i32::MAX],
            vec![i32::MIN, i32::MIN],
            vec![65536, 65536],
            vec![1, -1],
            vec![40000, 30000, -40000, -30000],
        ],
    };

    // As many layers as the format allows, so the two scratch buffers swap
    // fifteen times; each layer rotates and scales its three values.
    let mut rng = synth::Rng(16);
    let deep = Entry {
        name: "edge-deep".into(),
        spec: ModelSpec {
            layers: (0..16)
                .map(|index| {
                    let weights: Vec<i16> = (0..9).map(|_| rng.symmetric(100) as i16).collect();
                    let biases: Vec<i32> = (0..3).map(|_| rng.symmetric(1000) as i32).collect();
                    let clamp = if index % 2 == 0 {
                        Some((-100_000, 100_000))
                    } else {
                        None
                    };
                    layer(3, 3, index % 3 == 0, 6, clamp, &weights, &biases)
                })
                .collect(),
        },
        inputs: vec![
            vec![1, 2, 3],
            vec![-1000, 500, 250],
            vec![i32::MAX, i32::MIN, 0],
            vec![7, 7, 7, -7, -7, -7, 100, 200, 300],
        ],
    };

    vec![round, shift, saturate, deep]
}

/// The perceptrons that probe the envelope, smallest first.
///
/// `mlp-3840` has the shape of the scheduler network published for a BPF
/// scheduler: 11 inputs, 256 hidden units, 4 outputs, 3,840 weights.
pub fn envelope() -> Vec<Entry> {
    let shapes: [(&str, &[usize], bool, u64); 7] = [
        ("mlp-3840", &[11, 256, 4], false, 1),
        ("mlp-100k", &[64, 512, 128, 4], false, 2),
        ("mlp-1m-w8", &[256, 1024, 640, 128, 4], false, 5),
        ("mlp-1m", &[256, 1024, 640, 128, 4], true, 3),
        ("mlp-4m", &[1024, 2048, 896, 128, 4], true, 4),
        // The two largest are just under the 16 MiB a model file may have:
        // one with 16-bit weights, one with twice the weights at 8 bits.
        ("mlp-8m", &[1024, 4096, 896, 128, 4], true, 6),
        ("mlp-16m-w8", &[2048, 4096, 1792, 128, 4], false, 7),
    ];
    shapes
        .into_iter()
        .map(|(name, dims, wide, seed)| {
            let spec = synth::mlp(dims, wide, seed);
            let mut inputs = synth::inputs(&spec, 8, seed + 100);
            // One call with several rows.
            inputs.push(inputs[..3].concat());
            Entry {
                name: name.to_string(),
                spec,
                inputs,
            }
        })
        .collect()
}

/// A byte string that is not a model, and why.
pub struct Bad {
    pub name: &'static str,
    pub bytes: Vec<u8>,
    pub error: FormatError,
}

/// Offset of field `field` of layer table entry `layer`.
fn entry(layer: usize, field: usize) -> usize {
    HEADER_LEN + layer * 32 + field
}

/// Malformed files. Each is a valid model with one thing wrong; except where
/// the checksum itself is the fault, the checksum is recomputed so that the
/// named fault is what the validator meets.
pub fn malformed() -> Vec<Bad> {
    use FormatError::*;

    // One layer, 4 -> 1, 16-bit weights: 32 + 32 + 8 + 4 + 4 = 80 bytes.
    let one = old::linear_scorer(&[64, 256, 256, 32]).to_bytes();
    // Two layers, 3 -> 2 -> 1, 8-bit weights, the first with a clamp.
    let two = ModelSpec {
        layers: vec![
            layer(
                3,
                2,
                false,
                2,
                Some((0, 127)),
                &[1, 2, 3, 4, 5, 6],
                &[1, -1],
            ),
            layer(2, 1, false, 0, None, &[7, -8], &[9]),
        ],
    }
    .to_bytes();

    let mut bad = Vec::new();
    let mut add = |name: &'static str,
                   error: FormatError,
                   base: &[u8],
                   fix: bool,
                   change: &dyn Fn(&mut Vec<u8>)| {
        let mut bytes = base.to_vec();
        change(&mut bytes);
        if fix && bytes.len() >= 4 {
            set_checksum(&mut bytes);
        }
        bad.push(Bad { name, bytes, error });
    };

    add("empty", TooShort, &one, false, &|b| b.clear());
    add("header-only", TooShort, &one, false, &|b| {
        b.truncate(HEADER_LEN)
    });
    add("one-byte-short-of-smallest", TooShort, &one, false, &|b| {
        b.truncate(72)
    });
    add("magic", BadMagic, &one, true, &|b| b[3] = b'X');
    add("version-0", BadVersion, &one, true, &|b| poke_u16(b, 4, 0));
    add("version-2", BadVersion, &one, true, &|b| poke_u16(b, 4, 2));
    add("length-plus-1", BadLength, &one, true, &|b| {
        poke_u32(b, 8, 81)
    });
    add("length-minus-1", BadLength, &one, true, &|b| {
        poke_u32(b, 8, 79)
    });
    add("length-huge", BadLength, &one, true, &|b| {
        poke_u32(b, 8, u32::MAX)
    });
    add("truncated-data", BadLength, &one, false, &|b| {
        b.truncate(76)
    });
    add("layers-0", BadLayerCount, &one, true, &|b| {
        poke_u16(b, 6, 0)
    });
    add("layers-17", BadLayerCount, &one, true, &|b| {
        poke_u16(b, 6, 17)
    });
    add("layers-2-of-1", BadOffset, &one, true, &|b| {
        poke_u16(b, 6, 2)
    });
    add("header-flags", BadFlags, &one, true, &|b| {
        poke_u32(b, 24, 1)
    });
    add("header-reserved", BadFlags, &one, true, &|b| {
        poke_u32(b, 28, 1)
    });
    add("header-in-0", BadDimension, &one, true, &|b| {
        poke_u32(b, 12, 0)
    });
    add("header-in-65537", BadDimension, &one, true, &|b| {
        poke_u32(b, 12, 65537)
    });
    add("header-out-0", BadDimension, &one, true, &|b| {
        poke_u32(b, 16, 0)
    });
    add("header-in-differs", BadChain, &one, true, &|b| {
        poke_u32(b, 12, 5)
    });
    add("header-out-differs", BadChain, &one, true, &|b| {
        poke_u32(b, 16, 2)
    });
    add("layer-in-0", BadDimension, &one, true, &|b| {
        poke_u32(b, entry(0, 0), 0)
    });
    add("layer-out-65537", BadDimension, &one, true, &|b| {
        poke_u32(b, entry(0, 4), 65537)
    });
    add("layer-out-max", BadDimension, &one, true, &|b| {
        poke_u32(b, entry(0, 4), u32::MAX)
    });
    add("weight-bits-0", BadWeightBits, &one, true, &|b| {
        b[entry(0, 16)] = 0
    });
    add("weight-bits-12", BadWeightBits, &one, true, &|b| {
        b[entry(0, 16)] = 12
    });
    add("weight-bits-32", BadWeightBits, &one, true, &|b| {
        b[entry(0, 16)] = 32
    });
    add("shift-63", BadShift, &one, true, &|b| b[entry(0, 17)] = 63);
    add("shift-255", BadShift, &one, true, &|b| {
        b[entry(0, 17)] = 255
    });
    add("layer-flag-unknown", BadFlags, &one, true, &|b| {
        poke_u16(b, entry(0, 18), 2)
    });
    add("layer-reserved", BadFlags, &one, true, &|b| {
        poke_u32(b, entry(0, 28), 1)
    });
    add("clamp-without-flag", BadFlags, &one, true, &|b| {
        poke_u32(b, entry(0, 24), 5)
    });
    add("clamp-inverted", BadClamp, &two, true, &|b| {
        poke_u32(b, entry(0, 20), 10);
        poke_u32(b, entry(0, 24), 9);
    });
    add("weights-one-late", BadOffset, &one, true, &|b| {
        poke_u32(b, entry(0, 8), 65)
    });
    add("weights-at-0", BadOffset, &one, true, &|b| {
        poke_u32(b, entry(0, 8), 0)
    });
    add("weights-far", BadOffset, &one, true, &|b| {
        poke_u32(b, entry(0, 8), u32::MAX)
    });
    add("biases-on-weights", BadOffset, &one, true, &|b| {
        poke_u32(b, entry(0, 12), 64)
    });
    add("biases-far", BadOffset, &one, true, &|b| {
        poke_u32(b, entry(0, 12), u32::MAX)
    });
    add("second-layer-overlaps", BadOffset, &two, true, &|b| {
        poke_u32(b, entry(1, 8), 96)
    });
    add("data-beyond-file", BadOffset, &one, true, &|b| {
        poke_u32(b, 12, 65536);
        poke_u32(b, 16, 65536);
        poke_u32(b, entry(0, 0), 65536);
        poke_u32(b, entry(0, 4), 65536);
    });
    add("data-one-row-too-many", BadOffset, &one, true, &|b| {
        poke_u32(b, 16, 2);
        poke_u32(b, entry(0, 4), 2);
    });
    add("bytes-after-data", BadOffset, &one, true, &|b| {
        b.extend_from_slice(&[0; 4]);
        poke_u32(b, 8, 84);
    });
    add("params-plus-1", BadParamCount, &one, true, &|b| {
        poke_u32(b, 20, 6)
    });
    add("params-0", BadParamCount, &one, true, &|b| {
        poke_u32(b, 20, 0)
    });
    add("chain-broken", BadChain, &two, true, &|b| {
        poke_u32(b, entry(1, 0), 3)
    });
    add("weight-bit-flipped", BadChecksum, &one, false, &|b| {
        b[64] ^= 1
    });
    add("checksum-flipped", BadChecksum, &one, false, &|b| {
        b[79] ^= 0x80
    });
    add("checksum-zero", BadChecksum, &two, false, &|b| {
        let at = b.len() - 4;
        poke_u32(b, at, 0);
    });
    bad
}

/// The error number the kernel module answers a refused model with.
pub fn errno_name(error: FormatError) -> &'static str {
    match error {
        FormatError::TooLong => "E2BIG",
        FormatError::BadChecksum => "EBADMSG",
        _ => "EINVAL",
    }
}

/// A file one byte longer than the largest model accepted. Not in
/// [`malformed`] because nobody wants sixteen megabytes written to disk for
/// it; the tests build it in memory.
pub fn too_long() -> Vec<u8> {
    let mut bytes = old::linear_scorer(&[64, 256, 256, 32]).to_bytes();
    bytes.resize(MAX_MODEL_BYTES + 1, 0);
    poke_u32(&mut bytes, 8, (MAX_MODEL_BYTES + 1) as u32);
    set_checksum(&mut bytes);
    bytes
}
