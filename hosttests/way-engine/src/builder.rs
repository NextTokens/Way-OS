// SPDX-License-Identifier: GPL-3.0-or-later

//! Writes model files. Host only: the kernel reads models, it never makes
//! them.

use crate::format::{CHECKSUM_LEN, HEADER_LEN, LAYER_CLAMP, LAYER_LEN, MAGIC, VERSION};

/// One dense layer as numbers.
#[derive(Clone, Debug)]
pub struct LayerSpec {
    pub in_dim: usize,
    pub out_dim: usize,
    /// 16-bit weights if true, 8-bit if false.
    pub wide: bool,
    pub shift: u8,
    pub clamp: Option<(i32, i32)>,
    /// Row-major, `out_dim` rows of `in_dim`. Must fit the chosen width.
    pub weights: Vec<i16>,
    pub biases: Vec<i32>,
}

/// A whole model as numbers.
#[derive(Clone, Debug)]
pub struct ModelSpec {
    pub layers: Vec<LayerSpec>,
}

/// ReLU as a clamp.
pub const RELU: Option<(i32, i32)> = Some((0, i32::MAX));

impl ModelSpec {
    /// Weights plus biases.
    pub fn params(&self) -> usize {
        self.layers
            .iter()
            .map(|l| l.weights.len() + l.biases.len())
            .sum()
    }

    pub fn in_dim(&self) -> usize {
        self.layers.first().map_or(0, |l| l.in_dim)
    }

    pub fn out_dim(&self) -> usize {
        self.layers.last().map_or(0, |l| l.out_dim)
    }

    /// The model file for this specification.
    pub fn to_bytes(&self) -> Vec<u8> {
        let table_end = HEADER_LEN + self.layers.len() * LAYER_LEN;
        let mut table = Vec::new();
        let mut data = Vec::new();
        for layer in &self.layers {
            assert_eq!(layer.weights.len(), layer.in_dim * layer.out_dim);
            assert_eq!(layer.biases.len(), layer.out_dim);
            let weight_off = table_end + data.len();
            for &w in &layer.weights {
                if layer.wide {
                    data.extend_from_slice(&w.to_le_bytes());
                } else {
                    let narrow = i8::try_from(w).expect("weight fits 8 bits");
                    data.push(narrow as u8);
                }
            }
            let bias_off = table_end + data.len();
            for &b in &layer.biases {
                data.extend_from_slice(&b.to_le_bytes());
            }
            let (flags, lo, hi) = match layer.clamp {
                Some((lo, hi)) => (LAYER_CLAMP, lo, hi),
                None => (0, 0, 0),
            };
            table.extend_from_slice(&(layer.in_dim as u32).to_le_bytes());
            table.extend_from_slice(&(layer.out_dim as u32).to_le_bytes());
            table.extend_from_slice(&(weight_off as u32).to_le_bytes());
            table.extend_from_slice(&(bias_off as u32).to_le_bytes());
            table.push(if layer.wide { 16 } else { 8 });
            table.push(layer.shift);
            table.extend_from_slice(&flags.to_le_bytes());
            table.extend_from_slice(&lo.to_le_bytes());
            table.extend_from_slice(&hi.to_le_bytes());
            table.extend_from_slice(&0u32.to_le_bytes());
        }
        let total = table_end + data.len() + CHECKSUM_LEN;
        let mut bytes = Vec::with_capacity(total);
        bytes.extend_from_slice(&MAGIC);
        bytes.extend_from_slice(&VERSION.to_le_bytes());
        bytes.extend_from_slice(&(self.layers.len() as u16).to_le_bytes());
        bytes.extend_from_slice(&(total as u32).to_le_bytes());
        bytes.extend_from_slice(&(self.in_dim() as u32).to_le_bytes());
        bytes.extend_from_slice(&(self.out_dim() as u32).to_le_bytes());
        bytes.extend_from_slice(&(self.params() as u32).to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(bytes.len(), HEADER_LEN);
        bytes.extend_from_slice(&table);
        bytes.extend_from_slice(&data);
        bytes.extend_from_slice(&[0; CHECKSUM_LEN]);
        set_checksum(&mut bytes);
        bytes
    }
}

/// CRC-32 (reflected, polynomial 0xEDB88320) computed bit by bit. Written
/// separately from the engine's table version so each checks the other.
pub fn crc32_bitwise(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Recomputes the trailing checksum, for tests that damage a file on purpose
/// and want the damage, not the checksum, to be what is refused.
pub fn set_checksum(bytes: &mut [u8]) {
    let body = bytes.len() - CHECKSUM_LEN;
    let crc = crc32_bitwise(&bytes[..body]);
    bytes[body..].copy_from_slice(&crc.to_le_bytes());
}

/// Overwrites a little-endian `u32` at `at`.
pub fn poke_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// Overwrites a little-endian `u16` at `at`.
pub fn poke_u16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}
