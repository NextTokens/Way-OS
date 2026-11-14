// SPDX-License-Identifier: GPL-3.0-or-later

//! Host side of the Way small-model engine.
//!
//! The modules `fixed`, `format` and `infer` are the kernel module's own
//! source files, pulled in by `build.rs`. Everything else here exists only on
//! the host: a writer for model files, an independent reference
//! implementation, the old project's scorers, synthetic models and the golden
//! vector files that the guest tests replay.

include!(concat!(env!("OUT_DIR"), "/engine_src.rs"));

pub mod builder;
pub mod catalog;
pub mod old;
pub mod old_data;
pub mod reference;
pub mod synth;
pub mod vectors;
