// SPDX-License-Identifier: GPL-3.0-or-later

//! Host side of the Way consent tickets.
//!
//! The modules `limits`, `token`, `witness`, `rate`, `request`, `audit` and
//! `table` are the kernel's own source files, pulled in by `build.rs`: the
//! unit tests inside them and the tests under `tests/` run against exactly
//! what the kernel compiles. `sha256` exists only here; the kernel hands the
//! table its own SHA-256.

include!(concat!(env!("OUT_DIR"), "/consent_src.rs"));

pub mod sha256;
