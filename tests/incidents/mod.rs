// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
pub mod check;
pub mod engine;
pub mod exit;
pub mod fill;
#[cfg(all(feature = "store", feature = "admin"))]
pub mod gate;
#[cfg(all(feature = "store", feature = "admin"))]
pub mod gitarm;
#[cfg(all(feature = "store", feature = "admin"))]
pub mod j1;
pub mod layer;
pub mod model;
pub mod parse;
pub mod summary;

// The SimHash the scripts are checked against: the reference oracle's
// normalization and fingerprint, written apart from the engine's `text`
// and `simhash` modules.
#[allow(dead_code)]
#[path = "../v06/latin_data.rs"]
mod latin_data;
#[allow(dead_code)]
#[path = "../v06/norm.rs"]
pub mod norm;
#[allow(dead_code)]
#[path = "../v06/simhash_oracle.rs"]
pub mod simhash_oracle;
