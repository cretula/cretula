// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 h4lo-void
#![forbid(unsafe_code)]

//! The entry-point boundaries checked from outside the engine: this
//! crate depends on `cretula` with no default features and turns
//! on the engine features its own features name, and its doc tests show
//! what each build can and cannot reach. CI runs `cargo test --doc` here
//! for every cell (`.github/workflows/ci.yml`, job
//! `agent-boundary`); the default is the agent build.
//!
//! | Cell | Features |
//! |---|---|
//! | agent | `agent` (default) |
//! | store | `--no-default-features --features store` |
//! | admin | `--no-default-features --features admin` |
//! | raw | `--no-default-features --features raw` |
//! | admin and raw | `--no-default-features --features admin,raw` |
//! | install | `--no-default-features --features install` |
//!
//! The install cell is a device build: `install` without `store`, so only
//! the installer's lines are checked there. `agent` with `install` does not
//! build (its own compile error, checked by the same CI job).
//!
//! Each `compile_fail` block names one item and states the error it must
//! fail with, so a block fails only because that item is out of reach in
//! this build; the positive blocks name the same paths where they are open.
//!
#![cfg_attr(feature = "store", doc = include_str!("common.md"))]
#![cfg_attr(feature = "store", doc = include_str!("never.md"))]
#![cfg_attr(all(feature = "store", not(feature = "raw")), doc = include_str!("no_raw.md"))]
#![cfg_attr(all(feature = "store", feature = "raw"), doc = include_str!("raw.md"))]
#![cfg_attr(all(feature = "store", not(feature = "admin")), doc = include_str!("no_admin.md"))]
#![cfg_attr(all(feature = "store", feature = "admin"), doc = include_str!("admin.md"))]
#![cfg_attr(all(feature = "store", feature = "admin", not(feature = "raw")), doc = include_str!("admin_no_raw.md"))]
#![cfg_attr(all(feature = "store", feature = "admin", feature = "raw"), doc = include_str!("admin_raw.md"))]
#![cfg_attr(all(feature = "store", not(all(feature = "admin", feature = "raw"))), doc = include_str!("no_custom.md"))]
#![cfg_attr(feature = "install", doc = include_str!("install.md"))]
#![cfg_attr(not(feature = "install"), doc = include_str!("no_install.md"))]
#![cfg_attr(feature = "store", doc = concat!(
    "Every store build previews a local revert on the engine's own snapshot, ",
    "from a request or again from its material:\n\n",
    "```\n",
    "use cretula::evidence::SignedClaim;\n",
    "use cretula::guard::gate::{preview_revert, preview_revert_material};\n",
    "use cretula::guard::revert::{RevertMaterial, RevertPreview, RevertRequest};\n",
    "use cretula::storage::OsSnapshot;\n",
    "let _: fn(&OsSnapshot, &RevertRequest, &[SignedClaim]) -> cretula::Result<Option<RevertPreview>> = preview_revert;\n",
    "let _: fn(&OsSnapshot, &RevertMaterial, &[SignedClaim]) -> cretula::Result<RevertPreview> = preview_revert_material;\n",
    "```\n\n",
))]
#![cfg_attr(all(feature = "store", not(feature = "admin")), doc = concat!(
    "Without `admin` a local revert does not land (E0432):\n\n",
    "```compile_fail,E0432\n",
    "use cretula::guard::gate::revert_apply_os;\n",
    "```\n\n",
    "```compile_fail,E0432\n",
    "use cretula::guard::gate::revert_apply_fixture;\n",
    "```\n\n",
))]
#![cfg_attr(all(feature = "store", not(feature = "raw")), doc = concat!(
    "Without `raw` the revert previews take no caller's store or clock (E0603):\n\n",
    "```compile_fail,E0603\n",
    "use cretula::guard::gate::preview_revert_fixture;\n",
    "```\n\n",
    "```compile_fail,E0603\n",
    "use cretula::guard::gate::preview_revert_material_fixture;\n",
    "```\n\n",
))]
#![cfg_attr(all(feature = "store", feature = "admin"), doc = concat!(
    "With `admin` the narrow revert landing takes a path, the material, and the preview's intent:\n\n",
    "```\n",
    "use cretula::evidence::SignedClaim;\n",
    "use cretula::guard::gate::{LocalIntent, LocalLanded, LocalRefusal, OsOptions, revert_apply_os};\n",
    "use cretula::guard::revert::RevertMaterial;\n",
    "use cretula::storage::StorePath;\n",
    "let _: fn(&StorePath<'_>, &RevertMaterial, &LocalIntent<'_>, &[SignedClaim], &OsOptions<'_>)\n",
    "    -> Result<LocalLanded, LocalRefusal> = revert_apply_os;\n",
    "```\n\n",
))]
#![cfg_attr(all(feature = "store", feature = "admin", not(feature = "raw")), doc = concat!(
    "An `admin` build without `raw` lands a revert on no caller's backend (E0603):\n\n",
    "```compile_fail,E0603\n",
    "use cretula::guard::gate::revert_apply_fixture;\n",
    "```\n\n",
))]
#![cfg_attr(all(feature = "store", feature = "admin", feature = "raw"), doc = concat!(
    "With `admin` and `raw` the revert fixtures are open:\n\n",
    "```\n",
    "use cretula::guard::gate::{preview_revert_fixture, preview_revert_material_fixture, revert_apply_fixture};\n",
    "let _ = (preview_revert_fixture, preview_revert_material_fixture, revert_apply_fixture);\n",
    "```\n\n",
))]
#![cfg_attr(feature = "store", doc = concat!(
    "Every store build checks a material's base read-only on the engine's own snapshot, ",
    "and reads the identity of a view it is handed:\n\n",
    "```\n",
    "use cretula::guard::gate::{BaseEntry, LocalBase, LocalRefusal, check_local_base};\n",
    "use cretula::storage::{BackendRead, OsSnapshot};\n",
    "let _: fn(&OsSnapshot, &LocalBase, BaseEntry, cretula::Hash) -> Result<(), LocalRefusal> = check_local_base;\n",
    "fn id(snap: &OsSnapshot) -> Option<[u8; 16]> { snap.store_uuid() }\n",
    "let _ = id;\n",
    "```\n\n",
))]
#![cfg_attr(feature = "store", doc = concat!(
    "Every store build previews the local emergency stop and its release read-only, ",
    "the agent build included:\n\n",
    "```\n",
    "use cretula::evidence::SignedClaim;\n",
    "use cretula::guard::emergency::{ReleaseRequest, TightenRequest};\n",
    "use cretula::guard::gate::{\n",
    "    ReleaseMaterial, ReleasePreview, TightenPreview, preview_emergency_release, preview_emergency_release_material,\n",
    "    preview_tighten,\n",
    "};\n",
    "use cretula::storage::ReadStore;\n",
    "let _: fn(&dyn ReadStore, &TightenRequest) -> cretula::Result<TightenPreview> = preview_tighten;\n",
    "let _: fn(&dyn ReadStore, &ReleaseRequest, &[SignedClaim]) -> cretula::Result<ReleasePreview> =\n",
    "    preview_emergency_release;\n",
    "let _: fn(&dyn ReadStore, &ReleaseMaterial, &[SignedClaim]) -> cretula::Result<ReleasePreview> =\n",
    "    preview_emergency_release_material;\n",
    "```\n\n",
))]
#![cfg_attr(all(feature = "store", not(feature = "raw")), doc = concat!(
    "Without `raw` the emergency previews take no caller's clock (E0603):\n\n",
    "```compile_fail,E0603\n",
    "use cretula::guard::gate::preview_tighten_fixture;\n",
    "```\n\n",
    "```compile_fail,E0603\n",
    "use cretula::guard::gate::preview_emergency_release_fixture;\n",
    "```\n\n",
    "```compile_fail,E0603\n",
    "use cretula::guard::gate::preview_emergency_release_material_fixture;\n",
    "```\n\n",
))]
#![cfg_attr(all(feature = "store", feature = "raw"), doc = concat!(
    "With `raw` the emergency previews take a fixed clock:\n\n",
    "```\n",
    "use cretula::guard::gate::{\n",
    "    preview_emergency_release_fixture, preview_emergency_release_material_fixture, preview_tighten_fixture,\n",
    "};\n",
    "let _ = (preview_tighten_fixture, preview_emergency_release_fixture, preview_emergency_release_material_fixture);\n",
    "```\n\n",
))]
#![cfg_attr(all(feature = "store", not(feature = "raw")), doc = concat!(
    "Without `raw` the in-lock size fault of a write is out of reach (E0451):\n\n",
    "```compile_fail,E0451\n",
    "let _ = cretula::guard::gate::Options { size_in_lock: None, ..cretula::guard::gate::Options::new(0) };\n",
    "```\n\n",
))]
