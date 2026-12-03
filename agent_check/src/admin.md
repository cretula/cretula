With `admin` the narrow write entries are there: each opens its own writer
on a store path under the engine's own settings and checks again under the
writer's lock.

```
use cretula::build::build_from_git;
use cretula::guard::gate::{
    LocalInput, LocalIntent, LocalLanded, LocalRefusal, LocalSource, OsOptions, StageReceipt, apply_capacity_os, apply_os, stage_os,
};
use cretula::j1_ci::refresh;
use cretula::rebuild::{OsRebuild, apply_os as rebuild_apply_os, preview_losses_os, preview_os};
use cretula::session::open_session_os;
use cretula::storage::StorePath;
use cretula::trash::{UndeleteRequest, purge_apply_os, purge_resume_os, undelete_apply_os};
use cretula::guard::gate::{Intent, Landed, Refusal};
use cretula::evidence::SignedClaim;

fn undelete(at: &StorePath<'_>, req: &UndeleteRequest, intent: &Intent<'_>, claims: &[SignedClaim]) -> Result<Landed, Refusal> {
    undelete_apply_os(at, req, intent, claims)
}
let _ = undelete;
// The formal local entries take a path, the fixed request, and the
// preview's intent: no writer, view, extras, clock, or transaction.
let _: fn(&StorePath<'_>, &LocalInput, &LocalIntent<'_>) -> Result<StageReceipt, LocalRefusal> = stage_os;
let _: fn(&StorePath<'_>, LocalSource, &LocalInput, &LocalIntent<'_>, &[SignedClaim], &OsOptions<'_>)
    -> Result<LocalLanded, LocalRefusal> = apply_os;
let _: fn(&StorePath<'_>, &LocalInput, &LocalIntent<'_>, &[SignedClaim], &OsOptions<'_>)
    -> Result<LocalLanded, LocalRefusal> = apply_capacity_os;
// The formal purge takes a path, the fixed request, the preview's
// whole base, plan, and report ([`PurgeIntent`]), the owner's claim, and
// the confirmations: no judge, clock, writer, or hook. Its resume takes a
// path and, optionally, the rename evidence an earlier call returned.
use cretula::trash::{PurgeIntent, PurgeProgress, PurgeStop};
let _: fn(
    &StorePath<'_>,
    &cretula::trash::PurgeRequest,
    &PurgeIntent<'_>,
    &SignedClaim,
    &[SignedClaim],
) -> Result<PurgeProgress, PurgeStop> = purge_apply_os;
let _: fn(&StorePath<'_>, Option<&cretula::storage::RenamedRewrite>) -> Result<PurgeProgress, PurgeStop> =
    purge_resume_os;
// Purge receipts: the same entries with what the call itself wrote.
use cretula::trash::{PurgeReceipt, purge_apply_os_receipt, purge_resume_os_receipt};
let _: fn(&StorePath<'_>, &cretula::trash::PurgeRequest, &PurgeIntent<'_>, &SignedClaim, &[SignedClaim]) -> PurgeReceipt =
    purge_apply_os_receipt;
let _: fn(&StorePath<'_>, Option<&cretula::storage::RenamedRewrite>) -> PurgeReceipt = purge_resume_os_receipt;
// The formal Git purge takes the preview's local intent with its
// binding and the repository; its resume takes the binding: no local plan
// hash, hook, writer, or clock from the caller.
use cretula::trash::{GitPurgeIntent, GitPurgeStop, purge_apply_git_os, purge_resume_git_os};
let _: fn(
    &StorePath<'_>,
    &cretula::trash::PurgeRequest,
    &GitPurgeIntent<'_>,
    &SignedClaim,
    &[SignedClaim],
    &mut cretula::gitsrc::Git,
) -> PurgeReceipt<GitPurgeStop> = purge_apply_git_os;
let _: fn(
    &StorePath<'_>,
    Option<&cretula::storage::RenamedRewrite>,
    &cretula::purge_git::GitBinding,
    &mut cretula::gitsrc::Git,
) -> PurgeReceipt<GitPurgeStop> = purge_resume_git_os;
let _ = OsRebuild { now_ms: 1, ..OsRebuild::default() };
// Rebuild loss preview: the three loss counts of a rebuild, read on a copy.
let _ = preview_losses_os;
// The narrow compact takes a path, the plan hash, the authorization
// bytes, and where the deployment keeps the anchor file: no clock, anchor
// view, role, or verdict.
use cretula::compact::{Applied, CompactAuthorize, CompactPreview, Fault};
let _: fn(&StorePath<'_>) -> Result<CompactPreview, Fault> = cretula::compact::preview_os;
let _: fn(&StorePath<'_>, &cretula::Hash, &cretula::evidence::PublicKey, i64, Option<&std::path::Path>)
    -> Result<CompactAuthorize, Fault> = cretula::compact::authorize_os;
let _: fn(&StorePath<'_>, &cretula::Hash, Option<&[u8]>, Option<&std::path::Path>) -> Applied =
    cretula::compact::apply_os;
// Formal rebuild entry points (currently gated off).
use cretula::rebuild::{formal_apply_os, formal_authorize_os, formal_preview_os};
let _ = (formal_apply_os, formal_authorize_os, formal_preview_os);
// The local emergency stop takes a path, the request, its target,
// and the action signature: no base, budget, class, write set, or role.
// Its release takes a path, the material, the preview's intent, and the
// confirmations.
use cretula::evidence::Sig;
use cretula::guard::emergency::{Tighten, TightenRequest};
use cretula::guard::gate::{
    ReleaseMaterial, TightenOutcome, TightenRefusal, emergency_release_apply_os, tighten_apply_os,
};
let _: fn(&StorePath<'_>, &TightenRequest, &Tighten, &Sig) -> Result<TightenOutcome, TightenRefusal> = tighten_apply_os;
let _: fn(&StorePath<'_>, &ReleaseMaterial, &LocalIntent<'_>, &[SignedClaim], &OsOptions<'_>)
    -> Result<LocalLanded, LocalRefusal> = emergency_release_apply_os;
```

The engine's own writers and the fixture landing stay inside the crate (E0603):

```compile_fail,E0603
use cretula::storage::open_controlled_writer;
```

```compile_fail,E0603
use cretula::storage::open_resume_writer;
```

```compile_fail,E0603
use cretula::guard::gate::apply_undelete_fixture;
```