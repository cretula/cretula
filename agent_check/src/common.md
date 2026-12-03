Every build reads a store through the engine's own read-only snapshot and
judges and previews on it:

```
use cretula::guard::gate::{judge, preview};
use cretula::query::exec::{query, run};
use cretula::rebuild::{at_git, chain_steps, replay_view};
use cretula::replay::{StepRule, limits_status};
use cretula::storage::{BackendRead, OsSnapshot, ReadStore, StorePath, open_os};
use cretula::trash::{preview_purge, preview_undelete};
use cretula::guard::gate::{LocalInput, LocalPreview, StagedPreviewError, preview_local, preview_staged_local};

let _: fn(&OsSnapshot, &LocalInput, &[cretula::evidence::SignedClaim]) -> cretula::Result<LocalPreview> = preview_local;
let _: fn(&OsSnapshot, &LocalInput, cretula::Hash, &[cretula::evidence::SignedClaim])
    -> Result<LocalPreview, StagedPreviewError> = preview_staged_local;
// The formal purge preview reads the engine's own snapshot at the
// engine's clock; its result carries the whole base.
let _: fn(&OsSnapshot, &cretula::trash::PurgeRequest) -> cretula::Result<cretula::trash::PurgeLocalPreview> =
    cretula::trash::preview_purge_local;
fn read(at: &StorePath<'_>) {
    let Ok(snap) = open_os(at) else { return };
    let _ = snap.head();
    let _ = snap.space();
    let _ = snap.identity();
    let _ = limits_status(&snap);
    let _: fn(&dyn cretula::storage::ReadStore, &cretula::trash::UndeleteRequest) -> _ = preview_undelete;
    let _ = cretula::j1_anchor::read_at_head(&snap);
    let _ = snap.snapshot().map(|view| view.head());
}
let _ = cretula::replay::Options::e8(1);
let _ = StepRule::e8();
let _: fn(&StorePath<'_>) = read;
```

The old undelete write contract is gone from every build (E0432):

```compile_fail,E0432
use cretula::trash::AllowRemedy;
```

```compile_fail,E0432
use cretula::trash::RemedyGuard;
```

```compile_fail,E0432
use cretula::trash::CommitIntent;
```

```compile_fail,E0432
use cretula::trash::ImpactReport;
```