With `admin` and `raw` the bare write entries and a caller's step policy
are there too (fixtures):

```
use cretula::build::{attach_seals, build_formal_body};
use cretula::j1_ci::publish;
use cretula::guard::gate::{LocalHooks, apply, apply_capacity, apply_local_fixture, stage_local_fixture};
let _ = LocalHooks { now_ms: Some(1), ..LocalHooks::default() };
use cretula::index::maint::finish;
use cretula::rebuild::{rebuild_apply, rebuild_from_git, rebuild_tracked};
use cretula::session::open_session;
use cretula::trash::{purge_apply, purge_apply_on, purge_resume, purge_resume_on, undelete_apply};
let _ = cretula::replay::StepRule::custom;
use cretula::compact::{Outside, apply_on, authorize_on, preview_on};
use cretula::storage::log::lock_os;
use cretula::rebuild::progress_of;
use cretula::guard::gate::{emergency_release_apply_fixture, tighten_apply_fixture};
let _ = LocalHooks { in_lock: None, ..LocalHooks::default() };
```
