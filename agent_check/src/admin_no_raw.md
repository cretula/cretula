With `admin` and without `raw`, the bare write entries stay inside the crate; only the narrow ones are public (E0603):

The bare gate write entry:

```compile_fail,E0603
use cretula::guard::gate::apply;
```

The bare capacity entry:

```compile_fail,E0603
use cretula::guard::gate::apply_capacity;
```

The local stage and landing on a caller's backend, and their test hooks:

```compile_fail,E0603
use cretula::guard::gate::stage_local_fixture;
```

```compile_fail,E0603
use cretula::guard::gate::apply_local_fixture;
```

```compile_fail,E0603
use cretula::guard::gate::LocalHooks;
```

The bare undelete:

```compile_fail,E0603
use cretula::trash::undelete_apply;
```

The emergency stop and its release on a caller's backend:

```compile_fail,E0603
use cretula::guard::gate::tighten_apply_fixture;
```

```compile_fail,E0603
use cretula::guard::gate::emergency_release_apply_fixture;
```

The bare purge:

```compile_fail,E0603
use cretula::trash::purge_apply;
```

The bare purge resume:

```compile_fail,E0603
use cretula::trash::purge_resume;
```

The formal purge on a caller's file layer and clock:

```compile_fail,E0603
use cretula::trash::purge_apply_on;
```

The index-aware publish point:

```compile_fail,E0603
use cretula::index::maint::finish;
```

Opening a session in a caller's transaction:

```compile_fail,E0603
use cretula::session::open_session;
```

Publishing a rebuilt store on a caller's file layer:

```compile_fail,E0603
use cretula::rebuild::rebuild_apply;
```

`rebuild --from-git` on a caller's file layer:

```compile_fail,E0603
use cretula::rebuild::rebuild_from_git;
```

The same with progress:

```compile_fail,E0603
use cretula::rebuild::rebuild_tracked;
```

A compact on a caller's file layer, with a caller's anchor file and
clock:

```compile_fail,E0603
use cretula::compact::apply_on;
```

```compile_fail,E0603
use cretula::compact::Outside;
```

The locked store of maintenance:

```compile_fail,E0603
use cretula::storage::log::lock_os;
```

A formal body from a caller's store:

```compile_fail,E0603
use cretula::build::build_formal_body;
```

Sealing outside the formal builder:

```compile_fail,E0603
use cretula::build::attach_seals;
```

The publish replay fixture, which takes the caller's previous position
and record (the formal entry is
`build_from_git`):

```compile_fail,E0603
use cretula::j1_ci::publish;
```
