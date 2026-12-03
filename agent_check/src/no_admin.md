Without `admin` there is no write entry at all, narrow or bare (E0432):

The gate's narrow landing:

```compile_fail,E0432
use cretula::guard::gate::apply_os;
```

The rebuild loss preview:

```compile_fail,E0432
use cretula::rebuild::preview_losses_os;
```

The narrow capacity landing:

```compile_fail,E0432
use cretula::guard::gate::apply_capacity_os;
```

The narrow local stage:

```compile_fail,E0432
use cretula::guard::gate::stage_os;
```

The local stage and landing on a caller's backend:

```compile_fail,E0432
use cretula::guard::gate::stage_local_fixture;
```

```compile_fail,E0432
use cretula::guard::gate::apply_local_fixture;
```

The narrow undelete:

```compile_fail,E0432
use cretula::trash::undelete_apply_os;
```

The local emergency stop and its release, narrow and on a caller's
backend:

```compile_fail,E0432
use cretula::guard::gate::tighten_apply_os;
```

```compile_fail,E0432
use cretula::guard::gate::emergency_release_apply_os;
```

```compile_fail,E0432
use cretula::guard::gate::tighten_apply_fixture;
```

```compile_fail,E0432
use cretula::guard::gate::emergency_release_apply_fixture;
```

The narrow purge:

```compile_fail,E0432
use cretula::trash::purge_apply_os;
```

The narrow purge resume:

```compile_fail,E0432
use cretula::trash::purge_resume_os;
```

The purge resume on a caller's file layer:

```compile_fail,E0432
use cretula::trash::purge_resume_on;
```

The formal purge on a caller's file layer and clock:

```compile_fail,E0432
use cretula::trash::purge_apply_on;
```

The locked store of maintenance (`.open` then `.lock`, rewrite and swap):

```compile_fail,E0432
use cretula::storage::log::lock_os;
```

The narrow compact, its preview and its authorization included:

```compile_fail,E0432
use cretula::compact::apply_os;
```

```compile_fail,E0432
use cretula::compact::authorize_os;
```

```compile_fail,E0432
use cretula::compact::preview_os;
```

The formal rebuild entries:

```compile_fail,E0432
use cretula::rebuild::formal_apply_os;
```

```compile_fail,E0432
use cretula::rebuild::formal_authorize_os;
```

```compile_fail,E0432
use cretula::rebuild::formal_preview_os;
```

The narrow session open:

```compile_fail,E0432
use cretula::session::open_session_os;
```

The narrow rebuild preview (it runs the publishing rebuild on a copy):

```compile_fail,E0432
use cretula::rebuild::preview_os;
```

The narrow rebuild apply:

```compile_fail,E0432
use cretula::rebuild::apply_os;
```

CI refresh (a new store on disk):

```compile_fail,E0432
use cretula::j1_ci::refresh;
```

The publish replay:

```compile_fail,E0432
use cretula::j1_ci::publish;
```

The formal builder:

```compile_fail,E0432
use cretula::build::build_from_git;
```

The bare gate write entry:

```compile_fail,E0432
use cretula::guard::gate::apply;
```

The bare capacity entry:

```compile_fail,E0432
use cretula::guard::gate::apply_capacity;
```

The bare undelete:

```compile_fail,E0432
use cretula::trash::undelete_apply;
```

The bare purge:

```compile_fail,E0432
use cretula::trash::purge_apply;
```

The bare purge resume:

```compile_fail,E0432
use cretula::trash::purge_resume;
```

The index-aware publish point:

```compile_fail,E0432
use cretula::index::maint::finish;
```

Opening a session in a caller's transaction:

```compile_fail,E0432
use cretula::session::open_session;
```

Publishing a rebuilt store:

```compile_fail,E0432
use cretula::rebuild::rebuild_apply;
```

`rebuild --from-git`:

```compile_fail,E0432
use cretula::rebuild::rebuild_from_git;
```

The same with progress:

```compile_fail,E0432
use cretula::rebuild::rebuild_tracked;
```
