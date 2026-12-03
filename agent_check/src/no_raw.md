Without `raw` nothing reaches a backend, a transaction, the file layer, a bare writer, or a hook. Each block names one item, crate-visible only (E0603):

The append-log backend:

```compile_fail,E0603
use cretula::storage::LogBackend;
```

The formal purge preview on a caller's store and clock:

```compile_fail,E0603
use cretula::trash::preview_purge_local_fixture;
```

The Git plan bound over a caller's word for the local plan, and
its local plan hash given by the caller: not exported at all (E0432):

```compile_fail,E0432
use cretula::purge_git::preview_bound;
```

```compile_fail,E0432
use cretula::purge_git::BoundLocal;
```

```compile_fail,E0624
fn f(p: &cretula::purge_git::BoundGitPlan, g: &mut cretula::gitsrc::Git, v: &cretula::storage::OsSnapshot) {
    let _ = p.offline_manifest_fixture(g, v, cretula::Hash([0; 32]), None);
}
```

The append-log module:

```compile_fail,E0603
use cretula::storage::log::LogBackend;
```

The memory backend:

```compile_fail,E0603
use cretula::storage::mem::MemBackend;
```

The file layer:

```compile_fail,E0603
use cretula::storage::vfs::OsVfs;
```

The crash file layer:

```compile_fail,E0603
use cretula::storage::crash::CrashVfs;
```

The backend trait:

```compile_fail,E0603
use cretula::storage::Backend;
```

The transaction trait:

```compile_fail,E0603
use cretula::storage::BackendTxn;
```

The maintenance trait:

```compile_fail,E0603
use cretula::storage::Maintenance;
```

The generic snapshot open:

```compile_fail,E0603
use cretula::storage::open_snapshot;
```

The generic snapshot:

```compile_fail,E0603
use cretula::storage::StoreSnapshot;
```

A caller's store settings:

```compile_fail,E0603
use cretula::storage::BackendConfig;
```

The open hook:

```compile_fail,E0603
use cretula::storage::OpenHook;
```

A local state change:

```compile_fail,E0603
use cretula::storage::LocalChange;
```

Replay into a caller's backend:

```compile_fail,E0603
use cretula::replay::load_git;
```

The engine's store settings:

```compile_fail,E0603
use cretula::replay::engine_config;
```

The writer settings:

```compile_fail,E0603
use cretula::replay::writer_config;
```

The limits retry:

```compile_fail,E0603
use cretula::replay::retry_limits;
```

The test hooks of the local stage and landing:

```compile_fail,E0603
use cretula::guard::gate::LocalHooks;
```

The local gate's line switch:

```compile_fail,E0603
use cretula::replay::set_local_gate;
```

The limits retry hook:

```compile_fail,E0603
use cretula::replay::LimitsRetry;
```

The thread count of the replay:

```compile_fail,E0603
use cretula::replay::set_encode_threads;
```

Moving the replay state:

```compile_fail,E0603
use cretula::replay::set_state_keeping_roots;
```

Replay into a writable memory backend:

```compile_fail,E0603
use cretula::rebuild::replay_in_memory;
```

Publishing a release tag:

```compile_fail,E0603
use cretula::rebuild::publish_tag;
```

A checkpoint without the publish gate:

```compile_fail,E0603
use cretula::rebuild::record_checkpoint;
```

Importing a Git revision:

```compile_fail,E0603
use cretula::rebuild::import_git_rev;
```

Seeding from a checkpoint:

```compile_fail,E0603
use cretula::rebuild::seed_from_checkpoint;
```

Recording erased versions:

```compile_fail,E0603
use cretula::rebuild::record_erased;
```

The bare rebuild options and hooks:

```compile_fail,E0603
use cretula::rebuild::RebuildOptions;
```

A dump written straight to a directory:

```compile_fail,E0603
use cretula::dump::dump_snapshot;
```

The dump directory writer:

```compile_fail,E0603
use cretula::dump::write_dir;
```

The dump of a writable store:

```compile_fail,E0603
use cretula::dump::dump_store;
```

A transaction bound to a trust root:

```compile_fail,E0603
use cretula::j1_anchor::BoundTxn;
```

Beginning a bound transaction:

```compile_fail,E0603
use cretula::j1_anchor::begin;
```

Staging gate edits:

```compile_fail,E0603
use cretula::j1_step::stage;
```

Masking a target:

```compile_fail,E0603
use cretula::j1_step::mask_target;
```

Grade maintenance:

```compile_fail,E0603
use cretula::grade::maintain;
```

History table sync:

```compile_fail,E0603
use cretula::history::sync;
```

Staging a session header:

```compile_fail,E0603
use cretula::session::stage_header;
```

Index sealing:

```compile_fail,E0603
use cretula::index::maint::seal;
```

Writing a commit:

```compile_fail,E0603
use cretula::commit::write_commit;
```

Setting a reference:

```compile_fail,E0603
use cretula::commit::set_ref;
```

Writing tree nodes:

```compile_fail,E0603
use cretula::hashing::write_nodes;
```

Setting the head aside:

```compile_fail,E0603
use cretula::refs::set_aside;
```

The CI store settings:

```compile_fail,E0603
use cretula::j1_ci::backend_config;
```

A comparison against a caller's source:

```compile_fail,E0603
use cretula::j1_ci::compare_root_source;
```

The in-memory device directory:

```compile_fail,E0603
use cretula::frozen_state::MemDir;
```

The device directory trait:

```compile_fail,E0603
use cretula::frozen_state::Durable;
```

The device directory on disk:

```compile_fail,E0603
use cretula::frozen::install::FsDir;
```

A pack written to a caller's sink:

```compile_fail,E0603
use cretula::build::write_pack;
```

The test hook of the gate:

```compile_fail,E0603
use cretula::guard::gate::BeforeLock;
```

The same for methods (E0624):

Writing gate edits:

```compile_fail,E0624
let _ = cretula::j1_step::GateEdits::write;
```

An activation from a caller's judgment:

```compile_fail,E0624
let _ = cretula::frozen_state::Activation::open;
```

Booting a device on a caller's directory:

```compile_fail,E0624
let _ = cretula::frozen_state::Device::boot;
```

Installing an activation:

```compile_fail,E0624
let _ = cretula::frozen_state::Device::install;
```

Committing a plan:

```compile_fail,E0624
let _ = cretula::frozen_state::Device::commit;
```

Staging an activation:

```compile_fail,E0624
let _ = cretula::frozen_state::Device::stage;
```

Installing bytes on a caller's directory:

```compile_fail,E0624
let _ = cretula::frozen_state::Device::install_bytes;
```

And for hook fields (E0616):

The purge test hook:

```compile_fail,E0616
fn f(o: &cretula::trash::PurgeOptions<'_>) { let _ = o.fail_at; }
```

The gate's lock hook:

```compile_fail,E0616
fn f(o: &cretula::guard::gate::Options<'_>) { let _ = o.before_lock; }
```

The grade run's known-good signature set, taken as verified without the
arithmetic:

```compile_fail,E0616
fn f(o: &cretula::grade::Options) { let _ = &o.warm; }
```

```compile_fail,E0624
let _ = cretula::evidence::SigCache::with(Vec::new());
```

A verified pack from conclusions the caller fills in:

```compile_fail,E0603
use cretula::frozen::verified::verify;
```

```compile_fail,E0603
use cretula::frozen::verified::Admission;
```
