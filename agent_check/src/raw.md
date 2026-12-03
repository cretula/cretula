With `raw` the low-level paths are there, for tests, fixtures, and tools:

```
use cretula::Hash;
use cretula::build::write_pack;
use cretula::dump::{dump_snapshot, write_dir};
use cretula::frozen::install::FsDir;
use cretula::frozen_state::{Durable, MemDir};
use cretula::j1_anchor::{BoundTxn, begin};
use cretula::rebuild::{import_git_rev, publish_tag, record_checkpoint, replay_in_memory};
use cretula::replay::{engine_config, load_git, retry_limits};
use cretula::storage::mem::MemBackend;
use cretula::storage::vfs::{MemVfs, OsVfs};
use cretula::storage::{Backend, BackendConfig, BackendTxn, LogBackend, SpaceBudget, StoreSnapshot, WriteClass, open_snapshot};

let mut b = MemBackend::new(engine_config([1; 16], Hash::ZERO)).expect("memory store");
let txn = b.begin(WriteClass::Normal, SpaceBudget::new(1 << 20)).expect("a transaction");
drop(txn);
let _ = cretula::frozen_state::Activation::open;
fn boot(dir: &MemDir, cfg: cretula::frozen_state::DeviceConfig) -> cretula::frozen_state::Device {
    cretula::frozen_state::Device::boot(dir, cfg)
}
let _: fn(&MemDir, cretula::frozen_state::DeviceConfig) -> cretula::frozen_state::Device = boot;
```

The test-side entries: a grade run's known-good signature set, and a
verified pack from a filled admission:

```
use std::sync::Arc;
use cretula::evidence::SigCache;
use cretula::frozen::verified::{Admission, Verified, verify};

let warm = Arc::new(SigCache::with(Vec::new()));
let opts = cretula::grade::Options { threads: 1, warm: Some(warm) };
assert!(opts.warm.is_some());
let _: fn(Admission) -> cretula::Result<Verified> = verify;
```
