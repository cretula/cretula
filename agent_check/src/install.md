With `install` the device installer is there: the app opens its directory
once with what it trusts, and an update takes the pack and trust bytes only.

```
use cretula::frozen::install::DeviceDir;
use cretula::frozen::verified::TrustedInputs;
use cretula::frozen_state::{DeviceConfig, Service, StateFault};

fn open(root: &std::path::Path, cfg: DeviceConfig, inputs: TrustedInputs) -> Result<DeviceDir, StateFault> {
    DeviceDir::open(root, cfg, inputs)
}
fn update(dir: &mut DeviceDir, pack: Vec<u8>, trust: Vec<u8>) -> Result<Service, StateFault> {
    dir.install_bytes(pack, trust)
}
fn notice(dir: &mut DeviceDir, trust: Vec<u8>) -> Result<Service, StateFault> {
    dir.apply_notice(trust)
}
let _: fn(&std::path::Path, DeviceConfig, TrustedInputs) -> Result<DeviceDir, StateFault> = open;
let _: fn(&mut DeviceDir, Vec<u8>, Vec<u8>) -> Result<Service, StateFault> = update;
let _: fn(&mut DeviceDir, Vec<u8>) -> Result<Service, StateFault> = notice;
```

The old way, with what the app trusts given at each update, is gone
(E0061):

```compile_fail,E0061
fn update(dir: &mut cretula::frozen::install::DeviceDir, inputs: &cretula::frozen::verified::TrustedInputs) {
    let _ = dir.install_bytes(Vec::new(), Vec::new(), inputs);
}
```

The device's own directory stays inside the engine (E0603):

```compile_fail,E0603
use cretula::frozen::install::FsDir;
```

Nor can a caller bring a directory of its own (E0603):

```compile_fail,E0603
use cretula::frozen_state::Durable;
```

The in-memory directory (E0603):

```compile_fail,E0603
use cretula::frozen_state::MemDir;
```

Booting a device on a caller's directory (E0624):

```compile_fail,E0624
let _ = cretula::frozen_state::Device::boot;
```

Installing through a caller's directory (E0624):

```compile_fail,E0624
let _ = cretula::frozen_state::Device::install_bytes;
```

Staging an activation (E0624):

```compile_fail,E0624
let _ = cretula::frozen_state::Device::stage;
```

Committing a plan (E0624):

```compile_fail,E0624
let _ = cretula::frozen_state::Device::commit;
```

Installing an activation (E0624):

```compile_fail,E0624
let _ = cretula::frozen_state::Device::install;
```

An activation nothing verified in full (E0624):

```compile_fail,E0624
let _ = cretula::frozen_state::Activation::open;
```

A verified pack from conclusions the caller fills in (E0603):

```compile_fail,E0603
use cretula::frozen::verified::verify;
```
