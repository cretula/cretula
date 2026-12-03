
In no build, `raw` included:

The read-only snapshot has no writer (E0599):

```compile_fail,E0599
fn f(s: &mut cretula::storage::OsSnapshot) {
    let _ = s.begin(cretula::storage::WriteClass::Normal, cretula::storage::SpaceBudget::new(1));
}
```

Nor a maintenance session (E0599):

```compile_fail,E0599
fn f(s: &mut cretula::storage::OsSnapshot) {
    let _ = s.maintain();
}
```

Nor a way to the handle inside (E0616):

```compile_fail,E0616
fn f(s: cretula::storage::OsSnapshot) {
    let _ = s.0;
}
```

The replayed view hands out no writable backend (E0616):

```compile_fail,E0616
fn f(r: cretula::rebuild::Replayed) {
    let _ = r.be;
}
```

The node writer of made nodes stays inside the crate (E0603):

```compile_fail,E0603
use cretula::hashing::write_made_nodes;
```

The formal body writer is no public path (E0432):

```compile_fail,E0432
use cretula::build::write_formal_body;
```

The ticket mint stays inside the crate (E0603):

```compile_fail,E0603
use cretula::replay::issue_ticket;
```

The CI candidate options are not settable (E0609):

```compile_fail,E0609
let mut o = cretula::replay::Options::new(1);
o.ci = true;
```
