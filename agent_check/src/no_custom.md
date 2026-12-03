
Only a build with both `admin` and `raw` names a caller's step policy, which
could release a source store's control rows (`_guard` `limits` among them)
without the policy gate's judgement (E0599):

```compile_fail,E0599
let _ = cretula::replay::StepRule::custom;
```
