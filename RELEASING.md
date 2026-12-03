# Releasing

Releases are published to crates.io by the `release` workflow; nobody publishes from a laptop.

1. Update `version` in `Cargo.toml` and add the new section at the top of `CHANGELOG.md`.
2. Commit to `main` and wait for the `ci` workflow to pass.
3. Tag the commit and push the tag:

   ```
   git tag v0.1.1
   git push origin v0.1.1
   ```

4. The `release` workflow checks that the tag matches `Cargo.toml` and is on `main`, then waits in the `release` environment. The maintainer approves it under Actions, and it publishes with a short-lived Trusted Publishing token.

A published version cannot be changed or deleted. If a release is wrong, publish a fixed version and yank the bad one (`cargo yank --version X.Y.Z cretula`).
