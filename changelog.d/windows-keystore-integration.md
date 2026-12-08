Changed: the Windows keystore CI job also runs tests/keystore.rs

The job ran `--lib` only, so the `cfg(windows)` tests in `tests/keystore.rs` (the ACL checks on key files) never ran on Windows in CI. It now runs that test binary too and requires each of the four to report `ok`.
