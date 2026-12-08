Changed: configurant 0.8.15 -> 0.11.0

The `synapsed` settings loader now builds against configurant 0.11 (pm-ants NOTICEs 12-07: 0.10.0 is Breaking for MySQL/MariaDB batch locks and 0.11.0 refuses an empty secret file; synapse uses neither). No source change was needed: `cargo check -p synapsed --all-targets` and `cargo test -p synapsed` pass at this branch. `Cargo.lock` moves configurant only (scoped `cargo update -p configurant`).

Security: `Cargo.lock` also moves `serde_json` 1.0.154 -> 1.0.157 (RUSTSEC-2026-0649 and RUSTSEC-2026-0650, patched in >=1.0.157), by a scoped `cargo update -p serde_json`.

`.cargo/audit.toml` drops the RUSTSEC-2026-0459 ignore (due 2026-12-09): `Cargo.lock` has `libsqlite3-sys` 0.40.0, past the 0.39.0 fix.
