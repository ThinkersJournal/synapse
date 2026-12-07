Changed: configurant 0.8.15 -> 0.10.1

The `synapsed` settings loader now builds against configurant 0.10 (pm-ants NOTICE 12-07: 0.10.0 is Breaking for MySQL/MariaDB batch locks, which synapse does not use). No source change was needed: `cargo check -p synapsed --all-targets` and `cargo test -p synapsed` pass at this branch. `Cargo.lock` moves configurant only (scoped `cargo update -p configurant`).
