Fixed: curve25519-dalek 5.0.0 to 5.1.0 (RUSTSEC-2026-0620), lock only

`Cargo.lock` moves `curve25519-dalek` from 5.0.0 to 5.1.0 (`cargo update -p curve25519-dalek --precise 5.1.0`); no manifest
changes. `cargo deny check advisories` is ok and `cargo audit` reports no vulnerability and no RUSTSEC-2026-0620; its three
allowed warnings are chrono (0543), pin-utils (0441) and a yanked sha2. `cargo check --workspace --all-targets --locked` is clean.

— lane: synapse
