Changed: take genai 0.8.0-alpha.2, which drops chrono from the lock (ROADMAP row 58)

`synapse-agent` now depends on `genai` 0.8.0-alpha.2, which carries our upstream fix (jeremychone/rust-genai#428) so `serde_with` no longer pulls `chrono`. `Cargo.lock` has no `chrono` entry; `cargo test -p synapse-agent` passes (6 + 2 tests).

— lane: synapse
