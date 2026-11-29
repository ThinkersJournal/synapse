Changed: rmcp 3.12.0 with default features off; chrono no longer comes from rmcp

The four `rmcp` dependencies (`synapse-claude-channel` and `synapse-mcp-server`, normal and dev) now take rmcp 3.12.0 with
`default-features = false` and only the features each uses. In the lock rmcp no longer lists `chrono` (it lists `jiff`
instead) and rmcp-macros no longer lists it either. `cargo tree -i chrono --workspace` still shows chrono, through
`async-imap` 0.12.0 (no upstream relief), so the RUSTSEC-2026-0543 ignore stays and `deny.toml` is untouched.

New `tests/rmcp_stays_lean.rs` reads the tracked manifests and the `rmcp` block of `Cargo.lock`, with controls; both
tests fail on the old manifests and lock and pass now. `cargo check --workspace --all-targets` is clean.

— lane: synapse
