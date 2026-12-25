Fixed: the build passes on Rust 1.101 (clippy items_after_test_module in mdns_enhanced.rs)

Rust 1.101's clippy flags the items that follow the test module in `src/transport/mdns_enhanced.rs`, and CI builds with `-D warnings`, so "Build and Test" failed on every branch. One `#[allow(clippy::items_after_test_module)]` on that module; no behaviour change. `cargo clippy --locked -p synapse --lib --tests -- -D warnings` is clean.
