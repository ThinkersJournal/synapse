Changed: take configurant 0.15, rmcp 3.17, tokio 1.55, uuid 1.30, thiserror 2.0.24

synapsed now depends on configurant 0.15.0 (a pre-1.0 major step from 0.14; it enables only the `ports` feature, which this bump does not touch). The lock also moves rmcp and rmcp-macros to 3.17.0, tokio to 1.55.0, uuid to 1.30.0, thiserror to 2.0.24, redactant to 0.1.25 and toml_edit to 0.25.22. The whole workspace test run passes: 1120 passed, 0 failed.

The MCP adapter's crate description and README now say what it offers (18 tools), not the original six.
