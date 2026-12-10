Fixed: require lettre 0.11.26 (RUSTSEC-2026-0665 to 0669)

The `lettre` minimum rises from `0.11` to `0.11.26`, so a consumer of the email transport gets the fixes for
RUSTSEC-2026-0665 through RUSTSEC-2026-0669 and not only our lock file. `email-encoding` moves to 0.4.4 with it.
`cargo deny check` passes, the all-features build compiles and the email unit tests pass.
