The `deny.toml` ignore for `chrono` is renewed once, to 2027-01-16

RUSTSEC-2026-0543: `persistant-sqlx` is what still holds `chrono` (ROADMAP row 58, due 2027-01-08). The
`pin-utils` ignore (RUSTSEC-2026-0441) is removed, because nothing depends on it any more.
