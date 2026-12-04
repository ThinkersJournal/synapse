Breaking: instants are `synapse::time::Timestamp` (jiff), not `chrono::DateTime<Utc>` (ROADMAP row 57)

No crate in this workspace depends on `chrono` any more, and `synapsed-client`'s dependency tree no longer
contains it (RUSTSEC-2026-0543). `auto-discovery` is raised to 0.3.6, which uses `jiff`.

**What a user must do.** Every public `chrono::DateTime<Utc>` is now `synapse::time::Timestamp`, and every
public `chrono::Duration` is `synapse::time::SignedDuration` (jiff's). `Utc::now()` becomes `Timestamp::now()`;
`timestamp()`, `timestamp_millis()` and `timestamp_micros()` become `secs()`, `millis()` and `micros()`;
`to_rfc3339()` is unchanged. A `Timestamp` covers years -9999 to 9999, ending at `9999-12-30T22:00:00Z`;
later instants of year 9999 are read as that latest one, and adding or subtracting a duration saturates at
either end. `RateLimits.cooldown_period` keeps chrono's `[seconds, nanoseconds]` form. Role and redelivery settings longer
than 1000 years are cut to 1000 years.

**Text is unchanged.** Serialized, displayed and signed instants print as `chrono` printed them (a fraction of
0, 3, 6 or 9 digits, never trimmed further, which jiff's own printer would do). `src/time.rs` pins those
strings; they were checked against `chrono` 0.4.45 before it was removed.

`chrono` stays in the workspace lock through `async-imap` (the off-by-default `imap` feature) and `sqlx`.
