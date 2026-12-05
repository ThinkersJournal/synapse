Changed: IMAP polling uses our own client; `async-imap` is gone (ROADMAP row 59)

The `imap` feature (off by default) now speaks LOGIN, SELECT, FETCH / UID FETCH and LOGOUT through a small
client inside `synapse`, so `async-imap` and `pin-utils` (RUSTSEC-2026-0441) leave `Cargo.lock`. The feature
adds no dependency, and a dependent that turned it on no longer needs the advisory ignore.

The server is not trusted: a line is limited to 64 KiB and one response, literals included, to 64 MiB;
a longer line fails the poll with a `TransportError`, and a
message over the response limit is read, thrown away and skipped (more than 1 GiB of it fails the poll). A fetch that
fails after some messages were read hands those over. A user name or password holding CR, LF or NUL is refused
before it is sent. As before, the connection is plain TCP.

**What a user must do.** Nothing. A mailbox message larger than 64 MiB is skipped with a warning.

`chrono` stays in the workspace lock through `sqlx` only.

**The `deny.toml` ignore for `chrono` is renewed once, to 2027-01-16.** RUSTSEC-2026-0543: `persistant-sqlx` is what still holds `chrono` (ROADMAP row 58, due 2027-01-08). The
`pin-utils` ignore (RUSTSEC-2026-0441) is removed, because nothing depends on it any more.

**Fixed: keystore file replacement retries while Windows holds the target open.** On Windows, replacing a certificate or grants file could fail with `PermissionDenied` while another
loader had the old file open. The rename is now retried, on that error and on Windows only, for a little
over half a second. A deterministic test holds the target open and checks that the replacement waits.
