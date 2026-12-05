IMAP polling uses our own client; `async-imap` is gone (ROADMAP row 59)

The `imap` feature (off by default) now speaks LOGIN, SELECT, FETCH / UID FETCH and LOGOUT through a small
client inside `synapse`, so `async-imap` and `pin-utils` (RUSTSEC-2026-0441) leave `Cargo.lock`. The feature
adds no dependency, and a dependent that turned it on no longer needs the advisory ignore.

The server is not trusted: a line is limited to 64 KiB and one response, literals included, to 64 MiB;
past either the poll fails with a `TransportError`. A user name or password holding CR, LF or NUL is refused
before it is sent. As before, the connection is plain TCP.

**What a user must do.** Nothing, unless one mailbox message is larger than 64 MiB.

`chrono` stays in the workspace lock through `sqlx` only.
