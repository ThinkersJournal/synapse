<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Board 730 Q1: the public part as a separate process (A) or merged into the daemon (B)

Status: **one-page comparison, no code, no listener.** synapse lane for pm-platform, 2026-12-23, at `origin/main`
5010d830. CireSnave chose **A** ("730: 1A"). Companion to `docs/REMOTE-AUTH-STATUS.md`.

**A** = a separate process that listens on the network, does TLS, rate limits and size limits, and passes accepted
bytes to the daemon over loopback through ONE narrow interface. The daemon stays loopback-only. **B** = the daemon
itself listens on the network.

## What the architecture answer changes in the earlier status doc

The status doc flagged a premise conflict: the federation design assumes **no single hosted authority**, while the
first message described **one server for many users**. The answer resolves it toward federation: each user runs
their own secured server, servers form a mesh, and `synapse.thinkersjournal.com` is one of several **introducers**
(a meeting point for first contact and pinned keys) that holds no one else's keys. That is the `FEDERATION_TRUST`
model, so its sections 3 to 5 stand as written. **One risk the model adds:** an introducer is a directory, so it
can lie about whose key is whose. The built first-contact slice already requires the receiver to type the other
account's key id back (`docs/FEDERATION_TRUST.md` section 8, `synapse trust pin`), which is the check that makes a
lying introducer a nuisance, not a breach. Keep it: an introducer must never pin on anyone's behalf.

## Comparison

| | A: separate loopback-fed process | B: merged into the daemon |
|---|---|---|
| Attack surface (before authentication) | The public process parses internet bytes; the daemon sees only what the process forwards over loopback, bounded and already framed. Two parsers, but the exposed one holds no keys, no mailbox, no session table. | The daemon's own HTTP stack (axum, `crates/synapsed/Cargo.toml:23`) is on the network, including `/v1/claim` and every route behind it. The loopback refusal (`lib.rs:759`, `:1047`) and its tests go. |
| Failure mode | A crash or a bug in the public process takes the endpoint down, not the mailbox. A compromise yields a process with TLS keys and no role keys. | The same bug is in the process that holds the account key, role keys and the mailbox. |
| Outage behaviour | Local lanes keep working while the public side is down or restarting; mail already accepted is in the mailbox. | One restart or crash stops local lanes and the endpoint together. |
| What must be built | The process; one narrow daemon route that takes a bounded signed envelope and verifies it (the federation work, which is needed in B too); TLS; limits; audit. | TLS and a listener in the daemon; removing the loopback checks; the same verification. Fewer processes, a larger review. |
| Review (Q5) | The review has a small, separable target: the public process and the one route. | The review covers the whole daemon as an internet service. |

The **clean interface** is the safeguard that keeps A mergeable later: the daemon route takes a signed envelope and
answers accept or refuse; the daemon, not the public process, verifies the sender proof against pinned account
keys and applies the receiver's access rule (`FEDERATION_TRUST` section 3). The public process is then a relay and
never a verifier, which is also why it needs no role keys (stop condition: no hosted key custody).

## pm's claim, confirmed with two corrections

Claim: loopback adds nothing against a local attacker; key custody does; but loopback keeps unauthenticated network
bytes away from the parsers, so build A and merge later if the review agrees.

- **Confirmed:** the conclusion, and the reason. Any local process, of any user, can already connect to
  `127.0.0.1` and reach the daemon's pre-authentication routes, so loopback is no defence against a local
  attacker. What it removes is every host on the internet from that surface. It also keeps a browser's DNS-rebinding
  tricks out through the `Host` guard (`lib.rs:1256-1258`).
- **Correction 1: keys are not encrypted at rest.** Role and account keys are plaintext PKCS#8 PEM files
  (`src/keystore.rs:385`, `:448`; no encryption, passphrase or OS key store found by `grep` in that file). What
  protects them is that the directory must be owner-only: the daemon refuses to open keys that other accounts can read
  (`check_owner_only`, `src/keystore.rs:1108`: file mode on Unix, ACL on Windows). That is "bound to the OS
  account", not encryption. A stolen disk image, a backup or malware running as the user reads them. Encrypting keys
  at rest is not built and is a separate decision.
- **Correction 2: "per-role keys" is true, but the account key sits in the same home as the daemon.** A process
  that can read the daemon's home can mint any role (`Keystore::open` loads the account key). For a public server that
  is a reason for the A split, and for running the public process under its own OS account with no read access to the
  home.

## Not read

`src/transport/manager.rs` and the HTTP and QUIC transports beyond their declarations; axum's and hyper's parser
limits; the claim handler's behaviour under a flood beyond its failure limiter (`lib.rs:1644` onward); whether the
daemon's session table has a size cap. Effort is stated as "what must be built", not as time.
