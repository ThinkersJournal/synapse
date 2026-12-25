<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Remote Synapse: build plan (board 730)

Status: **plan only, no code, no listener.** synapse lane for pm-platform, 2026-12-23, at `origin/main` 5010d830
(file:line below are at that ref unless a step says otherwise). Order and answers are CireSnave's (730: 1A; 2 A,
3 C, 4 B, 5 B, 6 B, via pm). Companions: `REMOTE-AUTH-STATUS.md` (what exists), `REMOTE-STRUCTURE-COMPARISON.md`
(why a separate process), `FEDERATION_TRUST.md` (the trust model).

**Shape.** Each user runs their own secured server; servers federate into a mesh; `synapse.thinkersjournal.com` is one
introducer and holds no one else's keys. The public part is a separate process that relays to the loopback daemon.

**Where the daemon's loopback-only check stays: everywhere, for good.** `lib.rs:759` (refuse to open on a non-loopback
`addr`) and `lib.rs:1047` (refuse to serve on one) are NOT removed by any step below, and the `Host` guard (`lib.rs:1256`)
stays. The network faces only the new process (step 3). Merging the two is a later decision after step 7, and only if the
review agrees.

**Rulings of 2026-12-23 (board 735, 736):** keys are encrypted at rest by the OS-protected store inside the keystore BEFORE step 3 (735 A; branch `lane/keys-at-rest`). The public process runs as a lane pool user under its own OS account with no read access to the daemon's home, and no lane holds root (736 1B); it gets and renews its own certificate for `synapse.thinkersjournal.com` by HTTP-01 ACME, alerts on a renewal failure, and needs port 80 (736 2A). Pool user and firewall change are made by whoever has root, not by a lane: ask pm when step 4 starts. Steps 3 and 4 are built to that.

**Stops that hold in every step:** no listener on a non-loopback address before the review (step 7) has reported; no server
holds another user's account key; nothing reads the Strata secret file.

## Steps

### 1. Revocation in the daemon: BUILT, waiting for its PR window
- **Done on** `lane/daemon-revocation` head `2d7dd4a8` (PR at the 12-24 00:05Z window): `src/keystore.rs`
  (`revoke_role`, `revoke_serial`, `load_revocations`), `crates/synapsed/src/lib.rs` (claim path), `crates/synapsectl/src/main.rs`
  (`synapse id revoke`), tests in `crates/synapsed/tests/revocation.rs` and `crates/synapsectl/tests/mail.rs`; whole workspace
  1124 passed, 0 failed at that head.
- **Controls present:** revoked refused / unrevoked accepted; forged and stray files revoke nothing; unreadable list refuses.
- **Remaining, small:** ROADMAP row 67, an already-open session survives until idle (serial on `Session` plus a per-call list check).
  Effort: about one day. Do it before step 3 opens anything to the network.
- **Needs from CireSnave:** nothing.

### 2. Alert transport (first transport: a chat webhook)
- **Files:** a new `AlertTransport` implementation next to the trait (`crates/synapse-security/src/lib.rs:137-141`; the trait
  exists, no implementation ships); the daemon's wiring where it queues alert mail today; `docs/ROLE_LIVENESS_ALERT_DESIGN.md`.
  An outbound HTTPS POST needs an HTTP client crate: **check the workspace first and add no non-Rust dependency**
  (standing ruling); name the crate in the PR.
- **Secret:** the webhook URL is a secret. It is read at start from a file the daemon already treats as secret
  (owner-only, `check_owner_only` `src/keystore.rs:1108`) and never logged or put in an alert. **Vault entry I want:**
  `synapse-alert-webhook-url` (one line: the URL). pm delivers it to CireSnave's chosen file path only when this slice runs.
- **Tests with controls:** an alert reaches a local stub server standing in for the webhook (control: no alert, nothing sent);
  a failing stub leaves the alert queued as mail and retries (the trait's contract: failed send becomes an event); the URL is
  absent from every log line and error string (control: grep for a planted URL finds it only in the file); a flood is
  rate limited so an attacker cannot make the webhook a megaphone.
- **Effort:** 2 to 3 days. **Needs:** the webhook URL, at slice time, through pm.

### 3. The public process, with an off-switch
- **What:** a new crate and binary (working name `synapse-edge`): accepts network connections, enforces size, rate and
  concurrency limits before parsing anything, and forwards **bounded signed envelopes** to ONE new daemon route over loopback.
  It holds TLS keys and nothing else: **no role keys, no account key, no mailbox**. Run under its own OS account with no
  read access to the daemon's home (`REMOTE-STRUCTURE-COMPARISON.md`, correction 2).
- **Daemon side:** one route that accepts an envelope, verifies the sender's account against pinned keys, applies the
  receiver's access rule and mails it (this is also the receive half of step 6). **Off-switch:** a config flag that defaults
  OFF and, when off, makes the route answer 404 and the edge refuse to start; plus `synapse edge stop` for a running one.
- **Files:** new crate; `crates/synapsed/src/lib.rs` (route, flag; **no change to `:759` or `:1047`**); `docs/`.
- **Tests with controls:** flag off, the route does not exist (control: flag on, it does); an oversize body, a flood, a
  malformed envelope and a slow client are each refused by the edge and never reach the daemon (the daemon's request counter
  is the evidence); an envelope signed by an unpinned key is refused (control: a pinned one is accepted); the edge process
  cannot open the daemon's home (a test running it under a path it cannot read).
- **Effort:** 1 to 2 weeks. **Needs from CireSnave:** a second OS account on the box that runs it.

### 4. TLS on our side (no Cloudflare)
- **What:** the edge terminates TLS itself (rustls; ring stays, aws-lc-rs stays out). Certificate for
  `synapse.thinkersjournal.com` from a CA by a method that needs **no Cloudflare token**: HTTP-01 challenge served by the edge
  on port 80, or a certificate CireSnave places by hand. Renewal is its own failure mode and gets an alert (step 2).
- **Files:** edge crate; `docs/`. Whether `rustls` plus an ACME client are acceptable is a dependency check at the slice, not assumed.
- **Tests with controls:** a client that trusts only the test CA connects (control: one that does not, refuses); an expired
  certificate raises the alert; TLS below 1.2 refused; the private key file is owner-only (control: loosened permissions refuse to start).
- **Effort:** 1 week. **Needs from CireSnave:** the choice HTTP-01 against a hand-placed certificate, and port 80 on the VPS.

### 5. A remote-capable client, still on loopback
- **What:** `synapse` CLI and the channel adapter can address a server by URL and verify its TLS and its pinned key, but in
  this step the only URL they accept is loopback (the same TLS stack, the edge running on `127.0.0.1`). It proves the client
  path with no exposure.
- **Files:** `crates/synapsectl/src/main.rs`, the client library, `crates/synapse-claude-channel`.
- **Tests with controls:** the full claim, send, fetch and ack run over TLS to a loopback edge (control: plain HTTP to the
  edge is refused); a wrong pinned key refuses; a revoked certificate is refused (step 1).
- **Effort:** 1 week. **Needs:** nothing.

### 6. Cross-account delivery, and the gateway (6B)
- **Delivery:** an account's daemon accepts mail from another account's pinned key: `lib.rs:1934-1938` today treats such a
  recipient as absent; claims from another account are refused (`lib.rs:1708`). Changes: senders proved by the envelope, the
  receiver's rule applied (`FEDERATION_TRUST.md` section 3), first contact only by the typed-back key id (section 8).
- **Gateway (my reading of 6B, pm please confirm):** the gateway runs on a user's OWN server and holds THAT user's clients'
  keys; it is not a hosted server holding other users' account keys. It needs an authentication service to tell its clients
  apart. **Ask of auth-framework** (sent separately): can it provide that, over what interface, and without becoming a dependency
  of the daemon (it is no longer one: it left the workspace). Replacement candidate if not: the signed role claim already in
  the daemon (`src/roles.rs:40-42`), which authenticates a role with a one-time nonce bound to the instance.
- **Tests with controls:** A (pinned) delivers to B; an unpinned C is refused; a revoked A is refused; a message A to B is
  never visible to C; replay of an envelope is refused (nonce once).
- **Effort:** 2 to 3 weeks. **Needs from CireSnave:** the answer on gateway authentication once auth-framework replies.

### 7. Independent review
- **Reviewer: `coderipper`**, as a lane outside synapse and auth-framework. **Limit proposed:** read-only on the PR and the
  design docs; comments and a written report only; no merge, no push, no approval counted as a gate, no access to any
  secret or to a running server. The review covers steps 3, 4 and 6 and the threat list in `REMOTE-AUTH-STATUS.md`. Alternatives
  if coderipper is busy: `agentlife`, `overmind`.
- **Nothing in step 3 or later listens on a non-loopback address before this reports.** Findings are fixed or
  declined in writing before step 8.
- **Effort:** reviewer's; allow 1 week plus fixes. **Needs:** pm to ask that lane and set its limit.

### 8. Pilot
- **What:** two accounts on two machines (CireSnave's own), one hostname, a written runbook and an off-switch drill. Success
  is a message each way over the mesh and a revocation taking effect inside the time the plan states.
- **Tests:** the runbook's drill, including turning the edge off and the daemon continuing locally.
- **Effort:** 1 week. **Needs from CireSnave:** the go for the first non-loopback listener, after step 7.

## First slice, and what it needs from pm

**First slice: step 1's PR (revocation), then ROADMAP row 67.** Everything else assumes a revoked key stops working.
**From pm:** the PR window (12-24 00:05Z day 1, as set); the webhook vault entry name `synapse-alert-webhook-url` agreed
for step 2; a decision on key encryption at rest (pm said it boards separately: I assume nothing), because step 3's
"edge holds no keys" is only as strong as the home's owner-only permission; and the second OS account (step 3).

## Not read
The transport manager and HTTP and QUIC bodies; the auth-framework repository (not asked yet); `config/synapse-auth.toml`;
which HTTP client and ACME crates the workspace could take; axum and hyper limits. Efforts are my estimates, not measured.
