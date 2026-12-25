<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Remote access and authentication: what is built, designed and not started

Status: **a status document, no code, no listener.** Written by the synapse lane for pm-platform (TASK 2026-12-23),
read at `origin/main` 1a95a37f (rc.301). *BUILT* has a file and line in this tree; *DESIGNED ONLY* has a document
and no code; *NOT STARTED* has neither. What I did not read is in section 8.

CireSnave's premise (2026-12-22, relayed by the PM): Synapse will run on an Internet-accessible server with a TCP
interface, and agents of **several users** will exchange messages through it, so it needs authentication and
authorization. The short answer: **the local daemon authenticates a role well; nothing yet carries that over a
network, and the cross-user half is design notes.**

## 0. Summary table

| # | Piece | Status | Evidence |
|---|---|---|---|
| 1a | Daemon refuses a non-loopback address | BUILT | `crates/synapsed/src/lib.rs:79` (config doc), `:157-158` (`NotLoopback`), `:759-760` (refusal at open), `:1047-1051` (refusal at bind); `tests/loopback_by_default.rs` exists (name only) |
| 1b | Public listener, TLS termination, tunnel | DESIGNED ONLY | `docs/superpowers/specs/2026-10-07-public-mcp-endpoint-design.md` (status line: nothing built); no `synapse-mcp-http` crate (`ls crates`: agent, claude-channel, mailbox-persistant, mcp-server, security, synapsectl, synapsed, synapsed-client) |
| 1c | TLS in the daemon | NOT STARTED | no `rustls` use in `crates/synapsed/src/lib.rs` (grep, 0 hits; control: `src/transport/quic_tls.rs` has it, so the grep finds TLS where it exists) |
| 2a | Role-key signed claim, one-time nonce, audience-bound | BUILT | claim request `src/roles.rs:40-42` (nonce accepted once, `signed_at`), proof `src/roles.rs:323` (`claimant`); daemon checks the audience is this instance `crates/synapsed/src/lib.rs:1700`; a held role refuses an implicit claim `:1712-1725` |
| 2b | OAuth / introspection of a client token | NOT STARTED in this repo | `auth-framework` is not in any `Cargo.toml` here (`git grep -- '*.toml'`: only a comment at `Cargo.toml:73` and `config/synapse-auth.toml`); `src/error.rs:135` "Removed From impls for auth_framework::AuthError"; enterprise auth modules deleted, pinned by `tests/auth_enterprise_is_gone.rs:1-10`. The 2026-10-07 design's client auth (its section 3.4) is DESIGNED ONLY and blocked on auth-framework lane gates G1/G1b |
| 2c | Certificate revocation checked by the daemon | NOT BUILT | the daemon passes `&NoRevocations` at `lib.rs:1715` and `:1730` (the type is `:692-693`) |
| 2d | A claim from a role of ANOTHER account | NOT BUILT | the daemon trusts one account key: `lib.rs:1708` (`kid == key_id`) |
| 3a | Grants (see, send, join, post, ...) inside one account | BUILT | `crates/synapsed/src/access.rs:28-60` (actions), `:97` (`agent:<role>@<account>`); used by send at `lib.rs:1934-1956` |
| 3b | Mail to a role of another account | NOT BUILT in the daemon | `lib.rs:1934-1938` and `:1956`: a recipient outside this daemon's account is answered as absent. Cross-account delivery exists only in the library transports (`src/transport/manager.rs:168`, `:1496` takes a trust book) |
| 3c | Pinned account keys, knocks, first contact | BUILT (library and CLI) | `src/sender_auth.rs:256` (`pin_account_key`), `src/keystore.rs:31` (`trust_book`), `docs/FEDERATION_TRUST.md` section 8 (slices 1 and 1b); the daemon does not use it (same doc) |
| 3d | Hierarchical accounts (`child@holder@root`) | DESIGNED ONLY | `docs/HIERARCHY-DESIGN.md` (status: design note only); no chain parser in the tree (grep `parse_chain`, `split_chain`: 0 hits) |
| 3e | "Both users opt in" between accounts | DESIGNED ONLY | `docs/ACCESS_CONTROL_DESIGN.md` (its status line says nothing is built, which is **stale**: 3a is built); `docs/FEDERATION_TRUST.md` section 3 item 5 |
| 4a | Security events, alert policy, alert sink | BUILT | `crates/synapse-security/src/lib.rs:15` (`SecurityEvent`, `AlertPolicy`, `SecuritySink`), `:139-147` (`AlertTransport`, `AlertSink`) |
| 4b | An off-box alert transport | NOT STARTED | `crates/synapse-security/src/lib.rs:137-138`: "This crate ships no implementation ... delivery to a person over an external channel waits on board 131". The 2026-10-07 design makes the endpoint refuse to start without one (its section 4) |
| 5 | DSH plugin for a remote Synapse | see section 5 | slice 1 is a loopback client; nothing remote |

## 1. A non-loopback listener

**Built:** the refusal. The daemon cannot be started on a non-loopback address (`lib.rs:759`), and re-checks at bind
(`lib.rs:1047`). That is a safety property to keep: a public endpoint should be a **different process** that talks
to the daemon on loopback, not the daemon with the check removed.

**Designed:** the 2026-10-07 public MCP endpoint (a new crate, loopback only, reached only through Cloudflare Tunnel
with an Access service-token policy; audit first; a pre-auth limiter; per-client limits; an off switch). It has
gates: G0/G0b hardening (the `synapse-security` crate, row 4a, is that work), G1/G1b auth-framework changes, G3 an
independent security review before **any** exposure.

**Who terminates TLS:** in that design, Cloudflare at the edge, then a tunnel to a loopback port, so the process
itself does no TLS. That ties the endpoint to Cloudflare. If CireSnave wants a direct TCP interface (his message says
"a TCP accessible interface"), then either a TLS-terminating proxy on the host (a decision), or TLS in a new
listener, which is NOT STARTED; QUIC has TLS (`src/transport/quic_tls.rs`) but is a library transport, not the
daemon's API.

## 2. Authenticating a remote client

**Is the role-key signed claim enough over TLS? For authenticating the holder of a role, yes.** The claim is signed
by the role's own key, names this daemon instance as audience (`lib.rs:1700`), carries a fresh timestamp and a nonce
accepted once (`src/roles.rs:40-42`), so a captured claim cannot be replayed to this or another daemon. What it
returns is a **bearer session token**, which is what needs TLS: without it the token can be read and used.

**What the claim does not give a remote setting, and what would be needed:**
- *Revocation:* the daemon checks none (`NoRevocations`, `lib.rs:1715`, `:1730`). A lost role key stays valid until
  the account key rotates. A remote endpoint needs a revocation source (a list the daemon reads) first.
- *Other accounts:* the daemon accepts claims chained to its own account key only (`lib.rs:1708`). A second user's
  role cannot claim here. Either each user has their own daemon (federation, section 3), or the hosted daemon learns
  several account keys (a change in `lib.rs` and the trust model).
- *Onboarding a human or an external identity:* mapping an email, Google or GitHub login to a role and issuing it a
  key is where OAuth/introspection would earn its place. It is not needed to authenticate a role that already has a
  key. The 2026-10-07 design used auth-framework API keys so that *clients never hold Ed25519 keys* (the gateway
  claims for them). That is a choice between two models: clients hold their own role key (the claim is enough; the
  DSH slice does this through the CLI) or a gateway holds keys on their behalf (needs auth-framework or its
  replacement, and makes the gateway a very high-value target).

I did not ask auth-framework for its view; its integration is DESIGNED ONLY and I read only this repo.

## 3. Cross-user authorization

- **Inside one account (BUILT):** grants decide who may see and send to which role (`access.rs`, used at
  `lib.rs:1934-1956`; a role the sender may not see is answered as absent).
- **Between accounts (not in the daemon):** the daemon answers a recipient of another account as absent
  (`lib.rs:1934-1938`). The designed model (`docs/FEDERATION_TRUST.md`): each account's daemon verifies a sender
  proof against account keys the *receiver* pinned, then applies the receiver's own access rule, so a valid signature
  says who sent it, never that they may. "Both users opt in" is exactly that: the sender's account has to allow
  sending outward, and the receiver's account has to allow receiving from that sender. Slices 1 and 1b of first
  contact exist in the library and CLI; the daemon does not use them.
- **A premise conflict to decide:** `docs/FEDERATION_TRUST.md` was written on the premise of **no single hosted
  authority** (each account runs its own daemon). CireSnave's new picture is **one hosted server for many users**.
  Those are different architectures (section 7, decision 1); the design notes cover the first and only partly the
  second.
- **Hierarchy** (`child@holder@root`, an email as the root) is DESIGNED ONLY and would change every place an id is
  split on `@` (its census lists 13).

## 4. The alert channel

The security-event and alert-policy machinery is built (row 4a) and queues alerts as mail to alert roles inside the
daemon. **Delivery to a person off the box has no transport** (`synapse-security/src/lib.rs:137-138`; board 131).
The public-endpoint design refuses to start without one, so this blocks any exposure. CireSnave's answer on the
channel is pending; the options are in section 7.

## 5. What the DSH plugin must change for a REMOTE Synapse

Slice 1 (`integrations/dsh-bridge`, branch `lane/dsh-bridge-slice1`) is a client of a loopback daemon that shells out
to the `synapse` CLI. For a remote Synapse the **same signed claims over TLS** are the answer, with these changes:
1. The CLI (or a JavaScript client) must claim against a remote address over TLS and verify the server certificate;
   today `synapse` and `synapsed-client` talk to loopback HTTP only. That is client work in Rust (not started) and a
   remote listener (not started).
2. The role key stays on the DSH machine in the role's own directory; nothing new is stored by the plugin.
3. `allowTo` stays; the server's access rules must also allow it (defence in depth).
4. The spool, framing, rate limit and audit log are unchanged, so the slice extends without redesign.
5. If a gateway model (clients without keys) is chosen instead, the plugin would hold an API key: that **would**
   break the slice's no-secret rule and needs a decision first.

## 6. Recommended build order

1. **Decide the architecture** (section 7, decision 1), because it changes everything after it. Nothing is built
   before that.
2. **Revocation in the daemon**: replace `NoRevocations` with a source the daemon reads, with a test that a revoked
   chain's claim is refused. It is needed for any remote use and for local use too. Smallest useful first slice.
3. **The off-box alert transport** (decision 3), because the endpoint must not start without it.
4. **The separate public endpoint process on loopback, behind a stub authenticator** (the 2026-10-07 section 5
   "buildable now"), with audit-first, the Host/Origin guard and the off switch; no exposure.
5. **TLS and a remote-capable client** (`synapsed-client` over TLS, certificate verification), tested on loopback
   with a test certificate.
6. **Cross-account**: the daemon learns pinned account keys and applies the receiver's rule, following
   `docs/FEDERATION_TRUST.md`; hierarchy later.
7. **Independent security review (G3) of the whole path**, then the pilot. Nothing is exposed before it.

## 7. Decisions that are CireSnave's

1. **Architecture.** Either: *each user runs their own daemon and the hosted server only relays between them
   (federation, the existing design notes)*; or: *one hosted daemon holds the accounts of every user, with the server
   learning each account's key (a new design)*. I recommend the first for now, because it matches the written
   design and keeps each user's keys off the server.
2. **Hostname.** Either `synapse.thinkersjournal.com` (the PM's suggestion), or another name he chooses; the choice
   fixes the tunnel route and the certificate.
3. **Alert channel.** Either an email relay with its own credential (separate from Listmonk's, per the 2026-10-07
   design), or `mail.thinkersjournal.com` on his VPS, or a chat webhook; the daemon will not accept remote clients
   until one exists.
4. **Cloudflare.** Either use Tunnel and Access as designed (an API token for the tunnel and Access application is
   needed from him), or terminate TLS ourselves on the VPS (no Cloudflare token, more work in our code).
5. **Independent review (G3).** Either he names a reviewer who did not build it, or he accepts a review by another
   lane under a stated limit; the design says nothing is exposed before it.
6. **Client model.** Either clients hold their own role keys (the claim is enough, no OAuth), or a gateway holds keys
   for clients and needs an authentication service (auth-framework or a replacement).

## 8. What I did not read or verify

- `docs/HIERARCHY-DESIGN.md`, `docs/ACCESS_CONTROL_DESIGN.md` and `docs/FEDERATION_TRUST.md`: read their status lines,
  the grammar and census of the first, and sections 1 to 3 and 8 of the third. Not the rest.
- `src/transport/manager.rs`, `src/transport/http_unified.rs` and `quic_unified.rs`: read the declarations only; I did
  not check whether the HTTP transport could serve as a remote API.
- `crates/synapse-mcp-server`: not read for network use (it is the stdio adapter).
- `config/synapse-auth.toml` (its header line names auth-framework; I did not read what, if anything, loads it).
- The auth-framework repository and its current release: not read; its status here is from this repo's grep and the
  2026-10-07 design (written 2026-10-07, so possibly stale).
- Whether `access.rs` handles a principal from another account: only the same-account use at `lib.rs:1934-1956`.
- Nothing was run; every line number is from `git grep` and reads at 1a95a37f.
