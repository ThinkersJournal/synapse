<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Urgency on fetch, and an ack grant for a bridge role (ROADMAP row 55)

**Not being built: no consumer needs `ack-for` today (PM ruling 2026-12-10); reopen if one does.** pm-ants reports
(AlarmAnt `b0bbda9`) that senders mail `alarmant-bridge`, which fetches and acks its own copy. Nothing sits in the
human's mailbox, so the assumption in section 2 does not hold. Urgency is not wanted now either.

Design only, no code. Asked by pm-platform 2026-11-24 for AlarmAnt (which uses a fallback mail meanwhile). Code only
after the PM says go. Read at `origin/main` 2882ba6d.

## 1. Today

- `POST /v1/ack` acks the **caller's own** mailbox: `ack` in `crates/synapsed/src/lib.rs` passes `session.global_id` to
  `Mailbox::ack` (`src/mailbox.rs`). No role can ack for another.
- `POST /v1/fetch` returns `message_id`, `from`, `from_summary`, `from_cwd`, `body_b64`, `enqueued_at`,
  `lease_until`, `attempts` and, when set, `mode`. Nothing says how urgent a message is.
- Who may do what to whom is a grant (`crates/synapsed/src/access.rs`: principal, actions, objects, expiry, issuer),
  issued and revoked through `/v1/access/*`.

## 2. Assumed use

AlarmAnt sends an alarm to a human's role. A bridge role carries it to the human (a phone, a chat). The human
acknowledges there, and the bridge must make the daemon stop redelivering. **To confirm with pm-ants:** that the
bridge learns the `message_id` from the sender, and never needs to read the human's mailbox.

## 3. The ack grant

A new action, `ack-for`, on an `agent:<role>@<account>` object.

- `POST /v1/ack {message_id, for}`: without `for`, unchanged. With `for`, the daemon requires a live-checked
  `ack-for` grant on `agent:<for>` and acks that role's message, leased or not.
- It gives **no** fetch, peek or nack: the bridge cannot read the mail, only close an id it was told.
- A missing grant, an unknown role and an unknown id give the same refusal, so the route tells the bridge nothing
  about the mailbox. Refusals count against the existing misuse budget.

| Question | Recommended |
|---|---|
| Who may hold it | Only a role granted it on that one object. Never on `agent:*`, and never principal `*`. |
| Who may issue it | The account holder, or the role being acked for. It cannot be passed on by the holder. |
| Revocation | `access revoke`, effective on the next call; `expires_secs` works as for any grant. |
| What the trail shows | Both: "acked for `human@acct` by `bridge@acct`". |

The trail is a daemon log line in the first slice. Keeping `acked_by` in the mailbox store changes its schema, so it
waits until something needs to query it.

Rejected: giving the bridge the human role's key so it claims that role. It works today with no code, but the bridge
can then read and send as the human, and the trail cannot tell them apart.

## 4. Urgency

Sender-declared alone is worthless as a signal, because any sender can say "urgent". Daemon-derived alone has nothing
to derive from. Recommended: **the sender asks, the daemon authorises.**

- `POST /v1/send` takes `urgent: true`. It is kept only if the sender holds a new action, `send-urgent`, on the
  recipient; otherwise the send is refused (not silently downgraded, so the sender finds out).
- `/v1/fetch` returns `urgent: true` on such a message and omits the field otherwise.
- It changes nothing about delivery: same order, same redelivery gaps. Consumers decide what to do with it.

Two levels only. More levels can be added when a consumer can say what it would do differently for each.

## 5. Slices

1. `ack-for`: the action, the `for` field, the log line, tests (no grant, revoked, expired, wrong object, `agent:*`
   refused, holder cannot fetch).
2. `urgent`: the action, the send field, storing it with the message, the fetch field. Needs a mailbox store change
   in every backend; **not yet measured**.
3. CLI and adapters: `access grant --action ack-for|send-urgent`, `ack --for`.
