# Two-stage ack: delivered, then handled (design note, no code)

Status: design only. Proposed by pm-platform 2026-12-20; positions agreed with pm-platform and the PM.

## The problem

pm-kernels made no `ack` call for 488 minutes after a compaction dropped the ack tool's schema from
its session. The mail was never lost (the daemon redelivered it at 2, 4, 8 and 16 minutes and then
set it aside and told the sender), but nobody could tell the sender "your message reached a lane
that cannot ack" from "your message reached a lane that is ignoring it".

## What exists today

- The Claude channel adapter uses `AckPolicy::Never` (`crates/synapse-claude-channel/src/lib.rs`):
  it never acks for the model, so a lane that restarts gets the message again. Claude Code
  confirms nothing about an event being shown, so a successful write proves bytes left the adapter,
  not that the model saw them.
- The daemon mailbox is already the durable store: leases, back-off redelivery, a dead set, and an
  `[UNACKED]` notice to the sender.

## Decision: no per-lane spool

A spool of "delivered" messages on the lane's side would duplicate the daemon mailbox. Worse,
clearing "handled" needs the same ack tool the model lost, so a spool that is never cleared replays
handled mail at every restart.

## Proposal: a daemon-side `delivered_at` marker

1. When the adapter successfully writes a pushed message (first write only; re-writes do not move
   it), it tells the daemon `delivered(message_id)`. The daemon records `delivered_at` beside the
   message. Mail stays pending and keeps its lease, redelivery schedule and dead-set rules; only the
   model's `ack` (or the CLI `synapse ack`) removes it.
2. The sender's `list`/status shows per message: `queued` (no `delivered_at`), `delivered, not
   handled` (`delivered_at` set), then removed on ack. A restart loses nothing: the marker lives in
   the daemon's store with the message, and an undelivered message is simply pushed again.
3. The marker is additive: an adapter that never reports it leaves `queued`, and the explicit ack
   works as before. No existing wire byte moves; the new route and the new list field are covered
   by the version plan the PM stamps at the gate.

## What it cannot do

**The sender still cannot tell "the ack tool was not loaded" from "the lane did not act".** Both
look like delivered, not handled. Only the recipient knows. The interim measures below attack the
cause (the missing tool), not the symptom.

## Shipped first (interim, this PR)

- The channel's server instructions name how to ack without the tool: load it again
  (`ToolSearch select:mcp__synapse__ack`) or run `synapse ack <message_id>`. The CLI acts as the
  caller's own role (it reuses the role's cached session; an implicit claim is refused with 409
  `role_held` while another session is live, and `a_superseded_session_is_reported_not_stolen`
  pins that it never steals), and the daemon refuses an ack for a message the role does not hold.
- The daemon now also sends the recipient one `[UNACKED-YOURS]` notice when a message goes to its
  dead set, so a lane that lost its tool learns of it even without the sender's notice.

## Acceptance tests for the marker (when it is built)

(a) Kill the daemon between `delivered_at` and the ack: after restart the message is still pending
and still shows delivered, and is pushed again. (b) A lane with no ack tool acks through the CLI:
the sender sees queued, then delivered, then removed. (c) Negative control: another role's id is
refused over the CLI and over HTTP, and the message stays.

Stop conditions: any change that lets a restart lose an undelivered message, any ack path that can
ack another role's message, any existing wire byte moved without a version plan.
