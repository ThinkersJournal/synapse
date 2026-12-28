<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# DSH (Strata) bridge, slice 1: a loopback Synapse client

A plugin core that connects **out** to a local Synapse daemon as one role, spools incoming mail durably, acks it
only after it is spooled, hands it to a DSH agent as **untrusted data** (never as a turn from the human user), and
gives the agent one tool, `synapse_send`, limited to lanes you name. Design and reasoning: `docs/DSH-BRIDGE-REVIEW.md`.

## What it does not do (the rules)

- It opens **no port**. It reads **no DSH token and no secret**; the `synapse` CLI it runs gets only the `SYNAPSE_*` variables and the platform basics (path, home and temp folders), not the rest of the host's environment.
- The role's key stays in the role's own directory; the `synapse` CLI proves it to the loopback daemon.
- Mail text is escaped (control characters, bidi and zero-width characters, `<` and `>`) and framed as untrusted;
  the sender shown is the daemon's `from`, written by this code, never read out of the body.
- `synapse_send` goes only to `allowTo` recipients, at most 16 KiB and 20 a minute; the audit log holds who, when,
  which id and the result, never message text.
- First use: **public repositories only**; its PRs go through the normal gate.

## Files

| file | what |
|---|---|
| `frame.mjs` | escape and frame untrusted text |
| `spool.mjs` | one file per message, write-flush-rename, removed when delivered |
| `synapse-client.mjs` | shells out to `synapse inbox|ack|send --role <role>` (body on stdin) |
| `bridge.mjs` | the loop: fetch, spool, ack, inject, clear; the `synapse_send` rules |
| `plugin.mjs` | Cordis glue: **unverified**, see below |

## Run the tests

    node --test "integrations/dsh-bridge/test/*.test.mjs"
    # with a real daemon in a temporary home (synapsed beside the binary):
    SYNAPSE_BIN=/path/to/synapse node --test "integrations/dsh-bridge/test/*.test.mjs"

## On a laptop that runs DSH (needs CireSnave's go)

1. Make a role for the plugin, with minimal grants: `synapse claim --role dsh-1`, and a grant that lets it send
   only to the lanes in `allowTo` (and nothing else). Do not reuse a lane's role.
2. Put the config where the plugin reads it: `role`, `allowTo` (e.g. `["pm-platform@ciresnave"]`), `spoolDir`,
   `auditFile`. Do not put any secret in it.
3. Wire `host.inject` and `host.registerTool` to DSH's in-process commands (`plugin.mjs`; the one unverified part).
4. Send a message to `dsh-1` from another lane; expect it in the DSH agent as a `<synapse-message sender=...>` block,
   and `synapse list` to show `dsh-1`'s pending count drop to zero.
5. Stop DSH between the message arriving and the agent seeing it, restart: the message must still arrive (it is in
   the spool).

## Not verified

- Everything about DSH/Strata/Cordis (`plugin.mjs` follows the design document and CireSnave's description, relayed;
  it has not been run against DSH). How DSH lets a plugin inject text without making it a user turn is the open
  question, and the reason `host.inject` is an interface.
- The grant that limits a role to `send` toward named lanes: the daemon's access rules were not read in full here.
- Windows named-pipe behaviour of `execFile` under DSH's Node version (tested on Node 26 only).
