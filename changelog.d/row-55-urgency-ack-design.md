Fixed, Docs: require lettre 0.11.26 (RUSTSEC-2026-0665 to 0669); urgency and bridge-ack design (ROADMAP row 55)

The `lettre` minimum rises from `0.11` to `0.11.26`, so a consumer of the email transport gets the fixes for
RUSTSEC-2026-0665 through RUSTSEC-2026-0669 and not only our lock file. `email-encoding` moves to 0.4.4 with it.

`docs/URGENCY-AND-BRIDGE-ACK-DESIGN.md`. Design only, no code: no consumer needs it today.
