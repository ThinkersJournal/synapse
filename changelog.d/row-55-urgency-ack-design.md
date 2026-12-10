Docs: design for urgency on fetch and a bridge ack grant (ROADMAP row 55)

`docs/URGENCY-AND-BRIDGE-ACK-DESIGN.md`. Design only, no code: no consumer needs it today.

Also a test that the CLI signs both state writes, the create and the patch (ROADMAP row 50): an added assert on
`derived.signing` in `crates/synapsectl/tests/mail.rs`. ROADMAP rows 56 and 58 record current status.
