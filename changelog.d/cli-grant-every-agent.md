Fixed: `synapse access grant` accepts `--object agent:*`

The daemon has allowed the account holder to grant on every agent (`agent:*`), but the CLI refused the object as
malformed before asking it. The CLI now passes it on; the daemon still refuses it from anyone but the account
holder. Test: `crates/synapsectl/tests/rooms.rs` (`the_account_holder_may_grant_on_every_agent`), which failed
with the CLI's usage error before the change.
