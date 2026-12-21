Changed: take persistant, persistant-kv and persistant-sqlx 0.30

synapse-mailbox-persistant moves the three persistant crates from 0.28 to 0.30 (unisql 0.29 to 0.36 follows in the lock). No source change was needed: the workspace type-checks, and the crate's own tests pass. Replaces the three dependabot PRs, which cannot pass one at a time.
