Fixed: a command with no cached session no longer takes a role from its live holder (#409)

Any first command for a role (`synapse list --role x` included) claimed it implicitly, and a claim is a
takeover: the role's running MCP adapter then exited `superseded`. An implicit claim now says so
(`implicit: true` on `/v1/claim`), and the daemon answers 409 `role_held` while a session holds the role
and has been used within the session ttl.

What a user must do: to move a role to another home on purpose, run `synapse claim --role x`. That includes
a home that lost its session cache while the old session is still within the ttl (24 h by default).
`synapse claim` and the automatic re-claim of an expired session work as before. A new client talking to an
older daemon falls back to the old behaviour; restart the daemon to get the guard.

`Roles::claimant` is new: it checks a claim's chain and signature without spending its nonce, so only the
role's own key learns whether the role is held.
