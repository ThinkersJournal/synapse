Added: `synapse send --delivery normal|fire_and_forget`

The CLI send now takes the same delivery choice as the MCP send field. `normal` stays the default and sends no delivery field, so the daemon's own default is the only default. A `fire_and_forget` message is delivered once, never redelivered, and its sender gets no `[UNACKED]` notice; any other value is refused. Test: one of each kind is fetched, and after the lease lapses only the normal one comes back and the sender is told nothing about the other.
