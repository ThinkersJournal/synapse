Added: DSH (Strata) bridge slice 1 (integrations/dsh-bridge, a loopback client: no listener, no secret) plus three design documents: the bridge review, remote access and authentication status, and the build plan.

The bridge connects out to the local daemon as one role through the synapse CLI, spools mail before acking, and gives the DSH agent the text as escaped untrusted data plus a send tool limited to named lanes. The DSH glue (plugin.mjs) is written from the design and has not been run against DSH. The documents are docs only.
