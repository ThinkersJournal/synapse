Added: DSH (Strata) bridge slice 1: a loopback Synapse client under integrations/dsh-bridge

A JavaScript plugin core that connects out to the local daemon as one role (through the synapse CLI), spools mail durably, acks only after the spool write, and gives the DSH agent the text as escaped untrusted data plus a synapse_send tool limited to named lanes. No listener, no secret, no DSH token. Seven tests (six unit, one against a real daemon). The DSH glue (plugin.mjs) is written from the design and has not been run against DSH.
