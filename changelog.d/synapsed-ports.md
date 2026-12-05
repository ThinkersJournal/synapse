Changed: synapsed checks its listen address when it loads settings

`listen.addr` (`SYNAPSE_ADDR` or `synapsed.toml`) now goes through ConfigurAnt's `ports` module (`configurant`
0.8.15). A value such as `7920`, `localhost:` or `127.0.0.1:99999` is refused at load with an error naming the key.
Port 0 stays accepted. Test: `a_bad_listen_address_is_refused_at_load_naming_the_key`.

The lock moves `pin-project-lite` from the yanked 0.2.18 to 0.2.19. ROADMAP row 63 records the missing Windows CI job.
