Changed: account and role private keys are stored wrapped by the OS

Keys are wrapped with DPAPI on Windows and AES-256-GCM under an owner-only wrap key file elsewhere (`SYNAPSE_KEY_WRAP_FILE`, else the user config directory). A plaintext key found on load is wrapped in place (wrap, check it opens, overwrite, read back). A key folder copied to another account or machine does not unwrap: the load is refused and the file is left untouched.

This does not stop malware running as the same OS account, and there is no passphrase mode. The non-Windows path is covered by CI, not yet run on a real Unix box by the author. See `docs/KEYS-AT-REST.md`. Whole workspace 1126 passed, 0 failed; new tests: keys are stored wrapped, a plaintext key migrates in place, a key that will not unwrap is refused and left alone.
