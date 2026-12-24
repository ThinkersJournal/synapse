# Keys at rest

Account and role private keys are stored wrapped by the operating system, not as plain PEM.

- **Windows:** DPAPI (`CryptProtectData`), bound to the OS user account; the key's purpose is mixed in as entropy.
- **Other systems:** AES-256-GCM under a wrap key file (`SYNAPSE_KEY_WRAP_FILE`, else `$XDG_CONFIG_HOME/synapse/key-wrap.key`, else `$HOME/.config/synapse/key-wrap.key`), created owner-only. This path is compiled and tested by CI, not yet run on a real Unix box by the author.
- Files start with `SYNAPSE-PROTECTED-KEY v1`. A plaintext key found on load is wrapped in place (wrap, check it opens, overwrite, read back).
- A key folder copied to another account or machine does not unwrap: the load is refused with `KeyNotForThisUser` and the file is left untouched.

## What this does not do

- It does **not** stop malware running as the same OS account: that code can ask the OS to unwrap the key just as the daemon does.
- There is **no passphrase mode**, by decision.
- It protects a stolen disk, a backup, or a copied folder, not a live compromised account.
- Key material is never written to logs or messages.
