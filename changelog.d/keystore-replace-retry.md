Fixed: keystore file replacement retries while Windows holds the target open

On Windows, replacing a certificate or grants file could fail with `PermissionDenied` while another
loader had the old file open. The rename is now retried, on that error and on Windows only, for a little
over half a second. A deterministic test holds the target open and checks that the replacement waits.
