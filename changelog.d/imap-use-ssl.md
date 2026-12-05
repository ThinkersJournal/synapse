Security: IMAP receive now honours `imap_use_ssl`; releases rc.77 to rc.280 sent the password in plain text

In `synapse` 6.0.0-rc.77 through 6.0.0-rc.280, the email transport's IMAP receive (modes `relay_out` and
`external`) sent the user name and password in plain text on both port 143 and port 993, whatever
`imap_use_ssl` said. On 993 it did not even wait for the server to speak first.

- rc.77 to rc.123: the receive path is compiled with the `email` feature, which is on by default.
- rc.266 to rc.280: it is compiled only with the `imap` feature, which is off by default.

Verified by running rc.77 and rc.280 against a local recording server. The versions between them were read
in their published source, not run. 0.1.0 and 1.1.0 have no IMAP receive.

**What a user must do.** If you polled a real mailbox with an affected version, change that mailbox password.
Upgrade, and set `imap_use_ssl` to `true`: port 143 then requires STARTTLS, every other port uses TLS from
the first byte, the server certificate is checked against the system's roots, and nothing falls back to
plain text. With `imap_use_ssl` false, which is the default of the string configuration map, the connection
is still plain TCP.

Also: an IMAP poll now times out on a server that stops answering (60 s per step), stops after 500 delivered
messages or 128 MiB and takes the rest next time, and `TransportManager::receive_messages` no longer holds
its transport list locked while a transport waits on the network. The `imap` feature now depends on
`native-tls` and `tokio-native-tls`.
