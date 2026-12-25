# tls

TLS for Foundation programs, on both sides of a connection, done with OpenSSL. It checks certificates against the authorities
of the system, and it never touches the network itself.

- `To` returns the settings of a client and `As` those of a server. Both can name protocols such as `h2`, trust other
  authorities, and show a certificate.
- `NewClient` and `NewServer` start a session. TLS 1.2 is the oldest version that is spoken.
- `Receive` takes what came from the network, `Input` returns what the other side said, `Send` encrypts, and `Output`
  returns what must go to the network.
- `PeerCertificate`, `Protocol`, `Version` and `Cipher` tell what both sides agreed on.

As the session holds no socket, it can start in the middle of a plain connection, as SMTP, IMAP and PostgreSQL want it, and
it works over anything that carries bytes. The package `stream` joins it with TCP.

## Use

```
dependency octets ^0.1.0 registry foundation
dependency tls ^0.1.0 registry foundation
```

```foundation
import octets
import tls

// Starts a session and returns the first bytes for the server.
fn greeting(name String) Result<octets.Octets, String> {
    const config = tls.To(name)
    const started = tls.NewClient(config) else reason {
        return .Err(reason)
    }
    var session = started
    .Ok(session.Output())
}
```

The package needs OpenSSL 3.0 or later. The tests join a client and a server in memory, and check that wrong names, unknown
authorities, old certificates and damaged bytes are refused. `gen/main.sh` makes the certificates.

## License

MIT OR Apache-2.0.
