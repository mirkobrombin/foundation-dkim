# dkim

Signatures of mail for Foundation programs, after RFC 6376 and RFC 8463: a domain signs what it
sends, and who receives it can tell that nobody else wrote or changed it.

- `Read` takes a message apart. `Len` counts its signatures and `Signature` reads one, with its
  `Domain`, `Selector`, `Identity`, signed `Headers`, `Time` and `Expires`.
- `Place` of a signature is the name whose TXT record holds the key. Ask your resolver for it.
- `Verify` checks a signature with that record. The `Error` tells what is wrong: the body or the
  headers changed, the key was taken back, the time is over and so on.
- `NewSigner` makes a signer from a key of the `pubkey` package, of RSA or Ed25519. `Sign` returns the
  header to put before the message.
- `Record` returns the TXT record to publish for a key.

Both forms of headers and bodies can be checked, and new signatures use the relaxed ones. A signature
that covers only the start of the body is refused, since anybody can add to such a message. So is one
with SHA-1, or with a key of RSA under 1024 bits, as RFC 8301 asks. New signatures also keep others
from adding a second `From`.

A good signature tells who answers for a message and not that its `From` is true: compare `Domain`
with the address there, as DMARC does.

It uses OpenSSL on Linux.

## Use

```
dependency dkim ^0.1.0 registry foundation
dependency octets ^0.1.4 registry foundation
```

```foundation
import dkim
import octets

fn isFrom(message octets.Octets, record String, domain String, now u64) bool {
    const mail = dkim.Read(message)
    const signature = mail.Signature(0) else {
        return false
    }
    if signature.Domain != domain return false
    dkim.Verify(mail, signature, record, now) else reason {
        return false
    }
    true
}
```

`python3 main.py` in `gen/` prints the signed messages of the tests, made with dkimpy.
`testdata/twice.txt` comes from the tests of dkimpy.

## License

MIT OR Apache-2.0.
