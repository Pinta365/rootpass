# rootpass-server

**Pre-release. Not externally reviewed.** The rootpass sync server, binary `rootpassd` (SPEC §11). It stores heads, epoch records
and item records as ciphertext, signs devices in with rootcard proofs and device keys, and relays enrollment requests.
It holds no key that decrypts or signs anything a device accepts ([SRV-1]).

The library is framework independent: [`http::route`] maps a request to a response, with the clock and random bytes as
parameters. `rootpassd` wires it to a minimal HTTP/1.1 server on the standard library; run it behind a TLS proxy.

```text
ROOTPASSD_URL=https://sync.example.com ROOTPASSD_PORT=8788 ROOTPASSD_DATA=/var/lib/rootpassd/ rootpassd
```
