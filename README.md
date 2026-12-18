# rootpass

End-to-end encrypted password manager unlocked with your [rootcard](https://github.com/rootcard/rootcard) identity.
Local-first, with an optional sync server that only sees ciphertext. Chrome/Edge extension, Android app, Rust core.

> **Status: design phase.** There is a draft specification and threat model, and no usable code. Do not store real
> passwords in anything built from this repository before the external review (phase 7 of [docs/PLAN.md](docs/PLAN.md)).

## How it works

A store is opened by two independent halves:

- **the rootcard half**, a random secret kept in your rootcard identity's private data, which you reach with your
  rootcard password;
- **the device half**, a secret that never leaves your device and is released only after biometrics, a device PIN or a
  security key (a passkey with WebAuthn PRF in the extension, Android Keystore in the app).

Neither half opens anything alone, so your rootcard home, other rootcard applications, the sync server and a thief of a
locked device each get nothing readable. A printed emergency kit, together with rootcard, brings everything back if all
devices are lost. There is no back door.

Every store lives encrypted on each device and works offline. The sync server (`rootpassd`) is optional per store, sees
only padded ciphertext, and cannot roll a store back or forge a change without the devices noticing.

## Documents

- [spec/SPEC.md](spec/SPEC.md): the normative format (draft)
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): goals, attackers, threats and accepted risks (draft)
- [docs/PLAN.md](docs/PLAN.md): phases and what is decided
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): components and dependencies

## Layout

```
spec/                 SPEC.md, vectors/ (from phase 2)
docs/                 plan, architecture, threat model
crates/rootpass       core: format, cryptography, sync logic. No I/O
crates/rootpass-wasm  binding for the extension (phase 3)
crates/rootpass-ffi   UniFFI binding for Android (phase 5)
crates/rootpass-server  the sync server, binary rootpassd (phase 4)
apps/extension        Chrome/Edge, Manifest V3, TypeScript (phase 3)
apps/android          Kotlin, Jetpack Compose (phase 5)
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this repository, as
defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
