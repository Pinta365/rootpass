# rootpass: architecture

Draft. Components follow SPEC §13 ([CLI-1]): format and cryptography exist once, in `crates/rootpass`.

| Component | Language | Role |
|---|---|---|
| `crates/rootpass` | Rust | Pure core: derivations, wraps, heads, items, padding, export, merge. No I/O |
| `crates/rootpass-wasm` | Rust → WASM | Binding for the extension. Randomness and time from WebCrypto and the page |
| `crates/rootpass-ffi` | Rust, UniFFI | Binding for Android |
| `crates/rootpass-server` | Rust | `rootpassd`: rootcard-proof sign-in, device registry, head and item storage, mailbox |
| `apps/extension` | TypeScript, MV3 | UI, IndexedDB storage, WebAuthn PRF, autofill content script |
| `apps/android` | Kotlin, Compose | UI, app-private storage, Android Keystore, Autofill Service, Credential Manager |

## Dependencies

The core depends on the `rootcard` crate for canonical JSON, encodings, log, vault and proof handling, and on the same
audited crates rootcard uses (`ed25519-dalek`, `x25519-dalek`, `sha2`, `hkdf`, `aes-gcm`, `getrandom` only in bindings,
`zeroize`). Anything else needs a reason in the PR and must pass `cargo deny`.
