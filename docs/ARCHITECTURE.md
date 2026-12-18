# rootpass: architecture

Draft. Components follow SPEC §13 ([CLI-1]): format and cryptography exist once, in `crates/rootpass`.

| Component | Language | Role |
|---|---|---|
| `crates/rootpass` | Rust | Pure core: derivations, wraps, heads, items, padding, export, import from other managers, merge. No I/O |
| `crates/rootpass-wasm` | Rust → WASM | Binding for the extension. Randomness and time from WebCrypto and the page |
| `crates/rootpass-ffi` | Rust, UniFFI | Binding for Android |
| `crates/rootpass-server` | Rust | `rootpassd`: rootcard-proof sign-in, device registry, head and item storage, mailbox. A framework-independent router (`http::route`) over an in-memory state that the binary saves to a file; the binary is an HTTP/1.1 server on the standard library, meant to run behind a TLS proxy. Depends on `rootpass`, `rootcard` without the vault feature, and `getrandom` for the binary's random bytes |
| `apps/extension` | JavaScript (ES modules), MV3 | UI, IndexedDB storage, WebAuthn PRF, autofill content script |
| `apps/android` | Kotlin, Compose | UI, app-private storage, Android Keystore, Autofill Service, Credential Manager |

## Dependencies

The core depends on the `rootcard` crate for canonical JSON, encodings, log, vault and proof handling, and on the same
audited crates rootcard uses (`ed25519-dalek`, `x25519-dalek`, `sha2`, `hkdf`, `aes-gcm`, `getrandom` only in bindings,
`zeroize`). Anything else needs a reason in the PR and must pass `cargo deny`.

`crates/rootpass-wasm` adds `wasm-bindgen` (pinned exactly, because the `wasm-bindgen` CLI must match it) and
`js-sys` (only for the caller's randomness callback).

The extension is plain ES modules with **no npm dependencies**, like the `rootcard` npm package, so its supply chain
is the core and the browser. The brief said TypeScript; plain modules with JSDoc avoid a compiler in the build and
keep the shipped files identical to the reviewed ones. Type checking with `tsc --checkJs` can be added as a dev-only
step later. It will depend on the `rootcard` npm package (zero dependencies) for the rootcard side.
