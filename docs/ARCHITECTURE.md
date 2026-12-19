# rootpass: architecture

Draft. Components follow SPEC §13 ([CLI-1]): format and cryptography exist once, in `crates/rootpass`.

| Component | Language | Role |
|---|---|---|
| `crates/rootpass` | Rust | Pure core: derivations, wraps, heads, items, padding, export, import from other managers, merge. No I/O |
| `crates/rootpass-wasm` | Rust → WASM | Binding for the extension. Randomness and time from WebCrypto and the page |
| `crates/rootpass-ffi` | Rust, UniFFI | Binding for Android: the same functions as `rootpass-wasm`, plus the rootcard side (log check, vault fetch signature, unlock, login, seed write, proofs) so the account seed and vault key stay in Rust; the R cache ([UNL-1]) and TOTP ([TOT-1]–[TOT-3]). Random bytes from `getrandom` |
| `crates/uniffi-bindgen` | Rust | The Kotlin generator, pinned to the binding's UniFFI version (build tool, not shipped) |
| `crates/rootpass-server` | Rust | `rootpassd`: rootcard-proof sign-in, device registry, head and item storage, mailbox. A framework-independent router (`http::route`) over an in-memory state that the binary saves to a file; the binary is an HTTP/1.1 server on the standard library, meant to run behind a TLS proxy. Depends on `rootpass`, `rootcard` without the vault feature, and `getrandom` for the binary's random bytes |
| `apps/extension` | JavaScript (ES modules), MV3 | UI, IndexedDB storage, WebAuthn PRF, autofill content script |
| `apps/android` | Kotlin, Compose | UI, app-private storage (one file per value, `noBackupFilesDir`), Android Keystore with the system prompt ([DEV-4]), sync with rootpassd ([CLI-8], a port of the extension's), Autofill Service ([CLI-9]); platform HTTP, JSON and HMAC (TOTP only). docs/ANDROID.md |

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

`crates/rootpass-ffi` adds `uniffi` (MPL-2.0, allowed in deny.toml for the UniFFI crates only; pinned exactly, scaffolding only, because the generator in `crates/uniffi-bindgen`
must match it) and `getrandom` (the platform's random source, as in `rootpassd`). UniFFI's scaffolding exports C
functions, so this one crate allows the `unsafe_code` lint; its hand-written code has none, which CI checks
(THREAT_MODEL.md AR-P17).

The Android app depends on Jetpack Compose (Material 3, `activity-compose`), `kotlinx-coroutines-android` and JNA
(which UniFFI's Kotlin uses to call the library), all pinned in `apps/android/gradle/libs.versions.toml`. The system
prompt is the platform `BiometricPrompt` (no `androidx.biometric`), HTTP is `HttpURLConnection` and JSON is the
platform's `org.json`, so no networking or serialization library is in the app. For enrollment codes as QR codes
([ENR-2]) it adds CameraX (`camera-camera2`, `camera-lifecycle`, `camera-view`: the scanner's preview and frames) and
ZXing `core` (Apache-2.0, pure Java: draws and reads the QR code); the camera permission is asked for only when the
user taps Scan.

