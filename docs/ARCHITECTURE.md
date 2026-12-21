# rootpass: architecture

Draft. Components follow SPEC §13 ([CLI-1]): format and cryptography exist once, in `crates/rootpass`.

| Component | Language | Role |
|---|---|---|
| `crates/rootpass` | Rust | Pure core: derivations, wraps, heads, items, padding, export, import from other managers, merge, whole-site matching by the Public Suffix List it embeds (`data/`, MPL-2.0, [ITM-4]). No I/O |
| `crates/rootpass-wasm` | Rust → WASM | Binding for the extension. Randomness and time from WebCrypto and the page |
| `crates/rootpass-ffi` | Rust, UniFFI | Binding for Android: the same functions as `rootpass-wasm`, plus the rootcard side (log check, vault fetch signature, unlock, login, seed write, proofs) so the account seed and vault key stay in Rust; the R cache ([UNL-1]) and TOTP ([TOT-1]–[TOT-3]). Random bytes from `getrandom` |
| `crates/uniffi-bindgen` | Rust | The Kotlin generator, pinned to the binding's UniFFI version (build tool, not shipped) |
| `crates/rootpass-server` | Rust | `rootpassd`: rootcard-proof sign-in, device registry, head and item storage, mailbox. A framework-independent router (`http::route`) over an in-memory state that the binary saves to a file; the binary is an HTTP/1.1 server on the standard library, meant to run behind a TLS proxy. Depends on `rootpass`, `rootcard` without the vault feature, and `getrandom` for the binary's random bytes |
| `apps/extension` | JavaScript (ES modules), MV3; Chrome, Edge and Firefox from the same sources | UI, IndexedDB storage, WebAuthn PRF, autofill content script |
| `apps/android` | Kotlin, Compose | UI, app-private storage (one file per value, `noBackupFilesDir`), Android Keystore with the system prompt ([DEV-4]), sync with rootpassd ([CLI-8], a port of the extension's), Autofill Service ([CLI-9]); platform HTTP, JSON and HMAC (TOTP only). docs/ANDROID.md |

## What every client does the same

A client is a shell around the core: it stores, shows and asks, and it decides nothing about formats or keys. So that
a user who knows one client knows them all, and a new client (a desktop app, a CLI) has a list to build from, these
parts are the same everywhere. [FEATURES.md](FEATURES.md) tracks them per client; AGENTS.md rule 10 keeps them level.

| Part | The same in every client | Rule |
|---|---|---|
| First half | A master password or rootcard, chosen when a rootpass is made, with the master password preselected; the rootcard host, handle and password are asked for only with rootcard; the kind is read from the account id and only that kind's rules and words are used | [S1-1], [S1-2] |
| Setup | Three ways in: a new rootpass, add this device, recover with the kit; a new kit is shown once and confirmed. A new rootpass stays only on this device unless the user turns on **Sync with a server**, one control that is off; only then is an address asked for. The kit can be printed as a sheet of its own in the extension; no client writes it to a file. Adding a device always asks for the server, since it finds the rootpass there; recovery asks for the server or an export file, and hides the server once a file is chosen | [S1-1], [CLI-13], [KIT-2], [ENR-1], [UNL-4] |
| Unlock | The device half behind the platform's user verification; everyday or strict mode; the first half's password again when due | [UNL-1]–[UNL-3], [RC-6] |
| Lock | Keys and items only in memory while unlocked; lock on idle, on demand and when the device locks | [CLI-3] |
| Sync settings | **Only on this device**, or **Sync** with the server's address and the checkbox **Keep an encrypted copy of the stores on the server**. Turning sync off asks: keep the server for the other devices, or delete everything on the server. A refused device never registers again by itself | [CLI-13], [SRV-16] |
| Move to another server | Under Sync while it is on: the new address and *This is my last device: delete everything on the old server*; nothing changes until the new server holds the same head; the mode moves along; each device moves by itself | [CLI-14] |
| Sync | Agreed head and changed items per store; the later edit wins and the other is kept as a marked conflict copy | [CLI-8], [FLD-6] |
| Devices | List, add by code after seeing the label, remove with a key rotation | [ENR-2]–[ENR-4], [ROT-1] |
| Backup | Encrypted export file and the reminder when no server holds a copy; unencrypted export only after the password | [EXP-1]–[EXP-3] |
| Rarely used | Import, unencrypted export, new kit, new store key under *Advanced settings* | |

A client may differ where its platform does (how it fills, what a window is); those rows say `n/a` with the reason
in FEATURES.md.

## Dependencies

The core depends on the `rootcard` crate for canonical JSON, encodings, log, vault and proof handling, and on the same
audited crates rootcard uses (`ed25519-dalek`, `x25519-dalek`, `sha2`, `hkdf`, `aes-gcm`, `getrandom` only in bindings,
`zeroize`), plus `unicode-normalization` for master passwords and `miniz_oxide` (pure Rust, no unsafe code) to
inflate the 1Password 1PUX export, a ZIP archive ([EXP-4]). Anything else needs a reason in the PR and must pass
`cargo deny`.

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
user taps Scan. A constraint raises `androidx.fragment`, which the app does not use: CameraX brings an outdated one.

