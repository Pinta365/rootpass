# rootpass: plan

The spec comes before the code, and no real passwords go in before an external review.

## Decided

| Question | Decision |
|---|---|
| Name and home | rootpass, `rootcard/rootpass`, one monorepo |
| Clients | Chrome/Edge extension (Manifest V3) and Android app |
| Data | Local-first; a server copy is optional per store |
| Server copy | Owner's choice per identity (2026-12-19): `copy` (default) or `direct`, where the server keeps no store and the devices sync with each other over WebRTC ([SRV-16], [PER-1]–[PER-4]) |
| Server | `rootpassd`, run by another operator than the rootcard home; sees ciphertext only |
| Unlock | rootcard half `R` in `app.rootpass.seed` plus a device half `D` (SPEC §3, §4) |
| Everyday unlock | Passkey with WebAuthn PRF in the extension; biometrics or screen lock through Android Keystore |
| PIN unlock | Deferred until after v1: a 6-digit PIN only holds if a server counts attempts |
| Emergency kit | Requires rootcard (`K ‖ R`, [KIT-3]) |
| Feature level | Comparable to Proton Pass (brief, "Funktioner") |
| License | `MIT OR Apache-2.0` |

## Phases

1. **Spec and threat model.**
   - [x] First draft of `spec/SPEC.md` and `docs/THREAT_MODEL.md`
   - [ ] Owner review of the draft and the open questions (SPEC §17; questions 1, 2 and 4 decided)
   - [x] Verify WebAuthn PRF from an extension page ([DEV-2]): works in Chrome 158 (headless, CDP virtual
     authenticator with PRF), checked in CI by `apps/extension/test/browser.mjs`
   - [ ] The same in Edge and with real authenticators (Windows Hello, a security key) (owner)
   - [ ] `docs/ITEMS.md`: field schemas per item type ([ITM-3])
2. **Core.** ← current
   - [x] `crates/rootpass`: seed and pin ([RC-1], [RC-4]), device keys ([DEV-5]), kit ([KIT-1], [KIT-3]), padding
     ([PAD-1]), wraps ([HED-8]), heads and bodies ([HED-1]–[HED-12]), epoch records ([ROT-2], [ROT-4]), items
     ([ITM-1]–[ITM-3]), store operations including revocation and rotation ([ROT-1]), enrollment requests
     ([ENR-2], [ENR-3]), server messages ([SRV-5], [SRV-9]), export files ([EXP-1])
   - [x] Flow tests per rule (`crates/rootpass/tests/flows.rs`), vectors (`spec/vectors/core.json`), a fuzz target for
     every parser (`fuzz/`)
   - [ ] Per-rule reject vectors
   - [ ] Run the fuzz target in CI on nightly
   - [ ] Merge rules for concurrent edits (SPEC §17 question 4)
3. **Extension, local mode.**
   - [x] `crates/rootpass-wasm`: the core for the extension; `apps/extension` loads it under a strict CSP
   - [x] MV3 skeleton: popup, service worker without secrets, IndexedDB storage, passkey PRF module
   - [x] Setup and unlock against rootcard (the `rootcard` npm package for the vault fetch and unlock): R read or
     written ([RC-1]–[RC-3]), pin check ([RC-4]), passkey and device keys ([DEV-2], [DEV-5]), kit shown and confirmed
     ([KIT-2]), first store ([HED-2]), everyday and strict unlock ([UNL-1], [UNL-2]), idle and page-close lock
     ([CLI-3]); tested end to end in `test/browser.mjs` against a rootcard host
   - [x] Item fields defined (docs/ITEMS.md, [FLD-1]–[FLD-5]); list, search, add, edit and delete of logins, notes,
     cards and identities; hidden secrets, copy with clipboard clear ([CLI-4]), generator
   - [ ] Folders, favorites toggle
   - [x] Autofill on user action through the popup or Ctrl+Shift+L ([CLI-5]): activeTab and scripting only, no
     standing content script or host permissions ([CLI-6]), top frame only, origin re-checked in the page
   - [ ] Same-origin frames and `site` matching (needs a shipped Public Suffix List; `site` is treated as `origin`)
   - [ ] Save a login when a form is submitted
   - [ ] Run the end-to-end browser test in CI against a rootcard dev host
4. **Sync server.** `rootpassd` with rootcard-proof sign-in, device keys, head chain checks, mailbox.
   - [x] HTTP binding in SPEC §11.4 ([SRV-11]–[SRV-15])
   - [x] `crates/rootpass-server`: rootcard-proof registration with log monotonicity and instance changes ([SRV-3],
     [SRV-4]), device-key sign-in ([SRV-5]), sessions ([SRV-12]), head writes with chain, rotation and `present`
     checks ([SRV-6], [SRV-7], [SRV-14]), store delete and forget ([SRV-9]), mailbox ([SRV-8]), rate limits and
     quotas ([SRV-10]); flow tests in `tests/flows.rs`, fuzz target `server`
   - [x] `rootpassd` on the standard library with a state file (atomic replace)
   - [x] Test server `https://pass.56k.guru` on the owner's crossbox (docs/DEPLOYING.md), the extension's default
   - [x] Sync in the extension ([CLI-8]): register with a rootcard proof, device-key sign-in, upload, push,
     fast-forward and rebase on both-sided changes; upload and push tested end to end against rootpassd
   - [x] Enrollment of a second browser through the mailbox ([ENR-1]–[ENR-4]): the new browser registers with a
     rootcard proof and shows a code, the approver reads the request, shows its label and adds the device
   - [x] End-to-end test with two browsers against rootpassd: join, read, merge of concurrent changes, and a marked
     conflict copy for two edits of one item ([CLI-8], [FLD-6]; owner's decision on SPEC §17 question 4)
   - [x] CI uploads the built, unpacked extension as the artifact `rootpass-extension` (test builds)
   - [x] Remove a device from the extension ([ROT-1], [ROT-2]): rotate, re-encrypt, upload the new epoch, remove the
     device at the server ([SRV-4]); made again on top of the server's head if both sides moved; tested with two
     browsers
   - [x] The extension keeps one server session per unlock instead of signing in on every sync ([SRV-5], [SRV-10])
   - [x] Recovery with the kit in the extension ([UNL-4], [KIT-3]): a new browser opens every store on the server with
     `K ‖ R`, enrolls itself ([ENR-4]) and uploads; the kit wrap survives rotations; tested with a third browser and a
     mistyped kit
   - [x] Export file from the vault ([EXP-1]) with a reminder when there is no server copy ([EXP-2]); recovery from
     the file alone ([UNL-4]); wasm `exportBuild`/`exportParse`; tested end to end
   - [x] Import from other password managers ([EXP-4], [EXP-5]): Bitwarden JSON and CSV, Proton Pass JSON and CSV,
     KeePassXC and KeePass 2 CSV, Chrome/Edge and Firefox CSV; a pure parser in the core with tests and a fuzz
     target, wasm `importParse`, counts shown before adding, the editor shows custom fields, TOTP and further
     addresses read-only; tested end to end. KDBX is not read (needs primitives outside rootcard [CRY-1])
   - [x] TOTP ([TOT-1]–[TOT-3]): `rootpass::totp` parses and normalizes otpauth URIs and truncates the platform's
     HMAC; the extension adds a key or link, makes a new key, shows the live code, copies it and fills it from the
     popup into a code field of a matching page; RFC 6238 vectors through WebCrypto
   - [x] Card and identity fill from the popup ([CLI-10]): https top frames only, by autofill token or field name
   - [x] Instance changes and re-entry in the extension ([RC-6], [UNL-3]): the verified rootcard log is kept from setup;
     at unlock a new instance, a fork, an unconfirmed device or 30 days ask for the rootcard password, which re-reads
     `R`, checks the pin and registers the device at the server again after a new instance ([SRV-4]); tested end to end
   - [x] Rule audit before the review: every rule id referenced exists and is defined once ([CNV-2]); fresh wraps
     ([HED-9]); manifest, CSP and no remote code ([CLI-2], [CLI-6]); text-only display ([ITM-5]); hidden secrets
     ([FLD-4]). Rules still checked by review rather than tests: [CLI-4] (clipboard timer), [CRY-3] (key use counts),
     [IMP-1] (erasure, AR-P10), [EXP-2] (reminder UI), [DEV-4] (Android Keystore, see docs/ANDROID.md); [EXP-3]
     (plaintext export) and [ROT-3], [KIT-4] (kit replacement) are not built yet; [RC-5] is built in the extension
   - [x] Kit recovery recovers the stores the kit opens and counts the others instead of failing
   - [x] Per-rule accept and reject vectors (SPEC §16, `spec/vectors/reject.json`); they found that opening a store
     reported a changed body as `unlock_failed` instead of `bad_body` ([HED-10]), now fixed
   - [ ] Import of an export file into an existing device ([HED-3]); replacing the kit ([KIT-4])
   - [ ] QR codes for the enrollment code; enrollment without a server (SPEC §17 question 3)
   - [x] Direct sync without a server copy ([SRV-16]–[SRV-18], [PER-1]–[PER-4]): signed signals through the server,
     WebRTC data channel between unlocked extensions, mode switch in the vault, re-upload of rotated stores ([SRV-6]);
     T-P24, AR-P20, AR-P21. Android side still to do
   - [x] Item dates shown, taken from the source on import ([FLD-7], [EXP-5]); a one-time code view in
     the extension ([TOT-2])
   - [x] Item types `ssh_key` and `pki_key` ([FLD-2], [ITM-3]), imported from Bitwarden and Proton Pass ([EXP-5])
   - [ ] Direct sync in the Android app (WebRTC library or a relay through rootpassd; to decide with the app thread)
   - [ ] A durable store for many identities (the state file is rewritten whole on every change)
5. **Android app.** The same core through UniFFI, autofill, enrollment by QR. ← current
   - [x] `crates/rootpass-ffi` (UniFFI, `guru.k56.rootpass.core`): the `rootpass-wasm` functions, the rootcard
     side in Rust ([RC-2], [RC-3], [SRV-3]), the R cache ([UNL-1]) and TOTP ([TOT-1]–[TOT-3]); flow tests in
     `tests/flows.rs`, and JVM tests of the generated Kotlin against the host library
   - [x] `apps/android` (`guru.k56.rootpass`, minSdk 30): setup (new, join through the mailbox, recover with the kit
     from the server or an export file) ([ENR-1]–[ENR-4], [UNL-4]), `D` under a Keystore key behind biometrics or the
     screen lock, StrongBox where present ([DEV-4]), everyday and strict unlock ([UNL-1], [UNL-2]), lock on idle and
     screen off ([CLI-3]), items with search, edit, delete, generator, conflict marks ([FLD-6]), clipboard clear and
     FLAG_SECURE ([CLI-4]), sync with `https://pass.56k.guru` by default ([CLI-8]), approve a new device, remove a
     device with rotation ([ROT-1]), export ([EXP-1], [EXP-2]), TOTP codes and generation
   - [x] Autofill Service ([CLI-9]): logins by origin in trusted browsers, a picker for apps, cards, identities and
     one-time codes; values only after the user's tap
   - [x] CI builds the debug APK as the artifact `rootpass-android-debug`; one signing key from a secret
     (docs/ANDROID.md)
   - [x] The app's sync and server client against a real rootpassd on the JVM, two devices: upload, enrollment,
     concurrent edit with a conflict copy, revocation ([CLI-8], [ENR-4], [FLD-6], [ROT-1]); `SyncFlowTest` in CI
   - [ ] Run the app on real devices and an emulator in CI (the build machine has no KVM); the rootcard sign-in
     against a rootcard dev host
   - [x] Trusted browsers pinned to their signing certificates ([CLI-9], AR-P16)
   - [x] Digital Asset Links for apps ([CLI-9], AR-P15)
   - [x] Instance changes and re-entry in the app ([RC-6], [UNL-3]), as in the extension: the confirmed log is kept from
     setup, checked at unlock (a slow home counts as offline after 4 s), and a new instance re-registers at the server
   - [x] Save a typed login after the system's save prompt, confirmed in rootpass's own screen; a login with a one-time
     code puts the code on the clipboard when it is filled ([CLI-9])
   - [ ] Enrollment by QR code; import ([EXP-4]) in the app
   - [ ] Credential Manager provider for passkeys (phase 6)
6. **Rest of v1.** Kit flows, passkeys, editing custom fields, save-on-submit, password health.
7. **External review** of spec and core. Then first real use.
8. **v2.** Sharing, secure links, attachments, breach check, SSH and CLI.

## Known gaps

- Decrypted items are wiped by the core when dropped; copies in the JSON parser, the importer and the bindings'
  strings are not. Bindings should keep their lifetime short (`rootpass::plain::Plain`, THREAT_MODEL.md AR-P10).

- The unpacked source directory's CSP allows `connect-src http://127.0.0.1:* http://localhost:*` for local rootcard
  and rootpassd dev hosts in tests. `apps/extension/scripts/package.sh`, which builds the CI artifact, removes it and
  fails if any `http:` remains; store packages must be built with it.

- The popup gets matches and secrets from an open, unlocked vault tab by runtime messaging; with no vault tab open
  the popup cannot fill. A later step may move the unlocked store into an offscreen document.

## Before first release

- Names reserved on crates.io and npm. Check the npm trusted publisher (owner).
- Trusted publishing for crates.io; Chrome Web Store, Edge Add-ons and F-Droid listings (owner).
