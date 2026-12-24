# rootpass: guide for the external review

Issue [#4](https://github.com/rootcard/rootpass/issues/4): an external review of the spec and the core. None has
been done, and nothing waits for one (owner, 2026-12-22): rootpass says that it is not externally reviewed. Internal
reviews, for example by Claude Fable, are made continuously ([Internal reviews](#internal-reviews)). This page tells a
reviewer what to read, what is in scope and what we most want checked. Findings that are not fixed at once become
`security` issues and go into THREAT_MODEL.md (AGENTS.md rule 7).

The review is of one commit: the owner names it in #4 once the spec is frozen (the list of what is left before that is
in #4). Changes made during the review are listed against that commit, so the reviewer can see what moved.

## What rootpass claims

An end-to-end encrypted password manager unlocked with a rootcard identity. No single party can open a store: it
takes the rootcard half `R` (private data in the rootcard vault, behind the rootcard password) **and** the device half
`D` (passkey PRF or Android Keystore, behind user verification), or, with every device lost, `R` and the written
emergency kit `K`. The sync server stores ciphertext and signed heads only and cannot roll a device back or fork it
unnoticed. The goals, attackers and accepted risks are in [THREAT_MODEL.md](THREAT_MODEL.md); start there.

## Reading order

1. [THREAT_MODEL.md](THREAT_MODEL.md): assets P1–P9, attackers Y1–Y11, threats T-P1…, accepted risks AR-P1….
2. [spec/SPEC.md](../spec/SPEC.md) §1 (overview), §2 (primitives and labels), §3–§10 (the two sources of `R` and the
   master password with its change, devices, kit, heads, items, unlock, enrollment, rotation), then §11 (server and
   direct sync), §12–§13 (export, import, clients, one-time codes) and §14 (limits). [ITEMS.md](ITEMS.md) is
   normative for item fields. §17 records the design questions and how each was decided.
3. The rootcard [spec](https://github.com/rootcard/rootcard/blob/main/spec/SPEC.md) where rootpass relies on it:
   canonical JSON (CJ), primitives (CRY-1), private data (DAT), proofs used for server sign-in.
4. The code, by risk (below).

## Scope and code map

| Area | Code | Rules | Notes |
|---|---|---|---|
| Key derivation, device keys | `crates/rootpass/src/device.rs`, `keys.rs`, `seed.rs`, `random.rs` | DS-1, DS-2, CRY-1…CRY-3, DEV-1…DEV-6, RC-1…RC-7, HED-7, HED-8 | `R ‖ D` through HKDF, wraps of `VK` |
| Master password as the first half | `crates/rootpass/src/account.rs`, `seed.rs` (`from_password`), `server.rs`; `crates/rootpass-server/src/lib.rs` (`register_password`, `check_signed`); `apps/extension/src/s1.js`, `setup.js` (`setUpWithPassword`), `device.js` | S1-1, S1-2, PW-1…PW-14, KIT-5, SRV-20…SRV-22 | No verifier of the password without `D` or `K`; changing it (§3.2, PW-8 on) is new; see [reviews/2026-12-20-master-password.md](reviews/2026-12-20-master-password.md) |
| Kit | `crates/rootpass/src/kit.rs` | KIT-1…KIT-5 | 32 random bytes with a checksum; `kit_secret = HKDF(K ‖ R)` |
| Heads, chain, rotation | `crates/rootpass/src/head.rs`, `store.rs`, `schema.rs` | HED-1…HED-12, ROT-1…ROT-5 | Signature, `prev` chain, epoch records; the anti-rollback and anti-fork logic |
| Items, padding | `crates/rootpass/src/item.rs`, `pad.rs` | ITM-1…ITM-5, PAD-1 | AES-256-GCM with aad over the record |
| Enrollment | `crates/rootpass/src/enroll.rs`, `store.rs` | ENR-1…ENR-4, SRV-8 | 128-bit code, sealed request through a mailbox |
| Export and import | `crates/rootpass/src/export.rs`, `import.rs`, `plain.rs`, `plain_export.rs` | EXP-1…EXP-7, LIM-1 | Import parses other managers' plaintext exports and is fuzzed; plaintext export needs the rootcard or master password first |
| Server | `crates/rootpass-server/` (`lib.rs`, `http.rs`, `bin/rootpassd.rs`) | SRV-1…SRV-27 | Untrusted by design; check that the clients do not need to trust it. `rootpassd` reads each connection on its own thread and handles requests one at a time (AR-P11) |
| Direct sync | `crates/rootpass/src/peer.rs`, `apps/extension/src/peer.js`, `sync.js` (`acceptPut`); Android `peer/` (`Rtc.kt` with `assets/rtc.html`, `Link.kt`, `Peers.kt`), `Sync.kt` (`acceptPut`) | PER-1…PER-4, SRV-16…SRV-18 | Signed WebRTC descriptions through the server, a data channel between unlocked devices; each side checks heads as from a server |
| TOTP | `crates/rootpass/src/totp.rs`, `apps/extension/src/totp.js` | TOT-1…TOT-3 | URI parsing and truncation in the core; HMAC from the platform, the one primitive outside rootcard CRY-1 |
| WASM binding | `crates/rootpass-wasm/src/lib.rs` | CLI-1 | Randomness from WebCrypto through a callback, checked non-zero |
| UniFFI binding | `crates/rootpass-ffi/` | CLI-1 | Generated `unsafe` scaffolding (AR-P17) |
| Extension | `apps/extension/src/` | CLI-2…CLI-8, CLI-10…CLI-13, UNL-1…UNL-4 | `device.js` (unlock), `prf.js` (PRF), `sync.js` (merge, rollback checks), `vault.js` (UI, autofill messaging, instance check; `icons.js` draws its icons), `autofill.js` (login, code, card and identity fill), `instance.js` (RC-6, UNL-3), `rootcard-client.js` |
| Android app | `apps/android/` | CLI-9, DEV-4, RC-6, UNL-3, KIT-4, ROT-3 | Keystore unlock, new kit and store key (`Vault.kt`), instance check (`Instance.kt`, `Vault.kt`), Autofill Service and save screen; see [ANDROID.md](ANDROID.md) |

Out of scope: the v2 work, which is not built (passkeys #24, attachments #33 and the rest of the
[v2 milestone](https://github.com/rootcard/rootpass/milestone/3)), and rootcard itself beyond how rootpass uses it.
Sharing (#31) is in v1 but not built yet. The Android app is newer and less tested than the extension.

## Build and test

The commands are in [AGENTS.md](../AGENTS.md). Test vectors are in `spec/vectors/core.json` and per-rule accept and reject vectors in `spec/vectors/reject.json`
(SPEC §16); fuzz targets are in
`fuzz/` (`cargo +nightly fuzz run parsers`, `… server`). The end-to-end browser test (`apps/extension/test/browser.mjs`)
runs setup, unlock, sync between two browsers, conflict copies, device removal, kit and file recovery and import
against a local rootcard host and rootpassd; the variables it needs are at the top of the file. CI runs all of it
against rootcard's dev host at the release the core uses (`.github/workflows/ci.yml`, job `extension`); the fuzz
targets run nightly (`.github/workflows/fuzz.yml`).

## What we most want checked

1. **Two halves.** Can anything open a store with `R` alone, `D` alone, the server's data, or an export file? Is the
   kit path (`K ‖ R`) as strong as the device path? (DEV-5, KIT-3, HED-8, UNL-4)
2. **Rollback and forks.** Can a malicious server make a device accept an older head, a fork, an unsigned epoch or a
   head from another store or identity, through sync, enrollment, kit recovery or an export file? (HED-2, HED-3, ROT-2,
   ROT-4, CLI-8; `sync.js`)
3. **Revocation.** After a device is removed, is everything it can read limited to what it had already seen? (ROT-1,
   AR-P*)
4. **Enrollment.** Can a server or a network attacker substitute a device during enrollment, given the 26-character
   code the user types? (ENR-2…ENR-4)
5. **Domain separation and primitives.** Every label in SPEC §2; no primitive outside rootcard CRY-1; nonce use for
   AES-GCM; the zero-randomness check in the binding.
6. **Parsers.** Heads, bodies, records, export files, import files and server requests from an attacker. (LIM-1,
   CJ-*, EXP-4)
7. **The extension.** CSP and the absence of remote code, what web pages and content scripts can reach (autofill
   messaging in `vault.js`, the fill functions in `autofill.js`), the clipboard clear, idle lock, the instance check at
   unlock ([RC-6]), and where secrets live in memory (AR-P10).
8. **Android.** Keystore use for `D` ([DEV-4]), the Autofill Service's trust in browsers and apps ([CLI-9], AR-P15,
   AR-P16), and the FFI boundary (AR-P17).
9. **Direct sync.** Can the server, a TURN relay or a revoked device take part in a direct connection, or make a
   device adopt something it would refuse from a server? (PER-1…PER-4, T-P24, AR-P21)
10. **Import and TOTP.** The import parser against hostile files (T-P19) and the otpauth parser.
11. **The open questions** in SPEC §17, and the decisions there on strict mode as default and the re-entry interval.

## Rules not covered by a test

Most rules have accept and reject tests or vectors; a test checks that every rule id referenced in the repository is
defined once. These are left to review instead: [CRY-3] (key use counts), [IMP-1] (erasure of what
the core does not hold, AR-P10), [EXP-2] (backup reminder UI), [CNV-4], [SRV-2] (operational).

## What the reviewer gets

- The repository at the commit named in #4, public; no access to anything else is needed. The rootcard repository at
  the release the core uses (`Cargo.lock`) for the dependency.
- The documents above, the test vectors, the fuzz targets and the end-to-end test, all runnable on Linux with the
  commands in [AGENTS.md](../AGENTS.md). A build of each client is on the
  [releases page](https://github.com/rootcard/rootpass/releases).
- The internal reviews below and their status, so that known findings are not reported again.
- A test server, if wanted: `rootpassd` runs locally with no setup ([DEPLOYING.md](DEPLOYING.md)), and the CI job
  `extension` shows how to start it with a rootcard dev host.

What we ask back: a report we can publish in [reviews/](reviews/), with each finding's severity, the rule ids or files
it touches and a way to reproduce it. Anything that could hurt someone using rootpass goes to the owner first, as
[SECURITY.md](../SECURITY.md) says.

## Known weaknesses

Listed so nobody spends time rediscovering them: the accepted risks in THREAT_MODEL.md (AR-P1…), the known gaps in
DECISIONS.md and the open `security` issues, the open review findings in THREAT_MODEL.md section 9, and plaintext
copies the core cannot wipe (AR-P10). Reports go to the
owner as described in the repository's security policy.

## Internal reviews

Internal reviews are in [reviews/](reviews/), made continuously as rootpass changes. So far they are AI reviews, by
Claude Fable 5.2:

- [2026-12-20: passkey + master password as an alternative to rootcard for S1](reviews/2026-12-20-master-password.md) (#50), a concept review
- [2026-12-20: security review of the whole repository at `1fe640b`](reviews/2026-12-20-security-review.md), a code and
  design review: 39 findings, 3 of them high, two of which were fixed with it. The open ones that contradict the
  threat model are listed in [THREAT_MODEL.md](THREAT_MODEL.md) section 9 until they are fixed
- [2026-12-24: security review of the whole repository at `f054793`](reviews/2026-12-24-security-review.md) (version
  0.7.0, with the Firefox extension): nothing urgent; 7 findings, 2 of them low and the rest informational, as #172 to
  #175; the import parsers and the Android screens, read afterwards, gave 3 small ones more, fixed with
  the reading
