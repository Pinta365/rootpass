# rootpass: plan

The spec comes before the code, and no real passwords go in before an external review.

## Decided

| Question | Decision |
|---|---|
| Name and home | rootpass, `rootcard/rootpass`, one monorepo |
| Clients | Chrome/Edge extension (Manifest V3) and Android app |
| Data | Local-first; a server copy is optional per store |
| Server | `rootpassd`, run by another operator than the rootcard home; sees ciphertext only |
| Unlock | rootcard half `R` in `app.rootpass.seed` plus a device half `D` (SPEC §3, §4) |
| Everyday unlock | Passkey with WebAuthn PRF in the extension; biometrics or screen lock through Android Keystore |
| PIN unlock | Deferred until after v1: a 6-digit PIN only holds if a server counts attempts |
| Emergency kit | Requires rootcard (`K ‖ R`, [KIT-3]) |
| Feature level | Comparable to Proton Pass (brief, "Funktioner") |
| License | `MIT OR Apache-2.0` |

## Phases

1. **Spec and threat model.** ← current
   - [x] First draft of `spec/SPEC.md` and `docs/THREAT_MODEL.md`
   - [ ] Owner review of the draft and the open questions (SPEC §17)
   - [ ] Verify WebAuthn PRF from an extension page in Chrome and Edge ([DEV-2], [DEV-3])
   - [ ] `docs/ITEMS.md`: field schemas per item type ([ITM-3])
2. **Core.** `crates/rootpass`: derivations, wraps, heads, items, padding, export; vectors in `spec/vectors/`; fuzz
   targets from the start.
3. **Extension, local mode.** Unlock against rootcard, device setup, items, generator, autofill.
4. **Sync server.** `rootpassd` with rootcard-proof sign-in, device keys, head chain checks, mailbox.
5. **Android app.** The same core through UniFFI, autofill, enrollment by QR.
6. **Rest of v1.** Kit flows, TOTP, passkeys, import, password health.
7. **External review** of spec and core. Then first real use.
8. **v2.** Sharing, secure links, attachments, breach check, SSH and CLI.

## Before first release

- Reserve `rootpass` on crates.io and npm (owner).
- Trusted publishing for crates.io; Chrome Web Store, Edge Add-ons and F-Droid listings (owner).
