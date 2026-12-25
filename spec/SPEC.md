# rootpass specification

Format version **1**. Status: **draft, not externally reviewed** (see [docs/DECISIONS.md](../docs/DECISIONS.md) and the issues).
The core, the server, the extension and the Android app in this repository implement it. Any rule may still change.

This document is the normative definition of rootpass: an end-to-end encrypted password manager whose stores are
unlocked by two independent halves, a secret kept in the user's [rootcard](https://github.com/rootcard/rootcard)
identity and a secret that never leaves the user's device. The threat model is
[docs/THREAT_MODEL.md](../docs/THREAT_MODEL.md).

rootpass builds on the rootcard specification (`rootcard/spec/SPEC.md`, format version 1), cited as `rootcard
[RULE-n]`. Everything rootpass hashes, signs or encrypts uses rootcard's canonical JSON (rootcard §2), byte encodings
(rootcard §3) and primitives (rootcard §4) unchanged.

## Contents

0. [Conventions](#0-conventions)
1. [Overview](#1-overview-informative)
2. [Primitives and domain separation](#2-primitives-and-domain-separation)
3. [The rootcard half](#3-the-rootcard-half)
4. [Devices](#4-devices)
5. [The emergency kit](#5-the-emergency-kit)
6. [Stores and the head](#6-stores-and-the-head)
7. [Items](#7-items)
8. [Unlocking](#8-unlocking)
9. [Enrolling a device](#9-enrolling-a-device)
10. [Revoking a device and rotating the store key](#10-revoking-a-device-and-rotating-the-store-key)
11. [Sync server](#11-sync-server)
12. [Export and import](#12-export-and-import)
13. [Clients](#13-clients)
14. [Limits](#14-limits)
15. [Error codes](#15-error-codes)
16. [Test vectors](#16-test-vectors)
17. [Open questions](#17-open-questions-informative)
18. [Sharing between identities](#18-sharing-between-identities-draft-not-implemented) *(draft)*

---

## 0. Conventions

- **[CNV-1]** The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT and MAY are to be interpreted as described in
  RFC 2119 and RFC 8174 when, and only when, they appear in all capitals.
- **[CNV-2]** Every normative rule has an identifier in square brackets, `[AREA-n]`. Identifiers are stable once the spec
  leaves draft: a removed rule leaves a gap. Tests refer to rules by these identifiers. A rule of the rootcard
  specification is written `rootcard [AREA-n]`.
- **[CNV-3]** Each rule that a verifier checks names the error code (§15) reported when it is violated, written `→ code`.
  Algorithms are numbered steps, checked in order, and an implementation reports the code of the first step that fails.
- **[CNV-4]** `spec/vectors/*.json` are part of this specification (§16).
- Sections marked *(informative)* and notes starting with *Note:* or *Rationale:* are not normative.

Notation follows rootcard §0.1: `‖` is concatenation, `canonical(x)` is canonical JSON, `b64u` is unpadded base64url,
`frame(label, m) = utf8(label) ‖ 0x00 ‖ m`, times are Unix seconds.

### 0.1 Terms

| Term | Meaning |
|---|---|
| **identity** | The user's rootcard identity, named by its account id (rootcard §7.3); or a **password identity**, which has no rootcard identity and is named by an account id of its own ([PW-1]) |
| **home** | The identity's rootcard primary host (rootcard §0.2). It is not trusted with rootpass secrets |
| **rootcard half**, `R` | The first half. 32 random bytes kept in the identity's private data under `app.rootpass.seed` (§3); in a password identity, 32 bytes derived from the master password (§3.1) |
| **device** | One installation of a rootpass client (an extension profile, an Android app install) |
| **device half**, `D` | 32 bytes that exist only on one device and are released only after user verification (§4) |
| **store** | A named collection of items with its own store key. A user has one or more stores. ("Store" rather than "vault", which is rootcard's term) |
| **store key**, `VK` | 32 random bytes; every key of a store is derived from it (§6.3) |
| **epoch** | One generation of a store key. Rotating `VK` starts a new epoch (§10) |
| **head** | The signed, versioned description of a store: who can unlock it and which items it holds (§6) |
| **item** | One entry: a login, a note, a card, an identity, a passkey (§7) |
| **kit** | The emergency kit: a printed 256-bit code that, together with `R`, unlocks every store (§5) |
| **server** | `rootpassd`, an optional sync server that stores heads and items as ciphertext (§11) |

---

## 1. Overview *(informative)*

```
rootcard password ─(rootcard vault fetch, unlock)─► rootcard private data ─► app.rootpass.seed = R
device: passkey PRF / Android Keystore ──────────────────────────────────► D      (never leaves the device)

HKDF(R ‖ D) ─► device box key ─unwrap─► VK          one wrap per enrolled device, in the head
HKDF(K ‖ R) ─► kit box key    ─unwrap─► VK          K = the emergency kit code
VK ─HKDF─► head signing key, body key, item keys
item ─AES-256-GCM(item key, aad = store, epoch, item id, item rev)─► item record
head { epoch, rev, prev, keys: [wraps], body: encrypted index of item hashes } ─Ed25519─► signed head
```

In a password identity the first line is replaced by `master password ─(Argon2id, HKDF)─► R` (§3.1): `R` is stored
nowhere, and everything below it is the same.

No single party can open a store:

- the home, any other rootcard application ([DAT-7] lets every application read every private data key) or anyone who
  guesses the rootcard password learns `R` and nothing else;
- a stolen device holds `D` behind user verification, and in strict mode not even `R` (§8.2);
- the server holds ciphertext and public keys only.

Everything a store holds lives on each device, encrypted, and works offline. The server is an optional copy in the same
format, and an export file is a third (§12). The head chain (`rev`, `prev`) and a signature by a key that only holders of
`VK` can derive let every device detect a server that rolls back, drops or reorders changes.

---

## 2. Primitives and domain separation

- **[CRY-1]** rootpass uses exactly the primitives of rootcard [CRY-1], with rootcard's strict Ed25519 verification
  (rootcard [CRY-3]), its X25519 all-zero check (rootcard [CRY-4]), its HKDF convention (rootcard [CRY-5]) and its
  AES-256-GCM rules (rootcard [CRY-7]: a fresh random 96-bit nonce for every encryption, ciphertext followed by the
  16-byte tag). rootpass runs Argon2id (rootcard [CRY-6]) in one place only, to derive `R` of a password identity
  ([PW-2]); every other password hashing happens inside rootcard.
- **[CRY-2]** Ed25519 seeds that rootpass derives follow rootcard [CRY-9]: a derivation whose output has a zero first
  byte is retried by the rule that defines it (§4.2 and §6.3 state how).
- **[CRY-3]** No AES-256-GCM key is used for more than 2³² encryptions. Item keys are per item and epoch (§7.2); the body
  key is per epoch and the head `rev` bounds its use ([HED-4]).
- **[DS-1]** Every hash (except the item record hash of [ITM-1]), signature, key derivation and authenticated-data input is framed as in rootcard [DS-1] with a
  label of the form `rootpass/<purpose>/v<n>`. rootpass never uses a `rootcard/` label, and rootcard never uses a
  `rootpass/` label, so no signature or ciphertext of one can be taken for the other.
- **[DS-2]** The labels of format version 1 are exactly these. `LABELS` in `crates/rootpass` lists the same set, and the
  test suite checks that it matches this table.

  | Label | Used for | Section |
  |---|---|---|
  | `rootpass/device/box/v1` | Device box key from `R ‖ D` | §4.2 |
  | `rootpass/device/auth/v1` | Device auth key from `R ‖ D` | §4.2 |
  | `rootpass/device/cache/v1` | Key that caches `R` on a device under `D` | §8.1 |
  | `rootpass/device/prf/v1` | WebAuthn PRF input | §4.1 |
  | `rootpass/seed/pin/v1` | A device's pin of `R` | §3 |
  | `rootpass/seed/password/v1` | `R` of a password identity from its master password | §3.1 |
  | `rootpass/kit/check/v1` | Checksum of the written kit code | §5.1 |
  | `rootpass/kit/box/v1` | Kit box key from `K ‖ R` | §5.2 |
  | `rootpass/kit/auth/v1` | Kit auth key of a password identity from `K ‖ R` | §5.2 |
  | `rootpass/wrap/v1` | Wrapping `VK` to a device or the kit | §6.4 |
  | `rootpass/head/v1` | Hash of a head, and the signature on it | §6.2 |
  | `rootpass/head/key/v1` | Head signing key from `VK` | §6.3 |
  | `rootpass/rotate/v1` | The old head key's signature on a new epoch | §10 |
  | `rootpass/body/key/v1` | Body key from `VK` | §6.3 |
  | `rootpass/body/v1` | Authenticated data of the head body | §6.5 |
  | `rootpass/item/key/v1` | Item key from `VK` | §7.2 |
  | `rootpass/item/v1` | Authenticated data of an item | §7.2 |
  | `rootpass/enroll/key/v1` | Key from an enrollment code | §9 |
  | `rootpass/enroll/v1` | Authenticated data of an enrollment request | §9 |
  | `rootpass/enroll/mailbox/v1` | Mailbox name from an enrollment code | §11.3 |
  | `rootpass/server/login/v1` | A device's answer to a server login challenge | §11.2 |
  | `rootpass/server/delete/v1` | A signed request to delete a store at the server | §11.3 |
  | `rootpass/server/register/v1` | A signed registration of a password identity's device | §11.2 |
  | `rootpass/server/forget/v1` | A signed request to delete a password identity's data at the server | §11.3 |
  | `rootpass/server/remove/v1` | A signed request to remove a device at the server | §11.2 |
  | `rootpass/export/v1` | Reserved and unused: there is no password-protected export (§17 question 6) | §12 |
  | `rootpass/peer/signal/v1` | A device's signal for direct sync | §11.5 |
  | `rootpass/share/box/v1` | Share box key from `share_secret` (draft) | §18.1 |
  | `rootpass/share/sign/v1` | Share sign key from `share_secret` (draft) | §18.1 |
  | `rootpass/share/fingerprint/v1` | Fingerprint of a share key set (draft) | §18.1 |
  | `rootpass/share/commit/v1` | Commitment to a box key in a shared body (draft) | §18.2 |
  | `rootpass/share/wrap/v1` | Wrapping `VK` to a member (draft) | §18.2 |
  | `rootpass/share/roster/v1` | The owner's signature on a shared store's roster (draft) | §18.3 |
  | `rootpass/server/member/v1` | A signed change of a shared store's member list at the server (draft) | §18.4 |

---

## 3. The rootcard half

- **[S1-1]** **Two sources.** An identity gets its first half `R` from exactly one of two sources: the rootcard vault
  of a rootcard identity (this section), or a master password (§3.1). The source is chosen once, when the identity's
  first store is created, and never changes: there is no conversion in place, since the account id is part of every key
  derivation, wrap and signature. A user who wants the other source sets up a new identity and moves the items with an
  export and an import (§12). Every client knows both sources, whichever it can create. A client that can create both
  preselects the master password and asks for the rootcard host, handle and password only once the user picks rootcard.
- **[S1-2]** **The account id tells the source.** A rootcard identity's account id is 52 characters of rootcard's base32
  (rootcard [ID-3]); a password identity's is `U` followed by 26 ([PW-1]). `U` is not in that alphabet and the lengths
  differ, so no id is both. A client or server decides the source from the id and from nothing else, and applies only
  the rules of that source: a rootcard proof is never accepted for a password identity, and a master password is never
  asked for a rootcard identity. Any other form → `bad_field`.

The rules [RC-1]–[RC-7] apply to rootcard identities.

- **[RC-1]** `R` is 32 bytes from a secure random generator. It is stored in the identity's rootcard private data under
  the key `app.rootpass.seed` as `{ "v": 1, "seed": "<b64u 32 bytes>" }` (rootcard [DAT-4], [VLT-7]). There is one `R`
  per identity, shared by all its stores. → `bad_seed` if the value has another shape.
- **[RC-2]** A client obtains `R` by unlocking the identity's rootcard vault: with the rootcard password, it fetches the
  vault from the home (rootcard [FET-1]) or takes it from its own storage, and unlocks it (rootcard [VLT-8]). The
  rootcard password is typed only into the rootpass client itself, never into a page that a server delivers ([CLI-2]).
- **[RC-3]** If the private data has no `app.rootpass.seed`, the client generates `R`, logs in at the home (rootcard
  [LGN-1]) and stores it with a data update (rootcard [HST-12] case 1). It MUST NOT overwrite an existing
  `app.rootpass.seed`.
- **[RC-4]** **Pinning.** Each device records `pin(R) = SHA-256(frame("rootpass/seed/pin/v1", R))`
  when it is enrolled. Whenever a client reads `R` again from the rootcard vault, a value with another pin is rejected →
  `seed_changed`, and the client tells the user that the rootcard data was changed outside rootpass. It never replaces
  its `R`.
- **[RC-5]** **Seed missing after a new instance.** A rootcard `fresh` instance (rootcard [KT-3]) does not carry private
  data over. When an enrolled, unlocked device finds no `app.rootpass.seed` in the current instance, it offers to write
  its `R` back ([RC-3] with its own `R`), after the user confirms. Without such a device and without `R` the stores
  cannot be opened (THREAT_MODEL.md AR-P5). The device finds this only after the rootcard password for the new instance
  ([RC-6]); it checks the cached `R` against its pin ([RC-4]) and tells the user to confirm only a new instance they
  made themselves, since anyone who holds the identity's current password receives `R`. Until it is written back, the
  device is not confirmed for the new instance and asks again at the next unlock. A device in strict mode keeps no `R`
  and cannot restore it.
- **[RC-6]** **Instance changes.** A client stores the newest rootcard log it has verified for the identity (rootcard
  [VER-4]). When it sees a newer instance than the one its device was last confirmed in, it requires the rootcard
  password again (it re-reads `R`, checks the pin, and confirms the device at the server, [SRV-4]) before it unlocks.
  A `restore` or `revoke` instance (rootcard [KT-3], [KT-8]) carries `R` over, so nothing else changes.
- **[RC-7]** `R`, the rootcard password, the rootcard vault key and the account seed are erased from memory as soon as
  the client has derived what it needs ([IMP-1]). A client keeps the account key only while it needs to sign a rootcard
  login or proof.

### 3.1 The master password

A password identity needs no rootcard identity and no home. Its first half is derived from a password that only the
user knows; the second half `D` (§4) and everything from §4 on are unchanged. THREAT_MODEL.md T-P26 and AR-P27 weigh it
against a rootcard identity.

- **[PW-1]** **Account id.** The first device draws 16 bytes `s` from a secure random generator; the account id is `U`
  followed by the 26 characters of rootcard's base32 of `s`, in strict form (one written form per id). It is not secret.
  A further device needs it before it can derive anything: the user reads it from an enrolled device or from the kit,
  where the client prints it. A client accepts it typed case-insensitively, with spaces and hyphens, and with the
  substitutions of rootcard §3.2.
- **[PW-2]** **Derivation.**
  ```
  a = Argon2id(UTF-8(NFC(password)), s, m = 65536, t = 3, p = 1)          rootcard [CRY-6], [LCK-7]
  R = HKDF(a, "", frame("rootpass/seed/password/v1", canonical({ "account": account })))
  ```
  The parameters are fixed by the label's version: other parameters are another label. → `bad_field` for a rootcard
  account id
- **[PW-3]** **Password rules** (rootcard [LCK-8]): at least 12 Unicode scalar values after NFC and at most 1 024 UTF-8
  bytes → `weak_password`. A client SHOULD suggest a passphrase. When an identity is created, the master password is
  the first thing the client asks for, and it is typed twice and compared before anything is derived or stored; this
  replaces the retyping of two kit groups ([KIT-2]).
- **[PW-4]** **Nothing tests a guess without a second secret.** `R` and the master password are never stored. No value
  derived from `R` alone, or from the password alone, is stored in the clear or sent: a password identity has no
  `pin(R)` in a device's storage ([RC-4] does not apply) and registers no key at a server that `R` alone derives
  ([SRV-21]). A typed password is checked only through a secret the attacker would also need: by unwrapping with
  `R ‖ D` ([HED-8]) or `K ‖ R` ([KIT-3]), or by comparing the derived `R` in constant time with the copy cached under
  `D` ([UNL-1]). `pin(R)` exists in two places only, both encrypted: in the store body, under the store key
  ([HED-6]), and in an enrollment request, under the 128-bit enrollment code ([ENR-3]).
- **[PW-5]** **A mistyped password on a new device.** A new device derives `R` from what the user typed, so a typing
  error would enroll a device with another `R`. Each store body of a password identity therefore holds `pin(R)`
  ([HED-6]), the enrollment request carries the applicant's `pin(R)` ([ENR-3]), and an approver adds the device only if
  the two are equal → `seed_changed`.
- **[PW-6]** **No reset.** Nobody can reset a master password. A forgotten one is final once no device caches `R`
  (THREAT_MODEL.md AR-P27); a device in everyday mode keeps opening its stores, so the client asks for the password at
  the re-entry interval ([UNL-3]) to keep it in the user's memory. A user who knows the password can change it (§3.2).
- **[PW-7]** [RC-1]–[RC-6] do not apply to a password identity: there is no private data, no instance and no log.
  [RC-7] does: `R` and the master password are erased as soon as the client has derived what it needs ([IMP-1]).

### 3.2 Changing the master password

A new master password gives the identity a new first half `R'` under the same account id. Every device's keys
([DEV-5]) and the kit ([KIT-3], [KIT-5]) are derived from `R`, but only a device itself can derive its own keys, since
only it has its `D`. So the device where the user changes the password replaces its own keys and the kit and rotates
the store key; every other device replaces its own keys when it is next unlocked. Until then each device opens the
stores with the keys it has: no device is locked out at any step, an interrupted change is resumed, and the old
password opens nothing written after the change except together with the `D` of a device that has not been unlocked
since. THREAT_MODEL.md T-P28 and AR-P30.

- **[PW-8]** **Starting a change.** On a device where every store of the identity is open. With sync on, the device
  syncs first and starts only if it then holds the newest head of each store (in `copy` mode, the server's). The user
  types the current master password, whose `R` must equal the `R` that opened the device's entry → `wrong_password`,
  and the new one twice ([PW-3]) → `weak_password`; a new password that gives the same `R` → `bad_field`. The client
  draws a new kit code `K'` ([KIT-1]; a new one while [KIT-5] finds the auth seed unusable), shows the kit with the
  account id and the user confirms that it is saved ([KIT-2]). Nothing has changed so far: cancelling leaves
  everything as it was, and the kit shown is void.
- **[PW-9]** **Change record.** Before it writes anything else, the device stores a change record encrypted under its
  cache key ([UNL-1]): `R`, `R'`, and on the device that made the change the kit's `box` and `auth` public keys (never
  `K'`). From then on the device derives its keys from both halves ([DEV-5]) and opens each head with whichever of
  them its entry needs ([HED-8]), so every later step can be repeated after an interruption. A device in strict mode
  ([UNL-2]) keeps the record too, until the change is complete ([PW-12]); it is the only time such a device keeps an `R`.
- **[PW-10]** **The password head.** The device that made the change writes, for each store whose body holds
  `pin(R)`, one head that rotates the store key ([ROT-1], with no device revoked) and in the same head: wraps the new
  `VK` for its own entry to its new `box` (from `R' ‖ D`) and lists its new `box` and `auth` in its body entry (same id,
  label, `by` and `added`); wraps it for the kit to the new kit `box` and lists that in `kit` with the time; and sets
  `seed` to `pin(R')`. Every other device's entry is wrapped to the `box` its body entry lists, so those devices open
  the new epoch with the keys they have. The old kit is in no head of the new epoch ([KIT-4]).
- **[PW-11]** **Rekeying the other devices.** A device whose entry opens with an `R` whose pin is not the body's
  `seed` learns that the password was changed elsewhere. Before it shows the vault it asks for the new master password,
  saying that it was changed on another device, derives `R'` and checks `pin(R')` against `seed` in constant time →
  `wrong_password`. It stores a change record ([PW-9], without a kit) and writes a head (`rev + 1`, the same epoch) that
  wraps `VK` afresh to its new `box` ([HED-9]) and lists its new `box` and `auth` in its body entry. The user may
  postpone this: the device then keeps working with its old keys and asks again at every unlock. In strict mode, a
  typed password that does not open the device's entry may be the new one: the client says so and asks for the
  previous password once, opens with it, and takes the first as `R'` if its pin is `seed`.
- **[PW-12]** **At the server, and completion.** Once a head that lists the device's new keys is agreed ([CLI-8]: in
  `copy` mode accepted by the server; in `direct` mode or on a device that does not sync, written), the device
  replaces its own `auth` key at the server ([SRV-22]: `POST /v0/devices` with its own id and its new `auth`, signed by
  its registered key), and the device that made the change then sets the new kit `auth` key (`PUT /v0/kit`). While it
  holds a change record, a device signs in with its new `auth` key and, if the server answers 401, with its old one;
  only when both are refused is the sign-in refused ([CLI-13]). The change is complete on the device when each store's
  newest head lists its new keys with `seed` = `pin(R')` and the server has both keys; it then caches `R'` instead of
  `R` (in everyday mode) and keeps the old `R` in the record for the re-entry interval ([UNL-3]) so that heads written
  before it learned of the change still open; in strict mode it erases the record at once.
- **[PW-13]** **Changes that meet.** A head that overtakes a change in progress ([CLI-8]) is handled by its `seed`:
  - still `pin(R)` (an edit on another device): the device merges as usual and writes the password head or its rekey
    head again on top;
  - `pin(R')`: the change is already in it; the device only rekeys itself if its entry still needs the old keys;
  - another pin: another change won. The device drops its own: it tells the user that the master password was
    changed on another device at the same time and that the kit it just showed is void, and continues as in [PW-11]
    with the winning password. A device that already set its kit `auth` key at the server (possible only in `direct`
    mode) asks the user to make a new kit ([KIT-4]) once it has the winning password.
  A head whose own entry needs keys the device no longer has (an export file or a peer's copy from before the change)
  opens only after the user types the master password it was written under. In `direct` mode, a device that still
  keeps its old `R` ([PW-12]) sends each signal twice, signed with its new and its old `auth` key
  ([PER-1]), so that a peer that has not yet received the change still verifies one of them.
- **[PW-14]** **Only the current password makes a kit or enrolls.** A new kit ([KIT-4]) is made only with the `R`
  whose pin is the body's `seed`, so a device that has not rekeyed asks for the new password first. A new device that
  typed the old password is refused by the approver ([PW-5]) → `seed_changed`, and the kit made at the change opens
  only with the new password ([KIT-3]).

---

## 4. Devices

### 4.1 The device half

- **[DEV-1]** Each device has a **device id**, 16 random bytes written `b64u`, and a device half `D` of 32 bytes. `D`
  MUST be obtainable only on that device and only after **user verification** (biometrics, a device PIN or screen lock,
  or a security key with its PIN). It is never written to storage in the clear, never synced and never exported.
- **[DEV-2]** **Extension.** `D` is the output of the WebAuthn PRF extension (`prf`, from `hmac-secret`) of a passkey
  created for the device, with `userVerification: "required"` and the evaluation input `first =
  SHA-256(frame("rootpass/device/prf/v1", canonical({ "account": …, "device": … })))`. The PRF output is used as `D`
  directly. It MAY be evaluated when the passkey is created or with an assertion; either way a client MUST check that
  the authenticator reported user verification in that same ceremony.
- **[DEV-3]** **Extension fallback.** Where PRF is unavailable, a client MAY generate `D` at random and store it
  encrypted under a non-extractable WebCrypto AES-GCM key kept in IndexedDB. This has no user verification and protects
  only against copying the profile's files; such a device is marked `weak` in the head body ([HED-6]) and the client
  shows it as weaker everywhere it lists devices.
- **[DEV-4]** **Android.** `D` is 32 random bytes stored encrypted under an Android Keystore AES-256-GCM key that is not
  exportable, requires user authentication for every use (`setUserAuthenticationParameters(0, BIOMETRIC_STRONG |
  DEVICE_CREDENTIAL)`) and is invalidated on new biometric enrollment. StrongBox is used where the device has it.

### 4.2 Device keys

**[DEV-5]** From `R` and `D`, for the identity `account` and the device id `device`:
```
ctx         = canonical({ "account": account, "device": device })
box_secret  = HKDF(R ‖ D, "", frame("rootpass/device/box/v1",  ctx))     X25519 secret → device "box"
auth_seed   = HKDF(R ‖ D, "", frame("rootpass/device/auth/v1", ctx))     Ed25519 seed  → device "auth"
```
If `auth_seed` is unusable (rootcard [CRY-9]), the device draws a new device id and derives again, before it is
enrolled.

- **[DEV-6]** The device's public keys are `box` (`x25519:`) and `auth` (`ed25519:`). Neither can be computed from `R`
  alone or from `D` alone. `auth` is registered at the server ([SRV-4]). `box` is **confidential**: it appears only
  inside encrypted bodies ([HED-6]) and encrypted enrollment requests ([ENR-3]), never in the clear ([HED-12]).
- **[DEV-7]** **The passkey's relying party.** In Chrome and Edge it is the extension's own origin. Firefox lets an
  extension use only a domain it has host permission for, so there it is `passkey.rootpass.56k.guru`, a name of
  rootpass's own that has no DNS record and serves no page, now or later: a page there could ask for the passkey. The
  extension requests host permission for that name and no other. The name never changes, since the passkeys are bound to
  it; if Firefox comes to accept an extension's own origin, new devices MAY use that and existing ones keep this name.

---

## 5. The emergency kit

### 5.1 Written form

- **[KIT-1]** The kit code `K` is 32 bytes from a secure random generator. It is written like a rootcard recovery key
  (rootcard §6.1): the 52 characters of Crockford base32 of `K`, then `check`, the first 4 characters of Crockford base32
  of `SHA-256(frame("rootpass/kit/check/v1", K))`; these 56 characters in 14 groups of four separated by `-`, prefixed
  `RP1-`. A client accepts it
  case-insensitively with the substitutions of rootcard §3.2 and rejects a bad checksum → `bad_kit`.
- **[KIT-2]** The kit is created at setup, shown once as text that the user writes down or prints, and confirmed by
  retyping two groups chosen at random, numbered as the kit is written (`RP1` is group 1 and never asked). In a password identity the kit also states the account id ([PW-1]), and the user confirms that
  it is saved instead of retyping groups, since the master password was confirmed at the start ([PW-3]). There the
  kit and the master password are everything ([KIT-3]): the client says so at setup and on the kit itself, and tells
  the user to keep the kit apart from anything that holds the password and never to write the password on it. It is the
  only way back when every device is lost (§8.3). A client that can print offers to print the kit as a sheet of its
  own, with the same advice on it, and tells the user not to save it as a file. No client writes the kit to a file: a
  file is copied by backups and sync tools and can sit beside what holds the password. The kit SHOULD be stored apart
  from the rootcard recovery card, since the kit alone opens nothing but together with a rootcard password it opens everything
  ([KIT-3]).

### 5.2 Kit key

- **[KIT-3]** `kit_secret = HKDF(K ‖ R, "", frame("rootpass/kit/box/v1", canonical({ "account": account })))`, an X25519
  secret whose public key is the kit `box`. The kit box is the same for every store of the identity. Unlocking with the
  kit needs `K`, `R` (the rootcard password) and a copy of the store.
- **[KIT-5]** **Kit auth key (password identities).** `kit_auth_seed = HKDF(K ‖ R, "", frame("rootpass/kit/auth/v1",
  canonical({ "account": account })))` is an Ed25519 seed whose public key is the kit `auth`. A device registers it at
  the server whenever it sets a kit ([SRV-22]), so that a device recovering with the kit can register itself
  ([SRV-21]). It needs both `K` and `R`, like the kit box, and unlike the kit box it is not confidential. An unusable
  seed (rootcard [CRY-9]) → `bad_key`, and the client draws a new `K`.
- **[KIT-4]** A new kit (after loss or exposure) replaces the kit wrap in every store and, if the old kit may be
  exposed, rotates every store key (§10). Since a lost kit may be found, clients rotate on every replacement: the new
  kit is wrapped for the new epoch only, so the old kit opens nothing written after it. Making a new kit needs `R`
  from the rootcard vault (the rootcard password), checked against the device's pin ([RC-4]), or in a password
  identity the `R` whose pin is the body's `seed` ([PW-14]), and the kit is confirmed
  as at setup ([KIT-2]). A replacement made offline or overtaken by another device's head is made again on top of the
  newer head ([CLI-8]). While it waits, the device keeps only a mark that a kit is pending, written with the head that
  holds the new kit; the new kit box is taken from that head's body when it is made again, so it is never stored
  outside an encrypted body ([HED-12]).

---

## 6. Stores and the head

### 6.1 Structure

```
Head {
  "v": 1,
  "account": "<rootcard account id>",
  "store":   "<b64u 16 random bytes>",
  "epoch":   e,                                   1 … 2^32, increases by one at each store key rotation (§10)
  "rev":     n,                                   1 … 2^32, increases by one at every change, across epochs
  "prev"?:   "<b64u SHA-256 of the previous head>",          absent only at epoch 1, rev 1
  "key":     "ed25519:<head key of this epoch>",
  "rotated"?: { "prev_key": "ed25519:…", "from": "<b64u>", "sig": "<b64u>" },   [ROT-2]; present iff epoch > 1
  "keys": [ { "id": "<device id>", "kind": "device", "wrap": Wrap },     one per enrolled device
            { "id": "kit", "kind": "kit", "wrap": Wrap } ],               zero or one
  "body":    { "nonce": "<b64u 12 bytes>", "ct": "<b64u AES-256-GCM(body key, padded body) ‖ tag>" },
  "sig":     "<Ed25519.sign(head key, frame("rootpass/head/v1", head without sig))>"
}
Wrap { "epk": "x25519:<ephemeral key>", "nonce": "<b64u 12 bytes>", "ct": "<b64u 48 bytes>" }
```

### 6.2 Hash, signature and chain

- **[HED-1]** The hash of a head is `SHA-256(frame("rootpass/head/v1", head))`, over the whole head including `sig`.
- **[HED-2]** `verify_head(head, previous, epochs)` performs, in order: size ([LIM-1]) → `too_large`; schema (rootcard
  [CJ-11]) → `bad_field`, `unsupported_version`, where `prev` is absent exactly when `epoch = 1` and `rev = 1`,
  `rotated` is present exactly when `epoch > 1`, and `rev ≥ epoch`; the key list is valid ([HED-5]) → `bad_keys`;
  `account` equals the expected identity → `account_mismatch`; `store` equals the expected store → `store_mismatch`.
  Then, if the verifier holds a `previous` head of the store and the head differs from it:
  1. `rev ≥ previous.rev` → `stale`; `rev ≠ previous.rev`, and if `rev = previous.rev + 1` then `prev` is the hash of
     `previous` → `fork`.
  2. `epoch ≥ previous.epoch`, and the verifier follows the epochs from `previous.epoch` to `epoch` with the epoch
     records ([ROT-4]; the head's own `rotated` for its epoch), each of which verifies against the key before it
     ([ROT-2]); the key reached equals `key` → `bad_rotation`. If the head is the first of a new epoch directly after
     `previous`, `rotated.from` is the hash of `previous` → `bad_rotation`.

  Finally `sig` verifies strictly with `key` → `bad_signature`.

  *Note:* a head more than one `rev` ahead is accepted without its intermediate heads: within an epoch only holders of
  `VK` can sign, and across epochs the epoch records carry the authority. The server keeps only the newest head.
  Such a head is not shown to extend `previous`: it may lack changes made after `previous` ([CLI-8]).
- **[HED-3]** **Monotonicity.** Every party that stores a head (each device, the server) keeps the newest one it has
  verified and replaces it only with one that verifies against it ([HED-2] with `previous` = the stored head): it
  never moves backwards (`stale`) and never switches to a fork (`fork`).
- **[HED-4]** A head with `rev` 2³² cannot be extended; the client rotates the store key first (§10), which does not
  reset `rev`. *Note:* `rev` 2³² is unreachable in practice; the rule bounds the body key's use ([CRY-3]).

### 6.3 Keys derived from the store key

**[HED-7]** For the store `store` and the epoch `e`:
```
ctx        = canonical({ "account": account, "epoch": e, "store": store })
head_seed  = HKDF(VK, "", frame("rootpass/head/key/v1", ctx))      Ed25519 seed → "key"
body_key   = HKDF(VK, "", frame("rootpass/body/key/v1", ctx))      AES-256-GCM key
```
If `head_seed` is unusable (rootcard [CRY-9]), the creator of the epoch draws a new `VK`.

*Rationale:* the head is signed with a key that only holders of `VK` can derive, so the server, the home and anyone who
can sign in to the server cannot write a head that devices accept. A signature rather than a MAC lets the server check
it too ([SRV-6]), so that it refuses writes from parties without `VK`.

### 6.4 Keys and wraps

- **[HED-5]** `keys` holds 1 to 32 entries with unique ids: zero or one entry of `kind` `kit` with id `kit`, and one
  entry of `kind` `device` per enrolled device, whose id is a device id. There is at least one device entry. → `bad_keys`
- **[HED-8]** **Wrapping** `VK` to an entry with box public key `B`, for the store `store`, the epoch `e` and the entry
  id `id`, is rootcard [LCK-9] with its own label and context:
  ```
  e_k = 32 random bytes; E = X25519 public key of e_k  → wrap.epk
  s   = X25519(e_k, B)                                    fails on all-zero output
  wk  = HKDF(s, E ‖ B, frame("rootpass/wrap/v1", canonical({ "account": …, "epoch": e, "id": id, "store": store })))
  wrap.ct = AES-256-GCM(wk, wrap.nonce, VK, aad = empty)  48 bytes
  ```
  **Unwrapping** with the secret `b` (whose public key `B` the unwrapping party computes itself): compute `s` →
  `bad_key`; derive `wk`; decrypt → `unlock_failed`; the result is 32 bytes → `unlock_failed`; the head key derived
  from it ([HED-7]) equals the head's `key` → `unlock_failed`; the body decrypts ([HED-10]) and lists the entry with
  box `B` (`devices[id].box`, or `kit.box`) → `unlock_failed`.
- **[HED-9]** A wrap is created fresh whenever its entry is added, its device changes its keys ([PW-10], [PW-11]) or
  the epoch changes. Wraps are never copied between
  epochs or stores.

### 6.5 Body

- **[HED-6]** The body is the store's encrypted index:
  ```
  Body { "v": 1,
         "name": "<1–64 characters>",
         "devices": { "<device id>": { "label": "<1–64 characters>", "box": "x25519:…", "auth": "ed25519:…",
                                       "by": "<device id that added it>" | "kit", "weak"?: true, "added": t }, ... },
         "kit"?:    { "box": "x25519:…", "added": t },
         "items":   { "<item id>": { "rev": r, "hash": "<b64u SHA-256 of the item record>" }, ... },
         "folders"?: { "<folder id>": { "name": "<1–64 characters>" }, ... },
         "seed"?:   "<b64u pin(R)>" }
  ```
  `seed` is present in the stores of a password identity and only there ([PW-5]) → `bad_body`.
  Every device in `keys` has an entry in `devices` and no other device does; `kit` is present if and only if `keys`
  has a kit entry; every `box` and `auth` is a valid key of its type (rootcard [KEY-1]–[KEY-3]) → `bad_body`.
- **[HED-12]** **Box keys are confidential.** Anyone who knows a device's or the kit's `box` could wrap a store key of
  their own choosing to it and offer a store that the device would open. Box keys therefore appear only inside bodies
  and encrypted enrollment requests, and a client never sends one in the clear. In addition, a device that finds a store
  it has not held before (at the server or in an export) opens it only after the user confirms, showing the store's
  name and which device created it, except during enrollment ([ENR-4]) or a kit unlock ([UNL-4]), when the user
  expects the stores to appear. THREAT_MODEL.md T-P11.
- **[HED-10]** The body's canonical form is padded ([PAD-1]) and encrypted as `body.ct = AES-256-GCM(body_key,
  body.nonce, padded, aad)` with `aad = frame("rootpass/body/v1", head without body and sig)`. A failed tag or a
  malformed body → `bad_body`.
- **[HED-11]** A device accepts a store's items only as listed in the body of the newest head it has verified: an item
  record whose hash does not match its entry → `bad_item`, a listed item that the source cannot supply → `incomplete`.
  An item that is not listed does not exist.

### 6.6 Padding

- **[PAD-1]** A plaintext `p` (the canonical bytes of a body or an item) is padded to `be32(len(p)) ‖ p ‖ 0x00…`, of the
  smallest size in the sequence 512, 1 024, 2 048, … (powers of two) that holds it, up to the limit of what is padded
  ([LIM-1]) → `too_large`. Unpadding checks that the size is in the sequence and within the limit, that the length
  fits, that the size is the smallest that holds it (so one plaintext has one padded form), and that every padding
  byte is zero → `bad_padding`.
  *Note:* padding hides lengths within a size class; the number of items and when they change are visible to whoever
  stores the store (THREAT_MODEL.md AR-P3).

---

## 7. Items

### 7.1 Record

```
ItemRecord { "v": 1, "store": "<store id>", "epoch": e, "id": "<b64u 16 random bytes>", "rev": r,
             "nonce": "<b64u 12 bytes>", "ct": "<b64u AES-256-GCM(item key, padded item) ‖ tag>" }
```

- **[ITM-1]** An item's `rev` starts at 1 and increases with every change of the item. The record's hash, listed in the
  body ([HED-6]), is `SHA-256(canonical(record))`. This hash is the one input not framed as [DS-1] says: changing it
  would change every stored body. It needs no label, because it is only ever compared with a hash listed in a body that
  the head signature covers, the record it hashes is a fixed JSON object (`v`, `store`, `epoch`, `id`, `rev`, `nonce`,
  `ct`) that nothing else in rootpass or rootcard hashes, and a collision would need SHA-256 broken.

### 7.2 Encryption

**[ITM-2]**
```
item_key = HKDF(VK, "", frame("rootpass/item/key/v1", canonical({ "account": …, "epoch": e, "id": id, "store": store })))
ct       = AES-256-GCM(item_key, nonce, padded item, aad = frame("rootpass/item/v1", record without nonce and ct))
```
A failed tag → `bad_item`. Each encryption uses a fresh nonce.

### 7.3 Contents

- **[ITM-3]** The decrypted item has the schema `{ "v": 1, "type": <type>, "created": t, "modified": t, "folder"?:
  "<folder id>", "favorite"?: true, "fields": { … } }` (`favorite` is accepted for items of earlier clients and ignored,
  [FLD-8]), with `type` one of `login`, `note`, `card`, `identity`,
  `ssh_key`, `pki_key`, `passkey`, and `share_key` and `contact`, which are reserved for sharing (§18, a draft). The
  fields of each type are defined in [docs/ITEMS.md](../docs/ITEMS.md) (rules [FLD-1]–[FLD-5]), which is
  normative. Unknown types and fields are kept and synced unchanged but not shown. → `bad_item`
  for a schema error.
- **[ITM-4]** A `login` item's addresses are a list of `{ "url": "<absolute https URL, or http for a saved http site>",
  "match": "origin" | "site" }`. `origin` (the default) matches scheme, host and port exactly; `site` also matches any
  `https` page whose host has the same registrable domain as the address's, by the Public Suffix List the core ships
  (`crates/rootpass/data`, both its ICANN and private sections, with the list's version line; `site::site_of`), port
  aside. A `site` address that is not `https`, or whose host has no registrable domain of its own (an IP address, a
  public suffix such as `github.io`), matches as `origin`, never more widely; a client that cannot reach the core's list
  does the same. Autofill uses only these rules ([CLI-5]). A login holds at most 32 addresses and fills on any of them.
  There is no implicit `www` rule: `https://www.example.com` and `https://example.com` are different origins, and a
  user who signs in on both saves both addresses, which every client's editor lets the user enter. Every address is
  `origin` unless the user writes it as a whole-site address: in the editors, a line starting with `*.` (as in
  `*.example.com`, also after `https://`), which must be `https` and have a registrable domain of its own, or the
  editor refuses it with a message; the editors show a `site` address the same way. Imports and saved logins ([CLI-9],
  [CLI-11]) are always `origin`, and saving looks for a login by its exact origin. *Decided (2026-12-21, #38):* the
  core ships a pinned list, refreshed with `scripts/update-psl.py` before each release, and `site` is opt-in per
  address. It fills on hosts of the domain the user never signed in to, and a list that has gone stale can miss a new
  private suffix, so the choice stays explicit (THREAT_MODEL.md T-P29, AR-P31).
  An address the user types without a scheme (`npmjs.org`, `example.com:8443`) is stored with `https://`; any other
  scheme is refused with a message, never silently.
- **[ITM-5]** Values are displayed only as text and never interpreted as HTML, script or a URL to load without the
  user's action (compare rootcard [DAT-8]).

---

## 8. Unlocking

### 8.1 Everyday unlock

In a password identity, "read `R` from the rootcard vault" below means "derive it from the master password ([PW-2])",
there is no pin and no rootcard log, and a wrong password shows as `unlock_failed` in step 4 or, where a cache exists,
as a derived `R` that differs from the cached one ([PW-4]). A device that holds a change record ([PW-9]) derives keys
from each `R` it holds and opens each head with the one its entry needs; at a re-entry ([UNL-3]) it also accepts the
new password of a change made elsewhere, checked against the body's `seed` ([PW-11]).

**[UNL-1]** A device unlocks in this order:
1. Obtain `D` with user verification ([DEV-2]–[DEV-4]). The unlock that a user starts from the last step of setup MAY use
   the `D` that setup obtained, so that the authenticator is not asked for again seconds later. Setup then keeps `D` (not
   `R`) in memory until that unlock takes it, once, and erases it after the idle time without use and at a lock
   ([CLI-3]). In strict mode ([UNL-2]) it is never kept.
2. Obtain `R`: decrypt the device's cached copy with `cache_key = HKDF(D, "", frame("rootpass/device/cache/v1",
   canonical({ "account": …, "device": … })))` (AES-256-GCM, aad = empty), or, in strict mode or when no cache exists,
   read it from the rootcard vault ([RC-2]) and check its pin ([RC-4]) → `seed_changed`.
3. If online, fetch the identity's newest rootcard log and apply [RC-6].
4. For each store: take the newest head the device holds ([HED-3]), derive the device box secret ([DEV-5]), unwrap `VK`
   from the device's entry ([HED-8]) → `not_enrolled` if the entry is absent, decrypt the body ([HED-10]).
5. Erase `R` and `D` from memory. Keep `VK` (and keys derived from it) only while the store is unlocked.

### 8.2 Strict mode

- **[UNL-2]** In **strict mode** the device keeps no cached `R`: every unlock reads `R` from the rootcard vault with the
  rootcard password. A stolen device then holds `D` (behind user verification) and ciphertext, and nothing that opens a
  store without the rootcard password. Strict mode needs the home to be reachable unless the device keeps a copy of the
  rootcard vault, in which case it needs only the rootcard password.
- **[UNL-3]** In everyday mode, the client still requires the rootcard password after an instance change ([RC-6]) and
  after a re-entry interval: 30 days by default and never more. A client may let the user choose a shorter interval
  (at least 1 day), never a longer one; strict mode ([UNL-2]) is the way to ask every time. The interval is client
  policy, not cryptography (THREAT_MODEL AR-P19).

### 8.3 Unlock with the kit

**[UNL-4]** With every device lost, a new device: obtains `R` ([RC-2]); obtains the stores' newest heads and items from
the server or an export file (in direct mode only an export file, [PER-4]); parses the kit ([KIT-1]); derives `kit_secret` ([KIT-3]); unwraps `VK` from the `kit`
entry; and enrolls itself in each store ([ENR-4]). Each store is recovered on its own: one whose copy
fails its checks, lacks items or does not open with the kit is left out, and the client says how many were left out; the
recovery fails only when no store could be recovered. Old devices stay in the heads until revoked (§10); the user SHOULD
revoke the lost devices at once.

---

## 9. Enrolling a device

Enrollment adds a device's entry to every store. It needs an enrolled, unlocked device (the **approver**), the new
device (the **applicant**), and a channel the user controls between them.

- **[ENR-1]** The applicant first obtains `R` with the rootcard password ([RC-2]), or in a password identity with the
  account id and the master password ([PW-1], [PW-2]), and derives its keys ([DEV-5]).
- **[ENR-2]** One of the two devices shows an **enrollment code** `t`, 16 random bytes, as 26 Crockford base32
  characters (and MAY show it as a QR code too: alphanumeric mode, exactly those 26 characters in upper case, no
  separators or scheme); the user types it, or scans it, on the other device. `t` is valid for one enrollment and at most
  10 minutes.
- **[ENR-3]** The applicant sends the **enrollment request** `{ "v": 1, "account": …, "device": …, "box": …, "auth": …,
  "label": …, "weak"?: true, "seed"?: "<b64u pin(R)>" }` (`seed` in a password identity and only there, [PW-5]), encrypted with `AES-256-GCM(HKDF(t, "", frame("rootpass/enroll/key/v1", canonical({ "account": … }))),
  nonce, canonical(request), aad = frame("rootpass/enroll/v1", canonical({ "account": … })))` and sent as `{ "v": 1,
  "nonce": "<b64u>", "ct": "<b64u>" }`, at most 4 KiB, through the server's
  mailbox ([SRV-8]) or any other channel. The approver decrypts it → `bad_enrollment`, checks `account` → `account_mismatch`,
  and shows the label for the user to confirm. In a password identity the applicant has no session yet and posts to
  the open mailbox ([SRV-22]); the approver refuses a request whose `seed` is not the store's → `seed_changed`.
- **[ENR-4]** The approver (or the applicant itself, after a kit unlock [UNL-4]) adds a device entry with a fresh wrap
  ([HED-8]) and a body entry to the newest head of each store, as a new head (`rev + 1`), and registers the device at
  the server ([SRV-4]; in a password identity the approver does it with a signed request, [SRV-22]).

*Rationale:* the code travels over a channel the server does not see, so the server cannot substitute its own device
key. A short authentication string compared by the user would also work, but a 128-bit code needs no commitment scheme
and cannot be ground offline.

---

## 10. Revoking a device and rotating the store key

- **[ROT-1]** **Revoking** a device removes its entry and rotates the store key in the same new head: a new random `VK`,
  `epoch + 1`, the head key of the new epoch, fresh wraps for the remaining entries, and every item re-encrypted under
  the new epoch's item keys with fresh nonces (their item `rev` does not change). The device is also removed at the
  server ([SRV-4]). A revoked device that kept the old `VK` can still read the items as they were before the rotation;
  the client SHOULD suggest changing the passwords it considers most sensitive.
- **[ROT-2]** Every head of an epoch `e > 1` carries `rotated = { "prev_key": <head key of epoch e − 1>, "from": <hash
  of the last head of epoch e − 1>, "sig" }` with `sig = Ed25519.sign(head key of epoch e − 1,
  frame("rootpass/rotate/v1", canonical({ "account": …, "epoch": e, "from": …, "key": "<head key of epoch e>",
  "prev_key": …, "store": … })))`. It verifies with `prev_key`, which must be the key of epoch `e − 1` the verifier
  holds → `bad_rotation`. A device or server therefore accepts a new head key only from a holder of the old one.
- **[ROT-4]** An **epoch record** `{ "epoch": e, "key": …, "prev_key": …, "from": …, "sig": … }` is the `rotated` of
  epoch `e` with its key. The server ([SRV-6]) and export files ([EXP-1]) keep one for every epoch after the first,
  so that a device that missed whole epochs can follow them ([HED-2] step 2).
- **[ROT-5]** **Which epoch records a device keeps.** Only records that verify as a chain back from a head the device
  has verified and holds: the head's own `rotated`; then the record of epoch `e − 1` whose `key` is the `prev_key` of
  the record of epoch `e` and whose signature verifies with its own `prev_key` ([ROT-2]); and so on down to epoch 2,
  stopping at the first epoch with no such record. Records of other epochs, of another chain or with a bad signature
  are dropped, when they arrive and again when the stored list is read. A device never stores the `epochs` a server,
  a peer or a file sends before the head they come with is verified. *Rationale:* the device passes these records on
  to the server, peers and export files ([EXP-1]); a list it never checked would let one bad answer break every later
  export.
- **[ROT-3]** A rotation is also made after a kit is replaced because it may be exposed ([KIT-4]) and whenever the user
  asks.

*Note:* a stolen device that still holds `VK` could race the owner with a rotation of its own. The server accepts the
first head that extends its own ([SRV-6]); the owner sees `fork` and must create a new store from a device it trusts.
THREAT_MODEL.md AR-P2.

---

## 11. Sync server

### 11.1 Role

- **[SRV-1]** `rootpassd` stores, per identity, the newest head of each store and the item records that head lists, and
  relays enrollment requests. It sees ciphertext, public keys, sizes in padded classes, item counts and times. It holds
  no key that decrypts or signs anything a device accepts. In direct mode ([SRV-16]) it keeps no store at all and only
  passes signals between the devices (§11.5).
- **[SRV-2]** The server SHOULD be run by another operator than the identity's home, so that reaching plaintext takes
  the server's storage, the home's knowledge of the rootcard password and an enrolled device's `D` (THREAT_MODEL.md).

### 11.2 Sign-in

- **[SRV-3]** **First sign-in of a device** uses a rootcard proof (rootcard §14): the server issues a 32-byte random
  challenge valid for 60 s and once; the device sends the identity's newest rootcard log and an account proof with that
  challenge and `recipient` equal to the server's origin (rootcard [PRF-3]). The server verifies the log (rootcard
  [VER-4]: it keeps the newest it has seen and rejects older ones) and the proof (rootcard [PRF-4]) → their codes.
- **[SRV-4]** In the same request the device registers its `auth` key and its id. The server keeps, per identity, the
  devices registered in the identity's **current rootcard instance**. When the server learns of a newer instance, it
  drops every registration and every session of the identity; each device then signs in again with a rootcard proof
  ([RC-6]). Removing a device at the server needs a session ([SRV-5]) and its device's signature ([SRV-23]). The server keeps at most 32 devices per
  identity; a new device beyond that → 507 `quota`, while a registered one may sign in again.
- **[SRV-20]** **Which kinds of identity a server serves is the operator's choice.** The operator can turn off password
  identities, or rootcard identities ([S1-2]); both are on by default, and at least one stays on. An account id of a
  kind that is turned off is refused at every endpoint, also when the server already holds the identity → 403
  `not_allowed`. Turning a kind off deletes nothing: what the server holds of it stays and is served again if the kind
  is turned on, so an identity's owner cannot delete it there ([SRV-9]) in the meantime. A client tells the user that
  the server does not accept this kind of identity.
- **[SRV-21]** **Registering without a session (password identities).** There is no rootcard proof, and the server must
  not be given anything that tests a guess of the master password ([PW-4]). `POST /v0/register` with `{ account,
  device, auth, by, nonce, sig }`, where `nonce` is a fresh challenge and `sig` signs `frame("rootpass/server/register/v1",
  canonical({ "account": …, "auth": "<ed25519: key being registered>", "by": …, "device": …, "nonce": …, "url":
  "<server origin as connected>" }))`:
  - `by` = `device`: the identity is unknown to the server, and `sig` is by `auth` itself. The server creates the
    identity with this device. First come is safe because the id is 128 random bits made by that device.
  - `by` = `kit`: the identity has a kit `auth` key ([KIT-5]) and `sig` is by it: a device recovering with the kit.

  Anything else → 401 `unauthorized`. The server keeps at most 32 devices per password identity → 507 `quota`. [SRV-4]'s
  instances do not exist here: registrations end only by removal or [SRV-9].
- **[SRV-22]** **Registering with a session (password identities).** A session alone registers nothing: the session's
  device signs a fresh challenge with its `auth` key over the message of [SRV-21], so that a stolen session token
  cannot add a device. `POST /v0/devices` with `{ device, auth, nonce, sig }` and `by` = `approver` registers a device
  the session's device has enrolled ([ENR-4]); `PUT /v0/kit` with `{ auth, nonce, sig }`, `by` = `kit-key` and
  `device` = the signing device sets the identity's kit `auth` key. A `POST /v0/devices` that names the session's own
  device replaces its `auth` key, after a master password change ([PW-12]); its sessions stay open. `PUT /v0/accounts/<account>/mailbox/<name>`
  needs no session and posts an enrollment request ([SRV-8]) for an identity the server knows → 404 `not_found`
  otherwise; it is rate limited as a sign-in ([SRV-10]). For a rootcard identity the first two answer 403 `not_allowed`
  and the third 404.
- **[SRV-5]** **Later sign-ins** use the device's auth key: the device signs `frame("rootpass/server/login/v1", canonical({
  "account": …, "device": …, "nonce": …, "url": "<server origin as connected>" }))` over a fresh single-use challenge.
  The server checks the challenge, that `url` is its own origin, that the device is registered, and the signature →
  `unauthorized`. It opens a session bound to the identity, the device and the current rootcard instance.
- **[SRV-23]** **Removing a device.** A session alone removes nothing: `POST /v0/devices/<id>/remove` carries `{ nonce,
  sig }`, where `nonce` is a fresh challenge and `sig` is the session device's `Ed25519.sign(auth,
  frame("rootpass/server/remove/v1", canonical({ "account": …, "device": <the signing device>, "nonce": …, "remove":
  <id>, "url": "<server origin as connected>" })))` → `unauthorized`. A password identity's devices come back only
  through another device or the kit ([SRV-22], [SRV-21]), so a stolen session token must not be enough to remove
  them. A client signs every removal; for a rootcard identity the server also accepts `{}`, since its devices register
  again with a rootcard proof ([SRV-3]), but checks a signature that is sent.
- **[SRV-24]** **Last sign-in.** The server keeps, per registered device, the time of its last registration or
  sign-in, rounded down to the hour (so a sign-in makes a durable write at most once an hour), and returns it as `seen`
  (seconds since 1970) in `GET /v0/devices`; it drops it with the device. A client shows it next to the device to help
  find a lost or unused one, as information from the server, not as proof: a server can report any time, and it
  learns nothing it did not already see. A device that only syncs directly ([SRV-16]) is seen when it signs in for
  signals.

### 11.3 Storage

- **[SRV-6]** **Writing a head.** With a session, a device sends a head, the set `present` ([SRV-7]) and the item
  records that are new or changed. The server accepts it only if, for a store id unused for the identity, the
  signature verifies (`rev` may be above 1 for a store changed before its first upload) and, when `epoch > 1`, the
  request carries the epoch records from epoch 2 on, each verifying against the one before ([ROT-2]) starting from the
  first record's `prev_key`, and the last one's key is `key` (a store uploaded again after direct sync, [SRV-16]) →
  `bad_rotation`, `bad_signature`, and otherwise the head verifies against the stored head
  ([HED-2], including `sig` and `rotated`) → `stale`, `fork`, `bad_rotation`, `bad_signature`. Every included record names
  the store and the head's epoch → `bad_item`. The server stores the head, the records and, for a new epoch, its epoch
  record ([ROT-4]) atomically. When the device is behind, it answers `stale` together with its newest head and the
  epoch records the device lacks.
- **[SRV-7]** Since the body is encrypted, the server cannot tell which item records a head lists. A head write
  therefore also carries, in the clear, the set of item ids the head lists (`present`). The server keeps exactly those
  records and deletes the rest. A device checks every head it receives against the records it receives ([HED-11]); a
  server that lies about `present` can only withhold or delete, which devices detect (`incomplete`) and repair from
  their own copy.
- **[SRV-8]** **Mailbox.** A session may post an enrollment request (opaque bytes, at most 4 KiB) to a mailbox named by
  `SHA-256(frame("rootpass/enroll/mailbox/v1", t))`; the other device fetches it by the same name. A mailbox holds one
  message and expires after 10 minutes. The first message stays: another one posted under the same name before it
  expires → 409 `taken`, and the same message again is accepted (a retry). The applicant posts before it shows the
  code, so whoever sees the code later cannot replace the request with their own. An identity's sessions hold at most 8 mailboxes at once → 429 `rate_limited`;
  one posted without a session ([SRV-22]) does not count against that, and is bounded by the address limit of
  [SRV-10] instead, so that a stranger cannot fill it.
- **[SRV-9]** **Deleting a store** needs a session and `Ed25519.sign(head key, frame("rootpass/server/delete/v1",
  canonical({ "account": …, "rev": <current rev>, "store": … })))`. Deleting the identity's data at the server needs a
  session and a fresh rootcard proof; for a password identity, a session and its device's signature on a fresh
  challenge: `Ed25519.sign(device auth, frame("rootpass/server/forget/v1", canonical({ "account": …, "device": …,
  "nonce": …, "url": … })))`. *Rationale:* the store delete signature names neither the server nor a challenge, unlike
  the other signed server messages. It is bound to one head (its `rev`), so it cannot be replayed after a write, and
  replaying it needs a session of the identity at a server that holds that very head; it is kept as it is (review S8).
- **[SRV-10]** The server rate limits the sign-in endpoints (challenges, registrations, sign-ins, the mailbox without a
  session, forgetting) per client address, counting the addresses of an IPv6 /64 as one, and more strictly new password
  identities ([SRV-21]) per client address (by default 10 an hour). It counts a request only when its method is the
  one the endpoint handles, so that what a browser loads as an image or follows as a link costs the address nothing,
  and never a request it refuses by [SRV-27]. It charges no identity for a request that proves
  nothing, such as a challenge, a failed sign-in or a mailbox without a session, so that whoever knows an account id
  cannot stop that identity's sign-ins. Behind the operator's own proxy the client address is the last element of
  `X-Forwarded-For`, the one that proxy added. The server enforces quotas per identity on stores and on bytes of heads
  and records, set by the operator (by default 16 stores and 64 MiB) → 507 `quota`, and never logs request bodies. It keeps no
  replaced head and no dropped record ([SRV-7], §17 question 5).
- **[SRV-25]** **Limits of the whole server.** The server MAY limit the identities and the bytes it holds in all. At the
  limit of identities it refuses new ones → 507 `quota`. The limit of bytes is hard: the server refuses whatever would
  take it past the limit → 507 `quota`: a new identity, a new store, a head write that makes its store larger, and a
  registration ([SRV-3]) whose rootcard log makes the identity larger. At a limit of bytes, of the server or of the
  identity ([SRV-10]), it never refuses for that reason a read, a sign-in ([SRV-5]), removing a device, deleting a store,
  forgetting, or a head write that makes its store no larger, also when the operator has lowered the limit below what is
  held.
  - A store is counted as its encrypted body, its records (128 bytes added to each ciphertext) and, rounded up to whole
    16 KiB together, the rest of its head and its epoch records. An identity adds its rootcard log four times (it is held
    parsed) and 8 KiB for its devices, rounded up to whole 16 KiB together; this part counts only for the whole server.
  - The operator can raise a limit at any time without losing data. A client that was refused keeps its changes, its
    open store and its last agreed head as they were, and uploads or merges ([CLI-8]) at its next sync.

  *Rationale:* a limit that stores already held may grow past does not protect the server's memory, and running out of
  it stops sync for everyone. Padding ([PAD-1]) keeps an edit within a size class at the same size, and the rounding
  leaves room for the keys, signatures and epoch records that a rotation ([ROT-1]) or an approval ([ENR-4]) adds, so
  a full server does not hold up revoking a device, except in the rare case that a step is just full or that the same
  upload carries larger changes. Also then the device is removed at the server at once ([CLI-15] item 1).

- **[SRV-28]** **A store stays readable.** The server refuses a head write that makes its store larger when the store,
  written as one head write that carries every record, would take more than 63 MiB → 413 `too_large`, whatever the
  quotas ([SRV-10], [SRV-25]). A write that makes the store no larger is never refused for this. The client keeps its
  changes and says that the store is too large ([CLI-15] item 1). *Rationale:* a client reads and sends at most 64 MiB
  ([LIM-1]); a store that grew past that in small steps could not be read by another device, nor rotated ([ROT-1]). The
  last MiB leaves room for what a rotation or an approval adds.

- **[SRV-26]** **Memory in flight.** The server bounds what it holds only for a moment, apart from [SRV-25]:
  - The bytes of request bodies being read or handled and of answers being written share a budget of the whole server,
    set by the operator; what does not fit → 503 `busy`, and the client tries again at its next sync. A body counts as it
    arrives. Requests and answers up to 64 KiB are not counted, and one alone may be larger than the budget.
  - A body over 64 KiB is read only for a store ([SRV-6]) and for forgetting ([SRV-9]), after checking the session, and
    for a first sign-in with a rootcard log ([SRV-3]) → 413 `too_large` elsewhere. A body with more than 500 000 of
    `[`, `{` and `,` is refused before it is parsed → 413 `too_large`. A request arrives within 120 s; a head write
    gets 15 s more for each MiB that has arrived past the first 8, and a client waits at least as long for the size it sends.
  - A head write that cannot fit in the identity's quota of bytes ([SRV-10]) is refused by its length, before it is
    read → 507 `quota`: one over 8 MiB that is larger than one and a half times the quota, or than one and a half
    times what the server holds of that store if that is more. Requests are parsed and handled one at a time.
  - Signals ([SRV-17]) take at most 16 MiB and mailbox messages ([SRV-8]) at most 8 MiB in all, 256 bytes added to
    each → 429 `rate_limited`.

  *Rationale:* without this anyone who reaches the server could use up its memory without signing in.

### 11.4 HTTP binding

- **[SRV-11]** The server has a base URL, `https` (a client MAY allow `http` to this machine for development, and
  follows no redirect); every endpoint is under `<base>/v0` and its origin is the `recipient` of
  rootcard proofs ([SRV-3]) and the `url` of sign-ins ([SRV-5]). Bodies are canonical JSON (rootcard [CJ-1]) of at most
  8 MiB, and for a head write ([SRV-6]) 64 MiB, checked before parsing → `too_large`. *Rationale:* a first upload, an
  import and a rotation ([ROT-1]) carry every record, and a store of 10 000 small items ([LIM-1]) takes 9 to 16 MiB; one
  request keeps the write atomic, and 64 MiB is what a client reads of a store at most. Binary values are
  base64url. Responses carry `Cache-Control: no-store` and CORS headers that allow any origin (no cookies: a session
  is a bearer token), since an extension reads the server from its own origin; a web page is refused first ([SRV-27]).
- **[SRV-27]** **No requests from web pages.** The server refuses every request whose `Origin` header names a web
  page: an origin that starts with `http://` or `https://`, compared without case, or `null`, which a browser sends for
  a page without an origin of its own. It refuses before it counts ([SRV-10]), reads the body into memory ([SRV-26])
  or handles the request, also a preflight (`OPTIONS`) and a request with a valid session → 403 `web_origin`, without
  CORS headers, so the page cannot read the answer. A request without `Origin` (an app) or with another kind of origin
  (`chrome-extension://…`, `moz-extension://…`) is served. *Rationale:* no client is a web page, but a browser sends
  what any page asks it to, from the address of whoever has the page open: without this rule a page could use up its
  visitors' sign-in requests and get around the limits per address ([SRV-10], [SRV-21]). A browser always names the
  page's origin on a request that can change something, and a page cannot set or remove the header.
- **[SRV-12]** **Sessions.** A session token is 32 random bytes, sent as `Authorization: Bearer <base64url>`. The server
  keeps only its SHA-256, binds it to the identity, the device and the rootcard instance, and ends it after 12 hours,
  when the device is removed, or at a newer instance ([SRV-4]) → `unauthorized`.
- **[SRV-13]** Endpoints (`S` needs a session):

| Method and path | Request | Response |
|---|---|---|
| `POST /v0/challenge` | `{account}` | `{challenge, expires}`: 32 bytes, single use, 60 s ([SRV-3], [SRV-5]) |
| `POST /v0/register` | `{log, proof, device, auth}` | `{token, expires}`: first sign-in of a device ([SRV-3], [SRV-4]) |
| `POST /v0/register` | `{account, device, auth, by, nonce, sig}` | `{token, expires}`: a password identity's first device or a kit recovery ([SRV-21]) |
| `POST /v0/devices` S | `{device, auth, nonce, sig}` | `{}`: a password identity's approved device ([SRV-22]) |
| `PUT /v0/kit` S | `{auth, nonce, sig}` | `{}`: a password identity's kit `auth` key ([SRV-22]) |
| `PUT /v0/accounts/<account>/mailbox/<name>` | `{msg}` | `{}`: an enrollment request without a session ([SRV-22]) |
| `POST /v0/login` | `{account, device, nonce, sig}` | `{token, expires}` ([SRV-5]) |
| `POST /v0/logout` S | `{}` | `{}` |
| `GET /v0/devices` S | | `{devices: [{id, auth, seen?}]}` ([SRV-24]) |
| `POST /v0/devices/<id>/remove` S | `{nonce, sig}` | `{}`; ends that device's sessions ([SRV-23]) |
| `GET /v0/stores` S | | `{stores: [{store, epoch, rev}]}` |
| `GET /v0/stores/<store>` S | | `{head, epochs, records}` |
| `PUT /v0/stores/<store>` S | `{head, present, records, epochs?}` | `{rev}` ([SRV-6], [SRV-7]) |
| `POST /v0/stores/<store>/delete` S | `{rev, sig}` | `{}` ([SRV-9]) |
| `PUT /v0/mailbox/<name>` S | `{msg}` | `{}` ([SRV-8]) |
| `GET /v0/mailbox/<name>` S | | `{msg}`, and the mailbox is emptied |
| `POST /v0/forget` S | `{log, proof}`, or `{nonce, sig}` for a password identity | `{}`: every registration, session, store, mailbox and signal of the identity is deleted ([SRV-9]) |
| `GET /v0/settings` S | | `{mode}` ([SRV-16]) |
| `PUT /v0/settings` S | `{mode}` | `{mode}` ([SRV-16]) |
| `POST /v0/signals/<device>` S | `{msg}` | `{}` ([SRV-17]) |
| `GET /v0/signals` S | | `{signals: [{from, msg}]}`, and the queue is emptied ([SRV-17]) |
| `GET /v0/ice` S | | `{servers}` ([SRV-18]) |

- **[SRV-14]** `epochs` is the list of the store's epoch records ([ROT-4]) in epoch order, and `records` the item
  records the head lists. A head write may carry `epochs` the server lacks, when the device rotated more than once
  since its last upload. A head write that loses to a newer stored head is answered with status 409, `code: "stale"`,
  and the stored `head` and `epochs`, so the device can adopt and retry ([HED-3]).
- **[SRV-15]** Errors are `{code}` with a status: 400 for a malformed request and rootcard or rootpass verification codes,
  401 `unauthorized`, 403 `not_allowed` ([SRV-20], [SRV-22]) and `web_origin` ([SRV-27]), 404 `not_found`, 409 `stale` and `fork`, 409 `direct` (a head write in direct mode), 409 `taken` (a mailbox already holds another message, [SRV-8]) and
  `not_empty` ([SRV-16]), 413 `too_large`, 429 `rate_limited`, 503 `busy` ([SRV-26]), 507 `quota` (more than a limit of the
  identity, [SRV-10], or of the server, [SRV-25]).
- **[SRV-19]** **Durable state.** The server keeps each identity's log, devices (with their last sign-in, [SRV-24]), kit `auth` key, mode, stores, epochs and records durably
  and makes a change durable before it answers; sessions, challenges, mailboxes and signals may live in memory only. A
  server that serves many identities keeps them apart, so that a change rewrites only the identity it touched and
  forgetting ([SRV-9]) removes that identity's data. If a change cannot be made durable the server stops instead of
  answering as if it were. *Rationale:* rewriting every identity on each write grows with the user count and puts all
  of them at risk from one torn write.

### 11.5 Direct sync

The owner chooses whether the server keeps a copy of the stores (`copy`, the default) or the devices sync directly with
each other and the server only introduces them (`direct`). THREAT_MODEL.md T-P24, AR-P20 and AR-P21 weigh the two.

- **[SRV-16]** **Mode.** Each identity has a mode at the server, `copy` or `direct` → `bad_field`. In `direct` the
  server refuses head writes → 409 `direct`. A switch to `direct` is accepted only when the identity holds no store →
  409 `not_empty`: the device first deletes each store with a signed delete ([SRV-9]), so that a session alone cannot
  remove the copy. A switch back to `copy` is always accepted, and devices then upload as in [SRV-6]. A device takes
  a switch to `direct` that the server reports at once. A switch from `direct` back to `copy` it only offers: it stays
  `direct` and uploads nothing until the user chooses `copy` on that device, since a server or a session token could
  otherwise get the stores back unasked.
- **[SRV-17]** **Signals.** With a session, a device may post an opaque signal of at most 16 KiB to another device
  registered for the identity (not itself) → 404 `not_found`, 413 `too_large`. The server keeps signals in memory only,
  at most 16 per receiving device → 429 `rate_limited`, for 60 seconds, and hands each out once, with the sender's
  device id, to the receiving device's session. Removing a device, a newer instance ([SRV-4]) and forgetting
  ([SRV-9]) drop its signals. Signals work in both modes.
- **[SRV-18]** **ICE servers.** The operator may configure STUN and TURN servers (WebRTC `RTCIceServer` objects), which
  the server lists to sessions. A TURN server relays only DTLS-encrypted traffic between two devices.
- **[PER-1]** **Signal.** A device starts a connection with an offer and the other device replies with an answer, each
  a WebRTC session description in canonical JSON:
  ```
  { "v": 1, "account": …, "from": "<device id>", "to": "<device id>", "sid": "<b64u 16 random bytes>",
    "kind": "offer" | "answer", "sdp": "<at most 12 KiB>", "time": t,
    "sig": "<Ed25519.sign(from's auth key, frame("rootpass/peer/signal/v1", signal without sig))>" }
  ```
  An answer carries the offer's `sid`. The receiver checks the size → `too_large`, the schema → `bad_field`,
  `unsupported_version`, `account` → `account_mismatch`, that `to` is itself, `from` is not, and `time` is within 120
  seconds of its clock → `bad_signal`, then looks up `from` among the devices it trusts ([PER-3]) → `bad_signal` and
  verifies `sig` with that device's `auth` key → `bad_signature`. A device that has just changed its keys may send a
  signal twice, signed with each of its `auth` keys ([PW-13]); the receiver drops the one it cannot verify. *Rationale:* the description carries the DTLS
  certificate fingerprint, so a signed description binds the connection to the two devices; the server and a TURN
  relay cannot take part in it. Neither `box` key travels ([HED-12]).
- **[PER-2]** **Channel.** The devices open one ordered, reliable data channel named `rootpass/1`. Each message is the
  canonical JSON of a request or a reply, sent in chunks of at most 16 KiB, at most 64 MiB in all → `too_large`; a
  receiver MAY refuse a message in more than 16 384 chunks → `too_large`. A sender hands the channel more only as it
  drains, and sends one message after the other. A call waits as long as chunks go out or come in, and fails after 60 s
  without any → `timeout`. *Rationale:* 64 MiB is what a device exchanges with a server too ([LIM-1]), so a store that
  syncs one way syncs the other; browsers close a channel with too much waiting to be sent (Chromium: 16 MiB). The
  offering device asks and the answering device serves, with the same meaning as the server's endpoints:
  `{"t": "stores"}` → `{stores: [{store, epoch, rev}]}`; `{"t": "get", store}` → `{head, epochs, records}`;
  `{"t": "put", store, head, present, records, epochs?}` → `{rev}`, or an error `{code}`. The answering device treats a
  `put` like a server write ([SRV-6], [SRV-7]) against its own newest head and, beyond what a server checks, opens the
  head and checks every record it lists ([HED-11]) before it adopts the head ([HED-3]); then it keeps the head as its
  agreed head ([CLI-8]). On `fork` the offering device asks `{"t": "pull", store}`, and the answering device syncs that
  store against the offering device as in [CLI-8] with the roles turned.
- **[PER-3]** **Whom a device serves.** A device trusts as peers the devices listed in the body of a store it holds,
  with the `auth` key listed there, and serves `get`, `put` and `pull` of a store only to a device that has an entry in
  that store's `keys` → `not_enrolled`; `stores` lists only those stores. A revoked device is in no newer head, so it
  receives nothing written after its revocation. A device that holds no store yet (right after enrollment, [ENR-4])
  trusts the `auth` keys of the devices registered at the server; what it receives is still verified as a head that
  opens with its own confidential `box` key ([HED-8], [HED-12]).
- **[PER-4]** **Client.** In direct mode a client syncs only while it is unlocked: it collects its signals every few
  seconds, offers a connection to the other devices of its stores after a change and when the user asks, and answers
  offers. When two devices offer to each other at once, the offer of the device with the lower id (by bytes) is kept
  and the other device drops its own. While collecting fails it asks less and less often, down to about twice a
  minute, so that it does not use up the sign-in limit of its address ([SRV-10]); a refused sign-in ends it and is
  handled as at any sync ([CLI-13]). Recovery with the kit ([UNL-4]) then needs a store from another device or an
  export file, so the client reminds the user to export ([EXP-2]).

---

## 12. Export and import

- **[EXP-1]** An **export file** holds, for each store, its newest head and every item record it lists, as canonical JSON
  `{ "v": 1, "kind": "rootpass-export", "account": …, "created": t, "stores": [ { "head": …, "epochs": [ … ],
  "items": [ … ] } ] }`, where `epochs` holds the epoch records ([ROT-4]) from epoch 2 up to the head's. It
  is already encrypted, holds no `R`, `D` or `K`, and is opened like a server copy ([UNL-4]). A device imports a store
  from it only by [HED-3]: an export never rolls a device back.
- **[EXP-6]** **An export on a device that holds the store.** If the file's head extends the device's ([HED-3]), the
  device adopts it after the user confirms, with the record checks of a server copy ([HED-11]). If the file's head is
  older or diverged, the device never adopts it; it verifies the head on its own ([HED-2]), opens it with its own key,
  and offers, by title, the items the head lists that the device's store no longer lists and that it holds no copy of
  (the same type and fields). After the user confirms they
  are added as new items; items the device holds are never replaced. *Rationale:* the export is the way back from a
  mistaken delete (§17 question 5) without letting an old file roll a device back.
- **[EXP-2]** In local-only mode (no server) and in direct mode ([SRV-16]), a client reminds the user to export regularly and shows when the last
  export was made, since the devices and the export files are the only copies.
- **[EXP-3]** **Plaintext export** (CSV or JSON for another password manager) is allowed only after the rootcard password
  (in a password identity, the master password) is entered again, and the client warns that the file is unprotected.
- **[EXP-7]** **Plaintext formats.** The core writes Bitwarden's unencrypted JSON export (every item type; a `pki_key`
  becomes a secure note, and values without a place, such as a card's PIN, become custom fields) and Bitwarden's CSV
  export (logins and notes only; other items are left out and counted). Folders keep their names, and `created` and
  `modified` become ISO 8601 times. In the CSV, a value that starts with `=`, `+`, `-`, `@`, a tab or a carriage
  return gets a leading `'`, so that a spreadsheet does not run it as a formula; the password and the TOTP secret are
  left exact, since a changed one no longer signs in. rootpass's own import ([EXP-4]) reads both back and takes that
  `'` off again.
- **[EXP-4]** **Import** reads the unencrypted export of another password manager and creates new items: Bitwarden
  (JSON and CSV), Proton Pass (the JSON `data.json` of its export, and CSV), 1Password 8 (its 1PUX export, a ZIP
  archive whose `export.data` is read, or that file on its own, and CSV), Apple Passwords and Safari (CSV), KeePassXC
  and KeePass 2 (CSV), Chrome and Edge (CSV) and Firefox (CSV). The format is recognised from the file: a ZIP archive
  by its first bytes, JSON by its top-level members (`vaults` for Proton Pass, `items` for Bitwarden, `accounts` for
  1Password), CSV by the names in its header row. Of a ZIP archive only `export.data` is read, stored or deflated; an
  archive without it, encrypted, ZIP64, spanning disks or whose entry does not inflate to its stated size →
  `bad_import`. A file over [LIM-1]'s import limits (an archive as a whole, and the entry it holds by its stated size),
  or that would give more items than a store holds or more text in custom fields than [LIM-1] allows, → `too_large`; the client then says that `export.data` can be taken
  out of a 1PUX archive and picked on its own. An encrypted or password-protected export, another format or a malformed
  file → `bad_import`. The parser is pure, in the core, and fuzzed. KeePass's own KDBX files are not read:
  opening them needs AES-KDF or Argon2 and ChaCha20 or AES-CBC, which are not rootcard primitives (rootcard [CRY-1]); the
  user exports CSV from KeePass instead. There is no password-protected export format (§17 question 6); `rootpass/export/v1`
  stays reserved and unused.
- **[EXP-5]** **Mapping.** Each entry becomes one item (docs/ITEMS.md) with the type that matches it (login, note, card,
  identity; a Bitwarden, Proton Pass or 1Password SSH key becomes `ssh_key`). 1Password's categories without a type
  of their own (bank account, passport, server, software licence, document and the like, and any it adds later) become
  notes whose fields are all custom fields; a document's file, and any attached file, is not imported (attachments,
  #33) and a custom field names it; of a field value of a kind the importer does not know, every text and whole number,
  nested ones too, is kept as a secret custom field (named `<name> (<path>)` when there are several); two fields of
  one item with the same name are named `<section>: <name>`; an archived item is kept with a custom field that says
  so; its password history is not kept. Passkeys are not imported from any format, and the client says so. The title
  is trimmed and cut at 256 UTF-16 code units; an empty title becomes the host of the first address, or `Untitled`. Addresses that are `http` or `https` URLs without user info
  become `urls` with `match: "origin"` (scheme and host lowercased; a bare host name such as `example.com` gets
  `https://`); any other address is kept as a custom field. A TOTP value that is an `otpauth://` URI becomes `totp`;
  any other is kept as a secret custom field. A value that does not fit its field's form ([FLD-2]: card number, expiry,
  CVC, PIN, birth date) is kept as a custom field, secret if the field is. Fields the type has no place for, the
  source's folder or vault name (`Folder`) and the source's custom fields become custom fields ([FLD-3]), secret where
  the source marks them hidden. A custom field's name, and the folder or vault name, is cut at 256 UTF-16 code units; of
  a name made of two parts the first is cut at 128 and the second at what is left, before they are joined. An item with
  more than 64 custom fields keeps the first 63, and the others become the 64th, `More fields`, with one
  `<name>: <value>` per line, secret if any of them is; once that text alone is over the item limit ([LIM-1]) the item
  cannot be stored, and no more is added to it. Favorites are not kept ([FLD-8]). `created` and `modified` come from the source when it has
  them and they are not in the future, else the import time, with `created ≤ modified`. Trashed entries, Proton Pass
  aliases, other types and entries with nothing to keep are left out and counted. Import never changes existing items
  and never deduplicates; the client shows the counts before it adds anything and reminds the user to delete the
  plaintext file.

---

## 13. Clients

- **[CLI-1]** The cores do no I/O, read no clock and draw no randomness themselves; time and random bytes are passed in
  (as rootcard [IMP-1]). Format and cryptography exist once, in `crates/rootpass`, used by the extension through WASM
  and by Android through UniFFI.
- **[CLI-2]** A client never loads code from a server at run time. The extension's pages are its own; the rootcard
  password, the master password and the kit code are typed only there, never into a web page or a content script.
- **[CLI-3]** Keys are kept only in memory and only while a store is unlocked; WebCrypto keys are imported
  non-extractable. The client locks after an idle time and when the screen locks, and erases `VK` and derived keys. A lock also
  takes a kit code and a pending enrollment from the page, and one that comes during an unlock stops it.
  The extension's unlocked state lives in its own extension documents, never in the service worker: the vault page,
  the toolbar popup while it unlocks ([CLI-5]), and an offscreen document (the keeper) that either hands `R` and `D` at
  unlock so that autofill works after the page closes. The keeper derives the device keys, erases the halves it received, answers only the extension's own
  popup, locks after the same idle time without use, and locks with the vault page's Lock and with the screen.
  Firefox has no offscreen documents: there the keeper is the background event page, which keeps itself running only
  while it has something to keep, and ending early is a lock. Firefox does not report the screen lock either, so there
  the extension locks when the computer has had no input for two minutes, and when it wakes from sleep.
- **[CLI-4]** Copied secrets are cleared from the clipboard after 30 seconds by default, also when the client is not in
  front and, on Android, when the app's process has ended (an alarm backs the timer). A client that cannot read the
  clipboard (Android 10 and later hide it from an app that is not in front) MUST clear it then; it MUST NOT clear a
  clip it can read that is not its own. The Android app sets
  `FLAG_SECURE` on every screen that shows a secret. The user MAY allow screenshots for the app's own screens under
  Advanced settings (off by default, with a warning while on); the autofill screens always keep `FLAG_SECURE`.
- **[CLI-5]** **Autofill** fills only after a user action (a click in the client's own UI or a keyboard shortcut), only in
  the top-level frame or a frame of the same origin as the item's address ([ITM-4]) whose ancestor frames are all of
  that origin (never a frame inside another site's frame), only into visible fields, and never on a page whose origin
  does not match. It never fills a page loaded over http unless the item's address is http. The origin is the
  document's own: a sandboxed document, whose origin is opaque, is never filled although its URL is the site's. A field
  is visible when it and every ancestor are rendered (not `display: none`, `visibility: hidden` or `opacity: 0`), it
  is at least 4 by 4 CSS pixels, its centre lies in the viewport (after scrolling it into view) and the field or its
  label is the topmost element there.
  In the extension the user picks the entry in the toolbar popup. While rootpass is locked the popup offers only
  *Unlock*. Where the browser keeps a popup open during a passkey request (Chrome and Edge), the popup asks for the
  passkey itself, hands the halves to the keeper ([CLI-3]) and shows the entries. The vault page unlocks instead, in a
  window of its own, and shows the same entries for the tab the popup was opened on, and for no other tab: in Firefox;
  after a popup that closed during its passkey request; and whenever the unlock needs more than the passkey, that is in
  strict mode, when the password is due ([RC-6], [UNL-3]), during a master password change ([PW-9]), while a device
  change waits to be finished ([CLI-15] 4), and with sync on in direct mode, while changes wait to be sent, or when the
  last sync is more than 24 hours old, since only the vault page syncs. Unlocking fills nothing by itself.
- **[CLI-6]** The extension requests the fewest permissions that autofill needs and declares a strict content security
  policy without remote code. It has no host permissions, except in Firefox the one of [DEV-7], where no site is.
- **[CLI-7]** Every comparison of secrets is constant-time (rootcard [IMP-4]). Nothing that failed verification is used,
  stored or shown as valid (rootcard [IMP-5]).
- **[CLI-8]** **Sync.** A device keeps, per store, the last head it and the server agreed on and the items it changed
  since. It fast-forwards to a server head that extends its own ([HED-3]), uploads heads the server lacks, and when both
  sides changed it verifies the server's head against the agreed head and re-applies its changed items on top: an item
  changed on one side only takes that change; an item changed on both sides keeps the version with the later
  `modified` (the server's on a tie) and saves the other version as a new item, a **conflict copy** marked as such
  (docs/ITEMS.md [FLD-6]) and shown with a visible mark, so no edit is lost; an edit on one side wins over a delete on
  the other. An edit made while a sync runs waits for it, or the sync for the edit, so neither replaces the other's
  result. Store-level changes made since the agreed head are re-applied the same way: a device approved on this
  device is carried over with its keys, label, approver and time; a folder added, renamed or removed here takes
  effect where the server's side left that folder as it was (the server's version wins when both changed it), and so
  does a new name of the store ([CLI-15]); a
  revocation or a new kit made here is made again on top, and so is a new store key ([ROT-3]) unless the server's side
  rotated since the agreed head. A master password change or a rekey made here follows [PW-13]: it is made again on
  top unless the server's side changed the password otherwise. The result is a new head that extends the server's. A head that verifies as newer
  ([HED-2]) is not thereby a descendant of the device's head: a head two or more revisions ahead carries no link to it. So the device
  chooses by its own state: it fast-forwards only when its head is the agreed head and nothing is pending (no changed
  items, no pending revocation or kit, [ROT-1], [KIT-4]); otherwise it uploads (the server checks that its head extends
  the server's) or, when the server's head is newer or diverged, re-applies its changes on top of the server's head as
  above. The same holds for a peer's `put` ([PER-2]: answered `fork` while the device has pending changes, unless the
  head is the direct successor of the device's, whose `prev` links it) and for an export file ([EXP-6]: treated as
  diverged).
- **[CLI-9]** **Android autofill.** The app fills through the Android Autofill Service, and every suggestion it offers
  is an authenticated dataset without values: a value reaches the other app only after the user taps a suggestion and
  rootpass's own screen (unlocking first if needed) returns it. A page's origin is taken from the reported web domain
  and scheme only when the requesting app is a browser on the client's list of trusted browsers and is signed by one
  of the certificates the list pins for it, because any app can report a web domain for its own views; a login is then offered and filled only for that origin ([ITM-4], [CLI-5]).
  A browser reports the forms of every frame in one structure, each node with its own document's domain, so the
  origin is taken per field, from the nearest node (itself or an ancestor) that reports a domain. The page's origin is
  that of the outermost node reporting one when every other such node is inside it, or the only one reported; only
  fields of that document are filled, never those of a frame of another origin. When the page cannot be told (two
  documents side by side), no login is matched by origin, and one fill reaches only the fields of one document (the
  focused field's). A trusted browser is never matched through Digital Asset Links. Android reports no port, so on
  Android `origin` matching ([ITM-4]) compares scheme and host only, and the port is not checked.
  In any other app a login is suggested by match only for a website bound to the app by Digital Asset Links in both
  directions: the app's manifest names the site (`asset_statements`), and the site's
  `/.well-known/assetlinks.json`, fetched over https without redirects and at most 64 KiB, grants the app's package,
  for every one of its current signing certificates, `delegate_permission/common.get_login_creds`. Only sites the app
  names are fetched; a result is cached for a day (an hour when nothing verified). A login saved in such an app gets
  the site's origin when exactly one site is bound. Otherwise the user picks a login in rootpass's own screen, which
  names the receiving app's package and says whether the login is verified for it. Cards and identities are filled only into fields the app or page marks for that kind
  (Android autofill hints, the HTML tokens of [CLI-10]) or whose id, name or hint names it, after the user picks the
  item. In a trusted browser they are offered and filled only on a page whose origin is known and `https`, and only
  in its own document, as [CLI-10] asks of the extension. In any other app they are never suggested by name: the user
  picks them in rootpass's own screen, which names the receiving app's package. One-time codes ([TOT-2]) are filled like the login they belong to. Suggestions show titles and the username,
  cardholder or name, never a secret. When a login that has a one-time code is filled into a screen without a code
  field, the current code is put on the clipboard as a sensitive clip that is cleared after 30 seconds. The app offers
  to save a login typed into a form with a password field (Android `SaveInfo`); after the system asks, rootpass's own
  screen, unlocked first, shows what will be saved and writes nothing until the user confirms. The address is the
  page's origin under the same trusted-browser rule as filling; in another app the login gets no address. A login with
  the same origin and username gets the new password (an update the user confirms); the same password saves nothing.
  The typed values stay in the app's process memory between the request and that screen.

- **[IMP-1]** Secrets (`R`, `D`, `K`, `VK`, derived keys, decrypted items, the rootcard password, the master password and account seed) are
  erased from memory as soon as they are no longer needed (rootcard [IMP-2]).

- **[CLI-10]** **Filling cards and identities (extension).** A card or identity item fills a page only after the user
  picks it in the client's own UI for that page, only in the top-level frame of an `https` page, and only into visible
  fields that the page marks with the matching HTML autofill token (`cc-name`, `cc-number`, `cc-exp`, `cc-exp-month`,
  `cc-exp-year`, `cc-csc`, `name`, `given-name`, `family-name`, `email`, `tel`, `street-address`, `postal-code`,
  `address-level2`, `country-name`, `bday`) or, for fields without a token, whose name, id or label names it. A card
  number or CVC goes only into a field identified as such. The client shows the page's origin before the user picks.
  Card fields in a frame of another origin (a payment provider) are not filled (THREAT_MODEL.md AR-P13).
- **[CLI-11]** **Saving a login (extension).** Without host permissions the extension does not watch forms. When the
  user chooses Save login in the popup for the current tab, it reads, once and in the top frame of that tab's origin,
  the first visible password field that holds a value and the visible text or email field before it. The values wait
  in the browser's session storage (memory only, extension pages only) for at most five minutes, also when no vault
  page is unlocked to take them, and are dropped when the screen locks; the vault page's
  editor opens with them: an update of the login for the same origin and username, or a new login for that origin.
  Nothing is saved until the user saves it there.
- **[CLI-12]** **A stable extension ID.** The extension's passkey ([UNL-1]) and its local storage are bound to its
  origin `chrome-extension://<id>`, so every build of one channel has the same ID, and a release never changes it.
  The Chrome Web Store listing fixes the ID; the build for Load unpacked carries that listing's public key as the
  manifest `key`, so it gets the same ID, and the upload to the store carries no `key`. The build checks that the key
  gives the listing's ID. A build with another ID (an Edge Add-ons listing, or an older unpacked build without the
  key) is another extension: it cannot use the passkey or the storage of the first and is enrolled as a new device.
  In Firefox the ID is `rootpass@56k.guru`, set in the manifest and signed by addons.mozilla.org; the storage belongs to
  the browser profile and is deleted when the extension is removed.
- **[CLI-13]** **Sync settings.** Every client offers the same choice, in these words or their translation, and
  nothing else decides whether or where a device syncs:
  1. **Only on this device**, or **Sync** with the address of one sync server. The user gives the address: a client
     presets none.
  2. Under Sync, a checkbox **Keep an encrypted copy of the stores on the server**: on is the mode `copy`, off is
     `direct` ([SRV-16]). The mode belongs to the identity, so the client says that the checkbox applies to every
     device, shows the mode the server reports, and before it clears the checkbox it syncs, checks that the server's
     head is the one it holds and deletes the copy ([SRV-9]). A switch back to `copy` that the server reports leaves
     the checkbox clear and is shown as an offer ([SRV-16]): the user ticks the box to take it, or tells the server
     again that it keeps no copy.

  **Turning sync on:** the device signs in with its `auth` key ([SRV-5]); only when the server does not know it → 401
  does it register ([SRV-3], which asks for the rootcard password; [SRV-21] with `by` = `device` in a password
  identity, which asks for nothing). A device that creates a password identity at a server this way then registers
  every other device its store lists ([SRV-22], `by` = `approver`), so that those devices only have to turn sync
  on. A device that holds the kit `auth` key ([KIT-5]) sets it again after a server refused its sign-in, because
  that server may have forgotten the identity.

  **At setup:** the setup of an identity's first device offers the choice as one control, *Sync with a server*, which
  is off until the user turns it on: off is *Only on this device*. The client asks for an address, and says what a sync
  server is, only once it is on. With Sync, the device registers before the kit is shown
  ([KIT-2]), with the rootcard session or the new password identity's own key, so that a refusal ends the setup while
  nothing exists; the store is uploaded at the first sync. Where the server already holds a store of the identity, or in
  `direct` mode another device, the client removes its registration ([SRV-23]), creates nothing and tells the user to
  add the device instead: a second first store would share nothing with the one in use.

  **Turning sync off** asks which of two things the user means, and does nothing before the answer:
  - *Keep it for my other devices:* the device stops syncing and changes nothing at the server; its registration
    stays, and turning sync on again signs it in.
  - *Delete everything on the server:* the device forgets the identity at the server ([SRV-9]: a fresh rootcard
    proof, or the device's signature in a password identity) after an explicit confirmation that names what goes
    (the copy, if there is one, and sync on every device) and advises an export file ([EXP-2]). The other devices
    keep their stores; at their next sync the server answers 401 and they show Only on this device with the reason.

  A device whose sign-in is refused → 401 never registers again by itself: it goes to Only on this device and says
  so. *Rationale:* one model in every client, so that the owner always knows whether a server holds a copy; a
  device that silently re-registered would undo a deliberate forget.
- **[CLI-14]** **Move to another server.** While sync is on, every client offers *Move to another server* with the new
  address, and a checkbox *This is my last device: delete everything on the old server*. The move changes nothing on
  this device until it has succeeded:
  1. The device syncs with the current server; a failure stops the move.
  2. It turns sync on at the new address as [CLI-13] does (sign in, and register only on 401). A new server's address
     with the same origin as the current one → `same_server`.
  3. When the new server did not know the identity, the device sets the mode it has at the current server there
     ([SRV-16]) before anything is uploaded, so a move never puts a copy on a server where the user had none. When
     the new server knew it (another device moved first), the device takes the new server's mode as at any sign-in.
  4. It syncs with the new server; in `copy` mode the new server's head must then be the head this device holds,
     otherwise → `stale` and the device stays at the current server.
  5. Only then does the device switch to the new address. With the checkbox ticked it then forgets the identity at
     the old server ([SRV-9]: a fresh rootcard proof, or the device's signature in a password identity), after the
     same confirmation as *Delete everything on the server*; a failure there is reported and leaves the move done.

  Each device moves by itself: the client says so after a move. A device still at the old server keeps syncing there
  until it moves, or, once the old server has forgotten the identity, shows Only on this device with the reason
  ([CLI-13]). The new address is never taken from a server, a store or another device. *Rationale:* moving was
  already possible by turning sync off and on, but that loses the mode and leaves the old copy behind; the order above
  keeps every step undoable until the new server holds the same head.
- **[CLI-15]** **Several stores.** An identity holds 1 to 64 stores ([LIM-1]), and a device holds every store it is
  enrolled in. Every client does the following:
  1. At unlock it opens every store it holds ([UNL-1] step 4). A store that does not open (a damaged head or record,
     or keys this device does not hold) does not stop the others: it is left as saved, neither synced nor offered
     ([CLI-15] 5), the client says so, and no master password change ([PW-8]), new kit ([KIT-4]), new store (item 3)
     or move to another server starts while there is one, nor does a master password change complete ([PW-12]);
     unlock fails only when no store opens. A device change for every store (item 4) is recorded for it as well and
     made once it opens. A removal is recorded for every store the device holds, whether it lists the device or not. Autofill ([CLI-5], [CLI-9], [CLI-10]) answers from the
     items of every open store, and names an item by its store id and its item id. It syncs every open store
     ([CLI-8]); a store the server refuses over a limit (`quota`, [SRV-10], [SRV-25]), or that is too large for the server
     or a peer (`too_large`, [SRV-28], [PER-2]), does not stop the others, and the client says how many stores were not
     synced and why. A move to another server ([CLI-14]) checks and uploads every store, and
     deletes the old server's copy only when that server holds no store the device lacks. A device removed from a
     store the server refuses for either reason is still removed at the server ([SRV-4]); the store's rotation is
     uploaded once the server takes it.
  2. It shows one store at a time, chosen in a store selector that lists every open store by name. New items, folders
     and imports from other password managers ([EXP-4]) go to the selected store, and the selected store can be
     renamed. A plaintext export ([EXP-3]) covers every open store; an export file ([EXP-1]) already holds every
     store, and restoring from one ([EXP-6]) applies to the selected store.
  3. **A new store** gets a new store id, the name the user gives it and a new `VK`, with the same entries as the
     other stores: every device that every open store lists, each with its own wrap ([HED-8]) and its body entry
     carried over unchanged, and the selected store's kit if it has one. A device that only some stores list is not
     passed on (AR-P7). Its first head is the base of its first sync ([CLI-8]). A new store starts from the
     identity's current state: the client refuses it while a master password change is not complete or a store did
     not open, syncs first, makes the device changes it still owes (item 4), and refuses it while one is still
     waiting or, with a server copy, while the server's head of a store is not the one the device holds.
  4. **Changes to the identity's devices apply to every store:** an approved device is added to each ([ENR-4]), a
     revoked device is removed from each with a rotation of each ([ROT-1]), and a new kit replaces the kit entry of each
     ([KIT-4]). A new store key on the user's request ([ROT-3]) rotates the selected store. The client records a change
     for every store it is for before it changes any of them, so a change that ends half-way is made in the stores it
     did not reach at the next unlock or sync: an approved device is carried over from the store it was approved in,
     and from no other, unless it is being revoked, and a new kit from the store that got it first ([HED-12]). A master
     password change ([PW-10]) and a rekey ([PW-11]) are made in every store at the password they are for; the change
     is complete ([PW-12]) once every store lists the device's new keys. A store still at the old password that the
     device which made the change did not change (made meanwhile on a device that had not learned of it) is brought to
     the new one by any device that holds both passwords of the change and has it open, as [PW-10] does, with the kit
     of a store already at the new password; with a server copy only once the server's head of that store is the one
     the device holds. A device whose entry such a store still lists under its old keys rekeys it ([PW-11]), also
     after its own change completed.
  5. **A store the device has not held before** that arrives by sync, in the server's list of the identity's stores
     (`GET /v0/stores`, [SRV-13]) or from a peer ([PER-2]), is verified as a first contact ([HED-2]), checked record by
     record ([HED-11]) and kept only after the user confirms it. The client shows the store's name and the device that
     created it: the device entry that names itself as its approver (`by`) and was added last ([HED-12]). Until then
     nothing of the store is kept; a store the user declines is offered again after the next unlock. In a password
     identity a store at another master password is offered only when the device can bring it to the current one
     (item 4). **Before an accepted store is kept** it is brought in line with the open stores, since it may have been
     made on a device that had not learned of a change, or by someone who is no device of the identity (AR-P7): it is
     brought to the current password (item 4); every device it lists that not every open store lists, or that it lists
     with another `box` or `auth` than the selected store does, is removed; every device that every open store lists and
     it then lacks is carried in from the selected store; and a kit older (`added`) than the selected store's is
     replaced by that kit ([KIT-4]). A store with another kit that is not older is not kept → `newer_kit`: it is
     offered again once the open stores hold that kit. The store always gets a new `VK` ([ROT-3]), also when nothing
     else changed, because whoever made it knows the first one. The changes are uploaded at the next sync.

  *Rationale:* stores separate items (personal, work) and are what will be shared later (#31); a device that showed
  or filled from only one of them would hide the others' items without saying so.
- **[CLI-16]** **Data consent (Firefox).** The Firefox extension declares that it requires no data collection, and as
  optional what a store can hold (authentication, personally identifying and financial data), although a store leaves
  the device only encrypted. It asks for that consent when the user turns on sync, signs in with rootcard or starts the
  breach check ([BRE-1]), checks it before every request that leaves the device, and closes the links to other devices
  ([PER-1]) when it is taken back: without it nothing is sent.

### 13.1 One-time codes

- **[TOT-1]** A login's `totp` field (docs/ITEMS.md) holds an `otpauth://totp/<label>?secret=…` URI (the Key URI format
  used by authenticator apps): `secret` is RFC 4648 base32 (case, spaces, hyphens and padding ignored) of 1 to 128
  bytes; `algorithm` is `SHA1` (default), `SHA256` or `SHA512`; `digits` 6 (default) to 8; `period` 1 to 300 seconds
  (default 30); `issuer` comes from its parameter or else from a `issuer:` prefix of the label. Unknown parameters are
  ignored; a repeated parameter, an `hotp` URI, another value out of range or a URI over 2048 bytes → `bad_totp`. A
  client accepts a URI or a bare base32 secret from the user and stores the normalized URI the core gives: label
  `issuer:account` percent-encoded, then `secret` (base32 without padding), `issuer`, and `algorithm`, `digits` and
  `period` only when not the default.
- **[TOT-2]** **Codes** follow RFC 6238: the step `T = ⌊now / period⌋` as 8 bytes big-endian, `HMAC(secret, T)` with
  the URI's hash, dynamic truncation (RFC 4226 §5.3), modulo `10^digits`, zero-padded. The client computes the HMAC with
  the platform (WebCrypto, `javax.crypto.Mac`); the core does the rest. This HMAC serves the other service's protocol
  only and is never used for rootpass's own keys, so rootcard [CRY-1] still covers everything that protects a store.
  Codes are secret values ([FLD-4]); a client fills one only into a visible one-time-code field of a page that the
  login matches ([CLI-5]), after a user action.
- **[TOT-3]** A client MAY generate a TOTP for a service that lets the user choose one: 20 random bytes, SHA-1, 6
  digits, 30 seconds.

### 13.2 Breach check

- **[BRE-1]** **Only when the user asks.** A client MAY check the passwords of logins against the Pwned Passwords
  range API of Have I Been Pwned (`https://api.pwnedpasswords.com/range/`), and only when the user starts the check
  in Password health ([FLD-9]): never at unlock, in the background, while filling, or for a password being typed. Next
  to the action the client says what leaves the device (five characters of a SHA-1 hash of each password, and the
  device's network address) and to whom. Nothing else about an item is sent: no name, address, username or id.
  *Rationale:* the check is useful but tells a third party that this device runs it and when; it stays a choice.
- **[BRE-2]** **Request.** For each distinct password the client computes SHA-1 of its UTF-8 bytes with the platform
  (WebCrypto, `java.security.MessageDigest`), in upper-case hex. The first 5 characters are the prefix, the other 35
  the suffix. It fetches `https://api.pwnedpasswords.com/range/<prefix>` once per distinct prefix, one request at a
  time, with the header `Add-Padding: true`, without cookies or credentials, without following redirects, and reads at
  most 2 MiB (more → `too_large`). Like the TOTP HMAC ([TOT-2]), this SHA-1 serves the other service's protocol only
  and never touches rootpass's own keys, so rootcard [CRY-1] still covers everything that protects a store. The hashes
  are erased when the check ends.
- **[BRE-3]** **Response.** The core reads the response (`breach_count(body, suffix)`): lines of a 35-character hex
  suffix, `:` and a decimal count of at most 15 digits, separated by CRLF or LF, an empty last line allowed; anything
  else → `bad_breach_range`. Suffixes compare without regard to case. The password's count is that of its suffix's
  line, or 0 when there is none; padding lines have the count 0. A login with a count above 0 is *breached* and shows
  as such in Password health. Results live in memory until the device locks and are never stored, synced or exported.
  A failed request shows the check as failed, never as "not breached".

---

## 14. Limits

- **[LIM-1]**

  | What | Limit |
  |---|---|
  | Head, canonical | 1.5 MiB |
  | Padded body | 1 MiB |
  | Items per store | 10 000 |
  | Padded item | 64 KiB (attachments are v2) |
  | Entries in `keys` | 32 |
  | Stores per identity | 64 |
  | Enrollment code lifetime | 10 min |
  | Server challenge lifetime | 60 s |
  | Import file | 64 MiB, 256 fields in one row of a CSV file, and 64 MiB of text (names and values, UTF-8) in the custom fields of its items together → `too_large` |
  | A request to the server ([SRV-11]) | 8 MiB, a head write 64 MiB → `too_large` |
  | A message between two devices ([PER-2]) | 64 MiB → `too_large` |
  | A store at the server, as one head write ([SRV-28]) | 63 MiB to grow → `too_large` |
  | A response a client reads from the server or the home | 64 MiB → `too_large` |
  | A server or home that sends nothing | 30 s, then the call fails |
  | A breach-check range response ([BRE-2]) | 2 MiB → `too_large` |

---

## 15. Error codes

Codes that rootcard defines (rootcard §20) keep their meaning when rootpass reports them (`unlock_failed` when a wrap
does not open, `bad_field`, `bad_key`, `bad_signature`, `account_mismatch`, `too_large` and others). rootpass adds:

| Code | Meaning |
|---|---|
| `bad_seed` | `app.rootpass.seed` has the wrong shape |
| `seed_changed` | `R` read from the rootcard vault does not match the device's pin; in a password identity, a new device derived another `R` than the store's ([PW-5]) |
| `bad_kit` | The kit code has a bad checksum or format |
| `store_mismatch` | A head names another store |
| `bad_keys` | The key list of a head is invalid |
| `bad_rotation` | A new epoch is not signed by the previous head key |
| `stale` | A head is older than one already held |
| `fork` | Two different heads with the same `rev` or neither extending the other |
| `bad_body` | The body fails to decrypt or is malformed |
| `bad_item` | An item record fails to decrypt, is malformed or does not match its hash |
| `bad_padding` | Padding is malformed |
| `incomplete` | A listed item is missing |
| `not_enrolled` | The device has no entry in the head |
| `bad_enrollment` | An enrollment request fails to decrypt or is malformed |
| `bad_import` | An import file is not a supported format, is encrypted or is malformed |
| `bad_totp` | A TOTP URI or secret is malformed or out of range |
| `bad_signal` | A signal for direct sync is not for this device, too old or from an unknown device |
| `bad_breach_range` | A breach-check range response is malformed ([BRE-3]) |

Clients add `wrong_password`: a typed master password is not the identity's current one ([PW-4], [PW-8], [PW-11]).
The core reports such a password as `unlock_failed` or `seed_changed`. They also add `newer_kit`: a store found by sync
has another emergency kit that is not older than the open stores' ([CLI-15] 5).

---

## 16. Test vectors

`spec/vectors/core.json` holds vectors generated by `crates/rootpass` from rootcard's deterministic `TestRandom`: the
derivations of §3–§5, padding, a store's first two heads with an item and its record, an enrollment request, and under `password` a
password identity ([PW-1], [PW-2], [KIT-5], its first head and body, an enrollment request, [SRV-21], [SRV-9]), and
under `password_change` a change of its master password: the password head ([PW-10]) that the changing device opens
with its new keys, the other device with its old ones and the new kit with the new password, and the other device's
rekey head ([PW-11]). The
test suite checks that they are current and that they verify and open. `spec/vectors/reject.json` holds accept and
reject vectors per rule in the shape rootcard uses (`name`, `op`, `rules`, `input`, and `error` for a rejection) for
head verification (chain, forks, rollback, rotation, schema), opening a store with a device or the kit, reading items, TOTP,
the seed value and pin, padding, enrollment requests and codes, export files and import; the suite runs each one from
the file alone. A second implementation passes both files.

---

## 17. Open questions *(informative)*

1. **Strict mode as default?** *Decided (2026-12-19):* everyday mode stays the default. A stolen device still needs
   the user verification behind `D`, and everyday mode keeps the instance check ([RC-6]) and the re-entry interval;
   strict mode ([UNL-2]) is offered for users who want the password at every unlock.
2. **Re-entry interval.** *Decided (2026-12-19):* 30 days by default and as the maximum; shorter only by the user's
   choice ([UNL-3]).
3. **Enrollment without a server.** *Decided (2026-12-19):* not in v1. In local-only mode a second device is set up
   from an export file, the rootcard password and the kit ([UNL-4]), which already works without a server or a camera;
   enrollment by code needs a server's mailbox ([ENR-3]). Showing and scanning the code as a QR code is left for later:
   it needs a QR encoder in the extension and a camera library in the Android app, and the 26-character code works
   without either.
4. **Concurrent edits.** *Decided (owner, 2026-12-18):* the later edit wins and the other is kept as a visibly marked
   conflict copy ([CLI-8], [FLD-6]).
5. **Quotas and retention.** *Decided (2026-12-19):* quotas are the operator's setting, by default 16 stores and
   64 MiB per identity ([SRV-10]), and a hard limit of the whole server if the operator sets one ([SRV-25],
   2026-12-22). The server keeps only the current head and the records it lists: replaced heads,
   dropped records and deleted stores are gone at once, and data stays until the owner deletes it or forgets the
   identity ([SRV-9]), with no expiry. Recovery from a mistaken delete is the export ([EXP-1]) and the copies on the
   other devices, not the server: old heads kept there would keep items the user removed, such as a leaked password,
   readable to every key that could read them before.
6. **Password-protected export** (`rootpass/export/v1`). *Decided (2026-12-20, #9):* no. A backup that needs neither
   `R` nor a device already exists: the encrypted export file ([EXP-1]) with the kit and the rootcard password or the
   master password ([UNL-4]). A file that opens with a password alone would drop the kit's 32 random bytes and let
   whoever copies the file guess offline, with nothing that limits the guesses, against the whole store. The label
   stays reserved and unused, so that no other format takes it.
7. **A rootcard rule for private keys only the owning application can read** would make `R` unreadable by other
   applications and lower the weight on `D`. To propose to rootcard if wanted.
8. **WebAuthn PRF from an extension page** works in Chrome with a virtual authenticator ([DEV-2]). *Decided
   (2026-12-19):* no fallback in v1. PRF is available from Windows Hello (Windows 11 since the February 2026 update),
   security keys with `hmac-secret`, and phones with Google Password Manager or iCloud Keychain, so [DEV-3] stays
   unimplemented: a `D` without user verification would let anyone with the browser profile and the cached `R` open
   the vault. Clients do not trust `prf.enabled` at creation (Windows Hello reports `false` and still evaluates) and
   prove PRF with an assertion before using the passkey.
   In Firefox the same holds with the relying party of [DEV-7] (2026-12-23); on Linux Firefox offers security keys only.
9. **Folder sync** (a store kept as files in a folder that Dropbox, Syncthing or similar syncs, instead of a server).
   *Decided (owner, 2026-12-20):* no. Stores sync through the server's copy or directly between devices ([SRV-16]);
   the encrypted export file ([EXP-1]) stays the manual backup and the way back with the kit ([UNL-4]). A folder would
   add a sync path without a server that refuses bad writes ([SRV-6]), file handling in both clients and new merge
   cases, for little over what direct mode gives. KeePass's KDBX stays out ([EXP-4]). #53 keeps the evaluation.
10. **A revoked device and the server against a device that missed the rotation.** An epoch record is signed with the
   previous head key ([ROT-2]), which a revoked device holds, so with the server's help it can give a device that has
   not yet seen the real rotation an epoch of its own, whose key it reads. *Decided (2026-12-20, #65, review C1):*
   accepted next to AR-P2. Signing the rotation with something the revoked device lacks would need a key outside the
   store, which the design does not have, and the attack needs the server and a device the owner has already revoked.
   The misled device writes under the false key only until it meets the real head: it then sees `fork` ([HED-2]) and the
   owner moves the items from a trusted device, as for AR-P2. A device that is lost or stolen is revoked from another
   device at once ([ROT-1], [SRV-23]), and the device list shows when each device last signed in ([SRV-24]).
11. **Web pages as clients of the server.** *Decided (2026-12-24, #172, review S1):* no. The server refuses requests
   that a browser sends for a web page ([SRV-27]). Every client is an extension or an app, and allowing any origin let
   a page spend its visitors' sign-in requests. If a web client is ever wanted, the operator would name the origins
   that may use the server; nothing is reserved for that now.

---

## 18. Sharing between identities *(draft, not implemented)*

*Status:* the design agreed in #31, written as rules for review. Nothing here is implemented. Clients and servers of
format version 1 reject a shared head (`bad_field`: a key entry of kind `member`, a `roster`), so a store shared
before every device is updated fails closed ([SHR-18]).

Terms: the **owner** of a store is the identity whose account id is the head's `account`. A **member** is another
identity that the owner wraps the store's `VK` to. A **shared store** is one whose first head carries a `roster`
([SHR-6]); every other store is a **private store**. The first version shares only between rootcard identities, owner
and members alike (#91), only when the member's sync server is the owner's (#92), never in direct mode ([SRV-16]),
and every member can read and edit items (#93). Only whole stores are shared; an item moves between stores by being
re-encrypted under the target store's keys.

- **[SHR-20]** **A store is named by its owner and its id.** Store ids are unique per identity only, so wherever a
  client or the server keeps, compares or names a store once sharing is supported (saved heads, the agreed head and
  pending changes of [CLI-8], the newest roster counter [SHR-11], the stores that did not open and the marks of
  [CLI-15], item names in autofill, the server's storage and endpoints [SHR-17]), it uses the pair (`account`,
  `store`). A store id that is already held for another account is a different store.

### 18.1 Share key

- **[SHR-1]** **Share key set.** An identity that shares, or is shared with, has one current `share_secret`, 32 random
  bytes. With `ctx = canonical({ "account": <the identity's account id> })`:
  ```
  share_box_secret = HKDF(share_secret, "", frame("rootpass/share/box/v1",  ctx))    X25519  → "box"
  share_sign_seed  = HKDF(share_secret, "", frame("rootpass/share/sign/v1", ctx))    Ed25519 → "sign"
  ```
  If `share_sign_seed` is unusable (rootcard [CRY-9]), the device draws a new `share_secret`. `box` receives the wraps
  of stores shared to the identity ([SHR-9]); `sign` signs the rosters of the stores it owns ([SHR-10]).
- **[SHR-2]** **Where it lives.** `share_secret` is kept only in the identity's private stores, as an item of type
  `share_key` (docs/ITEMS.md) with `fields: { "secret": "<b64u 32 bytes>", "gen": g, "created": t, "published"?: true,
  "retired"?: [ { "secret", "gen" }, … ] }`, one in each private store. `gen` is the key's generation, 1 for the first;
  `retired` holds earlier secrets that may still be needed to unwrap ([SHR-5]). A client never shows it as an item,
  never reads or adopts one from a shared store, never moves or copies one into a shared store → `bad_item`, and never
  writes one into a plaintext export ([EXP-3]). A new private store gets it as the others hold it.
  **Which one is current.** Where the private stores hold different `share_key` items, the one with the greater `gen`
  is current and is written to every private store; a device never takes a lower `gen` than one it has held. Two keys
  of the same `gen` (two devices that made or replaced it at the same time): the one whose `box` is published
  ([SHR-3]) wins, else the one with the smaller `sign` key bytes; the other goes into `retired`. *Rationale:* an item
  rather than a body field, because a client of format version 1 keeps an item of an unknown type and does not show it
  ([ITM-3]), while it rejects a body with an unknown member.
- **[SHR-3]** **Publishing.** The identity publishes `app.rootpass.share = { "v": 1, "gen": g, "box": "x25519:…",
  "sign": "ed25519:…" }` in its rootcard public profile, which needs its account key: the client asks for the rootcard
  password to publish. A current key that is not yet published lacks `published`; the client sets it once the profile
  holds the key, and until then asks for the password at every unlock and neither shares a store nor accepts one. It
  publishes again after a new rootcard instance (rootcard [VER-6]). A client reads another identity's profile only
  verified (rootcard [DAT-2]) and never older than one it has seen (rootcard [DAT-3]). At every unlock a client compares
  the published keys with its current `share_secret`: a published `gen` lower than its own, or the same with other keys,
  is published again; a greater one, or one it does not hold, is a warning to the user, and the client never adopts a
  key from the profile.
- **[SHR-4]** **Fingerprints and pins.** The fingerprint of a share key set is `fp =
  SHA-256(frame("rootpass/share/fingerprint/v1", canonical({ "account", "box", "sign" })))`, shown as its first 16 bytes
  in Crockford base32 (26 characters, grouped as the client likes). A client takes another identity's share keys only
  from that identity's public profile, shows the fingerprint, and keeps them after the user confirms as an item of type
  `contact` (docs/ITEMS.md) with `fields: { "account", "handle", "gen", "box", "sign", "confirmed": t }` in a private
  store, under the same rules as [SHR-2]. Where the private stores hold different `contact` items for one account, the
  one with the greater `gen`, and of the same `gen` the later `confirmed`, wins and is written to every private store.
  The owner wraps only to a pinned `box`, never to one read from a body; a member verifies rosters only with a pinned
  `sign`. A pinned identity whose published keys change is used again only after the user confirms the new
  fingerprint; nothing follows a new key by itself, and a lower `gen` than the pin's is never confirmed.
- **[SHR-5]** **Replacing the share key.** Revoking a device ([ROT-1]) of an identity that has a share key, and
  replacing its kit because the old one may be exposed ([KIT-4]), also replace the share key: whoever held the device
  or the kit can read it from the private stores. The client asks for the rootcard password ([SHR-3]), records the
  replacement with the revocation or the kit ([CLI-15] 4), and writes a new `share_secret` with `gen + 1` to every
  private store, the old one moving to `retired`; it then publishes the new key. The rotation that the revocation or
  the new kit makes in each store the identity owns carries a roster signed with the new `sign` key ([SHR-10]), and so
  does every later roster.
  1. **The identity's own devices** unwrap with the current secret or a retired one, so a store shared to the identity
     keeps opening until its owner wraps it to the new `box`. A retired secret only unwraps: it never signs, and an
     owner device accepts a roster signed with a retired key of its own only when it is the roster of the head it
     already holds for the store, or at a first contact that [CLI-15] 5 aligns and so signs again. A roster signed with
     an own `sign` key the device does not hold leaves the store unopened ([CLI-15] 1) until its private stores have
     synced, never rejected for good: the device syncs its private stores before the shared ones. A retired secret is
     dropped once every store shared to the identity that the device holds opens with the current one; a store that is
     wrapped only to a dropped secret is offered again only after the owner shares it again. When the server's head of
     a store the identity owns carries a roster signed with a retired own key that is not the one of the device's held
     head (a device that had not yet learned of the replacement uploaded it, or the losing key of two made at the same
     time signed it), the device shows the store's members and devices as that head lists them and, after the user
     confirms them, aligns the store with a private store as in [SHR-19] 3, which always gives it a new `VK` ([ROT-3])
     since the revoked device may know this one, and signs the roster with the current key at `n + 1` on top of that
     head; until then the store stays unopened ([CLI-15] 1). Members accept the new roster as any other ([SHR-11]).
  2. **Owners.** An owner's client that sees a member's published `box` change rotates that store ([ROT-1]) after the
     user confirms the member's new fingerprint, and wraps to the new `box`. A member accepts a roster signed with the
     owner's new key only after the user confirms the owner's new fingerprint ([SHR-4]).

  *Rationale:* a new key endorsed by the old `sign` key would let a revoked device, which holds the old one, endorse a
  key of its own; until each owner rotates, the revoked device can still open the stores shared to the identity
  (THREAT_MODEL.md AR-P33).

### 18.2 Shared stores

- **[SHR-6]** **Created as shared.** A shared store carries `roster` ([SHR-10]) from its first head (epoch 1, rev 1) and
  on every later head; a private store never carries one. A head without a `roster` → `bad_roster` if the verifier holds
  the store as shared, if `keys` has a member entry, or if `account` is not the verifier's own identity (a member never
  opens a store as private); a head with a `roster` → `bad_roster` if the verifier holds the store as private. *Note:* a
  member who removes the roster and the member entries cannot make a private body that the owner's devices open, since
  it knows only commitments to their box keys ([SHR-8]). *Rationale:* owner devices that are not updated never held the
  store and only fail to open it; no `share_key` or `contact` has to be moved out; and members never see a store's
  history from before it was shared. A client's *Share folder* creates a shared store and moves the folder's items into
  it.
- **[SHR-7]** **Head and body.** `keys` ([HED-5]) gains entries `{ "id": "<member account id>", "kind": "member",
  "wrap": Wrap }`, one per member. Members count towards the 32 entries, and a shared head still has at least one
  device entry. The id of a device entry is 22 characters (16 bytes, [DEV-1]), of a member entry a rootcard account
  id of 52 characters (rootcard [ID-3]), and no member is the owner → `bad_keys`. A shared body ([HED-6]) differs as
  follows, → `bad_body`:
  ```
  Body { "v": 1, "name", "items", "folders"?,
         "devices": { "<device id>": { "box_c": "<b64u>", "auth": "ed25519:…" }, ... },
         "kit"?:    { "box_c": "<b64u>", "added": t },
         "members": { "<account id>": { "handle": "<rootcard handle>", "box": "x25519:…", "added": t }, ... } }
  ```
  It has no `seed`, and a device entry has no `label`, `by`, `weak` or `added`: members learn neither the owner's
  device names nor which device approved which, or which are weaker. The owner's devices take those from the same
  entries in the owner's private stores. Every member entry in `keys` has an entry in `members` and no other identity
  does.
- **[SHR-8]** **Commitments to box keys.** In a shared body the owner's device and kit box keys appear only as
  `box_c = b64u(SHA-256(frame("rootpass/share/commit/v1", box)))`, where `box` is the raw 32-byte X25519 public key,
  so members never learn them ([HED-12]). The last step of unwrapping ([HED-8]) compares the commitment of the
  unwrapping key's `B` with `box_c`. The owner's devices take the box keys they wrap to from the same entries in the
  owner's private stores, where every device of the identity is enrolled ([ENR-4]).
- **[SHR-9]** **Wrapping to a member.** As [HED-8], with the label `rootpass/share/wrap/v1`, `id` the member's
  account id, `account` the owner's account id and `B` the member's pinned `box` ([SHR-4]). The member unwraps with
  `share_box_secret` (current or retired, [SHR-5]), checks `members[id].box` against the `box` it unwrapped with
  → `unlock_failed`, and opens the store as a device does from there ([UNL-1] step 4). Every device of the member
  identity opens it this way with the `share_secret` of its private stores; a member's devices have no entries of
  their own, so enrolling or revoking one changes nothing in the stores shared to it (revoking one replaces the share
  key, [SHR-5]).

### 18.3 The roster

- **[SHR-10]** **Signed roster.** Every head of a shared store carries `"roster": { "n": n, "sig": "<b64u>" }`, with
  ```
  sig = Ed25519.sign(owner's share sign key, frame("rootpass/share/roster/v1", canonical({
          "account", "store", "epoch", "n", "key", "rotated"?: <the head's rotated, when present>,
          "keys": <the head's keys, wraps included>,
          "body": "<b64u SHA-256(canonical({ devices, kit?, members, name } of the body))>" })))
  ```
  Every client verifies it on every head of a shared store, after [HED-2] and once the body is decrypted: `sig`
  verifies strictly with the owner's `sign` key (an owner device's own key, [SHR-5] 1, or the key a member pinned), and
  the signed `account`, `store`, `epoch`, `key`, `rotated` and `keys` equal the head's and the hash equals the
  decrypted body's → `bad_roster`. `roster` is a member of the head, so the head signature ([HED-1]) covers it as
  well, and the schema check of [HED-2] accepts it only in this form. *Rationale:* [HED-2] checks `rotated` only when
  the verifier enters the epoch; without the roster over it, a member could replace it within the epoch and lock out
  every device that missed the rotation.
- **[SHR-11]** **Roster counter.** `n` is 1 at rev 1 and increases by one with every change to what the roster signs
  (a member or device added or removed, a new kit, a new epoch, a new name), across epochs; a head that changes none of
  it keeps `roster` byte for byte. A client keeps, per shared store, the `n` of the last head it and the server agreed
  on ([CLI-8]), and of an imported head ([EXP-6]), and rejects a head from the server, a peer or a file whose `n` is
  lower, or equal with another `sig` → `bad_roster`. Its own heads that the server has not taken do not count: when the
  server's head changed since the agreed head, the owner's device makes its roster changes again on top ([CLI-8]),
  with `n` = the server's `n` + 1, and signs again. The server cannot verify a roster; it refuses only a head whose
  `n` is lower than the stored head's ([SHR-17]). *Rationale:* changes that do not rotate the store key leave older
  rosters valid within an epoch; without the counter a member could write a head that carries one, and bring back a
  member who left or drop a new one.
- **[SHR-12]** **Who changes what.** Only the owner's devices write a head that changes the roster, the epoch, `rotated`
  or `keys`. A member's head keeps `epoch`, `key`, `rotated`, `keys` and `roster` byte for byte and changes only items
  and folders; `name` is bound by the roster, so a member cannot rename the store. A member's device cannot sign a
  roster, so anything else fails [SHR-10] at every other client, and a client does not offer a member to rename the
  store, give it a new store key ([ROT-3]) or change its devices, kit or members.
- **[SHR-13]** **Bounded revisions.** A member holds `VK`, so it could write a head or an item at `rev` 2³² and leave
  the store without a successor ([HED-4], [ITM-1]). Every upload of a shared store the server already holds is one head
  on top of the server's: the client makes it as [CLI-8] re-applies changes, also when the server's head has not
  changed, so it has `rev` = the server's `rev` + 1, and each item record it changes has the stored record's `rev` + 1,
  or 1 for a new item. In a head that starts a new epoch ([ROT-1]), a record that is only re-encrypted keeps the stored
  `rev`, and one that was also edited has the stored `rev` + 1. The server refuses anything else → 409 `stale`
  ([SHR-17]). A member and a server together can still end a store this way (THREAT_MODEL.md AR-P35).
- **[SHR-21]** **A head that verifies but does not open.** The server cannot see a body, so a member can upload a head
  that keeps `epoch`, `key`, `rotated`, `keys` and `roster` but whose body does not decrypt or does not match the roster
  (`bad_body`, `bad_roster`), or whose body lists an item at another `rev` than its record has. In a shared store a
  device checks, as part of [HED-11], that every listed `rev` equals its record's → `bad_item`. The server can also
  cause an item to fail, by damaging or withholding its record (`bad_item`, `incomplete`). When the server's head of a
  shared store verifies ([HED-2]) but its body or a listed item fails, the device **repairs** the store if 1 and 2 allow
  it for everything that fails, and otherwise waits (3).
  1. **What a repair is.** The device makes a head on top of the server's (`rev` + 1, `prev` = its hash), re-applies its
     own changes as [CLI-8] does, uploads it, and tells the user which store was repaired. When the body opens, its
     folders and every listed item that passes its checks are kept, and only the failed items are replaced; `devices`,
     `kit`, `members` and `name` come from the last good state if they do not match the roster. When the body does not
     open, everything comes from the last good state. A body that does not open or does not match the roster is repaired
     only by a device whose last good head has the same `epoch`, `key`, `rotated`, `keys` and `roster`, byte for byte,
     since that roster signs the same `devices`, `kit`, `members` and `name`. A record the server holds unchanged stays
     as it is; any other the repair restores is encrypted again as a changed item ([SHR-13]).
  2. **When a device repairs by itself.** Only when that cannot undo a change it has not seen:
     - a failed item whose listed `rev` and `hash` are those of the record the device holds is restored from that record;
     - a body that does not open, and an item whose record has the listed `hash` but fails otherwise, are the work of
       whoever wrote the head, since the head's signature covers them. They are replaced from the last good state if the
       head's `prev` is the hash of the device's last good head; an item that is not in that state is left out;
     - a body that opens and whose items all pass, but that does not match the roster, needs no item from the last good
       state and is always repaired.
  3. **Otherwise the device waits.** It may lack newer changes, and an item whose record is missing or does not have the
     listed `hash` may be the server's doing. It keeps its last good state and its own changes, uploads nothing to the
     store, tells the user, and tries again at every sync, so that a device that holds the newer version can repair the
     store. If 1 allows a repair, the user can choose to repair from this device instead, after the client has said
     which items (or, when the body does not open, that the whole store) go back to this device's version, from when
     that is, and that newer changes on other devices are lost; a failed item this device does not hold is left out.

  The owner then decides whether to remove the member who broke the store ([SHR-16]); a store that keeps being broken
  this way is recovered into a new shared store (AR-P35). *Rationale:* a device that was offline for long verifies the
  newest head but holds older items. If it repaired every failure from its own state, a server that damages one record
  could have it sign an older version as the newest, a rollback that every other device would accept (T-P5).

### 18.4 Members

- **[SHR-14]** **Adding a member.** The owner's client finds the identity by handle or account id (rootcard
  `GET /id/lookup`, `GET /id/{account}/public`), shows its handle, full account id and fingerprint, and pins it
  ([SHR-4]) after the user confirms. It adds the key entry and the `members` entry in a new head with `n + 1`, signs
  the roster, and sets the server's member list ([SHR-17]).
- **[SHR-15]** **Accepting.** A client finds a store shared to its identity in the server's list ([SRV-13], with
  `account`). It verifies it as a first contact ([HED-2] with `account` the owner's id), opens it ([SHR-9]), checks the
  roster ([SHR-10]) and shows the store's name, the owner's handle and fingerprint from the owner's public profile, and
  the full account id. It keeps the store only after the user confirms ([HED-12]), and pins the owner then ([SHR-4]).
  A store the user declines is removed from the server's member list as when leaving ([SHR-16]), and so is not offered
  again. Share box keys are public, so anyone can wrap a store to a member and sign a roster with a key of their own:
  this confirmation, with the owner's fingerprint, and the server's member list ([SHR-17]) are what keep a store of an
  attacker's choosing out (T-P11). A store shared at another server than the client's own is not offered (#92).
- **[SHR-16]** **Removing and leaving.** The owner removes a member with a rotation ([ROT-1]) that drops the key entry
  and the `members` entry, and sets the server's member list without it. A member that leaves or declines deletes its
  copy and removes itself from the store's member list at the server. The owner's client sees the member list lack a
  member the roster still holds, and asks the owner before it rotates the member out: the server's word alone removes
  nobody's entry. Until then the member's wrap stays in the head, as for a device that is revoked offline.
- **[SHR-17]** **Server.** The server names a shared store by (`account`, `store`) ([SHR-20]) and keeps a member list
  for it.
  1. **Endpoints.** `GET /v0/stores` ([SRV-13]) lists, with `account`, the identity's own stores and those it is a
     member of. A member reads and writes a store shared to it at `/v0/accounts/<owner>/stores/<store>`, with the
     requests and answers of `/v0/stores/<store>`, and leaves with `POST /v0/accounts/<owner>/stores/<store>/leave`. The
     owner sets the complete member list with `PUT /v0/stores/<store>/members` and `{ members: [<account ids>], nonce,
     sig }`, `sig = Ed25519.sign(device auth, frame("rootpass/server/member/v1", canonical({ "account", "device",
     "members", "nonce", "store", "url" })))` on a fresh challenge, as [SRV-23] → `unauthorized`.
  2. **What a member may write.** A member's session reads and writes only the stores it is a member of, and deletes
     none ([SRV-9]); a head it writes keeps `epoch`, `key`, `rotated`, `keys` and `roster` of the stored head byte for
     byte → 403 `not_allowed`. Every head of a shared store, from the owner or a member, is the stored `rev` + 1, its
     changed item records each the stored record's `rev` + 1 or 1, or the stored `rev` in a new epoch ([SHR-13]), and
     its `roster.n` not lower than the stored head's ([SHR-11]) → 409 `stale`.
  3. **Quota and lifetime.** Shared stores count towards the owner's quota ([SRV-10]) under a limit of their own, by
     default a quarter of it, so members cannot stop the sync of the owner's private stores → 507 `quota`. Forgetting
     the owner's identity ([SRV-9]) deletes the stores it owns with their member lists; a member's copy then stays on
     its devices and is offered for export. Switching to direct mode while the identity owns or is a member of a
     shared store → 409 `shared`.
- **[SHR-18]** **Recovery, export and rollout.** No identity recovers another's access: a member that lost every
  device recovers its private stores with its own kit ([UNL-4]), and with them `share_secret` and the stores shared to
  it. An export file ([EXP-1]) carries `roster` with the head; importing a shared store verifies it ([SHR-10],
  [SHR-11]) and takes the owner's `sign` key only from a pin. Items of type `share_key` and `contact` are never offered
  from an export ([EXP-6]), so an old file brings back neither an exposed key nor an outdated pin. Before the first
  share, the client tells the user that every device of the identity must run a version that supports sharing, since
  older ones cannot open shared stores.

### 18.5 With several stores

- **[SHR-19]** **Stores shared to the identity among its own** ([CLI-15]). A device holds the stores shared to its
  identity as it holds its own: it opens them at unlock, autofill and the store selector use them (the selector marks
  shared stores), it syncs them, and it offers a new one by [SHR-15] instead of [CLI-15] 5; such a store is never
  aligned with the identity's own. Everything else in [CLI-15] concerns only the stores the identity **owns**:
  1. A new store ([CLI-15] 3) gets the devices that every open store the identity owns lists, with their box keys and
     the kit from a private store; a store shared to the identity never lends it a device or the kit.
  2. Device changes ([CLI-15] 4) are made, recorded and caught up in the stores the identity owns, with the box keys of
     its private stores. A store shared to it has no entries for its devices ([SHR-9]) and is never changed by them;
     revoking a device replaces the share key instead ([SHR-5]). The device list shows the devices of the private
     stores.
  3. **A shared store the identity owns that a device has not held** ([CLI-15] 5), made on another of its devices, is
     shown as shared and owned by the identity instead of by the device that created it, since a shared body names no
     approver ([SHR-7]); its roster must verify with an own `sign` key ([SHR-5] 1). The confirmation also shows its
     member list, and says that a member the identity has not pinned ([SHR-4]) is dropped when it is aligned, since a
     roster signed with a retired key may not be the owner's own list. It is aligned with a private
     store, never with a store shared to the identity: the selected store if it is private, else the first private store
     by id. Devices and the kit are compared and carried in by `box_c` and `auth` against that store's entries, and the
     new `VK` it always gets comes with a roster signed with the current key at `n + 1`.
  4. A kit unlock ([UNL-4]) enrolls the new device in the stores the identity owns; the stores shared to it open with
     the `share_secret` of the recovered private stores ([SHR-18]).
  5. A move to another server ([CLI-14]) while the identity owns or is a member of a shared store → `shared`: members
     must use the owner's server (#92).
  6. The stores shared to the identity count towards the 64 stores a device holds ([LIM-1]).

Codes this section adds (to §15 once implemented):

| Code | Meaning |
|---|---|
| `bad_roster` | A shared store's roster is missing, does not verify, does not match the head or body, or is older than one already verified |

The server adds 403 `not_allowed` and 409 `shared` ([SHR-17]); a client refuses a move to another server with
`shared` ([SHR-19]).

*Note:* member account ids appear in the clear in `keys`, and the server holds each store's member list, so the
server learns who shares with whom (THREAT_MODEL.md AR-P3).
