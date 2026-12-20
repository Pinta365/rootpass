# Review: passkey + master password as an alternative to rootcard for S1

| | |
|---|---|
| Date | 2026-12-20 |
| Subject | Issue [#50](https://github.com/rootcard/rootpass/issues/50): `R` derived from a master password with Argon2id, `D` unchanged |
| Read against | [SPEC.md](../../spec/SPEC.md), [THREAT_MODEL.md](../THREAT_MODEL.md), [DECISIONS.md](../DECISIONS.md) at `30c7010`; rootcard SPEC and THREAT_MODEL at `main`; the extension's unlock code for [RC-4] |
| Reviewer | Claude (Fable 5.2), an AI model, asked by the owner for an independent read |
| Kind | Concept review of a proposal. No code exists for it. It does not replace the external review ([#4](https://github.com/rootcard/rootpass/issues/4)) |

## Verdict

**The concept is sound, on conditions.** With `R = f(master password)` and `D` from the passkey or Keystore, the two
halves still hold ([DEV-5], [KIT-3], [HED-8] are unchanged), and G-P1 survives. But the sketch in #50 is incomplete in
ways that decide whether the mode is safe, and its comparison with rootcard is partly wrong. The mode is **not simply
weaker**: it is stronger against remote parties and weaker in recovery and once a second secret has fallen.

Six findings must be settled in the spec before any code (F1–F6). Two of them (F1, F2) are places where a natural
implementation would silently break the claim "nothing outside the user's head can test a password guess".

## What the proposal changes

Only the source of `R`. Today `R` is random and stored in the rootcard vault, so the home, every other rootcard
application ([DAT-7]) and anyone with the rootcard password know it; the threat model already treats `R` as known to
the home (B1, Y2, Y3). In the proposal `R` is stored nowhere and is known to no one but the user.

The price is that `R` drops from 256 bits of entropy to the entropy of a human password. Everything in rootpass that
is safe to publish *because `R` is random* has to be looked at again. That is the core of this review.

## Findings

### F1. `pin(R)` must not exist in the password mode (high)

[RC-4] stores `pin(R) = SHA-256(frame("rootpass/seed/pin/v1", R))` in the device's metadata, in the clear
(`apps/extension/src/device.js`). With a random `R` that is harmless. With a derived `R` it is a password verifier:
anyone who copies the profile's files, without passing user verification, can guess the password offline.

#50 accepts this ("yields only `R`"). It should not be accepted, because it is unnecessary. The pin exists to detect a
replaced `R` in the rootcard vault (T-P7); a derived `R` cannot be replaced. A mistyped password is detected by the
unwrap failing with `R ‖ D` ([HED-8] → `unlock_failed`), or by comparing with the cached `R` after `D` has been
obtained. Both need `D`.

**Condition:** in the password mode no value derived from `R` alone (or from the password alone) is ever stored or
sent: no pin, no verifier, no public key. Every check of the password goes through `D` or `K`. Give the rule an id
and a reject vector.

### F2. Server sign-in must not prove knowledge of the password (high)

#50 leaves "how a new account signs in at rootpassd" open. The obvious answer, a key derived from `R` registered at
the server (what rootcard does for its own locks, rootcard [LCK-7], [FET-1]), would hand rootpassd and a thief of its
storage an offline guess oracle. That is exactly rootcard AR1, which this mode otherwise avoids.

A design that keeps the claim: the account id is random and made by the first device, which registers first-come with
its `auth` key (`R ‖ D`). A later device is registered by an enrolled device's session, or after kit recovery with a
key derived from `K ‖ R`. Then a password thief alone cannot sign in at all, which is better than T-P12 today.

This has consequences #50 does not list:

- **Enrollment** ([ENR-1], [SRV-8]): the applicant has no session before it is enrolled, but the mailbox needs one.
  The mailbox must accept a post from a party that knows only the mailbox name, with rate limits.
- **[SRV-4], [SRV-9], [SRV-12]** are tied to rootcard instances and proofs; each needs a password-mode form (for
  example, deleting the identity's data signed by the head keys of its stores).
- **Open registration:** anyone can create accounts at a rootpassd. Operators need a switch (closed, or by invitation).

### F3. "Salt = account id" is undefined (medium)

Without rootcard there is no identity, so there is no account id. It has to be chosen: a random id (the user cannot
remember it, so a new device gets it from the approver, and the kit must carry it) or a name the user types (public
and predictable, which allows precomputation against a target before any other secret is stolen). A random id is the
safer choice and costs little, since both enrollment and kit recovery already involve a second artefact.

**Condition:** define the account id, where a new device and a kit recovery get it, and put it on the kit.

### F4. Password change is S1 rotation, and the kit is the trap (medium)

Agreeing with #50 that this is the hardest part, with one addition. The kit entry is wrapped to `HKDF(K ‖ R)`. After a
change to `R'`, the old kit wrap is still in the head, so **the old password with the old kit keeps opening the
store** until the kit is replaced. The changing device cannot rewrap it: it does not hold `K`.

**Condition:** the head that carries the first device's new wrap also replaces the kit and rotates `VK` ([KIT-4]), so
a password change always prints a new kit. Other devices rewrap themselves at their next unlock (they need the old
`R` from their cache, or typed in strict mode, and the new password); until then their old entries still need their
`D`, which is acceptable. Specify it as a state machine with vectors, including two devices changing at once and a
change overtaken by another head ([CLI-8]).

Note that rootcard mode has no rotation of `R` at all ([RC-4]: "never replaces its `R`"), so this flow would give the
password mode something rootcard mode lacks.

### F5. The derivation needs more than "Argon2id with rootcard's parameters" (medium)

- Follow rootcard [LCK-7] and [LCK-8] exactly: `UTF-8(NFC(pw))`, at least 12 characters, a common-password check.
  Without the normalization rule a password typed on Android and in Chrome can differ and lock the user out.
- Do not use the Argon2id output as `R` directly: `R = HKDF(Argon2id(…), "", frame("rootpass/seed/password/v1", ctx))`,
  with a random 16-byte salt and the parameters stored beside the account id so they can be raised later. rootcard's
  default is `m = 64 MiB, t = 3, p = 1` with bounds in [LCK-6]; the same bounds should be enforced.
- [CRY-1] ("rootpass runs no Argon2id of its own") changes. The implementation risk is low: both clients already run
  rootcard's Argon2id to open the rootcard vault, so no new primitive or crate is needed.
- AR-P23's strength estimate is too weak to be the only floor for this password.

### F6. Two modes need a hard boundary (medium)

Every key context includes `account`. If password-mode account ids are a namespace of their own (a prefix that a
rootcard account id can never have), no key or wrap of one mode can be taken for the other, and a server cannot
present an identity in the wrong mode. Moving an identity between modes in place is then impossible by construction;
it is an export and import into a new identity. Say so, and add reject vectors.

## Where the issue's analysis is wrong or incomplete

1. **T-P22 is not "lost".** T-P22 is a hijacked rootcard identity moved to a new instance. With no identity and no
   home there is nothing to hijack, and [RC-5] (writing `R` into an attacker's instance) cannot happen. The threat is
   not applicable; it is not a new accepted risk. The 30-day re-entry ([UNL-3]) keeps a purpose, though a different
   one: making sure the user still knows a password that nothing can reset.
2. **"Shown as weaker" is too simple.** See the comparison below. The honest label is "no recovery if you forget the
   password", not "weaker".
3. **The server claim holds only with F1 and F2.** "The server holds nothing to test guesses against" is true of
   today's formats (checked: `auth` and `box` need `R ‖ D`, the kit box needs `K ‖ R` and is confidential, the
   enrollment request is under a 128-bit code, export files hold heads and records only). It stops being true the
   moment sign-in or a pin is derived from `R`.
4. **Strict mode changes meaning.** Today a thief with `D` in strict mode must guess the rootcard password online at
   the home, rate limited (rootcard [FET-3]). In the password mode the same thief guesses offline against the device's
   own wrap. #50 says unlock modes are "unchanged"; the rule is, the protection is not.

## Comparison

Who can test a guess of the password, and what the password is worth once another secret is gone:

| | rootcard mode (today) | Password mode (with F1–F6) | Proton Pass |
|---|---|---|---|
| Knows S1 outright | The home; every other rootcard application; a rootcard password thief | No one | n/a (one secret) |
| Can guess the password offline, with nothing else stolen | The home and a thief of its storage or of an account file (rootcard AR1) | No one | Proton and a thief of its storage: the user key is encrypted under a bcrypt hash of the password |
| The password is typed into | The rootpass client, and the home's own pages (rootcard AR2) | The rootpass client only | Proton's apps and web pages |
| Password alone opens the vault | No | No | Yes (2FA gates sign-in, not decryption) |
| Thief with `D` (device past user verification), everyday mode | Opens (AR-P4) | Opens (AR-P4) | n/a |
| Thief with `D`, strict mode | Online guesses at the home, rate limited | Offline Argon2id guesses | n/a |
| Thief with the kit and a ciphertext copy | Needs `R`: free for the home and other applications, online guesses for outsiders | Offline Argon2id guesses | n/a |
| Forgotten password | Recoverable with the rootcard recovery key (`restore` carries `R` over) | Final once no device caches `R` | Recovery phrase or file; a plain reset loses the data |
| Hijack of the identity (T-P22) | Mitigated ([RC-6]), residual AR-P18 | Not applicable | Account takeover at the provider is possible |
| Third parties that must be up | The home (first unlock, strict mode, re-entry) | None | Proton |

Read as a whole: the password mode replaces "`R` is free for the home and for rootcard applications, and rate limited
for everyone else" with "`R` costs an offline Argon2id search, and only for someone who already holds `D` or `K`". For
a user with a strong password it is the stronger S1. For a user with a weak one it removes the rate limit that
rootcard gives against outsiders. Against Proton Pass it remains clearly stronger: there the provider's database is
enough to start guessing, and the password alone decrypts. The nearest published design is 1Password's two-secret
derivation, with the difference that there the second secret is one key copied to every device and the wrapped keys
are at the server, while here it is per device and behind user verification.

Unchanged in both modes, and worth stating in THREAT_MODEL.md regardless of #50: a passkey synced by Google Password
Manager or iCloud Keychain makes `D` obtainable outside "that device" ([DEV-1]). With a derived `R`, the passkey
provider plus a ciphertext copy can then guess offline, which is one more reason for the password floor in F5.

## What the proposal costs

- **Review surface.** A second S1 source, a rotation flow for `R`, new server registration and mailbox rules. Most of
  the risk is in state handling (F4) and mode separation (F6), not in cryptography.
- **Settled decisions change:** DECISIONS.md rows *Unlock* and *Emergency kit* ("requires rootcard"), the project
  brief, the product description ("unlocked with a rootcard identity"), [CRY-1], G-P1's wording, P3 and P6.
- **Support burden:** a forgotten password with no caching device is total loss with nobody to appeal to. The client
  must say this at setup in plain words.

## Recommendation

1. **Go in principle**, as an alternative with rootcard as the default. The security argument holds.
2. Before any code: a spec PR that settles F1–F6 with rule ids, labels in SPEC §2 and `LABELS`, accept and reject
   vectors, and the THREAT_MODEL.md changes above (T-P22 not applicable; strict mode; the kit thief; the passkey
   provider).
3. Agreeing with #50 on timing: the spec should exist before the external review so that reviewers see both modes;
   it should not delay v1. If the spec is not ready by then, hold the mode until after the review rather than add it
   unreviewed.
4. Of the alternatives in #50, derived `R` is the right choice over a wrapped random `R`: a wrapped `R` needs a place
   to live, and every such place is a guess oracle; it also makes a password change cosmetic, since the old password
   still opens the old blob.

## Sources

- rootcard [SPEC](https://github.com/rootcard/rootcard/blob/main/spec/SPEC.md) ([LCK-6]–[LCK-8], [FET-1]–[FET-3],
  [KT-3], [DAT-7]) and [THREAT_MODEL](https://github.com/rootcard/rootcard/blob/main/docs/THREAT_MODEL.md) (AR1, AR2,
  T11, T12), read 2026-12-20.
- [Proton Pass security model](https://proton.me/blog/proton-pass-security-model) (user key encrypted with a bcrypt
  hash of the account password; SRP) and [Proton Pass extra password](https://proton.me/support/pass-extra-password).
  That 2FA does not take part in decryption, and the 1Password comparison, are from the vendors' public
  documentation as the reviewer knows it, not re-verified for this review.
