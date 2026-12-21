# Security review: rootpass at `1fe640b`

| | |
|---|---|
| Date | 2026-12-20 |
| Subject | The whole repository at commit `1fe640b` (version 0.3.1): the core, the bindings, `rootpassd`, the extension, the Android app, CI and release workflows |
| Read against | [SPEC.md](../../spec/SPEC.md), [THREAT_MODEL.md](../THREAT_MODEL.md), [DECISIONS.md](../DECISIONS.md), [ARCHITECTURE.md](../ARCHITECTURE.md) and [REVIEW.md](../REVIEW.md) at the same commit; the `rootcard` crate 0.3.6 as vendored by Cargo |
| Reviewer | **Claude Fable 5.2**, an AI model by Anthropic, asked by the owner. This is an AI review: every part of it (plan, reading, tests, this text) was done by the model, and no human has checked the findings |
| Status | SY1 and A1 are fixed in the change that adds this report, at the owner's request; each says how. Fixed since: A2, A3, A5, A6 (Android), A7, A8, E1, E2, E3, E4, E5, E6, SY2, SY3, SY4, SY5. Everything else is open. File and line references are to `1fe640b` |
| Kind | Internal code and design review. It does not replace the external review ([#4](https://github.com/rootcard/rootpass/issues/4)), and it is not evidence that rootpass is safe to use |

## Verdict

**The cryptographic core and the server hold up. The client code around the core does not yet.**

In the core, the format and the key hierarchy do what the spec says. Reading found no way for the server, the home, a
network attacker or the holder of one half to read a store or forge a head. The findings there are two gaps in the
threat model (C1, C2) and details. The server's findings are about availability, not about secrets.

The weak part is what the clients do with verified data:

- The sync algorithm, which both clients share, loses data. A server can destroy a device's local copy (SY1), and
  with an honest server an edit that was not yet uploaded is silently dropped when another device is two revisions
  ahead (SY2).
- The Android app's list of trusted browsers pins test certificates, one of them with a published private key, so any
  app can pose as a browser and be offered a site's login as verified (A1).
- Neither client clears the clipboard in the usual copy, switch, paste sequence (E1, A2).
- The Android signing key is available to every CI run of a branch in the repository (CI1).

39 findings: 3 high, 6 medium, 21 low, 9 info. SY1 and A1 are fixed in the change that adds this report. SY2 was open
and should be fixed before anyone relies on a test build; it is fixed since (#69).

## Scope and method

The plan was: (1) read the normative documents and build a list of what the code must enforce; (2) read the code
against that list, component by component, attacker by attacker (Y1–Y12); (3) run the project's own checks;
(4) confirm the findings that can be confirmed by a test; (5) write this report.

| Part | How it was read |
|---|---|
| `crates/rootpass` (core) | Every source file, line by line, against the rule ids it cites |
| `crates/rootpass-server` | Every source file, line by line; the HTTP binding in `bin/rootpassd.rs` |
| `crates/rootpass-wasm`, `crates/rootpass-ffi` | Every exported function: argument checks, wiping, randomness |
| `apps/extension` | Every source file, the manifests and the scripts, by a second instance of the same model given only this part; its findings were then checked against the code, and its test scripts run again, by the first |
| `apps/android` | Every Kotlin source file, the manifest and the build files, by a third instance in the same way; the digests in A1 were checked against their published sources |
| `.github/workflows`, `deny.toml`, build scripts | Triggers, permissions, secrets, pinning |
| `rootcard` 0.3.6 | Only the functions rootpass calls for encoding, KDF bounds and signatures; rootcard itself is out of scope |

Checks run on the reviewed commit, all passing: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D
warnings`, `cargo deny check` (advisories, bans, licenses, sources). Findings C1 and C2 were confirmed with throwaway
tests against the core's public API; S1 follows from the existing test `rate_limits`; SY1, SY2, SY3 and SY5 were
reproduced with the extension's own sync code, and E1–E4 probed in headless Chrome. The throwaway tests are not part
of the repository; the tests for the two fixes are.

With the fixes for SY1 and A1 in place these also pass: the extension's unit tests (`npm test`) and its browser tests
in headless Chromium against a local `rootpassd` with a password identity (the steps that need a rootcard home were
skipped); the Android unit tests (`testDebugUnitTest`, including the sync flow against a local `rootpassd`) and
`lintDebug`. The Android APK was not built, and nothing was run on a device (see [Not covered](#not-covered)).

Severity is judged against the threat model, not against a generic scale:

- **High**: an attacker the threat model names reads, changes or destroys secrets with no accepted risk covering it,
  or secrets are lost in ordinary use.
- **Medium**: the same, under an extra condition that is realistic; or a weakness in the supply chain or in availability
  with real impact.
- **Low**: hardening, a limited denial of service, or a gap between the documents and the code that an attacker gains
  little from.
- **Info**: a mismatch or an observation with no security impact today.

## Findings

| Id | Severity | Part | Finding | Status |
|---|---|---|---|---|
| SY1 | high | extension, Android | The merge path stores the server's records unchecked and deletes local ones | fixed |
| SY2 | high | extension, Android | A newer head is taken as a fast-forward without proof that it extends the local one: unsynced edits are lost | fixed (#69) |
| A1 | high | Android | The trusted-browser list pins test keys, one of them public | fixed |
| CI1 | medium | CI | The Android signing key is available to every CI run of a branch in the repository | fixed ([#63](https://github.com/rootcard/rootpass/issues/63)) |
| S1 | medium | server | One address can lock an identity out of signing in | fixed ([#64](https://github.com/rootcard/rootpass/issues/64)) |
| SY3 | medium | extension, Android | Epoch records from the server are stored before they are verified | fixed ([#70](https://github.com/rootcard/rootpass/issues/70)) |
| E1 | medium | extension | The clipboard is not cleared when the vault page is not focused or is closed | fixed ([#71](https://github.com/rootcard/rootpass/issues/71)) |
| A2 | medium | Android | The clipboard is not cleared when rootpass is not in front | fixed ([#72](https://github.com/rootcard/rootpass/issues/72)) |
| A3 | medium | Android | The web origin comes from the first node that has one, not from the fields that are filled | fixed ([#73](https://github.com/rootcard/rootpass/issues/73)) |
| CI2 | low | CI | Gradle dependencies are pinned by version only | fixed ([#63](https://github.com/rootcard/rootpass/issues/63)) |
| S2 | low | server | A stolen session token can remove every device of a password identity | fixed ([#64](https://github.com/rootcard/rootpass/issues/64)) |
| S3 | low | server | Unauthenticated strings become keys of the rate table | fixed ([#64](https://github.com/rootcard/rootpass/issues/64)) |
| S4 | low | server | The client address is the first element of `X-Forwarded-For` | fixed ([#64](https://github.com/rootcard/rootpass/issues/64)) |
| S5 | low | server | Memory a signed-in identity can take is not bounded | fixed ([#64](https://github.com/rootcard/rootpass/issues/64)) |
| S6 | low | server | The request line and headers have no size limit | fixed ([#64](https://github.com/rootcard/rootpass/issues/64)) |
| C1 | low | core, design | A revoked device and the server together can keep a lagging device in the old key's line | accepted, AR-P2 ([#65](https://github.com/rootcard/rootpass/issues/65)) |
| C2 | low | core, design | The enrollment code admits whoever holds it and the first half | fixed ([#65](https://github.com/rootcard/rootpass/issues/65)) |
| B1 | low | bindings | A random source that fails in the middle of an operation gives zeros | fixed ([#65](https://github.com/rootcard/rootpass/issues/65)) |
| SY4 | low | extension, Android | Store-level changes are lost in a merge; a manual key rotation is undone | fixed ([#66](https://github.com/rootcard/rootpass/issues/66)) |
| SY5 | low | extension, Android | Local writes are not atomic, and one unreadable record blocks unlock | fixed ([#66](https://github.com/rootcard/rootpass/issues/66)) |
| E2 | low | extension | An open vault page does not lock with the screen | fixed ([#66](https://github.com/rootcard/rootpass/issues/66)) |
| E3 | low | extension | The origin check passes sandboxed documents, and fills are not limited to the top frame | fixed ([#66](https://github.com/rootcard/rootpass/issues/66)) |
| E4 | low | extension | "Visible" looks at the field's own style only | fixed ([#66](https://github.com/rootcard/rootpass/issues/66)) |
| E5 | low | extension | The server can move an identity from direct mode back to copy mode unnoticed | fixed ([#66](https://github.com/rootcard/rootpass/issues/66), Android [#79](https://github.com/rootcard/rootpass/issues/79)) |
| E6 | low | extension | A captured login waits in session storage with no deadline of its own | fixed ([#66](https://github.com/rootcard/rootpass/issues/66)) |
| A4 | low | Android | Cards and identities are offered to any app and on http pages | fixed ([#67](https://github.com/rootcard/rootpass/issues/67)) |
| A5 | low | Android | The confirmation screens have no protection against overlays | fixed ([#67](https://github.com/rootcard/rootpass/issues/67)) |
| A6 | low | Android | Responses from the server and the home have no size limit | fixed ([#67](https://github.com/rootcard/rootpass/issues/67)) |
| A7 | low | Android | An asset-links cache key can exceed the file-name limit and end the process | fixed ([#67](https://github.com/rootcard/rootpass/issues/67)) |
| A8 | low | Android | Locking is not serialised with sync, and the timers need a running process | fixed ([#67](https://github.com/rootcard/rootpass/issues/67)) |
| S7 | info | server | `forget` with another identity's proof loses that identity's log update | fixed ([#64](https://github.com/rootcard/rootpass/issues/64)) |
| S8 | info | server | The signed store delete names neither the server nor a nonce | accepted, [SRV-9] ([#64](https://github.com/rootcard/rootpass/issues/64)) |
| C3 | info | core | The item limit is not enforced by the core | fixed ([#65](https://github.com/rootcard/rootpass/issues/65)) |
| C4 | info | core, spec | The kit's written form differs from [KIT-1]'s text | fixed ([#65](https://github.com/rootcard/rootpass/issues/65)) |
| C5 | info | core, spec | The item hash is not framed | fixed ([#65](https://github.com/rootcard/rootpass/issues/65)) |
| C6 | info | core | The CSV export does not guard against spreadsheet formulas | fixed ([#65](https://github.com/rootcard/rootpass/issues/65)) |
| B2 | info | bindings | Small wiping gaps in the FFI | fixed ([#65](https://github.com/rootcard/rootpass/issues/65)) |
| E7 | info | extension | Smaller observations | partly fixed; rest in #84 |
| A9 | info | Android | Smaller observations | fixed ([#67](https://github.com/rootcard/rootpass/issues/67)) |

The details follow by part, not by severity.

### CI and supply chain

#### CI1. The Android signing key is available to every CI run of a branch in the repository (medium)

`.github/workflows/ci.yml`, job `android` (lines 205–231): the step "Signing key" decodes the repository secret
`ROOTPASS_ANDROID_KEYSTORE` to a file, and the Gradle steps get its password in their environment. The workflow runs
on `pull_request` as well as on `main`, and the job has no `environment:`. `apps/android/app/build.gradle.kts`
(lines 26–47) signs the debug build with the same key.

So the key that signs what users install is readable by:

- any code that runs in `./gradlew testDebugUnitTest lintDebug assembleDebug` for a pull request from a branch of this
  repository (a Gradle plugin, a test dependency, a build script), before anyone has reviewed the change, and
- anyone who can push a branch, by changing the workflow itself.

Pull requests from forks get no secrets, so an outside contributor cannot reach it. The crates and npm releases do
this right: they run in `environment: release` with trusted publishing and no long-lived secret (`release.yml`).

AR-P8 accepts "a compromised developer or store account". This is wider: a single compromised build dependency in a
pull request is enough, and the key cannot be rotated once users have installed (short of Play App Signing).

*Recommendation:* build pull requests unsigned (the debug build already has its own application id). Sign only in a
job that runs on `main` or a tag, inside a protected environment with the owner as required reviewer, with the secret
stored on that environment. For Play, use Play App Signing with a separate upload key, so that a leaked key can be
replaced.

#### CI2. Gradle dependencies are pinned by version only (low)

The Gradle wrapper is pinned by hash (`distributionSha256Sum`) and versions are fixed in `gradle/libs.versions.toml`,
but there is no `gradle/verification-metadata.xml`, so plugins and libraries are not checked against known hashes or
signatures. Cargo (lock file, `cargo deny`), npm for the vendored rootcard client (sha512 in `vendor-rootcard.sh`) and
the CI actions (full commit SHAs) are all pinned by content; Gradle is the exception. With CI1 it is the shortest way
to the signing key.

*Recommendation:* add dependency verification (`./gradlew --write-verification-metadata sha256`) and keep it current.

### Server (`rootpassd`)

The server is untrusted for confidentiality and integrity by design; none of the findings below gives it or anyone
else plaintext or a forged head. They are about availability and about what a session token is worth.

#### S1. One address can lock an identity out of signing in (medium, availability)

`challenge` (`crates/rootpass-server/src/lib.rs:268`), `login` (`:513`) and `put_mailbox_open` (`:480`) charge the
bucket `account:<id>` before anything is authenticated, and the per-identity limit equals the per-address limit
(30 per minute, `RATE_LIMIT`; `http.rs:86`). `POST /v0/challenge` needs only the account id.

An attacker who knows an account id (Y9; account ids are not secret, [PW-1], and a rootcard account id is public)
sends 30 challenge requests at the
start of each minute from one address. The owner's own challenge is then number 31 and gets 429 `rate_limited`, every
minute, for as long as the attacker keeps going. The existing test `rate_limits` shows the mechanism. Sessions that
are already open keep working for up to 12 hours, and the stores stay usable offline, so the effect is: no new
sign-in, no new device, and for a password identity no enrollment request ([SRV-22]).

T-P18 says "an attacker with many addresses can still slow sign-ins down". One address is enough, and it stops them.

*Recommendation:* do not charge the identity's bucket for requests that prove nothing. Limit challenges per address
(and per identity and address together), and charge the identity only for failed sign-ins, or give the identity's
bucket a much higher limit than one address can reach. Update [SRV-10] and T-P18 either way.

#### S2. A stolen session token can remove every device of a password identity (low)

`remove_device` (`lib.rs:578`) needs only a session. [SRV-22] requires the session's device to sign a fresh challenge
before a device is *added* to a password identity, and [SRV-9] requires the same before the identity is forgotten,
because a token alone should not be enough. Removal has no such check. A token thief (T-P18) can remove all devices;
that outlives the token, and the devices can come back only through a device that still holds a session or through
the kit's auth key. Nothing is disclosed.

*Recommendation:* require the signed challenge for removal too, at least in a password identity, and say in T-P18
what a token can still do.

#### S3. Unauthenticated strings become keys of the rate table (low)

`login` (`lib.rs:516–520`) uses `account` as it arrived, before any check of its form, in `self.rate(...)`; the body
may be 8 MiB. `Request.client` comes from `X-Forwarded-For` with `ROOTPASSD_TRUST_PROXY=1` and is as long as the
header. Each stays in memory until the window ends (60 s). With the per-address limit this is bounded (30 × 8 MiB per
address and minute), but it is unnecessary.

*Recommendation:* check the account id's form (`check_kind`, as `challenge` does) before `rate`, and cap the client
string (an IP address is at most 45 characters).

#### S4. The client address is the first element of `X-Forwarded-For` (low)

`bin/rootpassd.rs:165–167` takes the first element. That is the element the client controls when the proxy appends.
The documented Caddy configuration replaces the header (`header_up X-Forwarded-For {remote_host}`), so a deployment
that follows [DEPLOYING.md](../DEPLOYING.md) is fine; a proxy with default settings (nginx `$proxy_add_x_forwarded_for`,
most load balancers) lets every client pick its own rate-limit bucket.

*Recommendation:* take the last element (the one the trusted proxy added), or state in DEPLOYING.md and in the
variable's description that the proxy must replace the header.

#### S5. Memory a signed-in identity can take is not bounded (low)

`put_mailbox` (`lib.rs:769`) has no rate limit and no cap per identity: any session can store 4 KiB under any number
of names, each for 10 minutes. A rootcard `register` (`:496–510`) has no device cap (`MAX_DEVICES` is checked only for
password identities, `:413`, `:461`) and overwrites the auth key of a device id that exists. Any rootcard identity of
an accepted realm can sign in, so on a public server this is open to anyone with an identity.

*Recommendation:* cap mailboxes per identity (a handful is enough for enrollment) and apply `MAX_DEVICES` to rootcard
identities as well.

#### S6. The request line and headers have no size limit (low)

`read_request` (`bin/rootpassd.rs:143–160`) reads the request line and each header with `read_line` into a `String`
with no limit on length or count; only the body is capped. One connection can make the process allocate until the
socket's read timeout ends. The single-threaded design is already AR-P11 and the documented deployment puts a proxy
in front, which limits headers.

*Recommendation:* cap the line length (8 KiB) and the number of headers (64) and answer 431.

#### S7. `forget` with another identity's proof loses that identity's log update (info)

In `forget` (`lib.rs:798–815`) a rootcard proof is checked with `check_proof`, which updates the stored log and
instance of the identity the proof is for; if that is not the session's identity the answer is `unauthorized`, the
router reports no change and the update is not written to disk. Only the owner of both identities can cause it, and
the next sign-in repeats the update.

#### S8. The signed store delete names neither the server nor a nonce (info)

[SRV-9]'s delete signature covers account, store and `rev`. It is bound to one head, so it cannot be replayed after a
write, but it is valid at any server that holds the same head. Whoever can replay it already holds a session and the
signature, so the gain is nil today; noted for completeness, since every other signed server message carries `url`.

### Core and protocol

#### C1. A revoked device and the server together can keep a lagging device in the old key's line (low, design)

`Head::verify` (`crates/rootpass/src/head.rs:289–335`) accepts a new epoch when the epoch record is signed with the
head key of the previous epoch ([ROT-4]). Every device of the previous epoch holds that key, including the one being
revoked. That is what AR-P2 accepts as a *race*: the server keeps whichever head arrives first.

The same step works after the race is lost, against any device that has not yet seen the real rotation, if the server
cooperates (Y8 with Y5, or Y8 with a network position and Y5's store):

1. A revokes B: the real epoch 2 is on the server.
2. B, from the head it still holds, makes its own epoch 2 that removes A and keeps C.
3. The server gives C that head instead of the real one. C verifies it (`rev + 1`, `prev` and `rotated.from` match),
   opens it with its own wrap, and goes on working. What C writes from then on, B reads.
4. C sees `fork` or `stale` only when it meets the real head.

Confirmed with a throwaway test on the core's API. The same holds for a head more than one revision ahead, which
[HED-2] accepts without the chain between.

G-P7 says a revoked device "cannot read anything written after the rotation". That holds for devices that have seen
the rotation. The threat model does not say that the others depend on the server's honesty until they have.

*Recommendation:* state it as an accepted risk next to AR-P2 (it is the price of rotation without a consensus), and
consider showing a change of the device list that arrives by sync ("device A was removed by device B") so that the
user of C notices. Devices that sync directly ([PER-4]) spread the real head faster than a withholding server can
hide it; that is worth saying too.

#### C2. The enrollment code admits whoever holds it and the first half (low, design)

An enrollment request proves knowledge of the code `t` and nothing else (`enroll.rs:85`, `store.rs:287–328`): in a
rootcard identity `add_device` wraps `VK` to whatever box key the request names; in a password identity it also needs
`pin(R)` ([PW-5]). The server's mailbox keeps the last message written to a name (`rootpass-server/src/lib.rs:777`).

Someone who already holds the first half (Y4, or Y2/Y3 for a rootcard identity) and sees the code or its QR code
while the user enrolls a device can write their own request to the same mailbox (with a session of their own, or
through the open mailbox of a password identity) with the same label. The approver takes the later request, the user
confirms the label they expect, and the attacker's device gets `VK` without `D` and without the kit. The user's own
device is not enrolled, which is the only sign.

T-P8 treats the code as a defence against the server only. In fact the code is, for ten minutes, a second half: it
deserves the same care as the kit, and the documents and the clients do not say so. Confirmed for the core with a
throwaway test (a device derived from a different `R` is enrolled by a request under `t`).

*Recommendation:* (1) the mailbox keeps the first message for a name and refuses a second → the attacker has to win
a race against the applicant rather than follow it; (2) say in THREAT_MODEL.md and in both clients that the code must
not be seen by others; (3) consider showing a short fingerprint of the applicant's box key on both devices at the
confirmation step, which closes it.

#### C3. The item limit is not enforced by the core (info)

[LIM-1] gives 10 000 items per store. `Body::from_value` and `put_item` do not count; the body's size (1 MiB) bounds
the list at about 11 600 entries. `check_complete` and `rotate` (`store.rs:231`, `:399`) search the records linearly
per listed item and encode an id per comparison, so a full store costs on the order of 10⁸ small operations per
check. The import parser does enforce the limit (`import.rs:14`).

*Recommendation:* enforce the limit in `Body::from_value` → `too_large`, and index the records by id.

#### C4. The kit's written form differs from [KIT-1]'s text (info)

[KIT-1] says the code is Crockford base32 of `K ‖ check` with `check` the first 2 bytes of the hash. `kit.rs:9–26`
writes `b32(K)` (52 characters) followed by the first 4 characters of `b32(hash)` (20 bits). The two are different
strings. The vectors follow the code. A second implementation written from the text would not interoperate.

*Recommendation:* correct the text of [KIT-1] to what the code and vectors do.

#### C5. The item hash is not framed (info)

[ITM-1]'s `SHA-256(canonical(record))` has no label, unlike every other hash and signature input ([DS-1]). A record is
a canonical JSON object and is never used where another hash is expected, so there is no confusion to exploit; it is
an exception to a rule the spec otherwise keeps without one.

#### C6. The CSV export does not guard against spreadsheet formulas (info)

`plain_export.rs:214` quotes fields correctly but writes a value that begins with `=`, `+`, `-` or `@` as it is. An
item whose title or username was chosen by someone else (an imported file, a shared login) is then a formula when the
unencrypted CSV is opened in a spreadsheet. The file is already plaintext and the user was warned ([EXP-3]); this is
about what opening it does.

*Recommendation:* prefix such fields with `'` in the CSV, or say in the export dialog that the file is for import
elsewhere, not for a spreadsheet.

### Bindings

#### B1. A random source that fails in the middle of an operation gives zeros (low)

`JsRandom::fill` (`crates/rootpass-wasm/src/lib.rs:26–33`) ignores the result of the callback, and `OsRandom::fill`
(`crates/rootpass-ffi/src/lib.rs:64–71`) writes zeros when `getrandom` fails. Both are probed once per call
(`checked`, `random`), which catches a source that is broken from the start. A source that fails between
the probe and a later draw in the same operation yields an all-zero nonce, store key or ephemeral key, silently.
With `crypto.getRandomValues` and the platform generator this is not expected to happen; the cost of being wrong is
a key of zeros.

*Recommendation:* fail closed on every draw: record the failure in the source and check it before the operation
returns, or make `fill` abort.

#### B2. Small wiping gaps in the FFI (info)

`Store::put_item` in the FFI parses the plaintext item into a value that is not wrapped in `Plain`, where the WASM
binding wraps it; `Device::create`/`derive` return early without wiping `r` and `d` when one of them has the wrong
length. AR-P10 already accepts copies the binding layer makes; these two are avoidable.

### Sync in the clients (extension and Android)

`apps/extension/src/sync.js` and `apps/android/.../Sync.kt` are the same algorithm in two languages, so each finding
here is in both unless it says otherwise. SY1, SY2, SY3 and SY5 were reproduced for the extension by running its own
`sync.js` and the WASM core in Node with a stand-in for IndexedDB and a scripted server; for Android they follow from
reading the same lines.

#### SY1. The merge path stores the server's records unchecked and deletes local ones (high)

`sync.js:260–316`; `Sync.kt:311–374`. When both sides have changed, the client rebases its changes on the server's
head. That path starts from the server's records (`const recs = new Map(remoteRecords)`, `sync.js:269`;
`Sync.kt:322`), looks only at the items the device itself changed, and ends in `saveRecords`, which overwrites the
local records and deletes every local record that is not in the set (`sync.js:142–148`). The fast-forward path and
`acceptPut` check every listed record against the head ([HED-11], [SRV-7]) and fall back to the local record; this
path does neither.

A server (Y5) that wants to destroy a device's copy waits until the device has any local change, answers the read
with the agreed head and records of its choosing, answers the upload with `409 fork`, and accepts the merged head.
Reproduced two ways: records with damaged ciphertext → the sync reports `merged`, and every later unlock fails with
`bad_item`; an empty record list → `merged`, no record left on the device, and the vault opens showing none of the
listed items, with no error.

Nothing is disclosed and no head is forged. But the device's own copy is what the design relies on when a server
withholds or deletes (T-P5, local first), and here the server removes it. A user with one device and no export file
loses the store.

On Android two more paths accept records too easily. The fast-forward adopts the head *before* it checks the records
(`Sync.kt:287–293`); when the check fails the open store stays at the new head, the error handler does not reopen the
saved one (`Vault.kt:921`), and the next sync finds the heads equal and saves the head without its records. And
joining a store (`Setup.kt:425–459`) keeps the records it is given without checking that every listed one arrived,
which the extension (`setup.js:173`) and Android's own kit recovery do check.

*Recommendation:* before anything is written, require for every item the new head lists a record (the server's, else
the local one) that `read` accepts under that head → `incomplete`, on every path; never hand unverified records to
`saveRecords`. On Android check with a separate view of the head before adopting, as `acceptPut` does. Add regression
tests with a server that damages records and one that omits them.

*Status: fixed with this report.* In both clients the merge, the fast-forward and `acceptPut` now take, for every
item the new head lists, the record that was sent or else the one the device holds, whichever that head accepts
(`listedRecords` in `sync.js` and `Sync.kt`), and refuse with `incomplete` when there is none; nothing unchecked
reaches `saveRecords`. The fast-forward checks with a separate view before it adopts, and Android's join skips a copy
with a damaged or missing record. Regression tests with a scripted server: `apps/extension/test/sync.test.mjs` and
`SyncHostileServerTest.kt`. SY5 (a write interrupted half-way) is a separate fault, fixed since (#66).

#### SY2. A newer head is taken as a fast-forward without proof that it extends the local one (high)

`sync.js:225–244`, `Sync.kt:279–296`; the same test in `acceptPut` (`sync.js:347`, `Sync.kt:415`) and when an export
file is read (`vault.js:1835–1845`, `Vault.kt:490`). The client calls `verifyHead(remote, local)` and, if it
succeeds, adopts the remote head, with the comment "the server's head extends ours, so it holds every local change".
[HED-2] does not show that: a head two or more revisions ahead is accepted with no link to the local head
(`crates/rootpass/src/head.rs:306–311`; the spec's note says so). When the device has local changes that are not
uploaded, they are discarded, the list of changed items is cleared, and no conflict copy is made.

No attacker is needed. Device A changes a password while offline; device B adds three items and syncs; A syncs.
Reproduced: outcome `pulled`, and A's item is back at the old password. In direct mode, where devices meet now and
then, this is the ordinary case. A server can also cause it by delaying one device's uploads. [CLI-8] promises that
"no edit is lost".

The same test fails the other way for a rotation: A revokes a device (a new epoch, one revision after the agreed
head) while B is three revisions ahead. Every sync on A then ends in `bad_rotation`, the revocation never reaches the
server, and the revoked device keeps its key entry there until A's revision count happens to catch up. Reproduced.

*Recommendation:* choose the path from the device's own state, not from `verifyHead`: fast-forward only when the
local head is the agreed base and nothing is pending; in every other case rebase on the agreed base. The same in
`acceptPut` and for export files. Say in [HED-2] or [CLI-8] that a verified newer head is not thereby a descendant.

*Status: fixed (#69).* [HED-2] and [CLI-8] now say it. Both clients choose the path from the device's own state
(`hasPending` in `sync.js` and `Sync.kt`: a head other than the agreed one, changed items, a pending revocation or
kit): only a device with nothing pending fast-forwards; otherwise a newer head, or one that does not follow from the
device's own (its rotation), is verified against the agreed head and the changes are re-applied on top. `acceptPut`
answers `fork` while something is pending, so the peer asks for a pull; an export file is then read as diverged. A
new store keeps its first head as the base. Regression tests with a scripted server, which fail on the old code:
`apps/extension/test/sync.test.mjs` and `SyncHostileServerTest.kt` (the lost edit, the stuck revocation, the peer's
put).

#### SY3. Epoch records from the server are stored before they are verified (medium)

`sync.js:216–218`, `Sync.kt:264–266`: if the server's `epochs` list is longer than the stored one it replaces it,
before the head is verified and whatever the list holds. One answer with `"epochs": [{"x":1}]` stays on the device
through later honest syncs; the encrypted export then fails with `bad_field` (in the extension inside a click handler
with no error message, so the button does nothing), and the same list goes out in every later upload and to peers.
Reproduced. The export is the backup the documents point to when a server misbehaves (AR-P20, [EXP-2]); the server
can switch it off silently.

*Recommendation:* store only the epoch records a successful `verifyHead` followed; validate on read; report export
errors.

*Status: fixed (#70).* New rule [ROT-5]: a device keeps only the epoch records that verify as a chain back from a head
it has verified, checked by the core (`Head::chain_epochs`, `chainEpochs` in both bindings). Both clients store the
server's, a peer's or a file's records only through it, after the head is verified, and check the stored list again
whenever it is read (uploads, peers, export). The extension shows an export error. Regression tests: the core's
`chain_epochs_keeps_only_the_verified_chain`, and a junk `epochs` answer in `sync.test.mjs` and
`SyncHostileServerTest.kt`, after which the export still builds.

#### SY4. Store-level changes are lost in a merge; a manual key rotation is undone (low)

`sync.js:294–304`, `Sync.kt:349–359`: a merge replays changed items, revocations and a new kit on top of the
server's head, nothing else. A rotation the user asked for ([ROT-3]), a folder change or a device approved just
before are dropped when the sync ends in a merge, after the client reported success. A server can force the merge by
answering `fork`.

*Recommendation:* record a pending rotation and body-level changes the way revocations and items are recorded, and
report success when a sync has agreed.

*Status: fixed (#66).* [CLI-8] now lists what a merge re-applies. Both clients compare the device's head with the
agreed head: a device approved here is carried over with its keys, label, approver and time (the core's
`OpenStore::carry_device`, `carryDevice` in both bindings); a folder added, renamed or removed here takes effect where
the server's side left it as it was; a new store key made here rotates again unless the server's side rotated since.
No extra state is needed, so nothing is dropped after the client reported the change. Regression tests that fail on
the old code: `sync.test.mjs` and `SyncHostileServerTest.kt`, and the core's `carry_device_onto_another_head`.

#### SY5. Local writes are not atomic, and one unreadable record blocks unlock (low)

The extension uses one IndexedDB transaction per write (`db.js:22–35`), Android one file per write (`Db.kt:41–52`);
`saveRecords` and `agreed` are sequences of them. A page or process that ends between the records and the head leaves
records the stored head does not list with that hash, and unlock (`vault.js:223–229`, `Vault.kt:150–157`) throws on
the first one: `bad_item` from then on (reproduced for the extension). Unlock starts a sync, so the window opens right
after unlock. No attacker is needed; with SY1 this is what makes one damaged record fatal.

*Recommendation:* write records, head, base and the changed-item list as one unit (one transaction; on Android a
staged directory or a journal); at unlock, skip and report unreadable records instead of failing.

*Status: fixed (#66).* The extension writes a change (records, head, changed-item marks) and every sync result
(records, head, base, changed items, epoch records) in one IndexedDB transaction (`db.batch`); Android writes them as
one journalled batch that is finished when the storage is opened again (`Db.batch`). Unlock leaves out a record that
does not read, says how many, and the next sync takes it from the server where it matches the device's own head.
Regression tests: a sync that ends at each of its writes in `sync.test.mjs` (the store unlocks before or after the
merge), the repair in both clients' sync tests, a damaged record at unlock in `browser.mjs`, and `DbTest` on the
emulator.

### Extension

E1–E4 were probed in headless Chrome with a throwaway extension; the rest is from reading.

#### E1. The clipboard is not cleared when the vault page is not focused or is closed (medium)

`vault.js:148–153` clears with `navigator.clipboard.writeText('')` from a timer. Chrome rejects that call from a
document without focus (probed: `NotAllowedError: Document is not focused`), the rejection is swallowed, and closing
the page removes the timer. The usual sequence (copy in the vault, switch to the site, paste) therefore leaves the
password in the clipboard. [CLI-4] and T-P15 say it is cleared after 30 s.

*Recommendation:* clear from the offscreen document (it exists already, as the keeper) with a method that needs no
focus, started at copy time so that it outlives the page; test with the vault tab in the background.

*Status: fixed* ([#71](https://github.com/rootcard/rootpass/issues/71)). The vault page still writes the copied value,
then asks the keeper to clear it; the keeper (offscreen reason `CLIPBOARD` next to `LOCAL_STORAGE`, no new
permission) replaces the clipboard with empty text through a `copy` event after 30 s, whether the page has focus, has
closed or the device has locked (`clipboard.js`). The page's own timer remains only as a fallback when the keeper does
not start. Regression tests in `apps/extension/test/browser.mjs`: copy with the vault tab in the background, and copy
then close the vault page.

#### E2. An open vault page does not lock with the screen (low)

`vault.js:1969–1975` requires `sender.origin === location.origin`. The lock message comes from the service worker
(`background.js:26–28`), whose sender has no `origin` (probed; `keeper.js:45` says so and tests the URL instead), so
the branch cannot be reached. The keeper locks; the page keeps its decrypted items until the five-minute idle timer
([CLI-3]).

*Recommendation:* use the keeper's `ownPage` test in the vault page.

*Status: fixed* ([#66](https://github.com/rootcard/rootpass/issues/66)). `ownPage` moved to `answer.js`, and the
vault page and the keeper both use it. Regression tests: `test/browser.mjs` sends the lock from the service worker to
an open vault page; `test/answer.test.mjs` checks that content scripts and other extensions are still refused.

#### E3. The origin check passes sandboxed documents, and fills are not limited to the top frame (low)

`autofill.js:33` (and `:64`, `:133`, `:171`) compares `location.origin`, which is taken from the URL. A document
served with `Content-Security-Policy: sandbox`, or inside `<iframe sandbox>`, has the site's URL but an opaque origin;
both passed the check in the probe (run with host permissions; `activeTab` could not be granted headless). A site
that serves untrusted HTML from its own host and relies on the sandbox to isolate it (user content, mail previews)
would have its password filled into that content if the user fills there. Separately, `popup.js:59–65` falls back
from the top frame to same-origin frames for capturing a login and for cards and identities, where [CLI-10] and
[CLI-11] say top frame.

*Recommendation:* compare `self.origin` and refuse `"null"`; run the card, identity and capture functions in frame 0
only.

*Status: fixed* ([#66](https://github.com/rootcard/rootpass/issues/66)). Every page function compares `self.origin`
as well as the URL's origin, so an opaque origin never matches. `capturePage` and `fillFields` refuse any frame but
the top one, and the popup runs them in frame 0 only. [CLI-5] now says that the origin is the document's own.
Regression tests in `test/browser.mjs`, on pages served from 127.0.0.1 in isolated worlds: a document sandboxed by its
policy, a sandboxed frame of the same site, and cards and Save login in a same-origin frame.

#### E4. "Visible" looks at the field's own style only (low)

`autofill.js:34–39`: a field counts as visible if its own box is non-empty and its own `visibility`, `display` and
`opacity` allow it. A field inside an ancestor with `opacity: 0`, moved off screen, clipped or covered passes
(probed). For a login the attacker needs the site's own origin anyway (T-P9's residual risk); for an identity or a
card ([CLI-10], T-P20) any https page on which the user fills one visible field can collect the fields it hides.

*Recommendation:* `el.checkVisibility({ opacityProperty: true, visibilityProperty: true })`, a rectangle that
intersects the viewport with a minimum size, and a hit test with `elementFromPoint`.

*Status: fixed* ([#66](https://github.com/rootcard/rootpass/issues/66)). The test in every page function is now the
recommended one: `checkVisibility` with opacity and visibility, at least 4 by 4 pixels, the centre in the viewport
after scrolling the field into view, and the field or its label on top there. [CLI-5] defines it. Regression tests in
`test/browser.mjs`: a login form under `opacity: 0`, off screen, clipped, covered and tiny is not filled, a card field
under `opacity: 0` gets nothing, and a form below the fold still fills.

#### E5. The server can move an identity from direct mode back to copy mode unnoticed (low)

`vault.js:1380–1394` adopts whatever mode `GET /settings` reports. A server, or a session token through
`PUT /settings`, that reports `copy` gets the whole store uploaded at the next sync. It is ciphertext, so no goal is
broken, but AR-P20's point (the server holds no copy) is lost without the user choosing it.

*Recommendation:* treat direct → copy as a decision the user makes on that device.

*Status: fixed* in the extension ([#66](https://github.com/rootcard/rootpass/issues/66)) and on Android
([#79](https://github.com/rootcard/rootpass/issues/79): `adoptMode`, `ModeTest`; Sync settings shows the offer and a
"Keep no copy on the server" button).
`refreshMode` takes a switch to direct at once but only offers a switch back to copy: the device stays direct,
uploads nothing and shows a notice under Sync until the user chooses copy there. [SRV-16] now says so. Regression
test in `test/browser.mjs` (password identity against rootpassd): B switches back to copy, A keeps direct with the
offer, then accepts it.

#### E6. A captured login waits in session storage with no deadline of its own (low)

`popup.js:74` writes the page's username and password to `chrome.storage.session`; `vault.js:100–105` removes it only
when an unlocked vault page reads it, and checks the five minutes then. If no vault page is unlocked it stays until
the browser exits. T-P25 says "at most five minutes".

*Recommendation:* remove it by a timer in the keeper or an alarm, and at lock.

*Status: fixed* ([#66](https://github.com/rootcard/rootpass/issues/66)). After a capture the popup starts the keeper
and gives it the capture time; the keeper's timer asks the service worker to drop the login five minutes after it,
unless a newer capture replaced it (the keeper cannot reach storage, and an alarm would need a new permission). The
service worker also drops it when the screen locks. Regression test in `test/browser.mjs` without any vault page: a
capture dated almost five minutes ago is gone seconds later, and a newer one stays.

#### E7. Smaller observations (info)

- The kit's box key is kept in the clear in IndexedDB (`vault.js:380`, `kit:<store>`) until a sync confirms the new
  kit, and for good when no server is configured; the same on Android (`Vault.kt:763`). [HED-12] wants box keys
  confidential.
- https for the sync server is enforced by the packaged CSP, not by the code (`sync.js:23–25`); `fetch` follows
  redirects and reads bodies without a size limit (`sync.js:31–36`, `rootcard-client.js:16–21`).
- A server that answers `409 direct` while its settings say `copy` drives a retry loop without backoff
  (`vault.js:1582–1586`).
- After `incomplete` in the fast-forward path the store object is already consumed; the page fails until relocked
  (`sync.js:234–238`).
- A peer can grow the receive buffer with frames that carry no payload (`peer.js:98–107`); authenticated peers only.
- `scripts/build-wasm.sh` and Android's `scripts/build-rust.sh` build without `--locked`.
- The vault and the keeper open only the first store a device holds.

*Status: partly fixed* ([#66](https://github.com/rootcard/rootpass/issues/66)). The sync client refuses a server
that is not https (http only on this machine) and does not follow redirects; a rootcard home's answer is capped at
8 MiB; the 409 `direct` loop stops when the server still reports copy mode; the peer link refuses a message in more
than 16 384 chunks; both build scripts pass `--locked`. Tests: `test/transport.test.mjs`, `test/peer.test.mjs`. The
sync server's answers have no fixed cap (a whole store may be large, [LIM-1]). The kit's box key is fixed
([#82](https://github.com/rootcard/rootpass/issues/82), [KIT-4]): a pending kit is only a mark, and its box is taken
from the device's own encrypted head when it is made again (`OpenStore::carry_kit`), in both clients; an older client's
stored box is replaced by the mark at unlock. The store after `incomplete` is fixed
([#83](https://github.com/rootcard/rootpass/issues/83)): records are checked before the head is adopted, and adopting
no longer consumes the open store, so a refused head leaves it usable (`OpenStore::adopted`, in the WASM and FFI
bindings). Tests: `carry_kit_onto_another_head`, `adopted_keeps_the_store_on_refusal`, `test/sync.test.mjs`,
`SyncHostileServerTest`. Open: the first store only ([#84](https://github.com/rootcard/rootpass/issues/84)).

### Android

Nothing here was run on a device. A1 was checked against the published sources of the digests; A2, A7 and A8 rest on
documented platform behaviour, A3 on GeckoView's source.

#### A1. The trusted-browser list pins test keys, one of them public (high)

`autofill/Fields.kt:41`, `:45`, `:52`. The list was copied from Google's list of privileged browsers
(`gpm-passkeys-privileged-apps/apps.json`). That list marks some digests `"build": "userdebug"`: keys of development
builds, which Credential Manager honours only on a userdebug system image. rootpass copied them without the
qualifier, so `trustedBrowser` (`Fields.kt:171–175`) accepts them on every phone:

- `c8a2e9bc…2ab8` for `com.sec.android.app.sbrowser` is the SHA-256 of AOSP's platform **test** certificate
  (`build/target/product/security/platform.x509.pem`; checked for this review by hashing the file). Its private key
  is published in the same directory.
- `1975b2f1…fa00` for `com.android.chrome` and `org.chromium.chrome` is a userdebug key too; this review did not find
  its private key in public.

Any app (Y9) that calls itself `com.sec.android.app.sbrowser` and is signed with the AOSP test key installs on every
phone that does not have Samsung's browser, and is then a trusted browser: rootpass believes the web domain it puts
on its own views. It shows a sign-in screen, reports `https://` and the victim site, and rootpass offers that site's
login by name, without the "not verified" warning, and returns username and password after the user's unlock and one
tap (`AutofillActivity.kt:138` passes, since the origin matches); a one-time code goes to the clipboard. The same app
can raise save prompts for that origin (T-P23).

This is what [CLI-9] and T-P21 exist to prevent, and it is not AR-P16 ("the list is shipped with the app"): the
entries were never meant for production devices.

*Recommendation:* remove every digest the source marks `userdebug` (or honour them only when `Build.TYPE` is
`userdebug`); keep the qualifier when the list is regenerated; add a regression test that no pinned digest is one of
the AOSP test certificates (platform, testkey, shared, media, networkstack).

*Status: fixed with this report.* The three `userdebug` digests are removed (every other entry is marked `release`
in the source list), the comment on the list says which entries may be copied, and
`AutofillRulesTest.noTestKeyIsPinned` fails if one of the five AOSP test certificates or the Chrome userdebug key is
pinned. A test build installed before this change stays affected until it is updated.

#### A2. The clipboard is not cleared when rootpass is not in front (medium)

`App.kt:57–61` clears only if `primaryClipDescription` still carries rootpass's label. Since Android 10 the clipboard
answers `null` to an app that is not focused (and is not the keyboard), so the test fails and nothing is cleared;
writing would have been allowed. That is the normal case: copy, switch to the other app. For the one-time code that
autofill puts on the clipboard (`AutofillActivity.kt:154–159`) it is always the case, because the activity finishes
at once. The timer is also lost if the process ends. [CLI-4], [CLI-9] and T-P15 promise 30 seconds; what remains is
the platform's own clearing (about an hour on Android 13 and later, none before).

*Recommendation:* treat an unreadable description as "still ours" and clear; schedule the clearing so that it
survives the process; test with the app in the background.

*Status: fixed* ([#72](https://github.com/rootcard/rootpass/issues/72)). `Clip.clear` clears when the clipboard is
unreadable and leaves only a readable clip that is not rootpass's (`clipStillOurs`, `ClipTest`); an inexact alarm
(`ClipClearReceiver`) backs the timer when the process ends. `ClipboardTest` on the emulator copies, goes to the home
screen, checks that the clipboard is hidden from the app, and finds it cleared on return, by the timer and by the
alarm alone; it fails on the old code. [CLI-4] now says so.

#### A3. The web origin comes from the first node that has one, not from the fields that are filled (medium)

`autofill/Fields.kt:140–167`: `parse` takes domain and scheme from the first visible node with a web domain and then
picks the first field of each kind in the whole structure. GeckoView (Firefox and Focus are on the list) reports the
forms of every frame under one root, each node with its own document's domain. A page of the victim site with a
username step or a hidden password field, and a third-party frame with a visible password field, gives: origin of
the victim, password field of the frame. The user taps the victim's login and the password goes to the frame.
[CLI-5] forbids exactly that in the extension. Established from GeckoView's source, not on a device; how Chromium
shapes the structure for frames was not determined.

*Recommendation:* take domain and scheme per field (nearest node that carries one); fill only fields whose origin is
the matched origin; refuse to match by origin when the structure holds more than one domain. Related: Android reports
no port, so [ITM-4]'s "port exactly" cannot hold on Android; say so in the spec.

*Status: fixed* ([#73](https://github.com/rootcard/rootpass/issues/73)). `walkDocuments` gives every field the
document of its nearest node with a domain and finds the page's document only when it can be told (the outermost
document holds all others, or there is one); `browserFields` keeps only the page's fields, or, when the page cannot be
told, matches no login by origin and keeps the fields of one document. A trusted browser is no longer matched through
Digital Asset Links. `FramesTest` covers one origin, a cross-origin frame after and before the page's form, a hidden
field of the page beside a frame, and fields outside any document. [CLI-9] says so, and that Android checks no port.
Not yet checked on a device with a page that frames another origin.

#### A4. Cards and identities are offered to any app and on http pages (low)

`autofill/RootpassAutofillService.kt:50–56`, `AutofillActivity.kt:145–150`: the origin rule applies to logins only.
A card or identity is offered to every app and page with a field of that kind, http included, and one tap fills
every field of the type. [CLI-9] says so; the https and top-frame rule of [CLI-10] and T-P20 exists only in the
extension. The user's tap is the only guard.

*Recommendation:* no card or identity suggestions for a trusted browser that reports `http`; consider filling only
the group of the focused field.

*Status: partly fixed* ([#67](https://github.com/rootcard/rootpass/issues/67)). In a trusted browser cards and
identities are offered and filled only on a known `https` page, and only in its own document (A3); `browserKinds`,
`FramesTest.cardsAndIdentitiesOnlyOnHttps`.

*Status: fixed* ([#67](https://github.com/rootcard/rootpass/issues/67), [CLI-9]). In any other app cards and
identities are no longer suggested by name: the user picks them in rootpass's own screen, which names the receiving
app's package and warns when the app is not verified for a website (`suggestedTypes`,
`FramesTest.cardsAndIdentitiesInAnAppOnlyThroughThePicker`). The pick still fills every marked field of that item's
type, which is what the user chose for that app.

#### A5. The confirmation screens have no protection against overlays (low)

No `filterTouchesWhenObscured` or `setHideOverlayWindows` in the app. An app with the overlay permission can cover
the banner that names the requesting app and says "not verified" (`AutofillActivity.kt:166–208`), or put a decoy
over the buttons of the save screen and of enrollment approval and revocation (`MainActivity.kt:1285–1347`).

*Recommendation:* `setHideOverlayWindows(true)` from API 31, `filterTouchesWhenObscured` on the confirming buttons
below it.

*Status: fixed* ([#67](https://github.com/rootcard/rootpass/issues/67)). Every screen (`MainActivity`,
`AutofillActivity`, `SaveActivity`) calls `Overlays.guard`: `setHideOverlayWindows(true)` from API 31 (with the
`HIDE_OVERLAY_WINDOWS` permission) and `filterTouchesWhenObscured` on the whole window below it. `OverlayTest` checks
the main screen on the emulator.

#### A6. Responses from the server and the home have no size limit (low)

`Http.kt:21` defaults `limit` to `Int.MAX_VALUE`; only the asset-links fetch passes one. A server can end the process
by sending a large body. The extension has the same gap (E7).

*Status: fixed on Android* ([#67](https://github.com/rootcard/rootpass/issues/67)). `Http.call` reads at most
`RESPONSE_LIMIT` (64 MiB, now a row of [LIM-1]) unless a caller passes less, and stops reading there with `too_large`;
`HttpLimitTest` checks it against a local server. E7 stays open for the extension.

#### A7. An asset-links cache key can exceed the file-name limit and end the process (low)

`AssetLinks.kt:101` builds the key from the package name and its certificate fingerprints, and `Db.kt:27–31` uses the
URL-encoded key as a file name. With a long package name, or two signers, the name passes 255 bytes; the write
throws inside a bare thread (`RootpassAutofillService.kt:43`) and the default handler ends the process, which locks
the vault. The cache is never written, so every fill request from that app repeats it. From reading; not run.

*Recommendation:* use a hash of the key as the file name, and catch exceptions in the verification thread.

*Status: fixed* ([#67](https://github.com/rootcard/rootpass/issues/67)). The cache key is the SHA-256 of package and
signers (`AssetLinksTest.cacheKeyFitsAFileName`), and the verification thread catches its failures.

#### A8. Locking is not serialised with sync, and the timers need a running process (low)

`Vault.kt:123–148` locks outside the mutex that sync holds; a lock that lands between `Store.open(remoteHead, …)`
and `replace(fresh)` (`Sync.kt:319`, `:362`) leaves an open store that is published again as unlocked. The idle lock
is a main-thread `Handler` and the screen-off lock a receiver registered in code (`App.kt:32–39`); neither runs while
the process is frozen, so keys and decrypted items can stay in memory past the idle time ([CLI-3]). The second half
needs a device test.

*Recommendation:* take the mutex (or check a generation counter) in `lock()`; also lock from the process lifecycle.

*Status: fixed* ([#67](https://github.com/rootcard/rootpass/issues/67)). `lock()` counts locks; a sync takes a store it
opened only if no lock came since it started (`adopt`, erasing it otherwise), `reopenSaved` keeps nothing open after a
lock, and `publish` shows nothing a lock has cleared. Every screen and fill request first checks the idle time by
`elapsedRealtime` (`lockIfIdle`, `IdleTest`), so a frozen process locks before it shows anything. A screen-off while
the process is frozen still locks when the system delivers the broadcast, which it holds for a frozen process.

#### A9. Smaller observations (info)

- A trusted browser that reports no usable origin (a sandboxed frame first, for example) is treated as an ordinary
  app, including the any-login picker (`RootpassAutofillService.kt:41–45`).
- The kit code is typed into an ordinary text field, so a keyboard may learn it (`MainActivity.kt:256`).
- The save screen shows the app's label, which the app chooses, and its package name only when there is no label
  (`SaveActivity.kt:112`).
- `RootcardSession.signIn` uses the account in the lookup answer without comparing it with the expected one;
  `fetchLog` compares (`RootcardClient.kt:38–58`, `:77`).
- The Keystore key does not set `setUnlockedDeviceRequired(true)`, and the StrongBox fallback catches only
  `StrongBoxUnavailableException` (`DeviceHalf.kt:40–66`).
- The release build is not minified, and the test builds handed out are debuggable debug builds.

*Status: partly fixed* ([#67](https://github.com/rootcard/rootpass/issues/67)). A trusted browser is no longer
matched through Digital Asset Links (with A3); the kit code field uses a password keyboard type, shown in the clear;
the save screen names the package beside the app's label; `signIn` compares the log's account with the lookup's; new
Keystore keys require an unlocked device, and any `ProviderException` from StrongBox falls back; in a browser
without an origin the picker checks no asset links, warns that the page is unknown and marks every login "not
verified for this page". The release build is minified with R8 and, like every release APK published from CI, not
debuggable; the emulator tests run against the minified `e2e` build, so they check the R8 rules
(`app/proguard-rules.pro`, [#67](https://github.com/rootcard/rootpass/issues/67)). Only the CI artifact
`rootpass-android-debug` stays a debuggable debug build, for development.

## Checked and found sound

These are the things [REVIEW.md](../REVIEW.md) asks about most, and what the reading found.

**Core**

- **Labels and domain separation** ([DS-1]): every label in SPEC §2 is in `LABELS` and the reverse; a test enforces
  it. No `rootcard/` label is used. Every HKDF and signature input goes through `frame` with canonical JSON context.
- **Two halves** ([DEV-5], [KIT-3]): device keys are `HKDF(R ‖ D)` with account and device in the context; the kit's
  keys are `HKDF(K ‖ R)`. Neither half alone gives a key. `finish_open` checks that the head key derived from `VK` is
  the head's, that the body opens, that the opener is listed, and that `seed` is present exactly in a password
  identity.
- **Wraps** ([HED-8]): ephemeral X25519, HKDF over the shared secret with both public keys and the context
  `{account, epoch, id, store}`, AES-256-GCM. A wrap cannot be moved to another store, epoch or entry.
- **Heads** ([HED-2], [HED-3]): the checks run in the order the spec gives; the body's associated data is the head
  without body and signature; the signature covers the body; signature verification is strict. `commit` parses and
  verifies its own output before returning it.
- **Items** ([ITM-2], [HED-11]): associated data binds account, store, item, revision and epoch; the body lists each
  record's hash, and `read` refuses a record the body does not list with that hash.
- **Padding** ([PAD-1]): one padded form per plaintext, padding bytes checked.
- **Rotation** ([ROT-1], [ROT-2]): a fresh `VK`, fresh wraps for every remaining entry, every item re-encrypted, the
  revoked entries removed, the epoch record signed with the old head key and checked by the server.
- **Enrollment** ([ENR-3], [PW-5]): the request's key and associated data are bound to the account; the pin is
  compared in constant time; a rootcard identity never carries `seed`.
- **Signals** ([PER-1]): size, schema, account, sender and receiver, a ±120 s window, the sender's auth key from the
  body, then the signature.
- **Parsers**: kit code, enrollment code, heads, records, export files, TOTP URIs and the five import formats were
  read for indexing, arithmetic and allocation driven by input. None can panic on input as far as reading shows;
  each has a fuzz target, run nightly.
- **Encoding**: base64url and base32 decoding reject non-canonical forms (unused bits must be zero), so an id has one
  spelling.
- **Master password** ([PW-1]–[PW-5]): Argon2id parameters are bounded by rootcard (`kdf.check()`); the salt is the
  account id's random part; nothing derived from the password alone is stored or sent, except `pin(R)` inside the
  encrypted body and the encrypted enrollment request, as the earlier review required.

**Server**

- Challenges are single use, bound to the account, 60 s. Tokens are random, stored as SHA-256, bound to device and
  rootcard instance, 12 h.
- `put_store` verifies a first head's signature and epoch chain and every later head as a successor of the stored
  one; records must belong to the store and be listed; quotas are enforced.
- Deleting a store needs a signature by the head key at the current revision. Forgetting needs a fresh proof.
- A password identity is first come, first served on an unguessable id, with the device's own key or the kit's auth
  key; adding a device and replacing the kit need a signed challenge. Password identities are off by default.
- File names come only from account ids of a strict form; writes are atomic and synced. CORS is `*` without
  credentials, which is right for bearer tokens.

**CI and releases**

- Every action is pinned to a full commit SHA; workflows default to `contents: read`; checkouts do not persist
  credentials; crates and npm are published by trusted publishing from a protected environment; tools are installed
  with `--locked` at fixed versions; the rootcard client is vendored by sha512.

**Extension**

- **The boundary to web pages**: no content scripts, no web-accessible resources, no external messaging; every
  message handler checks that the sender is the extension's own page; secrets are released only for a page whose
  origin matches the item, cards and identities only on https.
- **Origin matching** ([ITM-4], [CLI-5]): `URL.origin` on both sides, so scheme, host and port exactly; the origin is
  checked again inside each injected function, and the ancestors' origins with it; fills start only from a click in
  the popup. (E3 and E4 are the exceptions.)
- **No DOM injection**: no `innerHTML`, `eval` or string timers (a test enforces it); item, device and server strings
  go through `textContent`; item links are http or https only, opened without referrer.
- **CSP and permissions** ([CLI-2], [CLI-6]): `script-src 'self' 'wasm-unsafe-eval'`, no host permissions; the
  packaged manifest drops the development hosts and refuses `http:`.
- **The device half** ([DEV-2]): user verification required and its flag checked; `D` is never stored and is wiped;
  `R` is cached only under a non-extractable key from `D`, and not at all in strict mode; a password identity stores
  no pin ([PW-4]).
- **Head verification**: account and store are checked for every head from a server, a peer or a file; joining and
  kit recovery adopt only stores that open with the device's own keys and whose records all verify; a store the
  device does not hold is never adopted without the user ([HED-12]).
- **Direct sync**: signals are verified in the core before use, answers are bound to their session, peers are served
  only if the store lists them.
- **Generator, TOTP, QR**: `crypto.getRandomValues` with rejection sampling; HMAC through WebCrypto; the QR code is
  drawn locally.

**Android**

- **The device half** ([DEV-4]): AES-256-GCM in the Keystore, authentication per use with a strong biometric or the
  device credential, invalidated by a new biometric, StrongBox preferred; decryption only through the cipher the
  prompt returns. `D` and `R` are never stored in the clear and never logged; a password identity stores no pin.
- **Exported components**: the launcher activity and the autofill service (behind `BIND_AUTOFILL_SERVICE`) only; no
  deep links, receivers or providers; no backup; no cleartext traffic outside the test build type; `FLAG_SECURE` on
  every activity.
- **Autofill** ([CLI-9]): the requesting app is taken from the system's structure, not from view contents;
  suggestions carry no values; values are returned only after unlock and a second origin check; the pending intents
  are explicit and cannot be refilled; Digital Asset Links are checked in both directions over https without
  redirects. (A1 and A3 are the exceptions.)
- **The WebView for WebRTC** (T-P24): no network loads, no file access, no JavaScript interface, navigation
  blocked, `default-src 'none'`.
- **HTTP**: https only, redirects off, platform TLS untouched.
- **Head verification and direct sync**: as in the extension, apart from SY1.

## Not covered

- **Little dynamic testing of the clients.** The extension's sync code was driven in Node and a few behaviours
  probed in headless Chrome; the Android app was read, and its unit tests run, but it was never run on a device or an
  emulator. Autofill in particular should be tested against hostile pages in a real browser and on a real phone with
  each listed browser (A3 is established for GeckoView only).
- **No cryptanalysis.** The construction was checked for composition mistakes (key separation, binding, nonce use),
  not proven. The primitives and their implementations (`rootcard`, RustCrypto, WebCrypto, Android Keystore) were
  taken as given.
- **rootcard** itself, its home server and its client library, beyond the calls rootpass makes.
- **Side channels** (timing beyond the constant-time comparisons noted, memory after wiping, swap), **the platforms**
  (browser, Android, hardware keys), and **the operator's deployment** beyond DEPLOYING.md.
- **Fuzzing** was not run here beyond the corpus the tests replay; the nightly job does that.
- An AI model reads fast and widely, and can be confidently wrong. A finding here is a claim with a file and a line
  to check; a "found sound" is not a proof. The external review (#4) remains necessary.

## Follow-up

- Every finding is the owner's to fix or to accept. Until then the ones that contradict a statement in
  [THREAT_MODEL.md](../THREAT_MODEL.md) are listed in its section 9, so that the threat model does not claim more than
  the code does.
- The low and info findings, with CI1 and S1, are tracked as issues labelled `security`:
  [#63](https://github.com/rootcard/rootpass/issues/63) (CI),
  [#64](https://github.com/rootcard/rootpass/issues/64) (server),
  [#65](https://github.com/rootcard/rootpass/issues/65) (core, bindings, spec),
  [#66](https://github.com/rootcard/rootpass/issues/66) (extension, with SY4 and SY5) and
  [#67](https://github.com/rootcard/rootpass/issues/67) (Android). SY2, SY3, E1, A2 and A3 have one issue each,
  [#69](https://github.com/rootcard/rootpass/issues/69) to [#73](https://github.com/rootcard/rootpass/issues/73).
- A fix for a finding here needs a regression test ([AGENTS.md](../../AGENTS.md) rule 6). SY1 now has tests that run
  each client's sync against a scripted hostile server; SY2 and SY3 need the same, and they can share the harness.
- The clients' sync code exists twice. The faults are identical in both, which suggests moving the algorithm into
  the core, where it would be pure, testable with vectors and fuzzable.
- The external review ([#4](https://github.com/rootcard/rootpass/issues/4)) should get this report as input, not as
  a substitute.
