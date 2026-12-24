# Security review: rootpass at `f054793`

| | |
|---|---|
| Date | 2026-12-24 |
| Subject | The whole repository at commit `f054793` (version 0.7.0): the core, the bindings, `rootpassd`, the extension for Chrome, Edge and Firefox, the Android app, the CI and release workflows; and the user site at `4143c7f` |
| Read against | [SPEC.md](../../spec/SPEC.md), [THREAT_MODEL.md](../THREAT_MODEL.md) and [REVIEW.md](../REVIEW.md) at the same commit, and the [review of 2026-12-20](2026-12-20-security-review.md) |
| Reviewer | **Claude Fable 5.2**, an AI model by Anthropic, asked by the owner. This is an AI review: every part of it (reading, tests, this text) was done by the model, and no human has checked the findings |
| Status | Nothing urgent was found, so nothing was changed with this report. The findings are issues #172 to #175. Fixed since: S1 ([SRV-27], #172) |
| Kind | Internal code and design review. It does not replace the external review ([#4](https://github.com/rootcard/rootpass/issues/4)), and it is not evidence that rootpass is safe to use |

## Verdict

**No finding lets anyone read a store, forge a head or get a secret. The three security findings are hardening, all
low or informational.**

The review of 2026-12-20 found that the core and the server held up and the client code did not. Its findings are
fixed or accepted, and this reading of the same paths (sync, unlock, autofill, enrollment, store offers) found no new
way to lose data or to fill a secret into the wrong place. The parts that are new since then (the Firefox extension,
several stores per identity, the master password change, the limits of a whole server) follow the rules the spec gives
them.

7 findings: 2 low, 4 info, and 1 bug that is not a security problem.

## Scope and method

The code was read component by component against the rule ids it cites and the attackers of the threat model
(Y1 to Y13), with most time on what earlier reviews did not read again (the Rust core, the Android app) and on what is
new in 0.7.0 (Firefox).

| Part | How it was read |
|---|---|
| `crates/rootpass` (core) | Every source file without its tests, line by line; of `import.rs` the shared part, not each format's parser (they are fuzzed) |
| `crates/rootpass-wasm` | Every exported function |
| `crates/rootpass-ffi` | The random source, the seed cache and the list of exported functions; not each function |
| `crates/rootpass-server` | Every source file and `bin/rootpassd.rs`, line by line |
| `apps/extension` | The background and Firefox pages, the keeper, the popup, autofill, save, clipboard, storage, device and passkey code, sync, direct sync, setup, recovery, the breach check, the generator and the manifests, line by line; of `vault.js` everything about unlock, sync, store offers, enrollment, kits, the password change, import and export, and the rest for where page content is written |
| `apps/android` | The manifest and resources, the Keystore half, the autofill service and its screens, Digital Asset Links, sync, direct sync and its WebView, storage, HTTP, the clipboard, setup and unlock, line by line; of `Vault.kt` and `MainActivity.kt` the parts those call, not every screen |
| `.github/workflows`, build and packaging scripts | Triggers, permissions, secrets, pinning |
| `hexagon/rootpass-site` | The security page against the threat model, and that no page loads anything from another origin |

Checks run on the reviewed commit: `cargo test --workspace` passes. S1 was confirmed against a local `rootpassd`
(30 `GET` requests to `/v0/challenge`, then a `POST` answered `rate_limited`). That `passkey.rootpass.56k.guru` has no
DNS record ([DEV-7], AR-P36) was checked with a public resolver on 2026-12-24: no A, AAAA or CNAME record.

## Findings

| Id | Severity | Part | Finding | Issue |
|---|---|---|---|---|
| S1 | low | server | A web page can spend its visitors' sign-in budget, and get around the per-address limit of new password identities | #172 |
| C1 | low | core | A commit that fails after a rotation leaves the open store with the new key and the old head | #173 |
| CI1 | info | release | The release takes its files from the newest CI run of the commit, which need not be the push to `main` | #174 |
| S2 | info | server | A device can hold any number of sessions, and a first sign-in may send 8 MiB before it proves anything | none (AR-P11, AR-P33) |
| W1 | info | wasm | The check for an all-zero draw skips draws under 16 bytes, so a 12-byte nonce is not checked | none |
| F1 | info | extension | The promise that the Firefox passkey's domain name has no DNS record is kept by nothing but the owner | none (AR-P36) |
| SY1 | bug | clients | A store renamed on one device gets its old name back when another device changed the store meanwhile | #175 |

### S1: a web page can spend its visitors' sign-in budget

[SRV-11] lets any origin read the server's answers, and [SRV-10] counts the sign-in endpoints per client address
before it looks at the method (`http.rs`, `route`). A page that someone has open can therefore send requests to a
rootpassd from that person's address: cross-origin `POST`s, also without a preflight, and plain image loads, which
are answered `not_found` but counted. While the page is open, that address cannot sign in, register, send an
enrollment request or get the challenge that removing a device needs. A page with many visitors also gets around the
limit of new password identities per address ([SRV-21]), since it can make keys and sign registrations itself, and so
fills `max_identities` sooner (AR-P33).

It gives no session and no data, and sessions already open keep working. Someone with many addresses can do the same
without a page; what the page adds is that it is free and uses the victim's own address. Proposal in #172: count only
the method an endpoint handles, and refuse requests whose `Origin` names a web page. Fixed that way since, as [SRV-27].

### C1: a failed commit after a rotation

`OpenStore::commit` puts the pending store key in place before it seals the body and checks its own head. If one of
those fails, the store keeps the new key with the old head: every later commit fails its own check, and an item
written in between does not read under any head. No head that fails verification is returned, both clients reopen the
saved copy after a core error, and the clients do not reach the failure today (a rotation does not make the body
larger). #173 proposes to replace the key only once the new head verified. Fixed that way since.

### CI1: which CI run a release takes its files from

`github-release.yml` asks for the newest `ci.yml` run of the tagged commit. A pull request whose head is that commit,
from a fork too, has such a run. The release would then carry extension packages built from the merge of the commit
into that pull request's base branch, and no Android files. Nobody can add code of their own that way, and a first
pull request from a fork needs approval before it runs. #174 proposes to ask for the push to `main` only. Fixed that way since; a run without the signed Android build now fails the release.

### S2, W1, F1

- **S2.** Every sign-in makes a new 12 hour session, bounded only by the rate limit, and `POST /v0/register` reads up
  to 8 MiB into the shared budget ([SRV-26]) before any proof, so a few slow connections can make large uploads answer
  `busy` for a while. Both are within AR-P11 and AR-P33.
- **W1.** `JsRandom::fill` refuses an all-zero result only for draws of 16 bytes or more. A random source that returns
  zeros would be caught at the first key; this only means a nonce is not checked on its own.
- **F1.** AR-P36 rests on the name never getting a DNS record. Nothing in the repository can check that. A line in
  the release checklist (look the name up before each release) would make it a habit.

### SY1: a store's name in a merge

The merge of [CLI-8] re-applies changed items, approved devices, folders, a revocation, a new kit and a new store
key, but not a new name of the store, in both clients. Not a security problem; #175. Fixed since: the merge sets the name again like a folder's name.

## Checked and found in order

These are the places where a flaw was most likely, and what was looked for:

- **Core.** Head verification and the chain of epoch records ([HED-2], [ROT-5]); the wraps; item records and their
  associated data; the kit; enrollment; the public suffix data (IDN rules are in `xn--` form, wildcard and exception
  rules, no site for an address or a host that ends in a dot).
- **Server.** One request per connection and `Connection: close`, so there is no second request to smuggle behind a
  proxy; challenges are single use and bound to the account and the origin; a head write is checked before anything
  is replaced; an equal head changes no record; device removal follows [SRV-23] as written.
- **Extension.** No page content is written as HTML; links are made only for `http` and `https` without a user name;
  messages are taken only from the extension's own pages; the page functions check the frame's origin and its
  ancestors, and fail closed where the browser lacks `ancestorOrigins`; a store found at the server or a peer is
  verified as a first contact, shown, and brought in line with the open stores before it is kept (AR-P7).
- **Firefox.** The only host permission is the passkey's name; the event page that keeps the keys ends them when it
  ends; nothing is sent before the user allows that kind of data.
- **Android.** No backup, no cleartext, nothing exported except the launcher screen and the autofill service, which
  only the system can bind; the Keystore key needs the user for
  every use; a suggestion carries no value before the tap; the values of the intent behind a suggestion cannot be
  replaced by the app that receives it, since every extra is set (also the empty ones); only pinned, release-signed
  browsers are believed about the page's address; an app gets a login by name only through Digital Asset Links, and a
  card or identity only from the picker that names it; the WebView for direct sync loads nothing and has no bridge.
- **CI.** Actions are pinned to commits, workflows have read permission by default, the signing key is reachable only
  from `main` through its environment, and publishing uses trusted publishing.

## Not covered

- Nothing was run in a browser or on a phone for this review, and `cargo clippy`, `cargo deny`, the extension's and
  the Android app's own tests were not run again; CI runs them on every change.
- The editor part of `vault.js` was not read line by line. Each import format's parser and the Android screens that
  handle secrets were read afterwards (below).
- The draft for sharing between identities (#31, SPEC and THREAT_MODEL drafts) and pull request 152 were left out.
- `rootcard` itself, WebAuthn authenticators and the Android Keystore are trusted as the threat model says.

## Read afterwards

The parts left out above were read the same night, at the same commit.

**The import parsers** (`crates/rootpass/src/import.rs`, every format; not the 1Password parser of pull request 152).
Every item an import returns passes the same check as an item typed in ([ITM-3]), the JSON parser bounds the nesting,
and no index or slice can leave a string. One finding:

- **I1 (low).** A CSV file of separators alone took many times its size in memory, since each empty field is a string
  of its own: 32 MiB of commas took 800 MiB here, and the limit is 64 MiB. The client could stop. Nothing is read or
  lost that way, and the file is one the user picks. Fixed: a row holds at most 256 fields ([LIM-1]).

A JSON file of very many empty values costs memory as well, less for each byte; left as it is.

**The Android screens** (`MainActivity.kt`, `Ui.kt`). No screen keeps a secret in saved state, secret fields use a
password keyboard without suggestions, every screen sets `FLAG_SECURE` unless the user allowed screenshots and hides
other apps' overlays, and the plain export asks for the password and wipes its bytes. Two findings:

- **A1 (info).** The export file picked in setup was read whole on the main thread, whatever its size. Fixed: read
  off the main thread with the limit of [LIM-1].
- **A2 (info).** The two groups of the kit code that the user types to confirm the kit used the normal keyboard, which
  may learn what is typed. Fixed: a password keyboard, as for the kit code field.
