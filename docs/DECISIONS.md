# rootpass: decisions

The spec comes before the code.

Settled design decisions. The roadmap and open work are the [GitHub issues](https://github.com/rootcard/rootpass/issues)
([TRIAGE.md](TRIAGE.md)); open design questions are issues labelled `decision` and SPEC §17.

| Question | Decision |
|---|---|
| Name and home | rootpass, `rootcard/rootpass`, one monorepo |
| Clients | Browser extension (Manifest V3) for Chrome, Edge and Firefox, and Android app |
| Data | Local-first; a server copy is optional per store |
| Server copy | Owner's choice per identity (2026-12-19): `copy` (default) or `direct`, where the server keeps no store and the devices sync with each other over WebRTC ([SRV-16], [PER-1]–[PER-4]) |
| Server | `rootpassd`, run by another operator than the rootcard home; sees ciphertext only |
| Unlock | A first half `R` plus a device half `D` (SPEC §3, §4). `R` comes from a master password, preselected at setup in every client (owner, 2026-12-22), or from the rootcard vault (`app.rootpass.seed`) ([S1-1]) |
| Master password instead of rootcard | Allowed as an alternative source of `R` (owner, 2026-12-20, #50, [review](reviews/2026-12-20-master-password.md)): chosen once, when the first store is created, and exclusive; `R` is derived with Argon2id and stored nowhere; nothing outside the user's head tests a guess without `D` or the kit ([PW-1]–[PW-7]). Every client knows both kinds ([S1-2]) |
| Switching between rootcard and a master password | Not in place (2026-12-20): the account id is part of every key, wrap and signature, so the other source is a new identity, and the items move with an export and an import ([S1-1]) |
| Master password change | Allowed (2026-12-20, #57, SPEC §3.2): the device where it is changed rotates the store key in one head that moves its own keys and the kit to the new password and sets the new `pin(R')`; every other device keeps opening with its old keys and rekeys itself at its next unlock, after the user types the new password; a change record under `D` makes each step repeatable; two changes at once end with the one the store took first ([PW-8]–[PW-14], T-P28, AR-P30) |
| Sync server address | None is preset in any client; the user gives one ([CLI-13], owner, 2026-12-22) |
| Kinds of identity at a server | Master password and rootcard are both on by default, and the operator can turn off either, not both (`ROOTPASSD_PASSWORD_ACCOUNTS=0`, `ROOTPASSD_ROOTCARD_ACCOUNTS=0`, [SRV-20], owner, 2026-12-22). Until 0.6.2 password identities were off by default |
| Everyday unlock | Passkey with WebAuthn PRF in the extension; biometrics or screen lock through Android Keystore |
| PIN unlock | Deferred until after v1: a 6-digit PIN only holds if a server counts attempts |
| Emergency kit | Requires the first half: rootcard, or in a password identity the master password (`K ‖ R`, [KIT-3]). The kit alone opens nothing |
| Emergency kit on paper | Written down or printed, never a file (2026-12-24, #168, [KIT-2]): the extension prints the kit as a sheet of its own and says not to save it as a file; no client writes a kit file, since a file is copied, synced and backed up without the user seeing it. Android does not print: its print services can be another company's app or cloud |
| Feature level | Comparable to Proton Pass (brief, "Funktioner") |
| License | `MIT OR Apache-2.0` |
| Roadmap | GitHub issues with labels and milestones (`v1`, `v1.1`, `v2`), triaged as TRIAGE.md says (owner, 2026-12-19) |
| Review and guarantees | An external review (#4) is not a condition for a release, a store listing or real use. Clients, listings and documents say that none has been done, that nothing is guaranteed to work, and that the user should keep a separate backup (owner, 2026-12-22, #131) |
| Name shown to users | "Rootpass", with a capital, in both clients and both stores (owner, 2026-12-22). The project, the repository, packages, file names and every technical identifier stay `rootpass` |
| Sharing and the desktop client | Sharing between identities (#31) belongs to v1 and the native desktop client (#52) to v1.1 (owner, 2026-12-22) |
| Unlock default | Everyday mode; strict mode is the user's choice (SPEC §17 question 1, 2026-12-19) |
| Re-entry interval | 30 days by default and at most; the user may only shorten it ([UNL-3], 2026-12-19) |
| Concurrent edits | The later edit wins; the other is kept as a visibly marked conflict copy ([CLI-8], [FLD-6], 2026-12-18) |
| Site matching | No implicit www rule: `www.example.com` and `example.com` are different origins; at most 32 addresses per login ([ITM-4], 2026-12-19). Whole-site addresses (`*.example.com`, https only) are opt-in per address and match by the registrable domain from a Public Suffix List pinned in the core, refreshed before each release ([ITM-4], #38, 2026-12-21) |
| Favorites | None: removed to keep the list simple; old `favorite` flags are ignored ([FLD-8], owner, 2026-12-19) |
| Passkeys | Not in v1 (#24, v2): ES256 is outside rootcard's primitives ([CRY-1]) and an extension provider needs `webAuthenticationProxy` (2026-12-19) |
| Enrollment without a server | Not in v1: local-only devices are added from an export file with the kit ([UNL-4]); the enrollment code is typed, or on Android shown and scanned as a QR code (SPEC §17 question 3, 2026-12-19; QR #39) |
| Autofill in frames | The top frame, or a frame of the same origin whose ancestors are all that origin ([CLI-5], 2026-12-19) |
| Extension autofill without the vault tab | An offscreen keeper (in Firefox the background page) holds the device keys after unlock and locks on idle, Lock and screen lock ([CLI-3], AR-P22, 2026-12-19) |
| Server data | One durable file per identity ([SRV-19]); quotas set by the operator, by default 16 stores and 64 MiB per identity; no old heads and no expiry, recovery is the export (SPEC §17 question 5, [SRV-10], 2026-12-19) |
| Full server | The limit of the whole server is hard: what grows is refused, while reading, deleting, edits of the same size and rotations go on; the operator raises limits for everyone, not per identity, since the hard limit bounds the whole ([SRV-25], AR-P33, owner, 2026-12-22) |
| Upload of a large store | One request of up to 64 MiB, what a client reads of a store at most, and not an upload in parts: a head write stays atomic, the server keeps no half-sent stores, and older clients gain from it too ([SRV-11], [SRV-26], #137, 2026-12-23) |
| Largest store that syncs | 64 MiB as JSON on every way: a message in direct sync may be as large as a head write, sent as the channel drains, and the server refuses growth past 63 MiB, so that a store never becomes one that no other device can read ([PER-2], [SRV-28], #158, 2026-12-24) |
| Android package | `guru.k56.rootpass`, own RSA 4096 signing key (docs/ANDROID.md) |
| Extension ID | `acopaaadbgidpgfkfaneiiplmgnmlbnb`, fixed by the Chrome Web Store listing; the Load unpacked build carries the listing's public key so it has the same ID, the store upload carries none ([CLI-12], owner, 2026-12-20) |
| Firefox | The same sources and features as in Chrome and Edge, with its own manifest (`scripts/manifest.mjs`) and background page (`src/firefox.js`); ID `rootpass@56k.guru`; the current release and the ESR, from 153, on the desktop. Firefox for Android is left out: the Android app fills there (#162, owner, 2026-12-23) |
| Passkey in Firefox | Relying party `passkey.rootpass.56k.guru`, a name without a DNS record, because Firefox refuses an extension's own origin ([bug 1693562](https://bugzilla.mozilla.org/show_bug.cgi?id=1693562)); not the site's name, so that the site can never ask for the passkey ([DEV-7], AR-P36, 2026-12-23) |
| Item icons | Drawn locally (a letter tile or the type's icon); no favicons are fetched, since a favicon request would tell a third party or the network which sites the user has accounts on ([ITM-5], 2026-12-19) |
| Breach check | Have I Been Pwned's Pwned Passwords range API with padded responses, only when the user starts it in Password health; five hex characters of each password's SHA-1 leave the device, results stay in memory until the lock; no other breach service and no automatic checks ([BRE-1]–[BRE-3], #34, 2026-12-21) |
| Extension vault | Opens in a window of its own (a popup window), as a list beside a read-only detail view; secret values enter the page only when shown ([FLD-4], 2026-12-19) |
| First unlock after setup | Setup hands the device half `D` to the vault it opens, so that a new user is not asked for the passkey again; never in strict mode, and erased after the idle time or at a lock ([UNL-1], AR-P37, #170, 2026-12-24) |
| Extension unlock | In the vault page, not in the toolbar popup: Firefox closes a popup when the passkey dialog opens ([bug 2026687](https://bugzilla.mozilla.org/show_bug.cgi?id=2026687)). The popup's *Unlock* opens the vault page small; it starts the unlock itself and then lists what fits the tab, so that filling a page while locked is two clicks and the passkey. Unlocking in the popup where the browser allows it is #169 ([CLI-5], #167, 2026-12-24) |
| Folder sync (a store as files in a folder synced by Dropbox or Syncthing) | No (owner, 2026-12-20): stores sync through `rootpassd` (copy) or directly between devices; the encrypted export file ([EXP-1]) stays the manual backup. No KDBX (SPEC §17 question 9, #53) |
| Password-protected export | No (2026-12-20, #9): the encrypted export file with the kit and the rootcard or master password is already a backup without `R` or a device ([EXP-1], [UNL-4]); a file that opens with a password alone could be guessed offline by whoever copies it. `rootpass/export/v1` stays reserved and unused (SPEC §17 question 6) |
| A revoked device and the server misleading a device that missed the rotation | Accepted next to AR-P2 (2026-12-20, #65, review C1): the epoch record is signed with the previous head key, which a revoked device holds; nothing outside the store could sign it instead. The misled device sees `fork` when it meets the real head (SPEC §17 question 10) |
| Web pages and the server | The server refuses requests that a browser sends for a web page, by their `Origin` header, before they are counted or handled ([SRV-27], 2026-12-24, #172, review S1): every client is an extension or an app, and a page could otherwise spend its visitors' sign-in requests. No setting for allowed web origins until a web client is wanted (SPEC §17 question 11) |
| Enrollment mailbox | The first message stays until it is read or expires, another one is refused (409 `taken`), and the applicant posts before the code is shown ([SRV-8], 2026-12-20, #65, review C2) |
| Sharing between identities | Design agreed (2026-12-20, #31; SPEC §18, a draft; it need not wait for the external review, owner 2026-12-21): whole stores, created as shared; members read and edit items, and only the owner changes the roster, which it signs with its share key over the keys, `rotated`, devices, kit, members and name, with a counter that never goes back from the agreed head; a store is named by its owner and its id; the share key lives in the private stores and is pinned by fingerprint; members never see the owner's box keys or device labels; the member's server is the owner's, and no direct mode. Rootcard identities first (#91); several servers (#92) and read-only members (#93) later |

## Known gaps

Decrypted items are wiped by the core when dropped; copies in the JSON parser, the importer and the bindings' strings
are not, so bindings keep their lifetime short (`rootpass::plain::Plain`, THREAT_MODEL.md AR-P10).
The unpacked source directory's CSP allows `connect-src http://127.0.0.1:* http://localhost:*` for local dev hosts in
tests; `apps/extension/scripts/package.sh`, which builds the CI artifact, removes it and fails if any `http:` remains,
so store packages must be built with it.
