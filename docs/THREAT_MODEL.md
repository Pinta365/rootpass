# rootpass: threat model

First draft, written together with [spec/SPEC.md](../spec/SPEC.md). Rule identifiers (`[HED-3]`) refer to that spec;
`rootcard [RULE-n]`, `rootcard T1` and `rootcard AR1` refer to the rootcard
[specification](https://github.com/rootcard/rootcard/blob/main/spec/SPEC.md) and
[threat model](https://github.com/rootcard/rootcard/blob/main/docs/THREAT_MODEL.md). Threats are numbered `T-P1`,
accepted risks `AR-P1`; both identifiers are stable once the spec leaves draft.

---

## 1. Security goals

| # | Goal |
|---|---|
| G-P1 | **Two halves.** No single party can read a store: not the rootcard home, not another rootcard application, not someone who knows the rootcard password (or, in a password identity, the master password), not the sync server, not a thief of one device without its user verification |
| G-P2 | **Ciphertext only outside devices.** The server, export files and backups hold only ciphertext, padded to size classes, and public keys |
| G-P3 | **Integrity and freshness.** No one without the store key can add, change, drop or reorder items or roll a store back without every device that has seen a newer head noticing |
| G-P4 | **No new cryptography.** rootpass uses rootcard's primitives, encodings and framing, with its own labels |
| G-P5 | **Recoverable without a back door.** Losing every device is survivable with the kit, rootcard and a ciphertext copy; there is no path that bypasses the user's secrets |
| G-P6 | **Phishing-resistant autofill.** Credentials are filled only into the origin they were saved for, after a user action |
| G-P7 | **Bounded loss on revocation.** A revoked device cannot read anything written after its revocation |
| G-P8 | **Offline by default.** Every store works without a network; the server is optional per store |

Non-goals: protecting secrets on a device the attacker controls while the user unlocks (a keylogger, a malicious
browser or OS), hiding that a user uses rootpass or how many items a store has from whoever stores it, availability
against a server or home that refuses service, and protecting a password after it has been filled into the site it
belongs to.

---

## 2. Assets

| # | Asset | Where it lives | Protected by |
|---|---|---|---|
| P1 | Item plaintext (passwords, notes, cards, passkeys, TOTP secrets) | Client memory while unlocked | Item keys ([ITM-2]), autolock ([CLI-3]) |
| P2 | Store key `VK` and keys derived from it | Client memory while unlocked; wrapped in heads | Wraps to device and kit boxes ([HED-8]) |
| P3 | rootcard half `R` | rootcard vault private data; device cache under `D` (everyday mode) | rootcard vault encryption; `D` |
| P4 | Device half `D` | Authenticator (PRF), Android Keystore | User verification ([DEV-1]–[DEV-4]) |
| P5 | Kit code `K` | Paper kept by the user | User custody ([KIT-2]) |
| P6 | rootcard password | User's head; client memory during unlock | rootcard (Argon2id, never sent) |
| P10 | Master password of a password identity ([PW-2]); `R` derived from it | User's head; client memory during unlock; `R` cached under `D` (everyday mode) | Argon2id; no verifier anywhere without `D` or `K` ([PW-4]) |
| P7 | Heads and item records | Devices, server, export files | Encryption, head signature, chain ([HED-2]) |
| P8 | Device box keys | Inside bodies and enrollment requests | Confidentiality of bodies ([HED-12]) |
| P9 | Server sessions, device auth keys | Device memory; server stores public keys and token hashes | `R ‖ D` derivation ([DEV-5]) |

---

## 3. Actors

| # | Actor | Capabilities assumed |
|---|---|---|
| Y1 | **Network attacker** | Reads and modifies traffic, cannot break TLS to a server the client checks |
| Y2 | **rootcard home** (malicious operator or compromise) | Everything rootcard X5 can: sees the rootcard password typed into its own pages, reads and rewrites private data, so it learns and can replace `R` (rootcard AR1, AR2) |
| Y3 | **Another rootcard application** | Reads all private data of the identity, including `R` (rootcard [DAT-7]); writes any key if malicious |
| Y4 | **rootcard password thief** | Signs in to rootcard and to the server with a rootcard proof; learns `R` |
| Y5 | **Sync server** (malicious operator or compromise) | Stores, withholds, deletes, reorders and replays ciphertext; sees metadata; issues sessions |
| Y6 | **Server database thief** | A copy of the server's storage at one time |
| Y7 | **Device thief** | Holds a device, locked; may get past user verification later (a shoulder-surfed PIN, coercion) |
| Y8 | **Revoked device** | Kept the store key and box keys it had before revocation |
| Y9 | **Malicious web page** | Runs script in pages the user visits, builds forms and frames to trick autofill |
| Y10 | **Supply-chain attacker** | Tries to ship a modified extension, app or dependency |
| Y11 | **Kit thief** | Holds `K` |
| Y12 | **Master password thief** (password identities) | Knows the master password and the account id, so derives `R`; has no rootcard identity to act through |
| Y13 | **Malicious member** *(draft, #31)* | Another identity that a store is shared to: holds its `VK`, reads and edits its items, and may work with the server |

Password identities ([S1-1]) have no home: Y2 and Y3 do not exist for them, Y4 becomes Y12, and T-P7, T-P13's rootcard
part and T-P22 do not apply. What changes for them is in T-P26, T-P27, T-P28, AR-P27, AR-P28 and AR-P30; everything else is the same.

Combinations matter: Y2 + Y5 (home and server collude) is the strongest remote attacker the design defends against;
it still lacks `D` (G-P1).

---

## 4. Trust boundaries

```
 ┌──────────────────────────── user's device ────────────────────────────┐
 │  rootpass client (extension pages / Android app)   authenticator / Keystore │
 │  sees: R, VK, items, rootcard password             holds: D (behind UV)      │
 └──────┬─────────────────────────────┬───────────────────────────┬──────┘
        │ B1: rootcard protocol        │ B2: rootpass sync          │ B3: web pages
 ┌──────▼──────────┐          ┌───────▼────────┐          ┌───────▼────────┐
 │ rootcard home   │          │ rootpassd      │          │ sites, scripts │
 │ knows R         │          │ ciphertext     │          │ autofill target│
 └─────────────────┘          └────────────────┘          └────────────────┘
```

- **B1:** rootcard secrets never cross it (rootcard [LGN-3]), but the home stores `R` in the rootcard vault and can read
  it whenever it learns the rootcard password. rootpass therefore treats `R` as known to the home.
- **B2:** only heads, item records, `present` sets, enrollment ciphertext, device auth public keys and signatures cross
  it. The server can verify head signatures but cannot produce them.
- **B3:** pages see only what autofill puts into their fields, and only after a user action on the matching origin.
- **B4:** the client's own code. It is not served by any server at run time ([CLI-2]); it reaches the user through the
  Chrome Web Store, Edge Add-ons, addons.mozilla.org, GitHub Releases and F-Droid with reproducible builds.

---

## 5. Assumptions

1. rootcard's assumptions (rootcard THREAT_MODEL §5) hold.
2. User verification on the device (biometrics, PIN, security key) is enforced by the platform: a thief cannot obtain
   `D` without passing it.
3. The user keeps the kit away from the device and from the rootcard recovery card.
4. The browser isolates extension pages from web pages, and Android isolates app storage.

---

## 6. Threats and mitigations

| # | Threat | Actor | Mitigation | Rules | Remaining |
|---|---|---|---|---|---|
| T-P1 | Read stores with `R` (from the home, another app, or the rootcard password) | Y2, Y3, Y4 | Every wrap needs `R ‖ D` or `K ‖ R`; `R` alone derives nothing that opens a store | DEV-5, KIT-3, HED-8 | Together with a device past its user verification, or with the kit (AR-P1) |
| T-P2 | Read stores from the server's storage | Y5, Y6 | Ciphertext only; box keys confidential; no key at the server that decrypts | SRV-1, HED-12 | Metadata (AR-P3) |
| T-P3 | Read stores from a stolen, locked device | Y7 | `D` behind user verification; in strict mode no cached `R` | DEV-1–DEV-4, UNL-2 | In everyday mode, a thief who passes user verification has both halves (AR-P4) |
| T-P4 | Forge or change items, or add a device, without `VK` | Y2, Y4, Y5 | Head signed by a key derived from `VK`; body and items authenticated with AAD binding store, epoch, id and rev; the server refuses heads that do not verify | HED-2, HED-7, HED-10, ITM-2, SRV-6 | – |
| T-P5 | Roll a store back, drop or reorder changes | Y5 | Head chain (`rev`, `prev`); devices keep the newest head and reject older or forked ones; item hashes in the body; in a shared store (draft, SPEC §18) a device does not repair a failed item with an older version of its own unless the user chooses to | HED-2, HED-3, HED-11, SHR-21 | A device that has never seen the newer head (first install after loss) takes what it is given (AR-P6) |
| T-P6 | Swap items between stores, epochs or revisions | Y5 | AAD and item key context include store, epoch, id and rev | ITM-2 | – |
| T-P7 | Replace `R` in the rootcard vault to lock the user out or split devices | Y2, Y3, Y4 | Devices pin `R` and refuse a changed value; they never replace their `R` | RC-3, RC-4 | New devices without a pin read the replaced value; enrollment then fails to open anything, which is a denial of service, not a disclosure |
| T-P8 | Substitute the server's own key during enrollment | Y5 | The request is encrypted under a 128-bit code that travels over a channel the server does not see | ENR-2, ENR-3 | – |
| T-P8b | Someone who sees the enrollment code (over the shoulder, a photo) enrolls a device of their own | Y4, Y12 | The applicant posts its request before the code is shown and the mailbox keeps the first message (409 `taken`); the approver sees the applicant's label before approving; the clients say to keep the code from others | SRV-8, ENR-3 | A server that is itself the attacker can still swap the request, but needs the code, which it does not see (T-P8) |
| T-P9 | Phishing page or hidden form harvests credentials through autofill | Y9 | Exact origin match by default, user action required, visible fields only, no cross-origin frames, no http unless saved | ITM-4, CLI-5 | A site compromised at its own origin receives what the user fills there |
| T-P10 | Revoked device keeps reading new data | Y8 | Revocation rotates `VK`, re-encrypts items and removes the device at the server; the new epoch is signed by the old head key. With several stores every store is rotated, a new store is made only after a sync, and a store made on a device that had not learned of the removal loses the device when another device accepts it | ROT-1, ROT-2, CLI-15 | It keeps what it already read; it can race the rotation (AR-P2); a store made offline or in direct sync before the removal arrived lists it on the device that made it until that device syncs with one that accepted it (AR-P7) |
| T-P11 | Inject a store of the attacker's choosing that a device opens (phishing entries, a store the user then fills with secrets) | Y2+Y5, Y8 | Box keys never appear in the clear, so an outsider cannot wrap to a device; a store a device has not held is kept only after the user confirms it, shown with its name and the device that created it | HED-12, CLI-15 | A revoked device that learned box keys, together with a server session, can offer a store; the user confirmation is the last line, and an accepted store does not pass its devices to the others (AR-P7) |
| T-P12 | Server sign-in by a rootcard password thief | Y4 | First sign-in needs a rootcard proof, later ones the device auth key (`R ‖ D`); a new instance drops all registrations | SRV-3–SRV-5 | A password thief can register a new device at the server and then delete or withhold data, but cannot write a head (T-P4) |
| T-P13 | rootcard password typed into a phishing page that imitates rootpass | Y2, Y9 | The password is typed only into the extension's own pages or the app | RC-2, CLI-2 | A user who types it elsewhere gives away `R` and their rootcard identity, not their stores (T-P1) |
| T-P14 | Modified extension or app | Y10 | Store distribution, reproducible builds, no remote code, strict CSP, minimal permissions, `cargo deny` | CLI-2, CLI-6, CLI-12 | A compromised store account or signing key (AR-P8); a build loaded unpacked with the public key (AR-P26) |
| T-P15 | Clipboard and screen leaks | Y9, Y7 | Clipboard cleared after 30 s, also out of focus; `FLAG_SECURE` on Android unless the user allows screenshots | CLI-4 | Clipboard managers that copy before clearing; screenshots the user allowed (AR-P25); on Android, a clip another app copied in those 30 s while rootpass could not read the clipboard is cleared too |
| T-P16 | Cross-protocol reuse of rootcard and rootpass signatures | all | Separate `rootpass/` labels, never a `rootcard/` label; server login binds origin and device | DS-1, DS-2, SRV-5 | – |
| T-P17 | Padding or parser differentials in imports and heads | Y5, Y9 | rootcard's strict canonical JSON, fixed padding with zero check, fuzzed parsers, size limits | PAD-1, EXP-4, LIM-1 | – |
| T-P19 | A hostile import file (from another manager, or planted) | Y9 | The parser is pure, in the core, size and item limited and fuzzed; of a ZIP archive (1Password's 1PUX) only `export.data` is read, its stated size checked against the limit and against what its compressed data can give before it is inflated into a buffer of that size and erased after, ZIP64, encrypted and multi-disk archives refused, offsets checked for overflow; names that are copied into many items or fields (folder, vault, section, member) are cut before they are copied, an item gets at most 64 custom fields, and the text of all custom fields is limited, so a small file cannot grow to fill the memory; every item it returns passes the item schema; only http(s) addresses without user info become autofill addresses, others stay inert text; values are shown as text only; nothing is added before the user sees the counts | EXP-4, EXP-5, ITM-4, ITM-5 | A planted file can still add misleading items (for example a login for a look-alike site) that the user then trusts |
| T-P20 | A page harvests card or identity data, or a one-time code | Y9 | Filled only after the user picks the item for the shown origin; cards and identities only in an https top frame and only into visible fields marked for that purpose; number and CVC only into fields identified as such; a code only into a page the login matches. In an Android app (not a page), cards and identities are never suggested by name: the user picks them in rootpass's own screen, which names the receiving app | CLI-10, CLI-9, TOT-2, CLI-5 | A page can label a visible field as a card field; the user's pick is the guard |
| T-P21 | A malicious Android app asks for another site's login through autofill | Y9 | Web origins are trusted only from listed browsers signed by their pinned certificates, taken per field, and only the page's own document is filled (none matched when the page cannot be told); an app is matched only to sites bound to it by Digital Asset Links both ways (its manifest names the site, the site grants its package and current certificates); otherwise the user picks the item in rootpass's screen, which names the app and marks unverified logins; values leave only after that tap; FLAG_SECURE, no backup of app data | CLI-9, CLI-4, DEV-1 | A user who picks an unverified login for a look-alike app gives it away (AR-P15); a browser that changes its signing key is not trusted until the app updates its list (AR-P16) |
| T-P23 | An app or page gets the user to save a false login, or to overwrite a saved password, through the Android save prompt | Y9 | Nothing is written until the user confirms in rootpass's own screen, which shows the address or the app, the title and whether it is an update; an address only from a trusted browser's origin, so an app cannot save a login for a website; values held in process memory only | CLI-9, ITM-4 | A user who confirms an update typed on a look-alike screen of the same origin replaces the old password |
| T-P22 | A home or recovery-key thief moves the identity to a new instance and waits for devices to follow it | Y2, Y4 | At unlock the extension fetches the identity's log from its home and, on a new instance or a fork, asks for the rootcard password before it opens anything; the server drops registrations at a new instance; everyday mode asks for the password every 30 days anyway | RC-6, UNL-3, SRV-4 | A home that withholds the log looks like being offline, so the check then waits for the interval (AR-P18) |
| T-P24 | In direct mode, read or change stores in transit between devices, or join a sync without being an enrolled device | Y1, Y5, Y8 | The server holds no store, only signals for 60 s in memory; each signal is signed with the sender's device `auth` key and carries the WebRTC description with its DTLS fingerprint, so the server or a TURN relay cannot sit in the middle; a device serves a store only to devices in that store's keys and checks every head and record it receives as from a server; the Android app runs WebRTC in a hidden WebView that loads only its own page (no network loads, no navigation, no JavaScript interface) and only moves frames, while signals, the link and every check stay in the app | SRV-16, SRV-17, PER-1–PER-4, HED-2, HED-11 | The server and a TURN relay see which devices connect, when, from which addresses and how much they send (AR-P21); no server copy to restore from (AR-P20) |
| T-P25 | A page gets the user to save a false login or overwrite a saved password through Save login in the extension | Y9 | Read only when the user chooses Save login, in the top frame of the tab's origin; held in session storage (memory, extension pages only) for at most five minutes; nothing is written until the user saves in the vault's editor, which shows whether it is an update and for which origin | CLI-11, ITM-4 | As T-P23: a user who confirms an update typed on a look-alike form of the same origin replaces the old password |
| T-P26 | Guess a master password | Y5, Y6, Y7, Y11, Y12 | `R` is stored nowhere and nothing derived from it alone is stored or sent, so the server, its storage and a device's files hold nothing to test a guess against; a guess needs `D` (to try the device wrap) or `K` with a ciphertext copy (to try the kit wrap); Argon2id at 64 MiB, at least 12 characters, NFC; `pin(R)` only under the store key and under the 128-bit enrollment code | PW-2, PW-3, PW-4, PW-5, HED-6, ENR-3 | Whoever holds a second secret guesses offline, without a rate limit (AR-P28) |
| T-P27 | Take over or squat a password identity at the server | Y5, Y9, Y12 | The account id is 128 random bits made by the first device, which registers with its own `auth` key; later devices come in only through an enrolled device's signed request or the kit `auth` key (`K ‖ R`); a session token alone registers nothing; the master password alone registers nothing; the operator can turn password identities off | SRV-20, SRV-21, SRV-22, KIT-5 | A server can refuse or forget an identity (availability, as before); anyone who reaches a server can create password identities there unless its operator turns them off (they are on by default), within the quotas and the operator's limits for the whole server ([SRV-10], [SRV-25]), and by reaching those keep new users out and others' stores from growing (AR-P33); after the owner deletes everything at a server ([CLI-13]) the account id is free there again (AR-P29) |
| T-P28 | Use an old master password, or an old kit, after the owner changed the password; or turn a change against the owner | Y12, Y11, Y5, Y6 | The changing device rotates the store key in the same head that replaces its own keys and the kit and sets the new `pin(R')`, so the old kit is in no head of the new epoch and the old password opens a new head only with the `D` of a device that has not been unlocked since; each other device replaces its own keys at its next unlock after checking the new password against the encrypted `seed`; the server's `auth` keys are replaced only by the device itself, signed by its registered key; a change record under `D` makes every step repeatable, so an interruption loses nothing and locks no device out; two changes at once end with the one that reached the store first, and the other device says its kit is void | PW-8–PW-14, ROT-1, KIT-4, SRV-22, CLI-8 | Until a device rekeys, the old password with that device's `D` still opens the newest head; the old kit with the old password opens copies made before the change, such as old export files (AR-P30) |
| T-P18 | A stolen session token, or a flood of sign-in attempts | Y5, Y9 | Tokens are random, stored only as SHA-256, end after 12 h, at device removal and at a new rootcard instance; challenges are single use for 60 s; sign-in endpoints are rate limited per address, and no identity is charged for a request that proves nothing, so knowing an account id does not let anyone stop its sign-ins; a request that a browser sends for a web page is refused before it is counted, so a page cannot spend its visitor's requests or use its visitors' addresses; adding or removing a device and forgetting the identity also need the session device's signature on a fresh challenge | SRV-10, SRV-12, SRV-22, SRV-23, SRV-27 | A token thief can delete or withhold data until the token ends, but cannot write a head (T-P4); an attacker with many addresses can still load the server and so slow every sign-in down (AR-P11) |
| T-P29 | A login is filled on a host the user never signed in to under a whole-site address: a subdomain that serves other people's content, one taken over, or a tenant of a platform the shipped list does not yet name | Y9 | Every address is an exact origin unless the user writes it as `*.example.com`; whole-site addresses are https only, need a registrable domain of their own (no public suffix, no IP address) and use the core's Public Suffix List with its private section, so tenants of listed platforms are separate sites; imports and saved logins are always exact origins; the list is refreshed before each release | ITM-4 | The user chose the whole site; a platform not yet listed, or a hostile subdomain of the site itself (AR-P31) |
| T-P30 | *(Draft, #31, SPEC §18.)* A member of a shared store changes who can open it: adds or removes a member or device, replaces a wrap, rotates the key, renames the store, or brings back an older roster | Y13 | Every head of a shared store carries the owner's signed roster over `epoch`, `key`, `rotated`, `keys` and a hash of `devices`, `kit`, `members` and `name`, with a counter `n` that no client lets go back from the agreed head; the server lets members write only heads that keep `epoch`, `key`, `rotated`, `keys` and `roster`, one revision at a time; shared stores have a quota of their own within the owner's | SHR-10, SHR-11, SHR-12, SHR-13, SHR-17, SHR-21 | A member reads, copies and edits every item, and with the server can withhold or drop data, which devices detect ([HED-11]), or end the store with a revision at the limit (AR-P35); a head whose body does not open or lists an item at a wrong revision is repaired by a device that holds the state before it, or when the user chooses to, until the owner removes the member (AR-P35) |
| T-P31 | *(Draft, #31.)* Make an owner wrap a store to a share key of the attacker's choosing, make a member accept a roster signed by one, or offer a member a store of the attacker's own (share box keys are public) | Y2, Y4, Y5 | Share keys are taken from the identity's signed public profile, pinned in private stores after the user compares the fingerprint, and a changed key is used only after the user confirms its new fingerprint, and never one of a lower generation; a store shared to the user is kept only after the user confirms it; the server tells the owner a member left, but the owner's client asks before it rotates the member out | SHR-3, SHR-4, SHR-5, SHR-15, SHR-16 | The first contact trusts the profile as it is then (trust on first use); a user who confirms without comparing the fingerprint |
| T-P32 | *(Draft, #31.)* A member learns the owner's device or kit box keys from a shared body and offers the owner a store of their own (T-P11) | Y13 | Shared bodies carry only commitments to the owner's box keys, no device labels, approvers, times or `weak` marks, and no `seed` | SHR-7, SHR-8 | – |

---

## 7. Accepted risks

- **AR-P1: The kit plus the rootcard password opens everything.** That is its purpose. A thief needs both, and the kit
  is kept on paper apart from devices. *Advice:* store the kit with the same care as the recovery card, but in another
  place; replace it after any doubt ([KIT-4]). In a password identity the pair is the kit and the master password:
  the kit is kept apart from anything that holds the password (a note, a hint, another password manager), and the
  password is never written on it. The client says so at setup and prints it on the kit ([KIT-2]).
  A kit that is printed passes through the printer and its queue, and the print dialog can save a PDF: the client offers
  no kit file, and says to use a printer of one's own and not to save a file. Writing it by hand avoids both.
- **AR-P2: A stolen device that is not yet revoked can race the revocation.** It holds `VK` and can sign a new epoch of
  its own. The server keeps whichever head arrives first; the owner then sees `fork` and moves the items to a new store
  from a trusted device. With the server's help a revoked device can also give a device that has not yet seen the real
  rotation an epoch of its own, since the epoch record is signed with the previous head key it holds ([ROT-2]); that
  device then writes under a key the revoked device reads, until it meets the real head and sees `fork` (SPEC §17
  question 10, review C1). *Advice:* revoke a lost device at once from another device ([SRV-23]); the device list shows
  when each device last signed in ([SRV-24]).
- **AR-P3: Metadata.** The server and anyone with an export see store count, item count, padded size classes, change
  times, device count and the identity's account id. Item names, sites and device labels are encrypted.
  *(Draft, #31.)* With sharing, member account ids appear in the clear in a shared store's key list and the server
  keeps each store's member list, so the server also learns who shares with whom.
- **AR-P4: Everyday mode trusts user verification.** In everyday mode `R` is cached under `D`, so passing the device's
  user verification is enough. Strict mode removes this at the cost of typing the rootcard password at every unlock.
- **AR-P5: No back door.** If every device is lost and the kit is lost, or if `R` is lost (a rootcard `fresh` instance
  with no enrolled device left that caches `R`, that is, none outside strict mode), the stores cannot be opened by
  anyone. Writing `R` back into a fresh instance ([RC-5]) gives it to whoever holds that instance's password, so the
  client asks the user to confirm that they made the instance themselves.
- **AR-P6: First contact trusts the copy.** A device that installs fresh has no earlier head, so it accepts the newest
  head the server or file offers, which may be old. Devices that remain enrolled detect the rollback when they sync.
- **AR-P7: Store injection by a revoked device.** See T-P11. A revoked device that learned box keys can still wrap a
  store to them; the user must confirm every new store. A store accepted by mistake is contained: before it is kept
  it always gets a new key, loses every device that not every open store lists with the same keys, and gets the current
  kit and password; one with a newer kit than the open stores is refused ([CLI-15] 5). So whoever made it cannot read
  what the user then saves in it. A new store gets only the devices that every open store lists, and a device approval
  is carried only from the store it was made in ([CLI-15] 3, 4), so its devices do not spread into the user's other
  stores. What remains is the store's content itself (phishing entries) and its name. The same alignment repairs an
  honest store made on a device that had not yet learned of a removal, a new kit or a new master password; the device
  that made it keeps the stale entries in its own copy until it syncs that store with a device that accepted it.
- **AR-P8: Distribution channels.** A compromised developer or store account can ship a malicious update. Reproducible
  builds let others detect it, not prevent it.
- **AR-P9: Online availability of strict mode.** Strict mode needs the home (or a local copy of the rootcard vault) at
  every unlock.
- **AR-P10: Plaintext copies outside the core's control** ([IMP-1]). The core wipes what it decrypts: the store key
  buffer, padded plaintexts, and decrypted items, which it returns as `Plain` values that overwrite every string when
  dropped; the WASM binding copies an item straight into a JavaScript string and wipes its own copy. What remains:
  temporary strings inside the JSON parser and the importer, the strings a binding receives or hands over (JavaScript
  strings in the vault page, Kotlin strings and the UniFFI buffers on Android), which no one can overwrite. Bounded by
  autolock ([CLI-3]).
- **AR-P11: rootpassd's own HTTP server.** The binary speaks plain HTTP/1.1 and relies on a TLS proxy in front of it.
  It reads and answers each connection on its own thread, at most 64 at once (each request for up to 120 s, longer only for a store that keeps arriving, [SRV-26]), and closes any
  more; it handles the requests one at a time. A connection that sends nothing slowly no longer holds up the others
  (issue #89), but 64 of them from anywhere fill the server until they time out (their memory is bounded, [SRV-26]; taking in the largest store takes about 250 MB more, one at a time and only with a session), and one slow request delays the rest. Its state files ([SRV-19]) hold ciphertext, public keys and rootcard
  logs (no secrets), and a restart signs every device out.
- **AR-P12: Plaintext import files.** An import reads another manager's unencrypted export, which the user created
  and must delete; rootpass cannot erase it from the disk, downloads history or backups. The parsed items are
  JavaScript strings in the vault page until it locks (as AR-P10). The vault reminds the user to delete the file.
- **AR-P13: Payment frames.** Card fields inside a frame of another origin (a payment provider) are not filled, so
  the user copies those values by hand; filling across origins would let any embedded frame ask for cards.
- **AR-P14: A TOTP kept with the password.** A store holding both a password and its TOTP secret turns two factors into
  one for whoever opens the store; the user decides per login. TOTP HMACs use SHA-1 where the service requires it,
  outside rootcard [CRY-1] but never for rootpass's own protection ([TOT-2]).
- **AR-P15: Apps without Digital Asset Links are not bound to sites.** rootpass matches a login to an app only through
  Digital Asset Links ([CLI-9]); for an app that publishes none, the user's pick in rootpass's screen, which marks the
  login as not verified, is the only check. A site whose assetlinks.json is compromised can bind a hostile app to
  itself, and the fetch tells each site the app names that this phone has the app and uses rootpass.
- **AR-P16: The trusted browser list is shipped with the app.** Browsers are pinned to the certificate digests of
  Google's privileged-browser list, copied into the app ([CLI-9]); a browser that rotates its key, or one that is not
  listed, fills only through the picker until an app update. The list itself is trusted as published, but only its
  `release` entries are copied: its `userdebug` entries are keys of development builds, among them AOSP's published
  test keys, and a test keeps them out.
- **AR-P17: The UniFFI binding allows `unsafe_code`.** UniFFI's generated scaffolding exports C functions, so
  `crates/rootpass-ffi` cannot forbid the lint like the rest of the workspace; CI checks that its own sources have no
  `unsafe`. The generated Kotlin calls the library through JNA.
- **AR-P18: The instance check needs the home.** [RC-6] runs only when the identity's log can be fetched at unlock;
  offline, or with a home that withholds it, a device keeps unlocking from its cached `R` until the re-entry interval
  ([UNL-3], 30 days by default) asks for the password. Strict mode ([UNL-2]) avoids the gap.
- **AR-P19: The re-entry interval is client policy, not cryptography.** The 30-day re-entry ([UNL-3]) and the instance
  check ([RC-6]) are decisions the client makes before it opens the cache. Nothing expires: the cached `R` stays
  encrypted under a key from `D` (the passkey's PRF output, or the Keystore key on Android), and that key works for as
  long as the device and its credential exist. A modified client, or anyone who can run code in an unlocked browser
  profile or app and pass user verification, can keep opening the cache without the rootcard password. Whoever holds an
  unlocked device in everyday mode in practice holds both halves (AR-P4). Strict mode ([UNL-2]) keeps no cached `R`, so
  every unlock needs the rootcard password.
- **AR-P20: Direct mode has no server copy.** With [SRV-16] `direct` the stores exist only on the devices and in export
  files. Devices sync only while two of them are unlocked at once, and kit recovery ([UNL-4]) needs an export file, so
  the client reminds the user to export ([EXP-2]). Losing every device without an export loses the stores. The gain is
  that no copy of the ciphertext sits at the server, for a later breach or for an attack on today's ciphers.
- **AR-P21: Direct mode metadata.** The server sees which devices signal each other and when; a TURN relay sees the
  devices' addresses, times and traffic sizes; without TURN the devices see each other's addresses. The descriptions
  are signed but not encrypted, so the server can read the candidate addresses.
- **AR-P22: The keeper outlives the vault page.** After an unlock the extension keeps the device keys in an offscreen
  document so the popup can fill without the vault page ([CLI-3]). `R` and `D` pass once from the vault page, or in
  Chrome and Edge from the popup that unlocked ([CLI-5]), to it through the browser's extension messaging, as strings
  that cannot be erased. Until it locks (idle time, Lock, screen lock, browser exit), malware that can read the
  browser's memory reads them, as it could while the vault page is open.
  In Firefox the keeper is the background page. The same limits hold, except that Firefox does not report the screen
  lock: a locked screen counts only after two minutes without input, or once the computer wakes from sleep. *Advice:*
  use Lock before leaving the computer.
- **AR-P37: Setup keeps the device half until the vault opens.** In the extension the setup page keeps `D` from the
  passkey until the user opens the vault from its last step ([UNL-1]), at most the idle time without use, and passes it
  once to the vault page through extension messaging as in AR-P22. Malware that reads the browser's memory during that
  time gets `D`, and with the extension's storage `R` too; without this it got the device's keys and the kit code, which
  that page holds anyway, and could wait for the first unlock. Strict mode never keeps `D`.
- **AR-P36: In Firefox the passkey belongs to a domain name.** Firefox does not let an extension use its own origin as
  the passkey's relying party, so it is `passkey.rootpass.56k.guru` ([DEV-7]). Whoever could serve a page there (the
  owner of the domain's DNS, or a thief of it) and any other extension with access to all sites can ask for the
  passkey. Each time takes the user's verification in a prompt that names the domain, and `D` also depends on the
  random device id, which the sync server and the user's devices know. `D` alone opens nothing: `R`, or its copy in the
  extension's own storage, is needed too. The name has no DNS record and never gets one.
- **AR-P23: Password health is an estimate.** [FLD-9] judges strength from length, character classes, repeats,
  sequences and a short list of common words, on the device; it does not know the user's personal words, and it knows
  breached passwords only when the user runs the breach check ([BRE-1]), so a password it does not mark may still be
  guessable.
- **AR-P33: A full server is full for everyone.** The byte limit of the whole server ([SRV-25]) keeps it from running out
  of memory on what it stores, but whoever makes enough identities and stores on an open server reaches the limit, and
  then nobody's store grows there until the operator raises it or makes room. No data is lost: refused changes stay on
  the device, which also gets no changes from the others in that store while it has some waiting that need a merge.
  Reading, deleting, edits of the same size and revoking devices go on. Requests being
  handled, signals and mailboxes have bounds of their own ([SRV-26]), which someone can fill for a while too: uploads,
  direct sync or enrollment then wait.
- **AR-P32: The breach check tells a third party something.** When the user starts it ([BRE-1]), Have I Been Pwned
  and its CDN see the device's network address, the time, and five hex characters of the SHA-1 of each password. A
  prefix is shared by hundreds of known passwords and the responses are padded ([BRE-2]), so the prefix alone does not
  give a password away, but whoever sees it learns that this address checks some password with that prefix, and an
  unsalted SHA-1 of a weak password is easy to guess if the full hash ever leaked (it never leaves the device). The
  service can also answer wrongly: it can hide a breach or invent one. The result is advice only; it changes no item.
- **AR-P24: The unencrypted export.** [EXP-3] writes every secret of the store in the clear to a file the browser saves
  to disk, where rootpass cannot erase it from the downloads folder, backups or sync tools. It needs the rootcard
  password and an acknowledgement each time, and the client says to delete the file once it is imported.
- **AR-P27: A forgotten master password is final.** A password identity has no recovery key and nobody who can reset
  it ([PW-6]). Devices in everyday mode keep opening their stores from the cached `R`, and the re-entry interval
  ([UNL-3]) keeps the password in use; once no device caches `R`, the stores cannot be opened by anyone, kit or not.
  It can be changed (SPEC §3.2), but only by someone who knows it. The client says this at setup.
- **AR-P28: A second secret turns the master password into an offline search.** A rootcard password is guessed
  online at the home, rate limited (rootcard [FET-3]), by anyone but the home. A master password has no such gate:
  a thief past a device's user verification in strict mode, a kit thief with a ciphertext copy, or the provider of a
  synced passkey ([DEV-2]: a passkey kept in a password manager makes `D` obtainable outside the device) with a
  ciphertext copy, can run Argon2id guesses without limit. Nobody without such a second secret can guess at all,
  which a rootcard identity does not offer against its own home (rootcard AR1). *Advice:* a passphrase, and a
  device-bound passkey where the platform offers one.
- **AR-P31: A whole-site address trusts the whole site.** A login written as `*.example.com` ([ITM-4]) fills on every
  https host of `example.com`, including subdomains that serve user content or that someone else has taken over, and
  the shipped Public Suffix List can be weeks old, so a hosting platform that was added to it since is still one site.
  rootpass cannot tell such hosts apart. *Advice:* use whole-site addresses only for sites whose subdomains all belong
  to the same operator, and plain addresses (several if needed) otherwise.
- **AR-P30: What an old master password still opens.** A change ([PW-8]–[PW-14]) cannot reach what it cannot
  rewrite: a device's own keys change only when that device is unlocked, and copies made before the change keep their
  old wraps. So until every device has rekeyed, the old password together with a not-yet-rekeyed device's `D` opens the
  stores, as before the change; export files and other copies made before the change open with the old password and
  the old kit (or the `D` of a device listed there); and a device keeps its old `R` under `D` for the re-entry interval
  after the change (not in strict mode), so that copies from before it still open. A device whose `D` is in a
  thief's hands is a lost device whatever the password (revoke it, [ROT-1]). *Advice:* after a change because the
  password leaked, unlock every device once, destroy old export files and old kits, and make a new export.
- **AR-P25: Screenshots the user allowed.** With *Allow screenshots* on (Android, Advanced settings, off by default,
  [CLI-4]) the app's screens, passwords on them included, can be captured by screenshots, screen recording, screen
  sharing and the recent apps preview, and by any app the user lets record the screen. The setting warns while it is
  on; the autofill screens keep `FLAG_SECURE` regardless.
- **AR-P29: What stays at a server, and what a forget frees.** A device that only stops syncing ([CLI-13], *Keep it
  for my other devices*) leaves its registration, a device id and a public `auth` key, at the server until a device is
  removed or the identity is forgotten; with the copy turned off the server still holds the account id and these keys
  (AR-P21). *Delete everything on the server* removes all of it, and the server's own backups are the operator's
  ([docs/DEPLOYING.md](DEPLOYING.md)). In a password identity the account id is then unclaimed at that server, and
  whoever knows it (it is on the kit and in every head) can register it first (T-P27). They get no store and no key,
  and no device of the owner signs in or uploads there, because its sign-in is refused; the owner sees that sync
  cannot be turned on and uses another server. A rootcard identity cannot be claimed without the rootcard proof.
  A move to another server ([CLI-14]) leaves the old server's registration and copy in place unless the device that
  moves last deletes them; until every device has moved, devices on the two servers sync separately and their edits
  meet as each device moves (later edit wins, conflict copies, [CLI-8]).
- **AR-P26: The extension's key is public.** [CLI-12] puts the Chrome Web Store listing's public key in the build for
  Load unpacked, so that it has the store's ID; the key is in every store download anyway. Anyone can therefore build
  an extension with rootpass's ID. Chrome runs one extension per ID in a profile, so such a build replaces rootpass only
  if the user removes rootpass and loads it in Developer mode; it then has rootpass's origin and passkey, as any modified
  extension the user installs would have its own (T-P14).
- **AR-P33: A revoked device and share keys (draft, #31).** Revoking a device, or replacing an exposed kit, replaces the
  identity's share key ([SHR-5]), but owners rotate the stores they share to it only after their user confirms the new
  fingerprint. Until then the revoked device can still open those stores, the same window as AR-P2, and the identity's
  other devices open them with the retired secret, which only unwraps; members cannot accept the new rosters of the
  stores that identity owns until they confirm its new fingerprint. Replacing the key needs the rootcard password,
  since the profile is signed with the account key; until it is published the client neither shares nor accepts a
  store. A new key endorsed by the old one would close the window but let the revoked device endorse a key of its own.
- **AR-P34: A revoked owner device signs a roster (draft, #31).** Until members have confirmed the owner's new share
  key ([SHR-5]), a revoked owner device holds the old `sign` key and could sign a roster of its own. This races like
  AR-P2: members see a fork against the owner's next roster, and the owner moves the items from a trusted device. The
  owner's own devices accept the retired key only for the roster they already hold, so it cannot move them; one they
  find on the server is signed again only after the user confirms its lists, and with a new store key, since the
  revoked device may know the old one.
- **AR-P35: A member disrupts a shared store (draft, #31).** A member holds the store key. With a server that does
  not check, it can write a head or an item at `rev` 2³², after which nobody can change the store ([HED-4]); the
  server takes only one revision at a time from every writer of a shared store ([SHR-13]). Without the server's help,
  since the server cannot see a body, it can upload a head whose body does not open or lists an item at a wrong
  revision. A device that holds the state just before that head repairs the store and tells its user ([SHR-21]). A
  device that was offline, or that finds a record missing or damaged, which the server can cause as well, waits for a
  device that holds the listed version, so that a repair does not undo changes it has not seen. If no such device
  syncs, because the member wrote two broken heads in a row or listed a record nobody has, the store does not sync until
  a user chooses to repair it from their device, and changes that device lacks are then lost. Every device keeps its
  last good state meanwhile. So the member can make sync churn and pauses but cannot stop the store for good, until the
  owner removes it ([SHR-16]). The way out of a store that keeps being broken, or that reached the limit, is a new shared
  store with the items copied over.

---

## 8. Review checklist

- Every new label is in SPEC §2 and the crate's label list.
- Every new secret is listed in [IMP-1] and erased.
- Every new field in a head is covered by the signature, and every new field in an item by the AAD.
- Nothing that crosses B2 contains a box key, `R`, `D`, `K` or plaintext.
- Every threat that is not fully mitigated has an accepted risk.
- Nothing stored in the clear or sent depends on a master password or its `R` alone ([PW-4]).

---

## 9. Open review findings

The [security review of 2026-12-20](reviews/2026-12-20-security-review.md) found places where the code does less than
this document says. Two of them were fixed with the review (its SY1 and A1), and SY2 to SY5 (#69, #70, #66) and S1
and S2 (#64), CI1 and CI2 (#63), C2 and the bindings' findings (#65) and A4 (#67) since; C1 is accepted (AR-P2).
No open finding contradicts a row above.

The findings that touch no statement here (limits, hardening of `rootpassd`, the bindings' random source, spec
wording) are in the review only. The issues that track the hardening work are #63 to #67.

The [security review of 2026-12-24](reviews/2026-12-24-security-review.md) found nothing that contradicts a row above.
Its findings are hardening: S1 is fixed ([SRV-27], #172), and C1 (#173) and CI1 (#174) touch no statement here.
