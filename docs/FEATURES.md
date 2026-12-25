# rootpass: features per client

What each client offers the user. The spec ([SPEC](../spec/SPEC.md), [ITEMS.md](ITEMS.md)) says how a feature works;
this file says **which client has it**, so that the clients stay level. It is a list of requirements, not a plan:
work that is missing is a GitHub issue ([TRIAGE.md](TRIAGE.md)), linked from the row.

The Extension column is Chrome, Edge and Firefox alike, from the same sources; a row says where Firefox differs.

Rules:

1. A feature the user sees in one client is in every client where it makes sense. When it does not, the row says
   `n/a` and why (the platform has no such thing, or another feature covers it there).
2. A change that adds, removes or changes a feature updates its row in the same commit, for every client. A row that
   is missing in a client links the open issue for it (`#n`); the issue is created in the same commit's push.
3. Wording, order and look may differ by platform; the behaviour, limits and warnings follow the spec in both.

Legend: ✓ done · `#n` missing, tracked in that issue · n/a not relevant, with the reason.

## Setup and unlock

| Feature | Rules | Extension | Android |
|---|---|---|---|
| Setup starts with a master password and only on this device; the rootcard fields show only with rootcard. Sync is one control that is off, *Sync with a server*: the server's address and what a sync server is show only with it on, or where a server is needed (adding a device, recovery without an export file). The device's name and strict mode are under *More options* | [S1-1], [CLI-13] | ✓ | ✓ |
| Sign in with the rootcard identity and create the first store with an emergency kit, kit shown once and two groups retyped | [KIT-2], §3 | ✓ | ✓ |
| Print the emergency kit as a sheet of its own (at setup, with a new kit and with a master password change); no kit file is written | [KIT-2] | ✓ | n/a (Android prints through print services, which can be another company's app or its cloud; the kit is written down, and screenshots are blocked) |
| A master password instead of a rootcard identity: chosen when the first store is created, typed twice as the first step (no kit groups retyped), kit states the account id | [S1-1], [PW-1]–[PW-6], [KIT-2] | ✓ | ✓ |
| Join, recover, unlock, strict mode and re-entry in a password identity; the app names the right secret for the identity's kind and shows the account id for a new device | [S1-2], [PW-4], [PW-5], [SRV-21], [SRV-22] | ✓ | ✓ |
| Sync, new kit and unencrypted export in a password identity (no rootcard password asked) | [SRV-21], [SRV-22], [KIT-5], [EXP-3] | ✓ | ✓ |
| Change the master password: new kit shown first, other devices keep opening and move after the new password is typed there; every store changes | [PW-8]–[PW-14], [CLI-15] | ✓ | ✓ |
| Join as a further device: code and QR code shown, approved on another device | [ENR-1]–[ENR-3] | ✓ | ✓ |
| Recover with the kit, from the server or from an export file | [UNL-4], [EXP-1] | ✓ | ✓ |
| Everyday unlock with the device's own authenticator | [UNL-1], [DEV-4] | ✓ passkey (WebAuthn PRF); in Firefox on Linux a security key only | ✓ biometrics or screen lock (Keystore) |
| Opening the client asks for the device's authenticator at once, without a further tap on Unlock | [UNL-1] | ✓ when the popup or setup opened the vault | ✓ |
| The first unlock after setup does not ask for the device's authenticator again (except in strict mode) | [UNL-1] | ✓ | [#187](https://github.com/rootcard/rootpass/issues/187) |
| Strict mode: rootcard password at every unlock | [UNL-2] | ✓ | ✓ |
| rootcard password asked again when due (30 days, or a new rootcard instance) | [UNL-3], [RC-6] | ✓ | ✓ |
| Write the rootpass key back to a new rootcard instance, after a warning | [RC-3], [RC-5] | ✓ | ✓ |
| Lock on demand, after idle time and with the screen | [CLI-3] | ✓ (Firefox does not report the screen lock: after two minutes without input, and after sleep) | ✓ |
| The locked screen says when and why it last locked | [CLI-3] | ✓ | ✓ |
| PIN unlock | | deferred until after v1 (DECISIONS.md) | deferred |

## Items

| Feature | Rules | Extension | Android |
|---|---|---|---|
| Types: login, note, card, identity, SSH key, PKI key; passkeys kept but not shown | [FLD-2] | ✓ | ✓ |
| Create, edit, delete (delete asks first) | [FLD-1], [FLD-5] | ✓ | ✓ |
| Several addresses per login (up to 32) | [ITM-4] | ✓ | ✓ |
| Whole-site addresses (`*.example.com`): fill on every https host of the site, by the core's Public Suffix List | [ITM-4] | ✓ | ✓ |
| Secret fields hidden until revealed; copy with clipboard clear after 30 s | [FLD-4], [CLI-4] | ✓ | ✓ |
| Password generator | | ✓ | ✓ |
| Custom fields: add, edit, mark secret, remove (up to 64) | [FLD-3] | ✓ | ✓ |
| Created and changed time shown in the editor | [FLD-7] | ✓ | ✓ |
| Conflict copies marked in the list and the editor until saved or deleted | [FLD-6], [CLI-8] | ✓ | ✓ |
| Folders: add, remove (items stay), pick in the editor, filter the list | [FLD-8] | ✓ | ✓ |
| Rename a folder | [FLD-8] | ✓ | ✓ |
| Search over titles, usernames, addresses and other non-secret fields | | ✓ | ✓ |
| Filter the list by item type | | ✓ | ✓ |
| Select several items (all shown at once), move to or out of a folder, delete | [FLD-10] | ✓ | ✓ |
| Copy a login's password and current code straight from the list | [CLI-4] | ✓ | ✓ |
| Copy a login's username straight from the list | | ✓ | ✓ |
| Open an item read-only before editing it | | ✓ detail view beside the list | n/a (the small screen opens the editor) |
| Keyboard: `/` to search, `Esc` to close an item | | ✓ | n/a (no keyboard expected) |
| A letter tile per item in the list, drawn locally; no favicons are fetched | [ITM-5] | ✓ (type icons for other types) | ✓ |
| The vault in a window of its own, not a tab | | ✓ popup window | n/a (an app) |
| Password health: weak, reused and old passwords, as a list filter and in the editor | [FLD-9] | ✓ | ✓ |
| Breach check, only when started in Password health: five characters of each password's SHA-1 to Have I Been Pwned, results until the lock | [BRE-1]–[BRE-3] | ✓ | ✓ |
| Favorites | | none by decision ([FLD-8]) | none |

## Stores

| Feature | Rules | Extension | Android |
|---|---|---|---|
| Every store opened at unlock; one shown at a time, chosen in a selector at the top that appears with a second store | [CLI-15] | ✓ | ✓ |
| A store that does not open does not lock out the others or stop autofill; it is reported and left as saved, and a password change, a new kit, a new store or a move waits | [CLI-15] | ✓ | ✓ |
| Settings and Lock in a menu behind a gear, beside the store selector | | ✓ | ✓ |
| Add a store: synced first, the devices every store lists and the kit carried over; it is selected once made | [CLI-15] | ✓ | ✓ |
| Rename the selected store | [CLI-15] | ✓ | ✓ |
| New items, folders and imports go to the selected store; restoring from an export file applies to it | [CLI-15], [EXP-6] | ✓ | ✓ |
| Autofill and Save login use every open store; a new login goes to the selected store | [CLI-15], [CLI-11] | ✓ | ✓ |
| Unencrypted export and the export file cover every store | [CLI-15], [EXP-1], [EXP-3] | ✓ | ✓ |
| A store made on another device is offered with its name and creator, and kept only when the user adds it; it is then given a new key and brought in line with the other stores (devices, kit, master password) | [CLI-15], [HED-12] | ✓ | ✓ |
| Every store synced; a store the server refuses over its quota, or that is too large to sync, does not stop the others, and the sync state says how many were not synced and why | [CLI-15], [SRV-10], [SRV-25], [SRV-28] | ✓ | ✓ |
| Device approval, removal and a new kit reach every store; one that ends half-way is finished at the next unlock or sync, an approval only from the store it was made in | [CLI-15] | ✓ | ✓ |
| The device list shows every device of the identity, from every store | [CLI-15] | ✓ | ✓ |

## One-time codes

| Feature | Rules | Extension | Android |
|---|---|---|---|
| A login's code from a URI or a base32 secret, normalized on save | [TOT-1] | ✓ | ✓ |
| Live code with time left in the editor, copy | [TOT-2] | ✓ | ✓ |
| Generate a new secret for a service that lets the user choose one | [TOT-3] | ✓ | ✓ |
| Code view: every login with a code in the selected store, searchable, a click copies; an invalid setup links to its editor | [TOT-2] | ✓ | ✓ |

## Filling and saving

| Feature | Rules | Extension | Android |
|---|---|---|---|
| Fill logins after a user action, only on a matching origin | [CLI-5], [ITM-4] | ✓ popup and keyboard shortcut | ✓ Autofill Service ([CLI-9]) |
| Fill while locked: unlock, then pick the login, without starting over | [CLI-5], [CLI-9] | ✓ *Unlock* in the popup asks for the passkey there and lists what fits the tab; in Firefox, and when more than the passkey is needed, a small window does | ✓ the autofill prompt unlocks and fills |
| Fill one-time codes into a code field | [TOT-2] | ✓ | ✓ (or to the clipboard when the screen has no code field) |
| Fill cards and identities into marked fields | [CLI-10], [CLI-9] | ✓ | ✓ (in an app only from rootpass's own picker, which names the app) |
| Fill logins in other apps, verified by Digital Asset Links | [CLI-9] | n/a (a browser has no other apps) | ✓ |
| Save or update a login typed into a page or app, confirmed in rootpass's own screen | [CLI-11], [CLI-9] | ✓ Save login in the popup | ✓ Android save prompt |
| Inline suggestions in a page's login fields | | #44 | n/a (the system shows suggestions) |
| Turn on autofill in the system | | n/a (works once installed) | ✓ |

## Sync and devices

| Feature | Rules | Extension | Android |
|---|---|---|---|
| Sync settings: Only on this device, or Sync with a server's address, which the user gives (none is preset); turning sync on signs in with the device key and asks for the rootcard password only to register | [CLI-13], §11 | ✓ | ✓ |
| Choose sync when a new rootpass is set up (only on this device unless a server is given); refused where the server already has a rootpass for the identity | [CLI-13], [SRV-3], [SRV-21] | ✓ | ✓ |
| Turn sync off: keep the server for the other devices, or delete everything on the server after a confirmation | [CLI-13], [SRV-9] | ✓ | ✓ |
| Move to another server, keeping the mode, with every store; the last device can delete everything on the old server unless it holds a store not added here | [CLI-14], [CLI-15] | ✓ | ✓ |
| Sync now, and the last sync's state | [CLI-8] | ✓ | ✓ |
| Checkbox: keep an encrypted copy of the stores on the server (off: the devices sync directly) | [CLI-13], [SRV-16], §11.5 | ✓ | ✓ |
| A switch back to a server copy is only offered until the user chooses it on the device | [SRV-16] | ✓ | ✓ |
| Direct sync between devices while unlocked | §11.5 | ✓ | ✓ |
| List devices, with added date and weaker ones marked | §9 | ✓ | ✓ |
| Add a device: type the code, approve after seeing its name | [ENR-2] | ✓ | ✓ |
| Add a device by scanning its QR code | [ENR-2] | n/a (no camera expected; the code is typed) | ✓ |
| Remove a device, which rotates the key of every store, also offline | §10, [CLI-15] | ✓ | ✓ |
| Devices show when each last signed in at the sync server ("last seen"), to find a lost or unused one | [SRV-24] | ✓ | ✓ |

## Backup, import and export

| Feature | Rules | Extension | Android |
|---|---|---|---|
| Encrypted export file, and how long since the last backup | [EXP-1] | ✓ | ✓ |
| Restore items from a rootpass export file | [EXP-6] | ✓ | ✓ |
| Import from Bitwarden, Proton Pass, 1Password, Apple Passwords and Safari, KeePassXC, KeePass, Chrome, Edge, Firefox | §12 | ✓ | ✓ |
| Unencrypted export (Bitwarden JSON or CSV), after the rootcard password and a warning | [EXP-3] | ✓ | ✓ |
| New emergency kit (every store gets a new key) | [KIT-4], [CLI-15] | ✓ | ✓ |
| New store key for the selected store | §10, [CLI-15] | ✓ | ✓ |

## Platform

| Feature | Rules | Extension | Android |
|---|---|---|---|
| Screenshots blocked, allowed for a moment under Advanced settings | [CLI-4] | n/a (a browser page cannot block them) | ✓ |
| Light and dark look following the system | | ✓ | ✓ |
| Notice at setup and in Settings: not externally reviewed, no guarantee, keep a separate backup | | ✓ | ✓ |
| The browser asks before anything is sent, once for sync, rootcard sign-in and the breach check | [CLI-16] | ✓ Firefox; n/a in Chrome and Edge (no such consent there) | n/a (no such consent in Android) |
| Link to the [privacy policy](https://rootpass.56k.guru/privacy/) at setup and in Settings | | ✓ | ✓ |
| Licenses of rootpass and of the software in the package, in Settings | | ✓ | ✓ |

## Sharing (draft, SPEC §18)

Specified as a draft (SPEC §18); not implemented in either client.

| Feature | Rules | Extension | Android |
|---|---|---|---|
| A share key made once and kept in the private stores, published in the rootcard profile (asking for the rootcard password); a warning when the published key differs | [SHR-1]–[SHR-3] | #31 | #31 |
| Create a shared store; *Share folder* creates one and moves the folder's items into it | [SHR-6] | #31 | #31 |
| Add a member by handle or account id, after comparing the fingerprint | [SHR-4], [SHR-14] | #31 | #31 |
| A store shared to this identity is offered with its name, the owner and the fingerprint, and kept only when the user accepts; a declined one is not offered again | [SHR-15] | #31 | #31 |
| Stores shared to this identity open, sync and fill like its own, marked in the store selector; a new store, device changes and the device list use only the stores it owns; no move to another server while it shares | [SHR-19] | #31 | #31 |
| Members edit items; only the owner changes members, devices, the kit and the name; a store a member broke is repaired from the last good state and the user is told; a device that may lack newer changes waits, or repairs when the user chooses to | [SHR-10]–[SHR-13], [SHR-21] | #31 | #31 |
| Remove a member, which rotates the store key; leave or decline a shared store; the owner is asked before a member who left is rotated out | [SHR-16] | #31 | #31 |
| A changed share key of a member or owner is used only after the user confirms its new fingerprint | [SHR-4], [SHR-5] | #31 | #31 |
| Sharing with password identities, across servers, read-only members | | #91, #92, #93 | #91, #92, #93 |

## Later

In v1.1: a native desktop client (#52). In v2: secure links (#32), attachments (#33), CLI and SSH agent (#35),
passkeys (#24). Each will get its rows here when its spec lands.
