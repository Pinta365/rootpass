# rootpass: item fields

Normative for the `fields` object of a decrypted item ([ITM-3]). The core checks the item's outer schema; clients check
the fields below when they write an item and show only fields they know. Rule ids use the prefix `FLD`. Fields are strings unless a rule says otherwise.

- **[FLD-1]** Every field value is a string unless stated otherwise. Absent and empty mean the same; a client omits empty
  fields when it writes. A client keeps fields and types it does not know unchanged when it rewrites an item ([ITM-3]).
- **[FLD-2]** Every type has `title` (required, at most 256 characters) and `note` (free text). The other fields are:

| Type | Fields | Secret fields |
|---|---|---|
| `login` | `username`, `password`, `urls` ([ITM-4]: a list of `{url, match}`), `totp` (an `otpauth://totp` URI, SPEC [TOT-1]) | `password`, `totp` |
| `note` | none besides `title` and `note` | `note` |
| `card` | `holder`, `number` (digits only), `expiry` (`MM/YY`), `cvc`, `pin` | `number`, `cvc`, `pin` |
| `identity` | `name`, `email`, `phone`, `address`, `birthdate` (`YYYY-MM-DD`) | none |
| `ssh_key` | `public_key` (OpenSSH one-line form), `private_key` (OpenSSH or PEM block), `passphrase`, `fingerprint` | `private_key`, `passphrase` |
| `pki_key` | `certificate` (PEM), `chain` (PEM certificates), `private_key` (PEM block), `passphrase` | `private_key`, `passphrase` |
| `passkey` | reserved for v2 (#24); kept and synced unchanged, not shown | all |
| `share_key` | draft, SPEC [SHR-2] (#31): `secret` (b64u, 32 bytes), `gen` (a number, the key's generation), `created` (a number, seconds), `published` (true once the profile holds it), `retired` (a list of earlier `{secret, gen}`); `title` is `Share key`. Kept only in private stores; not shown, never in a plaintext export, never offered from an export file | all |
| `contact` | draft, SPEC [SHR-4] (#31): `account`, `handle`, `gen` (a number), `box` (`x25519:…`), `sign` (`ed25519:…`), `confirmed` (a number, seconds); `title` is the handle. A pinned share key, kept only in private stores; shown only where sharing asks for it, never offered from an export file | none |

- **[FLD-3]** `custom` is an optional list of `{ "name": <string>, "value": <string>, "secret"?: true }` on every type,
  at most 64 entries with a non-empty name of at most 256 characters. Clients let the user add, edit, mark as secret
  and remove them.
- **[FLD-4]** Secret fields are hidden until the user reveals them, copied with the clipboard clear ([CLI-4]) and never
  written to logs or page titles. Every value is shown as text only ([ITM-5]).
- **[FLD-5]** A client that writes an item sets `modified` to the time of the change and keeps `created`; the core bumps
  `rev` ([ITM-1]).
- **[FLD-8]** **Folders.** A store's folders are in its body (`folders`, SPEC §6.1), at most 256 added by a
  client, each with a name of 1–64 characters. An item's `folder` names one of them; an item whose folder is not in the
  body is shown without a folder, and saving it drops the reference. Removing a folder leaves its items in place. There
  are no favorites (owner, 2026-12-19): an item's `favorite` member, written by earlier clients, is accepted, ignored
  and dropped when the item is saved; import and export do not carry favorites.
- **[FLD-10]** **Several items at once.** In the list, the user can select several items, all shown ones at once (for
  example after a search), and move them to a folder or out of every folder, or delete them. A move writes each item
  whose place changes as an edit would ([FLD-1], [FLD-5]): unknown fields kept, `modified` set, an old `favorite`
  dropped; its contents, and a conflict mark ([FLD-6]), stay. An item already in the target is not written, and a
  folder not in the body is refused. Deleting asks first and names how many items go. The batch is one commit, and the
  selection is dropped when the list closes or the store locks ([CLI-3]).
- **[FLD-7]** Clients show an item's `created` and `modified` where the item is opened. Import takes both from the source where it has them ([EXP-5]); a conflict copy keeps the losing version's.

- **[FLD-9]** **Password health.** A login's `password_changed` (a number, seconds) is when its password was last set:
  a client sets it to the time of the change when it writes a login whose password differs from the previous version,
  keeps it otherwise and drops it with the password. Without it the password counts from `created`. Clients show, from
  the items on the device only and without sending anything, which logins have a weak password (an estimate of under 60
  bits, or a common password with digits or symbols around it), share a password with another login, or have a
  password older than 365 days. Only when the user asks does a client also check for breached passwords ([BRE-1]–[BRE-3]),
  which sends a part of a hash of each password to a third party.

- **[FLD-6]** A **conflict copy** ([CLI-8]) is a new item with the losing version's type and fields plus the field
  `conflict: { "of": "<id of the item it conflicted with>", "at": <the losing version's modified> }`. Clients show it
  with a visible mark until the user deletes it, and drop `conflict` when the user saves an edit of it.
