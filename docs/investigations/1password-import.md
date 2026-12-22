# Investigation: importing from 1Password

*Exploration on the fork's `import-1password` branch, not proposed upstream yet. If it goes upstream it becomes a
labelled issue first, as AGENTS.md rule 7 says, and this file is dropped.*

## What 1Password exports

| Source | Format | What it holds |
|---|---|---|
| 1Password 8 (Mac, Windows, Linux) | **1PUX**: a ZIP archive, `<account uuid>.1pux` | `export.attributes` (version, `createdAt`), `export.data` (JSON, every item of every vault of the account), `files/` (documents, attachments, custom icons, each named `<documentId>___<file name>`) |
| 1Password 8 | **CSV** | Logins and passwords only: title, website, username, password, one-time password, favourite, archived, tags, notes. No custom fields, no other types |
| 1Password 7 | 1PIF, CSV, tab-separated text | 1PIF is the older interchange format (one JSON object per item between separator lines) |
| 1Password 4 | 1PIF, CSV | |
| 1Password on iOS and Android | none | Only Credential Exchange (FIDO CXP/CXF) to another app, no file |

Every export is unencrypted ("stored in plaintext", 1Password's own export page). Sources:
[1PUX format](https://support.1password.com/1pux-format/), [exporting](https://support.1password.com/export/), and
for the exact field names that 1Password's page leaves out (category codes, value keys), the types and test data of
Bitwarden's open-source importer (`bitwarden/clients`, `libs/importer/src/importers/onepassword/`). No code was taken
from it.

### `export.data`

```
{ "accounts": [ { "attrs": { "accountName", "name", "email", "uuid", "domain", ... },
                  "vaults": [ { "attrs": { "uuid", "name", "desc", "type": "P" | "E" | "U", ... },
                                "items": [ Item, ... ] } ] } ] }

Item { "uuid", "favIndex", "createdAt", "updatedAt" (seconds), "state": "active" | "archived",
       "categoryUuid": "001" ...,
       "overview": { "title", "subtitle", "url", "urls": [ { "label", "url" } ], "tags": [ ... ], "ps", "pbe", ... },
       "details":  { "loginFields": [ { "value", "id", "name", "fieldType", "designation"?: "username" | "password" } ],
                     "notesPlain", "password"? (category 005),
                     "sections": [ { "title", "name", "fields": [ { "title", "id", "value": { <type>: ... },
                                                                     "guarded", "multiline", ... } ] } ],
                     "passwordHistory": [ { "value", "time" } ], "documentAttributes"? } }
```

Value types: `string`, `concealed`, `totp` (an `otpauth://` URI or a bare seed), `email` (`{ email_address,
provider }`), `phone`, `url`, `date` (seconds), `monthYear` (`YYYYMM` as a number), `address` (`{ street, city, zip,
state, country }`), `creditCardType`, `creditCardNumber`, `menu`, `gender`, `reference`, `sshKey` (`{ privateKey
(PKCS#8 PEM), metadata: { publicKey, fingerprint, keyType } }`).

Categories: 001 Login, 002 Credit card, 003 Secure note, 004 Identity, 005 Password, 006 Document, 100 Software licence,
101 Bank account, 102 Database, 103 Driver's licence, 104 Outdoor licence, 105 Membership, 106 Passport, 107 Rewards
programme, 108 Social security number, 109 Wireless router, 110 Server, 111 Email account, 112 API credential, 113
Medical record, 114 SSH key.

`pbe` is a float; rootcard's lenient JSON parser (`parse_response_json`) drops floats and `null`, so nothing has to be
done about them. The nesting is about 16 levels, under its 32.

## What the prototype does

In the core importer (`crates/rootpass/src/import/onepassword.rs`, `zip.rs`), so both clients get it unchanged:

- **1PUX:** a file that starts with `PK\x03\x04` is read as a ZIP archive and only `export.data` is taken out, stored or
  deflated. ZIP64, encryption, multi-disk archives and an entry that does not inflate to its stated size are refused
  (`bad_import`). The user can also pick `export.data` on its own: JSON with a top-level `accounts` is 1PUX.
- **CSV:** a header with `title, url, username, password, otpauth` is 1Password 8's CSV.
- **Mapping** ([EXP-5] as it is, plus):

| 1Password | rootpass |
|---|---|
| 001 Login, 005 Password | `login`: designated username and password fields, every `overview.urls` entry (else `overview.url`), the first TOTP |
| 002 Credit card | `card`: `cardholder`, `ccnum`, `cvv`, `expiry` (`monthYear` → `MM/YY`), `pin` |
| 003 Secure note | `note` |
| 004 Identity | `identity`: first name, initial and last name joined, `birthdate`, the first `address`, `email`, `defphone` |
| 114 SSH key | `ssh_key`: private key (PKCS#8 PEM, which `ssh_key` takes as a PEM block), public key, fingerprint |
| 100–113 (bank account, passport, server, ...) | `note`, every field a custom field, secret where 1Password conceals it |
| 006 Document | left out and counted: rootpass has no attachments (#33) |
| Every other field (other login form fields, other section fields) | a custom field named by its title, secret when `concealed`, a card number, a TOTP, or `guarded` |
| Vault name | `Folder` custom field, as Proton Pass's vault |
| Tags | `Tags` custom field, comma-separated |
| `state: "archived"` | kept, with a custom field `1Password: Archived` (rootpass has no archive) |
| `createdAt`, `updatedAt` | `created`, `modified` |
| `favIndex` | dropped ([FLD-8]) |
| `passwordHistory` | dropped |

The clients only learned the format names (`1password-1pux`, `1password-csv` → "1Password") and the extension's file
picker accepts `.1pux`.

**Checks:** `cargo fmt`, `clippy -D warnings`, `cargo test --workspace` (111), extension `npm test` (90), Android
`testDebugUnitTest lintDebug assembleDebug`. New tests: a 1PUX `export.data` with one item of each mapped kind, the
same inside stored and deflated ZIPs, 1Password CSV, rejections (no `export.data`, encrypted entry, truncations, wrong
size, ZIP64, not 1PUX), and a mutation run over the JSON and the ZIP. The fuzz target `parsers` already calls
`import::parse`, so it covers the ZIP reader. A 1PUX written by Python's `zipfile` imports through the WASM build.

## Decisions made here (open to the owner)

These were taken in this branch so the importer could be finished; each is open to the owner's objection, and the
alternative is given so it can be swapped in.

1. **A new dependency in the core: `miniz_oxide`** (inflate; MIT OR Zlib OR Apache-2.0, `forbid(unsafe_code)`, pulls in
   `adler2`). Rule 8 wants a reason: 1PUX is a ZIP archive, and 1Password 8 offers nothing else with every item type.
   The ZIP reader is in the core because that is the one place that is pure and fuzzed. Alternatives: the clients
   unzip (`DecompressionStream('deflate-raw')` in the extension, `java.util.zip` on Android) and pass `export.data`
   to the core, which means two ZIP readers of untrusted input outside the fuzzed core; or the user unzips and picks
   `export.data`, which already works but is poor for the people the importer is for.
2. **Categories without a type** (bank account, passport, server and the like) are kept as notes with every field a
   custom field. Alternative: left out and counted, as [EXP-5] does with Proton Pass's other types, which loses
   passports and bank details without a trace beyond a count.
3. **Archived items** are kept, with a custom field that says so. Alternative: left out like trash.
4. **Password history** is dropped. Alternative: the old passwords kept as secret custom fields, as Bitwarden does.
5. **Bare TOTP seeds** (not `otpauth://`) stay a secret custom field, as [EXP-5] already says for every format.
   Alternative: wrapped into an `otpauth://totp/<title>?secret=<seed>` URI.
6. **Size:** the 64 MiB import limit ([LIM-1]) applies to the whole archive, as to any import file. `files/` holds
   every document and attachment, so a large account's 1PUX can be refused (`too_large`) though `export.data` is
   small; the user can then pick `export.data` on its own. Alternative: the limit on `export.data`, with a larger one
   for the archive (the clients check 64 MiB too).

## Checked against a real export

A 1PUX and a CSV exported from a real 1Password 8 account (2026-12-21) were read on a contributor's machine and deleted
after; only their structure and counts were looked at, never a value.

- **The archive:** entries deflated, no data descriptors, no encryption; `export.attributes` (`version` 3, with
  `timestamp`, not `createdAt` as 1Password's page says), `export.data`, and four files under `files/`.
- **`export.data`:** one account, two vaults, 219 items, all `active`: 203 logins, 13 secure notes, one identity, one
  credit card, one wireless router. Login fields use `fieldType` (`T`, `P`, `E`, `C`), not `type`. `overview.urls`
  entries carry a `mode` (`default`) besides `label` and `url`; `overview` also has `icons` and `watchtowerExclusions`
  (null or an object of booleans); `pbe` is a float. `date` and `monthYear` can be `null`.
- **Value types the documentation does not list:** `ssoLogin` (`{ provider, item?: { itemUuid, vaultUuid } }`, "sign
  in with" another account, 5 items) and `file` (`{ fileName, documentId, decryptedSize }`, an attachment, 3 fields).
  The prototype dropped both silently; it now keeps the provider as a `Sign in with` custom field and the file name as
  `Attachment not imported`.
- **Result:** the 1PUX gives all 219 items, none skipped (203 logins, 14 notes, one identity, one card), with 199
  addresses, 2 TOTP URIs, 193 usernames and 194 passwords; 19 items had a password history, which is dropped. The CSV
  gives the 203 logins with the same usernames, passwords and TOTPs, tags, and nothing else.
- **Noise:** fields that 1Password saved from sign-up forms become custom fields named after the form's field
  (`loginfmt`, `account[org_name]` and the like). They are the user's data, so they are kept.

## Not done

- **Another real export** with documents, archived items, passkeys and more categories, since this one had none of
  them.
- **1Password 7:** 1PIF and its CSV variants (Windows `UUID, TITLE, …`, Mac `title(title)`), which Bitwarden reads.
  1Password 7 has been unsupported for a while; probably not worth it.
- **Credential Exchange** (FIDO CXF) on the phones: 1Password's only mobile export. Android has a Credential Exchange
  API in development; a separate investigation.
- No changes to docs/ITEMS.md were needed; THREAT_MODEL.md is unaffected beyond the parser being untrusted input
  that is fuzzed, as every importer is.
