# Store listings

The texts, answers and images for the Chrome Web Store, Firefox Add-ons and Google Play, kept here so that they say the same as
each other and as the [privacy policy](https://rootpass.56k.guru/privacy/). The owner enters them in each store's
console; nothing here is sent anywhere by itself. A change to what a client sends, stores or asks permission for changes
this file in the same commit. Checked against version 0.8.0 on 2026-12-24, and the stores' rules on 2026-12-23.

Both descriptions say that rootpass is not externally reviewed and recommend a separate backup, as the clients do
(DECISIONS.md, [#131](https://github.com/rootcard/rootpass/issues/131)).

**No lists of other products' names** in a description, summary or title. The Web Store rejected 0.6.3 on 2026-12-22 for
[keyword spam](https://developer.chrome.com/docs/webstore/troubleshooting/#keyword-stuffing) because the import line
named seven products. Say "other password managers" instead; the site and the client's import screen name them. The same
goes for Google Play.

## Shared

| Field | Value |
|---|---|
| Name | Rootpass. The Web Store takes it from the extension's manifest, which says `rootpass` up to 0.6.3 |
| Website | https://rootpass.56k.guru |
| Support | https://github.com/rootcard/rootpass/issues |
| Privacy policy | https://rootpass.56k.guru/privacy/ |
| How to delete data | https://rootpass.56k.guru/privacy/#delete-your-data |
| Contact | hexagon@56k.guru |

## Chrome Web Store

- **Category:** Privacy & Security. **Language:** English. **Mature content:** no.
- **Summary** (at most 132 characters): taken from `description` in `apps/extension/manifest.json`, so it changes with
  the next uploaded version.

### Description

```text
Rootpass is an end-to-end encrypted password manager. Your vault is encrypted on your device and works offline.

It opens only with two halves together: something you know (a master password, or a rootcard identity) and a device you hold (a passkey in this browser). Neither half opens anything on its own.

What it does
• Keeps logins, notes, cards, identities, SSH keys and PKI keys
• Fills logins, one-time codes, cards and identities on the page you are on, when you choose to
• Saves a login you have typed, after you confirm it
• Generates passwords and shows one-time codes (TOTP)
• Finds weak, reused and old passwords on your device, and checks for breached ones when you ask
• Imports from other password managers and from browsers
• Exports an encrypted backup file, or an unencrypted one if you want to move away

Sync is your choice
Rootpass starts with your vault only on this device. If you want it on several devices, you choose a sync server, or run your own. The server stores encrypted data it cannot read, or keeps no copy at all while your devices sync directly with each other.

Before you start
• You need a passkey that supports the PRF extension, for example Windows Hello, a passkey manager or a security key. Rootpass can check this for you.
• You get an emergency kit to write down. If you lose your devices, the kit and your master password open a backup file or the server's copy. Keep the two apart. Nobody can reset a forgotten master password.

No ads, no analytics, no tracking. Open source: https://github.com/rootcard/rootpass
Also for Firefox and Android.

Not externally reviewed: nobody outside the project has reviewed the design or the code. There is no guarantee that everything works, so keep a separate backup of your passwords.
```

### Privacy practices

**Single purpose**

```text
Rootpass is a password manager: it stores the user's logins and other secrets encrypted, and fills them into the page the user is on when the user asks.
```

**Permissions**

| Permission | Justification |
|---|---|
| `activeTab` | Gives access to the current tab only after the user opens Rootpass there. Rootpass reads the tab's address to find matching logins and to fill only on the site a login belongs to. It has no host permissions and no content scripts. |
| `scripting` | Runs a packaged function in the current tab when the user picks an item to fill, or chooses to save the login typed on the page. |
| `storage` | Holds a login the user chose to save, in session storage (memory), for at most five minutes until the user confirms it in Rootpass. |
| `clipboardWrite` | Copies a password, username or code when the user presses copy, and clears the clipboard 30 seconds later. |
| `offscreen` | Keeps the vault unlocked for filling after its page is closed, until it locks, and clears the clipboard. A service worker cannot write to the clipboard and may stop at any time. |
| `idle` | Locks the vault when the computer's screen locks. |

**Remote code:** No. All JavaScript and WebAssembly is in the package.

**Data usage.** The categories are named as in the dashboard; go by the meaning if a label differs.

| Category | Answer | Why |
|---|---|---|
| Authentication information | Yes | Passwords, one-time code keys and SSH keys the user saves. With sync on they are sent to the server the user chose, encrypted so that it cannot read them. |
| Financial and payment information | Yes | Cards the user saves; sent only as above. |
| Personally identifiable information | Yes | Identities the user saves, sent only as above; the account id, and the handle of a rootcard identity, at the sync server or the rootcard home. |
| Health, personal communications, location, web history, user activity, website content | No | Not collected. The address of the page is used on the device to find a login, and is not recorded. As with any connection, a server sees the IP address. |

Certify all three statements: no data is sold or given to third parties outside the approved uses, none is used for
anything but the single purpose, and none is used to decide creditworthiness or for lending.

### Test instructions for the reviewer

```text
No account or test login is needed.
1. Use a browser with a passkey provider that supports PRF (Windows Hello, or a security key). Setup says so if the passkey lacks it.
2. Open Rootpass from the toolbar and choose Set up. Leave the first choices as they are: a new Rootpass, a master password, sync off.
3. Type any master password of at least 12 characters twice, choose Create Rootpass and confirm with the passkey.
4. Confirm that you saved the emergency kit and choose Open Rootpass. The vault opens.
5. Choose New, add a login with the address of any sign-in page, and save.
6. Open that page, open Rootpass from the toolbar and pick the login: the fields are filled.
Sync is optional and needs a server of the user's own; it is not needed to review the extension.
```

### Images

| File | Use |
|---|---|
| `images/chrome-1-vault.png` … `chrome-5-setup.png` | Screenshots, 1280 × 800, in this order |
| `images/chrome-promo-440x280.png` | Small promo tile (the owner's artwork) |
| `images/chrome-marquee-1400x560.png` | Marquee tile, optional (the owner's artwork) |
| `apps/extension/icons/icon-128.png` | Store icon |

## Firefox Add-ons (addons.mozilla.org)

Upload at the [Developer Hub](https://addons.mozilla.org/developers/) as a **listed** add-on for **Firefox** (desktop)
only, not Firefox for Android. The ID `rootpass@56k.guru` is claimed by the first upload and can never change.

| Field | Value |
|---|---|
| File | `rootpass-firefox-X.Y.Z.zip` from the GitHub release |
| Do you need to submit source code? | Yes: `rootpass-source-X.Y.Z.zip` from the same release, with **every** version (WebAssembly is compiled) |
| Name | Rootpass |
| Summary (at most 250) | Taken from the manifest's `description` |
| Category | Privacy & Security |
| Experimental | No |
| Requires payment | No |
| Support website | https://github.com/rootcard/rootpass/issues |
| Support email | hexagon@56k.guru |
| Homepage | https://rootpass.56k.guru |
| License | MIT License (the code is `MIT OR Apache-2.0`) |
| Privacy policy | Yes: the text of https://rootpass.56k.guru/privacy/ |
| Images | `images/chrome-1-vault.png` … `chrome-5-setup.png` (they show the pages only, which are the same), icon `apps/extension/icons/icon-128.png` |

**Data collection** is in the manifest: required none, optional authentication, financial and personally identifying
information. Firefox shows it and asks the user when sync, a rootcard sign-in or the breach check is first used.

### Description

The Chrome Web Store's description above, with "Also for Chrome, Edge and Android." as the line about other platforms and
this as the first point under *Before you start*:

```text
• You need a passkey that supports the PRF extension: Windows Hello (Windows 11), iCloud Keychain (macOS 15 or later) or a security key such as a YubiKey. On Linux, Firefox supports security keys only. Rootpass can check this for you.
```

### Notes to the reviewer

```text
BUILD: from the root of the source, run: sh apps/extension/scripts/build-firefox.sh
The result in target/extension-firefox is identical to the package. Requirements are in apps/extension/FIREFOX.md (rustup, build-essential, Node, npm, openssl). Only src/wasm (Rust, compiled), src/vendor (the npm package rootcard, unchanged) and manifest.json are generated; nothing is minified.

HOST PERMISSION: https://passkey.rootpass.56k.guru/* is used only as the WebAuthn relying party ID of the passkey that unlocks the vault, because Firefox does not accept an extension's own origin (bug 1693562). There is deliberately no website and no DNS record at that name, and the extension makes no request to it.

DATA: nothing is sent until the user turns on sync to a server they choose, signs in with a rootcard identity or starts the breach check. Each asks for Firefox's data consent first. Vault data is end-to-end encrypted.

TEST: no account is needed. You need an authenticator with PRF (hmac-secret), such as Windows Hello, iCloud Keychain on macOS 15 or a security key with a PIN; setup says so if yours lacks it. Without one, set security.webauth.webauthn_enable_softtoken to true in about:config of a test profile.
1. Open Rootpass from the toolbar and choose Set up. Leave the first choices as they are.
2. Type any master password of at least 12 characters twice, choose Create Rootpass and confirm with the passkey.
3. Confirm that you saved the emergency kit and choose Open Rootpass. The vault opens.
4. Choose New, add a login with the address of any sign-in page, and save.
5. Open that page, open Rootpass from the toolbar and pick the login: the fields are filled.
```

## Google Play

- **App name** (30): `Rootpass`. **Category:** Tools. **Ads:** no. **Free.**
- **Short description** (80):

```text
End-to-end encrypted password manager. Works offline; sync is your choice.
```

### Full description

```text
Rootpass is an end-to-end encrypted password manager. Your vault is encrypted on your phone and works offline.

It opens only with two halves together: something you know (a master password, or a rootcard identity) and a device you hold (this phone, with your fingerprint, face or screen lock). Neither half opens anything on its own.

What it does
• Keeps logins, notes, cards, identities, SSH keys and PKI keys
• Fills logins, one-time codes, cards and identities in browsers and apps, through Android's autofill
• Offers to save a login you have typed
• Generates passwords and shows one-time codes (TOTP)
• Finds weak, reused and old passwords on your phone, and checks for breached ones when you ask
• Imports from other password managers and from browsers
• Exports an encrypted backup file, or an unencrypted one if you want to move away

Sync is your choice
Rootpass starts with your vault only on this phone. If you want it on several devices, you choose a sync server, or run your own. The server stores encrypted data it cannot read, or keeps no copy at all while your devices sync directly with each other.

Before you start
• Your phone needs a screen lock.
• You get an emergency kit to write down. If you lose your devices, the kit and your master password open a backup file or the server's copy. Keep the two apart. Nobody can reset a forgotten master password.

No ads, no analytics, no tracking. Open source: https://github.com/rootcard/rootpass
Also for Chrome, Edge and Firefox.

Not externally reviewed: nobody outside the project has reviewed the design or the code. There is no guarantee that everything works, so keep a separate backup of your passwords.
```

### Data safety

Google counts data as collected when it leaves the phone, also when the user chose the server. Data that is end-to-end
encrypted [need not be declared](https://support.google.com/googleplay/android-developer/answer/10787469), so the vault is
not; the ids next to it are.

| Question | Answer |
|---|---|
| Does the app collect or share any of the required data types? | Yes |
| Is all collected data encrypted in transit? | Yes (HTTPS only; direct sync is encrypted between the devices) |
| Can users create an account? | Yes, on a sync server they choose: with a master password or a rootcard identity |
| Can users ask for their data to be deleted? | Yes: in the app, under Settings → Sync (turn sync off, Delete everything on the server) |
| Account deletion address | https://rootpass.56k.guru/privacy/#delete-your-data |

| Data type | Collected | Shared | Required or optional | Purpose |
|---|---|---|---|---|
| Personal info → User IDs (account id; the handle of a rootcard identity) | Yes, not only in memory | No: it goes where the user chose to send it | Optional: only with sync or a rootcard identity | App functionality, account management |
| Device or other IDs (Rootpass's own random id for each device; no advertising id) | Yes, not only in memory | No, as above | Optional: only with sync | App functionality, fraud prevention and security |

Every other type: not collected. The breach check sends five characters of a hash only when the user starts it, which
identifies neither the user nor the password. Rootpass sends no list of installed apps.

### App content

| Form | Answer |
|---|---|
| Sign-in details (app access) | Yes, parts of the app are restricted: the vault opens only with a master password the user makes. No user name or password exists beforehand; put the instructions below under "Any other instructions". The answer "no restrictions" gave "sign-in details missing" on 2026-12-22. |
| Content rating | Category: utility. No violence, sexual content, gambling, drugs or bad language; users cannot contact each other; no location is shared; no purchases. |
| Target audience | 18 and over (the owner may choose lower; under 13 brings the Families rules) |
| Advertising ID | Not used |
| News, health, financial features, government app | None of them |

**Instructions for the reviewer**

```text
There is no account and no user name. The app is locked with a master password that you make yourself in step 2, and it stays on the phone. The phone needs a screen lock (PIN, pattern or fingerprint).
1. Leave the first choices as they are: start a new Rootpass, master password, sync off.
2. Type a master password of at least 12 characters twice, for example "play review passphrase", tap Create Rootpass and confirm with the screen lock.
3. Tap "I wrote it down" under the emergency kit, then Open Rootpass, and unlock with the screen lock.
4. Tap New, choose Login and save one with the address of any sign-in page.
5. Under Settings, turn on autofill, then open that page in a browser and tap a login field.
Screenshots are blocked by default. They can be allowed under Settings, Advanced settings.
Sync is optional and needs a server of the user's own; it is not needed to review the app.
```

**If Google asks why the app sees other apps.** The app has no `QUERY_ALL_PACKAGES`. Its `<queries>` name the browsers
it trusts and apps with a launcher icon.

```text
Rootpass is an autofill service. When the user fills a login in an app, Rootpass must know that the app really belongs to the login's website. It reads the app's signing certificate and its asset statements and compares them with the site's Digital Asset Links. For browsers it checks the signature before it trusts the web address they report. The comparison is made on the phone. The only request is for the site's public assetlinks.json file, and no list of apps is stored or sent.
```

### Images

| File | Use | Alt text |
|---|---|---|
| `images/play-icon-512.png` | App icon | |
| `images/play-feature-1024x500.png` | Feature graphic (the owner's artwork) | The Rootpass name and icon beside a safe with two locks and two keys |
| `images/play-1-vault.png` | Phone screenshot | List of saved logins, cards and notes with copy buttons |
| `images/play-2-login.png` | Phone screenshot | A login open for viewing and editing |
| `images/play-3-codes.png` | Phone screenshot | One-time codes for three logins with the time left |
| `images/play-4-health.png` | Phone screenshot | Password health showing weak and reused passwords |
| `images/play-5-settings.png` | Phone screenshot | Settings with sync off: only on this phone |

## Making the images again

The screenshots show the real clients with the invented items in `demo/items.json`. No real site, person or account is in
them. Make them again when the look changes.

- **Extension and Play icon:** `node apps/extension/scripts/store-images.mjs [path to chrome]`, after
  `scripts/build-wasm.sh` and `scripts/vendor-rootcard.sh`. The popup is drawn over an invented sign-in page.
- **Android:** run the workflow [Store screenshots](../../.github/workflows/store-screenshots.yml) and put its artifact
  `play-screenshots` in `images/`. It runs `StoreScreenshotsTest` on an emulator.
- **Promo tiles and feature graphic:** not made by a script. The owner made them with an image generator (2026-12-22);
  a new version replaces the file, in the same size.
