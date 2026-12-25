<p align="center"><img src="docs/assets/icon.svg" width="96" height="96" alt="rootpass icon"></p>

# rootpass

End-to-end encrypted password manager unlocked with a master password or your
[rootcard](https://github.com/rootcard/rootcard) identity, together with a device you hold. Chrome, Edge and Firefox extension, Android app, Rust core and an optional sync server that only sees ciphertext.

> [!IMPORTANT]
> **Android testers wanted.** Rootpass is in closed testing on Google Play, and we need testers for at least 14 days.
> Email the Google account you use in Google Play, and your country, to
> [hexagon@56k.guru](mailto:hexagon@56k.guru?subject=Rootpass%20tester) to be included.
> Please keep a separate backup of your passwords.

> **Not externally reviewed.** rootpass works end to end, but nobody outside the project has reviewed the design or the
> code. Internal reviews, for example by Claude Fable, are made continuously ([docs/reviews](docs/reviews/)). rootpass comes
> with no guarantee that it works, so keep a separate backup of your passwords.

## How it works

<p align="center"><img src="docs/assets/how-it-works.png" alt="Something you know (a master password or your rootcard identity) gives half 1, a device you hold (a passkey in the browser, Android Keystore with biometrics) gives half 2; only both together open the rootpass vault. The emergency kit can replace half 2. Sync: local only with an encrypted export file, direct sync over WebRTC, or sync via rootpassd, which sees only ciphertext."></p>

- **Two halves.** A store opens only with something you know together with a device you hold. The first half comes
  from your rootcard identity (behind your rootcard password) or, instead, from a master password stretched with
  Argon2id on the device. The second half comes from the device: a passkey with WebAuthn PRF in the extension, Android
  Keystore behind biometrics in the app. Neither half opens anything on its own.
- **Local first.** Every store is encrypted on each device and works offline.
- **Sync of your choice.** Keep a store local only and move it between devices as an encrypted export file, let
  `rootpassd` only introduce your devices so they sync directly with each other over WebRTC, or let `rootpassd` keep an
  encrypted copy. The server only ever sees ciphertext.
- **Emergency kit.** A printed code, together with rootcard, brings everything back if every device is lost. With a
  master password instead of rootcard, the kit and the master password together open everything: keep them apart.
- **Features.** Logins, notes, cards, identities, SSH keys and PKI keys with certificates, autofill, one-time codes (TOTP), a password generator, password health (weak, reused and old, and a breach check when you start it), import from
  Bitwarden, Proton Pass, 1Password, Apple Passwords, KeePassXC, Chrome and Firefox, encrypted export, and unencrypted export to Bitwarden JSON or CSV.

## Install a build from CI

Builds come from CI: open the newest successful run on `main` under
[Actions → CI](https://github.com/rootcard/rootpass/actions/workflows/ci.yml) and download the artifact you need.

**Extension (Chrome or Edge).** Download `rootpass-extension` and unzip it. Open `chrome://extensions` (or
`edge://extensions`), turn on Developer mode, choose *Load unpacked* and pick the folder. Then open rootpass from the
toolbar and set it up with a master password or your rootcard identity. The build has the extension ID of the Chrome Web Store listing
(`acopaaadbgidpgfkfaneiiplmgnmlbnb`), so later builds and the store version update it in place. A build from before
0.3.0 had another ID: remove it and join again as a device (after an export or with the kit at hand).

**Extension (Firefox 153 or later).** Release Firefox installs only extensions signed by Mozilla, so a build from CI is
for trying out: download `rootpass-extension-firefox` and unzip it, open `about:debugging#/runtime/this-firefox`, choose
*Load Temporary Add-on* and pick `manifest.json`. Firefox removes it, and may remove its data, when it closes.

**Android (11 or later).** Download `rootpass-android-release` and install `app-release.apk` on the phone. Allow
installs from your browser or file manager when Android asks. Builds signed with the same key update in place.
Then turn on autofill under Settings in the app. See [docs/ANDROID.md](docs/ANDROID.md).

**Sync server.** Sync is optional. No server is preset: run `rootpassd` yourself, with Docker or as a single binary
([docs/DEPLOYING.md](docs/DEPLOYING.md)), or choose one somebody else runs.

## Documents

| Document | What it holds |
|---|---|
| [spec/SPEC.md](spec/SPEC.md) | The normative format and rules |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | Goals, attackers, threats and accepted risks |
| [docs/DECISIONS.md](docs/DECISIONS.md) | What is decided |
| [docs/FEATURES.md](docs/FEATURES.md) | What each client (extension, Android) offers |
| [Issues](https://github.com/rootcard/rootpass/issues) | The roadmap: what is left, by priority and milestone ([docs/TRIAGE.md](docs/TRIAGE.md)) |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components and dependencies |
| [docs/REVIEW.md](docs/REVIEW.md) | Guide for the external review |
| [rootpass.56k.guru](https://rootpass.56k.guru) | The user site: install and how-to guides, explaining and linking these documents ([source](https://github.com/hexagon/rootpass-site)) |

Code: `crates/rootpass` (core), `crates/rootpass-server` (`rootpassd`), `crates/rootpass-wasm` and
`crates/rootpass-ffi` (bindings), `apps/extension`, `apps/android`. Building and testing: [AGENTS.md](AGENTS.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this repository, as
defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
