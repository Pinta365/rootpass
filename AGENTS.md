# rootpass: guide for agents

rootpass is an end-to-end encrypted password manager unlocked with a rootcard identity: a Rust core, a sync server, a
Chrome, Edge and Firefox extension and an Android app, in one monorepo. Security is the product. Read before changing anything:

1. [docs/DECISIONS.md](docs/DECISIONS.md): what is decided; the roadmap is the GitHub issues, triaged and
   prioritized as [docs/TRIAGE.md](docs/TRIAGE.md) says (take work from the top of its queue)
2. [spec/SPEC.md](spec/SPEC.md): the normative format. Code follows the spec, never the other way round
3. [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): goals, attackers, threats and accepted risks
4. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): components and the dependency budget
   ([docs/RELEASING.md](docs/RELEASING.md) for releases, [docs/DEPLOYING.md](docs/DEPLOYING.md) for rootpassd,
   [docs/REVIEW.md](docs/REVIEW.md) for the external review, [docs/ANDROID.md](docs/ANDROID.md) for the app)
5. [docs/FEATURES.md](docs/FEATURES.md): which client has which feature; read it before changing a client
6. The rootcard [spec](https://github.com/rootcard/rootcard/blob/main/spec/SPEC.md) and
   [threat model](https://github.com/rootcard/rootcard/blob/main/docs/THREAT_MODEL.md), which rootpass builds on

## Commands

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
(cd apps/extension && sh scripts/build-wasm.sh && sh scripts/vendor-rootcard.sh && npm test && node test/browser.mjs && node test/browser.mjs --firefox)   # needs wasm-bindgen-cli 0.2.130, Chrome, Firefox
cargo build -p rootpass-ffi --release && (cd apps/android && sh scripts/build-rust.sh && ./gradlew testDebugUnitTest lintDebug assembleDebug)   # needs the Android SDK and NDK, cargo-ndk (docs/ANDROID.md)
```

Run them before every commit. CI runs them too.

## Rules

1. **The spec is the source of truth.** Every format, label and rule is in `spec/SPEC.md` with a stable id (`[HED-3]`).
   Labels start with `rootpass/` and end with a version; a new label goes into SPEC §2 and `LABELS` in
   `crates/rootpass` in the same commit (a test checks it). Never use a `rootcard/` label.
2. **No new cryptography.** Only rootcard's primitives (rootcard [CRY-1]) through the crates rootcard uses, or through
   the `rootcard` crate itself. WebCrypto in the extension, never a JS reimplementation.
3. **The core is pure.** `crates/rootpass` does no I/O, reads no clock and draws no randomness; they are passed in.
4. **Secrets are erased** (`zeroize`), `#![forbid(unsafe_code)]`, no `unwrap()`/`expect()` outside tests.
5. **Clients load no remote code.** The rootcard password and the kit code are typed only into the client's own pages.
6. **Every rule has a test** (accept and reject), every parser a fuzz target, every security fix a regression vector.
7. **Documentation is part of the change.** Keep `README.md` (short: what rootpass is, its review status, how to
   install it) and the documents it links current in the same commit as the change that affects them.
   A spec rule that changes updates THREAT_MODEL.md if a threat or mitigation changes; work that finishes an issue
   closes it (`Closes #n`) with the rule ids; new open work becomes a labelled issue, never a roadmap file; a review
   finding not fixed now becomes a `security` issue and goes into THREAT_MODEL.md.
   The user site [rootpass.56k.guru](https://rootpass.56k.guru) ([hexagon/rootpass-site](https://github.com/hexagon/rootpass-site))
   explains rootpass for users and links here; it holds no copy of the spec, threat model, decisions, feature matrix
   or deployment guide, and this repository wins where they differ. The site follows this repository by its own sync
   (its AGENTS.md); a change here does not edit the site in the same commit.
8. **Dependencies:** new crates need a reason in the PR and must pass `cargo deny`. CI actions are pinned to full
   commit SHAs with the tag in a comment.
9. **Language:** code, comments, docs and commits in English. `rustfmt` with `max_width = 120`.
10. **Clients stay level.** [docs/FEATURES.md](docs/FEATURES.md) lists every user-facing feature per client. A change
    that adds, removes or changes a feature in one client updates its row for every client in the same commit: either
    the other client gets it too, or the row links an open, labelled issue for it (`area:extension`/`area:android`),
    or it says `n/a` with the reason when the feature makes no sense there. Never leave a client silently behind.
11. **Releases** are prepared by agents and published by the owner from CI with trusted publishing. Releases are
    coordinated through the owner's remote crossbox; do not publish anything yourself.
