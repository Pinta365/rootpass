# rootpass: releasing

Agents prepare a release; the owner publishes it by pushing a tag. Nothing usable is published before the external
review (PLAN.md phase 7). On crates.io, `rootpass`, `rootpass-server` and `rootpassd` 0.0.1 are placeholders that reserve the names (no
code); the first real release of each must be a higher version.

1. **Prepare (agent):** bump `version` in the root `Cargo.toml`, update `Cargo.lock`, record changes, run every command
   in AGENTS.md, and commit.
2. **Tag (owner):** push the tag `vX.Y.Z` from the remote crossbox. The tag must equal the workspace version.
3. **Publish (CI):** `.github/workflows/release.yml` verifies (fmt, clippy, tests, tag = version, `cargo publish
   --dry-run`) and then publishes in the `release` environment with crates.io trusted publishing.

Published crates: `rootpass`, and `rootpass-server` when it exists (add it to `CRATES` in the workflow). `rootpassd`
only reserves the binary name. `rootpass-wasm`
and `rootpass-ffi` are not published (`publish = false`).

## Setup

- crates.io: `rootpass`, `rootpass-server` and `rootpassd` have a trusted publisher (repository `rootcard/rootpass`,
  workflow `release.yml`, environment `release`).
- npm: the unscoped name `rootpass` is meant for the extension's core package; the placeholder is not published yet.
- GitHub: the `release` environment has no required reviewers for now, by the owner's choice, so a pushed tag
  publishes on its own. Add reviewers or a tag rule before the first real release.
