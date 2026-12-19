# rootpass: releasing

Agents prepare a release; the owner publishes it by pushing a tag. Before the external review (PLAN.md phase 7) only
pre-releases marked as unreviewed are published; `v0.0.2` is the first, and also validates trusted publishing. On crates.io, `rootpass`, `rootpass-server` and `rootpassd` 0.0.1 are placeholders that reserve the names (no
code); the first real release of each must be a higher version.

1. **Prepare (agent):** bump `version` in the root `Cargo.toml` and the `rootpass` dependency of `rootpass-server`,
   bump `packages/rootpass/package.json`, update `Cargo.lock`, record changes, run every command
   in AGENTS.md, and commit.
2. **Tag (owner):** push the tag `vX.Y.Z` from the remote crossbox. The tag must equal the workspace version.
3. **GitHub release (agent, then owner):** the agent writes `docs/releases/vX.Y.Z.md` and creates a *draft*
   pre-release for the tag with those notes and the CI artifacts of the tagged commit (extension zip, signed APK and
   AAB). The owner publishes the draft after the tag is pushed.
4. **Publish (CI):** `.github/workflows/release.yml` verifies (fmt, clippy, tests, tag = version, `cargo publish
   --dry-run`) and then publishes in the `release` environment with crates.io and npm trusted publishing.

Published crates: `rootpass` and `rootpass-server` (with the binary `rootpassd`), in that order. The crate
`rootpassd` only reserves the name. `rootpass-wasm`
and `rootpass-ffi` are not published (`publish = false`).

## Setup

- crates.io: `rootpass`, `rootpass-server` and `rootpassd` have a trusted publisher (repository `rootcard/rootpass`,
  workflow `release.yml`, environment `release`).
- npm: the unscoped name `rootpass` (placeholder `0.0.0-stage`, published by the owner) is for the JavaScript core
  package in `packages/rootpass`. The `npm` job in `release.yml` publishes it with trusted publishing and provenance,
  and skips while the directory does not exist. Its trusted publisher on npmjs.com: repository `rootcard/rootpass`,
  workflow `release.yml`, environment `release`.
- GitHub: the `release` environment has no required reviewers for now, by the owner's choice, so a pushed tag
  publishes on its own. Add reviewers or a tag rule before the first real release.
