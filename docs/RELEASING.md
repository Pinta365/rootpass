# rootpass: releasing

Agents prepare a release; the owner publishes it. Nothing is published before the external review (PLAN.md phase 7)
except, if the owner decides, a placeholder to reserve the crate name.

1. **Prepare (agent):** bump `version` in the root `Cargo.toml`, update `Cargo.lock`, record changes, run every command
   in AGENTS.md, and commit.
2. **Tag (owner):** push the tag `vX.Y.Z` from the remote crossbox. The tag must equal the workspace version.
3. **Publish (CI):** `.github/workflows/release.yml` verifies (fmt, clippy, tests, tag = version, `cargo publish
   --dry-run`) and then publishes in the `release` environment with crates.io trusted publishing.

Published crates: `rootpass`, and `rootpass-server` when it exists (add it to `CRATES` in the workflow). `rootpass-wasm`
and `rootpass-ffi` are not published (`publish = false`).

## Owner setup

- crates.io: a trusted publisher for each published crate with repository `rootcard/rootpass`, workflow `release.yml`,
  environment `release`.
- GitHub: an environment `release` with required reviewers or a tag rule, so a pushed tag alone cannot publish.
