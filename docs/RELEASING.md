# rootpass: releasing

Agents prepare a release; the owner publishes it by pushing a tag. GitHub shows the
highest version as the latest release, also below 1.0, and the notes say that rootpass is not externally reviewed. On crates.io, `rootpass`, `rootpass-server` and `rootpassd` 0.0.1 are placeholders that reserve the names (no
code); the first real release of each must be a higher version.

1. **Prepare (agent):** write `docs/releases/vX.Y.Z.md` (its heading, `# rootpass X.Y.Z (not externally reviewed)`, is
   the title on GitHub), bump `version` in the root `Cargo.toml` and the `rootpass` dependency of `rootpass-server`,
   bump `packages/rootpass/package.json`, `version` in `apps/extension/manifest.json` and `versionName` in
   `apps/android/app/build.gradle.kts`, update `Cargo.lock`, refresh the Public Suffix List
   (`scripts/update-psl.py`, [ITM-4]) and review its diff, run `scripts/licenses.py` if a dependency
   was added or removed, record changes, run every command
   in AGENTS.md, and commit. Raise the Firefox versions (with their SHA-256) in `ci.yml` to the newest release and ESR.
   For a **pre-release** such as `v0.7.0-rc.1` everything gets that version except `apps/extension/manifest.json`:
   browsers take only numbers, and a store takes each number once, so it gets the last released version with the
   candidate's number after it (`0.6.3.1`) in `version`, and `0.7.0-rc.1` in `version_name`.
2. **Tag (owner):** push the tag `vX.Y.Z` from the remote crossbox. The tag must equal the workspace version.
3. **GitHub release (CI):** `.github/workflows/github-release.yml` runs on the same tag. It waits for CI of the tagged
   commit, and takes only the run of its push to `main` (a tag is always on `main`; a run for a pull request with the
   same commit is not used), then creates or updates the release: the notes come from `docs/releases/vX.Y.Z.md` (the agent writes them
   in step 1), and the files are the packaged extension (`rootpass-extension-X.Y.Z.zip` for Load unpacked, with the
   Web Store key; `rootpass-extension-webstore-X.Y.Z.zip` to upload to the Chrome Web Store, without a key, [CLI-12]),
   the Firefox add-on (`rootpass-firefox-X.Y.Z.zip`, to upload to addons.mozilla.org, which signs it) and the source its
   reviewers build it from (`rootpass-source-X.Y.Z.zip`),
   the signed APK and AAB, `rootpassd` for Linux (`rootpassd-linux-x86_64.tar.gz` and `rootpassd-linux-aarch64.tar.gz`)
   with its `compose.yaml`, and `SHA256SUMS`. The names of the server's files have no version, so that
   `releases/latest/download/…` in [DEPLOYING.md](DEPLOYING.md) always works. The same run then pushes the image
   `ghcr.io/rootcard/rootpassd:X.Y.Z` with those binaries, and moves `latest` to it when the release is the latest. The
   highest version without a suffix is marked as the latest release; a tag with one, such as `v1.0.0-rc.1`, as a pre-release. For an
   existing tag, run the workflow by hand with the tag as input.
4. **Publish (CI):** `.github/workflows/release.yml` verifies (fmt, clippy, tests, tag = version, `cargo publish
   --dry-run`) and then publishes in the `release` environment with crates.io and npm trusted publishing. A tag with a
   suffix is only verified: a pre-release consists of the files on GitHub, and no package is published.

Published crates: `rootpass` and `rootpass-server` (with the binary `rootpassd`), in that order. The crate
`rootpassd` only reserves the name. `rootpass-wasm`
and `rootpass-ffi` are not published (`publish = false`).

5. **Stores (owner):** upload the Web Store zip, the Firefox zip with the source zip, and the AAB. The texts, privacy answers and images are in
   [store/README.md](store/README.md).

## Setup

- crates.io: `rootpass`, `rootpass-server` and `rootpassd` have a trusted publisher (repository `rootcard/rootpass`,
  workflow `release.yml`, environment `release`).
- npm: the unscoped name `rootpass` (placeholder `0.0.0-stage`, published by the owner) is for the JavaScript core
  package in `packages/rootpass`. The `npm` job in `release.yml` publishes it with trusted publishing and provenance,
  and skips while the directory does not exist. Its trusted publisher on npmjs.com: repository `rootcard/rootpass`,
  workflow `release.yml`, environment `release`.
- GitHub: the `release` environment has no required reviewers for now, by the owner's choice, so a pushed tag
  publishes on its own. Add reviewers or a tag rule before the first real release.
- GitHub Packages: the first run creates the package `rootpassd`, which may start as private; the job *Image of the sync
  server* then fails at its last step. The owner makes it public once, under the package's settings, and runs the job
  again.
