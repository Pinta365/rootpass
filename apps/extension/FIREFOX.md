# Building the Firefox add-on from source

For the reviewers at addons.mozilla.org, and for anyone who wants to check that the published add-on is this source.

One command, from the root of the source, builds everything:

```bash
sh apps/extension/scripts/build-firefox.sh
```

The result is the folder `target/extension-firefox`. Its files are identical to those in the uploaded package:

```bash
mkdir uploaded && unzip -q rootpass-firefox-X.Y.Z.zip -d uploaded
diff -r uploaded target/extension-firefox && echo identical
```

**What it needs.** Linux or macOS on x86-64 or ARM64 (checked on Ubuntu 24.04), about 3 GB of disk and a network
connection, and:

- [rustup](https://rustup.rs) (`curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`). The script installs the
  exact Rust version it uses, which is in `scripts/build-wasm.sh`.
- A C linker for the build tools: `sudo apt install build-essential`.
- Node 22 or later with npm, and `openssl`.

**What is generated.** Everything else in the package is copied from `apps/extension/src` and `apps/extension/icons` as
it is, not minified, bundled or transpiled.

| In the package | Made from | By |
|---|---|---|
| `src/wasm/` | `crates/rootpass` and `crates/rootpass-wasm` (Rust), dependencies from crates.io as in `Cargo.lock` | `scripts/build-wasm.sh`: `cargo build`, then `wasm-bindgen` 0.2.130 |
| `src/vendor/rootcard/` | The npm package `rootcard`, unchanged ([source](https://github.com/rootcard/rootcard)) | `scripts/vendor-rootcard.sh`, which checks its SHA-512 |
| `manifest.json` | `apps/extension/manifest.json` | `scripts/manifest.mjs` |
