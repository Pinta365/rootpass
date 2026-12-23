#!/usr/bin/env sh
# Everything from source to the Firefox package, in target/extension-firefox: what a reviewer at addons.mozilla.org runs
# (../FIREFOX.md). Needs rustup, a C compiler (for the build tool below), Node, npm and openssl.
set -eu
cd "$(dirname "$0")/.."
root="$(cd ../.. && pwd)"
WASM_BINDGEN=0.2.130 # as in crates/rootpass-wasm/Cargo.toml
export PATH="$root/target/tools/bin:$PATH"
if [ "$(wasm-bindgen --version 2>/dev/null)" != "wasm-bindgen $WASM_BINDGEN" ]; then
  cargo install wasm-bindgen-cli --version "$WASM_BINDGEN" --locked --root "$root/target/tools"
fi
sh scripts/build-wasm.sh
sh scripts/vendor-rootcard.sh
sh scripts/package.sh --firefox
