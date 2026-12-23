#!/usr/bin/env sh
# Build the core for the extension: crates/rootpass-wasm → src/wasm/ (ES module for the web, no bundler).
# Needs rustup and wasm-bindgen-cli of the exact version in crates/rootpass-wasm/Cargo.toml.
#
# The build is reproducible: addons.mozilla.org rebuilds it from source and compares. So the compiler is pinned here (raise
# it when the core needs a newer one), and the paths of this machine are left out of the result.
set -eu
RUST=1.97.0
root="$(cd "$(dirname "$0")/../../.." && pwd)"
rustup toolchain install "$RUST" --profile minimal --target wasm32-unknown-unknown --no-self-update >/dev/null
# Separated by 0x1f, so that a path may hold a space.
CARGO_ENCODED_RUSTFLAGS="$(printf '%s\037%s' "--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo" "--remap-path-prefix=$root=/rootpass")" \
  rustup run "$RUST" cargo build --locked --manifest-path "$root/Cargo.toml" -p rootpass-wasm \
  --target wasm32-unknown-unknown --release --target-dir "$root/target/wasm"
wasm-bindgen --target web --out-dir "$root/apps/extension/src/wasm" --no-typescript \
  "$root/target/wasm/wasm32-unknown-unknown/release/rootpass_wasm.wasm"
