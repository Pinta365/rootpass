#!/usr/bin/env sh
# Build the core for the extension: crates/rootpass-wasm → src/wasm/ (ES module for the web, no bundler).
# Needs the wasm32-unknown-unknown target and wasm-bindgen-cli of the exact version in crates/rootpass-wasm/Cargo.toml.
set -eu
root="$(cd "$(dirname "$0")/../../.." && pwd)"
cargo build --locked --manifest-path "$root/Cargo.toml" -p rootpass-wasm --target wasm32-unknown-unknown --release
wasm-bindgen --target web --out-dir "$root/apps/extension/src/wasm" --no-typescript \
  "$root/target/wasm32-unknown-unknown/release/rootpass_wasm.wasm"
