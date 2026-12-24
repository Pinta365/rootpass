#!/bin/sh
# Builds rootpassd for Linux as static binaries (musl), for x86_64 and aarch64 on any x86_64 Linux machine, and writes to
# target/server what a release needs: rootpassd-linux-<arch>.tar.gz to download, and the context of deploy/Dockerfile.
# Needs: rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
set -eu
cd "$(dirname "$0")/.."
out=target/server
rm -rf "$out"
mkdir -p "$out/data"
: > "$out/data/.keep" # an artifact of CI holds no empty folder
cp deploy/licenses.txt "$out/"
# Everything is Rust, so the linker that comes with Rust does for both.
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
export CARGO_PROFILE_RELEASE_STRIP=symbols
cargo build --release --locked -p rootpass-server --bin rootpassd \
  --target x86_64-unknown-linux-musl --target aarch64-unknown-linux-musl
for pair in x86_64:amd64 aarch64:arm64; do
  arch="${pair%:*}"
  name="rootpassd-linux-$arch"
  mkdir -p "$out/${pair#*:}" "$out/$name"
  cp "target/$arch-unknown-linux-musl/release/rootpassd" "$out/${pair#*:}/"
  cp "target/$arch-unknown-linux-musl/release/rootpassd" deploy/rootpassd.service deploy/licenses.txt "$out/$name/"
  tar -C "$out" --owner=0 --group=0 --numeric-owner -czf "$out/$name.tar.gz" "$name"
  rm -r "${out:?}/$name"
done
ls -l "$out"
