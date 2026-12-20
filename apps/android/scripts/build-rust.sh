#!/bin/sh
# Build the Rust core for Android (crates/rootpass-ffi) and generate its Kotlin binding with the pinned UniFFI.
# Needs: rustup targets aarch64-linux-android and x86_64-linux-android, cargo-ndk, and ANDROID_NDK_HOME (or an NDK
# under $ANDROID_HOME/ndk). PROFILE=debug builds without optimizations.
set -eu
cd "$(dirname "$0")/.."
root=$(cd ../.. && pwd)
out=app/generated
profile=${PROFILE:-release}
flag=--release
[ "$profile" = debug ] && flag=

if [ -z "${ANDROID_NDK_HOME:-}" ] && [ -n "${ANDROID_HOME:-}" ] && [ -d "$ANDROID_HOME/ndk" ]; then
  ANDROID_NDK_HOME="$ANDROID_HOME/ndk/$(ls "$ANDROID_HOME/ndk" | sort -V | tail -1)"
  export ANDROID_NDK_HOME
fi

rm -rf "$out/jniLibs" "$out/uniffi"
mkdir -p "$out/jniLibs" "$out/uniffi"
(cd "$root" && cargo ndk -t arm64-v8a -t x86_64 --platform 30 -o "apps/android/$out/jniLibs" build --locked -p rootpass-ffi $flag)
(cd "$root" && cargo run -q --locked -p uniffi-bindgen -- generate --no-format \
  --library "target/aarch64-linux-android/$profile/librootpass_ffi.so" \
  --language kotlin --out-dir "apps/android/$out/uniffi")
echo "Rust core and binding in $out"
