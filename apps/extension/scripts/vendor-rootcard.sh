#!/usr/bin/env sh
# Copy the rootcard npm package (zero dependencies) into src/vendor/rootcard, so the extension ships it as its own files
# ([CLI-2]). The tarball must match the pinned integrity; bump both together.
set -eu
VERSION=0.3.6
INTEGRITY=sha512-XnX5yM/GqNIJkSs6II8U7Ci1961AJGDm/HedI7xjmoprvnaWFXGBA+j4S2uDnA6JxW/lpvC3gNfIF+axdr3X3w==
here="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
(cd "$tmp" && npm pack --silent "rootcard@$VERSION" >/dev/null)
actual="sha512-$(openssl dgst -sha512 -binary "$tmp/rootcard-$VERSION.tgz" | openssl base64 -A)"
if [ "$actual" != "$INTEGRITY" ]; then
  echo "rootcard $VERSION: integrity mismatch ($actual)" >&2
  exit 1
fi
mkdir -p "$tmp/x"
tar -xzf "$tmp/rootcard-$VERSION.tgz" -C "$tmp/x"
rm -rf "$here/src/vendor/rootcard"
mkdir -p "$here/src/vendor/rootcard"
cp -R "$tmp/x/package/src" "$tmp/x/package/LICENSE-MIT" "$tmp/x/package/LICENSE-APACHE" "$here/src/vendor/rootcard/"
echo "rootcard $VERSION vendored"
