#!/bin/sh
# Package the extension into an output directory for loading unpacked or zipping.
#
#   sh scripts/package.sh [out]           # Load unpacked (default ../../target/extension), with the Web Store key
#   sh scripts/package.sh --store [out]   # Chrome Web Store upload (default ../../target/extension-webstore), no key
#
# The packaged manifest drops the CSP allowance for local rootcard and rootpassd dev hosts (http://127.0.0.1:*,
# http://localhost:*), which only the unpacked source directory keeps for tests (docs/DECISIONS.md, known gaps).
# The unpacked package gets the Web Store listing's public key (webstore.json) as `key`, so that it has the same
# extension ID as the store build: passkeys and local storage are bound to chrome-extension://<id>. The Web Store
# upload must not carry a `key`; the store keeps the ID itself.
set -eu
cd "$(dirname "$0")/.."
store=0
if [ "${1:-}" = --store ]; then store=1; shift; fi
if [ "$store" = 1 ]; then out="${1:-../../target/extension-webstore}"; else out="${1:-../../target/extension}"; fi
test -f src/wasm/rootpass_wasm_bg.wasm || { echo "run scripts/build-wasm.sh first" >&2; exit 1; }
test -f src/vendor/rootcard/src/index.js || { echo "run scripts/vendor-rootcard.sh first" >&2; exit 1; }
rm -rf "$out"
mkdir -p "$out"
cp -r src icons "$out/"
node scripts/manifest.mjs "$store" manifest.json webstore.json "$out/manifest.json"
echo "packaged into $out"
