#!/bin/sh
# Package the extension into an output directory for loading unpacked or zipping.
#
#   sh scripts/package.sh [out]                 # Chrome, Edge: Load unpacked (default ../../target/extension), with the Web Store key
#   sh scripts/package.sh --store [out]         # Chrome Web Store upload (default ../../target/extension-webstore), no key
#   sh scripts/package.sh --firefox [out]       # Firefox, for addons.mozilla.org (default ../../target/extension-firefox)
#   sh scripts/package.sh --firefox-dev [out]   # the same with the local dev hosts, for test/browser.mjs --firefox
#
# The packaged manifest drops the CSP allowance for local rootcard and rootpassd dev hosts (http://127.0.0.1:*,
# http://localhost:*), which only the unpacked source directory keeps for tests (docs/DECISIONS.md, known gaps).
# The unpacked package gets the Web Store listing's public key (webstore.json) as `key`, so that it has the same
# extension ID as the store build: passkeys and local storage are bound to chrome-extension://<id>. The Web Store
# upload must not carry a `key`; the store keeps the ID itself. The Firefox manifest is made from the same source by
# scripts/manifest.mjs, and each package leaves out the other browser's background script.
set -eu
cd "$(dirname "$0")/.."
kind=unpacked
dir=extension
case "${1:-}" in
  --store) kind=store dir=extension-webstore; shift ;;
  --firefox) kind=firefox dir=extension-firefox; shift ;;
  --firefox-dev) kind=firefox-dev dir=extension-firefox-dev; shift ;;
esac
out="${1:-../../target/$dir}"
test -f src/wasm/rootpass_wasm_bg.wasm || { echo "run scripts/build-wasm.sh first" >&2; exit 1; }
test -f src/vendor/rootcard/src/index.js || { echo "run scripts/vendor-rootcard.sh first" >&2; exit 1; }
rm -rf "$out"
mkdir -p "$out"
cp -r src icons "$out/"
case "$kind" in
  firefox*) rm "$out/src/background.js" ;;
  *) rm "$out/src/firefox.js" ;;
esac
node scripts/manifest.mjs "$kind" manifest.json webstore.json "$out/manifest.json"
echo "packaged into $out"
