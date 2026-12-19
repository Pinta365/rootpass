#!/bin/sh
# Package the extension into an output directory (default ../../target/extension) for loading unpacked or zipping.
# The packaged manifest drops the CSP allowance for local rootcard and rootpassd dev hosts (http://127.0.0.1:*,
# http://localhost:*), which only the unpacked source directory keeps for tests (docs/DECISIONS.md, known gaps).
set -eu
cd "$(dirname "$0")/.."
out="${1:-../../target/extension}"
test -f src/wasm/rootpass_wasm_bg.wasm || { echo "run scripts/build-wasm.sh first" >&2; exit 1; }
test -f src/vendor/rootcard/src/index.js || { echo "run scripts/vendor-rootcard.sh first" >&2; exit 1; }
rm -rf "$out"
mkdir -p "$out"
cp -r src icons "$out/"
node -e '
const fs = require("fs");
const [from, to] = process.argv.slice(1);
const m = JSON.parse(fs.readFileSync(from, "utf8"));
const csp = m.content_security_policy.extension_pages;
const dev = / http:\/\/127\.0\.0\.1:\* http:\/\/localhost:\*/;
if (!dev.test(csp)) throw new Error("the dev CSP allowance was not found: update scripts/package.sh");
m.content_security_policy.extension_pages = csp.replace(dev, "");
if (/http:/.test(m.content_security_policy.extension_pages)) throw new Error("the packaged CSP still allows http");
fs.writeFileSync(to, JSON.stringify(m, null, 2) + "\n");
' manifest.json "$out/manifest.json"
echo "packaged into $out"
