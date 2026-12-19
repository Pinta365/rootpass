# rootpass extension (Chrome and Edge)

Manifest V3, plain ES modules with no npm dependencies, the core as WebAssembly. A test build: not for real passwords
before the external review (docs/PLAN.md phase 7).

```bash
npm run build:wasm      # needs the wasm32-unknown-unknown target and wasm-bindgen-cli 0.2.130
npm run vendor          # copies the rootcard npm package (pinned integrity) into src/vendor/
npm test                # the core through the binding, in Node
node test/browser.mjs   # end to end in headless Chrome; see the variables at the top of the file and CI's extension job
sh scripts/package.sh   # the extension as shipped, in ../../target/extension
```

To try it, download the CI artifact `rootpass-extension` (built by `scripts/package.sh`) or package it yourself, then
load the folder as an unpacked extension (`chrome://extensions`, Developer mode, Load unpacked). The packaged manifest
allows only `https:` connections; this source folder also allows `http://127.0.0.1` and `http://localhost` for local
dev hosts in tests.
