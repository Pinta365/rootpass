# rootpass extension (Chrome and Edge)

Manifest V3, plain ES modules with no npm dependencies, the core as WebAssembly. A test build: not for real passwords
before the external review (issue #4).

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

## The vault window

*Open rootpass* in the toolbar popup opens the vault in a window of its own, or brings an open one to the front. The
list is on the left: a tile per item, the title over the username or host, and buttons to copy the username,
password or code on hover. A click shows the item on the right, read-only; *Edit* opens the editor there. Keys: `/`
searches, `Esc` closes. In a narrow window the item replaces the list until *Back*. Settings (folders, devices,
backup, sync, import and export) are behind *Settings*; a dot on it means an export is due, and the sync state shows
beside the store name.

Security choices: the tiles are drawn locally and no favicon is ever fetched ([ITM-5]); secret values are not put
into the page until *Show* and are copied from memory ([FLD-4]); addresses are links only for `http` and `https`, open
only on a click, without a referrer.
