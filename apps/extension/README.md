# rootpass extension (Chrome and Edge)

Manifest V3, plain ES modules with no npm dependencies, the core as WebAssembly. A test build, not externally reviewed
(internal reviews are in `docs/reviews/`): not for real passwords.

```bash
npm run build:wasm      # needs the wasm32-unknown-unknown target and wasm-bindgen-cli 0.2.130
npm run vendor          # copies the rootcard npm package (pinned integrity) into src/vendor/
npm test                # the core through the binding, in Node
node test/browser.mjs   # end to end in headless Chrome; see the variables at the top of the file and CI's extension job
sh scripts/package.sh   # the extension as shipped for Load unpacked, in ../../target/extension
sh scripts/package.sh --store   # the Chrome Web Store upload, in ../../target/extension-webstore
```

To try it, download the CI artifact `rootpass-extension` (built by `scripts/package.sh`) or package it yourself, then
load the folder as an unpacked extension (`chrome://extensions`, Developer mode, Load unpacked). The packaged manifest
allows only `https:` connections; this source folder also allows `http://127.0.0.1` and `http://localhost` for local
dev hosts in tests.

**One extension ID ([CLI-12]).** The passkey and local storage belong to `chrome-extension://<id>`, so the ID must not
change between releases. The Chrome Web Store listing fixes it: `acopaaadbgidpgfkfaneiiplmgnmlbnb`.
[webstore.json](webstore.json) holds that ID and the listing's public key (Developer Dashboard, Package, View public
key, without the PEM lines). The Load unpacked package gets the key as the manifest `key`, so Chrome gives it the same
ID; the store upload (`--store`, CI artifact `rootpass-extension-webstore`) has no `key`, which the store refuses.
`scripts/manifest.mjs` and the tests check that the key gives the ID. The source folder has no key, so loading it
unpacked for development gives an ID of its own.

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
