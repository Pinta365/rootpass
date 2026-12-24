# rootpass extension (Chrome, Edge and Firefox)

Manifest V3, plain ES modules with no npm dependencies, the core as WebAssembly. Not externally reviewed
(internal reviews are in `docs/reviews/`).

```bash
npm run build:wasm      # needs rustup and wasm-bindgen-cli 0.2.130
npm run vendor          # copies the rootcard npm package (pinned integrity) into src/vendor/
npm test                # the core through the binding, in Node
node test/browser.mjs   # end to end in headless Chrome; see the variables at the top of the file and CI's extension job
node test/browser.mjs --firefox [path]   # the same tests, and the real toolbar popup, in headless Firefox
sh scripts/package.sh   # the extension as shipped for Load unpacked, in ../../target/extension
sh scripts/package.sh --store   # the Chrome Web Store upload, in ../../target/extension-webstore
sh scripts/package.sh --firefox # the Firefox package for addons.mozilla.org, in ../../target/extension-firefox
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

## Firefox

The pages are the same; what differs is in four places. How it is built from source for Mozilla's reviewers is in
[FIREFOX.md](FIREFOX.md).

- **Manifest:** `scripts/manifest.mjs` makes it from `manifest.json`: the add-on ID `rootpass@56k.guru`, Firefox 153 or
  later, no `offscreen`, the passkey's host and the data consent. `manifest.json` itself is Chrome's.
- **Background:** `src/firefox.js`, an event page that is also the keeper ([CLI-3]). It runs on only while a device is
  unlocked or a copied secret or captured login waits to be cleared.
- **Passkey:** Firefox refuses an extension's own origin as the relying party, so it is `passkey.rootpass.56k.guru`
  ([DEV-7], AR-P36). **That name must never get a DNS record.** On Linux, Firefox offers security keys only.
- **Data consent** ([CLI-16]): `src/platform.js` asks and checks. A new request that leaves the device calls
  `checkConsent`, and the click that leads to it calls `askFirefox` before any `await`.

To try a build, open `about:debugging#/runtime/this-firefox`, *Load Temporary Add-on*, and pick its `manifest.json`.
It is gone when Firefox closes. Firefox for Android is not supported: the Android app fills there.

## The vault window

*Open Rootpass* in the toolbar popup opens the vault in a window of its own, or brings an open one to the front, and
the page starts its unlock at once (`#unlock` in its address, used once). While Rootpass is locked the popup shows
*Unlock* instead. In Chrome and Edge the popup then asks for the passkey itself and hands the keys to the keeper
(`src/popup-unlock.js`). In Firefox, which closes a popup when the passkey dialog opens (bug 2026687), and where the
unlock needs more than the passkey (`src/due.js`), the vault page opens small (`#fill=<tab id>`), unlocks, and lists
what fits that tab (`src/fill.js`, the same list as the popup's); a pick fills the tab and closes the window. A popup
that closed during its passkey request leaves a mark, and the vault page unlocks until the browser is restarted.

The last step of setup opens it with `#setup`: the vault page asks the setup page, once, for the device half it just got
(`src/handoff.js`) and unlocks with it, so that a new user is not asked for the passkey again ([UNL-1], AR-P37).

The
list is on the left: a tile per item, the title over the username or host, and buttons to copy the username,
password or code on hover. A click shows the item on the right, read-only; *Edit* opens the editor there. Keys: `/`
searches, `Esc` closes. In a narrow window the item replaces the list until *Back*. Settings (folders, devices,
backup, sync, import and export) are behind *Settings*; a dot on it means an export is due, and the sync state shows
beside the store name.

Security choices: the tiles are drawn locally and no favicon is ever fetched ([ITM-5]); secret values are not put
into the page until *Show* and are copied from memory ([FLD-4]); addresses are links only for `http` and `https`, open
only on a click, without a referrer.
