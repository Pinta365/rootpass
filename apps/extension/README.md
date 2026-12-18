# rootpass extension (Chrome and Edge)

Manifest V3, plain ES modules with no npm dependencies, the core as WebAssembly. Not usable yet: it loads the core,
and `src/prf-check.html` checks WebAuthn PRF support from an extension page ([DEV-2], PLAN.md phase 1).

```bash
npm run build:wasm   # needs the wasm32-unknown-unknown target and wasm-bindgen-cli 0.2.130
npm run vendor       # copies the rootcard npm package (pinned integrity) into src/vendor/
npm test             # the core through the binding, in Node
```

To try it: build, then load this folder as an unpacked extension (`chrome://extensions`, Developer mode, Load
unpacked), open the popup and run the PRF check.
