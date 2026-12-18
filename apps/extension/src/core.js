// Loads the core (crates/rootpass-wasm) from the extension's own files ([CLI-2]: no remote code).
import init, * as core from './wasm/rootpass_wasm.js';

let ready;

/** The initialized core module. */
export function loadCore() {
  ready ??= init({ module_or_path: new URL('./wasm/rootpass_wasm_bg.wasm', import.meta.url) }).then(() => core);
  return ready;
}

/** The randomness callback the core takes: the platform's CSPRNG. */
export const random = (buf) => crypto.getRandomValues(buf);
