// From setup to the first unlock without asking for the passkey again ([UNL-1]). Setup keeps the device half `D` it just
// got; when the user chooses Open Rootpass there, the vault page asks for it once and unlocks with it. Everything else is
// an ordinary unlock: `R` comes from the cache that `D` opens, so setup keeps no `R`, and nothing is handed on in strict
// mode. The half is erased when it is taken, after IDLE_MS without use and at a lock ([CLI-3]); the vault then asks for
// the passkey as always.
import { IDLE_MS, ownPage } from './answer.js';
import { b64, unb64 } from './device.js';

/** How long setup waits for the vault page it opened to ask. */
const TAKE_MS = 15_000;

/**
 * The setup page's side. `hold(d)` keeps a device half (its owner from then on), `drop()` erases it, `touch()` counts as
 * use, and `offer(open)` lets the vault page that `open()` opens take it, resolving once it is taken or gone.
 */
export function halfHolder() {
  const vaultPage = chrome.runtime.getURL('src/vault.html');
  let half;
  let idle;
  let taken; // set while the vault page may ask: the user chose to open it

  function drop() {
    clearTimeout(idle);
    half?.fill(0);
    half = undefined;
    taken?.();
    taken = undefined;
  }
  function touch() {
    if (!half) return;
    clearTimeout(idle);
    idle = setTimeout(drop, IDLE_MS);
  }
  chrome.runtime.onMessage.addListener((msg, sender, reply) => {
    if (!ownPage(sender)) return false;
    if (msg?.to === 'all' && msg.kind === 'lock') drop();
    if (msg?.to !== 'setup' || msg.kind !== 'half' || !half || !taken || sender.url?.split(/[?#]/)[0] !== vaultPage) return false;
    reply(b64(half));
    drop();
    return false;
  });
  return {
    hold(d) {
      drop();
      half = d;
      touch();
    },
    drop,
    touch,
    async offer(open) {
      const done = half && new Promise((resolve) => { taken = resolve; });
      try {
        await open();
        if (done) await Promise.race([done, new Promise((r) => setTimeout(r, TAKE_MS))]);
      } finally {
        drop();
      }
    },
  };
}

/** The vault page's side: the half, or undefined when no setup page offers one. The caller erases it. */
export async function takeHalf() {
  const got = await chrome.runtime.sendMessage({ to: 'setup', kind: 'half' }).catch(() => undefined);
  return typeof got === 'string' ? unb64(got) : undefined;
}
