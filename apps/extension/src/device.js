// Device setup and everyday unlock ([DEV-2], [DEV-5], [UNL-1]). Secrets live in local variables only and are erased
// after use; the cached R is encrypted under a non-extractable WebCrypto key from D.
import { loadCore, random } from './core.js';
import { createDeviceCredential, deviceHalf } from './prf.js';
import * as db from './db.js';

const b64 = (u8) => btoa(String.fromCharCode(...u8)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64 = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
export { b64, unb64 };

async function cacheCipherKey(core, d, account, id) {
  const raw = core.cacheKey(d, account, id);
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
  raw.fill(0);
  return key;
}

/**
 * Set up this device for `account` with the rootcard half `r`: a passkey with PRF, the device keys, and the cached R
 * (unless strict). Returns `{ device, meta }`; the caller frees `device`.
 */
export async function setUpDevice({ account, r, label, strict }) {
  const core = await loadCore();
  const credentialId = await createDeviceCredential(`rootpass ${label}`);
  for (let attempt = 0; attempt < 8; attempt++) {
    const id = crypto.getRandomValues(new Uint8Array(16));
    const d = await deviceHalf(credentialId, core.prfInput(account, id));
    let device;
    try {
      device = core.Device.derive(r, d, account, id);
    } catch (e) {
      d.fill(0);
      if (e.message === 'bad_key') continue; // [DEV-5]: an unusable auth seed, draw a new id
      throw e;
    }
    const meta = { account, id: b64(id), credentialId: b64(credentialId), label, strict: !!strict };
    // [RC-4]: the pin of a rootcard identity's R. A password identity stores none: it would test guesses ([PW-4]).
    if (core.accountSource(account) === 'rootcard') meta.pin = b64(core.seedPin(r));
    if (!strict) {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await cacheCipherKey(core, d, account, id), r));
      meta.cache = { iv: b64(iv), ct: b64(ct) };
    }
    d.fill(0);
    await db.put('meta', 'device', meta);
    return { device, meta };
  }
  throw new Error('bad_key');
}

/**
 * Everyday unlock ([UNL-1] steps 1, 2 and 5): D with user verification, R from the cache (or from `readR` in strict
 * mode, or when `forceR` because the rootcard password is due, [RC-6], [UNL-3]), then the device keys. Returns
 * `{ device, meta, restore }`; the caller frees `device`. `restore` is set when `readR` found no seed in the rootcard
 * vault and R came from this device's cache: the seed value to write back once the user confirms ([RC-5]). `keep`, if
 * given, receives `R` and `D` once they check out, to hand to the keeper.
 */
export async function unlockDevice(readR, { forceR = false, keep } = {}) {
  const core = await loadCore();
  const meta = await db.get('meta', 'device');
  if (!meta) throw new Error('not_set_up');
  const id = unb64(meta.id);
  const d = await deviceHalf(unb64(meta.credentialId), core.prfInput(meta.account, id));
  let r;
  try {
    const cached = async () => {
      const key = await cacheCipherKey(core, d, meta.account, id);
      return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(meta.cache.iv) }, key, unb64(meta.cache.ct)));
    };
    let restore;
    const password = core.accountSource(meta.account) === 'password';
    if (meta.cache && !meta.strict && !forceR) {
      r = await cached();
    } else if (password) {
      // [PW-2]: R from the typed master password. With a cache it must equal the cached R ([PW-4]); in strict mode
      // a wrong password shows when the store does not open.
      r = await readR(meta);
      if (meta.cache && !meta.strict) {
        const c = await cached();
        try {
          core.seedCheckPin(r, core.seedPin(c));
        } catch {
          throw new Error('wrong_password');
        } finally {
          c.fill(0);
        }
      }
    } else {
      try {
        r = await readR(meta);
      } catch (e) {
        // [RC-5]: a `fresh` rootcard instance holds no seed. A device with R cached can write it back, but only once
        // the user confirms; without a cache there is nothing to restore from (AR-P5).
        if (e?.message !== 'seed_missing') throw e;
        if (!meta.cache || meta.strict) throw new Error('seed_missing_here');
        r = await cached();
        restore = true;
      }
    }
    if (!password) core.seedCheckPin(r, unb64(meta.pin)); // [RC-4]
    keep?.(r, d); // copies for the keeper ([CLI-3]), taken before the halves are erased
    return {
      device: core.Device.derive(r, d, meta.account, id),
      meta,
      restore: restore ? JSON.parse(core.seedToValue(r)) : undefined,
    };
  } finally {
    d.fill(0);
    r?.fill(0);
  }
}

export { random };
