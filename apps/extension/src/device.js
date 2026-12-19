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
    const meta = { account, id: b64(id), credentialId: b64(credentialId), pin: b64(core.seedPin(r)), label, strict: !!strict };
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
 * `{ device, meta }`; the caller frees `device`.
 */
export async function unlockDevice(readR, { forceR = false } = {}) {
  const core = await loadCore();
  const meta = await db.get('meta', 'device');
  if (!meta) throw new Error('not_set_up');
  const id = unb64(meta.id);
  const d = await deviceHalf(unb64(meta.credentialId), core.prfInput(meta.account, id));
  let r;
  try {
    if (meta.cache && !meta.strict && !forceR) {
      const key = await cacheCipherKey(core, d, meta.account, id);
      r = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(meta.cache.iv) }, key, unb64(meta.cache.ct)));
    } else {
      r = await readR(meta);
    }
    core.seedCheckPin(r, unb64(meta.pin)); // [RC-4]
    return { device: core.Device.derive(r, d, meta.account, id), meta };
  } finally {
    d.fill(0);
    r?.fill(0);
  }
}

export { random };
