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

const credentialOf = (meta) => ({ id: unb64(meta.credentialId), transports: meta.transports });

/**
 * Set up this device for `account` with the rootcard half `r`: a passkey with PRF, the device keys, and the cached R
 * (unless strict). `onConfirm` is called before the passkey is asked for once more, which happens when it gave no PRF
 * output at creation. `keepHalf`, if given, receives `D`, which it then owns, for the unlock that follows setup
 * (handoff.js); never in strict mode. Returns `{ device, meta }`; the caller frees `device`.
 */
export async function setUpDevice({ account, r, label, strict, onConfirm, keepHalf }) {
  const core = await loadCore();
  let id = crypto.getRandomValues(new Uint8Array(16));
  const credential = await createDeviceCredential(`Rootpass ${label}`, core.prfInput(account, id));
  let { d } = credential;
  for (let attempt = 0; attempt < 8; attempt++) {
    if (!d) {
      onConfirm?.();
      const half = await deviceHalf(credential, core.prfInput(account, id));
      d = half.d;
      credential.transports ??= half.transports;
    }
    let device;
    try {
      device = core.Device.derive(r, d, account, id);
    } catch (e) {
      d.fill(0);
      if (e.message !== 'bad_key') throw e;
      id = crypto.getRandomValues(new Uint8Array(16)); // [DEV-5]: an unusable auth seed, draw a new id
      d = undefined;
      continue;
    }
    const meta = { account, id: b64(id), credentialId: b64(credential.id), label, strict: !!strict };
    if (credential.transports) meta.transports = credential.transports;
    // [RC-4]: the pin of a rootcard identity's R. A password identity stores none: it would test guesses ([PW-4]).
    if (core.accountSource(account) === 'rootcard') meta.pin = b64(core.seedPin(r));
    if (!strict) {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await cacheCipherKey(core, d, account, id), r));
      meta.cache = { iv: b64(iv), ct: b64(ct) };
    }
    if (keepHalf && !strict) keepHalf(d);
    else d.fill(0);
    await db.put('meta', 'device', meta);
    return { device, meta };
  }
  throw new Error('bad_key');
}

/**
 * Everyday unlock ([UNL-1] steps 1, 2 and 5): D with user verification, R from the cache (or from `readR` in strict
 * mode, or when `forceR` because the rootcard password is due, [RC-6], [UNL-3]), then the device keys. Returns
 * `{ device, meta, restore, cacheKey, change, others, r }`; the caller frees `device` and `others`. `restore` is set
 * when `readR` found no seed in the rootcard vault and R came from this device's cache: the seed value to write back
 * once the user confirms ([RC-5]). `keep`, if given, receives `R` and `D` once they check out, to hand to the keeper.
 * `half` is the `D` that setup just got and handed on (handoff.js), used instead of asking for the passkey; it is erased
 * here, and strict mode does not use it.
 *
 * A password identity also gets, while a master password change is under way or recent ([PW-9]): `cacheKey` (the
 * non-extractable key under which the cache and the change record are kept), `change` (the decrypted record) and
 * `others` (the device keys from the record's other `R`, so that a head written before or after the change opens),
 * `r`, a copy of the `R` its own keys come from, and `typed`, a typed master password's `R` that is not one this
 * device knows (perhaps the new one of a change made elsewhere, [PW-11]); the caller checks and erases both.
 */
export async function unlockDevice(readR, { forceR = false, keep, half } = {}) {
  const core = await loadCore();
  const meta = await db.get('meta', 'device');
  if (!meta) throw new Error('not_set_up');
  const id = unb64(meta.id);
  if (meta.strict) half = undefined;
  const { d, transports } = half ? { d: half } : await deviceHalf(credentialOf(meta), core.prfInput(meta.account, id));
  let r;
  try {
    if (!meta.transports && transports) {
      // A device set up before the transports were kept: remember them for the next unlock.
      meta.transports = transports;
      const stored = await db.get('meta', 'device');
      if (stored?.credentialId === meta.credentialId) await db.put('meta', 'device', { ...stored, transports });
    }
    const key = await cacheCipherKey(core, d, meta.account, id);
    const cached = async () => new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(meta.cache.iv) }, key, unb64(meta.cache.ct)));
    let restore;
    const password = core.accountSource(meta.account) === 'password';
    const change = password ? await readChange(key) : undefined;
    if (meta.cache && !meta.strict && !forceR) {
      r = await cached();
    } else if (password) {
      // [PW-2]: R from the typed master password. With a cache it must equal the cached R ([PW-4]), or an R of the
      // change record ([PW-9]); a new password of a change made elsewhere is checked against the store's `seed` once
      // it is open ([PW-11]). In strict mode a wrong password shows when the store does not open.
      r = await readR(meta);
      if (meta.cache && !meta.strict) {
        const c = await cached();
        // During a change both halves are current; once it is complete only the cached (new) one is ([PW-12]).
        const known = [c, ...(change && !change.done ? [change.new] : [])];
        const pin = core.seedPin(r);
        const match = known.some((k) => { try { core.seedCheckPin(k, pin); return true; } catch { return false; } });
        c.fill(0);
        if (!match) {
          // Perhaps the new password of a change made on another device: the caller checks it against `seed`.
          meta.typedNew = true;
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
    // A typed new password ([PW-11]) is checked against the store before anything uses it; the cached R opens.
    let own = r;
    if (meta.typedNew) own = await cached();
    keep?.(own, d); // copies for the keeper ([CLI-3]), taken before the halves are erased
    // Each half's keys use the device id the change record gives it (a new one only after an unusable auth seed,
    // [DEV-5]), with the device half for that id: one more passkey assertion in that case.
    const keysOf = async (x) => {
      let xid = meta.id;
      if (change && same(core, x, change.old)) xid = change.oldId ?? meta.id;
      else if (change && same(core, x, change.new)) xid = change.newId ?? meta.id;
      const xd = xid === meta.id ? d : (await deviceHalf(credentialOf(meta), core.prfInput(meta.account, unb64(xid)))).d;
      try {
        return core.Device.derive(x, xd, meta.account, unb64(xid));
      } finally {
        if (xd !== d) xd.fill(0);
      }
    };
    const device = await keysOf(own);
    const others = [];
    for (const x of change ? [change.old, change.new] : []) if (!same(core, x, own)) others.push(await keysOf(x));
    const out = {
      device,
      meta,
      restore: restore ? JSON.parse(core.seedToValue(r)) : undefined,
      cacheKey: password ? key : undefined,
      change,
      others,
      r: password ? own.slice() : undefined,
      typed: meta.typedNew ? r.slice() : undefined,
    };
    if (own !== r) own.fill(0);
    return out;
  } finally {
    d.fill(0);
    r?.fill(0);
    delete meta.typedNew;
  }
}

/** Whether two halves are the same `R`, compared by their pins in constant time ([CLI-7]). */
export function same(core, a, b) {
  try {
    core.seedCheckPin(a, core.seedPin(b));
    return true;
  } catch {
    return false;
  }
}

// The change record ([PW-9]): `{ v: 1, old, new, oldId, newId, kit?, done?, auth? }`, encrypted like the cached R
// under the key from D. `old` and `new` are the two halves (b64 in storage); `oldId` and `newId` the device ids their
// keys use (different only when the new auth seed forced a new id, [DEV-5]); `kit` holds the new kit's public keys on the device that made the
// change; `done` is when the change was complete here ([PW-12]); `auth` whether the server has the new auth key.

/** Read the change record, or `undefined`. Its halves are Uint8Arrays the caller erases. */
export async function readChange(key) {
  const stored = await db.get('meta', 'change');
  if (!stored) return undefined;
  const plain = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(stored.iv) }, key, unb64(stored.ct)));
  const rec = JSON.parse(new TextDecoder().decode(plain));
  plain.fill(0);
  return { ...rec, old: unb64(rec.old), new: unb64(rec.new) };
}

/** The change record encrypted for storage ([PW-9]), to put into `meta.change` in the same transaction as what it covers. */
export async function sealChange(key, rec) {
  const { v, oldId, newId, kit, done, auth } = rec;
  const plain = new TextEncoder().encode(JSON.stringify({ v, old: b64(rec.old), new: b64(rec.new), oldId, newId, kit, done, auth }));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain));
  plain.fill(0);
  return { iv: b64(iv), ct: b64(ct) };
}

/** `R` encrypted as the device's cache under `key` ([UNL-1] step 2). */
export async function sealCache(key, r) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, r));
  return { iv: b64(iv), ct: b64(ct) };
}

/**
 * The device keys from a new half `r` ([DEV-5], [PW-10], [PW-11]): with this device's id, or, when that gives an
 * unusable auth seed, with a new id and the device half for it (the passkey is asked again). Returns
 * `{ device, id, cacheKey }`, `cacheKey` being the key for that id's cache and change record; the caller frees
 * `device`. `keep`, if given, receives `r` and the device half, for the keeper.
 */
export async function keysFor(core, meta, r, keep) {
  const attempt = async (id) => {
    const { d } = await deviceHalf(credentialOf(meta), core.prfInput(meta.account, id));
    try {
      const device = core.Device.derive(r, d, meta.account, id);
      keep?.(r, d);
      return { device, id: b64(id), cacheKey: await cacheCipherKey(core, d, meta.account, id) };
    } catch (e) {
      if (e.message !== 'bad_key') throw e;
      return undefined;
    } finally {
      d.fill(0);
    }
  };
  const same = await attempt(unb64(meta.id));
  if (same) return same;
  for (let n = 0; n < 8; n++) {
    const other = await attempt(crypto.getRandomValues(new Uint8Array(16)));
    if (other) return other;
  }
  throw new Error('bad_key');
}

export { random };
