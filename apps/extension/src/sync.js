// Sync with a rootpassd server (SPEC §11, [CLI-8]). The server sees ciphertext only; every head it returns is verified
// against the newest head this device holds before it is used ([HED-2], [HED-3]).
//
// Per store the device keeps, in IndexedDB meta: `base:<store>`, the last head both sides agreed on, and
// `dirty:<store>`, the ids of items changed since. A sync is one of: first upload, nothing to do, fast-forward to the
// server's head, upload of local heads the server lacks, or a rebase of the local changes onto the server's head when
// both sides changed ([CLI-8]).
import { readCapped } from './rootcard-client.js';
import { canonicalString } from './vendor/rootcard/src/index.js';
import { b64, unb64 } from './device.js';
import { random } from './core.js';
import { checkConsent } from './platform.js';
import * as db from './db.js';
import { conflictCopy } from './items.js';

export class SyncError extends Error {
  constructor(code, status) {
    super(code);
    this.code = code;
    this.status = status;
  }
}

/** Whether `url` may be a sync server: https, or http on this machine only (development, [SRV-11]). */
export function serverUrlAllowed(url) {
  try {
    const u = new URL(url);
    return u.protocol === 'https:' || (u.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname));
  } catch {
    return false;
  }
}

/**
 * The largest response read ([LIM-1]), how long a call waits without an answer or more of it, and how long an upload of
 * up to 8 MiB may take, in ms.
 */
export const LIMITS = { response: 64 * 1024 * 1024, quiet: 30_000, upload: 120_000 };

/** How long an upload of `size` bytes may take: past 8 MiB in proportion, as the server allows ([SRV-26]). */
export const uploadTime = (size, limits = LIMITS) => limits.upload * Math.max(1, size / (8 * 1024 * 1024));

/** A client for one server origin ([SRV-11]). */
export function server(url, limits = LIMITS) {
  if (!serverUrlAllowed(url)) throw new SyncError('bad_url');
  const origin = new URL(url).origin;
  if (origin !== url.replace(/\/+$/, '')) throw new SyncError('bad_url');
  let token;
  const call = async (method, path, body) => {
    await checkConsent('sync').catch((e) => { throw new SyncError(e.code); });
    const headers = {};
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (token) headers.Authorization = `Bearer ${token}`;
    // A server that stops answering ends the call, so that it holds up neither the sync nor an edit that waits for it.
    const ctl = new AbortController();
    let timer;
    const wait = (ms) => {
      clearTimeout(timer);
      timer = setTimeout(() => ctl.abort(), ms);
    };
    const sent = body === undefined ? undefined : canonicalString(body);
    let res;
    let text;
    try {
      wait(sent === undefined ? limits.quiet : uploadTime(sent.length, limits));
      res = await fetch(`${origin}/v0${path}`, {
        // A redirect would send the session token and the request to another address: refused, not followed.
        method, headers, credentials: 'omit', cache: 'no-store', redirect: 'error', signal: ctl.signal,
        body: sent,
      });
      wait(limits.quiet);
      text = await readCapped(res, limits.response, () => wait(limits.quiet)); // [LIM-1]
    } catch (e) {
      if (ctl.signal.aborted) throw new SyncError('timeout');
      if (e.message === 'too_large') throw new SyncError('too_large');
      throw e;
    } finally {
      clearTimeout(timer);
    }
    const value = text ? JSON.parse(text) : {};
    if (!res.ok) {
      const e = new SyncError(value.code ?? 'fetch_failed', res.status);
      e.body = value;
      throw e;
    }
    return value;
  };
  return {
    origin,
    call,
    /** First sign-in of this device with a rootcard account proof ([SRV-3], [SRV-4]). `rootcard` is a signIn session. */
    async register(rootcard, device) {
      const { challenge } = await call('POST', '/challenge', { account: rootcard.account });
      const proof = await rootcard.prove(unb64(challenge), origin);
      const log = await rootcard.log();
      ({ token } = await call('POST', '/register', {
        log, proof, device: b64(device.id), auth: `ed25519:${b64(device.authPublic)}`,
      }));
    },
    /** Delete everything the server holds for the identity, with a fresh rootcard proof ([SRV-9]). Needs a session. */
    async forget(rootcard) {
      const { challenge } = await call('POST', '/challenge', { account: rootcard.account });
      const proof = await rootcard.prove(unb64(challenge), origin);
      await call('POST', '/forget', { log: await rootcard.log(), proof });
      token = undefined;
    },
    /** The same for a password identity, signed by this session's device ([SRV-9]). */
    async forgetPassword(account, device) {
      const { challenge } = await call('POST', '/challenge', { account });
      await call('POST', '/forget', { nonce: challenge, sig: b64(device.signForget(account, unb64(challenge), origin)) });
      token = undefined;
    },
    /**
     * Register a key for a password identity ([SRV-21], [SRV-22]). `by` is `device` (this device, the identity's
     * first), `approver` (the device `id` with the key `auth` that this device enrolled) or `kit-key` (the kit `auth`
     * key); the last two need a session. Nothing here depends on the master password alone ([PW-4]).
     */
    async registerPassword(by, account, device, id = device.id, auth = device.authPublic) {
      const { challenge } = await call('POST', '/challenge', { account });
      const sig = b64(device.signRegister(by, account, id, auth, unb64(challenge), origin));
      const key = `ed25519:${b64(auth)}`;
      if (by === 'device') {
        ({ token } = await call('POST', '/register', { account, device: b64(id), auth: key, by, nonce: challenge, sig }));
      } else if (by === 'approver') {
        await call('POST', '/devices', { device: b64(id), auth: key, nonce: challenge, sig });
      } else {
        await call('PUT', '/kit', { auth: key, nonce: challenge, sig });
      }
    },
    /** Register this device with the kit `auth` key, after a kit unlock ([SRV-21], [KIT-5]). */
    async registerWithKit(core, account, device, kit, r) {
      const { challenge } = await call('POST', '/challenge', { account });
      const sig = core.kitSignRegister(kit, r, account, device.id, device.authPublic, unb64(challenge), origin);
      ({ token } = await call('POST', '/register', {
        account, device: b64(device.id), auth: `ed25519:${b64(device.authPublic)}`, by: 'kit', nonce: challenge, sig: b64(sig),
      }));
    },
    /** Later sign-ins with the device's auth key ([SRV-5]). */
    async login(account, device) {
      const { challenge } = await call('POST', '/challenge', { account });
      const sig = device.signLogin(account, unb64(challenge), origin);
      ({ token } = await call('POST', '/login', { account, device: b64(device.id), nonce: challenge, sig: b64(sig) }));
    },
    async logout() {
      if (token) await call('POST', '/logout', {}).catch(() => {});
      token = undefined;
    },
    /** Whether a session is open (it may have ended at the server). */
    get signedIn() {
      return token !== undefined;
    },
    /** Forget a session the server ended. */
    drop() {
      token = undefined;
    },
  };
}

/**
 * Revoke devices and rotate the store key ([ROT-1]) on an open store. Returns the new records (id → JSON); the caller
 * commits.
 */
export function rotateStore(store, revoke, records) {
  const ids = new Uint8Array(revoke.length * 16);
  revoke.forEach((d, i) => ids.set(unb64(d), i * 16));
  const listedIds = Object.keys(listed(store));
  const all = canonicalString(listedIds.map((id) => JSON.parse(records.get(id))));
  const out = new Map();
  for (const r of JSON.parse(store.rotate(ids, all, random))) out.set(r.id, canonicalString(r));
  return out;
}

/**
 * [CLI-13]: a new rootpass starts at a server only where the identity has none yet; a second one beside it would share
 * nothing with it. Otherwise this device's registration is taken back ([SRV-23]) and the user is told what to choose.
 */
export async function claimServer(api, { account, device }) {
  const { stores } = await api.call('GET', '/stores');
  let taken = stores.length > 0;
  if (!taken && (await api.call('GET', '/settings')).mode === 'direct') {
    // [SRV-16]: the server keeps no copy, so other devices are the only sign of a rootpass in use.
    taken = (await api.call('GET', '/devices')).devices.length > 1;
  }
  if (!taken) return;
  try {
    const id = b64(device.id);
    const { challenge } = await api.call('POST', '/challenge', { account });
    await api.call('POST', `/devices/${id}/remove`, {
      nonce: challenge, sig: b64(device.signRemove(account, device.id, unb64(challenge), api.origin)),
    });
  } catch {
    // The registration of a key that no longer exists opens nothing.
  }
  throw new Error('This server already has a Rootpass for this identity. Choose to add this browser to it, or set up without sync.');
}

/**
 * Tell the server to forget revoked devices once the rotation is uploaded ([SRV-4]); clears the pending list. Each
 * removal is signed by this device over a fresh challenge ([SRV-23]): `signer` is `{ account, device, origin }`.
 */
export async function finishRevocations(api, storeId, { account, device, origin }, { keepMarks = false, listed = [] } = {}) {
  const key = `revoke:${storeId}`;
  const marks = (await db.get('meta', key)) ?? [];
  for (const d of marks) {
    const { challenge } = await api.call('POST', '/challenge', { account });
    const sig = b64(device.signRemove(account, unb64(d), unb64(challenge), origin));
    await api.call('POST', `/devices/${d}/remove`, { nonce: challenge, sig }).catch((e) => {
      if (e.code !== 'not_found') throw e;
    });
  }
  // `keepMarks`: the store's rotation did not reach the server (refused over its quota), so the device is removed at
  // the server now, and the mark stays until the rotation is uploaded ([CLI-15] 1).
  // A device in `listed` (those the store still lists) was not rotated out yet: its mark stays too, so that the next
  // unlock or sync does it ([CLI-15] 4, #121).
  if (!keepMarks) await db.put('meta', key, marks.filter((d) => listed.includes(d)));
}

/** Forget a pending new kit once a sync agreed on a head that holds it ([KIT-4]). */
export async function finishKit(storeId) {
  await db.del('meta', `kit:${storeId}`);
}

/** The marks that bring an approved device into each store of `storeIds` ([CLI-15] 4), as batch operations. */
export async function carryOps(storeIds, device, from) {
  const ops = [];
  for (const sid of storeIds) {
    const pending = (await db.get('meta', `carry:${sid}`)) ?? {};
    ops.push(['put', 'meta', `carry:${sid}`, { ...pending, [device]: from }]);
  }
  return ops;
}

/** The marks that bring a new kit from store `from` into each store of `storeIds` ([CLI-15] 4), as batch operations. */
export function kitFromOps(storeIds, from) {
  return storeIds.map((sid) => ['put', 'meta', `kitfrom:${sid}`, from]);
}

/**
 * [CLI-15] 4: a device change made for every store (a device approved or removed, a new kit) that did not reach this
 * one, because it ended half-way. It waits in `carry:`, `revoke:` or `kitfrom:<store>` and is made here: an approved
 * device is carried over from `stores.store(from)`, the store it was approved in, and from no other (a store accepted
 * by mistake cannot pass its devices on, AR-P7); a removal rotates the key; a new kit
 * rotates the key and is carried over from `stores.store(id)`, the store that got it first (its box is never kept in
 * the clear, [HED-12]). Returns the store's new records, or undefined when nothing changed.
 */
export async function catchUp({ store, storeId, records }, stores, now) {
  const revoke = (await db.get('meta', `revoke:${storeId}`)) ?? [];
  const carry = Object.entries((await db.get('meta', `carry:${storeId}`)) ?? {});
  let carried = false;
  if (carry.length > 0) {
    const listed = JSON.parse(store.body()).devices;
    const left = {};
    for (const [id, from] of carry) {
      if (listed[id] || revoke.includes(id)) continue;
      const source = stores.store(from);
      // Not open here now: carried at a later unlock or sync. Open and no longer listing it: removed there since.
      if (!source) left[id] = from;
      if (!source || !JSON.parse(source.body()).devices[id]) continue;
      store.carryDevice(source, id, random);
      carried = true;
    }
    const head = store.commit(random);
    await db.batch([
      ...(head ? [['put', 'heads', storeId, head]] : []),
      Object.keys(left).length > 0 ? ['put', 'meta', `carry:${storeId}`, left] : ['del', 'meta', `carry:${storeId}`],
    ]);
  }
  const devices = JSON.parse(store.body()).devices;
  const gone = revoke.filter((id) => devices[id]);
  const kitFrom = await db.get('meta', `kitfrom:${storeId}`);
  const kitSource = kitFrom && stores.store(kitFrom);
  const kitHere = kitSource && JSON.parse(kitSource.body()).kit?.box !== JSON.parse(store.body()).kit?.box;
  // In place already: done. Its store not open here now: carried at a later unlock or sync.
  if (kitSource && !kitHere) await db.del('meta', `kitfrom:${storeId}`);
  if (gone.length === 0 && !kitHere) return carried ? records : undefined;
  const rotated = rotateStore(store, gone, records);
  if (kitHere) store.carryKit(kitSource, random);
  await keep(storeId, rotated, store.commit(random) ?? store.head(), {
    kit: kitHere, ops: kitHere ? [['del', 'meta', `kitfrom:${storeId}`]] : [],
  });
  return rotated;
}

/**
 * [CLI-15] 3: whether a device change for every store still waits in `carry:` or `kitfrom:` for one of `storeIds`
 * (after [`catchUp`]): a new store made now would miss that device or that kit.
 */
export async function pendingMarks(storeIds) {
  for (const sid of storeIds) {
    if (Object.keys((await db.get('meta', `carry:${sid}`)) ?? {}).length > 0) return true;
    if ((await db.get('meta', `kitfrom:${sid}`)) !== undefined) return true;
  }
  return false;
}

/**
 * [CLI-15] 5: bring a store found at the server or a peer in line with the open stores before it is kept. `ref` is the
 * selected store and `shared` the devices that every open store lists. Any device that is not in `shared`, or that the
 * store lists with other keys than `ref` does, is removed; the devices it lacks are carried in from `ref`; an older kit
 * is replaced by the kit of `ref` ([KIT-4]). The store always gets a new key, unless it just got one here (`rekeyed`):
 * whoever made it knows the old one, whatever devices it lists (AR-P7). Returns `{ records, kit }`, the store's records
 * after the change and whether its kit was replaced. → `newer_kit`, before anything changes, when the store has a kit
 * that is not older than, and not the same as, the one of `ref`, or `ref` has none
 */
export function align(store, records, ref, shared, { rekeyed = false } = {}) {
  const body = JSON.parse(store.body());
  const { devices, kit: refKit } = JSON.parse(ref.body());
  const { kit } = body;
  const otherKit = kit?.box !== refKit?.box;
  if (kit && otherKit && !(refKit && kit.added <= refKit.added)) throw new SyncError('newer_kit');
  const same = (id) => body.devices[id].box === devices[id]?.box && body.devices[id].auth === devices[id]?.auth;
  const gone = Object.keys(body.devices).filter((id) => !shared.includes(id) || !same(id));
  let out = records;
  if (!rekeyed || gone.length > 0 || otherKit) out = rotateStore(store, gone, records);
  for (const id of shared) if (!body.devices[id] || gone.includes(id)) store.carryDevice(ref, id, random);
  if (otherKit) store.carryKit(ref, random);
  return { records: out, kit: otherKit };
}

/**
 * [CLI-15] 1: sync each store of `ids` in turn with `one`. A store the server refuses over its quota ([SRV-10]
 * `quota`), or that is too large to sync ([SRV-28], [LIM-1] `too_large`), does not stop the others; any other error does.
 * Returns the stores refused, a map from store to code.
 */
export async function eachStore(ids, one) {
  const refused = new Map();
  for (const sid of ids) {
    try {
      await one(sid);
    } catch (e) {
      if (e.code !== 'quota' && e.code !== 'too_large') throw e;
      refused.set(sid, e.code);
    }
  }
  return refused;
}

/** Record an item change for the next sync. */
export async function markDirty(storeId, id) {
  const key = `dirty:${storeId}`;
  const dirty = (await db.get('meta', key)) ?? {};
  dirty[id] = true;
  await db.put('meta', key, dirty);
}

const listed = (store) => JSON.parse(store.body()).items;

/**
 * Keep a store's new state in one transaction (SY5): `records` (all the head lists, or undefined to leave them as
 * they are), the head, and the meta that goes with it (`base`, `dirty`, `epochs` where given; `kit` marks a kit
 * replaced in this head as pending, [KIT-4]; `ops`, more writes in the same transaction). A page that ends half-way
 * never leaves a head without its records.
 */
export async function keep(storeId, records, head, { base, dirty, epochs, kit, ops: more = [] } = {}) {
  const ops = [...more];
  if (records) {
    for (const r of await db.all('records')) {
      const rec = JSON.parse(r);
      if (rec.store === storeId && !records.has(rec.id)) ops.push(['del', 'records', `${storeId}/${rec.id}`]);
    }
    for (const [id, r] of records) ops.push(['put', 'records', `${storeId}/${id}`, r]);
  }
  if (epochs) ops.push(['put', 'epochs', storeId, epochs]);
  if (base) ops.push(['put', 'meta', `base:${storeId}`, base]);
  if (dirty) ops.push(['put', 'meta', `dirty:${storeId}`, dirty]);
  // Only a mark: the new kit box is in the head's encrypted body and is never kept in the clear ([HED-12]).
  if (kit) ops.push(['put', 'meta', `kit:${storeId}`, true]);
  ops.push(['put', 'heads', storeId, head]);
  await db.batch(ops);
}

/**
 * Keep a change made on this device in one transaction (SY5): the item records written (`id → record`) or removed
 * (`id → null`), the new head if there is one, and the changed-item marks for the next sync ([CLI-8]).
 */
export async function saveChange(storeId, head, changed) {
  const dirty = (await db.get('meta', `dirty:${storeId}`)) ?? {};
  const ops = [];
  for (const [id, rec] of changed) {
    ops.push(rec === null ? ['del', 'records', `${storeId}/${id}`] : ['put', 'records', `${storeId}/${id}`, rec]);
    dirty[id] = true;
  }
  ops.push(['put', 'meta', `dirty:${storeId}`, dirty]);
  if (head) ops.push(['put', 'heads', storeId, head]);
  await db.batch(ops);
}

/**
 * The epoch records kept for a store, with the head's own ([ROT-4]); passed on to the server, peers and export files
 * ([EXP-1]). Only those that verify as a chain back from `head`, a head this device has verified ([ROT-5]): the stored
 * list is checked again here, and `extra` (records that came with `head`) can only add links to that chain.
 */
export async function knownEpochs(core, storeId, head, extra = []) {
  const stored = await db.get('epochs', storeId);
  const list = [...(Array.isArray(stored) ? stored : []), ...(Array.isArray(extra) ? extra : [])];
  try {
    return JSON.parse(core.chainEpochs(head, JSON.stringify(list)));
  } catch {
    return JSON.parse(core.chainEpochs(head, '[]'));
  }
}

/**
 * Whether this device holds changes the agreed head lacks ([CLI-8]): a head of its own, changed items, or a pending
 * revocation or kit. Only a device with none may fast-forward to a newer head; a newer head is not shown to extend
 * the device's own ([HED-2]).
 */
export async function hasPending(storeId, local) {
  const base = await db.get('meta', `base:${storeId}`);
  const dirty = (await db.get('meta', `dirty:${storeId}`)) ?? {};
  const revoke = (await db.get('meta', `revoke:${storeId}`)) ?? [];
  const kit = await db.get('meta', `kit:${storeId}`);
  return (base !== undefined && base !== local) || Object.keys(dirty).length > 0 || revoke.length > 0 || Boolean(kit);
}

/** Keep a head both sides agreed on, with its records if they changed, in one transaction. */
async function agreed(core, storeId, head, extra, records) {
  const epochs = await knownEpochs(core, storeId, head, extra);
  await keep(storeId, records, head, { base: head, dirty: {}, epochs });
}

/**
 * Open `head` with whichever of this device's keys its entry needs: during a master password change a device holds
 * keys from both halves, and a head written before or after the change opens with one of them ([PW-9], [PW-13]).
 * Returns `{ store, opener }`. → the first key's error when none opens
 */
export function openWith(core, head, ctx) {
  const devices = ctx.devices ?? [ctx.device];
  let first;
  for (const d of devices) {
    try {
      return { store: core.Store.open(head, d), opener: d };
    } catch (e) {
      first ??= e;
    }
  }
  throw first;
}

/** [`Store.adopt`] with [`openWith`]: a new view of `head`; the store is left as it was, for the caller to free. */
function adoptWith(core, store, head, ctx, epochs) {
  if (!ctx.devices || ctx.devices.length < 2) return { store: store.adopt(head, ctx.device, epochs), opener: ctx.device };
  core.verifyHead(head, store.head(), epochs, ctx.account, unb64(ctx.storeId));
  return openWith(core, head, ctx);
}

function readOr(store, rec) {
  try {
    return JSON.parse(store.read(rec));
  } catch {
    return undefined;
  }
}

/**
 * The record of every item `store` lists ([HED-11], [SRV-7]): the one that was sent, or else the one held here,
 * whichever the store's head accepts. So a sender can neither replace a good record with a damaged one nor make the
 * device drop one by leaving it out. → `incomplete`
 */
function listedRecords(store, sent, held) {
  const recs = new Map();
  for (const id of Object.keys(listed(store))) {
    const r = [sent.get(id), held.get(id)].find((x) => x !== undefined && readOr(store, x) !== undefined);
    if (r === undefined) throw new SyncError('incomplete');
    recs.set(id, r);
  }
  return recs;
}

/**
 * Sync one open store. `ctx` is `{ core, device, account, store, storeId, records }` with `records` a Map of item id
 * to record JSON. Returns `{ store, records, outcome }`; the passed store must not be used afterwards if it changed.
 */
export async function syncStore(api, ctx) {
  const { core, device, account, storeId } = ctx;
  const { store } = ctx;
  let { records } = ctx;
  const sid = unb64(storeId);
  const path = `/stores/${storeId}`;
  for (let attempt = 0; attempt < 4; attempt++) {
    const local = store.head();
    let remote;
    try {
      remote = await api.call('GET', path);
    } catch (e) {
      if (e.code !== 'not_found') throw e;
    }
    const push = async (head, recs, have, from = store) => {
      const body = JSON.parse(from.body()).items;
      const present = Object.keys(body);
      // A record the server lacks, or holds at another revision or epoch (a rotation re-encrypts at the same rev).
      if (present.some((id) => !recs.has(id))) throw new SyncError('incomplete');
      const send = present.map((id) => JSON.parse(recs.get(id))).filter((r) => have?.get(r.id) !== `${r.epoch}/${r.rev}`);
      try {
        // The epoch records go along: a server that lacks the store needs them from epoch 2 on ([SRV-6]).
        const epochs = await knownEpochs(core, storeId, head);
        await api.call('PUT', path, { head: JSON.parse(head), present, records: send, epochs });
        return true;
      } catch (e) {
        if (e.code === 'stale') return false;
        if (e.code === 'fork') return 'fork';
        throw e;
      }
    };
    if (!remote) {
      if ((await push(local, records)) !== true) continue;
      await agreed(core, storeId, local);
      return { store, records, outcome: 'uploaded' };
    }
    const remoteHead = canonicalString(remote.head);
    const epochs = canonicalString(remote.epochs);
    // The server's epoch records are kept only once the head they come with is verified ([ROT-5]).
    const remoteRecords = new Map(remote.records.map((r) => [r.id, canonicalString(r)]));
    const remoteRevs = new Map(remote.records.map((r) => [r.id, `${r.epoch}/${r.rev}`]));
    // Records the device lacks (unlock leaves out one it cannot read: an interrupted write, a damaged disk) are taken
    // from the server where they match the device's own head ([HED-11], SY5); nothing else changes.
    const missing = Object.keys(listed(store)).filter((id) => !records.has(id));
    if (missing.length > 0) {
      const fixed = new Map(records);
      for (const id of missing) {
        const r = remoteRecords.get(id);
        if (r !== undefined && readOr(store, r) !== undefined) fixed.set(id, r);
      }
      if (fixed.size > records.size) {
        records = fixed;
        await keep(storeId, records, local);
      }
    }
    if (remoteHead === local) {
      await agreed(core, storeId, local, remote.epochs);
      return { store, records, outcome: 'current' };
    }
    let order;
    try {
      core.verifyHead(remoteHead, local, epochs, account, sid);
      order = 'newer';
    } catch (e) {
      order = e.message;
    }
    // A newer head is not shown to extend ours ([HED-2]): the path follows from this device's own state ([CLI-8]).
    const pending = await hasPending(storeId, local);
    if (order === 'newer' && !pending) {
      // Fast-forward: nothing here since the agreed head, so the server's head loses nothing ([HED-3]). The records
      // are checked with a separate view first, and the open store is freed only once the new view stands: a refused
      // head leaves it usable.
      const probe = openWith(core, remoteHead, ctx).store;
      let recs;
      try {
        recs = listedRecords(probe, remoteRecords, records);
      } finally {
        probe.free();
      }
      const next = adoptWith(core, store, remoteHead, ctx, epochs);
      try {
        await agreed(core, storeId, remoteHead, remote.epochs, recs);
      } catch (e) {
        next.store.free();
        throw e;
      }
      store.free();
      return { store: next.store, opener: next.opener, records: recs, outcome: 'pulled' };
    }
    if (order === 'stale') {
      // Ours is ahead of the server's: upload what it lacks. The server checks that ours extends its head; if it does
      // not, both sides changed.
      const pushed = await push(local, records, remoteRevs);
      if (pushed === false) continue;
      if (pushed === true) {
        await agreed(core, storeId, local);
        return { store, records, outcome: 'pushed' };
      }
      order = 'fork';
    }
    // With changes here, a head that is newer than ours, or that does not follow from ours (a rotation made here, a
    // fork), is checked against the agreed head instead and the changes are re-applied on top of it.
    if (order !== 'fork' && !pending) throw new SyncError(order);

    // Both changed since the last agreed head: rebase the local changes onto the server's head ([CLI-8]).
    // A device that never agreed on a head (a store made before the creation head was kept as the base) rebases a
    // newer head on its own: a conflict copy too many at worst, never a lost edit.
    const base = (await db.get('meta', `base:${storeId}`)) ?? (order === 'newer' ? local : undefined);
    if (!base) throw new SyncError(order);
    try {
      core.verifyHead(remoteHead, base, epochs, account, sid);
    } catch (e) {
      throw new SyncError(e.message);
    }
    const baseStore = openWith(core, base, ctx).store;
    const baseBody = JSON.parse(baseStore.body());
    const baseItems = baseBody.items;
    baseStore.free();
    const dirty = (await db.get('meta', `dirty:${storeId}`)) ?? {};
    const { store: fresh, opener } = openWith(core, remoteHead, ctx);
    const remoteItems = listed(fresh);
    const localItems = listed(store);
    // Nothing the server sent is kept unchecked, and nothing held here is dropped for it ([HED-11]).
    let recs;
    try {
      recs = listedRecords(fresh, remoteRecords, records);
    } catch (e) {
      fresh.free();
      throw e;
    }
    for (const id of Object.keys(dirty)) {
      const remoteChanged = remoteItems[id]?.rev !== baseItems[id]?.rev;
      if (localItems[id]) {
        const mine = readOr(store, records.get(id));
        const theirs = remoteRecords.has(id) ? readOr(fresh, remoteRecords.get(id)) : undefined;
        if (!mine) continue;
        if (!remoteChanged || !theirs) {
          recs.set(id, fresh.putItem(unb64(id), JSON.stringify(mine), random));
          continue;
        }
        // The same edit on both sides (an upload that was not recorded here as agreed): nothing to merge.
        if (canonicalString(mine) === canonicalString(theirs)) continue;
        // Two edits of one item: the later `modified` wins (the server's on a tie) and the other version is kept as a
        // marked conflict copy ([CLI-8], [FLD-6]).
        const [win, lose] = mine.modified > theirs.modified ? [mine, theirs] : [theirs, mine];
        if (win === mine) recs.set(id, fresh.putItem(unb64(id), JSON.stringify(mine), random));
        const copy = fresh.putItem(new Uint8Array(), JSON.stringify(conflictCopy(lose, id)), random);
        recs.set(JSON.parse(copy).id, copy);
      } else if (remoteItems[id] && !remoteChanged) {
        // Deleted here, unchanged there: delete. An edit there wins over a delete here.
        fresh.removeItem(unb64(id));
        recs.delete(id);
      }
    }
    // Store-level changes made here since the agreed head are made again on top ([CLI-8]): a device approved here,
    // and a folder added, renamed or removed here, or a new name of the store, where the server's side left it as it
    // was (the server's wins when both changed it, as on a tie).
    const pendingRevoke = (await db.get('meta', `revoke:${storeId}`)) ?? [];
    const localBody = JSON.parse(store.body());
    const freshBody = JSON.parse(fresh.body());
    for (const id of Object.keys(localBody.devices)) {
      // This device's own new id after a master password change is not carried: the change is made again ([PW-13]).
      if (ctx.ownIds?.includes(id)) continue;
      if (!baseBody.devices[id] && !freshBody.devices[id] && !pendingRevoke.includes(id)) fresh.carryDevice(store, id, random);
    }
    const name = (body, id) => body.folders?.[id]?.name;
    const folderIds = new Set([...Object.keys(localBody.folders ?? {}), ...Object.keys(baseBody.folders ?? {})]);
    for (const id of folderIds) {
      const mine = name(localBody, id);
      if (mine === name(baseBody, id) || name(freshBody, id) !== name(baseBody, id)) continue;
      if (mine === undefined) fresh.removeFolder(unb64(id));
      else fresh.setFolder(unb64(id), mine, random);
    }
    if (localBody.name !== baseBody.name && freshBody.name === baseBody.name) fresh.rename(localBody.name);
    let head = fresh.commit(random) ?? remoteHead;
    for (const id of [...recs.keys()]) if (!listed(fresh)[id]) recs.delete(id);
    // A revocation, a new kit or a new store key made here is made again on top of the server's head ([ROT-1],
    // [KIT-4], [ROT-3]); a rotation there since the agreed head already gave the store a key the old one does not open.
    const revoke = pendingRevoke.filter((d) => JSON.parse(fresh.body()).devices[d]);
    // A pending kit is only a mark: its box comes from this device's own encrypted head, never from local storage
    // ([HED-12]).
    const kitHere = Boolean(await db.get('meta', `kit:${storeId}`)) && localBody.kit?.box !== freshBody.kit?.box;
    const baseEpoch = JSON.parse(base).epoch;
    const rotatedHere = JSON.parse(local).epoch > baseEpoch && JSON.parse(remoteHead).epoch === baseEpoch;
    if (revoke.length > 0 || kitHere || rotatedHere) {
      const rotated = rotateStore(fresh, revoke, recs);
      if (kitHere) fresh.carryKit(store, random);
      recs.clear();
      for (const [id, r] of rotated) recs.set(id, r);
      head = fresh.commit(random);
    }
    // The open store is given up only once the server has the result: a refused upload (`quota`, [SRV-10]) or one that
    // got no answer leaves the store and what is saved as they were, and the next sync merges again.
    let taken = true;
    try {
      if (head !== remoteHead) taken = (await push(head, recs, remoteRevs, fresh)) === true;
      if (taken) await agreed(core, storeId, head, remote.epochs, recs);
    } catch (e) {
      fresh.free();
      throw e;
    }
    if (!taken) {
      // Someone wrote in between: go again from their head.
      fresh.free();
      continue;
    }
    store.free();
    return { store: fresh, opener, records: recs, outcome: 'merged' };
  }
  throw new SyncError('busy');
}

/** A peer's `get` ([PER-2]): the store as a server would answer it. */
export async function storeReply(ctx) {
  const head = ctx.store.head();
  return {
    head: JSON.parse(head),
    epochs: await knownEpochs(ctx.core, ctx.storeId, head),
    // A record this device could not read is left out; the peer keeps its own ([HED-11]).
    records: Object.keys(listed(ctx.store)).filter((id) => ctx.records.has(id)).map((id) => JSON.parse(ctx.records.get(id))),
  };
}

/**
 * A peer's `put` ([PER-2]): checked like a server write ([SRV-6], [SRV-7]) against this device's newest head, then
 * opened and checked record by record ([HED-11]) before it is adopted ([HED-3]). While this device has changes the
 * agreed head lacks, a newer head that is not the direct successor of this device's is answered with `fork`, so that
 * the peer asks for a pull and this device rebases ([CLI-8]). Returns `{ store, records, reply }`; the passed store must not be used afterwards if it changed.
 * → SyncError `stale`, `fork` and verification codes.
 */
export async function acceptPut(ctx, body) {
  const { core, device, account, storeId } = ctx;
  const { store, records } = ctx;
  const local = store.head();
  const head = canonicalString(body.head);
  if (head === local) return { store, records, reply: { rev: body.head.rev } };
  const epochs = await knownEpochs(core, storeId, local);
  const sentEpochs = Array.isArray(body.epochs) ? body.epochs : [];
  for (const e of sentEpochs) if (!epochs.some((k) => k.epoch === e?.epoch)) epochs.push(e);
  epochs.sort((a, b) => a.epoch - b.epoch);
  try {
    core.verifyHead(head, local, canonicalString(epochs), account, unb64(storeId));
  } catch (e) {
    throw new SyncError(e.message);
  }
  // A direct successor ([HED-2] step 1 checked its `prev`) holds everything here; any other newer head may not.
  if (body.head.rev !== JSON.parse(local).rev + 1 && (await hasPending(storeId, local))) throw new SyncError('fork');
  const sent = new Map((body.records ?? []).map((r) => [r.id, canonicalString(r)]));
  // Check the records with a separate view first; the open store is freed only once the new view stands.
  const probe = openWith(core, head, ctx).store;
  let recs;
  try {
    recs = listedRecords(probe, sent, records);
  } finally {
    probe.free();
  }
  const next = adoptWith(core, store, head, ctx, canonicalString(epochs));
  try {
    await agreed(core, storeId, head, epochs, recs);
  } catch (e) {
    next.store.free();
    throw e;
  }
  store.free();
  return { store: next.store, opener: next.opener, records: recs, reply: { rev: body.head.rev } };
}
