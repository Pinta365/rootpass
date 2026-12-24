// Sync against a server that misbehaves ([HED-11], [SRV-7], T-P5): the real sync.js and the WASM core, with an
// in-memory stand-in for IndexedDB. Run scripts/build-wasm.sh and scripts/vendor-rootcard.sh first.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';

// The part of IndexedDB that src/db.js uses: named object stores with get, put, delete and getAll (in key order), and
// transactions over one or more stores that apply all their writes or none. `failWrite(n)` makes the n-th write
// transaction from now abort, as if the page ended during it (SY5).
const tables = new Map();
let failIn = 0;
const failWrite = (n) => { failIn = n; };
globalThis.indexedDB = {
  open() {
    const req = {};
    queueMicrotask(() => {
      req.result = {
        objectStoreNames: { contains: (name) => tables.has(name) },
        createObjectStore: (name) => tables.set(name, new Map()),
        transaction: (names, mode) => {
          const writes = [];
          const t = {
            objectStore: (name = names) => ({
              get: (key) => ({ result: tables.get(name).get(key) }),
              put: (value, key) => writes.push(() => tables.get(name).set(key, structuredClone(value))) && { result: undefined },
              delete: (key) => writes.push(() => tables.get(name).delete(key)) && { result: undefined },
              getAll: () => ({ result: [...tables.get(name).entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([, v]) => v) }),
            }),
          };
          const abort = mode === 'readwrite' && failIn > 0 && --failIn === 0;
          queueMicrotask(() => {
            if (abort) {
              t.error = new Error('aborted');
              (t.onabort ?? t.onerror)?.();
              return;
            }
            for (const w of writes) w();
            t.oncomplete?.();
          });
          return t;
        },
      };
      req.onupgradeneeded?.();
      req.onsuccess?.();
    });
    return req;
  },
};

const { default: init, ...rp } = await import('../src/wasm/rootpass_wasm.js');
await init({ module_or_path: readFileSync(new URL('../src/wasm/rootpass_wasm_bg.wasm', import.meta.url)) });
const db = await import('../src/db.js');
const {
  SyncError, syncStore, markDirty, acceptPut, keep, knownEpochs, rotateStore, hasPending, carryOps, catchUp, eachStore,
  kitFromOps, align, pendingMarks, finishRevocations,
} = await import('../src/sync.js');
const { canonicalString } = await import('../src/vendor/rootcard/src/index.js');

const random = (buf) => webcrypto.getRandomValues(buf);
const rand = (n) => webcrypto.getRandomValues(new Uint8Array(n));
const b64 = (a) => btoa(String.fromCharCode(...a)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64 = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const b32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const now = 1_800_000_000;
const item = (title, password, modified = now) => JSON.stringify({
  v: 1, type: 'login', created: now, modified, fields: { title, password },
});

/** What the vault page does when the user saves an item: the record, a new head and the changed-item list. */
async function save(ctx, id, json) {
  const rec = ctx.store.putItem(id ? unb64(id) : new Uint8Array(), json, random);
  const rid = JSON.parse(rec).id;
  await db.put('records', `${ctx.storeId}/${rid}`, rec);
  await db.put('heads', ctx.storeId, ctx.store.commit(random));
  ctx.records.set(rid, rec);
  await markDirty(ctx.storeId, rid);
  return rid;
}

/** What unlock does: open the saved head and read every saved record it lists. */
async function unlock(device) {
  const [head] = await db.all('heads');
  const store = rp.Store.open(head, device);
  const records = new Map((await db.all('records')).map((r) => [JSON.parse(r).id, r]));
  const titles = [];
  const listed = Object.keys(JSON.parse(store.body()).items);
  for (const id of listed) titles.push(JSON.parse(store.read(records.get(id))).fields);
  store.free();
  return { listed: listed.length, fields: titles };
}

/** An honest server for one store: the newest head and the records it lists; `stale` and `fork` as [SRV-6]. */
function honestServer() {
  let head;
  let records = new Map();
  return {
    state: () => ({ head, records }),
    async call(method, path, body) {
      if (method === 'GET') {
        if (!head) throw new SyncError('not_found', 404);
        return { head: JSON.parse(head), epochs: [], records: [...records.values()].map((r) => JSON.parse(r)) };
      }
      const sent = canonicalString(body.head);
      if (head) {
        try {
          rp.verifyHead(sent, head, '[]', body.head.account, unb64(body.head.store));
        } catch (e) {
          throw new SyncError(e.message, 409);
        }
      }
      const next = new Map();
      for (const id of body.present) if (records.has(id)) next.set(id, records.get(id));
      for (const r of body.records) next.set(r.id, canonicalString(r));
      head = sent;
      records = next;
      return { rev: body.head.rev };
    },
  };
}

/** A device with four items, synced with an honest server, and then one edit that is not uploaded yet. */
async function deviceWithLocalChange() {
  for (const t of tables.values()) t.clear();
  const account = Array.from({ length: 52 }, (_, i) => (i === 51 ? '0' : b32[rand(1)[0] % 32])).join('');
  const device = rp.Device.create(rp.seedGenerate(random), rand(32), account, random);
  const store = rp.Store.create(account, 'Personal', device, 'Laptop', false, new Uint8Array(), now, random);
  const storeId = JSON.parse(store.head()).store;
  await db.put('heads', storeId, store.head());
  let ctx = { core: rp, device, account, store, storeId, records: new Map() };
  const ids = [];
  for (const t of ['bank', 'mail', 'shop', 'work']) ids.push(await save(ctx, undefined, item(t, `pw-${t}`)));
  const honest = honestServer();
  const first = await syncStore(honest, ctx);
  assert.equal(first.outcome, 'uploaded');
  ctx = { ...ctx, store: first.store, records: first.records };
  await save(ctx, ids[0], item('bank', 'new-bank-password', now + 10));
  return { ctx, device, honest, ...honest.state() };
}

/**
 * Another device writes `n` new items to the server, one revision each, from the server's head: the store then stands
 * `n` revisions ahead of the head this device agreed on, with no link to this device's own head ([HED-2]).
 */
async function otherDeviceWrites(honest, device, n) {
  for (let i = 0; i < n; i++) {
    const { head, records } = honest.state();
    const view = rp.Store.open(head, device);
    const rec = view.putItem(new Uint8Array(), item(`other-${i}`, `pw-other-${i}`), random);
    const next = view.commit(random);
    const present = Object.keys(JSON.parse(view.body()).items);
    view.free();
    const h = JSON.parse(next);
    await honest.call('PUT', `/stores/${h.store}`, { head: h, present, records: [...records.values(), rec].map((r) => JSON.parse(r)) });
  }
}

/** A server that answers the read with `records`, the first upload with `fork`, and accepts what comes after. */
function forkingServer(head, records) {
  let puts = 0;
  return {
    async call(method) {
      if (method === 'GET') return { head: JSON.parse(head), epochs: [], records };
      if (puts++ === 0) throw new SyncError('fork', 409);
      return { rev: 0 };
    },
  };
}

const passwords = (u) => u.fields.map((f) => f.password).sort();
const expected = ['new-bank-password', 'pw-mail', 'pw-shop', 'pw-work'];

test('[HED-11] a merge keeps the device\'s records when the server sends damaged ones', async () => {
  const { ctx, device, head, records } = await deviceWithLocalChange();
  const damaged = [...records.values()].map((rec) => {
    const r = JSON.parse(rec);
    r.ct = r.ct.slice(0, -4) + (r.ct.endsWith('AAAA') ? 'BBBB' : 'AAAA');
    return r;
  });
  // The item changed here has no record the server's head accepts, so the merge is refused; nothing is overwritten.
  await assert.rejects(syncStore(forkingServer(head, damaged), ctx), (e) => e instanceof SyncError && e.code === 'incomplete');
  const u = await unlock(device);
  assert.equal(u.listed, 4);
  assert.deepEqual(passwords(u), expected);
});

test('[HED-11] a merge keeps the device\'s records when the server leaves them out', async () => {
  const { ctx, device, head, records } = await deviceWithLocalChange();
  // Only the record of the item that changed here is sent; the others are held here and still listed.
  const changed = [...ctx.records.keys()].find((id) => ctx.records.get(id) !== records.get(id));
  const res = await syncStore(forkingServer(head, [JSON.parse(records.get(changed))]), ctx);
  assert.equal(res.outcome, 'merged');
  assert.equal(res.records.size, 4);
  const u = await unlock(device);
  assert.equal(u.listed, 4);
  assert.deepEqual(passwords(u), expected);
});

test('[SRV-7] a merge with no usable record for a listed item is refused and changes nothing', async () => {
  const { ctx, device, head } = await deviceWithLocalChange();
  await assert.rejects(syncStore(forkingServer(head, []), ctx), (e) => e instanceof SyncError && e.code === 'incomplete');
  const u = await unlock(device);
  assert.equal(u.listed, 4);
  assert.deepEqual(passwords(u), expected);
});

test('[HED-11] a fast-forward with a damaged record is refused before the head is adopted', async () => {
  const { ctx, device } = await deviceWithLocalChange();
  // Bring the server up to date honestly, then let a second view of the store get one revision ahead of the device.
  const honest = honestServer();
  let res = await syncStore(honest, ctx);
  assert.equal(res.outcome, 'uploaded');
  const mine = res.store.head();
  const ahead = rp.Store.open(mine, device);
  const added = ahead.putItem(new Uint8Array(), item('new', 'pw-new'), random);
  const newer = ahead.commit(random);
  ahead.free();
  const bad = JSON.parse(added);
  bad.ct = bad.ct.slice(0, -4) + (bad.ct.endsWith('AAAA') ? 'BBBB' : 'AAAA');
  const server = { call: async () => ({ head: JSON.parse(newer), epochs: [], records: [...res.records.values()].map((r) => JSON.parse(r)).concat([bad]) }) };
  await assert.rejects(syncStore(server, { ...ctx, store: res.store, records: res.records }), (e) => e instanceof SyncError && e.code === 'incomplete');
  // The open store was not consumed and still stands at the device's own head.
  assert.equal(res.store.head(), mine);
  assert.deepEqual(passwords(await unlock(device)), expected);
});

test('[CLI-8] an edit not yet uploaded survives a server head several revisions ahead (SY2)', async () => {
  const { ctx, device, honest } = await deviceWithLocalChange();
  await otherDeviceWrites(honest, device, 3);
  const res = await syncStore(honest, ctx);
  // Not a fast-forward: the server's head verifies as newer, but it does not hold the edit made here.
  assert.equal(res.outcome, 'merged');
  const u = await unlock(device);
  assert.equal(u.listed, 7);
  assert.deepEqual(passwords(u), [...expected, 'pw-other-0', 'pw-other-1', 'pw-other-2'].sort());
  // The server holds the edit too, and the next sync agrees with nothing left to do.
  assert.equal((await syncStore(honest, { ...ctx, store: res.store, records: res.records })).outcome, 'current');
});

test('[CLI-8] a device with nothing pending still fast-forwards to a head several revisions ahead', async () => {
  const { ctx, device, honest } = await deviceWithLocalChange();
  const first = await syncStore(honest, ctx);
  assert.equal(first.outcome, 'pushed');
  await otherDeviceWrites(honest, device, 3);
  const res = await syncStore(honest, { ...ctx, store: first.store, records: first.records });
  assert.equal(res.outcome, 'pulled');
  assert.equal((await unlock(device)).listed, 7);
});

test('[ROT-1] a revocation made here reaches a server that is several revisions ahead (SY2)', async () => {
  for (const t of tables.values()) t.clear();
  const account = Array.from({ length: 52 }, (_, i) => (i === 51 ? '0' : b32[rand(1)[0] % 32])).join('');
  const device = rp.Device.create(rp.seedGenerate(random), rand(32), account, random);
  const other = rp.Device.create(rp.seedGenerate(random), rand(32), account, random);
  const store = rp.Store.create(account, 'Personal', device, 'Laptop', false, new Uint8Array(), now, random);
  const storeId = JSON.parse(store.head()).store;
  const t = rp.enrollmentCode(random);
  store.addDevice(t, other.enrollmentRequest(t, account, 'Phone', false, random), device.id, now, random);
  await db.put('heads', storeId, store.commit(random));
  let ctx = { core: rp, device, account, store, storeId, records: new Map() };
  await save(ctx, undefined, item('bank', 'pw-bank'));
  const honest = honestServer();
  const up = await syncStore(honest, ctx);
  assert.equal(up.outcome, 'uploaded');
  ctx = { ...ctx, store: up.store, records: up.records };
  await otherDeviceWrites(honest, device, 3);
  // Revoke the phone here: a new epoch one revision after the agreed head, as the vault page does it.
  const otherId = b64(other.id);
  const rotated = rotateStore(ctx.store, [otherId], ctx.records);
  const head = ctx.store.commit(random);
  for (const [id, r] of rotated) await db.put('records', `${storeId}/${id}`, r);
  await db.put('heads', storeId, head);
  await db.put('meta', `revoke:${storeId}`, [otherId]);
  const res = await syncStore(honest, { ...ctx, records: rotated });
  assert.equal(res.outcome, 'merged');
  const server = rp.Store.open(honest.state().head, device);
  const body = JSON.parse(server.body());
  server.free();
  assert.equal(JSON.parse(honest.state().head).epoch, 2);
  assert.equal(body.devices[otherId], undefined);
  assert.equal(Object.keys(body.items).length, 4);
  // The epoch record of the new epoch is kept for peers and export files ([ROT-5]).
  assert.deepEqual((await knownEpochs(rp, storeId, res.store.head())).map((e) => e.epoch), [2]);
});

test('[PER-2] a peer\'s newer head is answered with fork while an edit here is pending (SY2)', async () => {
  const { ctx, device, honest } = await deviceWithLocalChange();
  // Two revisions ahead of the head with the edit: one ahead would already be a fork by [HED-2] step 1.
  await otherDeviceWrites(honest, device, 3);
  const { head, records } = honest.state();
  const body = { head: JSON.parse(head), epochs: [], records: [...records.values()].map((r) => JSON.parse(r)) };
  await assert.rejects(acceptPut(ctx, body), (e) => e instanceof SyncError && e.code === 'fork');
  assert.deepEqual(passwords(await unlock(device)), expected);
});

test('[ROT-5] epoch records a server sends are not kept unless they verify as a chain from the head (SY3)', async () => {
  const { ctx, device, head, records } = await deviceWithLocalChange();
  const first = await syncStore(honestServer(), ctx);
  const local = first.store.head();
  const junk = { call: async () => ({ head: JSON.parse(local), epochs: [{ x: 1 }], records: [...first.records.values()].map((r) => JSON.parse(r)) }) };
  assert.equal((await syncStore(junk, { ...ctx, store: first.store, records: first.records })).outcome, 'current');
  assert.deepEqual(await db.get('epochs', ctx.storeId), []);
  // A list stored by an older version is checked again when it is read, and the export still builds.
  await db.put('epochs', ctx.storeId, [{ x: 1 }, 'junk']);
  const epochs = await knownEpochs(rp, ctx.storeId, local);
  assert.deepEqual(epochs, []);
  const items = [...first.records.values()].map((r) => JSON.parse(r));
  const file = rp.exportBuild(ctx.account, now, canonicalString([{ head: JSON.parse(local), epochs, items }]));
  assert.ok(file.length > 0);
  void device; void head; void records;
});

test('[PER-2] a peer\'s direct successor of the device\'s head is adopted although an edit is pending', async () => {
  // What a pull ends in: the peer rebased this device's head and puts the result back, one revision on.
  const { ctx, device } = await deviceWithLocalChange();
  const view = rp.Store.open(ctx.store.head(), device);
  const rec = view.putItem(new Uint8Array(), item('peer', 'pw-peer'), random);
  const next = view.commit(random);
  view.free();
  const records = [...ctx.records.values(), rec].map((r) => JSON.parse(r));
  const res = await acceptPut(ctx, { head: JSON.parse(next), epochs: [], records });
  assert.equal(res.store.head(), next);
  assert.deepEqual(passwords(await unlock(device)), [...expected, 'pw-peer'].sort());
});

test('[CLI-8] a merge keeps the store-level changes made here: an approved device, folders, a new store key (SY4)', async () => {
  const { ctx, device, honest } = await deviceWithLocalChange();
  // Here, after the edit: a folder is added, a device is approved, and the store key is changed by hand ([ROT-3]).
  const folder = ctx.store.setFolder(new Uint8Array(), 'Work', random);
  const other = rp.Device.create(rp.seedGenerate(random), rand(32), ctx.account, random);
  const t = rp.enrollmentCode(random);
  ctx.store.addDevice(t, other.enrollmentRequest(t, ctx.account, 'Phone', false, random), device.id, now, random);
  ctx.store.commit(random);
  const rotated = rotateStore(ctx.store, [], ctx.records);
  const head = ctx.store.commit(random);
  for (const [id, r] of rotated) await db.put('records', `${ctx.storeId}/${id}`, r);
  await db.put('heads', ctx.storeId, head);
  // There: another device writes three items.
  await otherDeviceWrites(honest, device, 3);
  const res = await syncStore(honest, { ...ctx, records: rotated });
  assert.equal(res.outcome, 'merged');
  const server = rp.Store.open(honest.state().head, device);
  const body = JSON.parse(server.body());
  server.free();
  assert.equal(body.devices[b64(other.id)]?.label, 'Phone');
  assert.equal(body.folders?.[b64(folder)]?.name, 'Work');
  assert.equal(JSON.parse(honest.state().head).epoch, 2);
  assert.equal(Object.keys(body.items).length, 7);
  // The approved device opens the merged store.
  const onPhone = rp.Store.open(honest.state().head, other);
  onPhone.free();
  assert.deepEqual(passwords(await unlock(device)), [...expected, 'pw-other-0', 'pw-other-1', 'pw-other-2'].sort());
});

test('[CLI-8] a folder change there wins over one here, and a folder removed here stays removed (SY4)', async () => {
  const { ctx, device, honest } = await deviceWithLocalChange();
  // Two folders agreed with the server first.
  const a = ctx.store.setFolder(new Uint8Array(), 'A', random);
  const b = ctx.store.setFolder(new Uint8Array(), 'B', random);
  await db.put('heads', ctx.storeId, ctx.store.commit(random));
  const first = await syncStore(honest, ctx);
  assert.equal(first.outcome, 'pushed');
  let store = first.store;
  // Here: A renamed, B removed, one more edit. There: A renamed too, and two items added.
  store.setFolder(a, 'A here', random);
  store.removeFolder(b);
  await db.put('heads', ctx.storeId, store.commit(random));
  const c2 = { ...ctx, store, records: first.records };
  await save(c2, undefined, item('here', 'pw-here'));
  const { head } = honest.state();
  const view = rp.Store.open(head, device);
  view.setFolder(a, 'A there', random);
  const next = view.commit(random);
  view.free();
  await honest.call('PUT', `/stores/${ctx.storeId}`, { head: JSON.parse(next), present: [...honest.state().records.keys()], records: [] });
  await otherDeviceWrites(honest, device, 2);
  const res = await syncStore(honest, c2);
  assert.equal(res.outcome, 'merged');
  const body = JSON.parse(res.store.body());
  assert.equal(body.folders?.[b64(a)]?.name, 'A there');
  assert.equal(body.folders?.[b64(b)], undefined);
  assert.equal(Object.keys(body.items).length, 7);
});

test('[CLI-8] a store renamed here keeps its new name in a merge, and a rename there wins (#175)', async () => {
  const { ctx, device, honest } = await deviceWithLocalChange();
  const first = await syncStore(honest, ctx);
  assert.equal(first.outcome, 'pushed');
  const agreed = JSON.parse(first.store.body()).name;
  // Here: the store is renamed. There: another device adds two items and leaves the name as it was.
  let store = first.store;
  store.rename('Renamed here');
  await db.put('heads', ctx.storeId, store.commit(random));
  await otherDeviceWrites(honest, device, 2);
  let res = await syncStore(honest, { ...ctx, store, records: first.records });
  assert.equal(res.outcome, 'merged');
  assert.equal(JSON.parse(res.store.body()).name, 'Renamed here');
  let server = rp.Store.open(honest.state().head, device);
  assert.equal(JSON.parse(server.body()).name, 'Renamed here');
  server.free();
  // Both rename it: the server's name wins, as for a folder.
  store = res.store;
  store.rename('Second here');
  await db.put('heads', ctx.storeId, store.commit(random));
  const view = rp.Store.open(honest.state().head, device);
  view.rename('Renamed there');
  const next = view.commit(random);
  view.free();
  await honest.call('PUT', `/stores/${ctx.storeId}`, { head: JSON.parse(next), present: [...honest.state().records.keys()], records: [] });
  res = await syncStore(honest, { ...ctx, store, records: res.records });
  assert.equal(res.outcome, 'merged');
  assert.equal(JSON.parse(res.store.body()).name, 'Renamed there');
  // A name unchanged here does not undo a rename there.
  store = res.store;
  const c3 = { ...ctx, store, records: res.records };
  await save(c3, undefined, item('later', 'pw-later'));
  const view2 = rp.Store.open(honest.state().head, device);
  view2.rename('Third there');
  const next2 = view2.commit(random);
  view2.free();
  await honest.call('PUT', `/stores/${ctx.storeId}`, { head: JSON.parse(next2), present: [...honest.state().records.keys()], records: [] });
  res = await syncStore(honest, c3);
  assert.equal(res.outcome, 'merged');
  assert.equal(JSON.parse(res.store.body()).name, 'Third there');
  assert.notEqual(agreed, 'Third there');
});

test('[CLI-8] a sync that ends half-way leaves a store that unlocks, before or after the merge (SY5)', async () => {
  for (let n = 1; n <= 4; n++) {
    const { ctx, device, honest } = await deviceWithLocalChange();
    await otherDeviceWrites(honest, device, 3);
    failWrite(n);
    try {
      await syncStore(honest, ctx);
    } catch {
      // The write that ended the page.
    }
    failWrite(0);
    const u = await unlock(device);
    const after = [...expected, 'pw-other-0', 'pw-other-1', 'pw-other-2'].sort();
    assert.ok([JSON.stringify(expected), JSON.stringify(after)].includes(JSON.stringify(passwords(u))), `write ${n}`);
  }
});

/** `honest`, but it refuses every upload with `quota` while `full.is` is true, as a server without room ([SRV-10]). */
const withLimit = (honest, full) => ({
  call: async (method, path, body) => {
    if (method === 'PUT' && full.is) throw new SyncError('quota', 507);
    return honest.call(method, path, body);
  },
});

test('[SRV-10] changes refused by a full server stay, and sync once the limit is raised', async () => {
  const { ctx, device, honest } = await deviceWithLocalChange();
  const full = { is: true };
  const api = withLimit(honest, full);
  const before = honest.state().head;
  // Refused more than once, with another edit in between: nothing here or there changes.
  await assert.rejects(syncStore(api, ctx), (e) => e.code === 'quota');
  await save(ctx, undefined, item('new', 'pw-new', now + 20));
  await assert.rejects(syncStore(api, ctx), (e) => e.code === 'quota');
  assert.equal(honest.state().head, before);
  const all = [...expected, 'pw-new'].sort();
  assert.deepEqual(passwords(await unlock(device)), all);
  full.is = false;
  const r = await syncStore(api, ctx);
  assert.equal(r.outcome, 'pushed');
  assert.equal(honest.state().head, r.store.head());
  assert.equal(honest.state().records.size, 5);
});

test('[SRV-10] a merge refused by a full server leaves the open store usable, and is made once the limit is raised', async () => {
  const { ctx, device, honest } = await deviceWithLocalChange();
  await otherDeviceWrites(honest, device, 3);
  const full = { is: true };
  const api = withLimit(honest, full);
  await assert.rejects(syncStore(api, ctx), (e) => e.code === 'quota');
  // The open store still takes edits, and what is saved opens.
  await save(ctx, undefined, item('new', 'pw-new', now + 20));
  assert.deepEqual(passwords(await unlock(device)), [...expected, 'pw-new'].sort());
  await assert.rejects(syncStore(api, ctx), (e) => e.code === 'quota');
  full.is = false;
  const r = await syncStore(api, ctx);
  assert.equal(r.outcome, 'merged');
  // Everything from both sides, once each: the refused tries left no conflict copies.
  const all = [...expected, 'pw-new', 'pw-other-0', 'pw-other-1', 'pw-other-2'].sort();
  assert.deepEqual(passwords(await unlock(device)), all);
  assert.equal(honest.state().head, r.store.head());
});

test('[CLI-8] a merge that loses to another upload is made again from the newer head', async () => {
  const { ctx, device, honest } = await deviceWithLocalChange();
  await otherDeviceWrites(honest, device, 1);
  let raced = false;
  const r = await syncStore({
    call: async (method, path, body) => {
      if (method === 'PUT' && !raced) {
        raced = true;
        await otherDeviceWrites(honest, device, 1);
      }
      return honest.call(method, path, body);
    },
  }, ctx);
  assert.equal(r.outcome, 'merged');
  assert.deepEqual(passwords(await unlock(device)), [...expected, 'pw-other-0', 'pw-other-0'].sort());
  assert.equal(honest.state().head, r.store.head());
});

test('[HED-11] a record the device lacks is taken from the server where it matches the device\'s head (SY5)', async () => {
  const { ctx, device } = await deviceWithLocalChange();
  const honest = honestServer();
  const up = await syncStore(honest, ctx);
  // Unlock left out a record it could not read; the server holds the same one.
  const [lost] = up.records.keys();
  const records = new Map(up.records);
  records.delete(lost);
  await db.del('records', `${ctx.storeId}/${lost}`);
  const res = await syncStore(honest, { ...ctx, store: up.store, records });
  assert.equal(res.outcome, 'current');
  assert.equal(res.records.size, 4);
  assert.deepEqual(passwords(await unlock(device)), expected);
});

test('[KIT-4] [HED-12] a kit replaced here waits as a mark only and is carried onto a newer head (#82)', async () => {
  const { ctx, device, honest } = await deviceWithLocalChange();
  // A new kit here, as the vault page puts it in place: a rotation, the kit for the new epoch, kept in one write.
  const r = rp.seedGenerate(random);
  const kit = rp.kitGenerate(random);
  const box = rp.kitBox(kit, r, ctx.account);
  const rotated = rotateStore(ctx.store, [], ctx.records);
  ctx.store.setKit(box, now, random);
  const head = ctx.store.commit(random);
  await keep(ctx.storeId, rotated, head, { kit: true });
  // Nothing held here shows the new kit box in the clear, only a mark that a kit is pending.
  const held = JSON.stringify([...tables.values()].map((t) => [...t.values()]));
  assert.ok(!held.includes(b64(box)));
  assert.equal(await db.get('meta', `kit:${ctx.storeId}`), true);
  assert.equal(await hasPending(ctx.storeId, head), true);
  // There: another device writes. The merge carries the new kit from this device's head onto the server's.
  await otherDeviceWrites(honest, device, 2);
  const res = await syncStore(honest, { ...ctx, records: rotated });
  assert.equal(res.outcome, 'merged');
  const merged = honest.state().head;
  assert.equal(JSON.parse(merged).epoch, 2);
  const byKit = rp.Store.openWithKit(merged, kit, r, ctx.account);
  assert.equal(Object.keys(JSON.parse(byKit.body()).items).length, 6);
  byKit.free();
  assert.ok(!JSON.stringify([...tables.values()].map((t) => [...t.values()])).includes(b64(box)));
  // Without the mark the server's kit stands: a kit is carried only while one is pending here.
  await db.del('meta', `kit:${ctx.storeId}`);
  assert.equal((await syncStore(honest, { ...ctx, store: res.store, records: res.records })).outcome, 'current');
});

test('[HED-3] a refused adopt leaves the open store usable (#83)', async () => {
  const { ctx, device, honest } = await deviceWithLocalChange();
  const res = await syncStore(honest, ctx);
  const mine = res.store.head();
  const ahead = rp.Store.open(mine, device);
  ahead.putItem(new Uint8Array(), item('new', 'pw-new'), random);
  const newer = JSON.parse(ahead.commit(random));
  ahead.free();
  newer.sig = newer.sig.slice(0, -4) + (newer.sig.endsWith('AAAA') ? 'BBBB' : 'AAAA');
  assert.throws(() => res.store.adopt(canonicalString(newer), device, '[]'));
  // Not consumed: it still stands at the device's own head, takes an edit and syncs.
  assert.equal(res.store.head(), mine);
  const next = { ...ctx, store: res.store, records: res.records };
  await save(next, undefined, item('later', 'pw-later'));
  assert.equal((await syncStore(honest, next)).outcome, 'pushed');
});

/** [CLI-15]: one identity with two stores; `phone` is approved in the first only, as an approval that ended half-way. */
async function twoStores() {
  for (const t of tables.values()) t.clear();
  const account = Array.from({ length: 52 }, (_, i) => (i === 51 ? '0' : b32[rand(1)[0] % 32])).join('');
  const r = rp.seedGenerate(random);
  const device = rp.Device.create(r, rand(32), account, random);
  const phone = rp.Device.create(rp.seedGenerate(random), rand(32), account, random);
  const first = rp.Store.create(account, 'Personal', device, 'Laptop', false, new Uint8Array(), now, random);
  const t = rp.enrollmentCode(random);
  first.addDevice(t, phone.enrollmentRequest(t, account, 'Phone', false, random), device.id, now, random);
  first.commit(random);
  const second = rp.Store.create(account, 'Work', device, 'Laptop', false, new Uint8Array(), now, random);
  const storeId = JSON.parse(second.head()).store;
  await db.put('heads', storeId, second.head());
  const ctx = { store: second, storeId, records: new Map() };
  await save({ ...ctx, core: rp, device, account }, undefined, item('work', 'pw-work'));
  return { account, r, device, phone, first, ctx, phoneId: b64(phone.id) };
}

const devicesOf = (s) => Object.keys(JSON.parse(s.body()).devices);

const from = (store) => {
  const id = JSON.parse(store.head()).store;
  return { id, stores: { store: (x) => (x === id ? store : undefined) } };
};

test('[CLI-15] an approval that ended half-way is carried from the store it was made in, and only once', async () => {
  const { device, phone, first, ctx, phoneId } = await twoStores();
  const src = from(first);
  assert.equal(await catchUp(ctx, src.stores, now), undefined, 'nothing is pending');
  await db.batch(await carryOps([ctx.storeId], phoneId, src.id));
  const recs = await catchUp(ctx, src.stores, now);
  assert.equal(recs, ctx.records);
  assert.ok(devicesOf(ctx.store).includes(phoneId));
  assert.equal(await db.get('meta', `carry:${ctx.storeId}`), undefined);
  // Kept: the phone opens the saved head and reads the item.
  const onPhone = rp.Store.open(await db.get('heads', ctx.storeId), phone);
  onPhone.free();
  assert.deepEqual(passwords(await unlock(device)), ['pw-work']);
  assert.equal(await catchUp(ctx, src.stores, now), undefined, 'the mark is gone');
});

test('[CLI-15] an approval is not carried from a store other than the one it was made in (AR-P7)', async () => {
  const { account, device, first, ctx, phoneId } = await twoStores();
  // The mark names a store that does not list the phone; `first`, which does, is not asked.
  const other = rp.Store.create(account, 'Other', device, 'Laptop', false, new Uint8Array(), now, random);
  const src = from(other);
  await db.batch(await carryOps([ctx.storeId], phoneId, src.id));
  const stores = { store: (x) => (x === src.id ? other : first) };
  assert.equal(await catchUp(ctx, stores, now), undefined);
  assert.ok(!devicesOf(ctx.store).includes(phoneId));
  assert.equal(await db.get('meta', `carry:${ctx.storeId}`), undefined, 'removed there since: dropped');
});

test('[CLI-15] an approval whose store is not open stays marked until it can be carried', async () => {
  const { first, ctx, phoneId } = await twoStores();
  const src = from(first);
  await db.batch(await carryOps([ctx.storeId], phoneId, src.id));
  assert.equal(await catchUp(ctx, { store: () => undefined }, now), undefined);
  assert.deepEqual(await db.get('meta', `carry:${ctx.storeId}`), { [phoneId]: src.id });
});

test('[CLI-15] a device removed meanwhile is not carried into the other store', async () => {
  const { first, ctx, phoneId } = await twoStores();
  const src = from(first);
  await db.batch(await carryOps([ctx.storeId], phoneId, src.id));
  await db.put('meta', `revoke:${ctx.storeId}`, [phoneId]);
  assert.equal(await catchUp(ctx, src.stores, now), undefined);
  assert.ok(!devicesOf(ctx.store).includes(phoneId));
  assert.equal(await db.get('meta', `carry:${ctx.storeId}`), undefined);
});

test('[CLI-15] a removal that ended half-way rotates the other store, and only once', async () => {
  const { device, first, ctx, phoneId } = await twoStores();
  ctx.store.carryDevice(first, phoneId, random);
  await db.put('heads', ctx.storeId, ctx.store.commit(random));
  await db.put('meta', `revoke:${ctx.storeId}`, [phoneId]);
  const recs = await catchUp(ctx, { store: () => undefined }, now);
  assert.equal(recs.size, 1);
  assert.ok(!devicesOf(ctx.store).includes(phoneId));
  assert.equal(JSON.parse(await db.get('heads', ctx.storeId)).epoch, 2);
  assert.deepEqual(passwords(await unlock(device)), ['pw-work']);
  assert.equal(await catchUp({ ...ctx, records: recs }, { store: () => undefined }, now), undefined, 'no second rotation');
});

test('[CLI-15] [HED-12] a new kit that ended half-way is carried from the first store, and only once', async () => {
  const { account, r, device, first, ctx } = await twoStores();
  const kit = rp.kitGenerate(random);
  first.setKit(rp.kitBox(kit, r, account), now, random);
  first.commit(random);
  const firstId = JSON.parse(first.head()).store;
  await db.batch(kitFromOps([ctx.storeId], firstId));
  const stores = { store: (x) => (x === firstId ? first : undefined) };
  const recs = await catchUp(ctx, stores, now);
  assert.ok(recs);
  assert.equal(JSON.parse(await db.get('heads', ctx.storeId)).epoch, 2);
  const byKit = rp.Store.openWithKit(await db.get('heads', ctx.storeId), kit, r, account);
  byKit.free();
  // Only the marks are kept: the pending kit for the next sync, and no box in the clear.
  assert.equal(await db.get('meta', `kitfrom:${ctx.storeId}`), undefined);
  assert.equal(await db.get('meta', `kit:${ctx.storeId}`), true);
  assert.deepEqual(passwords(await unlock(device)), ['pw-work']);
  assert.equal(await catchUp({ ...ctx, records: recs }, stores, now), undefined, 'no second rotation');
  // Reject: with the first store not open here, nothing is carried, and the mark stays for when it opens.
  await db.batch(kitFromOps([ctx.storeId], 'elsewhere'));
  assert.equal(await catchUp({ ...ctx, records: recs }, stores, now), undefined);
  assert.equal(await db.get('meta', `kitfrom:${ctx.storeId}`), 'elsewhere');
});

test('[CLI-15] a store the server refuses over its quota or as too large does not stop the others; another error does', async () => {
  const synced = [];
  const refused = await eachStore(['a', 'b', 'c'], async (sid) => {
    if (sid === 'a') throw new SyncError('quota', 507);
    if (sid === 'b') throw new SyncError('too_large', 413);
    synced.push(sid);
  });
  assert.deepEqual([...refused], [['a', 'quota'], ['b', 'too_large']]);
  assert.deepEqual(synced, ['c']);
  const after = [];
  await assert.rejects(eachStore(['a', 'b'], async (sid) => {
    if (sid === 'a') throw new SyncError('busy', 503);
    after.push(sid);
  }), (e) => e.code === 'busy');
  assert.deepEqual(after, []);
});

/** A store that `first`'s devices open, made on another device with its own view of them. */
function madeElsewhere(account, device, devices, kitBox) {
  const w = rp.Store.create(account, 'Made elsewhere', device, 'Laptop', false, kitBox ?? new Uint8Array(), now, random);
  for (const [id, from] of devices) w.carryDevice(from, id, random);
  w.commit(random);
  return w;
}

test('[CLI-15] 5: an accepted store loses a device the open stores do not all list, with a rotation', async () => {
  const { account, device, phone, first, ctx, phoneId } = await twoStores();
  // `first` lists the phone, the open `ctx` store does not: the phone is not the identity's for this device.
  const w = madeElsewhere(account, device, [[phoneId, first]]);
  const recs = new Map();
  const shared = devicesOf(ctx.store).filter((id) => devicesOf(first).includes(id));
  const out = align(w, recs, ctx.store, shared);
  assert.ok(out);
  assert.equal(out.kit, false);
  assert.deepEqual(devicesOf(w), shared);
  const head = w.commit(random);
  assert.equal(JSON.parse(head).epoch, 2, 'removed with a new store key');
  assert.throws(() => rp.Store.open(head, phone), 'the removed device opens nothing written after');
});

test('[CLI-15] 5: an accepted store gets a device every open store lists, and always a new key (AR-P7)', async () => {
  const { account, device, phone, first, phoneId } = await twoStores();
  const w = madeElsewhere(account, device, []);
  assert.equal(align(w, new Map(), first, devicesOf(first)).kit, false);
  assert.deepEqual(devicesOf(w).sort(), devicesOf(first).sort());
  const head = w.commit(random);
  assert.equal(JSON.parse(head).epoch, 2);
  rp.Store.open(head, phone).free();
  // A store that lists exactly the right devices is rekeyed too: whoever made it knows its first key.
  const v = madeElsewhere(account, device, [[phoneId, first]]);
  align(v, new Map(), first, devicesOf(first));
  assert.equal(JSON.parse(v.commit(random)).epoch, 2);
  // One that got a new key here already (a store brought to the current password) is not rekeyed twice.
  assert.ok(align(v, new Map(), first, devicesOf(first), { rekeyed: true }));
  assert.equal(JSON.parse(v.commit(random) ?? v.head()).epoch, 2);
});

test('[CLI-15] 5: a device id listed with other keys than the open stores\' is replaced (AR-P7)', async () => {
  const { account, r, device, phone, first, phoneId } = await twoStores();
  // Another device under the phone's id: listed by id in every open store, but not with these keys.
  // About one auth seed in 256 is unusable ([DEV-5]): then another device half.
  let impostor;
  while (!impostor) {
    try {
      impostor = rp.Device.derive(r, rand(32), account, phone.id);
    } catch (e) {
      if (e.message !== 'bad_key') throw e;
    }
  }
  const other = rp.Store.create(account, 'Other', impostor, 'Phone', false, new Uint8Array(), now, random);
  const w = madeElsewhere(account, device, [[phoneId, other]]);
  rp.Store.open(w.head(), impostor).free();
  align(w, new Map(), first, devicesOf(first));
  const head = w.commit(random);
  assert.deepEqual(JSON.parse(w.body()).devices[phoneId], JSON.parse(first.body()).devices[phoneId]);
  rp.Store.open(head, phone).free();
  assert.throws(() => rp.Store.open(head, impostor), 'the other keys open nothing written after');
});

test('[CLI-15] 5, [KIT-4]: an accepted store with an older kit gets the open store\'s kit; a newer one is refused', async () => {
  const { account, r, device, first } = await twoStores();
  const oldKit = rp.kitGenerate(random);
  const w = madeElsewhere(account, device, [], rp.kitBox(oldKit, r, account));
  // Reject: the open store has no kit, so the kit of the other store is not known here.
  assert.throws(() => align(w, new Map(), first, devicesOf(first)), (e) => e.code === 'newer_kit');
  const newKit = rp.kitGenerate(random);
  first.setKit(rp.kitBox(newKit, r, account), now + 60, random);
  first.commit(random);
  assert.equal(align(w, new Map(), first, devicesOf(first)).kit, true);
  const head = w.commit(random);
  rp.Store.openWithKit(head, newKit, r, account).free();
  assert.throws(() => rp.Store.openWithKit(head, oldKit, r, account), 'the old kit opens nothing written after');
  // Reject: a kit newer than the open store's, before anything changes.
  const v = madeElsewhere(account, device, []);
  v.setKit(rp.kitBox(rp.kitGenerate(random), r, account), now + 600, random);
  v.commit(random);
  const before = v.head();
  assert.throws(() => align(v, new Map(), first, devicesOf(first)), (e) => e.code === 'newer_kit');
  assert.equal(v.commit(random) ?? v.head(), before);
});

test('[CLI-15] 3: a new store waits for an approval or a kit not yet carried into every store', async () => {
  const { first, ctx, phoneId } = await twoStores();
  assert.equal(await pendingMarks([ctx.storeId]), false);
  await db.batch(await carryOps([ctx.storeId], phoneId, JSON.parse(first.head()).store));
  assert.equal(await pendingMarks([ctx.storeId]), true);
  await db.del('meta', `carry:${ctx.storeId}`);
  await db.batch(kitFromOps([ctx.storeId], 'elsewhere'));
  assert.equal(await pendingMarks([ctx.storeId]), true);
  await db.del('meta', `kitfrom:${ctx.storeId}`);
  assert.equal(await pendingMarks([ctx.storeId]), false);
});

test('[CLI-15] 1, [SRV-4]: a removal in a store refused over its quota reaches the server and keeps its mark', async () => {
  const { account, device, ctx, phoneId } = await twoStores();
  await db.put('meta', `revoke:${ctx.storeId}`, [phoneId]);
  const removed = [];
  const api = {
    async call(method, path) {
      if (path === '/challenge') return { challenge: b64(rand(32)) };
      removed.push(path);
      return {};
    },
  };
  const auth = { account, device, origin: 'https://example.test' };
  await finishRevocations(api, ctx.storeId, auth, { keepMarks: true });
  assert.deepEqual(removed, [`/devices/${phoneId}/remove`]);
  assert.deepEqual(await db.get('meta', `revoke:${ctx.storeId}`), [phoneId], 'kept until the rotation is uploaded');
  // A device the store still lists (a rotation that did not land here yet) keeps its mark, so a later sync revokes it (#121).
  await finishRevocations(api, ctx.storeId, auth, { listed: [phoneId] });
  assert.deepEqual(await db.get('meta', `revoke:${ctx.storeId}`), [phoneId], 'kept while the store lists it');
  await finishRevocations(api, ctx.storeId, auth);
  assert.deepEqual(await db.get('meta', `revoke:${ctx.storeId}`), []);
});

test('[UNL-4] recovery takes every store that can be recovered and counts the others (#132)', async () => {
  const { recover, recoveredText } = await import('../src/recover.js');
  const r = rp.seedGenerate(random);
  const account = 'MSWAQRX4DSKWMQ503P8J2NYWB34Q9BT7VJDDPN9NMX72A2NWJ36G';
  const kit = rp.kitGenerate(random);
  const copyOf = (name, withKit = kit) => {
    const s = rp.Store.create(account, name, rp.Device.create(r, rand(32), account, random), 'Lost', false, rp.kitBox(withKit, r, account), now, random);
    const rec = s.putItem(new Uint8Array(), item(name, 'pw'), random);
    const head = s.commit(random);
    s.free();
    return { head: JSON.parse(head), epochs: [], records: [JSON.parse(rec)] };
  };
  const good = copyOf('Good');
  const incomplete = { ...copyOf('Incomplete'), records: [] };
  const forged = copyOf('Forged');
  forged.head.rev += 1;
  const otherKit = copyOf('Other kit', rp.kitGenerate(random));
  const refused = copyOf('Refused');
  const last = copyOf('Last');
  const sent = [];
  const api = {
    call: async (method, path) => {
      if (path.endsWith(refused.head.store)) throw new SyncError('quota', 507);
      sent.push(path);
      return {};
    },
  };
  const device = rp.Device.create(r, rand(32), account, random);
  const how = { device, account, label: 'New', kit, r };
  const done = await recover(rp, api, [incomplete, forged, otherKit, refused, good, last], how, random);
  assert.deepEqual(done, { n: 2, other: 1, failed: 3 });
  assert.deepEqual(sent, [good, last].map((c) => `/stores/${c.head.store}`));
  for (const c of [good, last]) {
    const s = rp.Store.open(await db.get('heads', c.head.store), device);
    assert.equal(JSON.parse(s.read(await db.get('records', `${c.head.store}/${c.records[0].id}`))).type, 'login');
  }
  for (const c of [incomplete, forged, otherKit, refused]) assert.equal(await db.get('heads', c.head.store), undefined);
  assert.match(recoveredText(done, 'this kit'), /^Recovered 2 stores\. 1 store did not open with this kit\. 3 stores could not/);

  // None at all is a failure that says why; without an answer from the server the recovery ends.
  assert.throws(() => recoveredText({ n: 0, other: 0, failed: 1 }, 'this kit'), /^Error: 1 store could not be recovered/);
  const gone = { call: async () => { throw new SyncError('timeout'); } };
  await assert.rejects(recover(rp, gone, [good, last], how, random), (e) => e.code === 'timeout');
});

// [CLI-13]: a new rootpass starts only where the identity has none, and a refused start takes its registration back.
test('a server that holds the identity\'s stores is not claimed for a new one', async () => {
  const { claimServer } = await import('../src/sync.js');
  const account = 'MSWAQRX4DSKWMQ503P8J2NYWB34Q9BT7VJDDPN9NMX72A2NWJ36G';
  const device = rp.Device.create(rand(32), rand(32), account, random);
  const at = (stores, mode, devices) => {
    const calls = [];
    const api = {
      origin: 'https://sync.example',
      call: async (method, path) => {
        calls.push(`${method} ${path}`);
        if (path === '/challenge') return { challenge: b64(rand(32)) };
        return { stores, mode, devices };
      },
    };
    return { calls, run: () => claimServer(api, { account, device }) };
  };
  const removal = `POST /devices/${b64(device.id)}/remove`;
  for (const free of [at([], 'copy', [{}, {}]), at([], 'direct', [{}])]) {
    await free.run();
    assert.ok(!free.calls.includes(removal));
  }
  for (const taken of [at([{}], 'copy', [{}]), at([], 'direct', [{}, {}])]) {
    await assert.rejects(taken.run(), /already has a Rootpass/);
    assert.ok(taken.calls.includes(removal));
  }
});
