// Sync against a server that misbehaves ([HED-11], [SRV-7], T-P5): the real sync.js and the WASM core, with an
// in-memory stand-in for IndexedDB. Run scripts/build-wasm.sh and scripts/vendor-rootcard.sh first.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';

// The part of IndexedDB that src/db.js uses: named object stores with get, put, delete and getAll (in key order).
const tables = new Map();
globalThis.indexedDB = {
  open() {
    const req = {};
    queueMicrotask(() => {
      req.result = {
        objectStoreNames: { contains: (name) => tables.has(name) },
        createObjectStore: (name) => tables.set(name, new Map()),
        transaction: (name) => {
          const t = {
            objectStore: () => ({
              get: (key) => ({ result: tables.get(name).get(key) }),
              put: (value, key) => ({ result: tables.get(name).set(key, structuredClone(value)) && undefined }),
              delete: (key) => ({ result: tables.get(name).delete(key) && undefined }),
              getAll: () => ({ result: [...tables.get(name).entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([, v]) => v) }),
            }),
          };
          queueMicrotask(() => t.oncomplete?.());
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
const { SyncError, syncStore, markDirty } = await import('../src/sync.js');
const { canonicalString } = await import('../src/vendor/rootcard/src/index.js');

const random = (buf) => webcrypto.getRandomValues(buf);
const rand = (n) => webcrypto.getRandomValues(new Uint8Array(n));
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
  return { ctx, device, ...honest.state() };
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
