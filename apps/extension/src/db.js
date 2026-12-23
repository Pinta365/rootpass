// Local storage in IndexedDB: everything here is ciphertext or public, except the device's cached R, which is
// encrypted under a key from D ([UNL-1] step 2) and absent in strict mode ([UNL-2]).
const DB = 'rootpass';
const VERSION = 1;
// heads: store id (b64u) → newest verified head; records: [store, item id] → item record;
// epochs: [store, epoch] → epoch record; meta: key → value (device id, pin, rootcard log, settings, cached R).
const STORES = { heads: {}, records: {}, epochs: {}, meta: {} };

function open() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, VERSION);
    req.onupgradeneeded = () => {
      for (const name of Object.keys(STORES)) {
        if (!req.result.objectStoreNames.contains(name)) req.result.createObjectStore(name);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function tx(store, mode, fn) {
  const db = await open();
  return new Promise((resolve, reject) => {
    const t = db.transaction(store, mode);
    const result = fn(t.objectStore(store));
    t.oncomplete = () => resolve(result?.result);
    t.onerror = () => reject(t.error);
  });
}

export const get = (store, key) => tx(store, 'readonly', (s) => s.get(key));
export const put = (store, key, value) => tx(store, 'readwrite', (s) => s.put(value, key));
export const del = (store, key) => tx(store, 'readwrite', (s) => s.delete(key));
export const all = (store) => tx(store, 'readonly', (s) => s.getAll());
export const keys = (store) => tx(store, 'readonly', (s) => s.getAllKeys());

/** Set up means a device and a store: a setup left before its kit was confirmed is started again ([KIT-2]). */
export const isSetUp = async () => !!(await get('meta', 'device')) && (await all('heads')).length > 0;

/**
 * Several writes in one transaction, all or none: `ops` is a list of `['put', store, key, value]` and
 * `['del', store, key]`. A page that ends half-way leaves the tables as they were, so a head is never kept without the
 * records it lists or the changed-item marks that go with it.
 */
export async function batch(ops) {
  if (ops.length === 0) return;
  const db = await open();
  const names = [...new Set(ops.map((o) => o[1]))];
  await new Promise((resolve, reject) => {
    const t = db.transaction(names, 'readwrite');
    for (const [op, store, key, value] of ops) {
      if (op === 'put') t.objectStore(store).put(value, key);
      else t.objectStore(store).delete(key);
    }
    t.oncomplete = () => resolve();
    t.onerror = () => reject(t.error);
    t.onabort = () => reject(t.error);
  });
}
