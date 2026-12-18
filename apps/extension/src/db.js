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
