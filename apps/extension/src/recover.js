// Recovery with the emergency kit ([UNL-4]): each store of a copy on its own, so that one that cannot be recovered does
// not keep the user from the others.
import { canonicalString } from './vendor/rootcard/src/index.js';
import { unb64 } from './device.js';
import { SyncError } from './sync.js';
import * as db from './db.js';

const now = () => Math.floor(Date.now() / 1000);

/** Check a copy and open it with the kit: the open store and its item records. Nothing is written. */
function openCopy(core, copy, { kit, r, account }) {
  const head = canonicalString(copy.head);
  const sid = copy.head.store;
  core.verifyHead(head, '', canonicalString(copy.epochs), account, unb64(sid)); // first contact ([HED-2])
  const store = core.Store.openWithKit(head, kit, r, account);
  try {
    const listed = JSON.parse(store.body()).items;
    const records = new Map();
    for (const rec of copy.records) {
      if (!listed[rec.id]) continue;
      const c = canonicalString(rec);
      store.read(c); // [HED-11]
      records.set(rec.id, c);
    }
    if (records.size !== Object.keys(listed).length) throw new Error('incomplete');
    return { sid, store, records };
  } catch (e) {
    store.free();
    throw e;
  }
}

/**
 * Open every store of `copies` (`{head, epochs, records}` from the server or an export file) with the kit, enroll this
 * device in it ([ENR-4]) and, with a server, upload the new head. Returns how many were recovered (`n`), had another kit
 * (`other`), and were damaged, incomplete or refused by the server (`failed`). Losing the server ends the recovery.
 */
export async function recover(core, api, copies, { device, account, label, kit, r }, random) {
  let n = 0;
  let other = 0;
  let failed = 0;
  for (const copy of copies) {
    let opened;
    try {
      opened = openCopy(core, copy, { kit, r, account });
    } catch (e) {
      // A store without a kit, or with another kit ([KIT-4]); anything else is a copy that fails its checks.
      if (e.message === 'not_enrolled' || e.message === 'unlock_failed') other++;
      else failed++;
      continue;
    }
    const { sid, store, records } = opened;
    let next;
    try {
      // Enroll this device as after an approval, without an approver ([ENR-4]: `by` empty after a kit unlock).
      const t = core.enrollmentCode(random);
      store.addDevice(t, device.enrollmentRequest(t, account, label, false, random), new Uint8Array(), now(), random);
      t.fill(0);
      next = store.commit(random);
      if (api) await api.call('PUT', `/stores/${sid}`, { head: JSON.parse(next), present: [...records.keys()], records: [] });
    } catch (e) {
      // The server's answer about this store; without an answer, or signed out, no other store would get further.
      if (!(e instanceof SyncError) || !e.status || e.code === 'unauthorized') throw e;
      failed++;
      continue;
    } finally {
      store.free();
    }
    if (api) await db.put('meta', `base:${sid}`, next);
    for (const [id, c] of records) await db.put('records', `${sid}/${id}`, c);
    await db.put('epochs', sid, JSON.parse(core.chainEpochs(next, JSON.stringify(copy.epochs)))); // [ROT-5]
    await db.put('meta', `dirty:${sid}`, {});
    await db.put('heads', sid, next);
    n++;
  }
  return { n, other, failed };
}

/** What the user is told after a recovery; throws when no store was recovered. `opens`: what should have opened it. */
export function recoveredText({ n, other, failed }, opens) {
  const stores = (k) => `${k} store${k === 1 ? '' : 's'}`;
  const notes = [];
  if (other > 0) notes.push(`${stores(other)} did not open with ${opens}.`);
  if (failed > 0) {
    notes.push(`${stores(failed)} could not be recovered: the copy is damaged or incomplete, or the server refused it. `
      + 'Keep the kit and any export file, and try another copy.');
  }
  if (n === 0) throw new Error(notes.length > 0 ? notes.join(' ') : 'There is no store in that copy.');
  return [`Recovered ${stores(n)}.`, ...notes, 'Open Rootpass and remove the lost devices under Settings → Devices.'].join(' ');
}
