// What an unlock needs beyond the passkey: whether the password is due ([RC-6], [UNL-3]), and whether the toolbar popup
// may unlock by itself or has to leave it to the vault page ([CLI-5]).
import * as db from './db.js';
import { compareLogs, fetchLog } from './rootcard-client.js';
import { REENTRY_DAYS, passwordReason } from './instance.js';
import { isPassword } from './s1.js';

const now = () => Math.floor(Date.now() / 1000);

/**
 * [RC-6], [UNL-3]: why this unlock needs the password, or undefined. Online, a rootcard identity's log is fetched from
 * its home and compared with the one this device confirmed; offline, only the interval applies. A home that has not
 * answered after `wait` milliseconds, if given, counts as offline.
 */
export async function passwordDue(core, { wait } = {}) {
  const meta = await db.get('meta', 'device');
  if (meta?.strict) return undefined; // strict mode asks every time anyway
  const identity = await db.get('meta', 'identity');
  const confirmed = await db.get('meta', 'rootcard');
  if (isPassword(core, meta.account)) {
    // [PW-6], [PW-7]: no instance and no log; only the interval, which keeps the password in the user's memory.
    return confirmed?.at !== undefined && now() - confirmed.at <= REENTRY_DAYS * 86400 ? undefined : 'interval';
  }
  let relation;
  let instance;
  const check = (async () => {
    const fresh = await fetchLog({ base: identity.home, account: identity.account });
    const how = confirmed?.events ? await compareLogs(confirmed.events, fresh.events) : undefined;
    return { how, hash: fresh.state.instance?.hash };
  })().catch(() => undefined); // offline or the home is unreachable: [UNL-1] step 3 applies only when online
  const late = wait === undefined ? [] : [new Promise((r) => setTimeout(r, wait))];
  const got = await Promise.race([check, ...late]);
  if (got) {
    relation = got.how;
    instance = got.hash;
  }
  return passwordReason({ confirmed, relation, instance, now: now() });
}

/** The popup unlocks by itself only this long after the last sync: the vault page is what syncs ([CLI-8]). */
export const SYNC_FRESH_S = 24 * 60 * 60;

const holds = (v) => v !== undefined && v !== null && v !== false && (typeof v !== 'object' || Object.keys(v).length > 0);

/**
 * Whether an unlock has to happen in the vault page, from the `meta` table (`marks`, a Map) and the time: a password is
 * asked for each time ([UNL-2]), a master password change is under way ([PW-9]), a device change waits to be finished
 * ([CLI-15] 4), or, with sync on, changes wait to be sent or the last sync is not recent. Pure.
 */
export function vaultNeeded(marks, at) {
  const device = marks.get('device');
  if (!device || device.strict || !device.cache || marks.has('change')) return true;
  const sync = marks.get('sync');
  const on = !!sync?.registered;
  // Directly between devices, only an unlocked vault page is reached by the others ([PER-4]).
  if (on && (sync.mode === 'direct' || !(at - (marks.get('synced') ?? 0) <= SYNC_FRESH_S))) return true;
  for (const [key, value] of marks) {
    if (/^(carry|revoke|kit|kitfrom):/.test(key) && holds(value)) return true;
    if (on && key.startsWith('dirty:') && holds(value)) return true;
  }
  return false;
}

/** The `meta` table as a Map, for [`vaultNeeded`]. */
export async function readMarks() {
  const keys = await db.keys('meta');
  return new Map(await Promise.all(keys.map(async (k) => [k, await db.get('meta', k)])));
}
