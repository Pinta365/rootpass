// Breach check ([BRE-1]–[BRE-3]): only when the user starts it in Password health. For each distinct password of a
// login, the SHA-1 (WebCrypto; this hash serves the other service's protocol only, never rootpass's keys) gives a
// five-character prefix; the Pwned Passwords range of that prefix comes back padded, and the core reads the count of
// the rest of the hash. Only the prefixes leave the device.
import { checkConsent } from './platform.js';

/** Where the ranges come from ([BRE-2]). */
export const RANGE_URL = 'https://api.pwnedpasswords.com/range/';

/** The most a range response may hold, in bytes ([BRE-2]). */
export const RANGE_MAX = 2 * 1024 * 1024;

/** What leaves the device, said next to the action ([BRE-1]). */
export const BREACH_NOTE = 'Checks your passwords against Have I Been Pwned. Only the first 5 characters of a SHA-1 ' +
  'hash of each password, and this device\'s network address, are sent to api.pwnedpasswords.com; no name, address or ' +
  'username. The result stays on this device until it locks.';

/** Fetch one padded range: no cookies, no redirects, at most RANGE_MAX bytes. → the body, or throws a coded error. */
export async function fetchRange(prefix) {
  await checkConsent('breach');
  let r;
  try {
    r = await fetch(RANGE_URL + prefix, {
      headers: { 'Add-Padding': 'true' }, credentials: 'omit', redirect: 'error', cache: 'no-store',
      referrerPolicy: 'no-referrer',
    });
  } catch {
    throw Object.assign(new Error('fetch_failed'), { code: 'fetch_failed' });
  }
  if (!r.ok) throw Object.assign(new Error('fetch_failed'), { code: 'fetch_failed' });
  const reader = r.body.getReader();
  const parts = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > RANGE_MAX) {
      await reader.cancel().catch(() => {});
      throw Object.assign(new Error('too_large'), { code: 'too_large' });
    }
    parts.push(value);
  }
  const all = new Uint8Array(size);
  let at = 0;
  for (const p of parts) {
    all.set(p, at);
    at += p.length;
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(all);
}

/**
 * Check the passwords of the logins in `items` (a Map of id to item). → a Map from item id to how often its password
 * appears in breaches (0: not listed). One request per distinct prefix, one at a time; any failure throws, so a failed
 * check is never taken for "not breached" ([BRE-3]). `range(prefix)` fetches a range (tests pass their own).
 */
export async function checkBreaches(core, items, range = fetchRange) {
  const byPassword = new Map();
  for (const [id, item] of items) {
    const pw = item?.type === 'login' ? item.fields?.password : undefined;
    if (typeof pw !== 'string' || pw === '') continue;
    byPassword.set(pw, [...(byPassword.get(pw) ?? []), id]);
  }
  const byPrefix = new Map();
  for (const [pw, ids] of byPassword) {
    const bytes = new TextEncoder().encode(pw);
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-1', bytes));
    bytes.fill(0);
    const [prefix, suffix] = core.breachSplit(digest);
    digest.fill(0);
    byPrefix.set(prefix, [...(byPrefix.get(prefix) ?? []), { suffix, ids }]);
  }
  const out = new Map();
  for (const [prefix, list] of byPrefix) {
    const body = await range(prefix);
    for (const { suffix, ids } of list) {
      const n = core.breachCount(body, suffix);
      for (const id of ids) out.set(id, n);
    }
  }
  return out;
}
