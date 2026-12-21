// A master password change (SPEC §3.2): what this device does next, decided from the open store's `seed`, the pin of
// the keys that opened its entry and the change record ([PW-9]). Pure, so that every case is tested on its own.

/** Constant-time equality of two byte arrays ([CLI-7]). */
export function equal(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let x = 0;
  for (let i = 0; i < a.length; i++) x |= a[i] ^ b[i];
  return x === 0;
}

/**
 * The next step of a password identity's device ([PW-10]–[PW-13]). `seed` is the store's `pin(R)`, `mine` the pin of
 * the keys that opened this device's entry, `rec` the change record's pins `{ old, new, kit, done }` or undefined.
 * - `none`: nothing to do;
 * - `change`: write the password head ([PW-10]) on this device, which made the change;
 * - `rekey`: write this device's rekey head ([PW-11]) to the record's new password;
 * - `finish`: the store lists this device's new keys; complete the change once the head is agreed ([PW-12]);
 * - `lost`: another change reached the store first ([PW-13]); drop the record, then ask;
 * - `ask`: the password was changed elsewhere; ask the user for the new one ([PW-11]);
 * - `drop`: a record that no longer applies.
 */
export function nextStep({ seed, mine, rec }) {
  if (!seed) return 'none';
  if (rec && !rec.done) {
    if (equal(seed, rec.old)) return rec.kit && equal(mine, rec.old) ? 'change' : 'drop';
    if (equal(seed, rec.new)) return equal(mine, rec.new) ? 'finish' : 'rekey';
    return 'lost';
  }
  // [CLI-15] 4: a store brought to the new password after this change completed still lists this device's old keys.
  if (rec && equal(seed, rec.new) && !equal(mine, rec.new)) return 'rekey';
  return equal(mine, seed) ? 'none' : 'ask';
}

/** Days a device keeps its old half after a change completed ([PW-12], the re-entry interval [UNL-3]). */
export const KEEP_OLD_DAYS = 30;

/**
 * [CLI-15] 4: the next step over several stores, from each store's [`nextStep`]. A change or rekey goes to every store
 * that still needs it, so those come first; another change that won anywhere ends this one ([PW-13]); the change is
 * finished only once every store lists the new keys, and a record is dropped only when no store needs it. A store that
 * has not received the change yet (`drop` beside `finish`) waits for sync.
 */
export function storesStep(steps) {
  for (const s of ['lost', 'change', 'rekey']) if (steps.includes(s)) return s;
  if (steps.length > 0 && steps.every((s) => s === 'finish')) return 'finish';
  if (steps.length > 0 && steps.every((s) => s === 'drop')) return 'drop';
  if (steps.includes('finish') || steps.includes('drop')) return 'none';
  return steps.includes('ask') ? 'ask' : 'none';
}
