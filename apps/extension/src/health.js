// Password health ([FLD-9]): weak, reused and old passwords of logins, computed on this device only from the decrypted
// items it already holds; nothing is sent anywhere. Breached passwords come from breach.js, and only when the user
// starts that check ([BRE-1]).

/** A password with fewer estimated bits than this is weak. A generated 16-character password has about 100. */
export const WEAK_BITS = 60;

/** A password not changed for this many days is old. */
export const OLD_DAYS = 365;

// The most common passwords and the words they are built from; a password that is one of them with digits or symbols
// around it is weak whatever its length.
const COMMON = new Set(`password passw0rd p@ssw0rd p@ssword qwerty qwertyuiop asdf asdfgh asdfghjkl zxcvbn zxcvbnm
  letmein welcome admin administrator login root master secret iloveyou monkey dragon football baseball sunshine
  princess shadow superman batman trustno1 starwars whatever freedom hello abc abcdef abcdefg qazwsx changeme default
  summer winter spring autumn lösenord losenord hejsan sommar vinter`.split(/\s+/));

// A character's class and the class's size.
function charClass(ch) {
  if (/[a-z]/.test(ch)) return ['lower', 26];
  if (/[A-Z]/.test(ch)) return ['upper', 26];
  if (/[0-9]/.test(ch)) return ['digit', 10];
  if (/[\x20-\x7e]/.test(ch)) return ['symbol', 33];
  return ['other', 100];
}

/**
 * Estimated strength in bits: each character adds log2 of the size of the character classes the password uses, a
 * character that repeats or continues a sequence (`aaa`, `abc`, `321`) adds 1 bit, and a common password with digits
 * or symbols around it counts as 10 bits. A rough, conservative estimate, not a guarantee.
 */
export function strengthBits(password) {
  const chars = [...String(password ?? '')];
  if (chars.length === 0) return 0;
  const core = chars.join('').toLowerCase().replace(/^[^a-zåäö]+|[^a-zåäö]+$/g, '');
  if (COMMON.has(core) || COMMON.has(chars.join('').toLowerCase())) return 10;
  const classes = new Map(chars.map(charClass));
  const per = Math.log2([...classes.values()].reduce((a, b) => a + b, 0));
  let bits = per;
  for (let i = 1; i < chars.length; i++) {
    const d = chars[i].codePointAt(0) - chars[i - 1].codePointAt(0);
    bits += Math.abs(d) <= 1 ? 1 : per;
  }
  return bits;
}

/** When a login's password was last changed, in seconds: `password_changed`, else `created` ([FLD-9]). */
export const passwordChanged = (item) =>
  Number.isSafeInteger(item?.fields?.password_changed) ? item.fields.password_changed : item?.created ?? 0;

/**
 * The health of every login with a password: a Map from item id to `{ weak, reused, old, breached }`, where `reused`
 * is how many other logins hold the same password and `breached` how often the password appears in breaches (from the
 * last breach check, [BRE-3]; 0 when not checked or not listed). Logins without problems are left out. `items` is a
 * Map of id to item; `now` is in seconds; `breaches` is the Map the breach check returned.
 */
export function health(items, now, breaches = new Map()) {
  const byPassword = new Map();
  for (const [id, item] of items) {
    const pw = item?.type === 'login' ? item.fields?.password : undefined;
    if (typeof pw !== 'string' || pw === '') continue;
    byPassword.set(pw, [...(byPassword.get(pw) ?? []), id]);
  }
  const out = new Map();
  for (const [pw, ids] of byPassword) {
    const weak = strengthBits(pw) < WEAK_BITS;
    for (const id of ids) {
      const old = now - passwordChanged(items.get(id)) > OLD_DAYS * 86400;
      const reused = ids.length - 1;
      const breached = breaches.get(id) ?? 0;
      if (weak || reused || old || breached) out.set(id, { weak, reused, old, breached });
    }
  }
  return out;
}

/** The problems of one login as short labels for the list and the editor. */
export function healthLabels(h) {
  if (!h) return [];
  return [
    h.breached > 0 && (h.breached === 1 ? 'Found in a data breach' : `Found ${h.breached.toLocaleString('en')} times in data breaches`),
    h.weak && 'Weak password',
    h.reused && `Reused in ${h.reused} other login${h.reused === 1 ? '' : 's'}`,
    h.old && `Not changed for over ${OLD_DAYS / 365 === 1 ? 'a year' : `${OLD_DAYS} days`}`,
  ].filter(Boolean);
}

/** Whether a login's health matches a list filter: `health:weak`, `health:reused`, `health:old` or `health:breached`. */
export const inHealthFilter = (h, filter) =>
  !!h && ((filter === 'health:weak' && h.weak) || (filter === 'health:reused' && h.reused > 0) ||
    (filter === 'health:old' && h.old) || (filter === 'health:breached' && h.breached > 0));
