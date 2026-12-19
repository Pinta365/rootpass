// Item types and fields (docs/ITEMS.md). Pure functions, tested in test/items.test.mjs.

/** Field definitions per type ([FLD-2]); `secret` fields are hidden until revealed ([FLD-4]). */
export const TYPES = {
  login: {
    label: 'Login',
    fields: [
      { name: 'username', label: 'Username' },
      { name: 'password', label: 'Password', secret: true, generate: true },
      { name: 'url', label: 'Address', kind: 'url' },
      { name: 'totp', label: 'One-time code (TOTP)', secret: true, kind: 'totp', hint: 'an otpauth:// link or a setup key' },
    ],
  },
  note: { label: 'Note', fields: [] },
  card: {
    label: 'Card',
    fields: [
      { name: 'holder', label: 'Cardholder' },
      { name: 'number', label: 'Number', secret: true, pattern: /^\d{8,19}$/, hint: '8 to 19 digits' },
      { name: 'expiry', label: 'Expiry (MM/YY)', pattern: /^(0[1-9]|1[0-2])\/\d{2}$/, hint: 'MM/YY' },
      { name: 'cvc', label: 'CVC', secret: true, pattern: /^\d{3,4}$/, hint: '3 or 4 digits' },
      { name: 'pin', label: 'PIN', secret: true, pattern: /^\d{4,12}$/, hint: '4 to 12 digits' },
    ],
  },
  identity: {
    label: 'Identity',
    fields: [
      { name: 'name', label: 'Name' },
      { name: 'email', label: 'Email' },
      { name: 'phone', label: 'Phone' },
      { name: 'address', label: 'Address', multiline: true },
      { name: 'birthdate', label: 'Birth date (YYYY-MM-DD)', pattern: /^\d{4}-\d{2}-\d{2}$/, hint: 'YYYY-MM-DD' },
    ],
  },
  ssh_key: {
    label: 'SSH key',
    fields: [
      { name: 'public_key', label: 'Public key', multiline: true, pattern: /^\s*(ssh|ecdsa|sk)-[\w@.-]+ [A-Za-z0-9+/=]+/, hint: 'the one-line form, such as ssh-ed25519 AAAA…' },
      { name: 'private_key', label: 'Private key', secret: true, multiline: true, pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/, hint: 'the whole block from -----BEGIN … PRIVATE KEY-----' },
      { name: 'passphrase', label: 'Passphrase', secret: true },
      { name: 'fingerprint', label: 'Fingerprint' },
    ],
  },
  pki_key: {
    label: 'PKI key and certificate',
    fields: [
      { name: 'certificate', label: 'Certificate', multiline: true, pattern: /-----BEGIN CERTIFICATE-----/, hint: 'a PEM block from -----BEGIN CERTIFICATE-----' },
      { name: 'chain', label: 'Chain', multiline: true, pattern: /-----BEGIN CERTIFICATE-----/, hint: 'PEM certificates' },
      { name: 'private_key', label: 'Private key', secret: true, multiline: true, pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/, hint: 'the whole block from -----BEGIN … PRIVATE KEY-----' },
      { name: 'passphrase', label: 'Passphrase', secret: true },
    ],
  },
};

export const TITLE_MAX = 256;

/** The note field counts as secret only for notes ([FLD-2]). */
export const noteIsSecret = (type) => type === 'note';

/** The address of a login, as written in the form, from its `urls` list ([ITM-4]). */
export const firstUrl = (fields) => (Array.isArray(fields.urls) && typeof fields.urls[0]?.url === 'string' ? fields.urls[0].url : '');

/** Check an address for a login ([ITM-4]): absolute https, or http. Returns the normalized URL or throws. */
export function checkUrl(s) {
  const t = String(s).trim();
  if (!t) throw new Error('The address is empty.');
  // [ITM-4]: an address typed without a scheme ("npmjs.org") means https. "host:8080" is a port, not a scheme.
  const full = /^[a-z][a-z0-9+.-]*:(\/\/|[^0-9])/i.test(t) ? t : `https://${t}`;
  let u;
  try {
    u = new URL(full);
  } catch {
    throw new Error('The address is not a valid URL.');
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') throw new Error('The address must start with https://.');
  if (u.username || u.password) throw new Error('The address must not contain a user name or password.');
  return u.href;
}

/**
 * Build the item to save from form values. `previous` is the decrypted item when editing: its unknown fields and
 * `created` are kept ([FLD-1], [FLD-5]). Throws an Error with a user-facing message on invalid input.
 */
export function buildItem(type, values, now, previous) {
  const def = TYPES[type];
  if (!def) throw new Error('Unknown item type.');
  const title = (values.title ?? '').trim();
  if (!title) throw new Error('A title is required.');
  if (title.length > TITLE_MAX) throw new Error(`The title is longer than ${TITLE_MAX} characters.`);
  const known = new Set(['title', 'note', 'urls', ...def.fields.map((f) => f.name)]);
  const fields = {};
  // Keep what this client does not know ([FLD-1]).
  // A saved edit resolves a conflict copy ([FLD-6]).
  for (const [k, v] of Object.entries(previous?.fields ?? {})) if (!known.has(k) && k !== 'conflict') fields[k] = v;
  fields.title = title;
  for (const f of def.fields) {
    let v = values[f.name] ?? '';
    if (!f.secret && !f.multiline) v = v.trim();
    if (f.name === 'number') v = v.replace(/[\s-]/g, '');
    if (v === '') continue;
    if (f.pattern && !f.pattern.test(v)) throw new Error(`${f.label}: ${f.hint}.`);
    if (f.kind === 'url') {
      const url = checkUrl(v.trim());
      // Keep the match rule and any further addresses of the previous item ([ITM-4]).
      const old = Array.isArray(previous?.fields?.urls) ? previous.fields.urls : [];
      const match = old[0]?.url === url ? old[0].match ?? 'origin' : 'origin';
      fields.urls = [{ url, match }, ...old.slice(1)];
    } else {
      fields[f.name] = v;
    }
  }
  if (!fields.urls && type === 'login' && Array.isArray(previous?.fields?.urls) && previous.fields.urls.length > 1) {
    fields.urls = previous.fields.urls.slice(1);
  }
  if (values.note) fields.note = values.note;
  const item = { ...(previous ?? {}), v: 1, type, created: previous?.created ?? now, modified: now, fields };
  return item;
}

/** Whether an item matches a search string: title, username, email, and address hosts. */
export function matches(item, q) {
  const needle = q.trim().toLowerCase();
  if (!needle) return true;
  const f = item.fields ?? {};
  const hay = [f.title, f.username, f.email, f.name, f.holder];
  if (Array.isArray(f.urls)) {
    for (const u of f.urls) {
      try {
        hay.push(new URL(u.url).host);
      } catch {
        // an unparsable address is not searched
      }
    }
  }
  return hay.some((s) => typeof s === 'string' && s.toLowerCase().includes(needle));
}

/** Sort key: favorites first, then title. */
export const compare = (a, b) =>
  (b.favorite === true) - (a.favorite === true) || (a.fields?.title ?? '').localeCompare(b.fields?.title ?? '');

/** List orders ([FLD-7]): by name (favorites first), newest change first, or newest first. */
export const ORDERS = {
  name: compare,
  modified: (a, b) => (b.modified ?? 0) - (a.modified ?? 0) || compare(a, b),
  created: (a, b) => (b.created ?? 0) - (a.created ?? 0) || compare(a, b),
};

/** An item's dates as text ([FLD-7]): `created` and `modified` are seconds. */
export function datesText(item, locale) {
  const f = (t) => new Date(t * 1000).toLocaleString(locale, { dateStyle: 'medium', timeStyle: 'short' });
  if (!item?.created) return '';
  const created = `Created ${f(item.created)}`;
  return item.modified && item.modified !== item.created ? `${created} · Changed ${f(item.modified)}` : created;
}

/** A conflict copy of the losing version `item` of item `of` ([FLD-6], [CLI-8]). */
export function conflictCopy(item, of) {
  return { ...item, fields: { ...item.fields, conflict: { of, at: item.modified } } };
}

/** Whether an item is a conflict copy ([FLD-6]). */
export const isConflict = (item) => typeof item?.fields?.conflict === 'object' && item.fields.conflict !== null;

/**
 * Fields the editor does not edit but shows read-only, so that imported data is visible ([EXP-5]): further addresses
 * and custom fields ([FLD-3]). Saving an edit keeps them ([FLD-1]).
 */
export function extraFields(item) {
  const f = item?.fields ?? {};
  const out = [];
  if (Array.isArray(f.urls)) {
    for (const u of f.urls.slice(1)) if (typeof u?.url === 'string') out.push({ label: 'Address', value: u.url, secret: false });
  }
  if (Array.isArray(f.custom)) {
    for (const c of f.custom) {
      if (typeof c?.name === 'string' && typeof c?.value === 'string') {
        out.push({ label: c.name, value: c.value, secret: c.secret === true });
      }
    }
  }
  return out;
}
