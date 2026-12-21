// Item types and fields (docs/ITEMS.md). Pure functions, tested in test/items.test.mjs.

/** Field definitions per type ([FLD-2]); `secret` fields are hidden until revealed ([FLD-4]). */
export const TYPES = {
  login: {
    label: 'Login',
    fields: [
      { name: 'username', label: 'Username' },
      { name: 'password', label: 'Password', secret: true, generate: true },
      { name: 'url', label: 'Addresses', kind: 'url', multiline: true, hint: 'one per line, for example both example.com and www.example.com' },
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

/** The addresses of a login as written in the form, one per line, from its `urls` list ([ITM-4]). */
export const urlLines = (fields) =>
  (Array.isArray(fields.urls) ? fields.urls : []).filter((u) => typeof u?.url === 'string').map(urlLine).join('\n');

/**
 * How an address is written in the editor and shown ([ITM-4]): its URL, or for a whole-site address (`match: "site"`,
 * https only) `*.` and the URL without `https://`, as in `*.example.com/`.
 */
export const urlLine = (u) =>
  (u.match === 'site' && u.url.startsWith('https://') ? `*.${u.url.slice('https://'.length)}` : u.url);

/** Most addresses one login may hold, so that a pasted list stays readable. */
export const URLS_MAX = 32;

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
 * One line of the editor's address field ([ITM-4]): `{ url, match }`. A line starting with `*.` (or `https://*.`) is a
 * whole-site address: it fills on every host of the address's registrable domain, by the Public Suffix List the core
 * ships, and only over https. `siteOf` is the core's `siteOf`; when given, a whole-site address whose host has no
 * registrable domain of its own (an IP address, a public suffix such as `github.io`) is refused. Throws an Error with a
 * user-facing message.
 */
export function parseAddress(line, siteOf) {
  const t = String(line).trim();
  const rest = t.startsWith('*.') ? t.slice(2) : /^https:\/\/\*\./i.test(t) ? `https://${t.slice('https://*.'.length)}` : undefined;
  if (rest === undefined) return { url: checkUrl(t), match: 'origin' };
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(rest) && !/^https:\/\//i.test(rest)) throw new Error('A whole-site address (*.) must be https.');
  const url = checkUrl(rest);
  if (!url.startsWith('https://')) throw new Error('A whole-site address (*.) must be https.');
  if (siteOf && siteOf(new URL(url).origin) === undefined) {
    throw new Error(`${new URL(url).host} is not a site of its own (a public suffix or an IP address); write it without *.`);
  }
  return { url, match: 'site' };
}

/**
 * Build the item to save from form values. `previous` is the decrypted item when editing: its unknown fields and
 * `created` are kept ([FLD-1], [FLD-5]). `custom`, if given, replaces the custom fields ([FLD-3]); otherwise they are
 * kept. `place`, if given, sets `{ folder }` ([FLD-8]): a folder id from the body or empty. A `favorite` flag from an
 * earlier version is dropped. `siteOf`, the core's, checks whole-site addresses ([ITM-4], `parseAddress`). Throws an
 * Error with a user-facing message on invalid input.
 */
export function buildItem(type, values, now, previous, custom, place, siteOf) {
  const def = TYPES[type];
  if (!def) throw new Error('Unknown item type.');
  const title = (values.title ?? '').trim();
  if (!title) throw new Error('A title is required.');
  if (title.length > TITLE_MAX) throw new Error(`The title is longer than ${TITLE_MAX} characters.`);
  const known = new Set(['title', 'note', 'urls', ...def.fields.map((f) => f.name), ...(custom ? ['custom'] : [])]);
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
      // [ITM-4]: one address per line; a line starting with `*.` is a whole-site address, any other an origin.
      const urls = [];
      for (const line of v.split('\n')) {
        if (!line.trim()) continue;
        const a = parseAddress(line, siteOf);
        if (urls.some((u) => u.url === a.url)) continue;
        urls.push(a);
      }
      if (urls.length > URLS_MAX) throw new Error(`At most ${URLS_MAX} addresses.`);
      if (urls.length) fields.urls = urls;
    } else {
      fields[f.name] = v;
    }
  }
  if (custom) {
    const c = checkCustom(custom);
    if (c.length) fields.custom = c;
  }
  if (values.note) fields.note = values.note;
  // [FLD-9]: when the password last changed, for password health.
  delete fields.password_changed;
  if (type === 'login' && fields.password) {
    // An unchanged password keeps its date, or has none and counts from `created`.
    const was = previous?.fields?.password_changed;
    if (previous?.fields?.password !== fields.password) fields.password_changed = now;
    else if (Number.isSafeInteger(was)) fields.password_changed = was;
  }
  const item = { ...(previous ?? {}), v: 1, type, created: previous?.created ?? now, modified: now, fields };
  delete item.favorite; // [FLD-8]: no favorites; earlier versions' flag is dropped on save
  if (place) {
    delete item.folder;
    if (place.folder) item.folder = place.folder;
  }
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

/** Whether an item is in the list filter `filter`: '' for all, or a folder id ([FLD-8]). */
export const inFilter = (item, filter) =>
  !filter || item.folder === filter;

/** Sort key: title. */
export const compare = (a, b) =>
  (a.fields?.title ?? '').localeCompare(b.fields?.title ?? '');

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

/** Most custom fields one item holds, and the longest name ([FLD-3]). */
export const CUSTOM_MAX = 64;
export const CUSTOM_NAME_MAX = 256;

/** An item's custom fields ([FLD-3]) as the editor shows them; entries that do not fit the schema are left out. */
export function customFields(item) {
  const c = item?.fields?.custom;
  if (!Array.isArray(c)) return [];
  return c.filter((x) => typeof x?.name === 'string' && typeof x?.value === 'string')
    .map((x) => ({ name: x.name, value: x.value, secret: x.secret === true }));
}

/** Check and normalize the editor's custom fields ([FLD-3]): rows without a name and value are dropped. */
export function checkCustom(rows) {
  const out = [];
  for (const r of rows) {
    const name = String(r.name ?? '').trim();
    const value = String(r.value ?? '');
    if (!name && !value) continue;
    if (!name) throw new Error('A custom field needs a name.');
    if (name.length > CUSTOM_NAME_MAX) throw new Error(`A custom field name is longer than ${CUSTOM_NAME_MAX} characters.`);
    out.push(r.secret ? { name, value, secret: true } : { name, value });
  }
  if (out.length > CUSTOM_MAX) throw new Error(`At most ${CUSTOM_MAX} custom fields.`);
  return out;
}

/**
 * Move an item to folder `folder` ('' for none) as part of a batch ([FLD-10]). `folders` is the body's folder map.
 * Returns the item to write, or null when it is already there. Throws when the folder is not in the body.
 */
export function moveTo(item, folder, folders, now) {
  if (folder && !Object.hasOwn(folders ?? {}, folder)) throw new Error('That folder no longer exists.');
  // A folder that is not in the body reads as none ([FLD-8]).
  const current = item.folder && Object.hasOwn(folders ?? {}, item.folder) ? item.folder : '';
  if (current === folder && (folder || item.folder === undefined)) return null;
  const out = { ...item, modified: now };
  delete out.favorite; // [FLD-8]
  delete out.folder;
  if (folder) out.folder = folder;
  return out;
}

/** The first address host of a login, without `www.`, or undefined. */
export function firstHost(item) {
  const urls = item?.fields?.urls;
  if (!Array.isArray(urls)) return undefined;
  for (const u of urls) {
    const href = linkFor(u?.url);
    if (href) return new URL(href).hostname.replace(/^www\./, '');
  }
  return undefined;
}

/**
 * The list's second line for an item: what tells two items apart, never a secret ([FLD-4]). A login shows its
 * username or its first host; other types their non-secret name field.
 */
export function subtitle(item) {
  const f = item?.fields ?? {};
  const s = (v) => (typeof v === 'string' && v.trim() ? v.trim() : undefined);
  switch (item?.type) {
    case 'login': return s(f.username) ?? firstHost(item) ?? '';
    case 'card': return s(f.holder) ?? '';
    case 'identity': return s(f.email) ?? s(f.name) ?? '';
    case 'ssh_key': return s(f.fingerprint) ?? '';
    default: return '';
  }
}

/**
 * The tile before an item in the list ([ITM-5]: drawn locally, nothing is loaded): the first letter of the title,
 * or of the host, and a hue from the title so that the same item always has the same colour.
 */
export function avatarFor(item) {
  const title = (typeof item?.fields?.title === 'string' && item.fields.title.trim()) || firstHost(item) || '?';
  const letter = [...title][0].toUpperCase();
  let h = 0;
  for (const c of title.toLowerCase()) h = (h * 31 + c.codePointAt(0)) % 360;
  return { letter, hue: h };
}

/**
 * An address as a link the user may open ([ITM-5]): only http and https, without user info; anything else is shown
 * as text. Returns the normalized href or undefined.
 */
export function linkFor(url) {
  if (typeof url !== 'string') return undefined;
  try {
    const u = new URL(url);
    if ((u.protocol !== 'https:' && u.protocol !== 'http:') || u.username || u.password) return undefined;
    return u.href;
  } catch {
    return undefined;
  }
}
