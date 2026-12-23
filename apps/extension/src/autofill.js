// Autofill ([CLI-5], [ITM-4]). The extension has no standing content script and no host permissions: a fill runs only
// after the user picks an item in the popup (or opens it with the keyboard shortcut), through activeTab, in the top
// frame (a login or code also in a frame of the same origin), and only if the page's origin still matches the item's
// address. The origin is the document's own (`self.origin`), so a sandboxed document, whose origin is opaque, is never
// filled although its URL is the site's.

/** The origin of an http(s) URL, or undefined. */
export function originOf(url) {
  try {
    const u = new URL(url);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.origin : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Whether a login item may fill a page at `pageUrl` ([ITM-4]). `origin` matches scheme, host and port exactly. `site`
 * also matches any https page with the same registrable domain, by `siteOf`, the core's (the Public Suffix List it
 * ships); without `siteOf`, or for a host with no registrable domain, `site` is treated as `origin` (stricter). An http
 * page matches only an http address, because the scheme is part of the origin.
 */
export function itemMatches(item, pageUrl, siteOf) {
  const page = originOf(pageUrl);
  if (!page || item?.type !== 'login' || !Array.isArray(item.fields?.urls)) return false;
  const pageSite = siteOf ? siteOf(page) : undefined;
  return item.fields.urls.some((u) => {
    if (typeof u?.url !== 'string') return false;
    const o = originOf(u.url);
    if (o === page) return true;
    return u.match === 'site' && pageSite !== undefined && o !== undefined && siteOf(o) === pageSite;
  });
}

/**
 * Runs in the page's isolated world through chrome.scripting, so it must be self-contained. Fills the first visible
 * password field and the visible text or email field before it, and returns 'ok', 'origin' or 'no_field'. Like every
 * fill here it acts only in a frame of `expectedOrigin` whose ancestors are all of that origin too: the top frame or a
 * same-origin frame in it, never a frame inside another site's frame ([CLI-5]).
 */
export function fillPage(expectedOrigin, username, password) {
  if (self.origin !== expectedOrigin || location.origin !== expectedOrigin || [...location.ancestorOrigins].some((o) => o !== expectedOrigin)) return 'origin';
  // Visible ([CLI-5]): rendered with its ancestors (no display none, visibility hidden or opacity 0 on the way up), at
  // least 4 by 4 pixels, inside the viewport once scrolled into view, and on top at its centre (not clipped away or
  // covered). The same test is in every page function, since each must be self-contained.
  const visible = (el) => {
    if (!el.checkVisibility({ opacityProperty: true, visibilityProperty: true, contentVisibilityAuto: true })) return false;
    let r = el.getBoundingClientRect();
    if (r.width < 4 || r.height < 4) return false;
    if (r.bottom <= 0 || r.right <= 0 || r.top >= innerHeight || r.left >= innerWidth) {
      el.scrollIntoView({ block: 'nearest', inline: 'nearest' });
      r = el.getBoundingClientRect();
    }
    const x = r.left + r.width / 2;
    const y = r.top + r.height / 2;
    if (x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) return false;
    const hit = document.elementFromPoint(x, y);
    return !!hit && (hit === el || el.contains(hit) || [...(el.labels ?? [])].some((l) => l.contains(hit)))
      && !el.disabled && !el.readOnly;
  };
  const pw = [...document.querySelectorAll('input[type=password]')].filter(visible)[0];
  if (!pw) return 'no_field';
  const scope = pw.form ?? document;
  const user = [...scope.querySelectorAll('input[type=text], input[type=email], input:not([type])')]
    .filter(visible)
    .filter((el) => el.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING)
    .at(-1);
  const set = (el, v) => {
    el.focus();
    el.value = v;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };
  if (user && username) set(user, username);
  set(pw, password);
  return 'ok';
}

/**
 * Runs in the page's isolated world through chrome.scripting, after the user chose Save login in the popup ([CLI-11]).
 * Reads the first visible password field that holds a value and the visible text or email field before it, in the top
 * frame of `expectedOrigin` only. Returns `{ username, password }`, 'origin' or 'no_field'.
 */
export function capturePage(expectedOrigin) {
  if (self.origin !== expectedOrigin || location.origin !== expectedOrigin || location.ancestorOrigins.length > 0) return 'origin';
  // Visible ([CLI-5]): rendered with its ancestors (no display none, visibility hidden or opacity 0 on the way up), at
  // least 4 by 4 pixels, inside the viewport once scrolled into view, and on top at its centre (not clipped away or
  // covered). The same test is in every page function, since each must be self-contained.
  const visible = (el) => {
    if (!el.checkVisibility({ opacityProperty: true, visibilityProperty: true, contentVisibilityAuto: true })) return false;
    let r = el.getBoundingClientRect();
    if (r.width < 4 || r.height < 4) return false;
    if (r.bottom <= 0 || r.right <= 0 || r.top >= innerHeight || r.left >= innerWidth) {
      el.scrollIntoView({ block: 'nearest', inline: 'nearest' });
      r = el.getBoundingClientRect();
    }
    const x = r.left + r.width / 2;
    const y = r.top + r.height / 2;
    if (x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) return false;
    const hit = document.elementFromPoint(x, y);
    return !!hit && (hit === el || el.contains(hit) || [...(el.labels ?? [])].some((l) => l.contains(hit)));
  };
  const pw = [...document.querySelectorAll('input[type=password]')].filter(visible).find((el) => el.value);
  if (!pw) return 'no_field';
  const scope = pw.form ?? document;
  const user = [...scope.querySelectorAll('input[type=text], input[type=email], input:not([type])')]
    .filter(visible)
    .filter((el) => el.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING)
    .at(-1);
  return { username: (user?.value ?? '').trim().slice(0, 256), password: pw.value.slice(0, 1024) };
}

/** How long a login captured for saving waits for the vault page ([CLI-11]). */
export const SAVE_WAIT_MS = 5 * 60 * 1000;

/**
 * What the vault's editor does with a captured login ([CLI-11]): update the password of the login for the same origin
 * and username, or create one. `items` maps ids to decrypted items. Pure; tested in test/autofill.test.mjs.
 */
export function savePlan(items, { origin, username }) {
  for (const [id, it] of items) {
    if (it.type === 'login' && itemMatches(it, `${origin}/`) && (it.fields.username ?? '') === username) return { update: id };
  }
  return { create: true };
}

/**
 * The values a card or identity fills, keyed by HTML autofill token ([CLI-10]). Pure; tested in
 * test/autofill.test.mjs.
 */
export function fieldValues(item) {
  const f = item?.fields ?? {};
  const out = {};
  const put = (k, v) => { if (typeof v === 'string' && v.trim()) out[k] = v.trim(); };
  if (item?.type === 'card') {
    put('cc-name', f.holder);
    put('cc-number', f.number);
    put('cc-csc', f.cvc);
    const m = /^(\d{2})\/(\d{2})$/.exec(f.expiry ?? '');
    if (m) {
      out['cc-exp'] = `${m[1]}/${m[2]}`;
      out['cc-exp-month'] = m[1];
      out['cc-exp-year'] = `20${m[2]}`;
    }
  } else if (item?.type === 'identity') {
    put('name', f.name);
    const parts = (f.name ?? '').trim().split(/\s+/).filter(Boolean);
    if (parts.length > 1) {
      out['given-name'] = parts[0];
      out['family-name'] = parts.slice(1).join(' ');
    }
    put('email', f.email);
    put('tel', f.phone);
    put('street-address', f.address);
    put('address-line1', (f.address ?? '').split('\n')[0]);
    put('bday', f.birthdate);
  }
  return out;
}

/**
 * Runs in the page ([TOT-2], [CLI-5]): fills a one-time code into the visible code field, or into a row of
 * one-character fields. Self-contained. Returns 'ok', 'origin' or 'no_field'.
 */
export function fillCode(expectedOrigin, code) {
  if (self.origin !== expectedOrigin || location.origin !== expectedOrigin || [...location.ancestorOrigins].some((o) => o !== expectedOrigin)) return 'origin';
  // Visible ([CLI-5]): rendered with its ancestors (no display none, visibility hidden or opacity 0 on the way up), at
  // least 4 by 4 pixels, inside the viewport once scrolled into view, and on top at its centre (not clipped away or
  // covered). The same test is in every page function, since each must be self-contained.
  const visible = (el) => {
    if (!el.checkVisibility({ opacityProperty: true, visibilityProperty: true, contentVisibilityAuto: true })) return false;
    let r = el.getBoundingClientRect();
    if (r.width < 4 || r.height < 4) return false;
    if (r.bottom <= 0 || r.right <= 0 || r.top >= innerHeight || r.left >= innerWidth) {
      el.scrollIntoView({ block: 'nearest', inline: 'nearest' });
      r = el.getBoundingClientRect();
    }
    const x = r.left + r.width / 2;
    const y = r.top + r.height / 2;
    if (x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) return false;
    const hit = document.elementFromPoint(x, y);
    return !!hit && (hit === el || el.contains(hit) || [...(el.labels ?? [])].some((l) => l.contains(hit)))
      && !el.disabled && !el.readOnly;
  };
  const set = (el, v) => {
    el.focus();
    el.value = v;
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };
  const inputs = [...document.querySelectorAll('input')].filter(visible)
    .filter((el) => ['text', 'tel', 'number'].includes(el.type));
  const named = (el) => /one.?time|otp|totp|2fa|mfa|two.?factor|verification|auth.?code|security.?code/i
    .test(`${el.name} ${el.id} ${el.getAttribute('aria-label') ?? ''} ${el.placeholder ?? ''}`);
  // The attribute, not `el.autocomplete`: Firefox gives '' there for a token it does not know, as it does this one.
  const marked = (el) => (el.getAttribute('autocomplete') ?? '').toLowerCase().split(/\s+/).includes('one-time-code');
  const single = inputs.find((el) => marked(el) && el.maxLength !== 1)
    ?? inputs.find((el) => named(el) && el.maxLength !== 1);
  if (single) {
    set(single, code);
    return 'ok';
  }
  const boxes = inputs.filter((el) => el.maxLength === 1);
  if (boxes.length === code.length) {
    boxes.forEach((el, i) => set(el, code[i]));
    return 'ok';
  }
  return 'no_field';
}

/**
 * Runs in the page ([CLI-10]): fills card or identity values (keyed by autofill token) into the visible fields of
 * an https page's top frame. A field gets a value by its `autocomplete` token, else by its name, id, label or
 * placeholder; the card number and CVC only into fields identified as such. Self-contained. Returns the number of
 * fields filled, or 'origin'.
 */
export function fillFields(expectedOrigin, values) {
  if (self.origin !== expectedOrigin || location.origin !== expectedOrigin || location.ancestorOrigins.length > 0 || location.protocol !== 'https:') return 'origin';
  // Visible ([CLI-5]): rendered with its ancestors (no display none, visibility hidden or opacity 0 on the way up), at
  // least 4 by 4 pixels, inside the viewport once scrolled into view, and on top at its centre (not clipped away or
  // covered). The same test is in every page function, since each must be self-contained.
  const visible = (el) => {
    if (!el.checkVisibility({ opacityProperty: true, visibilityProperty: true, contentVisibilityAuto: true })) return false;
    let r = el.getBoundingClientRect();
    if (r.width < 4 || r.height < 4) return false;
    if (r.bottom <= 0 || r.right <= 0 || r.top >= innerHeight || r.left >= innerWidth) {
      el.scrollIntoView({ block: 'nearest', inline: 'nearest' });
      r = el.getBoundingClientRect();
    }
    const x = r.left + r.width / 2;
    const y = r.top + r.height / 2;
    if (x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) return false;
    const hit = document.elementFromPoint(x, y);
    return !!hit && (hit === el || el.contains(hit) || [...(el.labels ?? [])].some((l) => l.contains(hit)))
      && !el.disabled && !el.readOnly;
  };
  const NAMES = [
    ['cc-number', /card.?num|cc.?num|cardnumber|kortnummer|(^|\W)pan(\W|$)/i],
    ['cc-csc', /cvc|cvv|csc|security.?code|card.?code/i],
    ['cc-exp-month', /exp.*(month|mm)(\W|$)|(month|mm).*exp|^mm$/i],
    ['cc-exp-year', /exp.*(year|yy)|(year|yy).*exp|^yy(yy)?$/i],
    ['cc-exp', /expir|exp.?date|valid.?thru|mm.?\/.?yy/i],
    ['cc-name', /card.?holder|name.?on.?card|cc.?name|holder/i],
    ['email', /e.?mail/i],
    ['tel', /phone|tel(\W|$)|mobile/i],
    ['given-name', /first.?name|given.?name|fname|förnamn/i],
    ['family-name', /last.?name|family.?name|surname|lname|efternamn/i],
    ['street-address', /street|address|adress/i],
    ['bday', /birth|bday|dob/i],
    ['name', /full.?name|^name$|your.?name|namn/i],
  ];
  const tokenOf = (el) => {
    const tokens = (el.getAttribute('autocomplete') ?? '').toLowerCase().split(/\s+/);
    const t = tokens.find((x) => x in values || x === 'address-line1');
    if (t) return t === 'address-line1' && !('address-line1' in values) ? 'street-address' : t;
    // A field that names another autofill purpose is not guessed at.
    if (tokens.some((x) => /^(cc-|name$|given-name|family-name|additional-name|email|tel|street-address|address-|postal-code|country|bday|organization|username|new-password|current-password|one-time-code)/.test(x))) return undefined;
    const label = el.id ? document.querySelector(`label[for="${CSS.escape(el.id)}"]`)?.textContent ?? '' : '';
    const text = `${el.name} ${el.id} ${el.getAttribute('aria-label') ?? ''} ${el.placeholder ?? ''} ${label}`;
    return NAMES.find(([, re]) => re.test(text))?.[0];
  };
  const set = (el, v) => {
    el.focus();
    if (el.tagName === 'SELECT') {
      const want = v.replace(/^0/, '');
      const opt = [...el.options].find((o) => o.value === v || o.value.replace(/^0/, '') === want || o.text.trim() === v
        || (v.length === 4 && (o.value === v.slice(2) || o.text.trim() === v.slice(2))));
      if (!opt) return false;
      el.value = opt.value;
    } else {
      el.value = el.maxLength === 2 && v.length === 4 ? v.slice(2) : v;
    }
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    return true;
  };
  let n = 0;
  const used = new Set();
  for (const el of document.querySelectorAll('input, select, textarea')) {
    if (!visible(el) || ['hidden', 'password', 'checkbox', 'radio', 'submit', 'button', 'file'].includes(el.type)) continue;
    const t = tokenOf(el);
    if (!t || !(t in values) || used.has(t)) continue;
    if (set(el, values[t])) {
      used.add(t);
      n++;
    }
  }
  return n;
}
