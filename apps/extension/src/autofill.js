// Autofill ([CLI-5], [ITM-4]). The extension has no standing content script and no host permissions: a fill runs only
// after the user picks an item in the popup (or opens it with the keyboard shortcut), through activeTab, in the top
// frame, and only if the page's origin still matches the item's address.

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
 * needs the Public Suffix List, which the extension does not ship yet, so it is treated as `origin` (stricter). An
 * http page matches only an http address, because the scheme is part of the origin.
 */
export function itemMatches(item, pageUrl) {
  const page = originOf(pageUrl);
  if (!page || item?.type !== 'login' || !Array.isArray(item.fields?.urls)) return false;
  return item.fields.urls.some((u) => typeof u?.url === 'string' && originOf(u.url) === page);
}

/**
 * Runs in the page's isolated world through chrome.scripting, so it must be self-contained. Fills the first visible
 * password field and the visible text or email field before it, and returns 'ok', 'origin' or 'no_field'.
 */
export function fillPage(expectedOrigin, username, password) {
  if (window.top !== window || location.origin !== expectedOrigin) return 'origin';
  const visible = (el) => {
    const r = el.getBoundingClientRect();
    const cs = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && cs.visibility !== 'hidden' && cs.display !== 'none' && Number(cs.opacity) > 0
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
