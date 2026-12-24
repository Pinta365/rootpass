// Answers to the popup's autofill questions ([CLI-5], [CLI-10], [TOT-2]), from decrypted items. Used by the vault page
// and by the keeper. A secret is released only for an item that matches the page; cards and identities only on https.
import { fieldValues, itemMatches, originOf } from './autofill.js';
import { compare } from './items.js';
import { totpCode } from './totp.js';

/**
 * Whether a message comes from this extension's own documents: not a content script (which runs in a web page's tab
 * and origin), not another extension. The service worker reports no `origin`, so its URL is checked instead.
 */
export const ownPage = (sender) => sender.id === chrome.runtime.id
  && (sender.origin ?? new URL(sender.url ?? 'about:blank').origin) === location.origin;

/** The kinds of question the popup asks. */
export const ASKS = ['open', 'matches', 'secret', 'code', 'others', 'fields'];

/** Autolock after this long without use ([CLI-3]). */
export const IDLE_MS = 5 * 60 * 1000;

const now = () => Math.floor(Date.now() / 1000);

/** The answer to `msg`, or undefined when there is none. `items` maps item ids to decrypted items. */
export async function answer({ core, items, msg }) {
  // [ITM-4]: whole-site addresses match by the core's Public Suffix List.
  const siteOf = core?.siteOf ? (o) => core.siteOf(o) : undefined;
  // Whether anything is unlocked: an answer at all says so, and a locked Rootpass gives none.
  if (msg?.kind === 'open') return true;
  if (msg?.kind === 'matches' && originOf(msg.url)) {
    return [...items].filter(([, it]) => itemMatches(it, msg.url, siteOf)).sort(([, a], [, b]) => compare(a, b))
      .map(([id, it]) => ({ id, title: it.fields.title, username: it.fields.username ?? '', totp: !!it.fields.totp }));
  }
  if (msg?.kind === 'secret') {
    const it = items.get(msg.id);
    if (!it || !itemMatches(it, msg.url, siteOf)) return undefined;
    return { username: it.fields.username ?? '', password: it.fields.password ?? '' };
  }
  if (msg?.kind === 'code') {
    // [TOT-2]: a code only for a login that matches the page.
    const it = items.get(msg.id);
    if (!it?.fields.totp || !itemMatches(it, msg.url, siteOf)) return undefined;
    return { code: (await totpCode(core, it.fields.totp, now())).code };
  }
  if (msg?.kind === 'others' && originOf(msg.url)?.startsWith('https:')) {
    // [CLI-10]: cards and identities, for https pages only; titles only until the user picks one.
    return [...items].filter(([, it]) => it.type === 'card' || it.type === 'identity').sort(([, a], [, b]) => compare(a, b))
      .map(([id, it]) => ({ id, type: it.type, title: it.fields.title }));
  }
  if (msg?.kind === 'fields' && originOf(msg.url)?.startsWith('https:')) {
    const it = items.get(msg.id);
    if (!it || (it.type !== 'card' && it.type !== 'identity')) return undefined;
    return fieldValues(it);
  }
  return undefined;
}
