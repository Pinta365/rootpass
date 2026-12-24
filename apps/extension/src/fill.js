// The list of what Rootpass can fill on one tab, and the fill itself ([CLI-5], [CLI-10], [TOT-2]). The toolbar popup
// shows it, and so does the vault page when the popup opened it to unlock for a page (vault.js): the same list, the same
// rules. A fill runs only when the user picks an entry here, through activeTab in the tab's top frame or a frame of its
// origin; the page functions check the origin again where they run.
import { fillCode, fillFields, fillPage } from './autofill.js';

const DONE = (r) => r === 'ok' || (typeof r === 'object' && r !== null) || (typeof r === 'number' && r > 0);

/**
 * Runs a page function in `tab`. [CLI-5]: the top frame first; if it has no field, the frames of the same origin (the
 * functions refuse others, and activeTab reaches only the tab's own origin). The first frame that filled wins.
 * `topOnly` is for saving a login and for cards and identities, which stay in the top frame ([CLI-10], [CLI-11]).
 */
export async function runInTab(tab, func, args, { topOnly = false } = {}) {
  const [top] = await chrome.scripting.executeScript({ target: { tabId: tab.id, frameIds: [0] }, func, args });
  if (topOnly || DONE(top?.result) || top?.result === 'origin') return top?.result;
  const all = await chrome.scripting.executeScript({ target: { tabId: tab.id, allFrames: true }, func, args })
    .catch(() => []);
  return all.find((f) => f.frameId !== 0 && DONE(f.result))?.result ?? top?.result;
}

/**
 * What the lists call the page: its host (with a port that is not the usual one) where it is https, and the whole
 * origin with a mark where it is not, since a login filled there travels unencrypted.
 */
export function pageName(origin) {
  let url;
  try { url = new URL(origin); } catch { return origin; }
  return url.protocol === 'https:' ? url.host : `${url.origin} (not encrypted)`;
}

function entry(target, label, sub, onClick) {
  const li = document.createElement('li');
  const b = document.createElement('button');
  b.type = 'button';
  const s = document.createElement('span');
  s.className = 'sub';
  s.textContent = sub ? ` ${sub}` : '';
  b.append(label, s);
  b.addEventListener('click', onClick);
  li.append(b);
  target.append(li);
  return li;
}

/**
 * Show the logins that match `tab`, and on an https page the cards and identities, in the lists `logins` and `others`
 * (`othersTitle` is the heading of the second). `ask` puts one of answer.js's questions to whoever holds the unlocked
 * stores, `say` shows a message, and `filled` runs after a fill. Returns false when nobody answered: Rootpass is locked.
 */
export async function showFills({ tab, origin, ask, say, logins, others, othersTitle, filled }) {
  const found = await ask({ kind: 'matches', url: tab.url });
  if (found === undefined) return false;
  logins.replaceChildren();
  others.replaceChildren();
  othersTitle.hidden = true;
  const failed = (text) => { say(text); };
  say(found.length === 0 ? `No login for ${pageName(origin)}.` : `Fill on ${pageName(origin)}:`);
  for (const m of found) {
    const li = entry(logins, m.title, m.username, async () => {
      const secret = await ask({ kind: 'secret', id: m.id, url: tab.url });
      if (!secret) return failed('Rootpass is locked, or the page changed.');
      const r = await runInTab(tab, fillPage, [origin, secret.username, secret.password]).catch(() => 'origin');
      if (r === 'ok') filled();
      else failed(r === 'no_field' ? 'No password field on this page.' : 'The page changed. Try again.');
    });
    if (m.totp) {
      const c = document.createElement('button');
      c.type = 'button';
      c.className = 'code';
      c.textContent = 'Fill code';
      c.title = 'Fill the one-time code (TOTP)';
      c.addEventListener('click', async () => {
        const got = await ask({ kind: 'code', id: m.id, url: tab.url });
        if (!got) return failed('Rootpass is locked, or the page changed.');
        const r = await runInTab(tab, fillCode, [origin, got.code]).catch(() => 'origin');
        if (r === 'ok') filled();
        // No field found: show the code to type, nothing is copied.
        else failed(r === 'no_field' ? `No code field found. The code is ${got.code}.` : 'The page changed. Try again.');
      });
      li.append(c);
    }
  }
  // Cards and identities ([CLI-10]): https pages only, after the user picks one.
  const rest = origin.startsWith('https:') ? await ask({ kind: 'others', url: tab.url }) : undefined;
  if (rest?.length) {
    othersTitle.hidden = false;
    for (const o of rest) {
      entry(others, o.title, o.type === 'card' ? 'card' : 'identity', async () => {
        const values = await ask({ kind: 'fields', id: o.id, url: tab.url });
        if (!values) return failed('Rootpass is locked.');
        const r = await runInTab(tab, fillFields, [origin, values], { topOnly: true }).catch(() => 'origin');
        if (typeof r === 'number' && r > 0) filled();
        else failed(r === 'origin' ? 'The page changed. Try again.' : 'No matching fields on this page. Payment forms in a frame of another site cannot be filled.');
      });
    }
  }
  return true;
}
