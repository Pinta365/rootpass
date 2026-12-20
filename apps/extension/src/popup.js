// The toolbar popup. It holds no store: the unlocked vault page, or the keeper after it closes, answers which logins
// match the current tab, and a fill runs only when the user picks one here ([CLI-5], [CLI-10], [TOT-2]), through activeTab in the tab's top frame or a frame of its origin.
import { loadCore } from './core.js';
import { get } from './db.js';
import { ERROR } from './ui.js';
import { capturePage, fillCode, fillFields, fillPage, originOf } from './autofill.js';

const status = document.getElementById('status');
// Messages that report a failure show as an error banner.
new MutationObserver(() => status.classList.toggle('error', ERROR.test(status.textContent))).observe(status, { childList: true });
const list = document.getElementById('matches');
const others = document.getElementById('others');
const openPage = (page) => chrome.tabs.create({ url: chrome.runtime.getURL(`src/${page}`) });

/**
 * The vault in a window of its own, as an app, rather than a tab among the user's pages. An open vault is brought to
 * the front instead of opening a second one.
 */
async function openVault() {
  const url = chrome.runtime.getURL('src/vault.html');
  const [open] = await chrome.runtime.getContexts({ contextTypes: ['TAB'] })
    .then((c) => c.filter((x) => x.documentUrl?.startsWith(url)));
  if (open) {
    await chrome.windows.update(open.windowId, { focused: true });
    await chrome.tabs.update(open.tabId, { active: true });
    return;
  }
  const width = Math.min(1180, screen.availWidth - 40);
  const height = Math.min(820, screen.availHeight - 40);
  await chrome.windows.create({
    url, type: 'popup', width, height,
    left: Math.max(0, Math.round((screen.availWidth - width) / 2)), top: Math.max(0, Math.round((screen.availHeight - height) / 2)),
  });
}
const ask = (msg) => chrome.runtime.sendMessage(msg).catch(() => undefined);

function addButton(text, onClick, cls) {
  const b = document.createElement('button');
  b.textContent = text;
  if (cls) b.className = cls;
  b.addEventListener('click', onClick);
  document.getElementById('actions').append(b);
}

try {
  await loadCore();
  const device = await get('meta', 'device');
  if (!device) {
    status.textContent = 'Not set up yet.';
    addButton('Set up', () => openPage('setup.html'), 'primary');
  } else {
    addButton('Open rootpass', () => openVault().then(() => window.close()), 'primary');
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const origin = originOf(tab?.url ?? '');
    const found = origin ? await ask({ kind: 'matches', url: tab.url }) : undefined;
    // [CLI-5]: the top frame first; if it has no field, the frames of the same origin (the functions refuse others,
    // and activeTab reaches only the tab's own origin). The first frame that filled wins. Saving a login and filling
    // cards and identities stay in the top frame ([CLI-10], [CLI-11]).
    const done = (r) => r === 'ok' || (typeof r === 'object' && r !== null) || (typeof r === 'number' && r > 0);
    const run = async (func, args, { topOnly = false } = {}) => {
      const [top] = await chrome.scripting.executeScript({ target: { tabId: tab.id, frameIds: [0] }, func, args });
      if (topOnly || done(top?.result) || top?.result === 'origin') return top?.result;
      const all = await chrome.scripting.executeScript({ target: { tabId: tab.id, allFrames: true }, func, args })
        .catch(() => []);
      return all.find((f) => f.frameId !== 0 && done(f.result))?.result ?? top?.result;
    };
    if (origin) {
      // [CLI-11]: read the login typed on this page once, and confirm it in the vault's editor.
      addButton('Save login from this page', async () => {
        const got = await run(capturePage, [origin], { topOnly: true }).catch(() => 'origin');
        if (typeof got !== 'object') {
          status.textContent = got === 'no_field' ? 'Type the password on the page first, then save.' : 'The page changed. Try again.';
          return;
        }
        const at = Date.now();
        await chrome.storage.session.set({ save: { origin, username: got.username, password: got.password, at } });
        // The keeper's timer drops it after SAVE_WAIT_MS if no unlocked vault page took it.
        await chrome.runtime.sendMessage({ to: 'background', kind: 'keeper' }).catch(() => {});
        await chrome.runtime.sendMessage({ to: 'keeper', kind: 'save-deadline', at }).catch(() => {});
        // An open vault page takes it at once; otherwise a new one does after unlock.
        await openVault();
        window.close();
      });
    }
    const entry = (target, label, sub, onClick) => {
      const li = document.createElement('li');
      const b = document.createElement('button');
      const s = document.createElement('span');
      s.className = 'sub';
      s.textContent = sub ? ` ${sub}` : '';
      b.append(label, s);
      b.addEventListener('click', onClick);
      li.append(b);
      target.append(li);
      return li;
    };
    if (found === undefined) {
      status.textContent = origin ? 'Locked. Open rootpass and unlock it to fill this page.' : 'Locked.';
    } else {
      status.textContent = found.length === 0 ? `No login for ${origin}.` : `Fill on ${origin}:`;
      for (const m of found) {
        const li = entry(list, m.title, m.username, async () => {
          const secret = await ask({ kind: 'secret', id: m.id, url: tab.url });
          if (!secret) { status.textContent = 'rootpass is locked, or the page changed.'; return; }
          const r = await run(fillPage, [origin, secret.username, secret.password]);
          if (r === 'ok') window.close();
          else status.textContent = r === 'no_field' ? 'No password field on this page.' : 'The page changed. Try again.';
        });
        if (m.totp) {
          const c = document.createElement('button');
          c.className = 'code';
          c.textContent = 'Fill code';
          c.title = 'Fill the one-time code (TOTP)';
          c.addEventListener('click', async () => {
            const got = await ask({ kind: 'code', id: m.id, url: tab.url });
            if (!got) { status.textContent = 'rootpass is locked, or the page changed.'; return; }
            const r = await run(fillCode, [origin, got.code]);
            if (r === 'ok') window.close();
            // No field found: show the code to type, nothing is copied.
            else status.textContent = r === 'no_field' ? `No code field found. The code is ${got.code}.` : 'The page changed. Try again.';
          });
          li.append(c);
        }
      }
      // Cards and identities ([CLI-10]): https pages only, after the user picks one.
      const rest = origin?.startsWith('https:') ? await ask({ kind: 'others', url: tab.url }) : undefined;
      if (rest?.length) {
        document.getElementById('others-title').hidden = false;
        for (const o of rest) {
          entry(others, o.title, o.type === 'card' ? 'card' : 'identity', async () => {
            const values = await ask({ kind: 'fields', id: o.id, url: tab.url });
            if (!values) { status.textContent = 'rootpass is locked.'; return; }
            const r = await run(fillFields, [origin, values], { topOnly: true });
            if (typeof r === 'number' && r > 0) window.close();
            else status.textContent = r === 'origin' ? 'The page changed. Try again.' : 'No matching fields on this page. Payment forms in a frame of another site cannot be filled.';
          });
        }
      }
    }
  }
} catch (e) {
  status.textContent = `The core did not load (${e.message}).`;
  status.className = 'error';
}
