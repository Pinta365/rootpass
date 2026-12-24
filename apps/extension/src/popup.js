// The toolbar popup. It holds no store: the unlocked vault page, or the keeper after it closes, answers which logins
// match the current tab, and a fill runs only when the user picks one here ([CLI-5], [CLI-10], [TOT-2]), through activeTab in the tab's top frame or a frame of its origin.
// While Rootpass is locked the popup offers one thing: Unlock. A passkey cannot be asked for here, since Firefox closes
// a popup when the passkey dialog opens (bug 2026687), so the vault page unlocks, in a small window that then shows the
// same list for this tab (fill.js).
import { loadCore } from './core.js';
import { isSetUp } from './db.js';
import { isPrivate } from './platform.js';
import { ERROR, openVault } from './ui.js';
import { capturePage, originOf } from './autofill.js';
import { runInTab, showFills } from './fill.js';

const status = document.getElementById('status');
// Messages that report a failure show as an error banner.
new MutationObserver(() => status.classList.toggle('error', ERROR.test(status.textContent))).observe(status, { childList: true });
const openPage = (page) => {
  const url = chrome.runtime.getURL(`src/${page}`);
  return isPrivate() ? chrome.windows.create({ url, incognito: false }) : chrome.tabs.create({ url });
};

const ask = (msg) => chrome.runtime.sendMessage(msg).catch(() => undefined);
const say = (text) => { status.textContent = text; };

function addButton(text, onClick, cls) {
  const b = document.createElement('button');
  b.textContent = text;
  if (cls) b.className = cls;
  b.addEventListener('click', onClick);
  document.getElementById('actions').append(b);
}

try {
  await loadCore();
  if (!(isPrivate() ? await ask({ to: 'background', kind: 'is-set-up' }) : await isSetUp())) {
    say('Not set up yet.');
    addButton('Set up', () => openPage('setup.html'), 'primary');
  } else {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const origin = originOf(tab?.url ?? '');
    const unlocked = await ask({ kind: 'open' }) === true;
    if (unlocked) {
      addButton('Open Rootpass', () => openVault({ unlock: true }).then(() => window.close()), 'primary');
    } else {
      // The vault page unlocks at once and, where this tab can be filled, shows what fits it.
      say(origin ? 'Rootpass is locked. Unlock it to fill this page.' : 'Rootpass is locked.');
      addButton('Unlock', () => openVault({ unlock: true, fill: origin ? tab.id : undefined }).then(() => window.close()), 'primary');
    }
    if (origin) {
      // [CLI-11]: read the login typed on this page once, and confirm it in the vault's editor.
      addButton('Save login from this page', async () => {
        const got = await runInTab(tab, capturePage, [origin], { topOnly: true }).catch(() => 'origin');
        if (typeof got !== 'object') {
          say(got === 'no_field' ? 'Type the password on the page first, then save.' : 'The page changed. Try again.');
          return;
        }
        const at = Date.now();
        await chrome.storage.session.set({ save: { origin, username: got.username, password: got.password, at } });
        // The keeper's timer drops it after SAVE_WAIT_MS if no unlocked vault page took it.
        await chrome.runtime.sendMessage({ to: 'background', kind: 'keeper' }).catch(() => {});
        await chrome.runtime.sendMessage({ to: 'keeper', kind: 'save-deadline', at }).catch(() => {});
        // An open vault page takes it at once; otherwise a new one does after unlock.
        await openVault({ unlock: true });
        window.close();
      });
    }
    if (unlocked && origin) {
      await showFills({
        tab, origin, ask, say, filled: () => window.close(),
        logins: document.getElementById('matches'), others: document.getElementById('others'), othersTitle: document.getElementById('others-title'),
      });
    } else if (unlocked) {
      say('Nothing to fill on this page.');
    }
  }
} catch (e) {
  say(`The core did not load (${e.message}).`);
  status.className = 'error';
}
