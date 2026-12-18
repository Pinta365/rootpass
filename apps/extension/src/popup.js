// The toolbar popup. It holds no store: the unlocked vault page answers which logins match the current tab, and a
// fill runs only when the user picks one here ([CLI-5]), through activeTab in the tab's top frame.
import { loadCore } from './core.js';
import { get } from './db.js';
import { fillPage, originOf } from './autofill.js';

const status = document.getElementById('status');
const list = document.getElementById('matches');
const openPage = (page) => chrome.tabs.create({ url: chrome.runtime.getURL(`src/${page}`) });
const ask = (msg) => chrome.runtime.sendMessage(msg).catch(() => undefined);

function addButton(text, onClick) {
  const b = document.createElement('button');
  b.textContent = text;
  b.addEventListener('click', onClick);
  list.after(b);
}

try {
  await loadCore();
  const device = await get('meta', 'device');
  if (!device) {
    status.textContent = 'Not set up yet.';
    addButton('Set up', () => openPage('setup.html'));
  } else {
    addButton('Open rootpass', () => openPage('vault.html'));
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const origin = originOf(tab?.url ?? '');
    const found = origin ? await ask({ kind: 'matches', url: tab.url }) : undefined;
    if (found === undefined) {
      status.textContent = origin ? 'Locked. Open rootpass and unlock it to fill this page.' : 'Locked.';
    } else if (found.length === 0) {
      status.textContent = `No login for ${origin}.`;
    } else {
      status.textContent = `Fill on ${origin}:`;
      for (const m of found) {
        const li = document.createElement('li');
        const b = document.createElement('button');
        const sub = document.createElement('span');
        sub.className = 'sub';
        sub.textContent = m.username ? ` ${m.username}` : '';
        b.append(m.title, sub);
        b.addEventListener('click', async () => {
          const secret = await ask({ kind: 'secret', id: m.id, url: tab.url });
          if (!secret) { status.textContent = 'rootpass is locked, or the page changed.'; return; }
          const [res] = await chrome.scripting.executeScript({
            target: { tabId: tab.id, frameIds: [0] },
            func: fillPage,
            args: [origin, secret.username, secret.password],
          });
          if (res?.result === 'ok') window.close();
          else status.textContent = res?.result === 'no_field' ? 'No password field on this page.' : 'The page changed. Try again.';
        });
        li.append(b);
        list.append(li);
      }
    }
  }
} catch (e) {
  status.textContent = `The core did not load (${e.message}).`;
}
