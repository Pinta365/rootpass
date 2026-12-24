// Shared page helpers.
import { isPrivate } from './platform.js';

/** A status message that reports a failure; the pages show it as an error banner instead of a note. */
export const ERROR = /could not|failed|stopped|do not match|was removed from|^no (code|password field|matching)|did not load|refused|wrong|invalid|unsupported/i;

const VAULT = { width: 1180, height: 820 };
const FILL = { width: 460, height: 560 };

/** Where a window of that size sits in the middle of the screen. */
function centred({ width, height }) {
  const w = Math.min(width, screen.availWidth - 40);
  const h = Math.min(height, screen.availHeight - 40);
  return { width: w, height: h, left: Math.max(0, Math.round((screen.availWidth - w) / 2)), top: Math.max(0, Math.round((screen.availHeight - h) / 2)) };
}

/** Give the window of this page the size of the whole vault, after it was opened small to unlock for a page. */
export const growToVault = () => chrome.windows.getCurrent().then((w) => chrome.windows.update(w.id, centred(VAULT))).catch(() => {});

/**
 * The vault in a window of its own, as an app, rather than a tab among the user's pages. An open vault is brought to
 * the front instead of opening a second one. `unlock` has the page start its unlock at once, so that the click that
 * opened it is the only one; `fill` is the id of a tab, and has the page unlock in a small window and then show what
 * fits that tab instead of the whole vault (vault.js). The page takes both from its address's fragment.
 */
export async function openVault({ unlock = false, setup = false, fill } = {}) {
  const url = chrome.runtime.getURL('src/vault.html');
  const ask = fill !== undefined ? `#fill=${fill}` : setup ? '#setup' : unlock ? '#unlock' : '';
  const [open] = await chrome.runtime.getContexts({ contextTypes: ['TAB'] })
    .then((c) => c.filter((x) => x.documentUrl?.startsWith(url)));
  if (open) {
    // A change of the fragment alone does not load the page again: it hears of it and keeps what it holds.
    if (ask) await chrome.tabs.update(open.tabId, { url: url + ask });
    // The window last: focusing it closes the popup, and in Firefox this script with it.
    await chrome.tabs.update(open.tabId, { active: true });
    await chrome.windows.update(open.windowId, { focused: true });
    return;
  }
  await chrome.windows.create({
    url: url + ask, type: 'popup', ...(isPrivate() ? { incognito: false } : {}), ...centred(fill !== undefined ? FILL : VAULT),
  });
}

/**
 * Print a kit ([KIT-2]): a sheet with the kit's text, a `note` and nothing else of the page, sent to the browser's print
 * dialog.
 * The sheet is in the page only while that dialog is open; `dropKitSheet` takes it away at once, as a lock does.
 */
export function printKit(text, note = '') {
  dropKitSheet();
  const sheet = Object.assign(document.createElement('section'), { id: 'kit-sheet' });
  const code = Object.assign(document.createElement('pre'), { textContent: text });
  sheet.append(
    Object.assign(document.createElement('h1'), { textContent: 'Rootpass emergency kit' }), code,
    ...(note ? [Object.assign(document.createElement('p'), { textContent: note })] : []),
    Object.assign(document.createElement('p'), { textContent: `Printed ${new Date().toLocaleDateString()}. Keep this paper where only you can reach it.` }),
  );
  document.body.append(sheet);
  document.body.classList.add('print-kit');
  window.addEventListener('afterprint', dropKitSheet, { once: true });
  window.print();
}

export function dropKitSheet() {
  document.getElementById('kit-sheet')?.remove();
  document.body.classList.remove('print-kit');
}

/** What a rootcard identity's printed kit says under the code ([KIT-2], [KIT-3]); a password identity's text has its own. */
export const ROOTCARD_KIT_NOTE = 'This kit and your rootcard password together open everything. Keep the kit apart from your rootcard recovery card.';
