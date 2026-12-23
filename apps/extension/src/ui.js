// Shared page helpers.
import { isPrivate } from './platform.js';

/** A status message that reports a failure; the pages show it as an error banner instead of a note. */
export const ERROR = /could not|failed|stopped|do not match|was removed from|^no (code|password field|matching)|did not load|refused|wrong|invalid|unsupported/i;

/**
 * The vault in a window of its own, as an app, rather than a tab among the user's pages. An open vault is brought to
 * the front instead of opening a second one.
 */
export async function openVault() {
  const url = chrome.runtime.getURL('src/vault.html');
  const [open] = await chrome.runtime.getContexts({ contextTypes: ['TAB'] })
    .then((c) => c.filter((x) => x.documentUrl?.startsWith(url)));
  if (open) {
    // The window last: focusing it closes the popup, and in Firefox this script with it.
    await chrome.tabs.update(open.tabId, { active: true });
    await chrome.windows.update(open.windowId, { focused: true });
    return;
  }
  const width = Math.min(1180, screen.availWidth - 40);
  const height = Math.min(820, screen.availHeight - 40);
  await chrome.windows.create({
    url, type: 'popup', width, height, ...(isPrivate() ? { incognito: false } : {}),
    left: Math.max(0, Math.round((screen.availWidth - width) / 2)), top: Math.max(0, Math.round((screen.availHeight - height) / 2)),
  });
}
