// Service worker of the Chrome and Edge extension (Firefox: firefox.js). It holds no secrets. It opens the keeper, an offscreen document that keeps this device unlocked for
// the popup after the vault page closes ([CLI-3], [CLI-5]) and clears the clipboard ([CLI-4]), and locks every page when the screen locks.
import { dropSave } from './save.js';

const KEEPER = 'src/keeper.html';

async function keeperOpen() {
  const url = chrome.runtime.getURL(KEEPER);
  const open = await chrome.runtime.getContexts({ contextTypes: ['OFFSCREEN_DOCUMENT'], documentUrls: [url] });
  if (open.length > 0) return;
  await chrome.offscreen.createDocument({
    url: KEEPER,
    reasons: ['LOCAL_STORAGE', 'CLIPBOARD'],
    justification: 'Keeps the unlocked password store in memory for autofill until it locks, and clears copied passwords from the clipboard.',
  }).catch((e) => {
    if (!/single offscreen/i.test(e.message)) throw e;
  });
}

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (sender.id !== chrome.runtime.id || sender.origin !== `chrome-extension://${chrome.runtime.id}`) return false;
  if (msg?.to !== 'background') return false;
  if (msg.kind === 'keeper') {
    keeperOpen().then(() => reply(true), () => reply(false));
    return true;
  }
  // [CLI-11]: the keeper's timer asks for this, since this worker cannot keep a timer of its own.
  if (msg.kind === 'drop-save') {
    dropSave().then(() => reply(true), () => reply(false));
    return true;
  }
  return false;
});

// [CLI-3]: lock when the screen locks; a login waiting to be saved goes too ([CLI-11]).
chrome.idle.onStateChanged.addListener((state) => {
  if (state !== 'locked') return;
  chrome.runtime.sendMessage({ to: 'all', kind: 'lock' }).catch(() => {});
  dropSave(true).catch(() => {});
});
