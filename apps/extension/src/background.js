// Service worker. It holds no secrets. It opens the keeper, an offscreen document that keeps this device unlocked for
// the popup after the vault page closes ([CLI-3], [CLI-5]) and clears the clipboard ([CLI-4]), and locks every page when the screen locks.
import { SAVE_WAIT_MS } from './autofill.js';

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

// [CLI-11]: a login captured for saving waits at most SAVE_WAIT_MS. The keeper's timer asks for this when the time is
// up, since this worker cannot keep a timer of its own; a newer capture is left alone.
async function dropSave(always = false) {
  const { save } = await chrome.storage.session.get('save');
  if (save && (always || !(Date.now() - save.at < SAVE_WAIT_MS - 1000))) await chrome.storage.session.remove('save');
}

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (sender.id !== chrome.runtime.id || sender.origin !== `chrome-extension://${chrome.runtime.id}`) return false;
  if (msg?.to !== 'background') return false;
  if (msg.kind === 'keeper') {
    keeperOpen().then(() => reply(true), () => reply(false));
    return true;
  }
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
