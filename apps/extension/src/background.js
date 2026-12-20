// Service worker. It holds no secrets. It opens the keeper, an offscreen document that keeps this device unlocked for
// the popup after the vault page closes ([CLI-3], [CLI-5]) and clears the clipboard ([CLI-4]), and locks every page when the screen locks.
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
  if (msg?.to !== 'background' || msg.kind !== 'keeper') return false;
  keeperOpen().then(() => reply(true), () => reply(false));
  return true;
});

// [CLI-3]: lock when the screen locks.
chrome.idle.onStateChanged.addListener((state) => {
  if (state === 'locked') chrome.runtime.sendMessage({ to: 'all', kind: 'lock' }).catch(() => {});
});
