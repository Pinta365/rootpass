// The background of the Firefox extension: an event page, since Firefox has neither service workers nor offscreen
// documents for extensions. It is an extension document of its own, so the keeper (keeper.js) runs in it ([CLI-3]).
//
// Firefox ends an event page after 30 seconds without an event or API call, and the keeper's keys, which exist only in
// its memory, go with it. While the keeper has something to keep, a call every TICK_MS keeps the page; the keeper's own
// time limits end that, five minutes after the last use at the latest. A page that ends early is only a lock.
import { busy, stop } from './keeper.js';
import { isSetUp } from './db.js';
import { dropSave } from './save.js';

const TICK_MS = 20_000;

/** Firefox does not report the screen lock: this long without any input to the computer counts as one ([CLI-3]). */
const AWAY_S = 120;

function lockAll(why) {
  stop(); // a page does not receive its own messages
  chrome.runtime.sendMessage({ to: 'all', kind: 'lock', why }).catch(() => {});
  dropSave(true).catch(() => {});
}

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (sender.id !== chrome.runtime.id || sender.origin !== location.origin || msg?.to !== 'background') return false;
  if (msg.kind === 'is-set-up') {
    isSetUp().then(reply, () => reply(false));
    return true;
  }
  if (msg.kind !== 'keeper') return false;
  reply(true); // the keeper is this page
  return false;
});

chrome.idle.setDetectionInterval(AWAY_S);
chrome.idle.onStateChanged.addListener((state) => {
  if (state !== 'active') lockAll('away');
});

let last = Date.now();
setInterval(() => {
  // Timers stand still while the computer sleeps: a long gap means that it did, which locks as the screen does.
  const slept = Date.now() - last > 3 * TICK_MS;
  last = Date.now();
  if (slept) lockAll('away');
  if (busy()) chrome.runtime.getPlatformInfo().catch(() => {});
}, TICK_MS);

dropSave().catch(() => {}); // one that an ended page left
