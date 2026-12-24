// Unlock in the toolbar popup itself, in Chrome and Edge ([CLI-5]): the passkey is asked for here and the keeper gets the
// two halves, as from the vault page ([CLI-3]). Firefox closes a popup when the passkey dialog opens (bug 2026687), so
// it keeps the vault page's way. Whatever needs more than the passkey is left to the vault page too (due.js).
import { loadCore } from './core.js';
import { b64, unlockDevice } from './device.js';
import { passwordDue, readMarks, vaultNeeded } from './due.js';
import { FIREFOX } from './platform.js';

const HOME_WAIT_MS = 4000;

// A popup that is closed while the passkey dialog is open cannot tell anyone. So it leaves a mark for this browser
// session before it asks and takes it away after: a popup that finds one leaves the unlock to the vault page.
const MARK = 'popupUnlock';
const died = async () => !!(await chrome.storage.session.get(MARK))[MARK];

/** Whether this popup may unlock by itself now. */
export async function canUnlockHere() {
  if (FIREFOX || await died()) return false;
  return !vaultNeeded(await readMarks(), Math.floor(Date.now() / 1000));
}

/**
 * Unlock the keeper with the passkey. Returns 'open', 'vault' when the vault page has to do it, 'cancelled' when the
 * user did not confirm the passkey, or 'locked' when a lock came meanwhile ([CLI-3]).
 */
export async function unlockHere() {
  let locked = false;
  const onLock = (msg, sender) => {
    if (sender.id === chrome.runtime.id && msg?.to === 'all' && msg.kind === 'lock') locked = true;
    return false;
  };
  chrome.runtime.onMessage.addListener(onLock);
  const keeper = (msg) => chrome.runtime.sendMessage({ ...msg, to: 'keeper' }).catch(() => undefined);
  let halves;
  let got;
  try {
    const core = await loadCore();
    if (await passwordDue(core, { wait: HOME_WAIT_MS })) return 'vault';
    await chrome.storage.session.set({ [MARK]: true });
    try {
      got = await unlockDevice(async () => { throw new Error('password_needed'); }, {
        keep: (r, d) => { halves = { r: b64(r), d: b64(d) }; },
      });
    } finally {
      await chrome.storage.session.remove(MARK);
    }
    if (locked) return 'locked';
    await chrome.runtime.sendMessage({ to: 'background', kind: 'keeper' });
    const kept = await keeper({ kind: 'keep', ...halves });
    if (locked) {
      await keeper({ kind: 'lock' }); // it may have got the halves after the lock
      return 'locked';
    }
    return kept === true ? 'open' : 'vault';
  } catch (e) {
    return e?.name === 'NotAllowedError' || e?.name === 'AbortError' ? 'cancelled' : 'vault';
  } finally {
    halves = undefined;
    got?.device.free();
    for (const o of got?.others ?? []) o.free();
    got?.r?.fill(0);
    chrome.runtime.onMessage.removeListener(onLock);
  }
}
