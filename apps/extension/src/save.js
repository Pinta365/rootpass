// A login captured for saving ([CLI-11]) waits in session storage at most SAVE_WAIT_MS. Used by the background.
import { SAVE_WAIT_MS } from './autofill.js';

/** Drop the captured login once its time is up (or `always`); a newer capture is left alone. */
export async function dropSave(always = false) {
  const { save } = await chrome.storage.session.get('save');
  if (save && (always || !(Date.now() - save.at < SAVE_WAIT_MS - 1000))) await chrome.storage.session.remove('save');
}
