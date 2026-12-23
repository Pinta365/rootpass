// The source of the first half R ([S1-1], [S1-2]): a rootcard identity or a master password (SPEC §3.1). Every page
// decides it from the account id through the core and applies only that source's rules.
import { unb64 } from './device.js';
import { NO_CONSENT } from './platform.js';
import { HOST_HELP } from './prf.js';

/** Whether `account` is a password identity ([S1-2]). */
export const isPassword = (core, account) => core.accountSource(account) === 'password';

/** What the secret behind R is called, for labels and messages. */
export const secretName = (password) => (password ? 'master password' : 'rootcard password');

/**
 * R of an unlocked password identity from the typed master password ([PW-2]), checked against the open store's
 * `pin(R)` ([HED-6], [PW-4]): the pin lives only in the encrypted body. The caller erases the result.
 */
export function typedR(core, password, account, store) {
  const r = core.seedFromPassword(password, account);
  try {
    core.seedCheckPin(r, unb64(JSON.parse(store.body()).seed));
  } catch {
    r.fill(0);
    throw new Error('wrong_password');
  }
  return r;
}

/** What a password identity's kit says under the code ([KIT-2], THREAT_MODEL AR-P1): printed with it. */
export const kitSheet = (kit, account) => `${kit}\n\nAccount id: ${account}\n\n${KIT_NOTE}`;
export const KIT_NOTE = 'This kit and your master password together open everything. Keep the kit apart from anything that holds the password, and never write the password on it.';

/** Messages for the codes a password identity adds. */
export const S1_ERRORS = {
  wrong_password: 'That is not the master password.',
  no_consent: NO_CONSENT, // Firefox only, as the next
  passkey_host: HOST_HELP,
  weak_password: 'The master password needs at least 12 characters.',
  // [SRV-20]: the operator can turn off either kind.
  not_allowed: 'This sync server does not accept this kind of identity: its operator has turned off either master passwords or rootcard.',
  quota: 'The sync server is full, or keeps no more for this identity.',
  seed_changed: 'The master password typed on the new device is not this Rootpass\'s. Start again on the new device.',
};
