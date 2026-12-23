// The device half D from a passkey with the WebAuthn PRF extension ([DEV-2]). Phase 1 verifies that this works from
// an extension page (src/prf-check.html); [DEV-3] is the fallback.
import { FIREFOX, PASSKEY_HOST, checkPasskeyHost } from './platform.js';

/**
 * What the user can do when the passkey they chose gives no PRF output (`prf_unsupported`). Shown by setup and unlock.
 */
export const PRF_HELP = FIREFOX ? 'The passkey you chose cannot give Rootpass a device key (it lacks the WebAuthn PRF ' +
  'extension). Try again and pick one of these: a security key such as a YubiKey 5 with a PIN (on Linux the only choice), ' +
  'Windows Hello on Windows 11 with the February 2026 update or later, or iCloud Keychain on macOS 15 or later. If another ' +
  'password manager answered instead, choose to use a device or security key in its dialog.' : 'The passkey you chose cannot give Rootpass a device key (it lacks the WebAuthn PRF extension). ' +
  'Try again and pick one of these: Windows Hello on this computer ("This Windows device", Windows 11 with the ' +
  'February 2026 update or later), a security key such as a YubiKey 5, or a phone with Google Password Manager or ' +
  'iCloud Keychain ("Use a phone or tablet"). Passkeys saved in the browser\'s own profile or in Microsoft Password ' +
  'Manager do not work.';

/** The message when the host permission that the passkey needs in Firefox is off ([DEV-7]). */
export const HOST_HELP = `Rootpass needs its permission for ${PASSKEY_HOST} to use this device's passkey; no website is there. ` +
  'Try again and choose Allow, or turn it on under Add-ons, Rootpass, Permissions and data.';

/** What to remember about where a passkey lives, so that later requests go straight to it. */
function transportsOf(cred, listed = []) {
  const known = listed.filter((t) => typeof t === 'string');
  if (cred.authenticatorAttachment === 'platform') return known.length > 0 ? known : ['internal'];
  // A phone or security key that lists only `internal` would be looked for on this computer: leave the list out.
  return known.some((t) => t !== 'internal') ? known : undefined;
}

/** [DEV-2]: the authenticator must have verified the user (flags bit 2 of the authenticator data). */
function checkVerified(authenticatorData) {
  if (!(new Uint8Array(authenticatorData)[32] & 0x04)) throw new Error('no_user_verification');
}

const prfOutput = (cred) => {
  const first = cred.getClientExtensionResults().prf?.results?.first;
  return first?.byteLength === 32 ? new Uint8Array(first) : undefined;
};

/**
 * Create the device passkey and evaluate the PRF for `input` in the same step where the browser and the authenticator
 * can. Returns `{ id, transports, d }`: `d` (32 bytes) is absent when the PRF was not evaluated, and the caller then
 * asks with `deviceHalf` at once. Throws `prf_unsupported` when the browser does not know the PRF extension.
 * `prf.enabled` is not trusted either way: Windows Hello can report false at creation yet evaluate the PRF afterwards.
 */
export async function createDeviceCredential(accountLabel, input) {
  await checkPasskeyHost();
  const cred = await navigator.credentials.create({
    publicKey: {
      rp: { name: 'Rootpass', ...(FIREFOX ? { id: PASSKEY_HOST } : {}) },
      user: { id: crypto.getRandomValues(new Uint8Array(16)), name: accountLabel, displayName: accountLabel },
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      pubKeyCredParams: [{ type: 'public-key', alg: -8 }, { type: 'public-key', alg: -7 }],
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
      extensions: { prf: { eval: { first: input } } },
    },
  });
  if (cred.getClientExtensionResults().prf === undefined) throw new Error('prf_unsupported');
  const d = prfOutput(cred);
  if (d) checkVerified(cred.response.getAuthenticatorData());
  return { id: new Uint8Array(cred.rawId), transports: transportsOf(cred, cred.response.getTransports?.()), d };
}

/**
 * Evaluate the PRF with user verification; `input` is prfInput(account, device). Returns `{ d, transports }` with D
 * (32 bytes). `transports` says where the passkey lives. Without it Windows can open its dialog on "phone or security
 * key" and leave out a passkey that is on the computer itself.
 */
export async function deviceHalf({ id, transports }, input) {
  const local = transports?.length === 1 && transports[0] === 'internal';
  await checkPasskeyHost();
  const assertion = await navigator.credentials.get({
    publicKey: {
      ...(FIREFOX ? { rpId: PASSKEY_HOST } : {}),
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      allowCredentials: [{ type: 'public-key', id, ...(transports ? { transports } : {}) }],
      ...(local ? { hints: ['client-device'] } : {}),
      userVerification: 'required',
      extensions: { prf: { eval: { first: input } } },
    },
  });
  checkVerified(assertion.response.authenticatorData);
  const d = prfOutput(assertion);
  if (!d) throw new Error('prf_unsupported');
  return { d, transports: transports ?? transportsOf(assertion) };
}
