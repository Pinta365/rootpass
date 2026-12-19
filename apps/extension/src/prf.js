// The device half D from a passkey with the WebAuthn PRF extension ([DEV-2]). Phase 1 verifies that this works from
// an extension page in Chrome and Edge (src/prf-check.html); [DEV-3] is the fallback.

/**
 * What the user can do when the passkey they chose gives no PRF output (`prf_unsupported`). Shown by setup and unlock.
 */
export const PRF_HELP = 'The passkey you chose cannot give rootpass a device key (it lacks the WebAuthn PRF extension). ' +
  'Try again and pick one of these: Windows Hello on this computer ("This Windows device", Windows 11 with the ' +
  'February 2026 update or later), a security key such as a YubiKey 5, or a phone with Google Password Manager or ' +
  'iCloud Keychain ("Use a phone or tablet"). Passkeys saved in the browser\'s own profile or in Microsoft Password ' +
  'Manager do not work.';

/**
 * Create the device passkey. Returns its credential id, or throws `prf_unsupported` when the browser does not know the
 * PRF extension. `prf.enabled` is not trusted either way: Windows Hello reports false at creation yet evaluates the
 * PRF afterwards, so the caller proves it with `deviceHalf` at once.
 */
export async function createDeviceCredential(accountLabel) {
  const cred = await navigator.credentials.create({
    publicKey: {
      rp: { name: 'rootpass' },
      user: { id: crypto.getRandomValues(new Uint8Array(16)), name: accountLabel, displayName: accountLabel },
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      pubKeyCredParams: [{ type: 'public-key', alg: -8 }, { type: 'public-key', alg: -7 }],
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
      extensions: { prf: {} },
    },
  });
  if (cred.getClientExtensionResults().prf === undefined) throw new Error('prf_unsupported');
  return new Uint8Array(cred.rawId);
}

/** Evaluate the PRF with user verification; `input` is prfInput(account, device). Returns D (32 bytes). */
export async function deviceHalf(credentialId, input) {
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      allowCredentials: [{ type: 'public-key', id: credentialId }],
      userVerification: 'required',
      extensions: { prf: { eval: { first: input } } },
    },
  });
  // [DEV-2]: the authenticator must have verified the user (flags bit 2 of the authenticator data).
  const flags = new Uint8Array(assertion.response.authenticatorData)[32];
  if (!(flags & 0x04)) throw new Error('no_user_verification');
  const first = assertion.getClientExtensionResults().prf?.results?.first;
  if (!first || first.byteLength !== 32) throw new Error('prf_unsupported');
  return new Uint8Array(first);
}
