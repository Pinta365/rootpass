// The device half D from a passkey with the WebAuthn PRF extension ([DEV-2]). Phase 1 verifies that this works from
// an extension page in Chrome and Edge (src/prf-check.html); [DEV-3] is the fallback.

/** Create the device passkey. Returns its credential id, or throws `prf_unsupported`. */
export async function createDeviceCredential(accountLabel) {
  const cred = await navigator.credentials.create({
    publicKey: {
      rp: { name: 'rootpass' },
      user: { id: crypto.getRandomValues(new Uint8Array(16)), name: accountLabel, displayName: accountLabel },
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      pubKeyCredParams: [{ type: 'public-key', alg: -8 }, { type: 'public-key', alg: -7 }],
      authenticatorSelection: { residentKey: 'discouraged', userVerification: 'required' },
      extensions: { prf: {} },
    },
  });
  if (!cred.getClientExtensionResults().prf?.enabled) throw new Error('prf_unsupported');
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
