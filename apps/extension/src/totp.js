// One-time codes ([TOT-1]–[TOT-3]): the core parses the URI, gives the time step and truncates; the HMAC is
// WebCrypto's, imported non-extractable and dropped after use.
const HASH = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };

/** The current code of a TOTP URI at `now` seconds: `{ code, remaining, period }`. Throws `bad_totp`. */
export async function totpCode(core, uri, now) {
  const info = JSON.parse(core.totpParse(uri));
  const secret = core.totpSecret(uri);
  try {
    const key = await crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash: HASH[info.algorithm] }, false, ['sign']);
    const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, core.totpCounter(uri, now)));
    return { code: core.totpCode(uri, mac), remaining: info.period - (now % info.period), period: info.period };
  } finally {
    secret.fill(0);
  }
}
