// Password generation from the platform CSPRNG with rejection sampling, so every character is uniform.
const SETS = {
  lower: 'abcdefghijkmnopqrstuvwxyz',
  upper: 'ABCDEFGHJKLMNPQRSTUVWXYZ',
  digits: '23456789',
  symbols: '!#$%&*+-=?@_',
};

/** A random password of `length` characters from the chosen sets. */
export function generatePassword(length = 20, sets = ['lower', 'upper', 'digits', 'symbols']) {
  const alphabet = sets.map((s) => SETS[s]).join('');
  const limit = 256 - (256 % alphabet.length);
  let out = '';
  while (out.length < length) {
    for (const b of crypto.getRandomValues(new Uint8Array(length * 2))) {
      if (b < limit && out.length < length) out += alphabet[b % alphabet.length];
    }
  }
  return out;
}
