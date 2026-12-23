import { askFirefox } from './platform.js';
import { createDeviceCredential, deviceHalf } from './prf.js';

const out = document.getElementById('out');
const log = (line) => { out.textContent += `${line}\n`; };

document.getElementById('run').addEventListener('click', async () => {
  const asked = askFirefox({ passkey: true });
  out.textContent = '';
  log(`User agent: ${navigator.userAgent}`);
  try {
    await asked;
    const input = crypto.getRandomValues(new Uint8Array(32));
    const cred = await createDeviceCredential('Rootpass PRF check', input);
    log(`Passkey created, transports: ${cred.transports?.join(', ') ?? 'not reported'}`);
    log(`PRF output at creation: ${cred.d ? 'yes' : 'no (setup asks for the passkey twice)'}`);
    const { d: d1 } = await deviceHalf(cred, input);
    const { d: d2 } = await deviceHalf(cred, input);
    const same = [cred.d ?? d1, d2].every((d) => d.every((b, i) => b === d1[i]));
    log(`PRF output: ${d1.length} bytes, the same every time: ${same ? 'yes' : 'NO'}`);
    log(same ? 'RESULT: PRF works from an extension page.' : 'RESULT: PRF output is not stable.');
  } catch (e) {
    log(`RESULT: failed (${e.name}: ${e.message})`);
  }
});
