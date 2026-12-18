import { createDeviceCredential, deviceHalf } from './prf.js';

const out = document.getElementById('out');
const log = (line) => { out.textContent += `${line}\n`; };

document.getElementById('run').addEventListener('click', async () => {
  out.textContent = '';
  log(`User agent: ${navigator.userAgent}`);
  try {
    const id = await createDeviceCredential('rootpass PRF check');
    log('Passkey created, PRF enabled: yes');
    const input = crypto.getRandomValues(new Uint8Array(32));
    const d1 = await deviceHalf(id, input);
    const d2 = await deviceHalf(id, input);
    const same = d1.every((b, i) => b === d2[i]);
    log(`PRF output: ${d1.length} bytes, stable across two calls: ${same ? 'yes' : 'NO'}`);
    log(same ? 'RESULT: PRF works from an extension page.' : 'RESULT: PRF output is not stable.');
  } catch (e) {
    log(`RESULT: failed (${e.name}: ${e.message})`);
  }
});
