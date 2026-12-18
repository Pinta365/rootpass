// Loads the unpacked extension into headless Chrome over the DevTools pipe (no dependencies) and checks that
// (1) the popup loads the core under the extension's CSP and (2) WebAuthn PRF works from an extension page with a
// virtual authenticator ([DEV-2]). Usage: node test/browser.mjs [path to chrome]. Needs scripts/build-wasm.sh first.
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ext = fileURLToPath(new URL('..', import.meta.url));
const profile = mkdtempSync(join(tmpdir(), 'rootpass-chrome-'));
const chrome = spawn(process.argv[2] ?? 'google-chrome', [
  '--headless=new', '--no-sandbox', '--remote-debugging-pipe', '--enable-unsafe-extension-debugging',
  `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check', 'about:blank',
], { stdio: ['ignore', 'ignore', 'ignore', 'pipe', 'pipe'] });
const [, , , toChrome, fromChrome] = chrome.stdio;

let next = 0;
const pending = new Map();
let buf = '';
fromChrome.on('data', (d) => {
  buf += d;
  for (let i; (i = buf.indexOf('\0')) >= 0; buf = buf.slice(i + 1)) {
    const m = JSON.parse(buf.slice(0, i));
    pending.get(m.id)?.(m);
    pending.delete(m.id);
  }
});
const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
  const id = ++next;
  pending.set(id, (m) => (m.error ? reject(new Error(`${method}: ${m.error.message}`)) : resolve(m.result)));
  toChrome.write(`${JSON.stringify({ id, method, params, sessionId })}\0`);
});
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const evaluate = async (s, expression) =>
  (await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true, userGesture: true }, s)).result.value;

async function page(url) {
  const { targetId } = await send('Target.createTarget', { url });
  const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
  await sleep(1500);
  return sessionId;
}

let failed = false;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'ok' : 'FAIL'} - ${name}${detail ? `: ${detail}` : ''}`);
  failed ||= !ok;
};

try {
  const { id } = await send('Extensions.loadUnpacked', { path: ext });
  const popup = await page(`chrome-extension://${id}/src/popup.html`);
  const status = await evaluate(popup, "document.getElementById('status').textContent");
  check('popup loads the core', status.startsWith('Not set up') || status === 'Locked.', status);

  const prf = await page(`chrome-extension://${id}/src/prf-check.html`);
  await send('WebAuthn.enable', {}, prf);
  await send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true,
    },
  }, prf);
  await evaluate(prf, "document.getElementById('run').click()");
  let out = '';
  for (let i = 0; i < 20 && !out.includes('RESULT'); i++) {
    await sleep(250);
    out = await evaluate(prf, "document.getElementById('out').textContent");
  }
  check('WebAuthn PRF from an extension page', out.includes('RESULT: PRF works'), out.trim().split('\n').pop());
} catch (e) {
  check('browser run', false, e.message);
} finally {
  const exited = new Promise((r) => chrome.once('exit', r));
  chrome.kill();
  await exited;
  // Chrome's helper processes can still be writing to the profile; its cleanup is best effort and not a result.
  try {
    rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  } catch (e) {
    console.log(`note - temporary profile not removed: ${e.code}`);
  }
}
process.exit(failed ? 1 : 0);
