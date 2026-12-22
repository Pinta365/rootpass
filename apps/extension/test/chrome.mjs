// A headless Chrome over the DevTools pipe (no dependencies), for test/browser.mjs and scripts/store-images.mjs.
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** A headless Chrome with its own profile, driven over the DevTools pipe. */
export function launch() {
  const profile = mkdtempSync(join(tmpdir(), 'rootpass-chrome-'));
  const chrome = spawn(process.argv[2] ?? 'google-chrome', [
    '--headless=new', '--no-sandbox', '--remote-debugging-pipe', '--enable-unsafe-extension-debugging',
    // Host candidates as addresses rather than mDNS names, so two headless browsers on one machine can connect
    // directly without STUN ([PER-2]).
    '--disable-features=WebRtcHideLocalIpsWithMdns',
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
  const evaluate = async (s, expression) =>
    (await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true, userGesture: true }, s)).result.value;
  const page = async (url) => {
    const { targetId } = await send('Target.createTarget', { url });
    const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
    await sleep(1500);
    return sessionId;
  };
  const waitFor = async (s, expr, ms = 30000) => {
    for (let t = 0; t < ms; t += 250) {
      const v = await evaluate(s, expr);
      if (v) return v;
      await sleep(250);
    }
    return evaluate(s, expr);
  };
  const authenticator = (s) => send('WebAuthn.enable', {}, s).then(() => send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true,
    },
  }, s));
  const close = async () => {
    const exited = new Promise((r) => chrome.once('exit', r));
    chrome.kill();
    await exited;
    // Chrome's helper processes can still be writing to the profile; its cleanup is best effort and not a result.
    try {
      rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
    } catch (e) {
      console.log(`note - temporary profile not removed: ${e.code}`);
    }
  };
  return { send, evaluate, page, waitFor, authenticator, close };
}
