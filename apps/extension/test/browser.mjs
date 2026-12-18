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

  // Setup and unlock end to end ([RC-1]..[RC-3], [KIT-2], [UNL-1]), against a rootcard host given in the environment.
  const { ROOTPASS_TEST_HOST: host, ROOTPASS_TEST_HANDLE: handle, ROOTPASS_TEST_PASSWORD: password } = process.env;
  if (!host || !handle || !password) {
    console.log('skip - setup and unlock: set ROOTPASS_TEST_HOST, ROOTPASS_TEST_HANDLE and ROOTPASS_TEST_PASSWORD');
  } else {
    const waitFor = async (s, expr, ms = 30000) => {
      for (let t = 0; t < ms; t += 250) {
        const v = await evaluate(s, expr);
        if (v) return v;
        await sleep(250);
      }
      return evaluate(s, expr);
    };
    // Virtual authenticators are per tab: setup and the vault share one tab, as a user's passkey is per profile.
    const tab = await page(`chrome-extension://${id}/src/setup.html`);
    await send('WebAuthn.enable', {}, tab);
    await send('WebAuthn.addVirtualAuthenticator', {
      options: {
        protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true,
        hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true,
      },
    }, tab);
    await evaluate(tab, `(() => { const f = document.getElementById('signin');
      f.base.value = ${JSON.stringify(host)}; f.handle.value = ${JSON.stringify(handle)};
      f.password.value = ${JSON.stringify(password)}; f.requestSubmit(); })()`);
    const kit = await waitFor(tab, "document.getElementById('kit').hidden ? '' : document.getElementById('kit-code').textContent", 60000);
    check('setup shows the kit', /^RP1-/.test(kit ?? ''), kit ? 'RP1-…' : await evaluate(tab, "document.getElementById('status').textContent"));
    if (kit) {
      await evaluate(tab, `(() => { const g = ${JSON.stringify(kit)}.split('-').slice(1); const f = document.getElementById('kit-confirm');
        f.a.value = g[+document.getElementById('g1').textContent - 1]; f.b.value = g[+document.getElementById('g2').textContent - 1];
        f.requestSubmit(); })()`);
      const done = await waitFor(tab, "document.getElementById('status').textContent.startsWith('rootpass is set up') && 'yes'");
      check('setup creates the store', done === 'yes', await evaluate(tab, "document.getElementById('status').textContent"));

      await send('Page.navigate', { url: `chrome-extension://${id}/src/vault.html` }, tab);
      await sleep(1500);
      await evaluate(tab, "document.getElementById('unlock').requestSubmit()");
      const open = await waitFor(tab, "!document.getElementById('open').hidden && document.getElementById('store-name').textContent");
      check('vault unlocks', open === 'Personal', open || await evaluate(tab, "document.getElementById('status').textContent"));
      await evaluate(tab, `(() => { document.getElementById('new').click(); const f = document.getElementById('editor');
        f.elements.title.value = 'Example'; f.elements.username.value = 'astra'; f.elements.url.value = 'https://example.com';
        [...f.querySelectorAll('button')].find((b) => b.textContent === 'Generate').click(); f.requestSubmit(); })()`);
      const items = await waitFor(tab, "document.querySelectorAll('#items li button.link').length");
      check('vault adds an item', items === 1, String(items) + ' ' + await evaluate(tab, "document.getElementById('status').textContent"));

      // Lock and unlock again: the item comes back from IndexedDB.
      await evaluate(tab, "document.getElementById('lock').click()");
      await evaluate(tab, "document.getElementById('unlock').requestSubmit()");
      const again = await waitFor(tab, "!document.getElementById('open').hidden && document.querySelector('#items li button.link')?.textContent");
      check('item survives lock and unlock', again === 'Example', again || await evaluate(tab, "document.getElementById('status').textContent"));

      // Sync with a rootpassd at ROOTPASS_TEST_SERVER: register with a rootcard proof, upload, then push a change.
      const syncUrl = process.env.ROOTPASS_TEST_SERVER;
      if (syncUrl) {
        await evaluate(tab, `(() => { const f = document.getElementById('connect'); f.elements.url.value = ${JSON.stringify(syncUrl)};
          f.elements.password.value = ${JSON.stringify(password)}; f.requestSubmit(); })()`);
        const up = await waitFor(tab, "/uploaded|current|failed|could not/.test(document.getElementById('sync-state').textContent) && document.getElementById('sync-state').textContent", 60000);
        check('sync uploads the store', /uploaded/.test(up ?? ''), up);
        await evaluate(tab, `(() => { document.getElementById('new').click(); const f = document.getElementById('editor');
          f.elements.title.value = 'Synced'; f.requestSubmit(); })()`);
        const pushed = await waitFor(tab, "/pushed|failed/.test(document.getElementById('sync-state').textContent) && document.getElementById('sync-state').textContent", 30000);
        check('sync pushes a change', /pushed/.test(pushed ?? ''), pushed);
      } else {
        console.log('skip - sync: set ROOTPASS_TEST_SERVER to a rootpassd origin');
      }

      // Edit, then delete with two clicks.
      await evaluate(tab, `(() => { [...document.querySelectorAll('#items li button.link')].find((b) => b.textContent === 'Example').click();
        const f = document.getElementById('editor'); f.elements.title.value = 'Example 2'; f.requestSubmit(); })()`);
      const edited = await waitFor(tab, "[...document.querySelectorAll('#items li button.link')].some((b) => b.textContent === 'Example 2') && 'yes'");
      check('vault edits an item', edited === 'yes', await evaluate(tab, "document.getElementById('status').textContent"));
      const before = await evaluate(tab, "document.querySelectorAll('#items li button.link').length");
      await evaluate(tab, "[...document.querySelectorAll('#items li button.link')].find((b) => b.textContent === 'Example 2').click(); document.getElementById('delete').click(); document.getElementById('delete').click()");
      const left = await waitFor(tab, "document.getElementById('status').textContent === 'Deleted.' && String(document.querySelectorAll('#items li button.link').length)");
      check('vault deletes an item', left === String(before - 1), String(left));

      // The fill function on a login form ([CLI-5]): checks the origin, fills the visible fields.
      const { fillPage } = await import('../src/autofill.js');
      const form = await page(`data:text/html,<form><input id=h type=text style=display:none><input id=u type=email><input id=p type=password></form>`);
      const run = (origin) => evaluate(form, `(${fillPage.toString()})(${JSON.stringify(origin)}, 'astra', 's3cret')`);
      check('fill refuses another origin', await run('https://example.com') === 'origin');
      const filled = await evaluate(form, `(${fillPage.toString()})(location.origin, 'astra', 's3cret') + ' ' + u.value + ' ' + p.value + ' ' + h.value`);
      check('fill fills the visible fields', filled === 'ok astra s3cret ', filled);
    }
  }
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
