// Loads the unpacked extension into headless Chrome over the DevTools pipe, or into headless Firefox over WebDriver BiDi
// and Marionette (no dependencies), and checks that
// (1) the popup loads the core under the extension's CSP and (2) WebAuthn PRF works from an extension page with a
// virtual authenticator ([DEV-2]). Usage: node test/browser.mjs [path to chrome], or
// node test/browser.mjs --firefox [path to firefox]. Needs scripts/build-wasm.sh first.
import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sleep } from './chrome.mjs';

const firefox = process.argv[2] === '--firefox';
const { launch } = await import(firefox ? './firefox.mjs' : './chrome.mjs');
// Chrome loads this source folder; Firefox a package with its own manifest, made here.
const ext = firefox ? mkdtempSync(join(tmpdir(), 'rootpass-firefox-ext-')) : fileURLToPath(new URL('..', import.meta.url));
if (firefox) execFileSync('sh', [fileURLToPath(new URL('../scripts/package.sh', import.meta.url)), '--firefox-dev', ext], { stdio: 'ignore' });

const browsers = [await launch()];
const {
  evaluate, page, waitFor, loadExtension, navigate, authenticator, setFile, downloadTo, background, frames: framesOf, runIn,
} = browsers[0];

// The parts do not depend on each other: ROOTPASS_TEST_PART=pages, popup, password or rootcard runs one, so
// that they can run at the same time, each with servers of its own.
const part = (name) => (process.env.ROOTPASS_TEST_PART ?? name) === name;

let failed = false;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'ok' : 'FAIL'} - ${name}${detail ? `: ${detail}` : ''}`);
  failed ||= !ok;
};

try {
  const base = await loadExtension(ext);
  const popup = await page(`${base}/src/popup.html`);
  // The core loads asynchronously; a slow runner still shows "Loading…" right after the page opens.
  const status = (await waitFor(popup, "(t => !t.startsWith('Loading') && t)(document.getElementById('status').textContent)", 15000))
    || await evaluate(popup, "document.getElementById('status').textContent");
  check('popup loads the core', status.startsWith('Not set up') || status === 'Rootpass is locked.', status);

  const prf = await page(`${base}/src/prf-check.html`);
  await authenticator(prf);
  await evaluate(prf, "document.getElementById('run').click()");
  let out = '';
  for (let i = 0; i < 20 && !out.includes('RESULT'); i++) {
    await sleep(250);
    out = await evaluate(prf, "document.getElementById('out').textContent");
  }
  check('WebAuthn PRF from an extension page', out.includes('RESULT: PRF works'), out.trim().split('\n').slice(1).join('; '));

  // The page functions that fill and read forms ([CLI-5], [CLI-10], [CLI-11], [TOT-2]), on pages served from
  // 127.0.0.1. Two ports are two origins of one site, so every frame stays in the page's process. Each function runs
  // in an isolated world, as chrome.scripting runs it.
  if (part('pages')) {
    const { createServer } = await import('node:http');
    const { fillPage, fillCode, fillFields, capturePage } = await import('../src/autofill.js');
    const login = '<form><input id=u type=email><input id=p type=password></form>';
    const pages = {
      '/login': login,
      '/form': '<form><input id=h type=text style=display:none><input id=u type=email><input id=p type=password></form>',
      '/sandboxed': login,
      '/sandbox-frame': '<iframe sandbox="allow-forms" src="/login"></iframe>',
      '/framed-shop': '<iframe src="/shop"></iframe>',
      '/framed-typed': '<iframe src="/typed"></iframe>',
      '/otp': '<input id=c autocomplete=one-time-code>',
      '/boxes': [...'abcdef'].map((x) => `<input id=${x} maxlength=1>`).join(''),
      '/shop': `<form><input id=num autocomplete="cc-number"><input id=hid autocomplete="cc-number" style=display:none>
        <input id=holder name=cardholder><select id=mm name=exp-month>${Array.from({ length: 12 }, (_, i) => `<option>${String(i + 1).padStart(2, '0')}</option>`).join('')}</select>
        <input id=yy name=exp-year maxlength=2><input id=cvc name=cvc><input id=mail autocomplete=email><input id=note name=comment>
        <div style="opacity:0"><input id=tel autocomplete=tel></div></form>`,
      '/typed': '<form><input id=u type=email value="astra"><input id=h type=password value=hidden style=display:none><input id=p type=password value="n3w-pass"></form>',
      // [CLI-5] visible: each of these hides the login form in a way the field's own style does not show (E4).
      '/hidden/opacity': `<div style="opacity:0">${login}</div>`,
      '/hidden/offscreen': `<div style="position:absolute;left:-9999px">${login}</div>`,
      '/hidden/clipped': `<div style="height:0;overflow:hidden">${login}</div>`,
      '/hidden/covered': `${login}<div style="position:fixed;inset:0;background:white"></div>`,
      '/hidden/tiny': '<style>input { width: 2px; height: 2px; padding: 0; border: 0 }</style>' + login,
      '/hidden/typed-opacity': '<form><input type=email value=astra><div style="opacity:0"><input type=password value=secret></div></form>',
      '/below': `<div style="height:3000px"></div>${login}`,
    };
    const outer = createServer((req, res) => {
      res.setHeader('Content-Type', 'text/html');
      // A document served with a sandbox policy has the site's URL but an opaque origin (E3).
      if (req.url === '/sandboxed') res.setHeader('Content-Security-Policy', 'sandbox allow-forms');
      res.end(pages[req.url] ?? '');
    });
    const other = createServer((req, res) => {
      res.setHeader('Content-Type', 'text/html');
      res.end(`<iframe src="${top}/login"></iframe>`);
    });
    await new Promise((r) => outer.listen(0, '127.0.0.1', r));
    await new Promise((r) => other.listen(0, '127.0.0.1', r));
    const top = `http://127.0.0.1:${outer.address().port}`;
    pages['/top'] = `<iframe src="/login"></iframe><iframe src="http://127.0.0.1:${other.address().port}/outer"></iframe>`;

    const open = async (path) => {
      const s = await page(`${top}${path}`);
      const frames = await framesOf(s);
      const run = (f, func, ...args) => runIn(s, f, `(() => { const r = (${func.toString()})(...${JSON.stringify(args)}); return typeof r === 'object' ? JSON.stringify(r) : r; })()`);
      const value = (expr) => evaluate(s, expr);
      return { frames, run, value, inTop: (func, ...args) => run(frames[0], func, ...args) };
    };

    // [CLI-5]: checks the origin, fills the visible fields.
    const form = await open('/form');
    check('fill refuses another origin', await form.inTop(fillPage, 'https://example.com', 'astra', 's3cret') === 'origin');
    const filled = `${await form.inTop(fillPage, top, 'astra', 's3cret')} ${await form.value("[u.value, p.value, h.value].join(' ')")}`;
    check('fill fills the visible fields', filled === 'ok astra s3cret ', filled);

    // [CLI-5]: a frame of the page's own origin fills; the same origin inside another origin's frame does not.
    const framed = await open('/top');
    const child = framed.frames.find((f) => f.depth === 1 && f.url.endsWith('/login'));
    const nested = framed.frames.find((f) => f.depth === 2);
    const results = [await framed.inTop(fillPage, top, 'astra', 's3cret'), child && await framed.run(child, fillPage, top, 'astra', 's3cret'),
      nested && await framed.run(nested, fillPage, top, 'astra', 's3cret')];
    check('fill works in a same-origin frame, not inside another origin\'s frame',
      results.join(' ') === 'no_field ok origin', `${results.join(' ')} (${framed.frames.length} frames)`);

    // E3: a sandboxed document has the site's URL and an opaque origin; nothing is filled or read there.
    const sandboxed = await open('/sandboxed');
    const sb = [await sandboxed.inTop(fillPage, top, 'astra', 's3cret'), await sandboxed.inTop(capturePage, top), await sandboxed.inTop(fillCode, top, '123456')];
    check('nothing is filled in a document sandboxed by its policy', sb.join(' ') === 'origin origin origin', sb.join(' '));
    const sandboxFrame = await open('/sandbox-frame');
    const inner = sandboxFrame.frames.find((f) => f.depth === 1 && f.url === `${top}/login`);
    const sbr = inner && await sandboxFrame.run(inner, fillPage, top, 'astra', 's3cret');
    check('nothing is filled in a sandboxed frame of the same site', sbr === 'origin', `${sbr} (${inner ? 'frame' : 'no frame'})`);

    // [TOT-2]: a single code field, or a row of one-character boxes.
    const otp = await open('/otp');
    const one = `${await otp.inTop(fillCode, top, '123456')} ${await otp.value('c.value')}`;
    check('fill puts a code into the one-time-code field', one === 'ok 123456', one);
    const boxes = await open('/boxes');
    const six = `${await boxes.inTop(fillCode, top, '987654')} ${await boxes.value('[a,b,c,d,e,f].map((x) => x.value).join("")')}`;
    check('fill spreads a code over one-character boxes', six === 'ok 987654', six);
    check('code fill refuses another origin', await otp.inTop(fillCode, 'https://example.com', '1') === 'origin');

    // [CLI-10]: only https and only the top frame; by autofill token or by name; number and CVC only into their own
    // fields; nothing into a field hidden by an ancestor.
    const values = { 'cc-name': 'Ada L', 'cc-number': '4111111111111111', 'cc-csc': '123', 'cc-exp': '03/29', 'cc-exp-month': '03', 'cc-exp-year': '2029', email: 'a@example.com', tel: '+4612345' };
    const shop = await open('/shop');
    check('card fill refuses a page that is not https', await shop.inTop(fillFields, top, values) === 'origin');
    // The https check is the last condition of the first line; drop it to exercise the rest on this http page.
    const noHttps = { toString: () => fillFields.toString().replace("|| location.protocol !== 'https:'", '') };
    const card = `${await shop.inTop(noHttps, top, values)} ${await shop.value("[num, hid, holder, mm, yy, cvc, mail, note, tel].map((x) => x.value).join('|')")}`;
    check('card fill fills by token and name, not hidden or other fields', card === '6 4111111111111111||Ada L|03|29|123|a@example.com||', card);
    const framedShop = await open('/framed-shop');
    const inChild = await framedShop.run(framedShop.frames.find((f) => f.depth === 1), noHttps, top, values);
    check('cards and identities are not filled in a frame, even of the same origin', inChild === 'origin', String(inChild));

    // [CLI-11]: Save login reads the visible fields once, in the top frame only.
    const typed = await open('/typed');
    const got = await typed.inTop(capturePage, top);
    check('Save login reads the visible fields', got === '{"username":"astra","password":"n3w-pass"}', got);
    check('Save login refuses another origin', await typed.inTop(capturePage, 'https://example.com') === 'origin');
    const framedTyped = await open('/framed-typed');
    const capChild = await framedTyped.run(framedTyped.frames.find((f) => f.depth === 1), capturePage, top);
    check('Save login does not read a frame, even of the same origin', capChild === 'origin', String(capChild));

    // [CLI-5] visible (E4): hidden by an ancestor, moved off screen, clipped, covered or tiny is not visible.
    const hiddenResults = [];
    for (const path of ['/hidden/opacity', '/hidden/offscreen', '/hidden/clipped', '/hidden/covered', '/hidden/tiny']) {
      hiddenResults.push(`${path.split('/')[2]}=${await (await open(path)).inTop(fillPage, top, 'astra', 's3cret')}`);
    }
    check('fill skips fields hidden by an ancestor, off screen, clipped, covered or tiny', hiddenResults.every((r) => r.endsWith('=no_field')), hiddenResults.join(' '));
    const hiddenTyped = await (await open('/hidden/typed-opacity')).inTop(capturePage, top);
    check('Save login skips a password field hidden by an ancestor', hiddenTyped === 'no_field', String(hiddenTyped));
    const below = await (await open('/below')).inTop(fillPage, top, 'astra', 's3cret');
    check('fill reaches a visible form below the fold', below === 'ok', String(below));
    outer.close();
    other.close();
  }

  if (part('pages')) {
    // [PER-2]: a message larger than a browser lets wait on a channel goes over a real one, both ways (#158).
    const largest = await evaluate(popup, `(async () => {
      const { link } = await import(${JSON.stringify(`${base}/src/peer.js`)});
      const [x, y] = [new RTCPeerConnection(), new RTCPeerConnection()];
      x.onicecandidate = (e) => e.candidate && y.addIceCandidate(e.candidate);
      y.onicecandidate = (e) => e.candidate && x.addIceCandidate(e.candidate);
      const ch = x.createDataChannel('rootpass/1', { ordered: true });
      const other = new Promise((resolve) => { y.ondatachannel = (e) => resolve(e.channel); });
      await x.setLocalDescription(await x.createOffer());
      await y.setRemoteDescription(x.localDescription);
      await y.setLocalDescription(await y.createAnswer());
      await x.setRemoteDescription(y.localDescription);
      link(await other, async (req) => ({ s: req.s }));
      if (ch.readyState !== 'open') await new Promise((resolve) => { ch.onopen = resolve; });
      try {
        return (await link(ch, async () => ({})).ask({ s: 'x'.repeat(24 * 1024 * 1024) })).s.length;
      } catch (e) {
        return e.code ?? String(e);
      } finally {
        x.close();
        y.close();
      }
    })()`);
    check('a store of 24 MiB goes over a data channel', largest === 24 * 1024 * 1024, String(largest));
  }

  // [CLI-11], review E6: a captured login waits at most five minutes even when no vault page is unlocked to take it.
  // The keeper's timer counts from the capture time, so a capture dated almost five minutes ago is dropped within
  // seconds; a newer one stays.
  if (part('pages')) {
    const wait = (await import('../src/autofill.js')).SAVE_WAIT_MS;
    const stage = (age) => evaluate(popup, `(async () => { const at = Date.now() - ${age};
      await chrome.storage.session.set({ save: { origin: 'https://example.com', username: 'astra', password: 'n3w-pass', at } });
      await chrome.runtime.sendMessage({ to: 'background', kind: 'keeper' });
      return chrome.runtime.sendMessage({ to: 'keeper', kind: 'save-deadline', at }); })()`);
    const left = () => evaluate(popup, "chrome.storage.session.get('save').then((x) => !!x.save)");
    const armed = await stage(wait - 2000);
    await sleep(4000);
    const gone = !(await left());
    check('a captured login is dropped after five minutes without a vault page', armed === true && gone, `${armed} ${gone}`);
    await stage(0);
    await evaluate(popup, "chrome.runtime.sendMessage({ to: 'background', kind: 'drop-save' })");
    check('a newer capture stays until its own deadline', await left() === true);
    await evaluate(popup, "chrome.storage.session.remove('save')");
  }

  // The real toolbar popup in Firefox, with the permissions a click on the button gives and no others: what the parts
  // above call directly is reached here as the user reaches it. In Chrome a test opens the popup without them (below).
  if (firefox && part('popup')) {
    const { createServer } = await import('node:http');
    const site = createServer((req, res) => {
      res.setHeader('Content-Type', 'text/html');
      res.end(req.url === '/framed' ? '<iframe src="/login"></iframe>' : '<form><input id=u type=email><input id=p type=password></form>');
    });
    await new Promise((r) => site.listen(0, '127.0.0.1', r));
    const top = `http://127.0.0.1:${site.address().port}`;
    const a = await launch();
    browsers.push(a);
    const baseA = await a.loadExtension(ext, { consented: false });
    const vault = await a.page(`${baseA}/src/setup.html`);
    await a.authenticator(vault);
    const set = (s, js) => a.evaluate(s, `(() => { ${js} })()`);
    const status = (s) => a.evaluate(s, "document.getElementById('status').textContent");

    // [CLI-16]: nothing leaves without the consent, and the real prompt, answered with Allow, gives it.
    const choose = (where) => set(vault, `document.getElementById('status').textContent = ''; const f = document.getElementById('signin');
      f.where.checked = ${where === 'sync'}; f.where.dispatchEvent(new Event('change')); f.master.value = f.confirm.value = 'correct horse battery staple'; f.server.value = 'http://127.0.0.1:9';`);
    const answer = (button, url = '') => a.inBrowser(`const w = [...Services.wm.getEnumerator('navigator:browser')].find((x) => x.gBrowser.currentURI.spec.includes(${JSON.stringify(url)}));
      for (let i = 0; i < 100; i++) {
      const n = w.document.getElementById('addon-webext-permissions-notification');
      if (n && w.PopupNotifications.isPanelOpen) { await new Promise((r) => win.setTimeout(r, 600));
        n.querySelector('.popup-notification-${button}-button').click(); return true; }
      await new Promise((r) => win.setTimeout(r, 100)); } return false;`);
    const trySync = async (button) => {
      await choose('sync');
      await a.click(vault, '#signin button[type=submit], #signin button:not([type])');
      const asked = await answer(button);
      return `${asked} ${await a.waitFor(vault, "/^Setup failed/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 20000)}`;
    };
    const refused = await trySync('secondary');
    check('sync asks for the data consent and sends nothing when it is refused', /^true Setup failed: Firefox does not allow/.test(refused), refused);
    const allowed = await trySync('primary'); // nothing listens on that port: now the request itself fails
    check('after Allow the request is made', /^true Setup failed: (?!Firefox does not)/.test(allowed), allowed);
    await a.consent(false);

    await choose('local');
    await set(vault, "document.getElementById('signin').requestSubmit();");
    await a.waitFor(vault, "!document.getElementById('kit').hidden");
    await set(vault, "document.getElementById('kit-confirm').requestSubmit();");
    await a.waitFor(vault, "!document.getElementById('done').hidden");
    const granted = JSON.parse(await a.evaluate(vault, 'chrome.permissions.getAll().then(JSON.stringify)'));
    // [CLI-6], [CLI-16], [DEV-7]: setup on this device alone needs no consent, and the only host is the passkey's.
    check('setup on this device asks for no data consent', granted.data_collection.length === 0 && granted.origins.join() === 'https://passkey.rootpass.56k.guru/*',
      `${granted.data_collection} ${granted.origins} ${await status(vault)}`);
    await a.navigate(vault, `${baseA}/src/vault.html`);
    const unlock = async () => {
      await a.front(vault);
      await set(vault, "document.getElementById('unlock').requestSubmit();");
      return a.waitFor(vault, "!document.getElementById('open').hidden && 'open'");
    };
    await unlock();
    await set(vault, `document.getElementById('new').click(); const f = document.getElementById('editor'); f.elements.title.value = 'Site';
      f.elements.username.value = 'astra'; f.elements.password.value = 's3cret'; f.elements.url.value = ${JSON.stringify(top)}; f.requestSubmit();`);
    await a.waitFor(vault, "document.querySelectorAll('#items li button.link').length");

    // [CLI-3], [CLI-5]: the vault page closed and longer idle than Firefox keeps an event page (30 s), the popup fills.
    const page1 = await a.page(`${top}/login`);
    await a.navigate(vault, 'about:blank');
    await sleep(40_000);
    const fill = async (s) => {
      await a.front(s);
      const p = await a.openPopup();
      const shown = await a.waitFor(p, "document.querySelector('#matches button')?.textContent", 5000);
      if (shown) await a.evaluate(p, "document.querySelector('#matches button').click()");
      await sleep(1000);
      return shown;
    };
    const shown = await fill(page1);
    const filled = await a.evaluate(page1, "u.value + ' ' + p.value");
    check('the popup fills after the vault closed, past the time Firefox ends an idle event page', filled === 'astra s3cret' && !await a.popupOpen(), `${shown}: ${filled}`);
    const framed = await a.page(`${top}/framed`);
    await fill(framed);
    const inner = await a.evaluate(framed, "[...frames[0].document.querySelectorAll('input')].map((i) => i.value).join(' ')");
    check('the popup fills a frame of the same origin', inner === 'astra s3cret', inner);

    // Locked, the popup offers Unlock: the vault page opens in a small window, unlocks at once and shows what fits the
    // tab the popup was opened on; picking the login fills that tab and closes the window ([CLI-5]). Firefox cannot
    // ask for a passkey in the popup itself (bug 2026687).
    const windows = () => a.inBrowser("return [...Services.wm.getEnumerator('navigator:browser')].map((w) => [w.gBrowser.currentURI.spec, w.document.documentElement.hasAttribute('privatebrowsingmode')].join(' '));");
    await a.front(page1);
    await a.evaluate(page1, "u.value = p.value = ''; 0");
    await a.evaluate(await a.openPopup(), "chrome.runtime.sendMessage({ to: 'keeper', kind: 'lock' }).then(() => 0, () => 0)");
    const lockedPopup = await a.openPopup();
    const lockedText = await status(lockedPopup);
    await a.evaluate(lockedPopup, "[...document.querySelectorAll('#actions button')].find((b) => b.textContent === 'Unlock').click()");
    let small;
    for (let i = 0; i < 40 && !(small = await a.find('/src/vault.html')); i++) await sleep(250);
    const offered = await a.waitFor(small, "!document.getElementById('fill').hidden && document.getElementById('open').hidden !== undefined && document.querySelector('#fill-logins button')?.textContent", 20000);
    const hidden = await a.evaluate(small, "document.body.classList.contains('fill') && getComputedStyle(document.getElementById('open')).display === 'none'");
    if (offered) await a.evaluate(small, "document.querySelector('#fill-logins button').click()");
    await sleep(1500);
    const viaUnlock = await a.evaluate(page1, "u.value + ' ' + p.value");
    const after = await windows();
    check('Unlock in the locked popup unlocks in a small window, which fills the page and closes', /^Rootpass is locked/.test(lockedText ?? '') && /^Site/.test(offered ?? '') && hidden === true
      && viaUnlock === 'astra s3cret' && after.length === 1, `${lockedText} / ${offered} / ${hidden} / ${viaUnlock} / ${after.join(', ')}`);
    const stillOpen = await status(await a.openPopup());
    check('after that the popup fills without another unlock', /^Fill on /.test(stillOpen ?? ''), String(stillOpen));
    await a.closePopup();

    // [CLI-11]: Save login from the popup opens the vault in a window of its own, which unlocks and takes the login.
    await a.front(page1);
    await a.evaluate(page1, "p.value = 'n3w-pass'; 0");
    await a.evaluate(await a.openPopup(), "[...document.querySelectorAll('#actions button')].find((b) => /^Save login/.test(b.textContent)).click()");
    await sleep(2000);
    const opened = await windows();
    check('Save login in the popup opens the vault window', opened.length === 2 && opened.some((w) => w.includes('/src/vault.html')), opened.join(', '));

    // [CLI-16]: the vault's own window, which has no toolbar, shows the consent prompt too.
    const vaultWindow = await a.find('/src/vault.html');
    const unlockedItself = await a.waitFor(vaultWindow, "!document.getElementById('open').hidden && 'open'");
    check('the vault that Save login opened unlocks at once and shows the whole vault', unlockedItself === 'open'
      && await a.evaluate(vaultWindow, "!document.body.classList.contains('fill')"), String(unlockedItself));
    await a.evaluate(vaultWindow, "document.getElementById('breach-bar').hidden = false; document.getElementById('breach-bar').scrollIntoView()");
    await a.click(vaultWindow, '#breach-check');
    const inVault = await answer('secondary', '/src/vault.html');
    const breach = await a.waitFor(vaultWindow, "/failed/.test(document.getElementById('breach-state').textContent) && document.getElementById('breach-state').textContent", 10000);
    check('the vault window asks for the data consent, and the breach check sends nothing without it', inVault && /Firefox does not allow/.test(breach), `${inVault} ${breach}`);
    await a.evaluate(vaultWindow, "document.getElementById('lock').click()");

    // [CLI-3]: away from the computer, the keeper locks and the captured login goes.
    await a.lockScreen();
    await sleep(500);
    await a.front(page1);
    const p = await a.openPopup();
    const left = await a.evaluate(p, "chrome.storage.session.get('save').then((x) => !!x.save)");
    check('the keeper locks and drops a captured login when the computer is not used', /^Rootpass is locked/.test(await status(p)) && left === false, `${await status(p)} ${left}`);
    await a.closePopup();

    // A private window, once the user allows the extension there: its pages have no storage of their own.
    await a.inBrowser(`const { ExtensionPermissions } = ChromeUtils.importESModule('resource://gre/modules/ExtensionPermissions.sys.mjs');
      const { AddonManager } = ChromeUtils.importESModule('resource://gre/modules/AddonManager.sys.mjs');
      await ExtensionPermissions.add(extension.id, { permissions: ['internal:privateBrowsingAllowed'], origins: [] });
      for (const w of Services.wm.getEnumerator('navigator:browser')) if (w.gBrowser.currentURI.spec.includes('/src/vault.html')) w.close();
      await (await AddonManager.getAddonByID(extension.id)).reload();`);
    await a.inBrowser(`const w = win.OpenBrowserWindow({ private: true }); await new Promise((r) => w.addEventListener('load', r, { once: true }));
      await new Promise((r) => w.setTimeout(r, 2000));`);
    const inPrivate = await status(await a.openPopup());
    await a.evaluate('popup', "[...document.querySelectorAll('#actions button')].find((b) => b.textContent === 'Unlock').click()");
    await sleep(2000);
    const normal = await windows();
    check('the popup works in a private window and opens the vault in a normal one', /^Rootpass is locked/.test(inPrivate ?? '') && normal.some((w) => /vault\.html false$/.test(w)),
      `${inPrivate} ${normal.join(', ')}`);
    site.close();
  }

  // [CLI-5]: unlock in Chrome's real toolbar popup. The device is set up from the popup itself, since the virtual
  // authenticator belongs to one page.
  if (!firefox && part('popup')) {
    const a = await launch();
    browsers.push(a);
    await a.loadExtension(ext);
    const p = await a.openPopup();
    const { authenticatorId } = await a.authenticator(p);
    const made = await a.evaluate(p, `(async () => {
      const [{ loadCore, random }, { setUpDevice }, db, { buildItem }] = await Promise.all(['core', 'device', 'db', 'items'].map((m) => import('./' + m + '.js')));
      const core = await loadCore();
      const account = core.accountGenerate(random);
      const at = Math.floor(Date.now() / 1000);
      const { device } = await setUpDevice({ account, r: core.seedGenerate(random), label: 'Popup', strict: false });
      const store = core.Store.create(account, 'Personal', device, 'Popup', false, new Uint8Array(), at, random);
      const rec = store.putItem(new Uint8Array(), JSON.stringify(buildItem('login', { title: 'Site', username: 'astra', password: 's3cret', url: 'https://example.com' }, at)), random);
      const head = store.commit(random);
      const sid = JSON.parse(head).store;
      await db.put('records', sid + '/' + JSON.parse(rec).id, rec);
      await db.put('heads', sid, head);
      await db.put('meta', 'identity', { account });
      await db.put('meta', 'rootcard', { at });
      return 'made'; })().catch((e) => 'failed: ' + e.message)`);
    const state = (ms = 10000) => a.waitFor(p, `(() => { const t = document.getElementById('status')?.textContent ?? '';
      return !/^(Loading|Unlocking|$)/.test(t) && document.querySelector('#actions button') && t + ' | ' + document.querySelector('#actions button').textContent; })()`, ms);
    const reload = async () => { await a.evaluate(p, 'location.reload(); 0'); await sleep(700); return state(); };
    const clickUnlock = () => a.evaluate(p, "[...document.querySelectorAll('#actions button')].find((b) => b.textContent === 'Unlock').click(); 0");
    const relock = () => a.evaluate(p, "chrome.runtime.sendMessage({ to: 'keeper', kind: 'lock' }).then(() => 0, () => 0)");
    const title = () => a.evaluate(p, "chrome.runtime.sendMessage({ kind: 'matches', url: 'https://example.com/login' }).then((m) => m?.[0]?.title ?? null, () => null)");
    const before = await reload();
    await clickUnlock();
    const after = await a.waitFor(p, "[...document.querySelectorAll('#actions button')].some((b) => b.textContent === 'Open Rootpass') && document.getElementById('status').textContent", 15000);
    check('the popup unlocks by itself, without the vault page', /^Rootpass is locked/.test(before) && !!after && await title() === 'Site' && !await a.find('/src/vault.html'), `${before} / ${after} / ${made}`);

    // [CLI-3]: a screen lock while the passkey dialog is open is not lost.
    await relock();
    await reload();
    await a.evaluate(p, `(() => { const get = navigator.credentials.get.bind(navigator.credentials);
      navigator.credentials.get = async (o) => { const r = await get(o); await new Promise((f) => setTimeout(f, 2000)); return r; }; })()`);
    await clickUnlock();
    await sleep(1000);
    await a.lockScreen();
    const meanwhile = await a.waitFor(p, "/locked during/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 15000);
    check('a screen lock during an unlock in the popup is not lost', !!meanwhile && await title() === null, String(meanwhile));

    // The passkey is not confirmed: still locked, and the popup says so.
    await reload();
    await a.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: false }, p);
    await clickUnlock();
    const refused = await a.waitFor(p, "/not confirmed/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 15000);
    check('a passkey that is not confirmed leaves the popup locked', !!refused && await title() === null, String(refused));

    // A popup that closed while the passkey was asked for left its mark: the vault page unlocks from then on.
    const allowed = () => a.evaluate(p, "import('./popup-unlock.js').then((m) => m.canUnlockHere())");
    const free = await allowed();
    await a.evaluate(p, "chrome.storage.session.set({ popupUnlock: true }).then(() => 0)");
    const marked = await allowed();
    await a.evaluate(p, "chrome.storage.session.remove('popupUnlock').then(() => 0)");
    check('after a popup that closed during the passkey the vault page unlocks', free === true && marked === false, `${free} ${marked}`);

    // The master password is due ([UNL-3]): the vault page asks for it.
    await a.evaluate(p, "import('./db.js').then((db) => db.put('meta', 'rootcard', { at: 1 })).then(() => 0)");
    await clickUnlock();
    let vault;
    for (let i = 0; i < 40 && !(vault = await a.find('/src/vault.html')); i++) await sleep(250);
    const due = vault && await a.waitFor(vault, "!document.getElementById('strict-pw').hidden && document.getElementById('status').textContent", 15000);
    check('where the password is due the popup opens the vault page', /Enter your master password/.test(due ?? ''), String(due));
  }

  // A password identity (SPEC §3.1), in browsers of its own: no rootcard host is needed. The sync steps need a
  // rootpassd that accepts password identities (the default) at ROOTPASS_TEST_PW_SERVER.
  if (part('password')) {
    const master = 'correct horse battery staple';
    const a = await launch();
    browsers.push(a);
    const baseA = await a.loadExtension(ext);
    const tabA = await a.page(`${baseA}/src/setup.html`);
    await a.authenticator(tabA);
    const text = (b, t, el = 'status') => b.evaluate(t, `document.getElementById('${el}').textContent`);
    // The first choices ([S1-1], [CLI-13]): a master password, only on this device; a server is asked for only with the
    // choice that needs it.
    const shownFor = await a.evaluate(tabA, `(() => { const f = document.getElementById('signin');
      const see = () => ['s1-password', 's1-rootcard', 'server-row'].filter((x) => !document.getElementById(x).hidden).join('+');
      const out = [see()];
      // Sync is one checkbox ([CLI-13]): ticked, then cleared.
      for (const v of ['rootcard', 'sync', 'password', 'sync', 'join', 'new']) { f.querySelector('input[value=' + v + ']').click(); out.push(see()); }
      return out.join(' '); })()`);
    check('setup starts with a master password and shows a server only where it is needed', shownFor
      === 's1-password s1-rootcard s1-rootcard+server-row s1-password+server-row s1-password s1-password+server-row s1-password', shownFor);
    await a.evaluate(tabA, `(() => { const f = document.getElementById('signin');
      f.querySelector('input[value=password]').click(); f.master.value = ${JSON.stringify(master)};
      f.confirm.value = 'another password 123'; f.requestSubmit(); })()`);
    const differ = await a.waitFor(tabA, "/not the same/.test(document.getElementById('status').textContent) && 'y'", 10000);
    check('a new master password is typed twice', differ === 'y', await text(a, tabA));
    await a.evaluate(tabA, `(() => { const f = document.getElementById('signin');
      f.master.value = 'short'; f.confirm.value = 'short'; f.master.minLength = 0; f.requestSubmit(); })()`);
    const weak = await a.waitFor(tabA, "/at least 12/.test(document.getElementById('status').textContent) && 'y'", 10000);
    check('a short master password is refused', weak === 'y', await text(a, tabA));
    await a.evaluate(tabA, `(() => { const f = document.getElementById('signin');
      f.master.value = ${JSON.stringify(master)}; f.confirm.value = ${JSON.stringify(master)}; f.requestSubmit(); })()`);
    const kitText = await a.waitFor(tabA, "document.getElementById('kit').hidden ? '' : document.getElementById('kit-code').textContent", 60000);
    const [kit, account] = [(kitText ?? '').split('\n')[0], /Account id: (U[0-9A-Z]{26})\n/.exec(kitText ?? '')?.[1]];
    check('password setup shows the kit with the account id', /^RP1-/.test(kit) && !!account, kitText ? 'RP1-… / account id' : await text(a, tabA));
    check('the kit says to keep it apart from the master password', /together open everything\. Keep the kit apart/.test(kitText ?? ''), '');
    // [KIT-2]: Print sends a sheet with the kit's text and nothing else of the page; it is gone when the dialog closes.
    const printed = JSON.parse(await a.evaluate(tabA, `(() => { let seen = 'not printed';
      window.print = () => { const sheet = document.getElementById('kit-sheet');
        seen = sheet && document.body.classList.contains('print-kit') && sheet.parentElement === document.body ? sheet.textContent : 'no sheet'; };
      document.getElementById('kit-print').click(); window.dispatchEvent(new Event('afterprint'));
      return JSON.stringify([seen, !document.getElementById('kit-sheet') && !document.body.classList.contains('print-kit')]); })()`));
    check('the kit prints as a sheet of its own, which is then gone', printed[0].includes(kit) && printed[0].includes(account) && /never write the password on it/.test(printed[0]) && printed[1] === true,
      printed[0].replace(/RP1-[0-9A-Z-]+/g, 'RP1-…'));
    const groups = await a.evaluate(tabA, "[...document.querySelectorAll('.kit-group')].every((l) => l.hidden)");
    check('no kit groups are retyped in a password identity', groups === true, String(groups));
    await a.evaluate(tabA, "document.getElementById('kit-confirm').requestSubmit()");
    const made = await a.waitFor(tabA, "document.getElementById('status').textContent.startsWith('Rootpass is set up') && 'yes'");
    check('password setup creates the store', made === 'yes', await text(a, tabA));
    // [PW-4]: nothing on the device tests a guess of the password without the passkey.
    const meta = await a.evaluate(tabA, "import('./db.js').then((d) => d.get('meta', 'device'))");
    check('a password identity stores no pin of R', meta && !('pin' in meta) && meta.account === account, JSON.stringify(Object.keys(meta ?? {})));
    // The button has a box of its own: with the id of the vault's `open` section it once took that section's `display: contents` and showed as white text on white.
    check('setup ends with a button that opens the vault', await a.evaluate(tabA, "!document.getElementById('done').hidden && document.getElementById('open-vault').getBoundingClientRect().width > 40"), '');
    // [UNL-1]: Open Rootpass there opens the vault with the device half setup just got. The new
    // window has no authenticator in Chrome, so it could not unlock by asking for the passkey itself.
    // This tab has the authenticator and stays for the steps that follow.
    await a.front(tabA);
    await a.evaluate(tabA, "window.close = () => { window.closed_ = true; }; document.getElementById('open-vault').click(); 0");
    let first;
    for (let i = 0; i < 40 && !(first = await a.find('/src/vault.html')); i++) await sleep(250);
    const handed = first && await a.waitFor(first, "!document.getElementById('open').hidden && document.getElementById('store-name').textContent", 10000);
    check('the vault that setup opens is open without asking for the passkey again', handed === 'Personal', String(handed || (first && await text(a, first))));
    check('setup closes once the vault took over', await a.waitFor(tabA, 'window.closed_ === true', 5000) === true);
    // The keeper got the keys as at any unlock, and Lock ends it all: the next unlock asks for the passkey.
    if (first) {
      await a.evaluate(first, "document.getElementById('lock').click()");
      const again = await a.evaluate(first, "import('./handoff.js').then((h) => h.takeHalf()).then((x) => x === undefined)");
      check('the half is handed on once', again === true, String(again));
      await a.closePage(first);
    }
    // A browser that holds a store is never set up again from the setup page.
    await a.navigate(tabA, `${baseA}/src/setup.html`);
    await sleep(1000);
    const setUpAgain = await a.evaluate(tabA, "!document.getElementById('already').hidden && document.getElementById('signin').hidden");
    check('the setup page refuses a browser that is set up', setUpAgain === true, String(setUpAgain));

    // Opened from setup or by the popup's Unlock, the vault page starts the unlock itself: the passkey is all the user
    // is asked for. The fragment that says so is used once, so a reloaded or restored window asks for nothing.
    await a.navigate(tabA, `${baseA}/src/vault.html#unlock`);
    await a.front(tabA);
    const open = await a.waitFor(tabA, "!document.getElementById('open').hidden && document.getElementById('store-name').textContent");
    check('a password identity unlocks with the passkey, without a click when the popup or setup opened the vault', open === 'Personal', open || await text(a, tabA));
    const asked = await a.evaluate(tabA, 'location.hash');
    check('the request to unlock at once is used once', asked === '', String(asked));
    // Asked to unlock for a tab that is gone, the page shows the vault.
    await a.evaluate(tabA, "document.getElementById('lock').click(); location.hash = '#fill=999999'; 0");
    const whole = await a.waitFor(tabA, "!document.getElementById('open').hidden && document.getElementById('fill').hidden && !document.body.classList.contains('fill') && 'vault'", 15000);
    check('asked to fill a tab that is gone, the vault page shows the vault', whole === 'vault', String(whole));
    const named = await a.evaluate(tabA, "[...document.querySelectorAll('.secret-name')].every((e) => e.textContent === 'master password')");
    check('the vault asks for the master password, not a rootcard password', named === true, String(named));
    const capital = await a.evaluate(tabA, "[...document.querySelectorAll('label > .secret-name')].map((e) => getComputedStyle(e, '::first-letter').textTransform + (e === e.parentElement.firstChild)).join()");
    check('a label that starts with the name of the secret starts with a capital', /^(uppercasetrue,?)+$/.test(capital ?? ''), String(capital));
    // A new item's editor offers Copy only under a field that holds something, however the value got there.
    const copies = await a.evaluate(tabA, `(() => { document.getElementById('new').click(); const f = document.getElementById('editor');
      const shown = (name) => getComputedStyle(f.elements[name].parentElement.querySelector('.copy-value')).display !== 'none';
      f.elements.title.value = 'Example'; f.elements.password.value = 'clipboard secret 1';
      return [shown('username'), shown('password'), shown('url')].join(); })()`);
    check('the editor offers Copy only under a field that holds something', copies === 'false,true,false', String(copies));
    await a.evaluate(tabA, "document.getElementById('editor').requestSubmit()");
    await a.waitFor(tabA, "document.querySelectorAll('#items li button.link').length");
    // A note that something was done goes at the next click anywhere, though not at one right after it; an error stays.
    const note = await a.waitFor(tabA, "document.getElementById('status').textContent === 'Saved.' && 'Saved.'", 10000);
    const tap = "document.getElementById('items').dispatchEvent(new PointerEvent('pointerdown', { bubbles: true })); document.getElementById('status').textContent";
    const atOnce = await a.evaluate(tabA, tap);
    await new Promise((r) => setTimeout(r, 1700));
    const later = await a.evaluate(tabA, tap);
    check('a note stays through the click that made it and goes at the next one', note === 'Saved.' && atOnce === 'Saved.' && later === '', `${note}/${atOnce}/${later}`);

    // [EXP-3], [PW-4]: the typed master password is checked against the open store.
    const plainDir = mkdtempSync(join(tmpdir(), 'rootpass-pw-plain-'));
    await a.downloadTo(plainDir);
    const exportWith = async (pw) => {
      await a.evaluate(tabA, `(() => { document.getElementById('status').textContent = ''; const f = document.getElementById('plain-export');
        f.password.value = ${JSON.stringify(pw)}; f.understood.checked = true; f.format.value = 'bitwarden-json'; f.requestSubmit(); })()`);
      return a.waitFor(tabA, "/Downloaded|Could not/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 30000);
    };
    const refused = await exportWith('a wrong master password');
    check('a wrong master password is refused', /not the master password/.test(refused ?? '') && readdirSync(plainDir).length === 0, String(refused));
    const exported = await exportWith(master);
    check('the master password allows the unencrypted export', /^Downloaded 1 items unencrypted/.test(exported ?? ''), String(exported));
    // Chrome may still be writing the file when the page says so: removed under it, the folder would not be empty.
    for (let i = 0; i < 40 && !readdirSync(plainDir).some((n) => n.endsWith('.json') && statSync(join(plainDir, n)).size > 0); i++) await sleep(250);
    rmSync(plainDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });

    // [UNL-3], [PW-4], [PW-6]: when the master password is due, it is compared with the cached R behind the passkey.
    await a.evaluate(tabA, "document.getElementById('lock').click()");
    await a.evaluate(tabA, "import('./db.js').then((d) => d.put('meta', 'rootcard', { at: 0 }))");
    await a.evaluate(tabA, "document.getElementById('unlock').requestSubmit()");
    const due = await a.waitFor(tabA, "/Enter your master password/.test(document.getElementById('status').textContent) && !document.getElementById('strict-pw').hidden && 'y'", 15000);
    check('the master password is asked again when due', due === 'y', await text(a, tabA));
    await a.evaluate(tabA, "(() => { const f = document.getElementById('unlock'); f.password.value = 'a wrong master password'; f.requestSubmit(); })()");
    const stay = await a.waitFor(tabA, "/Unlock failed/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 30000);
    check('a wrong master password does not unlock', /not the master password/.test(stay ?? '') && await a.evaluate(tabA, "document.getElementById('open').hidden"), String(stay));
    await a.evaluate(tabA, `(() => { const f = document.getElementById('unlock'); f.password.value = ${JSON.stringify(master)}; f.requestSubmit(); })()`);
    const again = await a.waitFor(tabA, "!document.getElementById('open').hidden && 'open'", 30000);
    const at = await a.evaluate(tabA, "import('./db.js').then((d) => d.get('meta', 'rootcard')).then((c) => c.at)");
    check('the right master password unlocks and is remembered as typed', again === 'open' && at > 0, `${again} ${at} ${await text(a, tabA)}`);

    // [CLI-4]: a copied password is cleared after 30 seconds, also when the vault page has lost focus to the site (the
    // usual case: copy, switch, paste) and when it has closed. Another extension page reads the clipboard.
    {
      const copyPassword = async () => {
        await a.evaluate(tabA, "document.getElementById('status').textContent = ''; document.querySelector('#items li button[title=\"Copy password\"]').click()");
        await a.waitFor(tabA, "document.getElementById('status').textContent.startsWith('Copied') && 'y'", 10000);
      };
      const other = await a.page(`${baseA}/src/prf-check.html`);
      const clipboard = () => a.clipboard(other);
      // The keeper clears it 30 seconds after the copy: not well before, and within a few seconds after.
      const cleared = async (since) => {
        await sleep(since + 25_000 - Date.now());
        const early = await clipboard();
        let now = early;
        while (now !== '' && Date.now() < since + 40_000) {
          await sleep(500);
          now = await clipboard();
        }
        return early === '' ? 'cleared too early' : JSON.stringify(now);
      };
      const secret = (v) => (v === 'clipboard secret 1' ? 'copied' : `not copied (${JSON.stringify(v)})`);
      await a.front(tabA);
      await copyPassword();
      const copiedAt = Date.now();
      const copied = await clipboard();
      const after = await cleared(copiedAt);
      check('the clipboard is cleared while the vault page is in the background', copied === 'clipboard secret 1' && after === '""', `${secret(copied)} ${after}`);
      await a.front(tabA);
      await copyPassword();
      const againAt = Date.now();
      const again = await clipboard();
      await a.navigate(tabA, 'about:blank');
      const closed = await cleared(againAt);
      check('the clipboard is cleared after the vault page closes', again === 'clipboard secret 1' && closed === '""', `${secret(again)} ${closed}`);
      await a.closePage(other);
      await a.navigate(tabA, `${baseA}/src/vault.html`);
      await sleep(1500);
      await a.evaluate(tabA, "document.getElementById('unlock').requestSubmit()");
      await a.waitFor(tabA, "!document.getElementById('open').hidden && 'open'", 30000);
    }

    // [CLI-3]: an open vault page locks with the screen, or in Firefox when the computer was not used.
    {
      await a.lockScreen();
      const locked = await a.waitFor(tabA, "document.getElementById('open').hidden && document.getElementById('status').textContent", 10000);
      check('an open vault page locks with the screen', locked === (firefox ? 'Locked while the computer was not used.' : 'Locked with the screen.'), String(locked));
      // A screen lock while an unlock is running stops it (#121).
      await a.evaluate(tabA, "document.getElementById('unlock').requestSubmit(); 0");
      await a.lockScreen();
      const stopped = await a.waitFor(tabA, "/was locked during|Locked w/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 15000);
      await sleep(1000);
      check('a screen lock during an unlock is not lost', !!stopped && await a.evaluate(tabA, "document.getElementById('open').hidden"), String(stopped));
      // [IMP-1], [CLI-3]: a lock takes a new kit's code from the page.
      await a.evaluate(tabA, "document.getElementById('unlock').requestSubmit()");
      await a.waitFor(tabA, "!document.getElementById('open').hidden && 'open'", 30000);
      await a.evaluate(tabA, `(() => { const f = document.getElementById('kit-new'); f.password.value = ${JSON.stringify(master)}; f.requestSubmit(); })()`);
      const kitUp = await a.waitFor(tabA, "!document.getElementById('kit-show').hidden && /RP1-/.test(document.getElementById('kit-code').textContent)", 30000);
      // [KIT-2]: with the print dialog open (it never closes here), the sheet for the printer holds the kit too.
      const sheetUp = await a.evaluate(tabA, "window.print = () => {}; document.getElementById('kit-print').click(); /RP1-/.test(document.getElementById('kit-sheet')?.textContent ?? '')");
      await a.lockScreen();
      const kitLeft = await a.waitFor(tabA, "document.getElementById('open').hidden && [document.getElementById('kit-code').textContent, document.getElementById('kit-show').hidden, !document.getElementById('kit-sheet')].join('/')", 10000);
      check('a lock clears a new kit that is on screen, and its sheet for the printer', kitUp === true && sheetUp === true && kitLeft === '/true/true', kitLeft === '/true/true' ? '' : `the code is still there (${sheetUp} ${kitLeft})`);
      await a.evaluate(tabA, "document.getElementById('unlock').requestSubmit()");
      await a.waitFor(tabA, "!document.getElementById('open').hidden && 'open'", 30000);
    }

    const pwServer = process.env.ROOTPASS_TEST_PW_SERVER;
    if (!pwServer) {
      console.log('skip - password identity sync: set ROOTPASS_TEST_PW_SERVER to a rootpassd that accepts them (the default)');
    } else {
      // [SRV-21]: the first device creates the identity at the server with its own key, without a password.
      await a.evaluate(tabA, `(() => { const f = document.getElementById('connect'); f.elements.url.value = ${JSON.stringify(pwServer)}; f.requestSubmit(); })()`);
      const up = await a.waitFor(tabA, "/uploaded|current|failed|could not/.test(document.getElementById('sync-state').textContent) && document.getElementById('sync-state').textContent", 60000);
      check('a password identity syncs', /uploaded/.test(up ?? ''), up);
      const shown = await text(a, tabA, 'account-id');
      check('the vault shows the account id for a new device', shown === account, shown);

      // [CLI-13]: a new rootpass that syncs from the start: a server that cannot be reached ends the setup before a kit
      // is shown; with one that can, the first unlock sends the store and nothing has to be turned on.
      {
        const n = await launch();
        browsers.push(n);
        const baseN = await n.loadExtension(ext);
        const tabN = await n.page(`${baseN}/src/setup.html`);
        await n.authenticator(tabN);
        const startWith = (url) => n.evaluate(tabN, `(() => { const f = document.getElementById('signin');
          f.querySelector('input[value=password]').click(); f.where.checked = true; f.where.dispatchEvent(new Event('change'));
          f.master.value = ${JSON.stringify(master)}; f.confirm.value = ${JSON.stringify(master)};
          f.server.value = ${JSON.stringify(url)}; f.requestSubmit(); })()`);
        const local = await n.evaluate(tabN, "!document.getElementById('signin').where.checked && document.getElementById('server-row').hidden && document.getElementById('server-note').hidden && document.getElementById('signin').server.value === ''");
        check('a new rootpass stays on the device unless a server is chosen', local === true, String(local));
        await startWith('http://127.0.0.1:9');
        const lost = await n.waitFor(tabN, "/^Setup failed/.test(document.getElementById('status').textContent) && document.getElementById('kit').hidden && 'y'", 60000);
        check('a server that cannot be reached ends the setup before the kit', lost === 'y', await text(n, tabN));
        await startWith(pwServer);
        const ready = await n.waitFor(tabN, "!document.getElementById('kit').hidden && 'y'", 60000);
        await n.evaluate(tabN, "document.getElementById('kit-confirm').requestSubmit()");
        const synced = await n.waitFor(tabN, "!document.getElementById('done-sync').hidden && document.getElementById('done-local').hidden && 'y'", 30000);
        check('setup with a server says that sync is on', ready === 'y' && synced === 'y', await text(n, tabN));
        await n.navigate(tabN, `${baseN}/src/vault.html`);
        await sleep(1500);
        await n.evaluate(tabN, "document.getElementById('unlock').requestSubmit()");
        const sent = await n.waitFor(tabN, "/uploaded|failed|could not/.test(document.getElementById('sync-state').textContent) && document.getElementById('sync-state').textContent", 60000);
        check('the first unlock sends the new store', /uploaded/.test(sent ?? ''), sent);
        const ka = await n.evaluate(tabN, "import('./db.js').then((d) => d.get('meta', 'kitauth')).then((k) => k.sent)");
        check('the server has the kit auth key', ka === new URL(pwServer).origin, String(ka));
        // These sign-ins count against the address ([SRV-10]): a fresh window for the steps that follow.
        await sleep((61 - (Math.floor(Date.now() / 1000) % 60)) * 1000);
      }

      // [ENR-3], [PW-5], [SRV-22]: a second browser joins with the account id and the master password.
      const join = async (pw, label) => {
        const b = await launch();
        browsers.push(b);
        const baseB = await b.loadExtension(ext);
        const tabB = await b.page(`${baseB}/src/setup.html`);
        await b.authenticator(tabB);
        await b.evaluate(tabB, `(() => { const f = document.getElementById('signin');
          f.querySelector('input[value=password]').click(); f.querySelector('input[value=join]').click();
          f.account.value = ${JSON.stringify(account.toLowerCase())}; f.master.value = ${JSON.stringify(pw)}; f.label.value = ${JSON.stringify(label)};
          f.server.value = ${JSON.stringify(pwServer)}; f.requestSubmit(); })()`);
        const code = await b.waitFor(tabB, "!document.getElementById('join').hidden && document.getElementById('join-code').textContent", 60000);
        await a.evaluate(tabA, `(() => { document.getElementById('status').textContent = ''; const f = document.getElementById('enroll'); f.elements.code.value = ${JSON.stringify(code)}; f.requestSubmit(); })()`);
        const seen = await a.waitFor(tabA, "!document.getElementById('enroll-ask').hidden && document.getElementById('enroll-label').textContent");
        await a.evaluate(tabA, "document.getElementById('enroll-approve').click()");
        return { b, baseB, tabB, code, seen };
      };
      const wrong = await join('not the master password', 'Mistyped');
      const no = await a.waitFor(tabA, "/was added|Could not add/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 30000);
      check('a device with a mistyped master password is not enrolled', /Could not add the device: The master password typed/.test(no ?? ''), `${wrong.seen} | ${no}`);
      const second = await join(master, 'Second');
      check('the approver sees the joining label', second.seen === 'Second', String(second.seen || second.code));
      const joined = await second.b.waitFor(second.tabB, "/set up with|expired|failed/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 60000);
      check('the second browser joins the password identity', /set up with 1 store/.test(joined ?? ''), joined);
      await second.b.navigate(second.tabB, `${second.baseB}/src/vault.html`);
      await sleep(1500);
      await second.b.evaluate(second.tabB, "document.getElementById('unlock').requestSubmit()");
      const items = await second.b.waitFor(second.tabB, "!document.getElementById('open').hidden && [...document.querySelectorAll('#items li button.link')].map((x) => x.textContent).join(',')");
      check('the second browser reads the items', items === 'Example', items || await text(second.b, second.tabB));

      // [CLI-15]: a second store. It gets every device, autofill answers from both stores, and the other browser keeps
      // it only after the user accepts it ([HED-12]).
      {
        const { b, tabB } = second;
        const names = (br, t) => br.evaluate(t, "[...document.getElementById('store-select').options].map((o) => o.textContent).join(',')");
        const listed = (br, t) => br.evaluate(t, "[...document.querySelectorAll('#items li button.link')].map((x) => x.textContent).join(',')");
        await a.evaluate(tabA, `(() => { document.getElementById('status').textContent = ''; const f = document.getElementById('store-new');
          f.elements.name.value = 'Work'; f.requestSubmit(); })()`);
        const added = await a.waitFor(tabA, "/Store Work added|Could not/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 15000);
        const shownA = await a.evaluate(tabA, "!document.getElementById('store-select').hidden && document.getElementById('store-name').textContent");
        check('a new store is added and shown', /Store Work added/.test(added ?? '') && shownA === 'Work' && await names(a, tabA) === 'Personal,Work' && await listed(a, tabA) === '', `${added} ${shownA} ${await names(a, tabA)}`);
        await a.evaluate(tabA, `(() => { document.getElementById('new').click(); const f = document.getElementById('editor');
          f.elements.title.value = 'Work login'; f.elements.username.value = 'ada'; f.elements.password.value = 'work secret';
          f.elements.url.value = 'https://work.example'; f.requestSubmit(); })()`);
        await a.waitFor(tabA, "document.querySelectorAll('#items li button.link').length === 1 && 'y'", 10000);
        const devices = await a.evaluate(tabA, "document.querySelectorAll('#device-list li').length");
        check('the new store lists every device of the identity', devices === 2, String(devices));
        await a.evaluate(tabA, "(() => { const s = document.getElementById('store-select'); s.value = [...s.options].find((o) => o.textContent === 'Personal').value; s.dispatchEvent(new Event('change')); })()");
        check('the selector shows the other store', await listed(a, tabA) === 'Example' && await text(a, tabA, 'store-name') === 'Personal', await listed(a, tabA));
        // The service worker (in Firefox the popup itself) stands in for the popup; the open vault page answers it.
        const bg = await a.background();
        const ask = async (m) => {
          await a.evaluate(bg, `globalThis.__answer = undefined; chrome.runtime.sendMessage(${JSON.stringify(m)})
            .then((r) => { globalThis.__answer = JSON.stringify(r ?? null); }, (e) => { globalThis.__answer = 'error ' + e.message; }); 0`);
          return a.waitFor(bg, 'globalThis.__answer', 10000);
        };
        const matches = await ask({ kind: 'matches', url: 'https://work.example/login' });
        const mid = JSON.parse(matches ?? '[]')[0]?.id;
        const secret = await ask({ kind: 'secret', id: mid, url: 'https://work.example/login' });
        await a.closePopup?.(); // Firefox: it would take the focus that a passkey request needs
        check('autofill answers from a store that is not shown', /"title":"Work login"/.test(matches ?? '') && /"password":"work secret"/.test(secret ?? ''), `${matches} ${!!secret}`);
        await a.evaluate(tabA, "document.getElementById('sync-now').click()");
        const both = await a.waitFor(tabA, "/uploaded|failed/.test(document.getElementById('sync-state').textContent) && document.getElementById('sync-state').textContent", 30000);
        check('sync uploads the new store', /uploaded/.test(both ?? ''), both);

        // Reject first: Not now keeps nothing here.
        await b.evaluate(tabB, "document.getElementById('sync-now').click()");
        const offered = await b.waitFor(tabB, "document.querySelector('#offers .offer')?.textContent", 30000);
        check('another browser is offered the new store, named with its creator', /Work, created on Browser|Work, created on /.test(offered ?? ''), offered);
        await b.evaluate(tabB, "[...document.querySelectorAll('#offers button')].find((x) => x.textContent === 'Not now').click()");
        const kept = await b.evaluate(tabB, "import('./db.js').then((d) => d.all('heads')).then((h) => h.length)");
        await b.evaluate(tabB, "document.getElementById('sync-now').click()");
        await sleep(3000);
        check('a store the user did not accept is not kept or offered again before the next unlock', kept === 1 && await b.evaluate(tabB, "document.querySelectorAll('#offers .offer').length") === 0 && await b.evaluate(tabB, "document.getElementById('store-select').hidden"), String(kept));
        await b.evaluate(tabB, "document.getElementById('lock').click()");
        await b.evaluate(tabB, "document.getElementById('unlock').requestSubmit()");
        await b.waitFor(tabB, "!document.getElementById('open').hidden && 'open'", 30000);
        await b.waitFor(tabB, "document.querySelector('#offers .offer') && 'y'", 30000);
        await b.evaluate(tabB, "[...document.querySelectorAll('#offers button')].find((x) => x.textContent === 'Add store').click()");
        const took = await b.waitFor(tabB, "/was added|Could not/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 15000);
        const heads = await b.evaluate(tabB, "import('./db.js').then((d) => d.all('heads')).then((h) => h.length)");
        check('the accepted store is kept and listed', /Work was added/.test(took ?? '') && heads === 2 && await names(b, tabB) === 'Personal,Work', `${took} ${heads} ${await names(b, tabB)}`);
        // [CLI-15] 5: it got a new key here, which the next sync uploads.
        const rekeyed = await b.waitFor(tabB, `import('./db.js').then(async (d) => {
          for (const h of await d.all('heads')) {
            const { store, epoch } = JSON.parse(h);
            if (epoch === 2 && await d.get('meta', 'base:' + store) === h) return 'y';
          }
        })`, 30000);
        check('the accepted store has a new key, and the server holds it', rekeyed === 'y');
        await b.evaluate(tabB, "(() => { const s = document.getElementById('store-select'); s.value = [...s.options].find((o) => o.textContent === 'Work').value; s.dispatchEvent(new Event('change')); })()");
        check('the other browser reads the new store', await listed(b, tabB) === 'Work login', await listed(b, tabB));
        await b.evaluate(tabB, "(() => { const s = document.getElementById('store-select'); s.value = [...s.options].find((o) => o.textContent === 'Personal').value; s.dispatchEvent(new Event('change')); })()");

        // [CLI-15] 1: a store that does not open (here a head without this browser's entry) does not lock out the others; reject first, then
        // the same store opens again once its head is whole.
        const workId = await b.evaluate(tabB, "[...document.getElementById('store-select').options].find((o) => o.textContent === 'Work').value");
        const whole = await b.evaluate(tabB, `import('./db.js').then(async (d) => { const h = await d.get('heads', '${workId}');
          const o = JSON.parse(h); o.keys = []; // no entry for this browser
          await d.put('heads', '${workId}', JSON.stringify(o)); return h; })`);
        await b.evaluate(tabB, "document.getElementById('lock').click()");
        await b.evaluate(tabB, "document.getElementById('unlock').requestSubmit()");
        const partly = await b.waitFor(tabB, "!document.getElementById('open').hidden && document.getElementById('status').textContent", 30000);
        const why = partly || await b.evaluate(tabB, "`open=${!document.getElementById('open').hidden} status=${document.getElementById('status').textContent}`");
        check('a store that does not open is reported and the others open', /One store did not open/.test(partly ?? '') && await listed(b, tabB) === 'Example' && await b.evaluate(tabB, "document.getElementById('store-select').hidden"), why);
        await b.evaluate(tabB, `import('./db.js').then((d) => d.put('heads', '${workId}', ${JSON.stringify('__WHOLE__')}))`.replace(JSON.stringify('__WHOLE__'), JSON.stringify(whole)));
        await b.evaluate(tabB, "document.getElementById('lock').click()");
        await b.evaluate(tabB, "document.getElementById('unlock').requestSubmit()");
        await b.waitFor(tabB, "!document.getElementById('open').hidden && 'open'", 30000);
        check('the store opens again once its head is whole', await names(b, tabB) === 'Personal,Work', await names(b, tabB));
      }

      // [SRV-16], review E5: a switch to direct is learnt from the server, a switch back to copy only offered; this
      // browser uploads nothing until the user chooses copy here.
      {
        const { b, tabB } = second;
        const choose = async (br, t, mode) => {
          await br.evaluate(t, `(() => { document.getElementById('status').textContent = ''; const f = document.getElementById('mode');
            document.getElementById('settings-toggle').click(); const c = f.elements.copy; if (c.checked !== ('${mode}' === 'copy')) c.click(); })()`);
          return br.waitFor(t, "/server keeps|no longer keeps|Could not/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 30000);
        };
        const relock = async (br, t) => {
          await br.evaluate(t, "document.getElementById('lock').click()");
          await br.evaluate(t, "document.getElementById('unlock').requestSubmit()");
          await br.waitFor(t, "!document.getElementById('open').hidden && 'open'", 30000);
          await sleep(1500);
        };
        const mode = (br, t) => br.evaluate(t, "import('./db.js').then((d) => d.get('meta', 'sync')).then((c) => `${c.mode ?? 'copy'}/${c.offered ?? '-'}/${document.getElementById('mode-offer').hidden ? 'quiet' : 'offer'}`)");
        const toDirect = await choose(a, tabA, 'direct');
        await relock(b, tabB);
        check('the other browser learns a switch to direct', /no longer keeps/.test(toDirect ?? '') && await mode(b, tabB) === 'direct/-/quiet', `${toDirect} ${await mode(b, tabB)}`);
        if (firefox) { // [CLI-16]: taking the consent back closes the direct sync that is under way
          await b.consent(false);
          const stopped = await b.waitFor(tabB, "/does not allow Rootpass to send/.test(document.getElementById('sync-state').textContent) && 'stopped'", 10000);
          await b.consent(true);
          check('taking back the data consent stops direct sync', stopped === 'stopped', await text(b, tabB, 'sync-state'));
        }
        const toCopy = await choose(b, tabB, 'copy');
        await relock(a, tabA);
        const offeredMode = `${await mode(a, tabA)}`;
        check('a switch back to copy is only offered', /server keeps an encrypted copy/.test(toCopy ?? '') && offeredMode === 'direct/copy/offer', `${toCopy} ${offeredMode} ${await text(a, tabA, 'sync-state')} ${await text(a, tabA)}`);
        const accepted = await choose(a, tabA, 'copy');
        check('the user takes the offer on this device', /server keeps an encrypted copy/.test(accepted ?? '') && await mode(a, tabA) === 'copy/-/quiet', `${accepted} ${await mode(a, tabA)}`);
      }

      // [UNL-4], [KIT-5], [SRV-21]: with every device lost, the kit and the master password register a new one.
      const recoverWith = async (pw, withKit = kit) => {
        const c = await launch();
        browsers.push(c);
        const baseC = await c.loadExtension(ext);
        const tabC = await c.page(`${baseC}/src/setup.html`);
        await c.authenticator(tabC);
        await c.evaluate(tabC, `(() => { const f = document.getElementById('signin');
          f.querySelector('input[value=password]').click(); f.querySelector('input[value=recover]').click();
          f.account.value = ${JSON.stringify(account)}; f.master.value = ${JSON.stringify(pw)}; f.kit.value = ${JSON.stringify(withKit)};
          f.label.value = 'Recovered'; f.server.value = ${JSON.stringify(pwServer)}; f.requestSubmit(); })()`);
        return c.waitFor(tabC, "/Recovered|failed/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 60000);
      };
      // The mode switches above signed in several times: a fresh sign-in window first ([SRV-10]).
      await sleep((61 - (Math.floor(Date.now() / 1000) % 60)) * 1000);
      const denied = await recoverWith('not the master password');
      check('the kit without the master password registers nothing', /does not know this account id with this kit/.test(denied ?? ''), denied);
      const back = await recoverWith(master);
      check('the kit and the master password recover every store', /^Recovered 2 stores/.test(back ?? ''), back);

      // [CLI-13]: sync settings. The server counts sign-ins per address and minute ([SRV-10]): a fresh window first.
      await sleep((61 - (Math.floor(Date.now() / 1000) % 60)) * 1000);
      const state = "document.getElementById('sync-state').textContent";
      const choose = (br, tab, mode) => br.evaluate(tab, `(() => { document.getElementById('status').textContent = '';
        document.querySelector('#sync-choice input[value=${mode}]').click(); })()`);
      const turnOn = async (br, tab) => {
        await choose(br, tab, 'sync');
        await br.evaluate(tab, "document.getElementById('connect').requestSubmit()");
        return br.waitFor(tab, `/uploaded|current|pulled|pushed|merged|failed|could not/.test(${state}) && ${state}`, 60000);
      };
      const turnOff = async (br, tab, what) => {
        await choose(br, tab, 'local');
        await br.evaluate(tab, `(() => { const f = document.getElementById('sync-off'); f.querySelector('input[value=${what}]').click();
          f.elements.sure.checked = ${what === 'forget'}; f.requestSubmit(); })()`);
        return br.waitFor(tab, "/Sync is off|Could not|Tick/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 30000);
      };
      const kept = await turnOff(a, tabA, 'keep');
      const shownOff = await a.evaluate(tabA, "document.querySelector('#sync-choice input[value=local]').checked && document.getElementById('sync-on').hidden");
      check('sync is turned off in this browser only', /Nothing changed on the server/.test(kept ?? '') && shownOff === true, `${kept} | ${shownOff}`);
      const again = await turnOn(a, tabA);
      check('turning sync on again signs in with the device key', /current|pulled|pushed|merged/.test(again ?? ''), again);
      await choose(a, tabA, 'local');
      await a.evaluate(tabA, `(() => { const f = document.getElementById('sync-off'); f.querySelector('input[value=forget]').click(); f.requestSubmit(); })()`);
      const unsure = await a.waitFor(tabA, "/Tick|Sync is off/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 15000);
      check('deleting everything on the server needs the confirmation', /Tick the box/.test(unsure ?? ''), unsure);
      const gone = await turnOff(a, tabA, 'forget');
      check('the server deletes everything for this rootpass', /deleted everything/.test(gone ?? ''), gone);
      await second.b.evaluate(second.tabB, "document.getElementById('sync-now').click()");
      const refused = await second.b.waitFor(second.tabB, "/no longer knows/.test(document.getElementById('status').textContent) && document.querySelector('#sync-choice input[value=local]').checked && document.getElementById('sync-why').textContent", 30000);
      check('another browser says that sync is off and keeps its items', /no longer knows this browser/.test(refused ?? '') && await second.b.evaluate(second.tabB, "document.querySelectorAll('#items li').length") === 1, String(refused));
      const fresh = await turnOn(a, tabA);
      check('sync is turned on again from nothing', /uploaded/.test(fresh ?? ''), `${fresh} | ${await a.evaluate(tabA, `${state} + ' | ' + document.getElementById('status').textContent`)}`);
      const other = await turnOn(second.b, second.tabB);
      check('the other browser only has to turn sync on', /current|pulled|pushed|merged/.test(other ?? ''), other);

      // [PW-8]–[PW-14]: the master password is changed in this browser. The other browser keeps opening its store and
      // moves to the new password when it is next unlocked; the old kit and the old password stop working.
      {
        const newMaster = 'a brand new master passphrase';
        const { b, tabB } = second;
        await sleep((61 - (Math.floor(Date.now() / 1000) % 60)) * 1000);
        await a.evaluate(tabA, `(() => { document.getElementById('status').textContent = '';
          if (document.getElementById('settings').hidden) document.getElementById('settings-toggle').click();
          const f = document.getElementById('pw-change'); f.current.value = 'not the master password';
          f.next.value = ${JSON.stringify(newMaster)}; f.again.value = ${JSON.stringify(newMaster)}; f.requestSubmit(); })()`);
        const wrongCurrent = await a.waitFor(tabA, "/Could not change/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 30000);
        check('a change needs the current master password', /not the master password/.test(wrongCurrent ?? ''), wrongCurrent);
        await a.evaluate(tabA, `(() => { document.getElementById('status').textContent = ''; const f = document.getElementById('pw-change');
          f.current.value = ${JSON.stringify(master)}; f.next.value = ${JSON.stringify(newMaster)}; f.again.value = ${JSON.stringify(newMaster)};
          f.requestSubmit(); })()`);
        const sheet = await a.waitFor(tabA, "!document.getElementById('pw-change-show').hidden && document.getElementById('pw-kit-code').textContent", 60000);
        const newKit = (sheet ?? '').split('\n')[0];
        check('a change shows a new kit with the account id before anything changes', /^RP1-/.test(newKit) && newKit !== kit && sheet.includes(account), sheet ? 'RP1-…' : await text(a, tabA));
        await a.evaluate(tabA, "(() => { const f = document.getElementById('pw-change-confirm'); f.saved.checked = true; f.requestSubmit(); })()");
        const changed = await a.waitFor(tabA, "/was changed|could not/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 60000);
        const rec = await a.evaluate(tabA, "import('./db.js').then((d) => d.get('meta', 'change')).then((c) => !!c)");
        check('the master password is changed and synced', /was changed/.test(changed ?? ''), `${changed} record=${rec}`);
        // This browser unlocks with its passkey and, when due, with the new password only.
        await a.evaluate(tabA, "document.getElementById('lock').click()");
        await a.evaluate(tabA, "import('./db.js').then((d) => d.put('meta', 'rootcard', { at: 0 }))");
        await a.evaluate(tabA, `(() => { const f = document.getElementById('unlock'); f.password.value = ${JSON.stringify(master)}; f.requestSubmit(); })()`);
        await a.waitFor(tabA, "/Unlock failed|Enter your/.test(document.getElementById('status').textContent) && 'y'", 30000);
        await a.evaluate(tabA, `(() => { const f = document.getElementById('unlock'); f.password.value = ${JSON.stringify(master)}; f.requestSubmit(); })()`);
        const oldRefused = await a.waitFor(tabA, "/Unlock failed/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 30000);
        check('the old master password no longer unlocks the changed browser', /not the master password/.test(oldRefused ?? ''), oldRefused);
        await a.evaluate(tabA, `(() => { const f = document.getElementById('unlock'); f.password.value = ${JSON.stringify(newMaster)}; f.requestSubmit(); })()`);
        const newOpens = await a.waitFor(tabA, "!document.getElementById('open').hidden && 'open'", 30000);
        check('the new master password unlocks it', newOpens === 'open', await text(a, tabA));

        // The other browser still opens, then asks for the new password; the old one does not move it.
        await b.evaluate(tabB, "document.getElementById('lock').click()");
        await b.evaluate(tabB, "document.getElementById('unlock').requestSubmit()");
        await b.waitFor(tabB, "!document.getElementById('open').hidden && 'open'", 30000);
        await b.evaluate(tabB, "document.getElementById('sync-now').click()");
        const asked = await b.waitFor(tabB, "!document.getElementById('rekey').hidden && 'asked'", 60000);
        const readable = await b.evaluate(tabB, "[...document.querySelectorAll('#items li button.link')].map((x) => x.textContent).join(',')");
        check('the other browser is not locked out and asks for the new password', asked === 'asked' && readable === 'Example', `${asked} ${readable} ${await text(b, tabB)}`);
        await b.evaluate(tabB, `(() => { const f = document.getElementById('rekey-form'); f.password.value = ${JSON.stringify(master)}; f.requestSubmit(); })()`);
        const oldNo = await b.waitFor(tabB, "/not the master password/.test(document.getElementById('status').textContent) && 'y'", 30000);
        check('the old password does not move the other browser', oldNo === 'y', await text(b, tabB));
        await b.evaluate(tabB, `(() => { const f = document.getElementById('rekey-form'); f.password.value = ${JSON.stringify(newMaster)}; f.requestSubmit(); })()`);
        const moved = await b.waitFor(tabB, "/now uses the new master password/.test(document.getElementById('status').textContent) && document.getElementById('rekey').hidden && 'y'", 60000);
        check('the other browser moves to the new password', moved === 'y', await text(b, tabB));
        await b.evaluate(tabB, "document.getElementById('lock').click()");
        await b.evaluate(tabB, "document.getElementById('unlock').requestSubmit()");
        const bItems = await b.waitFor(tabB, "!document.getElementById('open').hidden && [...document.querySelectorAll('#items li button.link')].map((x) => x.textContent).join(',')", 30000);
        await b.evaluate(tabB, "document.getElementById('sync-now').click()");
        const bSync = await b.waitFor(tabB, "/current|pulled|pushed|merged|failed/.test(document.getElementById('sync-state').textContent) && document.getElementById('sync-state').textContent", 60000);
        check('the other browser opens and syncs with its new keys', bItems === 'Example' && /current|pulled|pushed|merged/.test(bSync ?? '') && await b.evaluate(tabB, "document.getElementById('rekey').hidden"), `${bItems} ${bSync} ${await text(b, tabB)}`);

        // [KIT-4], [PW-14]: recovery needs the new kit with the new password; the old ones open nothing at the server.
        await sleep((61 - (Math.floor(Date.now() / 1000) % 60)) * 1000);
        const oldKitBack = await recoverWith(master);
        check('the old kit and the old password recover nothing after a change', !/^Recovered/.test(oldKitBack ?? ''), oldKitBack);
        const newKitBack = await recoverWith(newMaster, newKit);
        check('the new kit and the new password recover every store ([CLI-15] 4)', /^Recovered 2 stores/.test(newKitBack ?? ''), newKitBack);
      }
      // [CLI-14]: move to another server. Each browser moves by itself; the last one deletes everything on the old one.
      const pwServer2 = process.env.ROOTPASS_TEST_PW_SERVER2;
      if (!pwServer2) {
        console.log('skip - move to another server: set ROOTPASS_TEST_PW_SERVER2 to a second rootpassd');
      } else {
        await sleep((61 - (Math.floor(Date.now() / 1000) % 60)) * 1000); // a fresh sign-in window ([SRV-10])
        const move = async (br, tab, url, last) => {
          await br.evaluate(tab, `(() => { document.getElementById('status').textContent = ''; const f = document.getElementById('move-server');
            f.elements.url.value = ${JSON.stringify(url)}; f.elements.last.checked = ${last}; f.requestSubmit(); })()`);
          return br.waitFor(tab, "/Moved|Could not move/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 60000);
        };
        const where = (br, tab) => br.evaluate(tab, "import('./db.js').then((d) => d.get('meta', 'sync')).then((c) => `${c.url}/${c.mode ?? 'copy'}/${c.registered}`)");
        const same = await move(a, tabA, pwServer, false);
        check('a move to the same server is refused', /Could not move: that is the server/.test(same ?? ''), same);
        const moved = await move(a, tabA, pwServer2, false);
        check('the first browser moves to the new server and keeps its mode', /^Moved to .*Move each of your other devices/.test(moved ?? '') && await where(a, tabA) === `${new URL(pwServer2).origin}/copy/true`, `${moved} ${await where(a, tabA)}`);
        await a.evaluate(tabA, "document.getElementById('sync-now').click()");
        const after = await a.waitFor(tabA, `/current|pulled|pushed|merged|failed/.test(${state}) && ${state}`, 30000);
        check('the moved browser syncs with the new server', /current|pulled|pushed|merged/.test(after ?? '') && after.includes(new URL(pwServer2).origin), after);
        const last = await move(second.b, second.tabB, pwServer2, true);
        check('the last browser moves and the old server deletes everything', /^Moved to .*deleted everything/.test(last ?? '') && await where(second.b, second.tabB) === `${new URL(pwServer2).origin}/copy/true`, `${last} ${await where(second.b, second.tabB)}`);
      }
      // The server counts sign-ins per address and minute ([SRV-10]) and every browser here has one address: let the
      // window pass before the next part signs in to the same server.
      if (process.env.ROOTPASS_TEST_SERVER) await sleep((61 - (Math.floor(Date.now() / 1000) % 60)) * 1000);
    }
  }

  // Setup and unlock end to end ([RC-1]..[RC-3], [KIT-2], [UNL-1]), against a rootcard host given in the environment.
  const { ROOTPASS_TEST_HOST: host, ROOTPASS_TEST_HANDLE: handle, ROOTPASS_TEST_PASSWORD: password } = process.env;
  if (!host || !handle || !password) {
    console.log('skip - setup and unlock: set ROOTPASS_TEST_HOST, ROOTPASS_TEST_HANDLE and ROOTPASS_TEST_PASSWORD');
  } else if (part('rootcard')) {
    // Virtual authenticators are per tab: setup and the vault share one tab, as a user's passkey is per profile.
    const tab = await page(`${base}/src/setup.html`);
    await authenticator(tab);
    const named = await evaluate(tab, "document.getElementById('signin').label.value");
    check('the device name defaults to the browser and its system', / on /.test(named ?? ''), named);
    await evaluate(tab, `(() => { const f = document.getElementById('signin'); f.label.value = 'Browser';
      f.querySelector('input[value=rootcard]').click(); f.base.value = ${JSON.stringify(host)}; f.handle.value = ${JSON.stringify(handle)};
      f.password.value = ${JSON.stringify(password)}; f.requestSubmit(); })()`);
    const kit = await waitFor(tab, "document.getElementById('kit').hidden ? '' : document.getElementById('kit-code').textContent", 60000);
    check('setup shows the kit', /^RP1-/.test(kit ?? ''), kit ? 'RP1-…' : await evaluate(tab, "document.getElementById('status').textContent"));
    if (kit) {
      await evaluate(tab, `(() => { const g = ${JSON.stringify(kit)}.split('-'); const f = document.getElementById('kit-confirm');
        f.a.value = g[+document.getElementById('g1').textContent - 1]; f.b.value = g[+document.getElementById('g2').textContent - 1];
        f.requestSubmit(); })()`);
      const done = await waitFor(tab, "document.getElementById('status').textContent.startsWith('Rootpass is set up') && 'yes'");
      check('setup creates the store', done === 'yes', await evaluate(tab, "document.getElementById('status').textContent"));

      await navigate(tab, `${base}/src/vault.html`);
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
      // [CLI-3]: the locked page says when and why it last locked.
      const lastLock = await evaluate(tab, "(() => { const p = document.getElementById('last-lock'); return !p.hidden && p.textContent; })()");
      check('the locked page says why it locked', /^Last locked .+: locked with the Lock button$/.test(lastLock), String(lastLock));
      await evaluate(tab, "document.getElementById('unlock').requestSubmit()");
      const again = await waitFor(tab, "!document.getElementById('open').hidden && document.querySelector('#items li button.link')?.textContent");
      check('item survives lock and unlock', again === 'Example', again || await evaluate(tab, "document.getElementById('status').textContent"));

      // SY5: a record that does not read under the head does not block unlock; the vault opens and says so.
      {
        const idb = (fn) => `new Promise((ok, no) => { const r = indexedDB.open('rootpass'); r.onerror = () => no(r.error);
          r.onsuccess = () => { const t = r.result.transaction('records', 'readwrite'); const s = t.objectStore('records');
          const all = s.getAll(); const keys = s.getAllKeys(); t.oncomplete = () => ok(window.__rec);
          all.onsuccess = () => keys.onsuccess = () => { ${fn} }; }; })`;
        await evaluate(tab, "document.getElementById('lock').click()");
        await evaluate(tab, idb(`window.__rec = [keys.result[0], all.result[0]]; const r = JSON.parse(all.result[0]);
          r.ct = r.ct.slice(0, -4) + (r.ct.endsWith('AAAA') ? 'BBBB' : 'AAAA'); s.put(JSON.stringify(r), keys.result[0]);`));
        const saved = await evaluate(tab, 'window.__rec');
        await evaluate(tab, "document.getElementById('unlock').requestSubmit()");
        const damaged = await waitFor(tab, "!document.getElementById('open').hidden && /could not be read/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent");
        check('a damaged record does not block unlock', !!damaged, String(damaged) + ' ' + await evaluate(tab, "document.getElementById('status').textContent"));
        await evaluate(tab, "document.getElementById('lock').click()");
        await evaluate(tab, idb(`s.put(${JSON.stringify(saved?.[1])}, ${JSON.stringify(saved?.[0])});`));
        await evaluate(tab, "document.getElementById('unlock').requestSubmit()");
        const back = await waitFor(tab, "!document.getElementById('open').hidden && document.querySelector('#items li button.link')?.textContent");
        check('the repaired record reads again', back === 'Example', String(back));
      }

      // [CLI-3], [CLI-5]: the keeper answers the popup after the vault page is gone, and locks with it on Lock.
      {
        const bg = await background();
        // The service worker (in Firefox the popup itself) stands in for the popup (an extension document outside any tab). Its evaluation does not
        // await promises, so the answer is left in a global and polled.
        const askBg = async (m) => {
          await evaluate(bg, `globalThis.__answer = undefined; chrome.runtime.sendMessage(${JSON.stringify(m)})
            .then((r) => { globalThis.__answer = JSON.stringify(r ?? null); }, (e) => { globalThis.__answer = 'error ' + e.message; }); 0`);
          return waitFor(bg, 'globalThis.__answer', 10000);
        };
        await navigate(tab, 'about:blank');
        await sleep(1000);
        const kept = await askBg({ kind: 'matches', url: 'https://example.com/login' });
        check('the keeper answers after the vault page closes', /"title":"Example"/.test(kept ?? ''), kept);
        const id0 = JSON.parse(kept ?? '[]')[0]?.id;
        const secret = await askBg({ kind: 'secret', id: id0, url: 'https://example.com/login' });
        const other = await askBg({ kind: 'secret', id: id0, url: 'https://evil.example/' });
        check('the keeper releases a secret only for a matching page', /"username":"astra"/.test(secret ?? '') && other === 'null', `${!!secret} ${other}`);
        await navigate(tab, `${base}/src/vault.html`);
        await sleep(1500);
        await evaluate(tab, "document.getElementById('unlock').requestSubmit()");
        await waitFor(tab, "!document.getElementById('open').hidden && 'open'");
        await evaluate(tab, "document.getElementById('lock').click()");
        await sleep(500);
        check('Lock in the vault locks the keeper too', await askBg({ kind: 'matches', url: 'https://example.com/login' }) === 'null');
        await evaluate(tab, "document.getElementById('unlock').requestSubmit()");
        await waitFor(tab, "!document.getElementById('open').hidden && 'open'");
      }

      // [UNL-3], [RC-6]: the rootcard password is asked again after the interval and after a new instance.
      for (const [why, change, text] of [
        ['interval', 'c.at -= 31 * 86400', /asked every 30 days/],
        ['instance', "c.instance = 'another'", /has a new instance/],
      ]) {
        await evaluate(tab, `(async () => { document.getElementById('lock').click(); const db = await import('./db.js');
          const c = await db.get('meta', 'rootcard'); ${change}; await db.put('meta', 'rootcard', c); })()`);
        await evaluate(tab, "document.getElementById('unlock').requestSubmit()");
        const asked = await waitFor(tab, "!document.getElementById('strict-pw').hidden && document.getElementById('status').textContent", 15000);
        check(`unlock asks for the rootcard password (${why})`, text.test(asked ?? '') && await evaluate(tab, "document.getElementById('open').hidden"), asked);
        await evaluate(tab, `(() => { const f = document.getElementById('unlock'); f.password.value = ${JSON.stringify(password)}; f.requestSubmit(); })()`);
        const reopened = await waitFor(tab, "!document.getElementById('open').hidden && document.getElementById('strict-pw').hidden && 'open'", 30000);
        const fixed = await evaluate(tab, `(async () => { const db = await import('./db.js'); const c = await db.get('meta', 'rootcard');
          return c.instance !== 'another' && Math.floor(Date.now() / 1000) - c.at < 120; })()`);
        check(`the password confirms the device again (${why})`, reopened === 'open' && fixed, await evaluate(tab, "document.getElementById('status').textContent"));
      }

      // Sync with a rootpassd at ROOTPASS_TEST_SERVER: register with a rootcard proof, upload, then push a change.
      const syncUrl = process.env.ROOTPASS_TEST_SERVER;
      let exportPath;
      if (syncUrl) {
        await evaluate(tab, `(() => { const f = document.getElementById('connect'); f.elements.url.value = ${JSON.stringify(syncUrl)};
          f.elements.password.value = ${JSON.stringify(password)}; f.requestSubmit(); })()`);
        const up = await waitFor(tab, "/uploaded|current|failed|could not/.test(document.getElementById('sync-state').textContent) && document.getElementById('sync-state').textContent", 60000);
        check('sync uploads the store', /uploaded/.test(up ?? ''), up);
        await evaluate(tab, `(() => { document.getElementById('new').click(); const f = document.getElementById('editor');
          f.elements.title.value = 'Synced'; f.requestSubmit(); })()`);
        const pushed = await waitFor(tab, "/pushed|failed/.test(document.getElementById('sync-state').textContent) && document.getElementById('sync-state').textContent", 30000);
        check('sync pushes a change', /pushed/.test(pushed ?? ''), pushed);

        // [CLI-8], #124: an item saved while a sync waits for the server is still there after a lock right after it. The
        // server's answer with the store is held back for a moment.
        await evaluate(tab, `(() => { document.getElementById('status').textContent = '';
          window.__fetch = window.fetch; window.__held = 0;
          window.fetch = async (u, o) => { const r = await window.__fetch(u, o);
            if (o?.method === 'GET' && /\\/stores\\/./.test(String(u))) { window.__held++; await new Promise((ok) => setTimeout(ok, 2000)); }
            return r; };
          document.getElementById('sync-now').click(); })()`);
        await waitFor(tab, 'window.__held > 0', 10000);
        await evaluate(tab, `(() => { document.getElementById('new').click(); const f = document.getElementById('editor');
          f.elements.title.value = 'Saved in a sync'; f.requestSubmit(); f.requestSubmit(); })()`);
        const savedIn = await waitFor(tab, "/^Saved|failed/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 20000);
        await sleep(300); // the held sync, if the save did not wait for it, is still running: let its answer come
        await waitFor(tab, "!/syncing/.test(document.getElementById('sync-state').textContent)", 10000);
        await evaluate(tab, "window.fetch = window.__fetch; document.getElementById('lock').click(); document.getElementById('unlock').requestSubmit()");
        await waitFor(tab, "!document.getElementById('open').hidden && 'open'", 30000);
        const inSync = "[...document.querySelectorAll('#items li button.link')].filter((x) => x.textContent === 'Saved in a sync')";
        const still = await evaluate(tab, `${inSync}.length`);
        check('an item saved during a sync survives a lock, and is saved once', savedIn === 'Saved.' && still === 1, `${savedIn} ${still}`);
        await evaluate(tab, `(() => { ${inSync}[0]?.click(); document.getElementById('detail-edit').click();
          const d = document.getElementById('delete'); d.click(); d.click(); })()`);
        const goneAgain = await waitFor(tab, `${inSync}.length === 0 && 'y'`, 15000);
        check('and it can be deleted', goneAgain === 'y', await evaluate(tab, "document.getElementById('status').textContent"));
        await waitFor(tab, "/pushed/.test(document.getElementById('sync-state').textContent)", 15000);

        // A second browser joins through the mailbox ([ENR-1]–[ENR-4]) and sees the store.
        const b = await launch();
        browsers.push(b);
        const baseB = await b.loadExtension(ext);
        const tabB = await b.page(`${baseB}/src/setup.html`);
        await b.authenticator(tabB);
        await b.evaluate(tabB, `(() => { const f = document.getElementById('signin');
          f.querySelector('input[value=rootcard]').click(); f.base.value = ${JSON.stringify(host)}; f.handle.value = ${JSON.stringify(handle)};
          f.password.value = ${JSON.stringify(password)}; f.label.value = 'Second';
          f.querySelector('input[value=join]').click(); f.server.value = ${JSON.stringify(syncUrl)}; f.requestSubmit(); })()`);
        const code = await b.waitFor(tabB, "!document.getElementById('join').hidden && document.getElementById('join-code').textContent", 60000);
        check('a joining browser shows a code', /^[0-9A-Z]{26}$/.test(code ?? ''), code || await b.evaluate(tabB, "document.getElementById('status').textContent"));
        // [ENR-2]: the same code as a QR code, drawn from exactly those 26 characters.
        const qrSame = await b.evaluate(tabB, `import('./qr.js').then(({ qrMatrix, qrSvg }) =>
          qrSvg(document, qrMatrix(${JSON.stringify(code ?? '')})).querySelector('path').getAttribute('d')
            === document.querySelector('#join-qr svg path')?.getAttribute('d'))`);
        check('the joining browser shows the code as a QR code', qrSame === true, String(qrSame));
        await evaluate(tab, `(() => { const f = document.getElementById('enroll'); f.elements.code.value = ${JSON.stringify(code)}; f.requestSubmit(); })()`);
        const label = await waitFor(tab, "!document.getElementById('enroll-ask').hidden && document.getElementById('enroll-label').textContent");
        check('the approver sees the label', label === 'Second', label || await evaluate(tab, "document.getElementById('status').textContent"));
        await evaluate(tab, "document.getElementById('enroll-approve').click()");
        const joined = await b.waitFor(tabB, "/set up with|expired|failed/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 60000);
        check('the second browser joins', /set up with 1 store/.test(joined ?? ''), joined);
        await b.navigate(tabB, `${baseB}/src/vault.html`);
        await sleep(1500);
        await b.evaluate(tabB, "document.getElementById('unlock').requestSubmit()");
        const seen = await b.waitFor(tabB, "!document.getElementById('open').hidden && [...document.querySelectorAll('#items li button.link')].map((x) => x.textContent).sort().join(',')");
        check('the second browser reads the items', seen === 'Example,Synced', seen);

        // Both change before either syncs: one pushes, the other rebases ([CLI-8]); then both hold both changes.
        await Promise.all([
          b.evaluate(tabB, `(() => { [...document.querySelectorAll('#items li button.link')].find((x) => x.textContent === 'Synced').click(); document.getElementById('detail-edit').click();
            const f = document.getElementById('editor'); f.elements.title.value = 'From B'; f.requestSubmit(); })()`),
          evaluate(tab, `(() => { document.getElementById('new').click(); const f = document.getElementById('editor');
            f.elements.title.value = 'From A'; f.requestSubmit(); })()`),
        ]);
        await sleep(5000);
        for (const [who, s] of [[b, tabB], [browsers[0], tab], [b, tabB]]) {
          await who.evaluate(s, "document.getElementById('sync-now').click()");
          await sleep(2500);
        }
        const listing = "[...document.querySelectorAll('#items li button.link')].map((x) => x.textContent).sort().join(',')";
        const a1 = await evaluate(tab, listing);
        const b1 = await b.evaluate(tabB, listing);
        check('concurrent changes merge on both browsers', a1 === 'Example,From A,From B' && b1 === a1,
          `${a1} | ${b1} | ${await evaluate(tab, "document.getElementById('sync-state').textContent")} | ${await b.evaluate(tabB, "document.getElementById('sync-state').textContent")}`);

        // Both edit the same item: the later edit wins and the other is kept as a marked conflict copy ([FLD-6]).
        const editTo = (who, s, title) => who.evaluate(s, `(() => { [...document.querySelectorAll('#items li button.link')].find((x) => x.textContent === 'Example').click(); document.getElementById('detail-edit').click();
          const f = document.getElementById('editor'); f.elements.title.value = ${JSON.stringify(title)}; f.requestSubmit(); })()`);
        await Promise.all([editTo(b, tabB, 'Example B'), editTo(browsers[0], tab, 'Example A')]);
        await sleep(5000);
        for (const [who, s] of [[b, tabB], [browsers[0], tab], [b, tabB]]) {
          await who.evaluate(s, "document.getElementById('sync-now').click()");
          await sleep(2500);
        }
        const a2 = await evaluate(tab, listing);
        const b2 = await b.evaluate(tabB, listing);
        const marks = await evaluate(tab, "[...document.querySelectorAll('#items li')].filter((li) => li.querySelector('.conflict')).map((li) => li.querySelector('button.link').textContent).join(',')");
        check('a concurrent edit of one item keeps a marked conflict copy',
          a2 === 'Example A,Example B,From A,From B' && b2 === a2 && /^Example [AB]$/.test(marks), `${a2} | ${b2} | marked: ${marks}`);

        // [SRV-24]: after a sync the other browser shows when it last signed in at the server.
        const lastSeen = await waitFor(tab, "[...document.querySelectorAll('#device-list li')].find((li) => li.textContent.includes('Second'))?.textContent.match(/last seen [^·]*/)?.[0]", 15000);
        check('the device list shows when the other browser last signed in', /last seen (within the hour|1 hour ago)/.test(lastSeen ?? ''), lastSeen);

        // Remove the second browser ([ROT-1], [SRV-4]): a new epoch, the items still read, and the removed browser is
        // signed out at the server.
        const devs = await evaluate(tab, "document.querySelectorAll('#device-list li').length");
        await evaluate(tab, "const r = [...document.querySelectorAll('#device-list li')].find((li) => li.textContent.includes('Second')).querySelector('button'); r.click(); r.click();");
        const rotated = await waitFor(tab, "/pushed|failed/.test(document.getElementById('sync-state').textContent) && document.querySelectorAll('#device-list li').length === 1 && document.getElementById('sync-state').textContent", 30000);
        const afterRotation = await evaluate(tab, listing);
        check('removing a device rotates and uploads', devs === 2 && /pushed/.test(rotated ?? '') && afterRotation === a2, `${devs} ${rotated} ${afterRotation} ${await evaluate(tab, "document.getElementById('status').textContent")}`);
        await b.evaluate(tabB, "document.getElementById('sync-now').click()");
        const out = await b.waitFor(tabB, "/no longer knows|removed/.test(document.getElementById('sync-state').textContent + document.getElementById('status').textContent) && 'out'", 15000);
        check('the removed browser is signed out', out === 'out', await b.evaluate(tabB, "document.getElementById('sync-state').textContent"));

        // Every device lost: a third browser recovers with the kit, the rootcard password and the server copy
        // ([UNL-4], [KIT-3]), and enrolls itself ([ENR-4]).
        const c = await launch();
        browsers.push(c);
        const baseC = await c.loadExtension(ext);
        const tabC = await c.page(`${baseC}/src/setup.html`);
        await c.authenticator(tabC);
        await c.evaluate(tabC, `(() => { const f = document.getElementById('signin');
          f.querySelector('input[value=rootcard]').click(); f.base.value = ${JSON.stringify(host)}; f.handle.value = ${JSON.stringify(handle)};
          f.password.value = ${JSON.stringify(password)}; f.label.value = 'Recovered';
          f.querySelector('input[value=recover]').click(); f.server.value = ${JSON.stringify(syncUrl)};
          f.kit.value = ${JSON.stringify(kit.toLowerCase())}; f.requestSubmit(); })()`);
        const rec = await c.waitFor(tabC, "/Recovered|failed/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 60000);
        check('a new browser recovers with the kit', /Recovered 1 store/.test(rec ?? ''), rec);
        await c.navigate(tabC, `${baseC}/src/vault.html`);
        await sleep(1500);
        await c.evaluate(tabC, "document.getElementById('unlock').requestSubmit()");
        const cItems = await c.waitFor(tabC, `!document.getElementById('open').hidden && ${listing}`);
        check('the recovered browser reads the items', cItems === afterRotation, cItems);
        await evaluate(tab, "document.getElementById('sync-now').click()");
        const two = await waitFor(tab, "document.querySelectorAll('#device-list li').length === 2 && [...document.querySelectorAll('#device-list li strong')].map((x) => x.textContent).sort().join(',')");
        check('the first browser sees the recovered device', two === 'Browser,Recovered', String(two));

        // Direct sync ([SRV-16], [PER-1]–[PER-4]): the first browser deletes the server copy and switches; the other
        // learns the mode from the server; changes then travel over WebRTC between the two unlocked vaults.
        await evaluate(tab, "document.querySelector('#mode input[name=copy]').click()");
        const switched = await waitFor(tab, "/no longer keeps a copy|Could not/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 30000);
        check('switching to direct sync deletes the server copy', /no longer keeps a copy/.test(switched ?? ''), switched);
        await c.evaluate(tabC, "document.getElementById('sync-now').click()");
        const cMode = await c.waitFor(tabC, "!document.querySelector('#mode input[name=copy]').checked && document.getElementById('sync-state').textContent", 30000);
        check('the other browser learns the mode', !!cMode, String(cMode));
        await evaluate(tab, `(() => { document.getElementById('new').click(); const f = document.getElementById('editor');
          f.elements.title.value = 'Direct A'; f.requestSubmit(); })()`);
        const cDirect = await c.waitFor(tabC, `${listing}.includes('Direct A') && ${listing}`, 60000);
        check('a change reaches the other browser directly', !!cDirect,
          `${cDirect} | ${await evaluate(tab, "document.getElementById('sync-state').textContent")} | ${await c.evaluate(tabC, "document.getElementById('sync-state').textContent")}`);
        await c.evaluate(tabC, `(() => { [...document.querySelectorAll('#items li button.link')].find((x) => x.textContent === 'Direct A').click(); document.getElementById('detail-edit').click();
          const f = document.getElementById('editor'); f.elements.title.value = 'Direct C'; f.requestSubmit(); })()`);
        const aDirect = await waitFor(tab, `${listing}.includes('Direct C') && !${listing}.includes('Direct A') && ${listing}`, 60000);
        check('and back', !!aDirect, `${aDirect} | ${await c.evaluate(tabC, "document.getElementById('sync-state').textContent")}`);
        // Back to a server copy: the next sync uploads the store again.
        await evaluate(tab, "document.querySelector('#mode input[name=copy]').click()");
        const back = await waitFor(tab, "/uploaded|failed/.test(document.getElementById('sync-state').textContent) && document.getElementById('sync-state').textContent", 30000);
        check('switching back uploads the store', /uploaded/.test(back ?? ''), back);

        // [CLI-13], [SRV-9]: delete everything on the server with a rootcard proof, then turn sync on from nothing.
        // A fresh rate window first ([SRV-10]).
        await sleep((61 - (Math.floor(Date.now() / 1000) % 60)) * 1000);
        const offWith = async (pw) => {
          await evaluate(tab, "(() => { document.getElementById('status').textContent = ''; document.querySelector('#sync-choice input[value=local]').click(); })()");
          await evaluate(tab, `(() => { const f = document.getElementById('sync-off'); f.querySelector('input[value=forget]').click();
            f.elements.sure.checked = true; f.elements.password.value = ${JSON.stringify(pw)}; f.requestSubmit(); })()`);
          return waitFor(tab, "/Sync is off|Could not/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 30000);
        };
        const noProof = await offWith('not the password');
        check('deleting everything on the server needs the rootcard password', /Could not turn sync off: wrong rootcard password/.test(noProof ?? ''), noProof);
        const forgot = await offWith(password);
        check('the server deletes everything with a rootcard proof', /deleted everything/.test(forgot ?? ''), forgot);
        // [CLI-13], #177: the other browser, in direct sync, says so and stops; it does not go on signing in every two
        // seconds, which would use up the sign-in limit of everyone at its address ([SRV-10]).
        const told = await c.waitFor(tabC, "/no longer knows this browser/.test(document.getElementById('status').textContent) && document.getElementById('sync-state').textContent", 10000);
        check('the other browser in direct sync turns sync off when the server refuses it', told === '(off)', told || await c.evaluate(tabC, "document.getElementById('sync-state').textContent"));
        await evaluate(tab, "(() => { document.getElementById('status').textContent = ''; document.querySelector('#sync-choice input[value=sync]').click(); })()");
        await evaluate(tab, "document.getElementById('connect').requestSubmit()");
        const asks = await waitFor(tab, "!document.getElementById('connect-password').hidden && document.getElementById('status').textContent", 30000);
        check('registering again asks for the rootcard password', /does not know this browser yet/.test(asks ?? ''), asks);
        await evaluate(tab, `(() => { const f = document.getElementById('connect'); f.elements.password.value = ${JSON.stringify(password)}; f.requestSubmit(); })()`);
        const reup = await waitFor(tab, "/uploaded|failed|could not/.test(document.getElementById('sync-state').textContent) && document.getElementById('sync-state').textContent", 60000);
        check('sync is on again and uploads the store', /uploaded/.test(reup ?? ''), reup);
        // A wrong kit is refused before anything is written.
        const d = await launch();
        browsers.push(d);
        const baseD = await d.loadExtension(ext);
        const tabD = await d.page(`${baseD}/src/setup.html`);
        await d.authenticator(tabD);
        // [CLI-13]: a second new rootpass beside the one the server holds is refused before a kit is shown.
        await sleep((61 - (Math.floor(Date.now() / 1000) % 60)) * 1000); // a fresh sign-in window ([SRV-10])
        await d.evaluate(tabD, `(() => { const f = document.getElementById('signin');
          f.querySelector('input[value=rootcard]').click(); f.base.value = ${JSON.stringify(host)}; f.handle.value = ${JSON.stringify(handle)};
          f.password.value = ${JSON.stringify(password)}; f.querySelector('input[value=sync]').click();
          f.server.value = ${JSON.stringify(syncUrl)}; f.requestSubmit(); })()`);
        const taken = await d.waitFor(tabD, "/failed/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 60000);
        check('a new rootpass is not started where the identity has one', /already has a Rootpass/.test(taken ?? '')
          && await d.evaluate(tabD, "document.getElementById('kit').hidden"), taken);
        await d.evaluate(tabD, "document.getElementById('status').textContent = ''");
        const wrongKit = kit.slice(0, -1) + (kit.endsWith('0') ? '1' : '0');
        await d.evaluate(tabD, `(() => { const f = document.getElementById('signin');
          f.querySelector('input[value=rootcard]').click(); f.base.value = ${JSON.stringify(host)}; f.handle.value = ${JSON.stringify(handle)};
          f.password.value = ${JSON.stringify(password)}; f.querySelector('input[value=recover]').click();
          f.server.value = ${JSON.stringify(syncUrl)}; f.kit.value = ${JSON.stringify(wrongKit)}; f.requestSubmit(); })()`);
        const bad = await d.waitFor(tabD, "/failed/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 60000);
        check('a wrong kit is refused', /bad_kit/.test(bad ?? ''), bad);

        // Export ([EXP-1]) and recovery from the file alone, without a server ([UNL-4]).
        const downloads = mkdtempSync(join(tmpdir(), 'rootpass-dl-'));
        await downloadTo(downloads);
        const exported = await evaluate(tab, listing);
        await evaluate(tab, "document.getElementById('export').click()");
        let file;
        for (let i = 0; i < 40 && !file; i++) {
          await sleep(250);
          file = readdirSync(downloads).find((n) => n.startsWith('rootpass-export-') && n.endsWith('.json'));
        }
        check('the vault downloads an export file', !!file, file ?? 'none');
        if (file) exportPath = join(downloads, file);
        if (file) {
          await d.evaluate(tabD, `(() => { const f = document.getElementById('signin');
            f.kit.value = ${JSON.stringify(kit)}; f.server.value = ''; f.label.value = 'From file';
            f.password.value = ${JSON.stringify(password)}; document.getElementById('status').textContent = ''; })()`);
          await d.setFile(tabD, 'input[name=file]', join(downloads, file));
          await d.evaluate(tabD, "document.getElementById('signin').requestSubmit()");
          const fromFile = await d.waitFor(tabD, "/Recovered|failed/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 60000);
          check('a new browser recovers from the export file', /Recovered 1 store/.test(fromFile ?? ''), fromFile);
          await d.navigate(tabD, `${baseD}/src/vault.html`);
          await sleep(1500);
          await d.evaluate(tabD, "document.getElementById('unlock').requestSubmit()");
          const dItems = await d.waitFor(tabD, `!document.getElementById('open').hidden && ${listing}`);
          check('the browser recovered from the file reads the items', dItems === exported, dItems);
        }
      } else {
        console.log('skip - sync: set ROOTPASS_TEST_SERVER to a rootpassd origin');
      }

      // Edit, then delete with two clicks.
      await evaluate(tab, `(() => { [...document.querySelectorAll('#items li button.link')].find((b) => b.textContent === (document.querySelector('#sync-on:not([hidden])') && ${JSON.stringify(!!process.env.ROOTPASS_TEST_SERVER)} ? 'From A' : 'Example')).click(); document.getElementById('detail-edit').click();
        const f = document.getElementById('editor'); f.elements.title.value = 'Example 2'; f.requestSubmit(); })()`);
      const edited = await waitFor(tab, "[...document.querySelectorAll('#items li button.link')].some((b) => b.textContent === 'Example 2') && 'yes'");
      check('vault edits an item', edited === 'yes', await evaluate(tab, "document.getElementById('status').textContent"));
      const before = await evaluate(tab, "document.querySelectorAll('#items li button.link').length");
      await evaluate(tab, "[...document.querySelectorAll('#items li button.link')].find((b) => b.textContent === 'Example 2').click(); document.getElementById('detail-edit').click(); document.getElementById('delete').click(); document.getElementById('delete').click()");
      const left = await waitFor(tab, "document.getElementById('status').textContent === 'Deleted.' && String(document.querySelectorAll('#items li button.link').length)");
      check('vault deletes an item', left === String(before - 1), String(left));

      // [EXP-6]: the older export file brings back the deleted item as a new item, and changes nothing else.
      if (exportPath) {
        await evaluate(tab, "document.getElementById('status').textContent = ''");
        await setFile(tab, '#import-file', exportPath);
        const offer = await waitFor(tab, "!document.getElementById('import-ask').hidden && document.getElementById('import-summary').textContent + ' / ' + document.getElementById('import-go').textContent", 10000);
        check('an older export offers the deleted item', /older than this device\. 1 item in it is no longer here: From A\./.test(offer ?? '') && /Restore them$/.test(offer), offer);
        await evaluate(tab, "document.getElementById('import-go').click()");
        const restored = await waitFor(tab, "/Restored|failed|could not/i.test(document.getElementById('status').textContent) && document.getElementById('status').textContent + ' / ' + String(document.querySelectorAll('#items li button.link').length) + ' / ' + [...document.querySelectorAll('#items li button.link')].some((b) => b.textContent === 'From A')", 10000);
        check('the deleted item is restored', restored === `Restored 1 items from the export. / ${before} / true`, restored);
        await setFile(tab, '#import-file', exportPath);
        const none = await waitFor(tab, "/no item that this device lacks/.test(document.getElementById('import-summary').textContent) && document.getElementById('import-go').hidden && 'y'", 10000);
        check('the same export again offers nothing', none === 'y', await evaluate(tab, "document.getElementById('import-summary').textContent"));
        await evaluate(tab, "document.getElementById('import-file').value = ''; document.getElementById('import-ask').hidden = true; document.getElementById('status').textContent = ''");
      }

      // [EXP-3], [EXP-7]: the unencrypted export needs the rootcard password; the file reads back.
      {
        const plainDir = mkdtempSync(join(tmpdir(), 'rootpass-plain-'));
        await downloadTo(plainDir);
        await evaluate(tab, `(() => { document.getElementById('status').textContent = ''; const f = document.getElementById('plain-export');
          f.password.value = 'wrong password 1'; f.understood.checked = true; f.format.value = 'bitwarden-json'; f.requestSubmit(); })()`);
        const refused = await waitFor(tab, "/Could not export/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 30000);
        check('the unencrypted export refuses a wrong password', !!refused && readdirSync(plainDir).length === 0, String(refused));
        await evaluate(tab, `(() => { document.getElementById('status').textContent = ''; const f = document.getElementById('plain-export');
          f.password.value = ${JSON.stringify(password)}; f.understood.checked = true; f.format.value = 'bitwarden-json'; f.requestSubmit(); })()`);
        const done = await waitFor(tab, "/Downloaded|Could not/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 30000);
        let plainFile;
        for (let i = 0; i < 40 && !plainFile; i++) {
          await sleep(250);
          plainFile = readdirSync(plainDir).find((n) => n.startsWith('rootpass-unencrypted-') && n.endsWith('.json'));
        }
        const parsed = plainFile ? JSON.parse(readFileSync(join(plainDir, plainFile), 'utf8')) : undefined;
        const listed = await evaluate(tab, "document.querySelectorAll('#items li button.link').length");
        check('the unencrypted export holds the items in the clear',
          /^Downloaded \d+ items unencrypted/.test(done ?? '') && parsed?.encrypted === false && parsed.items.length === listed,
          `${done} | ${parsed?.items?.length} of ${listed}`);
        rmSync(plainDir, { recursive: true, force: true });
        await evaluate(tab, "document.getElementById('status').textContent = ''");
      }

      // Import from another password manager ([EXP-4], [EXP-5]): counts first, then new items, extra fields shown.
      const importDir = mkdtempSync(join(tmpdir(), 'rootpass-import-'));
      const importFile = join(importDir, 'bitwarden.csv');
      writeFileSync(importFile, 'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n'
        + 'Work,1,login,Imported Git,,pin: 1234,0,"https://git.example,https://git2.example",me,pw,otpauth://totp/g?secret=A\n'
        + ',,note,Imported note,body,,0,,,,\n,,card,Card without data,,,0,,,,\n');
      const countBefore = await evaluate(tab, "document.querySelectorAll('#items li button.link').length");
      {
        await setFile(tab, '#import-file', importFile);
      }
      const summary = await waitFor(tab, "!document.getElementById('import-ask').hidden && document.getElementById('import-summary').textContent");
      check('import shows what it found', summary === 'Bitwarden: 2 items, 1 left out (trash, aliases or empty entries).', summary);
      await evaluate(tab, "document.getElementById('import-go').click()");
      const imported = await waitFor(tab, "/Imported|stopped|could not/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent");
      check('import adds the items', /^Imported 2 items/.test(imported ?? ''), imported);
      const countAfter = await evaluate(tab, "document.querySelectorAll('#items li button.link').length");
      check('the list holds the imported items', countAfter === countBefore + 2, `${countBefore} → ${countAfter}`);
      await evaluate(tab, "[...document.querySelectorAll('#items li button.link')].find((b) => b.textContent === 'Imported Git').click(); document.getElementById('detail-edit').click()");
      const extra = await evaluate(tab, "[...document.querySelectorAll('#custom .custom')].map((r) => [r.querySelector('.c-name').value, r.querySelector('.c-value').value, r.querySelector('.c-value').type].join(' ')).join(' | ')");
      check('the editor shows imported custom fields',
        extra === 'Folder Work text | pin 1234 text', extra);
      const addrs = await evaluate(tab, "document.getElementById('editor').elements.url.value");
      check('the editor lists every imported address', /^https:\/\/[^\n]+\nhttps:\/\/git2\.example\/$/.test(addrs), addrs);
      // [FLD-3]: a new item with a secret custom field, saved and opened again.
      await evaluate(tab, `(() => { document.getElementById('cancel').click(); document.getElementById('status').textContent = '';
        const t = document.getElementById('new-type'); t.value = 'note'; document.getElementById('new').click();
        const f = document.getElementById('editor'); f.elements.title.value = 'Custom test';
        document.getElementById('add-custom').click(); const r = [...document.querySelectorAll('#custom .custom')].pop();
        r.querySelector('.c-name').value = 'Recovery'; r.querySelector('.c-value').value = 'abc-123'; r.querySelector('.c-secret').click();
        f.requestSubmit(); })()`);
      const saved = await waitFor(tab, "document.getElementById('status').textContent", 10000);
      const custom = await evaluate(tab, `(() => { [...document.querySelectorAll('#items li button.link')].find((b) => b.textContent === 'Custom test')?.click(); document.getElementById('detail-edit').click();
        const r = [...document.querySelectorAll('#custom .custom')].pop(); const v = r && [r.querySelector('.c-name').value, r.querySelector('.c-value').value, r.querySelector('.c-value').type].join(' ');
        document.getElementById('cancel').click(); document.getElementById('new-type').value = 'login';
        document.getElementById('status').textContent = ''; return v; })()`);
      check('a custom field is added and saved as secret', custom === 'Recovery abc-123 password', `${saved}: ${custom}`);
      await evaluate(tab, "document.getElementById('cancel').click()");
      rmSync(importDir, { recursive: true, force: true });

      // [FLD-8]: a folder, an item in it, the list filter, and removing the folder.
      await evaluate(tab, `(() => { document.getElementById('folders').open = true; const f = document.getElementById('folder-add');
        f.elements.name.value = 'Work'; f.requestSubmit(); })()`);
      await waitFor(tab, "[...document.getElementById('filter').options].some((o) => o.textContent === 'Work') && 'y'", 10000);
      await evaluate(tab, `(() => { document.getElementById('status').textContent = '';
        [...document.querySelectorAll('#items li button.link')].find((b) => b.textContent === 'Custom test').click(); document.getElementById('detail-edit').click();
        const f = document.getElementById('editor'); f.elements.folder.value = [...f.elements.folder.options].find((o) => o.textContent === 'Work').value;
        f.requestSubmit(); })()`);
      await waitFor(tab, "document.getElementById('status').textContent === 'Saved.' && 'y'", 10000);
      const filtered = await evaluate(tab, `(() => { const s = document.getElementById('filter');
        s.value = [...s.options].find((o) => o.textContent === 'Work').value; s.dispatchEvent(new Event('change'));
        const work = [...document.querySelectorAll('#items li button.link')].map((b) => b.textContent).join(',');
        const options = [...s.options].map((o) => o.value).filter((v) => !v.startsWith('health:')).length;
        s.value = ''; s.dispatchEvent(new Event('change')); return work + ' | ' + options; })()`);
      check('a folder filters the list, with no favorites filter', filtered === 'Custom test | 2', filtered);
      await evaluate(tab, "(() => { const b = [...document.querySelectorAll('#folder-list button')].find((x) => x.textContent === 'Remove'); b.click(); b.click(); })()");
      const gone = await waitFor(tab, "/Folder removed/.test(document.getElementById('status').textContent) && document.querySelectorAll('#folder-list li').length === 0 && [...document.querySelectorAll('#items li')].some((l) => l.textContent.startsWith('Custom test')) && 'y'", 10000);
      check('removing a folder keeps its items', gone === 'y', await evaluate(tab, "document.getElementById('status').textContent"));
      await evaluate(tab, "document.getElementById('status').textContent = ''");

      // [FLD-9]: password health. Two logins with the same weak password show in the weak and reused filters.
      for (const title of ['Health A', 'Health B']) {
        await evaluate(tab, `(() => { document.getElementById('status').textContent = ''; document.getElementById('new-type').value = 'login';
          document.getElementById('new').click(); const f = document.getElementById('editor'); f.elements.title.value = '${title}';
          f.elements.password.value = 'Summer2024!'; f.requestSubmit(); })()`);
        await waitFor(tab, "document.getElementById('status').textContent === 'Saved.' && 'y'", 10000);
      }
      const healthy = await evaluate(tab, `(() => { const s = document.getElementById('filter'); const names = () =>
        [...document.querySelectorAll('#items li button.link')].map((b) => b.textContent).filter((t) => t.startsWith('Health')).join(',');
        s.value = 'health:weak'; s.dispatchEvent(new Event('change')); const weak = names();
        s.value = 'health:reused'; s.dispatchEvent(new Event('change')); const reused = names();
        s.value = 'health:old'; s.dispatchEvent(new Event('change')); const old = names();
        s.value = ''; s.dispatchEvent(new Event('change'));
        [...document.querySelectorAll('#items li button.link')].find((b) => b.textContent === 'Health A').click(); document.getElementById('detail-edit').click();
        const note = document.getElementById('health').textContent; document.getElementById('cancel').click();
        return [weak, reused, old, note].join(' | '); })()`);
      check('password health finds weak and reused passwords',
        healthy === 'Health A,Health B | Health A,Health B |  | Weak password · Reused in 1 other login', healthy);
      await evaluate(tab, "document.getElementById('status').textContent = ''");

      // [BRE-1]–[BRE-3]: the breach check runs only from its button and sends only prefixes. The range API is a
      // stand-in here (no network): it lists the shared password's suffix.
      {
        const hash = createHash('sha1').update('Summer2024!', 'utf8').digest('hex').toUpperCase();
        const before = await evaluate(tab, `(() => { window.rangeCalls = []; const real = window.fetch;
          window.fetch = async (url, init) => {
            if (!String(url).startsWith('https://api.pwnedpasswords.com/range/')) return real(url, init);
            window.rangeCalls.push([String(url).slice(37), init?.headers?.['Add-Padding'], init?.credentials, init?.redirect].join(' '));
            const nl = String.fromCharCode(13, 10);
            return new Response(String(url).endsWith('${hash.slice(0, 5)}')
              ? '${hash.slice(5)}:42' + nl + '0018A45C4D1DEF81644B54AB7F969B88D65:0' + nl : '0018A45C4D1DEF81644B54AB7F969B88D65:0' + nl);
          };
          const s = document.getElementById('filter'); s.value = 'health:breached'; s.dispatchEvent(new Event('change'));
          return [document.getElementById('breach-bar').hidden, window.rangeCalls.length].join('/'); })()`);
        await evaluate(tab, "document.getElementById('breach-check').click()");
        const state = await waitFor(tab, "/Checked|failed/.test(document.getElementById('breach-state').textContent) && document.getElementById('breach-state').textContent", 15000);
        const after = await evaluate(tab, `(() => { const names = [...document.querySelectorAll('#items li button.link')].map((b) => b.textContent).join(',');
          const calls = window.rangeCalls; const own = calls.filter((c) => c.startsWith('${hash.slice(0, 5)} ')).length;
          const s = document.getElementById('filter'); s.value = ''; s.dispatchEvent(new Event('change'));
          const shape = calls.every((c) => /^[0-9A-F]{5} true omit error$/.test(c));
          return [names, own, shape, new Set(calls).size === calls.length].join(' | '); })()`);
        check('the breach check runs only when asked and sends only prefixes', before === 'false/0' &&
          /2 found in breaches/.test(state ?? '') && after === 'Health A,Health B | 1 | true | true', `${before} ${state} ${after}`);
      }

      // Settings are a view of their own: they replace the list and the item until Done.
      const views = await evaluate(tab, `(() => { const seen = () => [document.getElementById('workspace').hidden,
        document.getElementById('settings').hidden].join('/'); document.getElementById('settings-toggle').click(); const open = seen();
        document.getElementById('settings-close').click(); return [open, seen()].join(' '); })()`);
      check('Settings replace the list until Done', views === 'true/false false/true', views);

      // [FLD-10]: search, select every shown item, move them to a folder, then delete them after a second click.
      await evaluate(tab, `(() => { document.getElementById('folders').open = true; const f = document.getElementById('folder-add');
        f.elements.name.value = 'Batch'; f.requestSubmit(); })()`);
      await waitFor(tab, "[...document.getElementById('move-to').options].some((o) => o.textContent === 'Batch') && 'y'", 10000);
      await evaluate(tab, `(() => { document.getElementById('status').textContent = ''; const q = document.getElementById('search');
        q.value = 'health'; q.dispatchEvent(new Event('input')); document.getElementById('select-toggle').click();
        document.getElementById('select-all').click(); const m = document.getElementById('move-to');
        m.value = [...m.options].find((o) => o.textContent === 'Batch').value; document.getElementById('move').click(); })()`);
      const movedMsg = await waitFor(tab, "/moved/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 10000);
      const inBatch = await evaluate(tab, `(() => { const q = document.getElementById('search'); q.value = ''; q.dispatchEvent(new Event('input'));
        const s = document.getElementById('filter'); s.value = [...s.options].find((o) => o.textContent === 'Batch').value;
        s.dispatchEvent(new Event('change')); return [...document.querySelectorAll('#items li button.link')].map((b) => b.textContent).join(','); })()`);
      check('selected items move to a folder in one step', movedMsg === '2 items moved to Batch.' && inBatch === 'Health A,Health B', `${movedMsg} ${inBatch}`);
      const asked = await evaluate(tab, `(() => { document.getElementById('select-all').click(); const d = document.getElementById('delete-selected');
        d.click(); return d.textContent + ' | ' + document.querySelectorAll('#items li button.link').length; })()`);
      check('deleting several items asks first and names how many', asked === 'Click again to delete 2 items | 2', asked);
      await evaluate(tab, "document.getElementById('delete-selected').click()");
      const deleted = await waitFor(tab, "document.getElementById('status').textContent === '2 items deleted.' && document.querySelectorAll('#items li button.link').length === 0 && 'y'", 10000);
      check('the selected items are deleted', deleted === 'y', await evaluate(tab, "document.getElementById('status').textContent"));
      await evaluate(tab, `(() => { document.getElementById('select-toggle').click(); const s = document.getElementById('filter');
        s.value = ''; s.dispatchEvent(new Event('change')); document.getElementById('status').textContent = ''; })()`);

      // TOTP in the editor ([TOT-1], [TOT-2]): a setup key is stored as a normalized URI and shows a live code.
      await evaluate(tab, `(() => { document.getElementById('new-type').value = 'login'; document.getElementById('new').click();
        const f = document.getElementById('editor'); f.elements.title.value = 'With code'; f.elements.totp.value = 'jbsw y3dp ehpk 3pxp';
        f.elements.totp.dispatchEvent(new Event('input')); })()`);
      const live = await waitFor(tab, "/^\\d{6} \\(\\d+ s\\)$/.test(document.getElementById('totp-now').textContent) && document.getElementById('totp-now').textContent", 5000);
      check('the editor shows the live code', !!live, String(live));
      await evaluate(tab, "document.getElementById('editor').requestSubmit()");
      await waitFor(tab, "document.getElementById('status').textContent === 'Saved.' && 'y'");
      const stored = await evaluate(tab, `(() => { const li = [...document.querySelectorAll('#items li')].find((l) => l.querySelector('button.link')?.textContent === 'With code');
        const copyCode = !![...li.querySelectorAll('button')].find((b) => b.textContent === 'Copy code');
        li.querySelector('button.link').click(); document.getElementById('detail-edit').click(); const v = document.getElementById('editor').elements.totp.value;
        document.getElementById('cancel').click(); return copyCode + ' ' + v; })()`);
      check('a login with a TOTP is stored normalized and offers Copy code', stored === 'true otpauth://totp/?secret=JBSWY3DPEHPK3PXP', stored);
      // [TOT-3]: a new key is offered only while the field is empty.
      const newKey = await evaluate(tab, `(() => { [...document.querySelectorAll('#items li button.link')].find((b) => b.textContent === 'With code').click(); document.getElementById('detail-edit').click();
        const withKey = document.querySelector('#editor .new-key').hidden; document.getElementById('cancel').click();
        document.getElementById('new-type').value = 'login'; document.getElementById('new').click();
        const empty = document.querySelector('#editor .new-key').hidden; document.getElementById('cancel').click();
        return withKey + ' ' + empty; })()`);
      check('New key shows only for an empty one-time code field', newKey === 'true false', newKey);
      // [FLD-2]: an SSH key item with its private key masked.
      await evaluate(tab, `(() => { document.getElementById('new-type').value = 'ssh_key'; document.getElementById('new').click();
        const f = document.getElementById('editor'); f.elements.title.value = 'Server key';
        f.elements.public_key.value = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 me@host';
        f.elements.private_key.value = '-----BEGIN OPENSSH PRIVATE KEY-----\\nb3Blbg==\\n-----END OPENSSH PRIVATE KEY-----';
        f.requestSubmit(); })()`);
      const ssh = await waitFor(tab, `document.getElementById('status').textContent === 'Saved.' && (() => {
        [...document.querySelectorAll('#items li button.link')].find((b) => b.textContent === 'Server key').click(); document.getElementById('detail-edit').click();
        const t = document.getElementById('editor').elements.private_key; const r = t.classList.contains('masked') + ' ' + t.value.split('\\n').length;
        document.getElementById('cancel').click(); document.getElementById('new-type').value = 'login'; return r; })()`, 5000);
      check('an SSH key is saved with its private key masked', ssh === 'true 3', String(ssh));
      // The code view ([TOT-2]): every login with a TOTP and its live code; the search narrows it.
      await evaluate(tab, "document.getElementById('search').value = 'With'; document.getElementById('codes-toggle').click()");
      const codes = await waitFor(tab, `(() => { const rows = [...document.querySelectorAll('#code-list .code-row')];
        return rows.length === 1 && /^\\d{3} \\d{3}$/.test(rows[0].querySelector('button.code').textContent)
          && document.getElementById('items').hidden && rows[0].querySelector('.text span').textContent; })()`, 5000);
      check('the code view lists live codes', codes === 'With code',
        String(codes) + ' ' + await evaluate(tab, "document.getElementById('code-list').innerText"));
      await evaluate(tab, "document.getElementById('codes-toggle').click(); document.getElementById('search').value = ''");
      // The list filtered by item type.
      const byType = await evaluate(tab, `(() => { const s = document.getElementById('type-filter'); s.value = 'ssh_key'; s.dispatchEvent(new Event('change'));
        const names = [...document.querySelectorAll('#items li button.link')].map((b) => b.textContent).join(',');
        s.value = ''; s.dispatchEvent(new Event('change')); return names; })()`);
      check('the list filters by item type', byType === 'Server key', byType);
      // [FLD-7]: the editor shows the dates.
      const dates = await evaluate(tab, `(() => { [...document.querySelectorAll('#items li button.link')].find((b) => b.textContent === 'With code').click(); document.getElementById('detail-edit').click();
        const d = document.getElementById('dates').textContent; document.getElementById('cancel').click(); return d; })()`);
      check('the editor shows the dates', /^Created .+$/.test(dates), dates);
      await evaluate(tab, "[...document.querySelectorAll('#items li button.link')].find((b) => b.textContent === 'With code').click()");
      const liveDetail = await waitFor(tab, `(() => { const c = document.querySelector('#detail:not([hidden]) .value.code')?.textContent;
        return /^\\d{3} \\d{3}$/.test(c ?? '') && c + ' ' + document.getElementById('detail').textContent.includes('JBSWY3DP'); })()`, 5000);
      check('the detail view shows the live code, not the key', / false$/.test(liveDetail ?? ''), String(liveDetail));
      await evaluate(tab, `(() => { document.getElementById('new').click(); const f = document.getElementById('editor');
        f.elements.title.value = 'Bad code'; f.elements.totp.value = 'otpauth://hotp/x?secret=JBSWY3DP'; f.requestSubmit(); })()`);
      const refused = await waitFor(tab, "/One-time code/.test(document.getElementById('status').textContent) && document.getElementById('status').textContent", 5000);
      check('an invalid TOTP is refused', !!refused, String(refused));
      await evaluate(tab, "document.getElementById('cancel').click()");

      // [ITM-5] values are text only; [FLD-4] secrets are hidden until revealed.
      await evaluate(tab, `(() => { document.getElementById('new').click(); const f = document.getElementById('editor');
        f.elements.title.value = '<img src=x onerror="window.pwned=1">'; f.elements.username.value = '<b>bold</b>';
        f.elements.password.value = 'hunter2'; f.requestSubmit(); })()`);
      await waitFor(tab, "document.getElementById('status').textContent === 'Saved.' && 'y'");
      await sleep(500);
      const inert = await evaluate(tab, `(() => { const b = [...document.querySelectorAll('#items button.link')].find((x) => x.textContent.startsWith('<img'));
        return !!b && !document.querySelector('#items img, #items b') && window.pwned === undefined; })()`);
      check('markup in an item is shown as text', inert);
      const hidden = await evaluate(tab, `(() => { [...document.querySelectorAll('#items button.link')].find((x) => x.textContent.startsWith('<img')).click(); document.getElementById('detail-edit').click();
        const f = document.getElementById('editor'); const r = [f.elements.password.type, f.elements.totp.type].join(' ');
        document.getElementById('cancel').click(); return r; })()`);
      check('secrets are hidden in the editor', hidden === 'password password', hidden);
      // The detail view: markup stays text, and a secret is not in the page until the user shows it ([FLD-4]).
      const detail = await evaluate(tab, `(() => { [...document.querySelectorAll('#items button.link')].find((x) => x.textContent.startsWith('<img')).click();
        const d = document.getElementById('detail'); const before = d.textContent.includes('hunter2');
        const markup = !!d.querySelector('img, b') || window.pwned !== undefined;
        const show = [...d.querySelectorAll('button')].find((b) => b.textContent === 'Show password'); show.click();
        const after = d.textContent.includes('hunter2'); show.click(); const again = d.textContent.includes('hunter2');
        return [!d.hidden, before, markup, after, again].join(' '); })()`);
      check('the detail view shows markup as text and a secret only when shown', detail === 'true false false true false', detail);

      // [CLI-11]: the vault's editor opens with a captured login; nothing is saved yet.
      const offered = async (origin, username) => {
        await evaluate(tab, `(() => { document.getElementById('cancel').click(); document.getElementById('status').textContent = '';
          chrome.storage.session.set({ save: { origin: ${JSON.stringify(origin)}, username: ${JSON.stringify(username)}, password: 'n3w-pass', at: Date.now() } }); })()`);
        const r = await waitFor(tab, `!document.getElementById('editor').hidden && /^Check/.test(document.getElementById('status').textContent)
          && [document.getElementById('editor-title').textContent, document.getElementById('editor').elements.title.value,
          document.getElementById('editor').elements.password.value].join(' | ')`, 10000);
        const left = await evaluate(tab, "chrome.storage.session.get('save').then((x) => !x.save)");
        await evaluate(tab, "document.getElementById('cancel').click(); document.getElementById('status').textContent = ''");
        return `${r} | ${left}`;
      };
      const upd = await offered('https://example.com', 'astra');
      check('a saved login for the page is offered as an update', /^Edit login \| .+ \| n3w-pass \| true$/.test(upd), upd);
      const fresh = await offered('https://new.example', 'astra');
      check('another page is offered as a new login', fresh === 'New login | new.example | n3w-pass | true', fresh);

      // [KIT-4], [ROT-3]: a new kit rotates the store key; so does the New store key button (two clicks).
      const epoch = () => evaluate(tab, "(async () => { const db = await import('./db.js'); return JSON.parse((await db.all('heads'))[0]).epoch; })()");
      const count = () => evaluate(tab, "document.querySelectorAll('#items li button.link').length");
      const [e0, n0] = [await epoch(), await count()];
      await evaluate(tab, `(() => { document.getElementById('advanced').open = true; const f = document.getElementById('kit-new');
        f.password.value = ${JSON.stringify(password)}; f.requestSubmit(); })()`);
      const shown = await waitFor(tab, "!document.getElementById('kit-show').hidden && document.getElementById('kit-code').textContent", 30000);
      check('a new kit is shown', /^RP1-/.test(shown ?? ''), shown ? 'RP1-…' : await evaluate(tab, "document.getElementById('status').textContent"));
      await evaluate(tab, `(() => { const g = ${JSON.stringify(shown ?? '')}.split('-'); const f = document.getElementById('kit-confirm');
        f.a.value = g[+document.getElementById('g1').textContent - 1]; f.b.value = g[+document.getElementById('g2').textContent - 1];
        f.requestSubmit(); })()`);
      const placed = await waitFor(tab, "/new kit is in place/.test(document.getElementById('status').textContent) && document.getElementById('kit-code').textContent === '' && 'y'", 30000);
      const [e1, n1] = [await epoch(), await count()];
      check('the new kit rotates the store key and keeps every item', placed === 'y' && e1 === e0 + 1 && n1 === n0,
        `${e0}→${e1}, ${n0}→${n1}: ${await evaluate(tab, "document.getElementById('status').textContent")}`);
      await evaluate(tab, "document.getElementById('rotate').click(); document.getElementById('rotate').click()");
      await waitFor(tab, "/key was changed|Could not/.test(document.getElementById('status').textContent) && 'y'", 30000);
      check('New store key rotates again', await epoch() === e1 + 1 && await count() === n0,
        `${await epoch()} ${await count()}: ${await evaluate(tab, "document.getElementById('status').textContent")}`);
      await evaluate(tab, "document.getElementById('lock').click(); document.getElementById('unlock').requestSubmit()");
      const reopen = await waitFor(tab, "!document.getElementById('open').hidden && document.querySelectorAll('#items li button.link').length", 30000);
      check('the rotated store unlocks with every item', reopen === n0, `${reopen}: ${await evaluate(tab, "document.getElementById('status').textContent")}`);

      // [RC-5]: a `fresh` rootcard instance holds no seed; this device writes its R back after the user confirms. Last,
      // because it replaces the identity's instance. Needs the key tool and the recovery card.
      const { ROOTPASS_TEST_ROOTCARD: tool, ROOTPASS_TEST_CARD: card_ } = process.env;
      if (tool && card_) {
        const fresh = spawn(tool, ['fresh', '--card', card_, '--host', host], {
          env: { ...process.env, ROOTCARD_PASSWORD: password }, stdio: ['ignore', 'ignore', 'pipe'],
        });
        let err = '';
        fresh.stderr.on('data', (x) => { err += x; });
        const code = await new Promise((resolve) => fresh.on('close', resolve));
        check('the key tool makes a fresh instance', code === 0, err.trim());
        await evaluate(tab, "document.getElementById('lock').click()");
        await evaluate(tab, "document.getElementById('unlock').requestSubmit()");
        const asked = await waitFor(tab, "!document.getElementById('strict-pw').hidden && document.getElementById('status').textContent", 15000);
        check('a fresh instance asks for the rootcard password', /new instance/.test(asked ?? ''), asked);
        await evaluate(tab, `(() => { const f = document.getElementById('unlock'); f.password.value = ${JSON.stringify(password)}; f.requestSubmit(); })()`);
        const offered = await waitFor(tab, "!document.getElementById('seed-missing').hidden && document.getElementById('open').hidden && 'asked'", 30000);
        check('the missing seed is offered back, before the vault opens', offered === 'asked', await evaluate(tab, "document.getElementById('status').textContent"));
        await evaluate(tab, "document.getElementById('seed-write').click()");
        const back = await waitFor(tab, "!document.getElementById('open').hidden && 'open'", 30000);
        check('the vault opens after the seed is written back', back === 'open', await evaluate(tab, "document.getElementById('status').textContent"));
        // The identity holds the seed again: the password path (which reads R from the rootcard vault) works.
        await evaluate(tab, `(async () => { document.getElementById('lock').click(); const db = await import('./db.js');
          const c = await db.get('meta', 'rootcard'); c.at -= 31 * 86400; await db.put('meta', 'rootcard', c); })()`);
        await evaluate(tab, "document.getElementById('unlock').requestSubmit()");
        await waitFor(tab, "!document.getElementById('strict-pw').hidden && 'y'", 15000);
        await evaluate(tab, `(() => { const f = document.getElementById('unlock'); f.password.value = ${JSON.stringify(password)}; f.requestSubmit(); })()`);
        const plain = await waitFor(tab, "!document.getElementById('open').hidden && document.getElementById('seed-missing').hidden && 'open'", 30000);
        check('the rootcard vault holds the seed again', plain === 'open', await evaluate(tab, "document.getElementById('status').textContent"));
      } else {
        console.log('skip - fresh instance: set ROOTPASS_TEST_ROOTCARD to the key tool and ROOTPASS_TEST_CARD to the card');
      }
    }
  }
} catch (e) {
  check('browser run', false, e.message);
} finally {
  for (const b of browsers) await b.close();
}
process.exit(failed ? 1 : 0);
