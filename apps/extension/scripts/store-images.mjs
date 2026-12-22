// Makes the extension's store screenshots and both stores' graphics in docs/store/images, from the real pages and the
// invented items in docs/store/demo/items.json. Usage: node scripts/store-images.mjs [path to chrome]. Needs
// scripts/build-wasm.sh and scripts/vendor-rootcard.sh first. The Android screenshots come from CI (docs/store/README.md).
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { launch, sleep } from '../test/chrome.mjs';

const ext = fileURLToPath(new URL('..', import.meta.url));
const store = fileURLToPath(new URL('../../../docs/store/', import.meta.url));
const icon = readFileSync(new URL('../../../docs/assets/icon.svg', import.meta.url), 'utf8');
const master = 'an invented passphrase for pictures';

const b = launch();
const size = async (s, width, height) => {
  await b.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false }, s);
};
const picture = async (s, clip) => (await b.send('Page.captureScreenshot', { format: 'png', ...(clip && { clip: { ...clip, scale: 1 } }) }, s)).data;
const save = async (s, name) => {
  await b.evaluate(s, 'document.activeElement?.blur()');
  await sleep(200);
  writeFileSync(`${store}images/${name}.png`, Buffer.from(await picture(s), 'base64'));
  console.log(name);
};
const must = async (s, expr, ms) => {
  if (!await b.waitFor(s, expr, ms)) throw new Error(`waited for: ${expr}\n${await b.evaluate(s, 'document.body.innerText.slice(0, 500)')}`);
};
/** A page of our own, drawn from HTML. */
const draw = async (html, width, height) => {
  const s = await b.page('about:blank');
  await size(s, width, height);
  const { frameTree } = await b.send('Page.getFrameTree', {}, s);
  await b.send('Page.setDocumentContent', { frameId: frameTree.frame.id, html }, s);
  await sleep(300);
  return s;
};

try {
  const { id } = await b.send('Extensions.loadUnpacked', { path: ext });
  const url = (page) => `chrome-extension://${id}/src/${page}`;

  // Setup: the first screen a new user sees.
  const s = await b.page(url('setup.html'));
  await size(s, 1280, 800);
  await b.authenticator(s);
  await sleep(500);
  await b.evaluate(s, "document.documentElement.style.scrollbarWidth = 'none'");
  await save(s, 'chrome-5-setup');
  await b.evaluate(s, `(() => { const f = document.getElementById('signin');
    f.master.value = f.confirm.value = ${JSON.stringify(master)}; f.requestSubmit(); })()`);
  await must(s, "!document.getElementById('kit').hidden", 60000);
  await b.evaluate(s, "document.getElementById('kit-confirm').requestSubmit()");
  await must(s, "document.getElementById('status').textContent.startsWith('rootpass is set up')");

  // The vault with the invented items, imported as a user would.
  await b.send('Page.navigate', { url: url('vault.html') }, s);
  await sleep(1500);
  await b.evaluate(s, "document.getElementById('unlock').requestSubmit()");
  await must(s, "!document.getElementById('open').hidden");
  const { root } = await b.send('DOM.getDocument', {}, s);
  const { nodeId } = await b.send('DOM.querySelector', { nodeId: root.nodeId, selector: '#import-file' }, s);
  await b.send('DOM.setFileInputFiles', { nodeId, files: [`${store}demo/items.json`] }, s);
  await must(s, "!document.getElementById('import-ask').hidden && !document.getElementById('import-go').hidden");
  await b.evaluate(s, "document.getElementById('import-go').click()");
  await must(s, "document.querySelectorAll('#items li').length >= 10");
  await b.evaluate(s, "document.getElementById('status').textContent = ''");
  await b.evaluate(s, "[...document.querySelectorAll('#items li button')].find((x) => x.textContent.includes('Web mail')).click()");
  await must(s, "!document.getElementById('detail').hidden");
  await sleep(500);
  await save(s, 'chrome-1-vault');

  await b.evaluate(s, "document.getElementById('codes-toggle').click()");
  await must(s, "document.querySelectorAll('#code-list li').length === 3");
  await save(s, 'chrome-3-codes');
  await b.evaluate(s, `(() => { document.getElementById('codes-toggle').click(); const f = document.getElementById('filter');
    f.value = 'health:reused'; f.dispatchEvent(new Event('change')); })()`);
  await sleep(300);
  await b.evaluate(s, "[...document.querySelectorAll('#items li button')].find((x) => x.textContent.includes('Train tickets')).click()");
  await sleep(500);
  await save(s, 'chrome-4-health');

  // The popup over a sign-in page. rootpass answers only a popup outside any tab, so the service worker asks for it and
  // the popup, opened in a tab to be drawn, gets those answers.
  const { targetInfos } = await b.send('Target.getTargets');
  const sw = targetInfos.find((t) => t.type === 'service_worker' && t.url.startsWith(url('')));
  const { sessionId: bg } = await b.send('Target.attachToTarget', { targetId: sw.targetId, flatten: true });
  const site = 'https://mail.example.com/login';
  const answers = {};
  for (const kind of ['matches', 'others']) {
    await b.evaluate(bg, `globalThis.answer = undefined; chrome.runtime.sendMessage({ kind: '${kind}', url: '${site}' })
      .then((r) => { globalThis.answer = JSON.stringify(r); }); 0`);
    answers[kind] = JSON.parse(await b.waitFor(bg, 'globalThis.answer', 10000));
  }
  const p = await b.page('about:blank');
  await size(p, 400, 420);
  await b.send('Page.enable', {}, p);
  await b.send('Page.addScriptToEvaluateOnNewDocument', { source: `chrome.tabs.query = async () => [{ id: 1, url: '${site}' }];
    chrome.runtime.sendMessage = async (m) => (${JSON.stringify(answers)})[m.kind];` }, p);
  await b.send('Page.navigate', { url: url('popup.html') }, p);
  await must(p, "document.querySelectorAll('#matches li').length > 0");
  const box = JSON.parse(await b.evaluate(p, "JSON.stringify((({ width, height }) => ({ x: 0, y: 0, width, height }))(document.body.getBoundingClientRect()))"));
  const popup = await picture(p, box);
  const page = await draw(`<!doctype html><style>
    body { margin: 0; height: 100vh; background: #eef1f6; font: 18px system-ui, sans-serif; color: #1b1b1f; }
    form { position: absolute; left: 170px; top: 190px; width: 400px; padding: 40px; background: #fff; border-radius: 16px; }
    h1 { margin: 0 0 24px; font-size: 28px } label { display: block; margin: 16px 0; color: #44474e }
    input { display: block; box-sizing: border-box; width: 100%; margin-top: 6px; padding: 12px; font: inherit; border: 1px solid #c4c6d0; border-radius: 8px }
    button { margin-top: 12px; padding: 12px 28px; font: inherit; color: #fff; background: #4a5568; border: 0; border-radius: 8px }
    img { position: absolute; right: 40px; top: 24px; width: ${Math.round(box.width * 1.3)}px; border-radius: 12px; box-shadow: 0 12px 40px #0005 }
    </style><form><h1>Web mail</h1><label>Email <input></label><label>Password <input type="password"></label><button type="button">Sign in</button></form>
    <img src="data:image/png;base64,${popup}">`, 1280, 800);
  await save(page, 'chrome-2-fill');

  // Graphics: the icon and the name on the icon's navy. No claims, no badges.
  const graphic = async (name, width, height, iconSize, text) => save(await draw(`<!doctype html><style>
    body { margin: 0; height: 100vh; display: flex; align-items: center; justify-content: center; gap: ${iconSize * 0.2}px; background: #1f3a5f; color: #fff; font: 600 ${iconSize * 0.45}px system-ui, sans-serif }
    svg { width: ${iconSize}px; height: ${iconSize}px }</style>${icon.replace('fill="#1F3A5F"', text ? 'fill="#2f5486"' : 'fill="#1F3A5F"').replace('rx="24"', text ? 'rx="24"' : 'rx="0"')}${text}`, width, height), name);
  await graphic('chrome-promo-440x280', 440, 280, 110, 'rootpass');
  await graphic('chrome-marquee-1400x560', 1400, 560, 280, 'rootpass');
  await graphic('play-feature-1024x500', 1024, 500, 230, 'rootpass');
  await graphic('play-icon-512', 512, 512, 512, '');
} finally {
  await b.close();
}
