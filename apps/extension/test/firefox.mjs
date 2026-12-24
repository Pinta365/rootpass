// A headless Firefox for test/browser.mjs, with the same calls as test/chrome.mjs and no dependencies. Pages are driven
// over WebDriver BiDi. Marionette adds what BiDi lacks: the virtual authenticator, and scripts in the browser itself,
// which open the real toolbar popup and read the clipboard.
import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { connect } from 'node:net';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import { FIREFOX_ID } from '../scripts/manifest.mjs';
import { SENDS } from '../src/platform.js';
import { sleep } from './chrome.mjs';

const PREFS = {
  'marionette.port': 0,
  'browser.shell.checkDefaultBrowser': false,
  'datareporting.policy.dataSubmissionEnabled': false,
  // Only the virtual authenticator, no USB key.
  'security.webauth.webauthn_enable_softtoken': true,
  'security.webauth.webauthn_enable_usbtoken': false,
  // Host candidates as addresses rather than mDNS names, so two headless browsers on one machine can connect directly
  // without STUN ([PER-2]).
  'media.peerconnection.ice.obfuscate_host_addresses': false,
  'media.peerconnection.ice.loopback': true,
  // No panel after a download: it takes the focus, which a passkey request needs.
  'browser.download.alwaysOpenPanel': false,
  // The popup stays open while a test works in another tab.
  'ui.popup.disable_autohide': true,
};

/** Requests with ids over one connection: `send(message)` writes one, `settle(id, error, result)` ends it. */
function requests() {
  let next = 0;
  const pending = new Map();
  return {
    add: (write) => new Promise((resolve, reject) => {
      const id = ++next;
      pending.set(id, { resolve, reject });
      write(id);
    }),
    settle: (id, error, result) => {
      const p = pending.get(id);
      pending.delete(id);
      if (error) p?.reject(new Error(error));
      else p?.resolve(result);
    },
  };
}

/** Marionette: `length:[0, id, command, params]`, answered by `length:[1, id, error, result]` after a greeting. */
async function marionette(port) {
  const socket = connect(port, '127.0.0.1');
  const { add, settle } = requests();
  let buf = Buffer.alloc(0);
  await new Promise((resolve, reject) => {
    socket.on('error', reject);
    socket.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      for (let i; (i = buf.indexOf(':')) > 0;) {
        const end = i + 1 + Number(buf.subarray(0, i));
        if (buf.length < end) return;
        const m = JSON.parse(buf.subarray(i + 1, end));
        buf = buf.subarray(end);
        if (Array.isArray(m)) settle(m[1], m[2] && `${m[2].error}: ${m[2].message}`, m[3]);
        else resolve();
      }
    });
  });
  return (command, params = {}) => add((id) => {
    const text = JSON.stringify([0, id, command, params]);
    socket.write(`${Buffer.byteLength(text)}:${text}`);
  });
}

async function bidi(url) {
  const socket = new WebSocket(url);
  const { add, settle } = requests();
  await new Promise((resolve, reject) => {
    socket.onopen = resolve;
    socket.onerror = () => reject(new Error('no WebDriver BiDi connection'));
  });
  socket.onmessage = ({ data }) => {
    const m = JSON.parse(data);
    if (m.id !== undefined && m.id !== null) settle(m.id, m.type === 'error' && `${m.error}: ${m.message}`, m.result);
  };
  return (method, params = {}) => add((id) => socket.send(JSON.stringify({ id, method, params })));
}

/** A headless Firefox with its own profile. */
export async function launch(binary = process.argv[3] ?? 'firefox') {
  const profile = mkdtempSync(join(tmpdir(), 'rootpass-firefox-'));
  writeFileSync(join(profile, 'user.js'), Object.entries(PREFS).map(([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});\n`).join(''));
  const firefox = spawn(binary, ['--headless', '--marionette', '--remote-debugging-port=0', '--remote-allow-system-access', '--no-remote', '--profile', profile], {
    stdio: 'ignore', env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' },
  });
  let failed;
  firefox.on('error', (e) => { failed = e; });
  let port;
  for (let t = 0; t < 60000 && !port; t += 200) {
    if (failed) throw failed;
    await sleep(200);
    try {
      port = Number(readFileSync(join(profile, 'MarionetteActivePort'), 'utf8'));
    } catch {
      // not started yet
    }
  }
  const command = await marionette(port);
  const { capabilities } = await command('WebDriver:NewSession', { webSocketUrl: true });
  const send = await bidi(capabilities.webSocketUrl);

  // Marionette has one current window and one context, so its calls run one after another.
  let queue = Promise.resolve();
  const alone = (f) => {
    const r = queue.then(f);
    queue = r.catch(() => {});
    return r;
  };
  /** Runs the body of an async function in the browser's own window; `extension` is the loaded extension. */
  const inBrowser = (body) => alone(async () => {
    await command('Marionette:SetContext', { value: 'chrome' });
    try {
      const { value } = await command('WebDriver:ExecuteAsyncScript', {
        script: `const done = arguments[arguments.length - 1];
          (async () => { const win = Services.wm.getMostRecentWindow('navigator:browser');
            const [first] = Services.wm.getEnumerator('navigator:browser');
            const extension = WebExtensionPolicy.getByID(${JSON.stringify(FIREFOX_ID)})?.extension; ${body} })()
            .then((v) => done({ v }), (e) => done({ e: String(e) }));`,
        args: [],
      });
      if (value.e) throw new Error(value.e);
      return value.v;
    } finally {
      await command('Marionette:SetContext', { value: 'content' });
    }
  });

  const POPUP = 'popup';
  /** Evaluates in the open toolbar popup, which BiDi does not list: a frame script with the page's own globals. */
  const inPopup = (expression) => inBrowser(`
    const view = [...extension.views].find((v) => v.viewType === 'popup');
    if (!view) throw new Error('no popup');
    const mm = view.xulBrowser.messageManager;
    const name = 'rootpass-test:' + Math.random();
    const answer = new Promise((resolve) => mm.addMessageListener(name, (m) => resolve(m.data)));
    mm.loadFrameScript('data:,' + encodeURIComponent('(async () => { if (globalThis.rootpassPage !== content) { globalThis.rootpassPage = content;'
      + 'globalThis.rootpassBox = Cu.Sandbox(content, { sandboxPrototype: content.wrappedJSObject, wantXrays: false }); }'
      + 'let r; try { r = { v: await Cu.evalInSandbox(' + JSON.stringify(${JSON.stringify(expression)}) + ', rootpassBox) }; } catch (e) { r = { e: String(e) }; }'
      + 'sendAsyncMessage(' + JSON.stringify(name) + ', JSON.parse(JSON.stringify(r))); })()'), false);
    const r = await answer;
    if (r.e) throw new Error(r.e);
    return r.v;`);

  const plain = (r) => {
    if (r.type === 'array') return r.value.map(plain);
    if (r.type === 'object') return Object.fromEntries(r.value.map(([k, v]) => [k, plain(v)]));
    return r.type === 'null' ? null : r.value;
  };
  // As with Chrome's Runtime.evaluate, an expression that throws gives undefined.
  const script = async (target, expression) => {
    const r = await send('script.evaluate', { expression, target, awaitPromise: true, userActivation: true });
    return r.type === 'success' ? plain(r.result) : undefined;
  };
  /** Where the user clicks gets the focus, which a passkey request needs; the popup or a panel can have taken it. */
  const focused = async (s) => {
    for (let i = 0; i < 20 && await script({ context: s }, "document.visibilityState === 'visible' && !document.hasFocus()"); i++) {
      await inBrowser('win.focus(); Services.focus.clearFocus(win); win.gBrowser.selectedBrowser.focus();');
      await sleep(50);
    }
  };
  const evaluate = async (s, expression) => {
    if (s === POPUP) return inPopup(expression);
    if (/\b(click|requestSubmit)\(\)/.test(expression)) await focused(s);
    return script({ context: s }, expression);
  };
  const waitFor = async (s, expr, ms = 30000) => {
    for (let t = 0; t < ms; t += 250) {
      const v = await evaluate(s, expr);
      if (v) return v;
      await sleep(250);
    }
    return evaluate(s, expr);
  };
  const navigate = (s, url) => send('browsingContext.navigate', { context: s, url, wait: 'complete' });
  const page = async (url) => {
    const { context } = await send('browsingContext.create', { type: 'tab' });
    await navigate(context, url);
    await sleep(500);
    return context;
  };
  const authenticator = (s) => alone(async () => {
    await command('WebDriver:SwitchToWindow', { handle: s });
    await command('WebAuthn:AddVirtualAuthenticator', {
      protocol: 'ctap2_1', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserConsenting: true, isUserVerified: true,
    });
  });
  /** A click as the user makes it: Firefox shows a permission prompt only for one. */
  const click = (s, selector) => alone(async () => {
    await command('WebDriver:SwitchToWindow', { handle: s, focus: true });
    const { value } = await command('WebDriver:FindElement', { using: 'css selector', value: selector });
    await command('WebDriver:ElementClick', { id: Object.values(value)[0] });
  });
  /** Give or take back the data consent ([CLI-16]), as the user does in the prompt or under Permissions and data. */
  const consent = (on) => inBrowser(`const { ExtensionPermissions } = ChromeUtils.importESModule('resource://gre/modules/ExtensionPermissions.sys.mjs');
    await ExtensionPermissions.${on ? 'add' : 'remove'}(extension.id, { permissions: [], origins: [], data_collection: ${JSON.stringify([...new Set(Object.values(SENDS).flat())])} }, extension);`);
  let base;
  const loadExtension = async (path, { consented = true } = {}) => {
    // A stand-in for the service that tells how long the computer was not used, so that a test can say so.
    await inBrowser(`const watchers = first.rootpassIdle = new Set();
      const service = { QueryInterface: ChromeUtils.generateQI(['nsIUserIdleService']), idleTime: 0,
        addIdleObserver: (o, s) => watchers.add({ o, s }),
        removeIdleObserver: (o, s) => { for (const w of watchers) if (w.o === o && w.s === s) watchers.delete(w); } };
      Components.manager.QueryInterface(Ci.nsIComponentRegistrar).registerFactory(Services.uuid.generateUUID(), 'idle',
        '@mozilla.org/widget/useridleservice;1', { createInstance: (iid) => service.QueryInterface(iid), QueryInterface: ChromeUtils.generateQI(['nsIFactory']) });`);
    await send('webExtension.install', { extensionData: { type: 'path', path } });
    if (consented) await consent(true);
    base = `moz-extension://${await inBrowser("return WebExtensionPolicy.getByID(extension.id).mozExtensionHostname;")}`;
    return base;
  };
  // BiDi activates no extension pages, and Marionette switches to a tab without a click on it.
  const front = (s) => alone(() => command('WebDriver:SwitchToWindow', { handle: s, focus: true }));
  /** The toolbar popup on the current tab, opened as a click on the button does (it gives activeTab). */
  const openPopup = async () => {
    await closePopup();
    await inBrowser(`const action = extension.apiManager.global.browserActionFor(extension);
      const tab = win.gBrowser.selectedTab; extension.tabManager.addActiveTabPermission(tab); await action.openPopup(win);
      for (let i = 0; i < 100 && ![...extension.views].some((v) => v.viewType === 'popup'); i++) await new Promise((r) => win.setTimeout(r, 50));`);
    await waitFor(POPUP, "!document.getElementById('status').textContent.startsWith('Loading')", 15000);
    return POPUP;
  };
  const popupOpen = () => inBrowser("return [...extension.views].some((v) => v.viewType === 'popup');");
  // Until every panel is closed, not only hidden from: Firefox refuses to open the popup while one is still opening or
  // closing ("Tried to open panel whilst a panel was already open"), which a popup that closed itself a moment ago is.
  const closePopup = () => inBrowser(`const panels = () => [...win.document.querySelectorAll('panel')];
    for (let i = 0; i < 100; i++) {
      for (const p of panels()) if (p.state === 'open') p.hidePopup();
      if (panels().every((p) => p.state === 'closed') && ![...extension.views].some((v) => v.viewType === 'popup')) break;
      await new Promise((r) => win.setTimeout(r, 50));
    }`);
  /** The computer was not used for the time the extension asks for, which locks as the screen lock does in Chrome. */
  const lockScreen = () => inBrowser(`const own = [...first.rootpassIdle].filter((w) => w.s === 120);
    if (own.length !== 1) throw new Error('idle watchers: ' + own.length);
    own[0].o.observe(null, 'idle', '');`);
  /** A context of the extension that is no tab: the popup. The page keeps the focus, which a passkey request needs. */
  const background = async () => {
    if (!await popupOpen()) await openPopup();
    await inBrowser('win.focus(); win.gBrowser.selectedBrowser.focus();');
    return POPUP;
  };
  const clipboard = () => inBrowser(`const t = Cc['@mozilla.org/widget/transferable;1'].createInstance(Ci.nsITransferable);
    t.init(null); t.addDataFlavor('text/plain');
    Services.clipboard.getData(t, Services.clipboard.kGlobalClipboard);
    const d = {}; try { t.getTransferData('text/plain', d); } catch { return ''; }
    return d.value.QueryInterface(Ci.nsISupportsString).data;`);
  const frames = async (s) => {
    const { contexts } = await send('browsingContext.getTree', { root: s });
    const out = [];
    const walk = (c, depth) => { out.push({ id: c.context, url: c.url, depth }); (c.children ?? []).forEach((x) => walk(x, depth + 1)); };
    walk(contexts[0], 0);
    return out;
  };
  const runIn = (s, frame, expression) => script({ context: frame.id, sandbox: 'rootpass' }, expression);
  /** BiDi sets no files in extension pages, so the page gets a File with the same bytes. */
  const setFile = (s, selector, file) => evaluate(s, `(() => { const input = document.querySelector(${JSON.stringify(selector)});
    const bytes = Uint8Array.from(atob(${JSON.stringify(readFileSync(file).toString('base64'))}), (c) => c.charCodeAt(0));
    const files = new DataTransfer(); files.items.add(new File([bytes], ${JSON.stringify(basename(file))}));
    input.files = files.files; input.dispatchEvent(new Event('change', { bubbles: true })); })()`);
  const downloadTo = (destinationFolder) => send('browser.setDownloadBehavior', { downloadBehavior: { type: 'allowed', destinationFolder } });
  /** The context of the page whose address contains `part`, in any window. */
  const find = async (part) => (await send('browsingContext.getTree', { maxDepth: 0 })).contexts.find((c) => c.url.includes(part))?.context;
  const closePage = (s) => send('browsingContext.close', { context: s });
  const close = async () => {
    const exited = new Promise((r) => firefox.once('exit', r));
    firefox.kill();
    await exited;
    rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  };
  return {
    evaluate, page, waitFor, authenticator, close, loadExtension, navigate, front, downloadTo, setFile, background, clipboard, frames,
    runIn, closePage, lockScreen, inBrowser, openPopup, closePopup, popupOpen, consent, click, find,
  };
}
