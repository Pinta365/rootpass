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
  /** Adds a virtual authenticator to `s`; resolves to `{ authenticatorId }`. */
  const authenticator = (s) => send('WebAuthn.enable', {}, s).then(() => send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true,
    },
  }, s));
  // What test/browser.mjs needs beyond pages, in the same words as test/firefox.mjs.
  const loadExtension = async (path) => `chrome-extension://${(await send('Extensions.loadUnpacked', { path })).id}`;
  const navigate = (s, url) => send('Page.navigate', { url }, s);
  const front = (s) => send('Page.bringToFront', {}, s);
  const downloadTo = (downloadPath) => send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath });
  const setFile = async (s, selector, file) => {
    const { root } = await send('DOM.getDocument', {}, s);
    const { nodeId } = await send('DOM.querySelector', { nodeId: root.nodeId, selector }, s);
    await send('DOM.setFileInputFiles', { nodeId, files: [file] }, s);
  };
  /** A context of the extension that is no tab: the service worker. */
  const background = async () => {
    // Not one of the extensions Chrome brings itself; ours takes a moment to start after it is loaded.
    let sw;
    for (let i = 0; i < 40 && !sw; i++) {
      sw = (await send('Target.getTargets')).targetInfos.find((t) => t.type === 'service_worker' && t.url.endsWith('/src/background.js'));
      if (!sw) await sleep(250);
    }
    return (await send('Target.attachToTarget', { targetId: sw.targetId, flatten: true })).sessionId;
  };
  /** The screen lock, as the service worker passes it on (background.js); its sender has no origin. */
  const lockScreen = async () => evaluate(await background(), "chrome.runtime.sendMessage({ to: 'all', kind: 'lock' }).catch(() => {}); 0");
  /** The clipboard's text, read in the page `s`. Reading needs focus, which comes a moment after bringToFront. */
  const clipboard = async (s) => {
    const origin = await evaluate(s, 'location.origin');
    await send('Browser.grantPermissions', { origin, permissions: ['clipboardReadWrite', 'clipboardSanitizedWrite'] });
    await front(s);
    const read = await waitFor(s, "navigator.clipboard.readText().then((t) => ({ t }), () => false)", 5000);
    return read ? read.t : `unreadable: ${await evaluate(s, "navigator.clipboard.readText().then(() => '', (e) => e.message)")}`;
  };
  /** The frames of `s`, the page first. A sandboxed frame can be in a process, and so a target, of its own. */
  const frames = async (s) => {
    const { frameTree } = await send('Page.getFrameTree', {}, s);
    const out = [];
    const walk = (t, depth) => { out.push({ id: t.frame.id, url: t.frame.url, depth }); (t.childFrames ?? []).forEach((c) => walk(c, depth + 1)); };
    walk(frameTree, 0);
    for (const t of (await send('Target.getTargets')).targetInfos) {
      if (t.type !== 'iframe' || t.parentFrameId !== frameTree.frame.id || out.some((f) => f.id === t.targetId)) continue;
      out.push({ id: t.targetId, url: t.url, depth: 1, session: (await send('Target.attachToTarget', { targetId: t.targetId, flatten: true })).sessionId });
    }
    return out;
  };
  /** Evaluate in an isolated world of a frame, as chrome.scripting does. */
  const runIn = async (s, frame, expression) => {
    const session = frame.session ?? s;
    const { executionContextId } = await send('Page.createIsolatedWorld', { frameId: frame.id }, session);
    return (await send('Runtime.evaluate', { expression, contextId: executionContextId, returnByValue: true }, session)).result.value;
  };
  /** Attach to the open page whose address contains `part`, or undefined. */
  const find = async (part) => {
    const t = (await send('Target.getTargets')).targetInfos.find((x) => x.type === 'page' && x.url.includes(part));
    return t && (await send('Target.attachToTarget', { targetId: t.targetId, flatten: true })).sessionId;
  };
  /** The real toolbar popup, opened as the extension may open it: without the activeTab permission a click gives. */
  const openPopup = async () => {
    await evaluate(await background(), "chrome.action.openPopup().then(() => 'ok', (e) => e.message)");
    let s;
    for (let i = 0; i < 40 && !(s = await find('/src/popup.html')); i++) await sleep(250);
    return s;
  };
  const closePage = async (s) => send('Target.closeTarget', { targetId: (await send('Target.getTargetInfo', {}, s)).targetInfo.targetId });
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
  return {
    send, evaluate, page, waitFor, authenticator, close, loadExtension, navigate, front, downloadTo, setFile, background, clipboard, frames,
    runIn, closePage, lockScreen, find, openPopup,
  };
}
