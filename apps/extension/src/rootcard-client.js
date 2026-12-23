// The rootcard side of rootpass ([RC-2], [RC-3]): sign in at the identity's home with the rootcard password, read the
// rootcard half R from the private data, and store a new R with a data update. Runs in extension pages and in Node.
import * as rc from './vendor/rootcard/src/index.js';
import { deriveLockSecrets, unlockVault, updateContents } from './vendor/rootcard/src/vault-index.js';
import { checkConsent } from './platform.js';

export const SEED_KEY = 'app.rootpass.seed';
const now = () => Math.floor(Date.now() / 1000);

/** The most a rootcard home may answer: a log, a proof or the private data are far smaller. */
const MAX_RESPONSE = 8 * 1024 * 1024;

/** The response body as text, refused past `max` bytes without reading the rest. `onData` runs at each part of it. */
export async function readCapped(res, max, onData = () => {}) {
  if (Number(res.headers.get('Content-Length')) > max) throw new rc.RootcardError('too_large');
  if (!res.body) return '';
  const reader = res.body.getReader();
  const parts = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    onData();
    size += value.length;
    if (size > max) {
      await reader.cancel().catch(() => {});
      throw new rc.RootcardError('too_large');
    }
    parts.push(value);
  }
  const all = new Uint8Array(size);
  let at = 0;
  for (const p of parts) { all.set(p, at); at += p.length; }
  return new TextDecoder().decode(all);
}

function caller(base) {
  rc.checkBaseUrl(base);
  const api = `${base}/${rc.API_VERSION}`;
  return async (method, path, body, token) => {
    const headers = {};
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (token) headers.Authorization = `Bearer ${token}`;
    await checkConsent('signin');
    const res = await fetch(`${api}${path}`, {
      method, headers, credentials: 'omit', redirect: 'error',
      body: body === undefined ? undefined : rc.canonicalString(body),
    });
    const text = await readCapped(res, MAX_RESPONSE);
    const value = text ? rc.parseJson(text) : null;
    if (!res.ok) throw new rc.RootcardError(value?.error ?? 'fetch_failed');
    return value;
  };
}

/**
 * Fetch and verify the identity's public rootcard log from `base` (rootcard [FET-1]) without signing in, for the
 * instance check at unlock ([RC-6]). Returns `{ events, state }`.
 */
export async function fetchLog({ base, account, realm = 'global' }) {
  const { events } = await caller(base)('GET', `/id/${account}/log`);
  const state = await rc.verifyLog(events, { realms: [realm], now: now() });
  if (state.account !== account) throw new rc.RootcardError('account_mismatch');
  return { events, state };
}

/** How a fetched log relates to a stored one (rootcard [VER-4]): 'same', 'newer', 'older' or 'fork'. */
export const compareLogs = (stored, fetched) => rc.compareLogs(stored, fetched);

/**
 * Sign in with a handle and the rootcard password: verify the log, fetch the vault with a lock proof, unlock it and log
 * in at the home (rootcard [FET-1], [VLT-8], [LGN-1]). `lockLabel` picks a password slot; the first one otherwise.
 * Returns a session that holds the account key: call `close()` as soon as R is read or written ([RC-7]).
 */
export async function signIn({ base, handle, password, realm = 'global', lockLabel }) {
  let call = caller(base);
  const found = await call('GET', `/id/lookup?realm=${encodeURIComponent(realm)}&handle=${encodeURIComponent(handle)}`);
  const { events } = await call('GET', `/id/${found.account}/log`);
  const state = await rc.verifyLog(events, { realms: [realm], now: now() });
  const home = state.instance?.home?.url;
  if (!home) throw new rc.RootcardError('no_instance');
  if (home !== base) call = caller(home);

  const { locks } = await call('GET', `/id/${state.account}/locks`);
  const lock = lockLabel ? locks.find((l) => l.label === lockLabel) : locks[0];
  if (!lock) throw new rc.RootcardError('bad_locks');
  const { authSeed } = await deriveLockSecrets(state.account, lock.id, password, lock.kdf, rc.base64urlDecode(lock.kdf.salt));
  const fch = rc.parseChallenge(await call('POST', `/id/${state.account}/challenge`, { purpose: 'fetch' }));
  const fsig = await rc.ed25519Sign(authSeed, rc.fetchMessage(state.account, fch.host, lock.id, fch.nonce, home));
  authSeed.fill(0);
  const { vault } = await call('POST', `/id/${state.account}/fetch`,
    { lock: lock.id, nonce: fch.nonce, url: home, sig: rc.base64urlEncode(fsig) });

  const unlocked = await unlockVault(vault, state, { lock: lock.id, password });
  const lch = await call('POST', `/id/${state.account}/challenge`, { purpose: 'login' });
  const login = await rc.signLogin(state, lch, home, lock.id, unlocked.contents.accountSeed, unlocked.lockSeed);
  const session = await call('POST', `/id/${state.account}/login`, login);
  let current = vault;

  return {
    account: state.account,
    state,
    home,
    /** The private data value under `app.rootpass.seed`, or undefined ([RC-1]). */
    seedValue() {
      return unlocked.contents.data[SEED_KEY];
    },
    /** Store a new seed value with a data update ([RC-3]); refuses to overwrite an existing one. */
    async writeSeed(value) {
      if (Object.hasOwn(unlocked.contents.data, SEED_KEY)) throw new rc.RootcardError('bad_seed');
      const contents = { ...unlocked.contents, data: { ...unlocked.contents.data, [SEED_KEY]: value } };
      const next = await updateContents(unlocked, current, contents, rc.systemRandom);
      await call('PUT', '/session/vault', { vault: next }, session.token);
      current = next;
      unlocked.contents = contents;
      unlocked.info = { ...unlocked.info, rev: unlocked.info.rev + 1 };
    },
    /** The verified rootcard log, for the sync server ([SRV-3]). */
    log() {
      return events;
    },
    /** The hash of the current rootcard instance ([RC-6]). */
    instance() {
      return state.instance.hash;
    },
    /** An account proof for the sync server ([SRV-3]): `challenge` raw bytes, `recipient` the server's origin. */
    async prove(challenge, recipient) {
      return rc.prove(state, 'account', unlocked.contents.accountSeed, challenge, recipient);
    },
    /** Log out and erase the account key and vault key ([RC-7]). */
    async close() {
      try {
        await call('POST', '/session/logout', undefined, session.token);
      } finally {
        unlocked.contents.accountSeed.fill(0);
        unlocked.vaultKey?.fill?.(0);
        unlocked.lockSeed?.fill?.(0);
      }
    },
  };
}
