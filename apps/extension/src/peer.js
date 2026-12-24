// Direct sync between devices (SPEC §11.5). The server only passes signed signals ([SRV-17], [PER-1]); the stores
// travel over a WebRTC data channel whose DTLS fingerprint is inside the signed descriptions, so neither the server nor
// a TURN relay can read or change them. Over the channel both devices can ask and serve ([PER-2]): `stores`, `get`,
// `put` and `pull`, with the same meaning as the server's endpoints.
import { b64, unb64 } from './device.js';
import { random } from './core.js';
import { SyncError } from './sync.js';

const CHUNK = 16 * 1024;
const MAX_MESSAGE = 64 * 1024 * 1024; // a whole store ([LIM-1])
// A message in more chunks than this is refused: frames with little or no payload would otherwise grow the buffer.
const MAX_FRAMES = 16 * 1024;
// Chromium closes a channel with more than 16 MiB waiting to be sent, so a large message goes out as the channel drains.
const BUFFERED_MAX = 1024 * 1024;
const BUFFERED_LOW = 256 * 1024;
const GATHER_MS = 4000;
const ANSWER_MS = 20_000;
const OPEN_MS = 15_000;
const QUIET_MS = 60_000; // a call fails when nothing has moved on its channel for this long
const POLL_MS = 2000;
// After failed polls the wait doubles up to this, so that a client that cannot sign in stays far below the server's
// sign-in limit, which every device behind its address shares ([SRV-10]).
const POLL_MAX_MS = 30_000;

const now = () => Math.floor(Date.now() / 1000);
const lower = (a, b) => {
  const x = unb64(a);
  const y = unb64(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i] < y[i];
  return x.length < y.length;
};
const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true });

function timeout(ms, code) {
  let t;
  const p = new Promise((_, reject) => { t = setTimeout(() => reject(new SyncError(code)), ms); });
  p.cancel = () => clearTimeout(t);
  return p;
}

async function race(promise, ms, code) {
  const t = timeout(ms, code);
  try {
    return await Promise.race([promise, t]);
  } finally {
    t.cancel();
  }
}

/** The ICE candidates gathered, or what there is after GATHER_MS. */
function gathered(pc) {
  if (pc.iceGatheringState === 'complete') return Promise.resolve();
  return new Promise((resolve) => {
    const done = () => { if (pc.iceGatheringState === 'complete') resolve(); };
    pc.addEventListener('icegatheringstatechange', done);
    setTimeout(resolve, GATHER_MS);
  });
}

/**
 * A request/reply link over an open data channel ([PER-2]). Messages are canonical-enough JSON, split into chunks of at
 * most 16 KiB: one byte (1 = more follows, 0 = last) and the data. `serve(request)` answers the other side's requests.
 */
export function link(channel, serve, quietMs = QUIET_MS) {
  channel.binaryType = 'arraybuffer';
  channel.bufferedAmountLowThreshold = BUFFERED_LOW;
  let parts = [];
  let size = 0;
  let next = 1;
  const waiting = new Map();
  let closed = false;
  let moved = 0; // when a chunk last went out or came in
  let sending = Promise.resolve(); // messages go out one after the other, never mixed
  const fail = (code) => {
    closed = true;
    for (const w of waiting.values()) w.reject(new SyncError(code));
    waiting.clear();
  };
  const drained = () => new Promise((resolve) => {
    const done = () => {
      channel.removeEventListener('bufferedamountlow', done);
      channel.removeEventListener('close', done);
      resolve();
    };
    channel.addEventListener('bufferedamountlow', done);
    channel.addEventListener('close', done);
  });
  const chunks = async (bytes) => {
    for (let i = 0; i < bytes.length || i === 0; i += CHUNK) {
      if (channel.bufferedAmount > BUFFERED_MAX) await drained();
      if (closed) return;
      const piece = bytes.subarray(i, i + CHUNK);
      const frame = new Uint8Array(piece.length + 1);
      frame[0] = i + CHUNK < bytes.length ? 1 : 0;
      frame.set(piece, 1);
      channel.send(frame);
      moved = Date.now();
    }
  };
  const send = (value) => {
    const bytes = enc.encode(JSON.stringify(value));
    if (bytes.length > MAX_MESSAGE) throw new SyncError('too_large');
    sending = sending.then(() => chunks(bytes)).catch(() => {
      // Now and then (about 1 in 500 connections) Chromium leaves the answering side's open channel `connecting` for
      // good: it receives, but `send` throws (#160). Close it, so the other device does not wait for its timeout.
      channel.close();
      fail('closed');
    });
  };
  const receive = async (msg) => {
    if (msg.id === undefined) return;
    if (msg.req !== undefined) {
      let reply;
      try {
        reply = await serve(msg.req);
      } catch (e) {
        reply = { code: e.code ?? e.message ?? 'failed' };
      }
      if (closed) return;
      try {
        send({ id: msg.id, reply });
      } catch (e) {
        send({ id: msg.id, reply: { code: e.code ?? 'failed' } }); // `too_large`
      }
    } else if (waiting.has(msg.id)) {
      const w = waiting.get(msg.id);
      waiting.delete(msg.id);
      if (msg.reply?.code) w.reject(Object.assign(new SyncError(msg.reply.code), { body: msg.reply }));
      else w.resolve(msg.reply);
    }
  };
  channel.addEventListener('message', (ev) => {
    const frame = new Uint8Array(ev.data);
    if (frame.length === 0) return;
    moved = Date.now();
    size += frame.length - 1;
    if (size > MAX_MESSAGE || parts.length >= MAX_FRAMES) {
      channel.close();
      fail('too_large');
      return;
    }
    parts.push(frame.subarray(1));
    if (frame[0] === 1) return;
    const all = new Uint8Array(size);
    let at = 0;
    for (const p of parts) { all.set(p, at); at += p.length; }
    parts = [];
    size = 0;
    let msg;
    try {
      msg = JSON.parse(dec.decode(all));
    } catch {
      return;
    }
    receive(msg);
  });
  channel.addEventListener('close', () => fail('closed'));
  return {
    /** Ask the other device. */
    ask(req) {
      if (closed) return Promise.reject(new SyncError('closed'));
      const id = next++;
      send({ id, req });
      moved = Date.now();
      return new Promise((resolve, reject) => {
        let timer;
        // A large store may take minutes on a slow connection: only silence ends the call.
        const look = () => {
          const left = moved + quietMs - Date.now();
          if (left > 0) {
            timer = setTimeout(look, left);
          } else {
            waiting.delete(id);
            reject(new SyncError('timeout'));
          }
        };
        waiting.set(id, {
          resolve: (v) => { clearTimeout(timer); resolve(v); },
          reject: (e) => { clearTimeout(timer); reject(e); },
        });
        look();
      });
    },
    close() {
      closed = true;
      channel.close();
    },
    get closed() {
      return closed;
    },
  };
}

/**
 * The other device as a sync server for `syncStore` ([PER-2]): `GET`/`PUT /stores/<store>` become `get`/`put`.
 */
export function asServer(l) {
  return {
    async call(method, path, body) {
      const [, what, store] = path.split('/');
      if (what !== 'stores' || !store) throw new SyncError('not_found');
      if (method === 'GET') return l.ask({ t: 'get', store });
      if (method === 'PUT') return l.ask({ t: 'put', store, ...body });
      throw new SyncError('not_found');
    },
  };
}

/**
 * Direct connections for this device ([PER-1]–[PER-4]). `api` is a signed-in server client, `trusted()` returns the
 * peers' auth keys `{ "<device id>": "ed25519:…" }` ([PER-3]), `serve(peer, request)` answers a peer's requests and
 * `onLink(peer, link)` receives each connection this device answered. `onRefused()` is called once, and collecting ends,
 * when the server refuses this device's sign-in (an error with `refused`): it was removed or the identity forgotten
 * ([CLI-13]).
 */
export function peers({
  core, device, signers = () => [device], account, api, trusted, serve, onLink = () => {}, onRefused = () => {},
}) {
  // `signers()` is this device's current keys first; during a master password change also its keys from the other
  // half with the same id, so that a peer that has not yet seen the change verifies one of the two signals ([PW-13]).
  const own = () => signers()[0];
  const me = b64(own().id);
  const offers = new Map(); // peer → { sid, pc, resolve }
  let ice;
  let timer;
  let stopped = false;
  let wait = POLL_MS;

  const iceServers = async () => {
    ice ??= await api.call('GET', '/ice').then((v) => v.servers ?? []).catch(() => []);
    return ice;
  };

  const signal = async (to, sid, kind, sdp) => {
    if (stopped) throw new SyncError('closed'); // the device keys may be gone after a lock
    const [first, ...rest] = signers();
    const msg = first.signSignal(account, unb64(to), sid, kind, sdp, now());
    await api.call('POST', `/signals/${to}`, { msg: b64(msg) });
    for (const k of rest) {
      if (b64(k.id) !== b64(first.id)) continue; // another id is another registration: the server would not pass it
      const second = k.signSignal(account, unb64(to), sid, kind, sdp, now());
      await api.call('POST', `/signals/${to}`, { msg: b64(second) }).catch(() => {});
    }
  };

  const channelOpen = (ch) => (ch.readyState === 'open'
    ? Promise.resolve()
    : race(new Promise((resolve) => ch.addEventListener('open', resolve, { once: true })), OPEN_MS, 'unreachable'));

  const answer = async (from, sid, sdp) => {
    const mine = offers.get(from);
    // [PER-4]: two offers at once; the lower device id keeps its own. An offer already answered is kept too.
    if (mine && (mine.answered || lower(me, from))) return;
    if (mine) {
      offers.delete(from);
      mine.pc.close();
      mine.reject?.(new SyncError('glare'));
    }
    const pc = new RTCPeerConnection({ iceServers: await iceServers() });
    const opened = new Promise((resolve) => pc.addEventListener('datachannel', (ev) => resolve(ev.channel), { once: true }));
    await pc.setRemoteDescription({ type: 'offer', sdp });
    await pc.setLocalDescription(await pc.createAnswer());
    await gathered(pc);
    await signal(from, sid, 'answer', pc.localDescription.sdp);
    try {
      const ch = await race(opened, OPEN_MS, 'unreachable');
      if (ch.label !== 'rootpass/1') throw new SyncError('bad_field');
      await channelOpen(ch);
      const l = link(ch, (req) => serve(from, req));
      ch.addEventListener('close', () => pc.close());
      onLink(from, l);
    } catch {
      pc.close();
    }
  };

  const handle = async ({ from, msg }) => {
    let s;
    try {
      s = JSON.parse(core.verifySignal(unb64(msg), account, own().id, now(), JSON.stringify(trusted())));
    } catch {
      return; // [PER-1]: not for us, too old, or from a device we do not trust
    }
    if (s.from !== from) return;
    if (s.kind === 'offer') {
      await answer(s.from, unb64(s.sid), s.sdp).catch(() => {});
    } else {
      const o = offers.get(s.from);
      if (o && b64(o.sid) === s.sid && !o.answered) {
        o.answered = true;
        o.resolve(s.sdp);
      }
    }
  };

  const poll = async () => {
    if (stopped) return;
    try {
      const { signals } = await api.call('GET', '/signals');
      wait = POLL_MS;
      for (const x of signals) await handle(x);
    } catch (e) {
      if (stopped) return;
      if (e.refused) {
        onRefused();
        return;
      }
      wait = Math.min(wait * 2, POLL_MAX_MS); // tried again, less often
    }
    if (!stopped) timer = setTimeout(poll, wait);
  };

  return {
    /** Collect signals until stopped ([PER-4]). */
    start() {
      stopped = false;
      wait = POLL_MS;
      clearTimeout(timer);
      poll();
    },
    stop() {
      stopped = true;
      clearTimeout(timer);
      for (const o of offers.values()) o.pc.close();
      offers.clear();
    },
    /** Connect to `peer`; the link serves the peer's requests too. → SyncError `unreachable` when it does not answer. */
    async connect(peer) {
      if (offers.has(peer)) throw new SyncError('busy');
      const sid = new Uint8Array(16);
      random(sid);
      const pc = new RTCPeerConnection({ iceServers: await iceServers() });
      const ch = pc.createDataChannel('rootpass/1', { ordered: true });
      const entry = { sid, pc };
      const answered = new Promise((resolve, reject) => { entry.resolve = resolve; entry.reject = reject; });
      offers.set(peer, entry);
      try {
        await pc.setLocalDescription(await pc.createOffer());
        await gathered(pc);
        await signal(peer, sid, 'offer', pc.localDescription.sdp);
        const sdp = await race(answered, ANSWER_MS, 'unreachable');
        await pc.setRemoteDescription({ type: 'answer', sdp });
        await channelOpen(ch);
      } catch (e) {
        pc.close();
        // A WebRTC failure (DOMException) says nothing about the store: report the peer as unreachable.
        throw e instanceof SyncError ? e : new SyncError('unreachable');
      } finally {
        if (offers.get(peer) === entry) offers.delete(peer);
      }
      const l = link(ch, (req) => serve(peer, req));
      ch.addEventListener('close', () => pc.close());
      return l;
    },
  };
}
