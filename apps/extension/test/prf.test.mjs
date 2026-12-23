// The device passkey ([DEV-2]) against a stand-in for navigator.credentials: when the PRF output is taken at creation,
// which transports a request names, and that a missing user verification is refused in both ceremonies.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createDeviceCredential, deviceHalf } from '../src/prf.js';

const D = new Uint8Array(32).fill(7);
const INPUT = new Uint8Array(32).fill(1);
const ID = new Uint8Array([1, 2, 3]);
const authData = (uv) => { const a = new Uint8Array(37); a[32] = uv ? 0x05 : 0x01; return a.buffer; };

function credential({ prf = {}, uv = true, attachment = 'platform', transports = [] }) {
  return {
    rawId: ID.buffer,
    authenticatorAttachment: attachment,
    getClientExtensionResults: () => ({ prf }),
    response: { authenticatorData: authData(uv), getAuthenticatorData: () => authData(uv), getTransports: () => transports },
  };
}

function browser(answer) {
  const asked = [];
  const reply = async ({ publicKey }) => { asked.push(publicKey); return answer; };
  Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { credentials: { create: reply, get: reply } } });
  return asked;
}

const output = { results: { first: D.buffer } };

test('[DEV-2] the PRF output is taken at creation when the authenticator gives it', async () => {
  const asked = browser(credential({ prf: output, transports: ['internal'] }));
  const c = await createDeviceCredential('x', INPUT);
  assert.deepEqual(asked[0].extensions.prf.eval.first, INPUT);
  assert.deepEqual(c, { id: ID, transports: ['internal'], d: D });
});

test('[DEV-2] a passkey without PRF output at creation is still usable; an unknown extension is not', async () => {
  browser(credential({ prf: { enabled: false } }));
  assert.equal((await createDeviceCredential('x', INPUT)).d, undefined);
  browser({ ...credential({}), getClientExtensionResults: () => ({}) });
  await assert.rejects(createDeviceCredential('x', INPUT), /prf_unsupported/);
});

test('[DEV-2] output without user verification is refused in both ceremonies', async () => {
  browser(credential({ prf: output, uv: false }));
  await assert.rejects(createDeviceCredential('x', INPUT), /no_user_verification/);
  await assert.rejects(deviceHalf({ id: ID }, INPUT), /no_user_verification/);
});

test('an assertion without PRF output is refused', async () => {
  browser(credential({}));
  await assert.rejects(deviceHalf({ id: ID }, INPUT), /prf_unsupported/);
});

test('a passkey on this computer is asked for there, also when the browser lists no transports', async () => {
  browser(credential({}));
  const { transports } = await createDeviceCredential('x', INPUT);
  assert.deepEqual(transports, ['internal']);
  const asked = browser(credential({ prf: output }));
  await deviceHalf({ id: ID, transports }, INPUT);
  assert.deepEqual(asked[0].allowCredentials[0].transports, ['internal']);
  assert.deepEqual(asked[0].hints, ['client-device']);
});

test('a passkey on a phone or security key is never limited to this computer', async () => {
  for (const [listed, kept] of [[['internal'], undefined], [[], undefined], [['hybrid', 'internal'], ['hybrid', 'internal']], [['usb', 'nfc'], ['usb', 'nfc']]]) {
    browser(credential({ attachment: 'cross-platform', transports: listed }));
    const { transports } = await createDeviceCredential('x', INPUT);
    assert.deepEqual(transports, kept);
    const asked = browser(credential({ attachment: 'cross-platform', prf: output }));
    await deviceHalf({ id: ID, transports }, INPUT);
    assert.equal(asked[0].hints, undefined);
    assert.equal('transports' in asked[0].allowCredentials[0], kept !== undefined);
  }
});

test('an unlock without stored transports reports where the passkey was', async () => {
  browser(credential({ prf: output }));
  assert.deepEqual((await deviceHalf({ id: ID }, INPUT)).transports, ['internal']);
  browser(credential({ prf: output, attachment: 'cross-platform' }));
  assert.equal((await deviceHalf({ id: ID }, INPUT)).transports, undefined);
});
