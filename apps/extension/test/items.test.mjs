import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildItem, checkUrl, compare, conflictCopy, isConflict, matches } from '../src/items.js';
import { inFilter } from '../src/items.js';
import { CUSTOM_MAX, URLS_MAX, checkCustom, customFields, datesText, parseAddress, urlLines } from '../src/items.js';

test('[FLD-2] a login is built from form values, empty fields omitted', () => {
  const it = buildItem('login', { title: ' Example ', username: 'astra', password: 'p w', url: 'https://example.com', note: '' }, 10);
  assert.deepEqual(it, {
    v: 1, type: 'login', created: 10, modified: 10,
    fields: {
      title: 'Example', username: 'astra', password: 'p w', urls: [{ url: 'https://example.com/', match: 'origin' }],
      password_changed: 10,
    },
  });
});

test('[FLD-2] a title is required and bounded', () => {
  assert.throws(() => buildItem('note', { title: ' ' }, 1), /title is required/);
  assert.throws(() => buildItem('note', { title: 'x'.repeat(257) }, 1), /longer/);
  assert.throws(() => buildItem('nope', { title: 'x' }, 1), /Unknown/);
});

test('[FLD-2] card fields are checked', () => {
  const ok = buildItem('card', { title: 'Visa', number: '4111 1111-1111 1111', expiry: '09/29', cvc: '123' }, 1);
  assert.equal(ok.fields.number, '4111111111111111');
  assert.throws(() => buildItem('card', { title: 'Visa', expiry: '13/29' }, 1), /MM\/YY/);
  assert.throws(() => buildItem('card', { title: 'Visa', cvc: '12a' }, 1), /CVC/);
});

test('[FLD-1] [FLD-5] editing keeps unknown fields, created, the folder and further addresses, and drops an old favorite flag', () => {
  const prev = {
    v: 1, type: 'login', created: 5, modified: 6, favorite: true, folder: 'f1',
    fields: { title: 'A', future: 'x', urls: [{ url: 'https://a.example/', match: 'site' }, { url: 'https://b.example/', match: 'origin' }] },
  };
  const it = buildItem('login', { title: 'A2', url: urlLines(prev.fields) }, 9, prev);
  assert.equal(it.created, 5);
  assert.equal(it.modified, 9);
  assert.equal(it.favorite, undefined);
  assert.equal(it.folder, 'f1');
  assert.equal(it.fields.future, 'x');
  assert.deepEqual(it.fields.urls, prev.fields.urls);
  const changed = buildItem('login', { title: 'A2', url: 'https://c.example/' }, 9, prev);
  assert.deepEqual(changed.fields.urls, [{ url: 'https://c.example/', match: 'origin' }]);
});

test('[ITM-4] several addresses, one per line: www and the bare domain both saved', () => {
  const prev = { v: 1, type: 'login', created: 1, modified: 1, fields: { title: 'A', urls: [{ url: 'https://example.com/', match: 'site' }] } };
  const it = buildItem('login', { title: 'A', url: 'example.com\n\n www.example.com \nhttps://example.com/' }, 2, prev);
  // The line decides: written without *. it is an origin, also where it was a whole-site address before.
  assert.deepEqual(it.fields.urls, [{ url: 'https://example.com/', match: 'origin' }, { url: 'https://www.example.com/', match: 'origin' }]);
  assert.equal(urlLines(it.fields), 'https://example.com/\nhttps://www.example.com/');
  assert.throws(() => buildItem('login', { title: 'A', url: 'example.com\njavascript:alert(1)' }, 2), /https/);
  const many = Array.from({ length: URLS_MAX + 1 }, (_, i) => `a${i}.example`).join('\n');
  assert.throws(() => buildItem('login', { title: 'A', url: many }, 2), /At most/);
  assert.equal(buildItem('login', { title: 'A', url: ' \n ' }, 2).fields.urls, undefined);
});

test('[ITM-4] addresses must be http(s) without credentials', () => {
  assert.equal(checkUrl('https://example.com/a'), 'https://example.com/a');
  assert.throws(() => checkUrl('javascript:alert(1)'), /https/);
  assert.throws(() => checkUrl('https://u:p@example.com'), /user name/);
  assert.equal(checkUrl('npmjs.org'), 'https://npmjs.org/');
  assert.equal(checkUrl(' example.com:8443/login '), 'https://example.com:8443/login');
  assert.throws(() => checkUrl('mailto:a@example.com'), /https/);
  assert.throws(() => checkUrl('https://exa mple.com'), /not a valid/);
  assert.throws(() => checkUrl('  '), /empty/);
});

test('search matches title, username and host; the list sorts by title', () => {
  const a = { fields: { title: 'Bank', username: 'me', urls: [{ url: 'https://bank.example/' }] } };
  const b = { favorite: true, fields: { title: 'Zed' } };
  assert.ok(matches(a, 'bank.ex'));
  assert.ok(matches(a, 'ME'));
  assert.ok(!matches(a, 'zed'));
  assert.ok(matches(a, ''));
  assert.deepEqual([b, a].sort(compare), [a, b]);
});

test('[FLD-6] a conflict copy is marked, and a saved edit clears the mark', () => {
  const lost = { v: 1, type: 'note', created: 1, modified: 7, fields: { title: 'N', note: 'old' } };
  const copy = conflictCopy(lost, 'abc');
  assert.ok(isConflict(copy));
  assert.deepEqual(copy.fields.conflict, { of: 'abc', at: 7 });
  assert.ok(!isConflict(lost));
  const edited = buildItem('note', { title: 'N', note: 'kept' }, 9, copy);
  assert.ok(!isConflict(edited));
});

test('[FLD-3] custom fields are edited; an edit without them keeps them', () => {
  const item = {
    type: 'login',
    fields: {
      title: 'x',
      urls: [{ url: 'https://a.example/', match: 'origin' }, { url: 'https://b.example/', match: 'origin' }, { bad: 1 }],
      totp: 'otpauth://totp/x?secret=A',
      custom: [{ name: 'Folder', value: 'Work' }, { name: 'PIN', value: '1', secret: true }, { name: 2, value: 'x' }],
    },
  };
  assert.deepEqual(customFields(item), [
    { name: 'Folder', value: 'Work', secret: false },
    { name: 'PIN', value: '1', secret: true },
  ]);
  assert.deepEqual(customFields(undefined), []);
  // Edited in the form: names trimmed, empty rows dropped, `secret` only when set.
  const edited = buildItem('login', { title: 'y' }, 5, { ...item, created: 1, modified: 1, v: 1 },
    [{ name: ' Folder ', value: 'Home', secret: false }, { name: '', value: '' }, { name: 'PIN', value: '2', secret: true }]);
  assert.deepEqual(edited.fields.custom, [{ name: 'Folder', value: 'Home' }, { name: 'PIN', value: '2', secret: true }]);
  assert.equal(buildItem('login', { title: 'y' }, 5, item, []).fields.custom, undefined);
  assert.throws(() => checkCustom([{ name: '', value: 'x' }]), /needs a name/);
  assert.throws(() => checkCustom(Array.from({ length: CUSTOM_MAX + 1 }, (_, i) => ({ name: `f${i}`, value: '' }))), /At most/);
  // An edit keeps them.
  assert.equal(urlLines(item.fields), 'https://a.example/\nhttps://b.example/');
  const saved = buildItem('login', { title: 'y', url: urlLines(item.fields), totp: item.fields.totp }, 5, { ...item, created: 1, modified: 1, v: 1 });
  assert.deepEqual(saved.fields.custom, item.fields.custom);
  assert.equal(saved.fields.totp, item.fields.totp);
  assert.equal(saved.fields.urls.length, 2);
});

test('[FLD-7] shows the dates', () => {
  const a = { fields: { title: 'b' }, created: 10, modified: 30 };
  const b = { fields: { title: 'a' }, created: 20, modified: 20 };
  assert.match(datesText(a, 'en'), /^Created .+ · Changed .+$/);
  assert.match(datesText(b, 'en'), /^Created [^·]+$/);
  assert.equal(datesText(undefined), '');
});

test('[FLD-2] SSH and PKI keys: key blocks are checked, kept whole and secret', () => {
  const priv = '-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbg==\n-----END OPENSSH PRIVATE KEY-----\n';
  const ssh = buildItem('ssh_key', { title: 'Server', public_key: 'ssh-ed25519 AAAAC3Nz me@host', private_key: priv }, 5);
  assert.equal(ssh.type, 'ssh_key');
  assert.equal(ssh.fields.private_key, priv);
  assert.throws(() => buildItem('ssh_key', { title: 'x', private_key: 'not a key' }, 5), /Private key/);
  assert.throws(() => buildItem('ssh_key', { title: 'x', public_key: 'AAAA' }, 5), /Public key/);
  const cert = '-----BEGIN CERTIFICATE-----\nMII=\n-----END CERTIFICATE-----';
  const pki = buildItem('pki_key', { title: 'TLS', certificate: cert, private_key: '-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----' }, 5);
  assert.equal(pki.fields.certificate, cert);
  assert.throws(() => buildItem('pki_key', { title: 'x', certificate: 'nope' }, 5), /Certificate/);
});

test('[FLD-8] the folder is set from the editor and filters the list', () => {
  const prev = { v: 1, type: 'note', created: 1, modified: 1, folder: 'AAAAAAAAAAAAAAAAAAAAAA', favorite: true, fields: { title: 'N' } };
  const moved = buildItem('note', { title: 'N' }, 2, prev, undefined, { folder: 'BBBBBBBBBBBBBBBBBBBBBA' });
  assert.equal(moved.folder, 'BBBBBBBBBBBBBBBBBBBBBA');
  assert.equal(moved.favorite, undefined);
  const none = buildItem('note', { title: 'N' }, 2, prev, undefined, { folder: '' });
  assert.equal(none.folder, undefined);
  assert.equal(none.favorite, undefined);
  // Without `place` the folder is kept.
  assert.equal(buildItem('note', { title: 'N' }, 2, prev).folder, prev.folder);
  assert.ok(inFilter(prev, ''));
  assert.ok(inFilter(prev, prev.folder));
  assert.ok(!inFilter(moved, prev.folder));
});

test('[FLD-10] a batch move writes only items whose place changes, and keeps their contents', async () => {
  const { moveTo } = await import('../src/items.js');
  const folders = { a: { name: 'A' }, b: { name: 'B' } };
  const item = {
    v: 1, type: 'login', created: 1, modified: 2, folder: 'a', favorite: true, extra: 7,
    fields: { title: 'X', password: 'p', conflict: { of: 'id', at: 2 } },
  };
  const moved = moveTo(item, 'b', folders, 9);
  assert.deepEqual(moved, { v: 1, type: 'login', created: 1, modified: 9, folder: 'b', extra: 7, fields: item.fields });
  assert.equal(item.folder, 'a', 'the original is not changed');
  assert.equal(moveTo(item, 'a', folders, 9), null);
  assert.deepEqual(moveTo(item, '', folders, 9).folder, undefined);
  assert.equal(moveTo({ ...item, folder: undefined }, '', folders, 9), null);
  // A reference to a removed folder reads as none; moving out drops it.
  assert.equal(moveTo({ ...item, folder: 'gone' }, '', folders, 9).folder, undefined);
  assert.equal(moveTo({ ...item, folder: 'gone' }, 'a', folders, 9).folder, 'a');
});

test('[FLD-10] a batch move refuses a folder that is not in the body', async () => {
  const { moveTo } = await import('../src/items.js');
  assert.throws(() => moveTo({ v: 1, type: 'note', fields: { title: 'n' } }, 'gone', { a: { name: 'A' } }, 1), /no longer exists/);
  assert.throws(() => moveTo({ v: 1, type: 'note', fields: { title: 'n' } }, 'toString', {}, 1), /no longer exists/);
});

import { avatarFor, firstHost, linkFor, subtitle } from '../src/items.js';

test('[FLD-4] the list subtitle names the item but never shows a secret', () => {
  const login = { type: 'login', fields: { title: 'A', username: 'astra', password: 'pw', urls: [{ url: 'https://www.example.com/x' }] } };
  assert.equal(subtitle(login), 'astra');
  assert.equal(subtitle({ ...login, fields: { ...login.fields, username: ' ' } }), 'example.com');
  assert.equal(subtitle({ type: 'card', fields: { title: 'C', holder: 'Astra', number: '4111111111111111', cvc: '123' } }), 'Astra');
  assert.equal(subtitle({ type: 'card', fields: { title: 'C', number: '4111111111111111' } }), '');
  assert.equal(subtitle({ type: 'note', fields: { title: 'N', note: 'secret text' } }), '');
  assert.equal(subtitle({ type: 'ssh_key', fields: { title: 'K', private_key: 'x', passphrase: 'p' } }), '');
  assert.equal(subtitle({ type: 'identity', fields: { title: 'I', email: 'a@b.c' } }), 'a@b.c');
});

test('[ITM-5] only http and https addresses become links', () => {
  assert.equal(linkFor('https://example.com'), 'https://example.com/');
  assert.equal(linkFor('http://example.com:8080/a'), 'http://example.com:8080/a');
  assert.equal(linkFor('javascript:alert(1)'), undefined);
  assert.equal(linkFor('data:text/html,<b>x</b>'), undefined);
  assert.equal(linkFor('chrome://settings'), undefined);
  assert.equal(linkFor('https://user:pw@example.com/'), undefined);
  assert.equal(linkFor('not a url'), undefined);
  assert.equal(linkFor(undefined), undefined);
  assert.equal(firstHost({ fields: { urls: [{ url: 'javascript:x' }, { url: 'https://www.a.example/' }] } }), 'a.example');
});

test('[ITM-5] the avatar is a letter and a stable hue, drawn locally', () => {
  const a = avatarFor({ fields: { title: 'amazon.com' } });
  assert.deepEqual(a, avatarFor({ fields: { title: 'Amazon.com' } }));
  assert.equal(a.letter, 'A');
  assert.ok(a.hue >= 0 && a.hue < 360);
  assert.equal(avatarFor({ fields: { title: '' , urls: [{ url: 'https://github.com' }] } }).letter, 'G');
  assert.equal(avatarFor({ fields: {} }).letter, '?');
  assert.equal(avatarFor({ fields: { title: '😀 x' } }).letter, '😀');
});

test('[ITM-4] a line starting with *. is a whole-site address, https only, and shows the same way', () => {
  const siteOf = (o) => ({ 'https://example.com': 'https://example.com', 'https://a.example.co.uk': 'https://example.co.uk' })[o];
  assert.deepEqual(parseAddress('*.example.com', siteOf), { url: 'https://example.com/', match: 'site' });
  assert.deepEqual(parseAddress('https://*.a.example.co.uk/login', siteOf), { url: 'https://a.example.co.uk/login', match: 'site' });
  assert.deepEqual(parseAddress('example.com', siteOf), { url: 'https://example.com/', match: 'origin' });
  const it = buildItem('login', { title: 'A', url: '*.example.com\nwww.example.com' }, 2, undefined, undefined, undefined, siteOf);
  assert.deepEqual(it.fields.urls, [{ url: 'https://example.com/', match: 'site' }, { url: 'https://www.example.com/', match: 'origin' }]);
  assert.equal(urlLines(it.fields), '*.example.com/\nhttps://www.example.com/');
  // Round trip: the editor's text saves the same addresses again.
  assert.deepEqual(buildItem('login', { title: 'A', url: urlLines(it.fields) }, 3, it, undefined, undefined, siteOf).fields.urls, it.fields.urls);
  // Reject: http, a public suffix or IP address (no site of its own), and other schemes.
  assert.throws(() => parseAddress('*.http://example.com', siteOf), /https/);
  assert.throws(() => parseAddress('*.github.io', siteOf), /not a site of its own/);
  assert.throws(() => parseAddress('*.10.0.0.1', siteOf), /not a site of its own/);
  assert.throws(() => parseAddress('*.javascript:alert(1)', siteOf), /https|valid/);
  // An http address stored as site is shown and kept as a plain address.
  assert.equal(urlLines({ urls: [{ url: 'http://example.com/', match: 'site' }] }), 'http://example.com/');
});
