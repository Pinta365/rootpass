import { test } from 'node:test';
import assert from 'node:assert/strict';
import { qrMatrix, rsRemainder } from '../src/qr.js';

// Decoding was checked against ZXing and OpenCV when this encoder was written; these pin its output.
test('[ENR-2] Reed-Solomon matches the ISO/IEC 18004 example (version 1-M, "01234567")', () => {
  const data = [0x10, 0x20, 0x0c, 0x56, 0x61, 0x80, 0xec, 0x11, 0xec, 0x11, 0xec, 0x11, 0xec, 0x11, 0xec, 0x11];
  assert.deepEqual(rsRemainder(data, 10), [0xa5, 0x24, 0xd4, 0xc1, 0xed, 0x36, 0xc7, 0x87, 0x2c, 0x55]);
});

test('[ENR-2] a 26-character enrollment code is a version 2 symbol with its fixed patterns', () => {
  const m = qrMatrix('7ZK3M9QXW2T4VB8N1PRHD6CJ5G');
  assert.equal(m.length, 25);
  const finder = (r0, c0) => [0, 1, 2, 3, 4, 5, 6].every((i) => m[r0][c0 + i] && m[r0 + 6][c0 + i] && m[r0 + i][c0] && m[r0 + i][c0 + 6]);
  assert.ok(finder(0, 0) && finder(0, 18) && finder(18, 0));
  for (let i = 8; i < 17; i++) assert.equal(m[6][i], i % 2 === 0);
  assert.ok(m[17][8]); // dark module
  assert.ok(m[18][18] && !m[17][17] && m[16][16]); // alignment pattern centre, ring, edge
});

test('[ENR-2] sizes by length, and refuses other characters', () => {
  assert.equal(qrMatrix('A').length, 21);
  assert.equal(qrMatrix('A'.repeat(61)).length, 29);
  assert.throws(() => qrMatrix('A'.repeat(62)), /too long/);
  assert.throws(() => qrMatrix('abc'), /alphanumeric/);
});
