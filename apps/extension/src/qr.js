// A QR code for the enrollment code ([ENR-2]): ISO/IEC 18004, alphanumeric mode, error correction level M, versions 1–3
// (up to 61 characters), the mask with the lowest penalty. Just enough to show a short code; no dependency. It encodes
// public text only (the code is shown on screen anyway), so it is not security-critical.

const ALNUM = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:';
// Version → [total codewords, error correction codewords] at level M, one block each.
const VERSIONS = { 1: [26, 10], 2: [44, 16], 3: [70, 26] };
const CAPACITY = { 1: 20, 2: 38, 3: 61 }; // alphanumeric characters at level M

// GF(256) with the QR polynomial 0x11d.
const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
for (let i = 0, x = 1; i < 255; i++) {
  EXP[i] = x;
  LOG[x] = i;
  x <<= 1;
  if (x & 0x100) x ^= 0x11d;
}
for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
const mul = (a, b) => (a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]]);

/** Reed–Solomon error correction codewords for `data` (ISO/IEC 18004 §7.5.2). */
export function rsRemainder(data, degree) {
  // Generator (x - α^0)(x - α^1)…(x - α^(degree-1)), highest coefficient dropped.
  let gen = [1];
  for (let i = 0; i < degree; i++) {
    const next = new Array(gen.length + 1).fill(0);
    for (let j = 0; j < gen.length; j++) {
      next[j] ^= gen[j];
      next[j + 1] ^= mul(gen[j], EXP[i]);
    }
    gen = next;
  }
  const rem = new Array(degree).fill(0);
  for (const b of data) {
    const factor = b ^ rem[0];
    rem.shift();
    rem.push(0);
    for (let j = 0; j < degree; j++) rem[j] ^= mul(gen[j + 1], factor);
  }
  return rem;
}

function dataCodewords(text, version) {
  const [total, ec] = VERSIONS[version];
  const bits = [];
  const put = (v, n) => { for (let i = n - 1; i >= 0; i--) bits.push((v >>> i) & 1); };
  put(0b0010, 4);
  put(text.length, 9);
  for (let i = 0; i + 1 < text.length; i += 2) put(ALNUM.indexOf(text[i]) * 45 + ALNUM.indexOf(text[i + 1]), 11);
  if (text.length % 2) put(ALNUM.indexOf(text[text.length - 1]), 6);
  const capacity = (total - ec) * 8;
  put(0, Math.min(4, capacity - bits.length));
  while (bits.length % 8) bits.push(0);
  const out = [];
  for (let i = 0; i < bits.length; i += 8) out.push(bits.slice(i, i + 8).reduce((a, b) => (a << 1) | b, 0));
  for (let pad = 0xec; out.length < total - ec; pad ^= 0xec ^ 0x11) out.push(pad);
  return out;
}

const MASKS = [
  (r, c) => (r + c) % 2 === 0,
  (r) => r % 2 === 0,
  (r, c) => c % 3 === 0,
  (r, c) => (r + c) % 3 === 0,
  (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
  (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
  (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
  (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
];

function build(version, codewords, mask) {
  const n = 17 + 4 * version;
  const m = Array.from({ length: n }, () => new Array(n).fill(false));
  const fixed = Array.from({ length: n }, () => new Array(n).fill(false));
  const set = (r, c, v) => { m[r][c] = v; fixed[r][c] = true; };
  // Finder patterns with separators.
  for (const [r0, c0] of [[0, 0], [0, n - 7], [n - 7, 0]]) {
    for (let r = -1; r <= 7; r++) {
      for (let c = -1; c <= 7; c++) {
        const rr = r0 + r;
        const cc = c0 + c;
        if (rr < 0 || cc < 0 || rr >= n || cc >= n) continue;
        const d = Math.max(Math.abs(r - 3), Math.abs(c - 3));
        set(rr, cc, d !== 2 && d !== 4);
      }
    }
  }
  // Timing patterns.
  for (let i = 8; i < n - 8; i++) {
    set(6, i, i % 2 === 0);
    set(i, 6, i % 2 === 0);
  }
  // Alignment pattern (versions 2 and 3 have one, at n - 7).
  if (version >= 2) {
    for (let r = -2; r <= 2; r++) {
      for (let c = -2; c <= 2; c++) set(n - 7 + r, n - 7 + c, Math.max(Math.abs(r), Math.abs(c)) !== 1);
    }
  }
  // Format information: level M (00) and the mask, BCH(15,5), XOR 0x5412.
  let rem = mask;
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  const format = ((mask << 10) | rem) ^ 0x5412;
  const bit = (i) => ((format >>> i) & 1) === 1;
  // (row, column): the first copy around the top-left finder, the second split below the top-right and right of the
  // bottom-left finder.
  for (let i = 0; i <= 5; i++) set(i, 8, bit(i));
  set(7, 8, bit(6));
  set(8, 8, bit(7));
  set(8, 7, bit(8));
  for (let i = 9; i < 15; i++) set(8, 14 - i, bit(i));
  for (let i = 0; i < 8; i++) set(8, n - 1 - i, bit(i));
  for (let i = 8; i < 15; i++) set(n - 15 + i, 8, bit(i));
  set(n - 8, 8, true); // the dark module
  // Data, in two-column strips from the bottom right, skipping the vertical timing column.
  const bits = codewords.flatMap((b) => [7, 6, 5, 4, 3, 2, 1, 0].map((i) => (b >>> i) & 1));
  let k = 0;
  for (let right = n - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < n; vert++) {
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        const upward = ((right + 1) & 2) === 0;
        const r = upward ? n - 1 - vert : vert;
        if (fixed[r][c]) continue;
        const v = k < bits.length ? bits[k] === 1 : false;
        k++;
        m[r][c] = v !== MASKS[mask](r, c);
      }
    }
  }
  return m;
}

// The penalty score of ISO/IEC 18004 §7.8.3.
function penalty(m) {
  const n = m.length;
  let score = 0;
  const lines = [];
  for (let i = 0; i < n; i++) {
    lines.push(m[i]);
    lines.push(m.map((row) => row[i]));
  }
  for (const line of lines) {
    let run = 1;
    for (let i = 1; i <= n; i++) {
      if (i < n && line[i] === line[i - 1]) run++;
      else {
        if (run >= 5) score += run - 2;
        run = 1;
      }
    }
    const s = line.map((x) => (x ? '1' : '0')).join('');
    for (const p of ['10111010000', '00001011101']) {
      for (let i = s.indexOf(p); i >= 0; i = s.indexOf(p, i + 1)) score += 40;
    }
  }
  for (let r = 0; r + 1 < n; r++) {
    for (let c = 0; c + 1 < n; c++) {
      const v = m[r][c];
      if (m[r][c + 1] === v && m[r + 1][c] === v && m[r + 1][c + 1] === v) score += 3;
    }
  }
  const dark = m.flat().filter(Boolean).length;
  score += Math.floor(Math.abs(dark * 20 - n * n * 10) / (n * n)) * 10;
  return score;
}

/**
 * The QR code of `text` (alphanumeric characters only, at most 61) as a square matrix of booleans, true for dark.
 * Throws on other input.
 */
export function qrMatrix(text) {
  if (![...text].every((ch) => ALNUM.includes(ch))) throw new Error('qr: not alphanumeric');
  const version = [1, 2, 3].find((v) => text.length <= CAPACITY[v]);
  if (!version) throw new Error('qr: too long');
  const data = dataCodewords(text, version);
  const codewords = [...data, ...rsRemainder(data, VERSIONS[version][1])];
  let best;
  let bestScore = Infinity;
  for (let mask = 0; mask < 8; mask++) {
    const m = build(version, codewords, mask);
    const s = penalty(m);
    if (s < bestScore) [best, bestScore] = [m, s];
  }
  return best;
}

/** An SVG element showing `matrix` with a four-module quiet zone, `size` pixels square. */
export function qrSvg(doc, matrix, size = 200) {
  const ns = 'http://www.w3.org/2000/svg';
  const n = matrix.length + 8;
  const svg = doc.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', `0 0 ${n} ${n}`);
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.setAttribute('shape-rendering', 'crispEdges');
  const bg = doc.createElementNS(ns, 'rect');
  for (const [k, v] of [['width', n], ['height', n], ['fill', '#fff']]) bg.setAttribute(k, String(v));
  svg.append(bg);
  let d = '';
  matrix.forEach((row, r) => row.forEach((dark, c) => { if (dark) d += `M${c + 4} ${r + 4}h1v1h-1z`; }));
  const path = doc.createElementNS(ns, 'path');
  path.setAttribute('d', d);
  path.setAttribute('fill', '#000');
  svg.append(path);
  return svg;
}
