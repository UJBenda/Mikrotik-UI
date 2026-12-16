// WireGuard in the browser: X25519 keys and the configuration QR code. Neither the private key nor the PSK ever leaves this page –
// the controller gets only the public key (and the PSK for the gateway). No dependencies (CSP: only own scripts).
// X25519 after TweetNaCl (public domain), QR after qr.py (byte mode, level M, versions 1–17).
"use strict";
(function (root) {
  // --- X25519 ---------------------------------------------------------------------------------------------
  const gf = (init) => { const r = new Float64Array(16); if (init) for (let i = 0; i < init.length; i++) r[i] = init[i]; return r; };
  const _121665 = gf([0xdb41, 1]);
  function car25519(o) {
    let c = 1;
    for (let i = 0; i < 16; i++) {
      const v = o[i] + c + 65535;
      c = Math.floor(v / 65536);
      o[i] = v - c * 65536;
    }
    o[0] += c - 1 + 37 * (c - 1);
  }
  function sel25519(p, q, b) {
    const c = ~(b - 1);
    for (let i = 0; i < 16; i++) { const t = c & (p[i] ^ q[i]); p[i] ^= t; q[i] ^= t; }
  }
  function pack25519(o, n) {
    const m = gf(), t = gf();
    for (let i = 0; i < 16; i++) t[i] = n[i];
    car25519(t); car25519(t); car25519(t);
    for (let j = 0; j < 2; j++) {
      m[0] = t[0] - 0xffed;
      for (let i = 1; i < 15; i++) { m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1); m[i - 1] &= 0xffff; }
      m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
      const b = (m[15] >> 16) & 1;
      m[14] &= 0xffff;
      sel25519(t, m, 1 - b);
    }
    for (let i = 0; i < 16; i++) { o[2 * i] = t[i] & 0xff; o[2 * i + 1] = t[i] >> 8; }
  }
  function unpack25519(o, n) {
    for (let i = 0; i < 16; i++) o[i] = n[2 * i] + (n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
  }
  const A = (o, a, b) => { for (let i = 0; i < 16; i++) o[i] = a[i] + b[i]; };
  const Z = (o, a, b) => { for (let i = 0; i < 16; i++) o[i] = a[i] - b[i]; };
  function M(o, a, b) {
    const t = new Float64Array(31);
    for (let i = 0; i < 16; i++) for (let j = 0; j < 16; j++) t[i + j] += a[i] * b[j];
    for (let i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
    for (let i = 0; i < 16; i++) o[i] = t[i];
    car25519(o); car25519(o);
  }
  const S = (o, a) => M(o, a, a);
  function inv25519(o, i) {
    const c = gf();
    for (let a = 0; a < 16; a++) c[a] = i[a];
    for (let a = 253; a >= 0; a--) { S(c, c); if (a !== 2 && a !== 4) M(c, c, i); }
    for (let a = 0; a < 16; a++) o[a] = c[a];
  }
  function scalarMult(n, p) {
    const z = new Uint8Array(32), x = new Float64Array(80);
    const a = gf(), b = gf(), c = gf(), d = gf(), e = gf(), f = gf();
    for (let i = 0; i < 31; i++) z[i] = n[i];
    z[31] = (n[31] & 127) | 64;
    z[0] &= 248;
    unpack25519(x, p);
    for (let i = 0; i < 16; i++) { b[i] = x[i]; d[i] = a[i] = c[i] = 0; }
    a[0] = d[0] = 1;
    for (let i = 254; i >= 0; --i) {
      const r = (z[i >>> 3] >>> (i & 7)) & 1;
      sel25519(a, b, r); sel25519(c, d, r);
      A(e, a, c); Z(a, a, c); A(c, b, d); Z(b, b, d); S(d, e); S(f, a); M(a, c, a); M(c, b, e);
      A(e, a, c); Z(a, a, c); S(b, a); Z(c, d, f); M(a, c, _121665); A(a, a, d); M(c, c, a); M(a, d, f);
      M(d, b, x); S(b, e);
      sel25519(a, b, r); sel25519(c, d, r);
    }
    for (let i = 0; i < 16; i++) { x[i + 16] = a[i]; x[i + 32] = c[i]; x[i + 48] = b[i]; x[i + 64] = d[i]; }
    const x32 = x.subarray(32), x16 = x.subarray(16);
    inv25519(x32, x32);
    M(x16, x16, x32);
    const q = new Uint8Array(32);
    pack25519(q, x16);
    return q;
  }
  const BASE = (() => { const b = new Uint8Array(32); b[0] = 9; return b; })();
  function b64(u8) { let s = ""; for (const x of u8) s += String.fromCharCode(x); return btoa(s); }
  function unb64(s) { const t = atob(s); const u = new Uint8Array(t.length); for (let i = 0; i < t.length; i++) u[i] = t.charCodeAt(i); return u; }
  function randomKey() { const k = new Uint8Array(32); crypto.getRandomValues(k); return k; }
  // WireGuard key pair (Curve25519) + preshared key
  function keypair() {
    const priv = randomKey();
    priv[0] &= 248; priv[31] = (priv[31] & 127) | 64;
    return { privateKey: b64(priv), publicKey: b64(scalarMult(priv, BASE)), psk: b64(randomKey()) };
  }
  function publicFromPrivate(privB64) { return b64(scalarMult(unb64(privB64), BASE)); }

  // --- QR (byte mode, level M) -----------------------------------------------------------------------------
  const BLOCKS = {
    1: [10, [[1, 16]]], 2: [16, [[1, 28]]], 3: [26, [[1, 44]]], 4: [18, [[2, 32]]], 5: [24, [[2, 43]]],
    6: [16, [[4, 27]]], 7: [18, [[4, 31]]], 8: [22, [[2, 38], [2, 39]]], 9: [22, [[3, 36], [2, 37]]],
    10: [26, [[4, 43], [1, 44]]], 11: [30, [[1, 50], [4, 51]]], 12: [22, [[6, 36], [2, 37]]],
    13: [22, [[8, 37], [1, 38]]], 14: [24, [[4, 40], [5, 41]]], 15: [24, [[5, 41], [5, 42]]],
    16: [28, [[7, 45], [3, 46]]], 17: [28, [[10, 46], [1, 47]]],
  };
  const ALIGN = {
    1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46],
    10: [6, 28, 50], 11: [6, 30, 54], 12: [6, 32, 58], 13: [6, 34, 62], 14: [6, 26, 46, 66], 15: [6, 26, 48, 70],
    16: [6, 26, 50, 74], 17: [6, 30, 54, 78],
  };
  const EXP = new Array(512), LOG = new Array(256);
  (() => { let x = 1; for (let i = 0; i < 255; i++) { EXP[i] = x; LOG[x] = i; x <<= 1; if (x & 0x100) x ^= 0x11d; } for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255]; })();
  function rs(data, n) {
    let gen = [1];
    for (let i = 0; i < n; i++) {
      const nxt = new Array(gen.length + 1).fill(0);
      gen.forEach((g, j) => { nxt[j] ^= g; nxt[j + 1] ^= g ? EXP[LOG[g] + i] : 0; });
      gen = nxt;
    }
    let rem = new Array(n).fill(0);
    for (const d of data) {
      const f = d ^ rem[0];
      rem = rem.slice(1).concat([0]);
      if (f) for (let j = 0; j < n; j++) if (gen[j + 1]) rem[j] ^= EXP[LOG[gen[j + 1]] + LOG[f]];
    }
    return rem;
  }
  function capacity(v) {
    const total = BLOCKS[v][1].reduce((s, [n, k]) => s + n * k, 0);
    return Math.floor((total * 8 - 4 - (v < 10 ? 8 : 16)) / 8);
  }
  function codewords(data, v) {
    const [ec, groups] = BLOCKS[v];
    const total = groups.reduce((s, [n, k]) => s + n * k, 0);
    const bits = [];
    const put = (val, n) => { for (let i = n - 1; i >= 0; i--) bits.push((val >> i) & 1); };
    put(4, 4); put(data.length, v < 10 ? 8 : 16);
    for (const b of data) put(b, 8);
    put(0, Math.min(4, total * 8 - bits.length));
    while (bits.length % 8) bits.push(0);
    const words = [];
    for (let i = 0; i < bits.length; i += 8) words.push(parseInt(bits.slice(i, i + 8).join(""), 2));
    for (let i = 0; words.length < total; i++) words.push(i % 2 ? 0x11 : 0xec);
    const blocks = []; let pos = 0;
    for (const [n, k] of groups) for (let i = 0; i < n; i++) { blocks.push(words.slice(pos, pos + k)); pos += k; }
    const eccs = blocks.map((b) => rs(b, ec));
    const out = [];
    const maxLen = Math.max(...blocks.map((b) => b.length));
    for (let i = 0; i < maxLen; i++) for (const b of blocks) if (i < b.length) out.push(b[i]);
    for (let i = 0; i < ec; i++) for (const e of eccs) out.push(e[i]);
    return out;
  }
  function bch(value, bits, poly) {
    const len = (x) => (x === 0 ? 0 : 32 - Math.clz32(x));
    let v = value << bits;
    const plen = len(poly);
    while (len(v) >= plen) v ^= poly << (len(v) - plen);
    return (value << bits) | v;
  }
  const MASKS = [(r, c) => (r + c) % 2 === 0, (r) => r % 2 === 0, (r, c) => c % 3 === 0, (r, c) => (r + c) % 3 === 0,
    (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0, (r, c) => (r * c) % 2 + (r * c) % 3 === 0,
    (r, c) => ((r * c) % 2 + (r * c) % 3) % 2 === 0, (r, c) => ((r + c) % 2 + (r * c) % 3) % 2 === 0];
  function penalty(m) {
    const n = m.length;
    let score = 0;
    const lines = m.map((r) => r).concat(m.map((_r, c) => m.map((row) => row[c])));
    const p1 = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0], p2 = p1.slice().reverse();
    for (const line of lines) {
      let run = 1;
      for (let i = 1; i < n; i++) {
        if (line[i] === line[i - 1]) run++;
        else { if (run >= 5) score += run - 2; run = 1; }
      }
      if (run >= 5) score += run - 2;
      for (let i = 0; i < n - 10; i++) {
        let a = true, b = true;
        for (let k = 0; k < 11; k++) { if (+line[i + k] !== p1[k]) a = false; if (+line[i + k] !== p2[k]) b = false; }
        if (a || b) score += 40;
      }
    }
    for (let r = 0; r < n - 1; r++) for (let c = 0; c < n - 1; c++) {
      const v = m[r][c];
      if (m[r][c + 1] === v && m[r + 1][c] === v && m[r + 1][c + 1] === v) score += 3;
    }
    let dark = 0;
    for (const row of m) for (const x of row) if (x) dark++;
    score += Math.abs(Math.floor(dark * 20 / (n * n)) - 10) * 10;
    return score;
  }
  function qrMatrix(text) {
    const data = new TextEncoder().encode(text);
    let version = null;
    for (let v = 1; v <= 17; v++) if (data.length <= capacity(v)) { version = v; break; }
    if (version === null) throw new Error("data jsou na QR kód příliš dlouhá");
    const n = 17 + 4 * version;
    const m = Array.from({ length: n }, () => new Array(n).fill(null));
    const fixed = Array.from({ length: n }, () => new Array(n).fill(false));
    const put = (r, c, v) => { if (r >= 0 && r < n && c >= 0 && c < n) { m[r][c] = v; fixed[r][c] = true; } };
    for (const [r0, c0] of [[0, 0], [0, n - 7], [n - 7, 0]]) {
      for (let r = -1; r < 8; r++) for (let c = -1; c < 8; c++) {
        const inside = r >= 0 && r <= 6 && c >= 0 && c <= 6;
        put(r0 + r, c0 + c, inside && (r === 0 || r === 6 || c === 0 || c === 6 || (r >= 2 && r <= 4 && c >= 2 && c <= 4)));
      }
    }
    const al = ALIGN[version];
    for (const r0 of al) for (const c0 of al) {
      if (fixed[r0][c0]) continue;
      for (let r = -2; r <= 2; r++) for (let c = -2; c <= 2; c++) put(r0 + r, c0 + c, Math.max(Math.abs(r), Math.abs(c)) !== 1);
    }
    for (let i = 8; i < n - 8; i++) {
      if (!fixed[6][i]) put(6, i, i % 2 === 0);
      if (!fixed[i][6]) put(i, 6, i % 2 === 0);
    }
    put(n - 8, 8, true);
    for (let i = 0; i < 9; i++) for (const [r, c] of [[8, i], [i, 8]]) if (!fixed[r][c]) put(r, c, false);
    for (let i = 0; i < 8; i++) for (const [r, c] of [[8, n - 1 - i], [n - 1 - i, 8]]) if (!fixed[r][c]) put(r, c, false);
    if (version >= 7) {
      const vi = bch(version, 12, 0x1f25);
      for (let i = 0; i < 18; i++) {
        const bit = !!((vi >> i) & 1);
        put(Math.floor(i / 3), n - 11 + (i % 3), bit);
        put(n - 11 + (i % 3), Math.floor(i / 3), bit);
      }
    }
    const words = codewords(data, version);
    const bits = [];
    for (const w of words) for (let i = 7; i >= 0; i--) bits.push((w >> i) & 1);
    let k = 0, c = n - 1, up = true;
    while (c > 0) {
      if (c === 6) c--;
      for (let i = 0; i < n; i++) {
        const r = up ? n - 1 - i : i;
        for (const cc of [c, c - 1]) {
          if (!fixed[r][cc]) { m[r][cc] = k < bits.length ? !!bits[k] : false; k++; }
        }
      }
      up = !up;
      c -= 2;
    }
    let best = null, bestScore = null;
    MASKS.forEach((fn, mi) => {
      const t = m.map((row, r) => row.map((v, cc) => (fixed[r][cc] ? !!v : (!!v) !== fn(r, cc))));
      const fmt = bch(mi, 10, 0x537) ^ 0x5412;
      for (let i = 0; i < 15; i++) {
        const bit = !!((fmt >> i) & 1);
        if (i < 6) t[i][8] = bit; else if (i < 8) t[i + 1][8] = bit; else if (i === 8) t[8][7] = bit; else t[8][14 - i] = bit;
        if (i < 8) t[8][n - 1 - i] = bit; else t[n - 15 + i][8] = bit;
      }
      const s = penalty(t);
      if (bestScore === null || s < bestScore) { best = t; bestScore = s; }
    });
    return best;
  }
  const api = { keypair, publicFromPrivate, scalarMult, b64, unb64, qrMatrix, qrCapacity: capacity };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.wgkit = api;
})(typeof window !== "undefined" ? window : globalThis);
