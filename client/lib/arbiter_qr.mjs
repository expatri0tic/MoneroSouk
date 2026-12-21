// Zero-dependency byte-mode QR matrix + SVG renderer (ECC level L, versions 1-15).
const ECC_PER_BLOCK = [-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22];
const NUM_BLOCKS = [-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6];
const ALIGN = [[], [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50], [6, 30, 54], [6, 32, 58], [6, 34, 62], [6, 26, 46, 66], [6, 26, 48, 70]];

function rawDataModules(ver) {
  let r = (16 * ver + 128) * ver + 64;
  if (ver >= 2) {
    const n = Math.floor(ver / 7) + 2;
    r -= (25 * n - 10) * n - 55;
    if (ver >= 7) r -= 36;
  }
  return r;
}
function dataCodewords(ver) {
  return Math.floor(rawDataModules(ver) / 8) - ECC_PER_BLOCK[ver] * NUM_BLOCKS[ver];
}
function gfMul(x, y) {
  let z = 0;
  for (let i = 7; i >= 0; i--) {
    z = (z << 1) ^ ((z >>> 7) * 0x11d);
    z ^= ((y >>> i) & 1) * x;
  }
  return z;
}
function rsDivisor(degree) {
  const result = Array(degree).fill(0);
  result[degree - 1] = 1;
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < degree; j++) {
      result[j] = gfMul(result[j], root);
      if (j + 1 < degree) result[j] ^= result[j + 1];
    }
    root = gfMul(root, 0x02);
  }
  return result;
}
function rsRemainder(data, divisor) {
  const result = Array(divisor.length).fill(0);
  for (const b of data) {
    const factor = b ^ result.shift();
    result.push(0);
    for (let i = 0; i < divisor.length; i++) result[i] ^= gfMul(divisor[i], factor);
  }
  return result;
}
function addEcc(data, ver) {
  const numBlocks = NUM_BLOCKS[ver];
  const eccLen = ECC_PER_BLOCK[ver];
  const raw = Math.floor(rawDataModules(ver) / 8);
  const numShort = numBlocks - (raw % numBlocks);
  const shortLen = Math.floor(raw / numBlocks);
  const blocks = [];
  let k = 0;
  for (let i = 0; i < numBlocks; i++) {
    const datLen = shortLen - eccLen + (i < numShort ? 0 : 1);
    const dat = data.slice(k, k + datLen);
    k += dat.length;
    const ecc = rsRemainder(dat, rsDivisor(eccLen));
    if (i < numShort) dat.push(0);
    blocks.push(dat.concat(ecc));
  }
  const out = [];
  for (let i = 0; i < blocks[0].length; i++) {
    for (let j = 0; j < blocks.length; j++) {
      if (i !== shortLen - eccLen || j >= numShort) out.push(blocks[j][i]);
    }
  }
  return out;
}

function utf8Bytes(text) {
  if (typeof TextEncoder !== "undefined") return [...new TextEncoder().encode(String(text))];
  const s = unescape(encodeURIComponent(String(text)));
  return [...s].map((c) => c.charCodeAt(0));
}

function encodeData(text) {
  const bytes = utf8Bytes(text);
  let ver = 1;
  for (; ver <= 15; ver++) {
    const capBits = dataCodewords(ver) * 8;
    const lenBits = ver < 10 ? 8 : 16;
    if (4 + lenBits + bytes.length * 8 <= capBits) break;
  }
  if (ver > 15) throw new Error("QR_DATA_TOO_LONG");
  const bits = [];
  const pushBits = (val, n) => { for (let i = n - 1; i >= 0; i--) bits.push((val >>> i) & 1); };
  pushBits(4, 4);
  pushBits(bytes.length, ver < 10 ? 8 : 16);
  for (const b of bytes) pushBits(b, 8);
  const capBits = dataCodewords(ver) * 8;
  for (let i = 0; i < 4 && bits.length < capBits; i++) bits.push(0);
  while (bits.length % 8) bits.push(0);
  const data = [];
  for (let i = 0; i < bits.length; i += 8) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
    data.push(b);
  }
  for (let pad = 0xec; data.length < Math.floor(capBits / 8); pad ^= 0xfd) data.push(pad);
  return { ver, codewords: addEcc(data, ver) };
}

function makeMatrix(text) {
  const { ver, codewords } = encodeData(text);
  const size = ver * 4 + 17;
  const modules = Array.from({ length: size }, () => Array(size).fill(false));
  const fn = Array.from({ length: size }, () => Array(size).fill(false));
  const setFn = (x, y, v) => {
    if (x < 0 || y < 0 || x >= size || y >= size) return;
    modules[y][x] = Boolean(v);
    fn[y][x] = true;
  };
  const setDark = (x, y, v) => { if (x >= 0 && y >= 0 && x < size && y < size && !fn[y][x]) modules[y][x] = Boolean(v); };
  for (let i = 0; i < size; i++) { setFn(6, i, i % 2 === 0); setFn(i, 6, i % 2 === 0); }
  for (const [cx, cy] of [[3, 3], [size - 4, 3], [3, size - 4]]) {
    for (let dy = -4; dy <= 4; dy++) for (let dx = -4; dx <= 4; dx++) {
      setFn(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 2 && Math.max(Math.abs(dx), Math.abs(dy)) !== 4);
    }
  }
  const pos = ALIGN[ver];
  for (let i = 0; i < pos.length; i++) for (let j = 0; j < pos.length; j++) {
    if ((i === 0 && j === 0) || (i === 0 && j === pos.length - 1) || (i === pos.length - 1 && j === 0)) continue;
    for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) {
      setFn(pos[j] + dx, pos[i] + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
    }
  }
  // Reserve format/version modules.
  for (let i = 0; i <= 8; i++) { setFn(8, i, false); setFn(i, 8, false); }
  for (let i = 0; i < 8; i++) { setFn(size - 1 - i, 8, false); setFn(8, size - 1 - i, false); }
  setFn(8, size - 8, true);
  if (ver >= 7) {
    for (let i = 0; i < 18; i++) { setFn(size - 11 + i % 3, Math.floor(i / 3), false); setFn(Math.floor(i / 3), size - 11 + i % 3, false); }
  }
  let bit = 0;
  const totalBits = codewords.length * 8;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) {
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const upward = ((right + 1) & 2) === 0;
        const y = upward ? size - 1 - vert : vert;
        if (!fn[y][x]) {
          let dark = false;
          if (bit < totalBits) dark = ((codewords[bit >>> 3] >>> (7 - (bit & 7))) & 1) !== 0;
          bit++;
          modules[y][x] = dark;
        }
      }
    }
  }
  const mask = 0;
  for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) if (!fn[y][x] && ((x + y) % 2 === 0)) modules[y][x] = !modules[y][x];
  // Format bits: ECC L = 1, mask 0.
  const data = (1 << 3) | mask;
  let rem = data;
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  const bits = ((data << 10) | (rem & 0x3ff)) ^ 0x5412;
  const fb = (i) => ((bits >>> i) & 1) !== 0;
  for (let i = 0; i <= 5; i++) setFn(8, i, fb(i));
  setFn(8, 7, fb(6)); setFn(8, 8, fb(7)); setFn(7, 8, fb(8));
  for (let i = 9; i < 15; i++) setFn(14 - i, 8, fb(i));
  for (let i = 0; i < 8; i++) setFn(size - 1 - i, 8, fb(i));
  for (let i = 8; i < 15; i++) setFn(8, size - 15 + i, fb(i));
  setFn(8, size - 8, true);
  if (ver >= 7) {
    let r = ver;
    for (let i = 0; i < 12; i++) r = (r << 1) ^ ((r >>> 11) * 0x1f25);
    const vb = (ver << 12) | r;
    for (let i = 0; i < 18; i++) {
      const v = ((vb >>> i) & 1) !== 0;
      setFn(size - 11 + i % 3, Math.floor(i / 3), v);
      setFn(Math.floor(i / 3), size - 11 + i % 3, v);
    }
  }
  return modules;
}

export function qrMatrix(text) {
  return makeMatrix(text);
}

export function qrPath(matrix, quiet = 4) {
  const size = matrix.length;
  const parts = [];
  for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
    if (matrix[y][x]) parts.push(`M${x + quiet},${y + quiet}h1v1h-1z`);
  }
  return parts.join("");
}

export function qrSvgElement(text, doc = document, quiet = 4) {
  const matrix = makeMatrix(text);
  const size = matrix.length + quiet * 2;
  const ns = "http://www.w3.org/2000/svg";
  const svg = doc.createElementNS(ns, "svg");
  svg.setAttribute("xmlns", ns);
  svg.setAttribute("viewBox", `0 0 ${size} ${size}`);
  svg.setAttribute("width", "240");
  svg.setAttribute("height", "240");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "nostrconnect QR code");
  svg.setAttribute("shape-rendering", "crispEdges");
  const bg = doc.createElementNS(ns, "rect");
  bg.setAttribute("width", String(size));
  bg.setAttribute("height", String(size));
  bg.setAttribute("fill", "#ffffff");
  const path = doc.createElementNS(ns, "path");
  path.setAttribute("d", qrPath(matrix, quiet));
  path.setAttribute("fill", "#000000");
  svg.append(bg, path);
  return svg;
}
