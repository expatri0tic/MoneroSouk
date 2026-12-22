export const MAX_RECEIPT_IMAGE_BYTES = 49152; // 48 KB hard ceiling
export const TARGET_RECEIPT_IMAGE_BYTES = 48000;

const CLEAN_JFIF_APP0 = Uint8Array.from([
  0xff, 0xe0, 0x00, 0x10,
  0x4a, 0x46, 0x49, 0x46, 0x00,
  0x01, 0x01, 0x00,
  0x00, 0x01, 0x00, 0x01,
  0x00, 0x00
]);

export function stripJpegMetadataBytes(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input || []);
  if (bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) {
    throw new Error("RECEIPT_NOT_JPEG");
  }
  const chunks = [Uint8Array.from([0xff, 0xd8]), CLEAN_JFIF_APP0];
  let i = 2;
  let sawSos = false;
  let sawEoi = false;

  while (i < bytes.length) {
    if (bytes[i] !== 0xff) throw new Error("RECEIPT_MALFORMED_JPEG");
    while (i < bytes.length && bytes[i] === 0xff) i += 1;
    if (i >= bytes.length) throw new Error("RECEIPT_TRUNCATED_JPEG");
    const marker = bytes[i++];

    if (marker === 0xd9) {
      chunks.push(Uint8Array.from([0xff, 0xd9]));
      sawEoi = true;
      break;
    }
    if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      chunks.push(Uint8Array.from([0xff, marker]));
      continue;
    }
    if (i + 2 > bytes.length) throw new Error("RECEIPT_TRUNCATED_SEGMENT");
    const segLen = (bytes[i] << 8) | bytes[i + 1];
    if (segLen < 2 || i + segLen > bytes.length) throw new Error("RECEIPT_BAD_SEGMENT_LENGTH");
    const segEnd = i + segLen;

    // Strip APP0..APP15 (0xE0..0xEF: EXIF, GPS, XMP, ICC, JFXX thumbnails) and COM (0xFE)
    const isMeta = (marker >= 0xe0 && marker <= 0xef) || marker === 0xfe;
    if (!isMeta) {
      const seg = new Uint8Array(2 + segLen);
      seg[0] = 0xff;
      seg[1] = marker;
      seg.set(bytes.subarray(i, segEnd), 2);
      chunks.push(seg);
    }
    i = segEnd;

    if (marker === 0xda) {
      sawSos = true;
      const scanStart = i;
      while (i < bytes.length) {
        if (bytes[i] !== 0xff) {
          i += 1;
          continue;
        }
        if (i + 1 >= bytes.length) throw new Error("RECEIPT_TRUNCATED_SCAN");
        const next = bytes[i + 1];
        if (next === 0x00 || (next >= 0xd0 && next <= 0xd7)) {
          i += 2;
          continue;
        }
        if (next === 0xff) {
          i += 1;
          continue;
        }
        if (next === 0xd9) {
          chunks.push(bytes.subarray(scanStart, i));
          chunks.push(Uint8Array.from([0xff, 0xd9]));
          sawEoi = true;
          i += 2;
          break;
        }
        // Multi-scan progressive JPEG marker (e.g. another SOS/DHT)
        chunks.push(bytes.subarray(scanStart, i));
        break;
      }
      if (sawEoi) break;
    }
  }

  if (!sawSos || !sawEoi) throw new Error("RECEIPT_INCOMPLETE_JPEG");
  const total = chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.length;
  }
  return out;
}

export function hasExifOrGpsMarkers(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input || []);
  if (bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) return true;
  let i = 2;
  while (i < bytes.length) {
    if (bytes[i] !== 0xff) return true;
    while (i < bytes.length && bytes[i] === 0xff) i += 1;
    if (i >= bytes.length) return true;
    const marker = bytes[i++];
    if (marker === 0xd9) return i !== bytes.length;
    if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;
    if (i + 2 > bytes.length) return true;
    const segLen = (bytes[i] << 8) | bytes[i + 1];
    if (segLen < 2 || i + segLen > bytes.length) return true;
    if ((marker >= 0xe1 && marker <= 0xef) || marker === 0xfe) return true;
    i += segLen;
    if (marker === 0xda) {
      // Must terminate cleanly with FF D9 and zero trailing bytes
      return bytes[bytes.length - 2] !== 0xff || bytes[bytes.length - 1] !== 0xd9;
    }
  }
  return true;
}

export function formatWatermarkText(
  tradeId,
  isoDateOrOptions = new Date().toISOString().slice(0, 19) + "Z",
  verificationCodeArg = null
) {
  let isoDate = isoDateOrOptions;
  let verificationCode = verificationCodeArg;
  if (isoDateOrOptions && typeof isoDateOrOptions === "object") {
    isoDate = isoDateOrOptions.isoDate || new Date().toISOString().slice(0, 19) + "Z";
    verificationCode = isoDateOrOptions.verificationCode || null;
  }
  const base = `MoneroSouk | ${tradeId} | ${isoDate}`;
  return verificationCode ? `${base} | CODE ${verificationCode}` : base;
}

export async function watermarkAndCompressReceiptImage(fileBlob, tradeId, options = {}) {
  const startEdgePx = typeof options === "number" ? options : Number(options.maxEdgePx || 960);
  const maxBytes = Math.min(
    MAX_RECEIPT_IMAGE_BYTES,
    Number((options && typeof options === "object" && options.maxBytes) || TARGET_RECEIPT_IMAGE_BYTES)
  );
  const verificationCode = options && typeof options === "object" ? options.verificationCode || null : null;
  if (typeof document === "undefined") {
    throw new Error("CANVAS_BROWSER_ONLY");
  }
  const bmp = await createImageBitmap(fileBlob);
  const stamp = formatWatermarkText(tradeId, {
    isoDate: new Date().toISOString().slice(0, 19) + "Z",
    verificationCode
  });

  const edges = [startEdgePx, 768, 608, 480].filter((e, idx, arr) => e <= startEdgePx && arr.indexOf(e) === idx);
  if (!edges.length) edges.push(startEdgePx);
  const qualities = [0.72, 0.56, 0.42, 0.30];

  for (const edge of edges) {
    const scale = Math.min(1, edge / Math.max(bmp.width, bmp.height));
    const w = Math.max(1, Math.round(bmp.width * scale));
    const h = Math.max(1, Math.round(bmp.height * scale));
    const canvas = document.createElement("canvas");
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext("2d");
    ctx.drawImage(bmp, 0, 0, w, h);

    ctx.save();
    ctx.translate(w / 2, h / 2);
    ctx.rotate(-Math.PI / 6);
    ctx.font = `bold ${Math.max(12, Math.round(w / 26))}px monospace`;
    ctx.textAlign = "center";
    ctx.fillStyle = "rgba(247, 147, 26, 0.36)";
    for (let y = -h; y <= h; y += Math.max(64, Math.round(h / 5))) {
      ctx.fillText(stamp, 0, y);
    }
    ctx.restore();

    for (const q of qualities) {
      const rawBlob = await new Promise((resolve) => canvas.toBlob(resolve, "image/jpeg", q));
      if (!rawBlob) continue;
      const stripped = stripJpegMetadataBytes(new Uint8Array(await rawBlob.arrayBuffer()));
      if (stripped.length <= maxBytes) {
        const cleanBlob = new Blob([stripped], { type: "image/jpeg" });
        return {
          blob: cleanBlob,
          bytes: stripped,
          byteLength: stripped.length,
          width: w,
          height: h,
          mimeType: "image/jpeg",
          stamp
        };
      }
    }
  }
  throw new Error("RECEIPT_IMAGE_TOO_LARGE");
}
