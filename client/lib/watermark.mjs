// Trade-reference receipt overlay for dispute evidence.
// Stamps "MoneroSouk | <TRADE_ID> | <UTC_DATE>" as a trade marker; it does
// not prove when the receipt was photographed or prevent reuse. For paper
// receipts, use a receiver-chosen physical code.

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
  const maxEdgePx = typeof options === "number" ? options : Number(options.maxEdgePx || 960);
  const verificationCode = options && typeof options === "object" ? options.verificationCode || null : null;
  if (typeof document === "undefined") {
    throw new Error("CANVAS_BROWSER_ONLY");
  }
  const bmp = await createImageBitmap(fileBlob);
  const scale = Math.min(1, maxEdgePx / Math.max(bmp.width, bmp.height));
  const w = Math.max(1, Math.round(bmp.width * scale));
  const h = Math.max(1, Math.round(bmp.height * scale));

  const canvas = document.createElement("canvas");
  canvas.width = w;
  canvas.height = h;
  const ctx = canvas.getContext("2d");
  ctx.drawImage(bmp, 0, 0, w, h);

  const stamp = formatWatermarkText(tradeId, {
    isoDate: new Date().toISOString().slice(0, 19) + "Z",
    verificationCode
  });
  ctx.save();
  ctx.translate(w / 2, h / 2);
  ctx.rotate(-Math.PI / 6);
  ctx.font = `bold ${Math.max(14, Math.round(w / 26))}px monospace`;
  ctx.textAlign = "center";
  ctx.fillStyle = "rgba(247, 147, 26, 0.36)";
  for (let y = -h; y <= h; y += Math.max(70, Math.round(h / 5))) {
    ctx.fillText(stamp, 0, y);
  }
  ctx.restore();

  const outBlob = await new Promise((resolve) => canvas.toBlob(resolve, "image/jpeg", 0.72));
  return {
    blob: outBlob,
    byteLength: outBlob.size,
    stamp
  };
}
