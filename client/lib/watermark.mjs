// Trade-reference receipt overlay for dispute evidence.
// Stamps "MoneroSouk | <TRADE_ID> | <UTC_DATE>" as a trade marker; it does
// not prove when the receipt was photographed or prevent reuse. For paper
// receipts, use a receiver-chosen physical code.

export function formatWatermarkText(tradeId, isoDate = new Date().toISOString().slice(0, 19) + "Z") {
  return `MoneroSouk | ${tradeId} | ${isoDate}`;
}

export async function watermarkAndCompressReceiptImage(fileBlob, tradeId, maxEdgePx = 960) {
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

  const stamp = formatWatermarkText(tradeId);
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
