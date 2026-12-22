#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createSignerAbi } from "../client/lib/signer_abi.mjs";
import {
  buildGlobalOrderBookFilter,
  fetchOffersOnceLowData,
  mergeVerifiedOfferBook
} from "../client/lib/nostr_client.mjs";
import { TOR_RELAYS, verifyNostrEvent } from "../client/lib/nostr_transport.mjs";
import { formatAnonNym } from "../client/lib/identity.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_ONION = "kkfytyloksrf77iewwwyiwhcnbybvo5uezu5r3wdxtxk5wnnd2cpofad.onion";

export function escapeHtml(raw) {
  return String(raw ?? "")
    .replace(/[\u2013\u2014]/g, "-")
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export const PLAIN_DIRECTORY_CSS = `:root {
  --bg: #121418;
  --surface: #1b1f27;
  --border: #2e3440;
  --text: #e5e9f0;
  --muted: #9ba3b0;
  --accent: #f26822;
  --green: #7ee787;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  --sans: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text); font-family: var(--sans); line-height: 1.55; }
.wrap { width: min(980px, 100% - 2rem); margin: 0 auto; padding: 1.2rem 0 2.4rem; }
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 1rem; border-bottom: 1px solid var(--border); padding-bottom: 0.9rem; }
nav { display: flex; flex-wrap: wrap; gap: 1rem; font-size: 0.92rem; }
.notice { background: var(--surface); border: 1px solid var(--accent); border-radius: 10px; padding: 0.9rem 1.1rem; margin: 1rem 0; font-size: 0.92rem; }
.cur-nav { display: flex; flex-wrap: wrap; gap: 0.45rem; margin: 1rem 0; }
.pill { background: var(--surface); border: 1px solid var(--border); border-radius: 999px; padding: 0.22rem 0.7rem; font-size: 0.82rem; color: var(--text); }
.order-table { width: 100%; border-collapse: collapse; margin: 0.8rem 0 1.6rem; font-size: 0.9rem; }
.order-table th, .order-table td { border: 1px solid var(--border); padding: 0.6rem 0.7rem; text-align: left; vertical-align: top; }
.order-table th { background: var(--surface); color: var(--muted); font-weight: 600; }
code { font-family: var(--mono); font-size: 0.84rem; background: var(--surface); padding: 0.12rem 0.35rem; border-radius: 4px; word-break: break-all; }
.badge-t0 { color: var(--green); font-weight: 600; }
.muted { color: var(--muted); font-size: 0.85rem; }
footer { border-top: 1px solid var(--border); margin-top: 2rem; padding-top: 1rem; font-size: 0.85rem; color: var(--muted); }
`;

export function renderPlainDirectoryHtml({
  offers = [],
  generatedAtIso = new Date().toISOString().slice(0, 19) + "Z",
  onionHost = DEFAULT_ONION
} = {}) {
  const safeHost = escapeHtml(onionHost);
  const safeStamp = escapeHtml(generatedAtIso);
  const currencies = [...new Set(offers.map((o) => String(o.currency || "OTHER").toUpperCase()))].sort();

  const jumpLinks = currencies.length
    ? currencies.map((c) => `<a class="pill" href="#cur-${escapeHtml(c)}">${escapeHtml(c)}</a>`).join(" ")
    : `<span class="muted">No live relay orders in current snapshot</span>`;

  const sections = [];
  for (const cur of currencies) {
    const curOffers = offers.filter((o) => String(o.currency || "").toUpperCase() === cur);
    const rows = curOffers.map((o) => {
      const action = String(o.side || "").includes("BUY") ? "SELL XMR" : "BUY XMR";
      const min = o.amountMin == null ? "?" : escapeHtml(o.amountMin);
      const max = o.amountMax == null ? "?" : escapeHtml(o.amountMax);
      const marginPct = ((Number(o.marginBps || 0)) / 100).toFixed(2);
      const sign = Number(o.marginBps || 0) >= 0 ? "+" : "";
      const rails = (Array.isArray(o.rails) && o.rails.length ? o.rails : [o.rail || "Custom"])
        .map((r) => escapeHtml(r))
        .join(", ");
      const nym = escapeHtml(o.makerNym || formatAnonNym(o.pubkey || "").display);
      const depPct = Math.round(Number(o.depositBps || 1500) / 100);
      const t0 = o.allowFirstBuyZeroDeposit
        ? `<div class="badge-t0">0% First-Buy (&lt;= 0.15 XMR)</div>`
        : "";
      const safeOfferId = escapeHtml(o.offerId);
      return [
        "<tr>",
        `  <td><strong>${escapeHtml(action)}</strong><div class="muted">${nym}</div></td>`,
        `  <td>${escapeHtml(cur)} ${min} to ${max}<div class="muted">Margin ${escapeHtml(sign + marginPct)}%</div></td>`,
        `  <td>${rails}</td>`,
        `  <td>${escapeHtml(depPct)}% dual deposit${t0}</td>`,
        `  <td><code>monerosouk take --order ${safeOfferId}</code></td>`,
        "</tr>"
      ].join("\n");
    }).join("\n");

    sections.push([
      `<section id="cur-${escapeHtml(cur)}">`,
      `  <h2>${escapeHtml(cur)} Market (${curOffers.length})</h2>`,
      `  <table class="order-table">`,
      `    <thead><tr><th>Action / Maker Nym</th><th>Range &amp; Margin</th><th>Payment Rails</th><th>Collateral</th><th>Native CLI Command</th></tr></thead>`,
      `    <tbody>`,
      rows,
      `    </tbody>`,
      `  </table>`,
      `</section>`
    ].join("\n"));
  }

  const emptyState = sections.length
    ? sections.join("\n")
    : [
        `<section id="empty-book" class="notice">`,
        `  <h2>0 Live Orders in Snapshot</h2>`,
        `  <p>Run <code>node scripts/build_plain_directory.mjs --live</code> on your onion host cron to refresh verified NIP-69 orders, or query relays directly from the terminal with <code>monerosouk book</code>.</p>`,
        `</section>`
      ].join("\n");

  return [
    `<!DOCTYPE html>`,
    `<html lang="en">`,
    `<head>`,
    `<meta charset="utf-8">`,
    `<meta name="viewport" content="width=device-width, initial-scale=1">`,
    `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; img-src 'self'; form-action 'none'; base-uri 'none';">`,
    `<meta http-equiv="onion-location" content="http://${safeHost}/plain/">`,
    `<title>MoneroSouk No-JS Order Directory (Tor Browser Safest)</title>`,
    `<link rel="icon" type="image/png" sizes="32x32" href="../assets/favicon.png">`,
    `<link rel="icon" type="image/png" sizes="192x192" href="../assets/emblem-192.png">`,
    `<link rel="stylesheet" href="./plain.css">`,
    `</head>`,
    `<body>`,
    `<div class="wrap">`,
    `  <header>`,
    `    <div><strong>MoneroSouk /plain/</strong> <span class="muted">Zero-JavaScript Verified NIP-69 Directory</span></div>`,
    `    <nav aria-label="Directory Navigation">`,
    `      <a href="../">Home</a>`,
    `      <a href="/app/">Web App (WASM)</a>`,
    `      <a href="../verify.html">Verify</a>`,
    `    </nav>`,
    `  </header>`,
    `  <div class="notice">`,
    `    <strong>Tor Browser Safest Mode Compatible (0 bytes of JavaScript):</strong> Every order below is BIP-340 signature-verified before static rendering (snapshot <code>${safeStamp}</code>). Because 2-of-3 FROST RingCT multisig keys must stay on your device and never touch a web server, execute trades without browser JavaScript using the native Rust terminal client (<code>monerosouk</code>), or open <a href="/app/">/app/</a> if you use WebAssembly.`,
    `  </div>`,
    `  <div class="cur-nav" aria-label="Currency Markets">${jumpLinks}</div>`,
    emptyState,
    `  <footer>`,
    `    MoneroSouk · Zero JavaScript · Zero Cookies · Onion: <code>http://${safeHost}/plain/</code>`,
    `  </footer>`,
    `</div>`,
    `</body>`,
    `</html>`,
    ""
  ].join("\n");
}

export async function buildPlainDirectory({
  events = null,
  live = false,
  relays = TOR_RELAYS,
  outDir = path.join(ROOT, "site", "plain"),
  generatedAtIso = "2026-12-23T00:00:00Z",
  onionHost = DEFAULT_ONION
} = {}) {
  const wasmBytes = fs.readFileSync(path.join(ROOT, "client", "monero_2of3.wasm"));
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const abi = createSignerAbi(instance.exports);
  const signer = async (op, payload = {}) => abi.call(op, payload);
  const verifyEv = (ev) => verifyNostrEvent(ev, signer);

  let rawEvents = Array.isArray(events) ? events : [];
  if (!events && live) {
    rawEvents = await fetchOffersOnceLowData({
      relays,
      filter: buildGlobalOrderBookFilter({ limit: 50 }),
      timeoutMs: 4000,
      verifyEvent: verifyEv
    });
  }
  const offers = await mergeVerifiedOfferBook(rawEvents, { verifyEvent: verifyEv, limit: 50 });
  fs.mkdirSync(outDir, { recursive: true });
  const html = renderPlainDirectoryHtml({ offers, generatedAtIso, onionHost });
  fs.writeFileSync(path.join(outDir, "plain.css"), PLAIN_DIRECTORY_CSS, "utf8");
  fs.writeFileSync(path.join(outDir, "index.html"), html, "utf8");
  return { offersCount: offers.length, outFile: path.join(outDir, "index.html") };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const live = process.argv.includes("--live");
  const stamp = live ? new Date().toISOString().slice(0, 19) + "Z" : "2026-12-23T00:00:00Z";
  const res = await buildPlainDirectory({ live, generatedAtIso: stamp });
  console.log(`Built ${res.outFile} (${res.offersCount} verified orders; live=${live}).`);
}
