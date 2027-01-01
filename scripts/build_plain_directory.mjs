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
import { formatMarginSentence, normalizeCustomRailName } from "../client/lib/protocol.mjs";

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
  --bg: #070a0e;
  --panel: #0d1219;
  --panel-hi: #121923;
  --border: #223042;
  --amber: #ff8c00;
  --amber-dim: #cc7000;
  --green: #3fb950;
  --cyan: #58a6ff;
  --text: #d9e2ec;
  --muted: #8294a8;
  --mono: ui-monospace, "JetBrains Mono", "Fira Code", SFMono-Regular, Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: var(--mono);
  font-size: 14px;
  line-height: 1.6;
}
.wrap { width: min(1040px, 100% - 1.8rem); margin: 0 auto; padding: 1rem 0 3rem; }
a { color: var(--amber); text-decoration: none; }
a:hover, a:focus-visible { text-decoration: underline; color: #ffb347; }
.topbar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 0.8rem;
  border: 1px solid var(--border);
  background: var(--panel);
  padding: 0.65rem 0.9rem;
}
.brand-tag { color: var(--amber); font-weight: 700; letter-spacing: 0.05em; }
.nav-links { display: flex; flex-wrap: wrap; gap: 0.9rem; font-size: 0.86rem; }
.masthead {
  border: 1px solid var(--amber-dim);
  background: var(--panel);
  padding: 1rem 1.1rem;
  margin-top: 0.9rem;
}
.ascii-banner {
  margin: 0 0 0.6rem;
  color: var(--amber);
  font-size: 0.78rem;
  line-height: 1.2;
  overflow-x: auto;
}
.status-strip {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem 1rem;
  font-size: 0.8rem;
  color: var(--green);
  border-top: 1px dashed var(--border);
  padding-top: 0.6rem;
  margin-top: 0.6rem;
}
.jump-bar {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
  gap: 0.55rem;
  margin: 0.9rem 0 1.3rem;
}
.jump-btn {
  display: block;
  background: var(--panel-hi);
  border: 1px solid var(--border);
  padding: 0.55rem 0.8rem;
  color: var(--text);
  font-weight: 700;
  font-size: 0.84rem;
}
.jump-btn:hover { border-color: var(--amber); text-decoration: none; }
.jump-num { color: var(--amber); margin-right: 0.35rem; }
.term-win {
  border: 1px solid var(--border);
  background: var(--panel);
  margin: 1.3rem 0;
}
.term-bar {
  background: var(--panel-hi);
  border-bottom: 1px solid var(--border);
  padding: 0.45rem 0.85rem;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 0.5rem;
  font-size: 0.82rem;
  color: var(--amber);
  font-weight: 700;
  letter-spacing: 0.04em;
}
.term-body { padding: 0.95rem 1.05rem; }
.term-body h2, .term-body h3 { margin: 0 0 0.55rem; color: var(--text); font-size: 1rem; }
.term-body p { margin: 0.45rem 0 0.8rem; color: var(--text); }
.cur-nav { display: flex; flex-wrap: wrap; gap: 0.45rem; margin: 0.4rem 0 1rem; }
.pill {
  background: var(--bg);
  border: 1px solid var(--border);
  padding: 0.2rem 0.6rem;
  font-size: 0.8rem;
  color: var(--amber);
}
.pill:hover { border-color: var(--amber); text-decoration: none; }
.order-table { width: 100%; border-collapse: collapse; margin: 0.6rem 0 1.2rem; font-size: 0.84rem; }
.order-table th, .order-table td { border: 1px solid var(--border); padding: 0.55rem 0.65rem; text-align: left; vertical-align: top; }
.order-table th { background: var(--panel-hi); color: var(--amber); font-weight: 700; text-transform: uppercase; font-size: 0.76rem; letter-spacing: 0.04em; }
.order-table tr:nth-child(even) td { background: #0a0f15; }
code, pre { font-family: var(--mono); }
code { background: var(--bg); border: 1px solid var(--border); padding: 0.1rem 0.35rem; color: var(--green); word-break: break-all; }
pre {
  background: var(--bg);
  border: 1px solid var(--border);
  padding: 0.8rem 0.95rem;
  overflow-x: auto;
  margin: 0.6rem 0 1rem;
  color: var(--green);
  font-size: 0.82rem;
  line-height: 1.5;
}
pre code { border: 0; padding: 0; background: transparent; word-break: normal; }
.grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(290px, 1fr)); gap: 0.9rem; }
.badge-t0 { color: var(--green); font-weight: 700; font-size: 0.78rem; }
.muted { color: var(--muted); font-size: 0.8rem; }
.man-grid dt { color: var(--amber); font-weight: 700; margin-top: 0.75rem; }
.man-grid dd { margin: 0.2rem 0 0.5rem 1.1rem; color: var(--text); }
footer {
  border-top: 1px solid var(--border);
  margin-top: 2rem;
  padding-top: 1rem;
  font-size: 0.8rem;
  color: var(--muted);
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 0.6rem;
}
`;

export function renderPlainDirectoryHtml({
  offers = [],
  generatedAtIso = new Date().toISOString().slice(0, 19) + "Z",
  onionHost = DEFAULT_ONION
} = {}) {
  const safeHost = escapeHtml(onionHost);
  const safeStamp = escapeHtml(generatedAtIso);

  // Group currencies sorted descending by live offer count, then strict alphabetical
  const curCounts = new Map();
  for (const o of offers) {
    const c = String(o.currency || "OTHER").toUpperCase();
    curCounts.set(c, (curCounts.get(c) || 0) + 1);
  }
  const currencies = [...curCounts.entries()]
    .sort((a, b) => (b[1] - a[1]) || a[0].localeCompare(b[0], "en"))
    .map(([c]) => c);

  const jumpLinks = currencies.length
    ? currencies.map((c) => `<a class="pill" href="#cur-${escapeHtml(c)}">${escapeHtml(c)} (${curCounts.get(c)})</a>`).join(" ")
    : `<span class="muted">0 active offers in current relay snapshot</span>`;

  const sections = [];
  for (const cur of currencies) {
    const curOffers = offers.filter((o) => String(o.currency || "").toUpperCase() === cur);
    const rows = curOffers.map((o) => {
      try {
      const action = String(o.side || "").includes("BUY") ? "SELL XMR" : "BUY XMR";
      const min = o.amountMin == null ? "?" : escapeHtml(o.amountMin);
      const max = o.amountMax == null ? "?" : escapeHtml(o.amountMax);
      const marginLabel = escapeHtml(formatMarginSentence(Number(o.marginBps || 0)));
      const rawRails = Array.isArray(o.rails) && o.rails.length ? o.rails : [o.rail || "Custom"];
      const rails = rawRails
        .map((r) => escapeHtml(o.isCustomRail ? `CUSTOM: ${normalizeCustomRailName(r)}` : r))
        .join(", ");
      const traderName = escapeHtml(o.makerHumanName || formatAnonNym(o.pubkey || "").humanName);
      const hours = escapeHtml(o.operatingHours || "Always available");
      const depPct = Math.round(Number(o.depositBps || 1500) / 100);
      const t0 = o.allowFirstBuyZeroDeposit
        ? `<div class="badge-t0">0% starter deposit (&lt;= 0.15 XMR)</div>`
        : `<div class="muted">Deposit required</div>`;
      const safeOfferId = escapeHtml(o.offerId);
      return [
        "<tr>",
        `  <td><strong>${escapeHtml(action)}</strong><div class="muted">${traderName}</div></td>`,
        `  <td>${escapeHtml(cur)} ${min} to ${max}<div class="muted">${marginLabel}</div></td>`,
        `  <td>${rails}<div class="muted">${hours}</div></td>`,
        `  <td>${escapeHtml(depPct)}% refundable deposit${t0}</td>`,
        `  <td><code>monerosouk take --order ${safeOfferId}</code></td>`,
        "</tr>"
      ].join("\n");
      } catch (_) {
        return "";
      }
    }).filter(Boolean).join("\n");

    sections.push([
      `<div id="cur-${escapeHtml(cur)}">`,
      `  <h3>[${escapeHtml(cur)}] ACTIVE OFFERS (${curOffers.length})</h3>`,
      `  <table class="order-table">`,
      `    <thead><tr><th>Action / Trader</th><th>Range &amp; Price</th><th>Payment Methods</th><th>Protection</th><th>CLI Command</th></tr></thead>`,
      `    <tbody>`,
      rows,
      `    </tbody>`,
      `  </table>`,
      `</div>`
    ].join("\n"));
  }

  const offersBody = sections.length
    ? sections.join("\n")
    : [
        `<p><strong>0 live offers in this 120-second snapshot.</strong></p>`,
        `<p class="muted">Query the relay pool directly over Tor or post the first offer from your terminal:</p>`,
        `<pre><code>monerosouk --tor 127.0.0.1:9050 book\nmonerosouk --tor 127.0.0.1:9050 wizard</code></pre>`
      ].join("\n");

  return [
    `<!DOCTYPE html>`,
    `<html lang="en">`,
    `<head>`,
    `<meta charset="utf-8">`,
    `<meta name="viewport" content="width=device-width, initial-scale=1">`,
    `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; img-src 'self'; form-action 'none'; base-uri 'none';">`,
    `<meta http-equiv="onion-location" content="http://${safeHost}/plain/">`,
    `<title>MoneroSouk /plain/ :: Zero-JS Order Book &amp; CLI Manual</title>`,
    `<link rel="icon" type="image/png" sizes="32x32" href="../assets/favicon.png">`,
    `<link rel="icon" type="image/png" sizes="192x192" href="../assets/emblem-192.png">`,
    `<link rel="stylesheet" href="./plain.css">`,
    `</head>`,
    `<body>`,
    `<div class="wrap">`,
    `  <header class="topbar">`,
    `    <span class="brand-tag">MONEROSOUK // PLAIN TERMINAL</span>`,
    `    <nav class="nav-links" aria-label="Primary">`,
    `      <a href="/app/">APP</a>`,
    `      <a href="https://github.com/expatri0tic/MoneroSouk/releases" rel="noopener">DOWNLOAD</a>`,
    `      <a href="/verify.html">VERIFY</a>`,
    `      <a href="http://${safeHost}/">ONION</a>`,
    `      <a href="http://${safeHost}/plain/">ONION ORDERS</a>`,
    `    </nav>`,
    `  </header>`,
    ``,
    `  <section class="masthead" aria-label="Portal Status">`,
    `    <pre class="ascii-banner">+-------------------------------------------------------------------------+
|  MONEROSOUK :: NON-CUSTODIAL 2-OF-3 MONERO PEER-TO-PEER ORDER DIRECTORY |
|  TOR BROWSER SAFEST MODE READY :: ZERO JAVASCRIPT :: ZERO WEB TRACKERS  |
+-------------------------------------------------------------------------+</pre>`,
    `    <p>Every offer listed below is cryptographically signature-checked before static HTML generation. Because 2-of-3 escrow keys stay on your own machine and never touch a web server, settle trades without browser JavaScript using the compiled Rust terminal client (<code>monerosouk</code>), or open <a href="/app/">/app/</a> if you use the graphical WebAssembly client.</p>`,
    `    <div class="status-strip">`,
    `      <span>[JS: 0 BYTES]</span>`,
    `      <span>[COOKIES: 0]</span>`,
    `      <span>[NEW TRADERS START AT 0.20 XMR OR LESS]</span>`,
    `      <span>[SNAPSHOT: ${safeStamp}]</span>`,
    `      <span>[VERIFIED OFFERS: ${offers.length}]</span>`,
    `    </div>`,
    `  </section>`,
    ``,
    `  <nav class="jump-bar" aria-label="Page Sections">`,
    `    <a class="jump-btn" href="#live-offers"><span class="jump-num">01</span>LIVE OFFERS (${offers.length})</a>`,
    `    <a class="jump-btn" href="#get-cli"><span class="jump-num">02</span>GET THE RUST CLI</a>`,
    `    <a class="jump-btn" href="#how-it-works"><span class="jump-num">03</span>HOW CLI TRADING WORKS</a>`,
    `    <a class="jump-btn" href="#manpage"><span class="jump-num">04</span>MAN MONEROSOUK(1)</a>`,
    `  </nav>`,
    ``,
    `  <section id="live-offers" class="term-win" aria-labelledby="hdr-offers">`,
    `    <div class="term-bar"><span id="hdr-offers">01 // LIVE SIGNATURE-VERIFIED OFFERS</span><span>REFRESH: 120s</span></div>`,
    `    <div class="term-body">`,
    `      <div class="cur-nav" aria-label="Currencies">${jumpLinks}</div>`,
    offersBody,
    `    </div>`,
    `  </section>`,
    ``,
    `  <section id="get-cli" class="term-win" aria-labelledby="hdr-cli">`,
    `    <div class="term-bar"><span id="hdr-cli">02 // DOWNLOAD &amp; VERIFY MONEROSOUK CLI</span><span>RUST / TOR SOCKS5</span></div>`,
    `    <div class="term-body">`,
    `      <p><code>monerosouk</code> is a standalone compiled Rust binary (~1.8 MB) with built-in Tor SOCKS5 remote DNS routing, threshold 2-of-3 Monero signing, local payment-account aging, and an interactive step-by-step terminal wizard.</p>`,
    `      <div class="grid-2">`,
    `        <div>`,
    `          <h3>Option A: Prebuilt Linux Binary + GPG Check</h3>`,
    `          <p class="muted">Fetch from <a href="https://github.com/expatri0tic/MoneroSouk/releases" rel="noopener">GitHub Releases</a> or <code>http://${safeHost}/releases/</code> and verify against signing key <code>4A72 3993 EA02 5855 E799 A0C1 CF39 A7C1 D2E1 C8EC</code>:</p>`,
    `          <pre><code>curl -fsSL "https://keys.openpgp.org/vks/v1/by-fingerprint/4A723993EA025855E799A0C1CF39A7C1D2E1C8EC" -o KEY.asc
gpg --import KEY.asc
gpg --verify SHA256SUMS-RELEASE.txt.asc SHA256SUMS-RELEASE.txt
sha256sum -c --ignore-missing SHA256SUMS-RELEASE.txt
sudo install -m 0755 monerosouk-*-linux-x86_64 /usr/local/bin/monerosouk</code></pre>`,
    `        </div>`,
    `        <div>`,
    `          <h3>Option B: Compile From Signed Git Tag</h3>`,
    `          <p class="muted">Build locally with Cargo against the embedded Rust threshold signer:</p>`,
    `          <pre><code>git clone https://github.com/expatri0tic/MoneroSouk.git
cd MoneroSouk
git tag -v v0.3.0-beta.6
cargo build --manifest-path rust-cli/Cargo.toml --release
./rust-cli/target/release/monerosouk wizard</code></pre>`,
    `        </div>`,
    `      </div>`,
    `    </div>`,
    `  </section>`,
    ``,
    `  <section id="how-it-works" class="term-win" aria-labelledby="hdr-flow">`,
    `    <div class="term-bar"><span id="hdr-flow">03 // STEP-BY-STEP TERMINAL TRADE FLOW</span><span>ONE TASK PER STEP</span></div>`,
    `    <div class="term-body">`,
    `      <p><strong>Step 1 - Launch Guided Wizard or Pick an Offer:</strong> Run <code>monerosouk --tor 127.0.0.1:9050 wizard</code> to walk through one prompt at a time, or copy any <code>monerosouk take --order &lt;ID&gt;</code> command from the table above. New traders start at 0.20 XMR or less per trade (0.15 XMR max on zero-deposit starter buys) and unlock higher limits over completed trades and account age.</p>`,
    `      <p><strong>Step 2 - Save Named Payment Accounts Ahead of Time:</strong> Anonymous rails (Cash in Person, Cardless ATM) need zero personal details. Reversible bank and fintech rails (SEPA, SEPA Instant, Wise, Revolut, ACH, Bank Transfer) require a saved account holder name via <code>monerosouk pay-account add</code>. If a counterparty sends money from a bank account under a mismatching name, do not release Monero; open a dispute.</p>`,
    `      <p><strong>Step 3 - Derive 2-of-3 Escrow &amp; Paste Deposit TXID:</strong> Buyer, Seller, and the neutral Arbiter slot derive a per-trade 2-of-3 Monero address via <code>monerosouk dkg</code>. Both traders lock their refundable security deposits (Seller sends Trade XMR + Deposit in one transfer) and wait 10 Monero blocks (~20 minutes).</p>`,
    `      <p><strong>Step 4 - Two-Timer Reversible Hold &amp; 2-of-3 Release:</strong> Standard bank rails give 5 days for funds to arrive (1 hour for SEPA Instant). Once the seller marks funds received, a separate 4-day hold timer starts to guard against bank clawbacks. Buyer and Seller co-sign final release directly via <code>monerosouk escrow-sign</code> (0% maker fee, 1.00% taker fee on principal).</p>`,
    `    </div>`,
    `  </section>`,
    ``,
    `  <section id="manpage" class="term-win" aria-labelledby="hdr-man">`,
    `    <div class="term-bar"><span id="hdr-man">04 // MONEROSOUK(1) MANUAL PAGE</span><span>monerosouk man</span></div>`,
    `    <div class="term-body">`,
    `      <dl class="man-grid">`,
    `        <dt>NAME</dt>`,
    `        <dd><code>monerosouk</code> - non-custodial 2-of-3 Monero peer-to-peer terminal client</dd>`,
    `        <dt>SYNOPSIS</dt>`,
    `        <dd><code>monerosouk [--tor HOST:PORT] [--vault PATH] [--relay URL_CSV] [--json] &lt;COMMAND&gt; [ARGS]</code></dd>`,
    `        <dt>COMMANDS</dt>`,
    `        <dd><code>wizard</code> - Interactive step-by-step guided flow to browse offers, take an offer, post an offer, or save a payment account.</dd>`,
    `        <dd><code>book [--currency CODE]</code> - Query signature-verified live offers across the relay pool.</dd>`,
    `        <dd><code>take --order ID [--amount FIAT] [--rail METHOD] [--address XMR_ADDR] [--window MINS]</code> - Validate non-round fiat privacy rules, payment account readiness, and prepare a trade session for an active offer.</dd>`,
    `        <dd><code>post --side sell|buy --currency CODE --rails CSV --min NUM --max NUM [--margin BPS] [--deposit BPS]</code> - Publish an offer with 0 XMR locked upfront. First-time 0%-deposit buyers are disabled unless <code>--tier0</code> is explicitly passed.</dd>`,
    `        <dd><code>pay-account list | add --rail NAME --currency CODE --holder "LEGAL NAME" --details "IBAN/ACCT" --ack-warning</code> - Manage 0600 local payment buckets with salted SHA-256 account-age commitments.</dd>`,
    `        <dd><code>tui</code> - Interactive full-terminal live order book viewer (<code>c &lt;CUR&gt;</code> filter, <code>r</code> refresh, <code>q</code> quit).</dd>`,
    `        <dd><code>nym</code> - Display your deterministic trader name and public key stored in <code>~/.monerosouk/vault.seed</code>.</dd>`,
    `        <dd><code>dkg</code> - Execute 3-party threshold key generation over encrypted relays to derive the 2-of-3 Monero escrow address.</dd>`,
    `        <dd><code>escrow-sign</code> - Co-sign 2-of-3 RingCT release, mutual refund, or arbiter dispute settlement.</dd>`,
    `        <dd><code>man</code> - Print this manual page in your terminal.</dd>`,
    `        <dt>FILES</dt>`,
    `        <dd><code>~/.monerosouk/vault.seed</code> (mode 0600) - 32-byte local identity seed.</dd>`,
    `        <dd><code>~/.monerosouk/payment_accounts.json</code> (mode 0600) - Local payment buckets and salted name commitments.</dd>`,
    `      </dl>`,
    `    </div>`,
    `  </section>`,
    ``,
    `  <footer>`,
    `    <span>MoneroSouk // Zero JavaScript // Zero Cookies // MIT License</span>`,
    `    <span>Onion: <code>http://${safeHost}/plain/</code></span>`,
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
  generatedAtIso = "2026-12-26T00:00:00Z",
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
      filter: buildGlobalOrderBookFilter({ limit: 80 }),
      timeoutMs: 4000,
      verifyEvent: verifyEv
    });
  }
  const offers = await mergeVerifiedOfferBook(rawEvents, { verifyEvent: verifyEv, limit: 80 });
  fs.mkdirSync(outDir, { recursive: true });
  const html = renderPlainDirectoryHtml({ offers, generatedAtIso, onionHost });
  fs.writeFileSync(path.join(outDir, "plain.css"), PLAIN_DIRECTORY_CSS, "utf8");
  fs.writeFileSync(path.join(outDir, "index.html"), html, "utf8");
  return { offersCount: offers.length, outFile: path.join(outDir, "index.html") };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const live = process.argv.includes("--live");
  const stamp = live ? new Date().toISOString().slice(0, 19) + "Z" : "2026-12-26T00:00:00Z";
  const res = await buildPlainDirectory({ live, generatedAtIso: stamp });
  console.log(`Built ${res.outFile} (${res.offersCount} verified orders; live=${live}).`);
}
