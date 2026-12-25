import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));

if (Object.keys(pkg.dependencies || {}).length !== 0 || Object.keys(pkg.devDependencies || {}).length !== 0) {
  throw new Error("LINT_FAIL: Zero NPM dependencies allowed in package.json.");
}

const workerCode = fs.readFileSync(path.join(ROOT, "client/vault-worker.js"), "utf8");
for (const g of ["self.fetch = undefined;", "self.WebSocket = undefined;", "self.XMLHttpRequest = undefined;"]) {
  if (!workerCode.includes(g)) throw new Error(`LINT_FAIL: vault-worker.js missing ${g}`);
}

const swCode = fs.readFileSync(path.join(ROOT, "client/sw.js"), "utf8");
const bannedClientPatterns = ["runLocalRelease", "TEST_INPUT", "TEST_RING", "WORDLIST_64", "Pluggable2of3Session", "buyerRoomSeedHex", "sellerRoomSeedHex"];
for (const [full, text] of (function walk(dir, base = "") {
  const out = [];
  for (const name of fs.readdirSync(dir)) {
    const p = path.join(dir, name);
    const rel = base ? `${base}/${name}` : name;
    const st = fs.statSync(p);
    if (st.isDirectory()) out.push(...walk(p, rel));
    else if (st.isFile() && (p.endsWith(".js") || p.endsWith(".mjs") || p.endsWith(".html"))) {
      out.push([rel, fs.readFileSync(p, "utf8")]);
    }
  }
  return out;
})(path.join(ROOT, "client"))) {
  for (const pattern of bannedClientPatterns) {
    if (text.includes(pattern)) throw new Error(`LINT_FAIL: banned client fixture ${pattern} in ${full}`);
  }
}
const LAZY_FEATURE_MODULES = new Set(["maker_desk.mjs", "trade_chat.mjs"]);
for (const name of fs.readdirSync(path.join(ROOT, "client/lib"))) {
  if (!name.endsWith(".mjs")) continue;
  const inSw = swCode.includes(`"./lib/${name}"`);
  if (name.startsWith("arbiter_") || name === "seed_backup.mjs" || LAZY_FEATURE_MODULES.has(name)) {
    if (inSw) throw new Error(`LINT_FAIL: lazy module ./lib/${name} must not be precached in client/sw.js.`);
    continue;
  }
  if (!inSw) throw new Error(`LINT_FAIL: client/sw.js CORE_ASSETS missing ./lib/${name}`);
}

let totalGzBytes = 0;
let lazyArbiterGzBytes = 0;
let lazyBackupGzBytes = 0;
let lazyFeatureGzBytes = 0;
let localeCount = 0;
let maxLocaleGzBytes = 0;
const LOCALE_GATE_BYTES = 6400;
function scanClient(dir, relBase = "") {
  for (const name of fs.readdirSync(dir)) {
    const full = path.join(dir, name);
    const rel = relBase ? `${relBase}/${name}` : name;
    const st = fs.statSync(full);
    if (st.isDirectory()) {
      scanClient(full, rel);
    } else if (st.isFile()) {
      const buf = fs.readFileSync(full);
      const gzBytes = zlib.gzipSync(buf, { level: 9 }).length;
      const isLocale = relBase === "i18n" && name.endsWith(".json");
      const isLazyArbiter = relBase === "lib" && name.startsWith("arbiter_") && name.endsWith(".mjs");
      const isLazyBackup = relBase === "lib" && name === "seed_backup.mjs";
      const isLazyFeature = relBase === "lib" && LAZY_FEATURE_MODULES.has(name);
      if (isLocale) {
        localeCount += 1;
        if (gzBytes > maxLocaleGzBytes) maxLocaleGzBytes = gzBytes;
        if (gzBytes >= LOCALE_GATE_BYTES) {
          throw new Error(`LINT_FAIL: locale ${rel} gzipped size ${gzBytes} B exceeds ${LOCALE_GATE_BYTES} B cap.`);
        }
        if (name === "en.json") totalGzBytes += gzBytes;
      } else if (isLazyArbiter) {
        lazyArbiterGzBytes += gzBytes;
      } else if (isLazyBackup) {
        lazyBackupGzBytes += gzBytes;
      } else if (isLazyFeature) {
        lazyFeatureGzBytes += gzBytes;
      } else {
        totalGzBytes += gzBytes;
      }
      if (full.endsWith(".js") || full.endsWith(".mjs") || full.endsWith(".html")) {
        const txt = buf.toString("utf8");
        for (const banned of ["innerHTML", "outerHTML", "insertAdjacentHTML", "eval("]) {
          if (txt.includes(banned)) throw new Error(`LINT_FAIL: Banned DOM sink ${banned} in ${full}`);
        }
      }
    }
  }
}

scanClient(path.join(ROOT, "client"));
const SIZE_GATE_BYTES = 360000;
const LAZY_ARBITER_GATE_BYTES = 34000;
const LAZY_BACKUP_GATE_BYTES = 14000;
const LAZY_FEATURE_GATE_BYTES = 24000;
if (totalGzBytes >= SIZE_GATE_BYTES) {
  throw new Error(`LINT_FAIL: client core gzipped size ${totalGzBytes} exceeds ${SIZE_GATE_BYTES} B PR-1 size gate.`);
}
if (lazyArbiterGzBytes >= LAZY_ARBITER_GATE_BYTES) {
  throw new Error(`LINT_FAIL: lazy arbiter modules gzipped size ${lazyArbiterGzBytes} exceeds ${LAZY_ARBITER_GATE_BYTES} B gate.`);
}
if (lazyBackupGzBytes >= LAZY_BACKUP_GATE_BYTES) {
  throw new Error(`LINT_FAIL: lazy seed backup module gzipped size ${lazyBackupGzBytes} exceeds ${LAZY_BACKUP_GATE_BYTES} B gate.`);
}
if (lazyFeatureGzBytes >= LAZY_FEATURE_GATE_BYTES) {
  throw new Error(`LINT_FAIL: lazy feature modules gzipped size ${lazyFeatureGzBytes} exceeds ${LAZY_FEATURE_GATE_BYTES} B gate.`);
}
if (!localeCount) throw new Error("LINT_FAIL: no client/i18n/*.json locale files found.");

// Enforce zero em-dashes or en-dashes in client UI and i18n dictionaries
for (const rel of ["client/index.html", "client/app.js"]) {
  const content = fs.readFileSync(path.join(ROOT, rel), "utf8");
  if (/[\u2013\u2014]/.test(content)) {
    throw new Error(`LINT_FAIL: em-dash or en-dash found in ${rel}`);
  }
}
const enDict = JSON.parse(fs.readFileSync(path.join(ROOT, "client/i18n/en.json"), "utf8"));
const enKeyList = Object.keys(enDict).sort().join("|");
for (const fn of fs.readdirSync(path.join(ROOT, "client/i18n"))) {
  if (!fn.endsWith(".json")) continue;
  const raw = fs.readFileSync(path.join(ROOT, "client/i18n", fn), "utf8");
  if (/[\u2013\u2014]/.test(raw)) {
    throw new Error(`LINT_FAIL: em-dash or en-dash found in client/i18n/${fn}`);
  }
  const parsed = JSON.parse(raw);
  if (Object.keys(parsed).sort().join("|") !== enKeyList) {
    throw new Error(`LINT_FAIL: locale key mismatch in client/i18n/${fn}`);
  }
}

console.log(`LINT PASS: 0 NPM deps, 0 XSS sinks, airgapped worker verified, client core bundle ${totalGzBytes} B gzipped (< ${SIZE_GATE_BYTES} B); lazy arbiter ${lazyArbiterGzBytes} B gzipped (< ${LAZY_ARBITER_GATE_BYTES} B); lazy seed backup ${lazyBackupGzBytes} B gzipped (< ${LAZY_BACKUP_GATE_BYTES} B); ${localeCount} locales, max ${maxLocaleGzBytes} B gzipped (< ${LOCALE_GATE_BYTES} B).`);
