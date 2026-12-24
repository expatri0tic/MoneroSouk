import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLIENT_DIR = path.join(ROOT, "client");
const SITE_DIR = path.join(ROOT, "site");

function sha256File(full) {
  return crypto.createHash("sha256").update(fs.readFileSync(full)).digest("hex");
}

function replaceBlock(filePath, startMarker, endMarker, replacement) {
  const txt = fs.readFileSync(filePath, "utf8");
  const s = txt.indexOf(startMarker);
  const e = txt.indexOf(endMarker);
  if (s < 0 || e < 0 || e < s) throw new Error(`MANIFEST_MARKER_MISSING:${filePath}`);
  const next = txt.slice(0, s + startMarker.length) + replacement + txt.slice(e);
  if (next !== txt) fs.writeFileSync(filePath, next);
}

function walk(dir, base = "") {
  const entries = {};
  for (const name of fs.readdirSync(dir).sort()) {
    const full = path.join(dir, name);
    const rel = base ? `${base}/${name}` : name;
    const st = fs.statSync(full);
    if (st.isDirectory()) {
      Object.assign(entries, walk(full, rel));
    } else if (st.isFile()) {
      entries[rel] = sha256File(full);
    }
  }
  return entries;
}

const wasmHash = sha256File(path.join(CLIENT_DIR, "monero_2of3.wasm"));
replaceBlock(
  path.join(CLIENT_DIR, "lib/wasm_signer_runtime.mjs"),
  "/* WASM_SHA256_START */",
  "/* WASM_SHA256_END */",
  JSON.stringify(wasmHash)
);

const preFiles = walk(CLIENT_DIR);
const swHashes = {};
for (const [rel, hash] of Object.entries(preFiles)) {
  if (rel === "sw.js") continue;
  swHashes[rel] = hash;
}
replaceBlock(
  path.join(CLIENT_DIR, "sw.js"),
  "/* ASSET_HASHES_START */",
  "/* ASSET_HASHES_END */",
  JSON.stringify(swHashes)
);

const siteFiles = fs.existsSync(SITE_DIR) ? walk(SITE_DIR) : {};
const manifest = {
  name: "monerosouk",
  version: "2.0.0",
  files: walk(CLIENT_DIR),
  siteFiles
};

fs.writeFileSync(path.join(ROOT, "SHA256SUMS.json"), JSON.stringify(manifest, null, 2) + "\n");
console.log(`SHA256SUMS.json updated (${Object.keys(manifest.files).length} client files, ${Object.keys(siteFiles).length} site files; wasm ${wasmHash.slice(0, 12)}...).`);
