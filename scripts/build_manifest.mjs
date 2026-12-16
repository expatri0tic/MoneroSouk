import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLIENT_DIR = path.join(ROOT, "client");

function walk(dir, base = "") {
  const entries = {};
  for (const name of fs.readdirSync(dir).sort()) {
    const full = path.join(dir, name);
    const rel = base ? `${base}/${name}` : name;
    const st = fs.statSync(full);
    if (st.isDirectory()) {
      Object.assign(entries, walk(full, rel));
    } else if (st.isFile()) {
      entries[rel] = crypto.createHash("sha256").update(fs.readFileSync(full)).digest("hex");
    }
  }
  return entries;
}

const manifest = {
  name: "xmr-counter",
  version: "2.0.0",
  files: walk(CLIENT_DIR)
};

fs.writeFileSync(path.join(ROOT, "SHA256SUMS.json"), JSON.stringify(manifest, null, 2) + "\n");
console.log(`SHA256SUMS.json updated (${Object.keys(manifest.files).length} client files).`);
