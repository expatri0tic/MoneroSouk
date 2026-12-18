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
for (const name of fs.readdirSync(path.join(ROOT, "client/lib"))) {
  if (!name.endsWith(".mjs")) continue;
  if (!swCode.includes(`"./lib/${name}"`)) {
    throw new Error(`LINT_FAIL: client/sw.js CORE_ASSETS missing ./lib/${name}`);
  }
}

let totalGzBytes = 0;
function scanClient(dir) {
  for (const name of fs.readdirSync(dir)) {
    const full = path.join(dir, name);
    const st = fs.statSync(full);
    if (st.isDirectory()) {
      scanClient(full);
    } else if (st.isFile()) {
      const buf = fs.readFileSync(full);
      totalGzBytes += zlib.gzipSync(buf, { level: 9 }).length;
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
const SIZE_GATE_BYTES = 260000;
if (totalGzBytes >= SIZE_GATE_BYTES) {
  throw new Error(`LINT_FAIL: client/ gzipped size ${totalGzBytes} exceeds ${SIZE_GATE_BYTES} B PR-1 size gate.`);
}
console.log(`LINT PASS: 0 NPM deps, 0 XSS sinks, airgapped worker verified, client bundle ${totalGzBytes} B gzipped (< ${SIZE_GATE_BYTES} B).`);
