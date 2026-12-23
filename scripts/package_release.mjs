#!/usr/bin/env node
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const RELEASE_VERSION = "0.2.0-beta.7";
export const SIGNING_FINGERPRINT = "4A723993EA025855E799A0C1CF39A7C1D2E1C8EC";

function sha256File(p) {
  return crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
}

function copyDir(src, dst) {
  fs.mkdirSync(dst, { recursive: true });
  for (const name of fs.readdirSync(src).sort()) {
    const s = path.join(src, name);
    const d = path.join(dst, name);
    const st = fs.statSync(s);
    if (st.isDirectory()) copyDir(s, d);
    else if (st.isFile()) fs.copyFileSync(s, d);
  }
}

function walkFiles(dir, base = "") {
  const out = [];
  for (const name of fs.readdirSync(dir).sort()) {
    const full = path.join(dir, name);
    const rel = base ? `${base}/${name}` : name;
    const st = fs.statSync(full);
    if (st.isDirectory()) out.push(...walkFiles(full, rel));
    else if (st.isFile()) out.push([rel, full]);
  }
  return out;
}

export function packageRelease({
  outDir = path.join(ROOT, "dist", `v${RELEASE_VERSION}`),
  cliBin = null,
  archTag = `${process.platform}-${process.arch}`
} = {}) {
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });

  // Stage static web surfaces: / (site), /app (client), /arbiter, /plain
  copyDir(path.join(ROOT, "site"), path.join(outDir, "web"));
  copyDir(path.join(ROOT, "client"), path.join(outDir, "web", "app"));
  for (const f of ["SHA256SUMS.json", "VERIFYING.md", "zapstore.yaml"]) {
    fs.copyFileSync(path.join(ROOT, f), path.join(outDir, f));
  }
  fs.copyFileSync(path.join(ROOT, "packaging", "obtainium.json"), path.join(outDir, "obtainium.json"));
  fs.copyFileSync(path.join(ROOT, "docs", "RELEASE_SIGNING_KEY.asc"), path.join(outDir, "RELEASE_SIGNING_KEY.asc"));

  const resolvedCli = [
    cliBin,
    process.env.MONEROSOUK_CLI_BIN,
    path.join(ROOT, "rust-cli", "target", "release", "monerosouk"),
    "/home/hermes/Projects/monerosouk-cli-target/release/monerosouk"
  ].find((p) => p && fs.existsSync(p));

  let stagedCliRel = null;
  if (resolvedCli) {
    const binDir = path.join(outDir, "bin");
    fs.mkdirSync(binDir, { recursive: true });
    stagedCliRel = `bin/monerosouk-v${RELEASE_VERSION}-${archTag}`;
    const dst = path.join(outDir, stagedCliRel);
    fs.copyFileSync(resolvedCli, dst);
    fs.chmodSync(dst, 0o755);
  }

  const lines = [];
  for (const [rel, full] of walkFiles(outDir)) {
    if (rel === "SHA256SUMS-RELEASE.txt") continue;
    lines.push(`${sha256File(full)}  ${rel}`);
  }
  const sumsPath = path.join(outDir, "SHA256SUMS-RELEASE.txt");
  fs.writeFileSync(sumsPath, lines.join("\n") + "\n", "utf8");
  return { outDir, sumsPath, fileCount: lines.length, stagedCliRel };
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const res = packageRelease();
  console.log(`Staged v${RELEASE_VERSION} (${res.fileCount} files; cli=${res.stagedCliRel || "none"}) -> ${res.outDir}`);
  console.log(`Sign with: gpg --armor --detach-sign -u ${SIGNING_FINGERPRINT} ${res.sumsPath}`);
}
