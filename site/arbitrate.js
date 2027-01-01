if (window.self !== window.top) {
  document.documentElement.textContent = "";
  try { window.top.location = window.self.location.href; } catch (_) {}
  throw new Error("FRAME_EMBEDDING_BLOCKED");
}

const $ = (id) => document.getElementById(id);
const APPLICATION_FORMAT = "monerosouk-arbiter-application-v1";
const APPLICATION_STORAGE_KEY = "monerosouk_arbiter_application";
const state = {
  step: 1,
  mode: "npub",
  keyfilePubkey: "",
  npubPubkey: "",
  date: new Date().toISOString().slice(0, 10),
  packet: null
};
let authModule = null;

async function getAuth() {
  if (!authModule) authModule = await import("/app/lib/arbiter_auth.mjs");
  return authModule;
}

let worker = null;
let workerSeq = 0;
const pendingWorker = new Map();

function callWorker(op, payload = {}) {
  const id = ++workerSeq;
  return new Promise((resolve) => {
    pendingWorker.set(id, resolve);
    worker.postMessage({ id, op, payload });
  });
}

async function derivePubkey(skHex) {
  if (!worker) {
    worker = new Worker("/app/vault-worker.js", { type: "module" });
    worker.onmessage = (e) => {
      const fn = pendingWorker.get(e.data.id);
      if (fn) {
        pendingWorker.delete(e.data.id);
        fn(e.data);
      }
    };
    const res = await fetch("/app/monero_2of3.wasm");
    if (!res.ok) throw new Error("WASM_FETCH_FAILED");
    const bytes = await res.arrayBuffer();
    const init = await callWorker("INIT_WASM", { bytes });
    if (!init.ok) throw new Error(init.error || "WASM_INIT_FAILED");
  }
  const out = await callWorker("SECP_XONLY_PUB", { skHex });
  if (!out || !out.ok || !out.pubHex) throw new Error(out?.error || "PUBKEY_DERIVATION_FAILED");
  return out.pubHex;
}

function setStatus(id, text, kind = "") {
  const el = $(id);
  if (!el) return;
  el.textContent = text;
  el.className = "status" + (kind ? " " + kind : "");
}

function pubkey() {
  return state.mode === "npub"
    ? (state.npubPubkey || state.keyfilePubkey || "")
    : (state.keyfilePubkey || state.npubPubkey || "");
}

function challengeText() {
  return [
    "MoneroSouk Arbiter Application",
    "Handle: " + ($("app-handle").value.trim() || "[handle]"),
    "Date: " + state.date,
    "Arbiter Pubkey: " + (pubkey() || "[arbiter pubkey]")
  ].join("\n");
}

function refreshChallenge() {
  $("pgp-challenge").textContent = challengeText();
  $("app-pubkey").value = pubkey();
}

function showStep(n) {
  state.step = n;
  $("arb-wiz-badge").textContent = "Step " + n + " of 4";
  for (let i = 1; i <= 4; i++) {
    $("wiz-win-" + i).classList.toggle("hidden", i !== n);
    $("wiz-tab-" + i).classList.toggle("active", i === n);
  }
  refreshChallenge();
}

function setMode(mode) {
  state.mode = mode;
  $("card-mode-npub").classList.toggle("selected", mode === "npub");
  $("card-mode-keyfile").classList.toggle("selected", mode === "keyfile");
  $("pane-mode-npub").classList.toggle("hidden", mode !== "npub");
  $("pane-mode-keyfile").classList.toggle("hidden", mode !== "keyfile");
  refreshChallenge();
}

function downloadText(filename, text) {
  const blob = new Blob([text], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

$("card-mode-npub").addEventListener("click", () => setMode("npub"));
$("card-mode-keyfile").addEventListener("click", () => setMode("keyfile"));

for (let i = 1; i <= 4; i++) {
  $("wiz-tab-" + i).addEventListener("click", () => {
    if (!$("wiz-tab-" + i).disabled) showStep(i);
  });
}

$("app-npub").addEventListener("input", async () => {
  const value = $("app-npub").value.trim();
  if (!value) {
    state.npubPubkey = "";
    refreshChallenge();
    return;
  }
  try {
    const { decodeNpub } = await getAuth();
    state.npubPubkey = decodeNpub(value);
    refreshChallenge();
    setStatus("keyfile-status", "Nostr npub decoded to Arbiter Pubkey.", "ok");
  } catch (_) {
    state.npubPubkey = "";
    refreshChallenge();
    setStatus("keyfile-status", "Invalid npub. Check the key or switch to Encrypted Arbiter Keyfile.", "error");
  }
});

$("app-handle").addEventListener("input", refreshChallenge);

$("btn-generate-keyfile").addEventListener("click", async () => {
  try {
    const passphrase = $("keyfile-passphrase").value;
    if (passphrase.length < 8) throw new Error("PASSPHRASE_TOO_SHORT (min 8 chars)");
    setStatus("keyfile-status", "Generating encrypted keyfile and deriving Arbiter Pubkey...");
    const { generateArbiterKeyfile, arbiterKeyfileJson, KEYFILE_FILENAME } = await getAuth();
    const keyfile = await generateArbiterKeyfile({
      passphrase,
      handle: $("app-handle").value.trim(),
      derivePubkey
    });
    downloadText(KEYFILE_FILENAME, arbiterKeyfileJson(keyfile));
    state.keyfilePubkey = keyfile.pubkey;
    $("keyfile-passphrase").value = "";
    refreshChallenge();
    setStatus("keyfile-status", "Encrypted keyfile downloaded. Arbiter Pubkey ready.", "ok");
  } catch (err) {
    setStatus("keyfile-status", "Keyfile generation failed: " + String(err?.message || err), "error");
  }
});

$("btn-next-1").addEventListener("click", () => {
  if (!$("app-handle").value.trim()) {
    setStatus("keyfile-status", "Enter your public handle first.", "error");
    return;
  }
  if (!/^[0-9a-f]{64}$/.test(pubkey())) {
    setStatus("keyfile-status", "Paste a valid npub1 key or generate an encrypted keyfile first.", "error");
    return;
  }
  showStep(2);
});

$("btn-copy-challenge").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(challengeText());
    setStatus("win2-status", "Challenge text copied to clipboard.", "ok");
  } catch (_) {
    setStatus("win2-status", "Clipboard unavailable. Select and copy the challenge text above.", "error");
  }
});

$("btn-back-2").addEventListener("click", () => showStep(1));
$("btn-next-2").addEventListener("click", () => {
  const pgpKey = $("pgp-public-key").value.trim();
  const signed = $("pgp-signed-challenge").value.trim();
  const proofUrl = $("proof-url").value.trim();
  if (!pgpKey.includes("-----BEGIN PGP PUBLIC KEY BLOCK-----")) {
    setStatus("win2-status", "Paste your ASCII armored PGP public key block.", "error");
    return;
  }
  if (!signed) {
    setStatus("win2-status", "Paste the PGP signed challenge text.", "error");
    return;
  }
  if (!/^https?:\/\/\S+/i.test(proofUrl)) {
    setStatus("win2-status", "Paste the https:// or http:// URL where your signed proof is posted.", "error");
    return;
  }
  setStatus("win2-status", "", "");
  showStep(3);
});

$("btn-back-3").addEventListener("click", () => showStep(2));
$("btn-back-4").addEventListener("click", () => showStep(3));

function buildPacket() {
  const handle = $("app-handle").value.trim();
  const arbiterPubkey = pubkey();
  const pgpKey = $("pgp-public-key").value.trim();
  const signed = $("pgp-signed-challenge").value.trim();
  const proofUrl = $("proof-url").value.trim();
  if (!handle) throw new Error("HANDLE_REQUIRED");
  if (!/^[0-9a-f]{64}$/.test(arbiterPubkey)) throw new Error("ARBITER_PUBKEY_REQUIRED");
  if (!pgpKey.includes("-----BEGIN PGP PUBLIC KEY BLOCK-----")) throw new Error("PGP_PUBLIC_KEY_REQUIRED");
  if (!signed) throw new Error("PGP_SIGNED_CHALLENGE_REQUIRED");
  if (!/^https?:\/\/\S+/i.test(proofUrl)) throw new Error("PUBLIC_PROOF_URL_REQUIRED");
  return {
    format: APPLICATION_FORMAT,
    submittedAt: new Date().toISOString(),
    handle,
    npub: $("app-npub").value.trim(),
    arbiterPubkey,
    contact: {
      matrix: $("proof-matrix").value.trim(),
      x: $("proof-x").value.trim(),
      telegram: $("proof-telegram").value.trim(),
      signal: $("proof-signal").value.trim()
    },
    proofLinks: {
      stasherNews: $("proof-stasher").value.trim(),
      moneroResearchLab: $("proof-mrl").value.trim(),
      github: $("proof-github").value.trim(),
      site: $("proof-site").value.trim()
    },
    statement: $("app-statement").value.trim(),
    pgp: {
      publicKeyArmored: pgpKey,
      signedChallenge: signed,
      challenge: { text: challengeText(), date: state.date },
      proofUrl
    }
  };
}

$("btn-build-packet").addEventListener("click", () => {
  try {
    const packet = buildPacket();
    state.packet = packet;
    try { localStorage.setItem(APPLICATION_STORAGE_KEY, JSON.stringify(packet)); } catch (_) {}
    $("packet-output").textContent = JSON.stringify(packet, null, 2);
    $("btn-copy-packet").disabled = false;
    $("btn-download-packet").disabled = false;
    $("wiz-tab-4").disabled = false;
    const issueTitle = encodeURIComponent("Arbiter Application: " + packet.handle);
    const mdBody = "```json\n" + JSON.stringify(packet, null, 2) + "\n```";
    $("btn-open-issue").href = mdBody.length <= 5500
      ? "https://github.com/expatri0tic/MoneroSouk/issues/new?title=" + issueTitle + "&body=" + encodeURIComponent(mdBody)
      : "https://github.com/expatri0tic/MoneroSouk/issues/new?title=" + issueTitle;
    setStatus("submit-status", "Packet ready. Click Submit on GitHub Issues (or Copy JSON and paste it).", "ok");
    showStep(4);
  } catch (err) {
    state.packet = null;
    $("btn-copy-packet").disabled = true;
    $("btn-download-packet").disabled = true;
    setStatus("packet-status", "Packet incomplete: " + String(err?.message || err), "error");
  }
});

$("btn-copy-packet").addEventListener("click", async () => {
  if (!state.packet) return;
  try {
    await navigator.clipboard.writeText(JSON.stringify(state.packet, null, 2));
    setStatus("submit-status", "Application JSON copied to clipboard.", "ok");
  } catch (_) {
    setStatus("submit-status", "Clipboard access unavailable. Select and copy the JSON below.", "error");
  }
});

$("btn-download-packet").addEventListener("click", () => {
  if (!state.packet) return;
  downloadText("monerosouk-arbiter-application.json", JSON.stringify(state.packet, null, 2) + "\n");
  setStatus("submit-status", "Downloaded monerosouk-arbiter-application.json.", "ok");
});

refreshChallenge();
