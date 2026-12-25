import { verifyNostrEvent } from "./nostr_transport.mjs";
// Self-custody arbiter auth: NIP-07, NIP-46, encrypted keyfile. No DB, no passwords server.
import { signNostrEvent, NostrRelayClient } from "./nostr_transport.mjs";
import { conversationKeyFromSigner, encrypt as nip44Encrypt, decrypt as nip44Decrypt } from "./nip44.mjs";

export const KEYFILE_FORMAT = "monerosouk-arbiter-keyfile-v1";
export const KEYFILE_FILENAME = "monerosouk-arbiter-keyfile.json";
export const DEFAULT_ITERATIONS = 210000;
export const NIP46_CONNECT_TIMEOUT = 180000;
export const NIP46_SESSION_STORAGE_KEY = "monerosouk_nip46_session_v1";

const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_GENERATORS = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const te = new TextEncoder();
const td = new TextDecoder();

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
  return out;
}

function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("BAD_HEX");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function randomBytes(n) {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return b;
}

function randomHex(n = 32) {
  return bytesToHex(randomBytes(n));
}

function base64ToBytes(b64) {
  const bin = globalThis.atob(String(b64 || ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function nip04Decrypt(content, sharedHex) {
  const [ctB64, ivB64] = String(content || "").split("?iv=");
  if (!ctB64 || !ivB64) throw new Error("BAD_NIP04");
  const key = await globalThis.crypto.subtle.importKey("raw", hexToBytes(sharedHex), { name: "AES-CBC" }, false, ["decrypt"]);
  const clear = await globalThis.crypto.subtle.decrypt({ name: "AES-CBC", iv: base64ToBytes(ivB64) }, key, base64ToBytes(ctB64));
  return td.decode(new Uint8Array(clear));
}

function bech32Polymod(values) {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= BECH32_GENERATORS[i];
  }
  return chk;
}

function bech32HrpExpand(hrp) {
  const out = [];
  for (const c of hrp) out.push(c.charCodeAt(0) >>> 5);
  out.push(0);
  for (const c of hrp) out.push(c.charCodeAt(0) & 31);
  return out;
}

export function decodeNpub(npub) {
  const value = String(npub || "").trim().toLowerCase();
  const pos = value.lastIndexOf("1");
  if (pos < 1 || pos + 7 > value.length) throw new Error("BAD_NPUB");
  const hrp = value.slice(0, pos);
  if (hrp !== "npub") throw new Error("BAD_NPUB_PREFIX");
  const data = [];
  for (const ch of value.slice(pos + 1)) {
    const idx = BECH32_CHARSET.indexOf(ch);
    if (idx < 0) throw new Error("BAD_NPUB_CHAR");
    data.push(idx);
  }
  if (bech32Polymod([...bech32HrpExpand(hrp), ...data]) !== 1) throw new Error("BAD_NPUB_CHECKSUM");
  const bytes = [];
  let acc = 0;
  let bits = 0;
  for (const v of data.slice(0, -6)) {
    acc = (acc << 5) | v;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      bytes.push((acc >>> bits) & 255);
    }
  }
  if (bytes.length !== 32) throw new Error("BAD_NPUB_LENGTH");
  return bytesToHex(Uint8Array.from(bytes));
}

async function deriveKeyBytes(passphrase, salt, iterations) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error("WEBCRYPTO_UNAVAILABLE");
  const base = await subtle.importKey("raw", te.encode(String(passphrase || "")), "PBKDF2", false, ["deriveKey"]);
  return subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

function assertKeyfileShape(k) {
  if (!k || typeof k !== "object") throw new Error("BAD_KEYFILE");
  if (k.format !== KEYFILE_FORMAT || k.version !== 1) throw new Error("UNSUPPORTED_KEYFILE");
  if (k.kdf !== "PBKDF2-SHA256" || k.cipher !== "AES-256-GCM") throw new Error("UNSUPPORTED_KEYFILE");
  if (!/^[0-9a-f]{64}$/i.test(String(k.pubkey || ""))) throw new Error("BAD_KEYFILE_PUBKEY");
  if (!Number.isInteger(k.iterations) || k.iterations < 10000 || k.iterations > 1000000) {
    throw new Error("BAD_KEYFILE_ITERATIONS");
  }
  const saltStr = String(k.salt || "");
  const ivStr = String(k.iv || "");
  const ctStr = String(k.ciphertext || "");
  if (
    saltStr.length > 128 || ivStr.length > 64 || ctStr.length > 512 ||
    !/^[0-9a-f]+$/i.test(saltStr) || !/^[0-9a-f]+$/i.test(ivStr) || !/^[0-9a-f]+$/i.test(ctStr)
  ) {
    throw new Error("BAD_KEYFILE_CIPHERTEXT");
  }
}

export async function generateArbiterKeyfile({
  passphrase,
  secretHex,
  derivePubkey,
  handle = "",
  iterations = DEFAULT_ITERATIONS,
  now = Date.now()
}) {
  if (typeof passphrase !== "string" || passphrase.length < 8) throw new Error("KEYFILE_PASSPHRASE_TOO_SHORT");
  if (typeof derivePubkey !== "function") throw new Error("DERIVE_PUBKEY_REQUIRED");
  if (secretHex !== undefined && !/^[0-9a-f]{64}$/i.test(String(secretHex))) throw new Error("BAD_ARBITER_SECRET");
  const skHex = secretHex ? String(secretHex).toLowerCase() : randomHex(32);
  const pubkey = String(await derivePubkey(skHex)).toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(pubkey)) throw new Error("BAD_ARBITER_PUBKEY");
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = await deriveKeyBytes(passphrase, salt, iterations);
  const plain = te.encode(JSON.stringify({ secretHex: skHex, handle: String(handle || "") }));
  const ct = await globalThis.crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plain);
  return {
    format: KEYFILE_FORMAT,
    version: 1,
    created_at: new Date(Number(now) || Date.now()).toISOString(),
    pubkey,
    kdf: "PBKDF2-SHA256",
    iterations,
    cipher: "AES-256-GCM",
    salt: bytesToHex(salt),
    iv: bytesToHex(iv),
    ciphertext: bytesToHex(new Uint8Array(ct))
  };
}

export async function unlockArbiterKeyfile(keyfile, passphrase, derivePubkey) {
  const k = typeof keyfile === "string" ? JSON.parse(keyfile) : keyfile;
  assertKeyfileShape(k);
  if (typeof passphrase !== "string" || !passphrase) throw new Error("KEYFILE_PASSPHRASE_REQUIRED");
  if (typeof derivePubkey !== "function") throw new Error("DERIVE_PUBKEY_REQUIRED");
  const salt = hexToBytes(k.salt);
  const iv = hexToBytes(k.iv);
  const key = await deriveKeyBytes(passphrase, salt, k.iterations);
  let plain;
  try {
    plain = await globalThis.crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, hexToBytes(k.ciphertext));
  } catch (_) {
    throw new Error("KEYFILE_BAD_PASSPHRASE");
  }
  let payload;
  try {
    payload = JSON.parse(td.decode(new Uint8Array(plain)));
  } catch (_) {
    throw new Error("BAD_KEYFILE_PLAINTEXT");
  }
  if (!/^[0-9a-f]{64}$/i.test(String(payload.secretHex || ""))) throw new Error("BAD_KEYFILE_SECRET");
  const secretHex = String(payload.secretHex).toLowerCase();
  const pubkey = String(await derivePubkey(secretHex)).toLowerCase();
  if (pubkey !== String(k.pubkey).toLowerCase()) throw new Error("KEYFILE_PUBKEY_MISMATCH");
  return { secretHex, pubkey, handle: String(payload.handle || "") };
}

export function arbiterKeyfileJson(keyfile) {
  return JSON.stringify(keyfile, null, 2) + "\n";
}

export async function createKeyfileSigner({ keyfile, passphrase, signer, derivePubkey }) {
  if (typeof signer !== "function") throw new Error("SIGNER_REQUIRED");
  const unlocked = await unlockArbiterKeyfile(keyfile, passphrase, derivePubkey);
  const secretHex = unlocked.secretHex;
  return {
    mode: "keyfile",
    pubkey: unlocked.pubkey,
    handle: unlocked.handle,
    async signEvent(event) {
      return signNostrEvent({ event: { ...event }, skHex: secretHex, signer });
    },
    async signDigest(msgHex) {
      const aux = new Uint8Array(32);
      crypto.getRandomValues(aux);
      const auxHex = Array.from(aux, (b) => b.toString(16).padStart(2, "0")).join("");
      const res = await signer("BIP340_SIGN", { skHex: secretHex, msgHex: String(msgHex || "").toLowerCase(), auxHex });
      if (!res || !res.sigHex) throw new Error("KEYFILE_SIGN_DIGEST_FAILED");
      return res.sigHex;
    },
    async nip44Encrypt(peerPubHex, plaintext) {
      const ck = await conversationKeyFromSigner({ skHex: secretHex, peerPubHex, signer });
      return nip44Encrypt(plaintext, ck);
    },
    async nip44Decrypt(peerPubHex, ciphertext) {
      const ck = await conversationKeyFromSigner({ skHex: secretHex, peerPubHex, signer });
      return nip44Decrypt(ciphertext, ck);
    },
    close() {}
  };
}

export async function createNip07Signer(nostr = globalThis.nostr || globalThis.window?.nostr) {
  if (!nostr || typeof nostr.getPublicKey !== "function" || typeof nostr.signEvent !== "function") {
    throw new Error("NIP07_UNAVAILABLE");
  }
  const pubkey = String(await nostr.getPublicKey()).toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(pubkey)) throw new Error("NIP07_BAD_PUBKEY");
  function nip44Methods() {
    if (nostr.nip44 && typeof nostr.nip44.encrypt === "function" && typeof nostr.nip44.decrypt === "function") {
      return { encrypt: nostr.nip44.encrypt.bind(nostr.nip44), decrypt: nostr.nip44.decrypt.bind(nostr.nip44) };
    }
    if (typeof nostr.nip44Encrypt === "function" && typeof nostr.nip44Decrypt === "function") {
      return { encrypt: nostr.nip44Encrypt.bind(nostr), decrypt: nostr.nip44Decrypt.bind(nostr) };
    }
    throw new Error("NIP07_NIP44_UNAVAILABLE");
  }
  return {
    mode: "nip07",
    pubkey,
    async signEvent(event) {
      const signed = await nostr.signEvent({ ...event });
      if (!signed || !signed.id || !signed.sig) throw new Error("NIP07_SIGN_FAILED");
      return signed;
    },
    async nip44Encrypt(peerPubHex, plaintext) {
      const r = await nip44Methods().encrypt(peerPubHex, plaintext);
      return typeof r === "string" ? r : String(r?.ciphertext || "");
    },
    async nip44Decrypt(peerPubHex, ciphertext) {
      const r = await nip44Methods().decrypt(peerPubHex, ciphertext);
      return typeof r === "string" ? r : String(r?.plaintext || "");
    },
    close() {}
  };
}

export function parseBunkerUri(uri) {
  const m = /^bunker:\/\/([0-9a-f]{64})\/?(?:\?(.*))?$/i.exec(String(uri || "").trim());
  if (!m) throw new Error("BAD_BUNKER_URI");
  const qs = new URLSearchParams(m[2] || "");
  const relays = [...qs.getAll("relay"), ...(qs.get("relays") ? qs.get("relays").split(",") : [])]
    .map((s) => s.trim()).filter(Boolean);
  return {
    remotePubkey: m[1].toLowerCase(),
    relays,
    secret: qs.get("secret") || "",
    perms: (qs.get("perms") || "").split(",").map((s) => s.trim()).filter(Boolean)
  };
}

export function buildNostrConnectUri({ clientPubkey, relays = [], secret = "", perms = [], name = "MoneroSouk Arbiter" }) {
  if (!/^[0-9a-f]{64}$/i.test(String(clientPubkey || ""))) throw new Error("BAD_CLIENT_PUBKEY");
  const qs = new URLSearchParams();
  for (const relay of relays) qs.append("relay", relay);
  if (secret) qs.set("secret", secret);
  if (perms?.length) qs.set("perms", perms.join(","));
  if (name) qs.set("name", name);
  return `nostrconnect://${clientPubkey}?${qs.toString()}`;
}

function parseSignResult(result) {
  if (typeof result === "string") return JSON.parse(result);
  if (result && typeof result === "object") return result;
  throw new Error("NIP46_SIGN_FAILED");
}

export function createNip46Signer({ rpc, pubkey, close = null }) {
  if (typeof rpc !== "function") throw new Error("NIP46_RPC_REQUIRED");
  if (!/^[0-9a-f]{64}$/i.test(String(pubkey || ""))) throw new Error("NIP46_BAD_PUBKEY");
  return {
    mode: "nip46",
    pubkey: String(pubkey).toLowerCase(),
    async signEvent(event) {
      return parseSignResult(await rpc("sign_event", [JSON.stringify(event)]));
    },
    async nip44Encrypt(peerPubHex, plaintext) {
      const r = await rpc("nip44_encrypt", [peerPubHex, plaintext]);
      return typeof r === "string" ? r : String(r?.ciphertext || "");
    },
    async nip44Decrypt(peerPubHex, ciphertext) {
      const r = await rpc("nip44_decrypt", [peerPubHex, ciphertext]);
      return typeof r === "string" ? r : String(r?.plaintext || "");
    },
    async close() {
      if (close) await close();
    }
  };
}

export class Nip46Session {
  constructor({
    signer,
    clientSecretHex = randomHex(32),
    relayClient,
    remotePubkey = null,
    secret = "",
    timeoutMs = 8000
  }) {
    if (typeof signer !== "function") throw new Error("SIGNER_REQUIRED");
    if (!relayClient || typeof relayClient.subscribe !== "function" || typeof relayClient.publish !== "function") {
      throw new Error("NIP46_RELAY_REQUIRED");
    }
    this.signer = signer;
    this.clientSecretHex = clientSecretHex;
    this.relayClient = relayClient;
    this.remotePubkey = remotePubkey ? String(remotePubkey).toLowerCase() : null;
    this.secret = secret ? String(secret) : (this.remotePubkey ? "" : randomHex(16));
    this.timeoutMs = timeoutMs;
    this.pending = new Map();
    this.incomingConnect = null;
    this.unsubscribe = null;
    this.clientPubHex = null;
  }

  async init() {
    this.clientPubHex = String((await this.signer("SECP_XONLY_PUB", { skHex: this.clientSecretHex })).pubHex).toLowerCase();
    this._subscribe();
    return this.clientPubHex;
  }

  _subscribe() {
    if (this.unsubscribe) {
      try { this.unsubscribe(); } catch (_) {}
      this.unsubscribe = null;
    }
    const since = Math.floor(Date.now() / 1000) - 300;
    this.unsubscribe = this.relayClient.subscribe(
      this.clientPubHex,
      (ev) => { void this._onEvent(ev); },
      { filter: { kinds: [24133], "#p": [this.clientPubHex], since, limit: 20 }, subId: `nip46-${this.clientPubHex.slice(0, 10)}`, verifyEvent: (ev) => verifyNostrEvent(ev, this.signer) }
    );
  }

  resume() {
    if (this.clientPubHex) this._subscribe();
  }

  async _conversationKey(peerPubHex) {
    return conversationKeyFromSigner({ skHex: this.clientSecretHex, peerPubHex, signer: this.signer });
  }

  async _decryptEvent(ev, peerPubHex) {
    try {
      const ck = await this._conversationKey(peerPubHex);
      return await nip44Decrypt(ev.content, ck);
    } catch (err44) {
      try {
        const sharedHex = (await this.signer("SECP_ECDH", { skHex: this.clientSecretHex, peerPubHex })).sharedHex;
        return await nip04Decrypt(ev.content, sharedHex);
      } catch (_) {
        throw err44;
      }
    }
  }

  async _onEvent(ev) {
    if (!ev || ev.kind !== 24133 || typeof ev.content !== "string" || ev.content.length > 65536) return;
    if (this.remotePubkey && String(ev.pubkey).toLowerCase() !== this.remotePubkey) return;
    const candidate = String(ev.pubkey || "").toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(candidate)) return;
    try {
      const decoded = await this._decryptEvent(ev, candidate);
      const msg = JSON.parse(decoded);
      if (!this.remotePubkey) {
        const resultStr = typeof msg.result === "string" ? msg.result : "";
        const secretOk = Boolean(this.secret) && (
          resultStr === this.secret ||
          msg.secret === this.secret ||
          msg.params === this.secret ||
          (Array.isArray(msg.params) && msg.params.includes(this.secret))
        );
        if (secretOk) {
          this.remotePubkey = candidate;
          if (this.incomingConnect) {
            const resolve = this.incomingConnect;
            this.incomingConnect = null;
            resolve(candidate);
          }
        }
        return;
      }
      if (msg.id && this.pending.has(msg.id)) {
        const p = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        clearTimeout(p.timer);
        if (msg.error) p.reject(new Error(`NIP46_ERROR:${typeof msg.error === "string" ? msg.error : JSON.stringify(msg.error)}`));
        else p.resolve(msg.result ?? msg);
      }
    } catch (_) {
      // wrong signer key or malformed message
    }
  }

  waitForRemote(timeoutMs = NIP46_CONNECT_TIMEOUT) {
    if (this.remotePubkey) return Promise.resolve(this.remotePubkey);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.incomingConnect === wrapped) this.incomingConnect = null;
        reject(new Error("NIP46_CONNECT_TIMEOUT"));
      }, timeoutMs);
      const wrapped = (pub) => { clearTimeout(timer); resolve(pub); };
      this.incomingConnect = wrapped;
    });
  }

  async request(method, params = [], timeoutMs = this.timeoutMs) {
    if (!this.remotePubkey) throw new Error("NIP46_NOT_CONNECTED");
    const id = randomHex(8);
    const ck = await this._conversationKey(this.remotePubkey);
    const content = await nip44Encrypt(JSON.stringify({ id, method, params }), ck);
    const signed = await signNostrEvent({
      event: { kind: 24133, tags: [["p", this.remotePubkey]], content },
      skHex: this.clientSecretHex,
      signer: this.signer
    });
    const result = new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`NIP46_TIMEOUT:${method}`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
    });
    await this.relayClient.publish(signed);
    return result;
  }

  close() {
    if (this.unsubscribe) this.unsubscribe();
    this.unsubscribe = null;
    for (const p of this.pending.values()) {
      clearTimeout(p.timer);
      p.reject(new Error("NIP46_CLOSED"));
    }
    this.pending.clear();
  }
}

export async function connectNip46Bunker({
  uri,
  signer,
  relays = [],
  relayClient = null,
  WebSocketImpl = globalThis.WebSocket,
  timeoutMs = NIP46_CONNECT_TIMEOUT
}) {
  const parsed = parseBunkerUri(uri);
  const rc = relayClient || new NostrRelayClient({ relays: relays.length ? relays : parsed.relays, WebSocketImpl });
  const session = new Nip46Session({ signer, relayClient: rc, remotePubkey: parsed.remotePubkey, secret: parsed.secret, timeoutMs });
  await session.init();
  const perms = parsed.perms.length ? parsed.perms : ["get_public_key", "sign_event", "nip44_encrypt", "nip44_decrypt"];
  try {
    await session.request("connect", [parsed.remotePubkey, parsed.secret || "", perms], timeoutMs);
    const pubkey = String(await session.request("get_public_key", [], timeoutMs));
    const adapter = createNip46Signer({
      rpc: (method, params) => session.request(method, params),
      pubkey,
      close: () => {
        session.close();
        if (!relayClient && rc.close) rc.close();
      }
    });
    adapter.remotePubkey = parsed.remotePubkey;
    adapter.clientPrivkey = session.clientSecretHex;
    return adapter;
  } catch (err) {
    session.close();
    if (!relayClient && rc.close) rc.close();
    throw err;
  }
}

export async function startNip46Pairing({
  signer,
  relays = [],
  perms = ["get_public_key", "sign_event", "nip44_encrypt", "nip44_decrypt"],
  relayClient = null,
  WebSocketImpl = globalThis.WebSocket,
  timeoutMs = NIP46_CONNECT_TIMEOUT,
  onStatus = null
}) {
  const clientSecretHex = randomHex(32);
  const rc = relayClient || new NostrRelayClient({ relays, WebSocketImpl });
  const secret = randomHex(16);
  const session = new Nip46Session({ signer, clientSecretHex, relayClient: rc, secret, timeoutMs });
  const clientPubHex = await session.init();
  const uri = buildNostrConnectUri({ clientPubkey: clientPubHex, relays, secret, perms });
  const signerPromise = (async () => {
    if (typeof onStatus === "function") onStatus("waiting");
    const remoteSignerPubkey = await session.waitForRemote(timeoutMs);
    session.remotePubkey = remoteSignerPubkey;
    if (typeof onStatus === "function") onStatus("fetching");
    const pubkey = String(await session.request("get_public_key", [], Math.max(timeoutMs, 30000)));
    const adapter = createNip46Signer({
      rpc: (method, params) => session.request(method, params),
      pubkey,
      close: () => {
        session.close();
        if (!relayClient && rc.close) rc.close();
      }
    });
    adapter.remotePubkey = remoteSignerPubkey;
    adapter.clientPrivkey = clientSecretHex;
    if (typeof onStatus === "function") onStatus("connected", { pubkey, remoteSignerPubkey });
    return adapter;
  })();
  return {
    uri,
    clientPubHex,
    clientPrivkey: clientSecretHex,
    signerPromise,
    checkConnection() { session.resume(); },
    close() {
      session.close();
      if (!relayClient && rc.close) rc.close();
    }
  };
}

export function saveNip46Session(session) {
  if (!session || !/^[0-9a-f]{64}$/i.test(String(session.clientPrivkey || ""))) return false;
  if (!/^[0-9a-f]{64}$/i.test(String(session.remoteSignerPubkey || ""))) return false;
  if (!/^[0-9a-f]{64}$/i.test(String(session.userPubkey || ""))) return false;
  const data = {
    clientPrivkey: String(session.clientPrivkey).toLowerCase(),
    remoteSignerPubkey: String(session.remoteSignerPubkey).toLowerCase(),
    userPubkey: String(session.userPubkey).toLowerCase(),
    relays: Array.isArray(session.relays) ? session.relays.map(String) : []
  };
  try {
    const target = globalThis.sessionStorage || globalThis.localStorage;
    target?.setItem(NIP46_SESSION_STORAGE_KEY, JSON.stringify(data));
    if (globalThis.sessionStorage) globalThis.localStorage?.removeItem(NIP46_SESSION_STORAGE_KEY);
  } catch (_) {}
  return true;
}

export function loadNip46Session() {
  try {
    const target = globalThis.sessionStorage || globalThis.localStorage;
    const raw = target?.getItem(NIP46_SESSION_STORAGE_KEY);
    if (!raw) return null;
    const data = JSON.parse(raw);
    if (!/^[0-9a-f]{64}$/i.test(String(data.clientPrivkey || ""))) return null;
    if (!/^[0-9a-f]{64}$/i.test(String(data.remoteSignerPubkey || ""))) return null;
    if (!/^[0-9a-f]{64}$/i.test(String(data.userPubkey || ""))) return null;
    return { ...data, relays: Array.isArray(data.relays) ? data.relays.map(String) : [] };
  } catch (_) { return null; }
}

export function clearNip46Session() {
  try { globalThis.sessionStorage?.removeItem(NIP46_SESSION_STORAGE_KEY); } catch (_) {}
  try { globalThis.localStorage?.removeItem(NIP46_SESSION_STORAGE_KEY); } catch (_) {}
}

export async function restoreNip46Signer({ session, signer, relayClient = null, WebSocketImpl = globalThis.WebSocket }) {
  if (!session || !/^[0-9a-f]{64}$/i.test(String(session.clientPrivkey || ""))) throw new Error("BAD_NIP46_SESSION");
  const relays = Array.isArray(session.relays) ? session.relays : [];
  const rc = relayClient || new NostrRelayClient({ relays, WebSocketImpl });
  const s = new Nip46Session({
    signer,
    clientSecretHex: session.clientPrivkey,
    relayClient: rc,
    remotePubkey: session.remoteSignerPubkey,
    timeoutMs: NIP46_CONNECT_TIMEOUT
  });
  await s.init();
  const adapter = createNip46Signer({
    rpc: (method, params) => s.request(method, params),
    pubkey: session.userPubkey,
    close: () => {
      s.close();
      if (!relayClient && rc.close) rc.close();
    }
  });
  adapter.remotePubkey = String(session.remoteSignerPubkey).toLowerCase();
  adapter.clientPrivkey = String(session.clientPrivkey).toLowerCase();
  return adapter;
}
