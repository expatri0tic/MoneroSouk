const CACHE = "monerosouk-v2.0.19";
const CORE_ASSETS = [
  "./",
  "./index.html",
  "./styles.css",
  "./app.js",
  "./vault-worker.js",
  "./monero_2of3.wasm",
  "./manifest.webmanifest",
  "./data/rails.json",
  "./lib/ed25519.mjs",
  "./lib/nip44.mjs",
  "./lib/nostr_transport.mjs",
  "./lib/node_pools.mjs",
  "./lib/chain_sync.mjs",
  "./lib/monero_scan.mjs",
  "./lib/signer_abi.mjs",
  "./lib/wasm_signer_runtime.mjs",
  "./lib/trade_room.mjs",
  "./lib/protocol.mjs",
  "./lib/price_oracle.mjs",
  "./lib/nostr_client.mjs",
  "./lib/rpc_guard.mjs",
  "./lib/storage_idb.mjs",
  "./lib/watermark.mjs",
  "./lib/identity.mjs",
  "./lib/receipt.mjs",
  "./lib/badges.mjs",
  "./lib/rtl.mjs",
  "./i18n/en.json"
];
const ASSET_HASHES = /* ASSET_HASHES_START */{"app.js":"62c4b1bf72beb9847c1bf2b92d7aaa2100117f7f33e5c38161cd83242d9cc9fd","data/rails.json":"686fc9c71ff1271cee5e2c0e65742c3e2099b1c4aa7b7cb3ec0567bb8fa339d7","i18n/en.json":"f8276d41dcf2b4890b18608811cd7c4fe8be15be01adf1a45d9b8cc4605c6cef","index.html":"b279106da323f55588704f5f40ac0b3b731759b63e0e1a5c25d4d77ad244bc29","lib/arbiter_auth.mjs":"4b0a4fdffd8c4836068fb6345153fa4450644b0a745d3ab8e1d015fe19fb4517","lib/arbiter_desk.mjs":"e838d460c3012da3e529cf6fa53e79e5b8d0f7e8510f84e63758abc6042c575f","lib/arbiter_portal.mjs":"922f69ccd03f70794da24ec2fe0a982c50945cb03da78921026f18ec35411241","lib/arbiter_qr.mjs":"deba3122fd4eb7a1ef9ca031773b3fdf7220da539ce43ed84a22c6e03ae56b6f","lib/badges.mjs":"7065fa0476c7f2f71cf3460638470e348a9956769e8b387f1beb9d9f3726f09a","lib/chain_sync.mjs":"3b450db1b9296351a9037ed5347f339264064634749e3f52c31b9be4b720bb62","lib/ed25519.mjs":"de1a72a002eef9290963abdb406b1af6c65c396da77549c4c977a1c81e7b843a","lib/identity.mjs":"4e45cb12d92563eac65808e9e95d8c346bd463fbd32c4fa450aeee0f544f69c5","lib/monero_scan.mjs":"c5a48ad2096735bc705afdbc1a30fe0d45f1dcac6b9dc207288009b448378413","lib/nip44.mjs":"4eea63edd40678bc125de00bd4ed69d223ee2b91d9f5091b6a9276b96ee6812e","lib/node_pools.mjs":"4433148d645a33cb2e29251daf6e746eeac9430182f09f4d77222c9877d59d3a","lib/nostr_client.mjs":"02d91931bc1466a25d36a9f259b227ac71077d4b8666ec9b3dd7840763870ffd","lib/nostr_transport.mjs":"277a36f0342c298ef0aca517f291dee9907882bbb2edab4823150b41525ea02a","lib/price_oracle.mjs":"4d9021742c985277edddd0d76010d80403f87306b1127d69ec046e3e45a4d235","lib/protocol.mjs":"a30837dba8f9334ce3d9600ae7c475ed0d23efce35083bd7efc9cd27142bf309","lib/receipt.mjs":"5c599714a3eefdefe9dd4ba9c146475d33232fbced3d949ff2af7c359970726b","lib/rpc_guard.mjs":"ca89c85fc9deeb5bbc850435387e493878f5608fa3d227aec536c8fc09bc1afb","lib/rtl.mjs":"465893a99c73a1145b722a07fcbbf6155c2a0c6916ba0ccf4a1172e9980b3af6","lib/seed_backup.mjs":"55af65970038c13ed2b97f9d79d7407a78aaf6fbe2625c20a89d31d41947b1e7","lib/signer_abi.mjs":"c988cfcd212b4f8db5d70da25e69ec24ff4cc16e318f36b04ded9f832eb59965","lib/storage_idb.mjs":"bde5a03b87b9b394091ede8b7d45f593ffee99ff8d8099f85a2170fbfd0ad654","lib/trade_room.mjs":"e5e70e47b04e529b5e972dd9a69907da17e2da3900889f35dcef1eb1f6520940","lib/wasm_signer_runtime.mjs":"582a7fd76680fd84cc9b0fdbfcf6e25f0188ddb4013df0cd12abeaed052d7c25","lib/watermark.mjs":"0ad679dd7af08c9026b2141e787d5bcc171ba8adec3de5c13d20258d03b4b971","manifest.webmanifest":"4e3bccc269a79fd2fe1693f28a3bdce35ebceda3ae1eea5f28bfe2a5e9053a48","monero_2of3.wasm":"50971188542c3aa8a5f99658d1d7cb22c425a3efcc4659b2f7340fcddbfde349","styles.css":"9ec28634eee7f5b50c09d7617e38a2834e5f5be99f3f2fcd559ddba803d4f9f9","vault-worker.js":"290b399dfa9a85daaf3993b12ec742a4382330c7c00c4cc50753ab2a067c2886"}/* ASSET_HASHES_END */;

async function sha256Hex(buf) {
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

function relForUrl(urlStr) {
  try {
    const u = new URL(urlStr);
    const scope = new URL(self.registration.scope);
    if (u.origin !== scope.origin || !u.pathname.startsWith(scope.pathname)) return null;
    const rel = u.pathname.slice(scope.pathname.length);
    return !rel || rel === "/" ? "index.html" : rel;
  } catch (_) {
    return null;
  }
}

async function verifyAssetResponse(rel, res) {
  const want = rel && ASSET_HASHES[rel];
  if (!want) return res;
  const buf = await res.clone().arrayBuffer();
  const got = await sha256Hex(buf);
  if (got !== want) throw new Error(`SW_INTEGRITY_MISMATCH:${rel}`);
  return res;
}

self.addEventListener("install", (e) => {
  e.waitUntil((async () => {
    const cache = await caches.open(CACHE);
    for (const asset of CORE_ASSETS) {
      const req = new Request(asset, { cache: "no-store" });
      const res = await fetch(req);
      if (!res.ok) throw new Error(`SW_PRECACHE_HTTP_${res.status}:${asset}`);
      const rel = asset === "./" ? "index.html" : asset.replace(/^\.\//, "");
      await verifyAssetResponse(rel, res);
      await cache.put(asset, res);
    }
  })());
});

self.addEventListener("message", (e) => {
  if (e.data === "SKIP_WAITING") self.skipWaiting();
});

self.addEventListener("activate", (e) => {
  e.waitUntil((async () => {
    try {
      const keys = await caches.keys();
      await Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)));
    } catch (_) {}
  })());
  self.clients.claim();
});

self.addEventListener("fetch", (e) => {
  if (e.request.method !== "GET") return;
  const rel = relForUrl(e.request.url);
  if (!rel) return;
  e.respondWith((async () => {
    try {
      const cached = await caches.match(e.request);
      if (cached) return await verifyAssetResponse(rel, cached);
      const res = await fetch(e.request);
      if (res && res.ok) await verifyAssetResponse(rel, res);
      return res;
    } catch (err) {
      if (String(err && err.message || "").startsWith("SW_INTEGRITY_MISMATCH")) {
        return new Response("Integrity check failed", { status: 503 });
      }
      return fetch(e.request);
    }
  })());
});
