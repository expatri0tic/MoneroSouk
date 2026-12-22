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
const ASSET_HASHES = /* ASSET_HASHES_START */{"_headers":"f7b31a2c566e0737b0642791fa7dec6675f9127d10ceed716a7f55e7075b2872","app.js":"c4ac652eefff9fe1f023a8f4d708d55617bc621f315853111c798f6e25b92690","data/rails.json":"686fc9c71ff1271cee5e2c0e65742c3e2099b1c4aa7b7cb3ec0567bb8fa339d7","i18n/en.json":"f8276d41dcf2b4890b18608811cd7c4fe8be15be01adf1a45d9b8cc4605c6cef","index.html":"b279106da323f55588704f5f40ac0b3b731759b63e0e1a5c25d4d77ad244bc29","lib/arbiter_auth.mjs":"20533d9d864c5e283405ba2981c5917a3ebe09cc08119edce70fb26c0f9bc2cc","lib/arbiter_desk.mjs":"ff0df3860cfdea7f8896cfed283927396aa8a3f026fcb4fdd7a753f39c1d7c61","lib/arbiter_portal.mjs":"cedc90c87e1964b446ebeb6855709ab665314fbd4cf398363cf6b6975062bb16","lib/arbiter_qr.mjs":"deba3122fd4eb7a1ef9ca031773b3fdf7220da539ce43ed84a22c6e03ae56b6f","lib/badges.mjs":"7065fa0476c7f2f71cf3460638470e348a9956769e8b387f1beb9d9f3726f09a","lib/chain_sync.mjs":"d6d86c04e6bbc4b4eb9eacba5def39bd9657537a9ae0aef4dd4f06ba0f30b3a1","lib/ed25519.mjs":"de1a72a002eef9290963abdb406b1af6c65c396da77549c4c977a1c81e7b843a","lib/identity.mjs":"158ceaba5935544fcd7c95eebe2887a0d290f96cccf59a8ff21d1eb8cd832224","lib/maker_desk.mjs":"0bc88209bc41d8a68d79162b765cd5d82bc01b7a4f76a79c6a0671f73d8c4b22","lib/monero_scan.mjs":"afe7f6c718e5fc32d03064e4dc79f5ce6c8a4cf4d4162f51f7fb9c52e76eee27","lib/nip44.mjs":"d1e9d78c6f31e4b23c915de0e72cbcd25cc91322baf8c71c6bfdf54af722549a","lib/node_pools.mjs":"4433148d645a33cb2e29251daf6e746eeac9430182f09f4d77222c9877d59d3a","lib/nostr_client.mjs":"f468718d0084a2e78cbecb845d321f0e2b3c51bda6a0209a94612f3894f386cc","lib/nostr_transport.mjs":"b3eaaf75c32cf746116f8142bd47be5ae96d98889843abe7e5b5819a265f653c","lib/price_oracle.mjs":"4d9021742c985277edddd0d76010d80403f87306b1127d69ec046e3e45a4d235","lib/protocol.mjs":"347940b5dc7ce5c4f90ea862e066523e1efdd632100b07057df58338ea99133b","lib/receipt.mjs":"5c599714a3eefdefe9dd4ba9c146475d33232fbced3d949ff2af7c359970726b","lib/rpc_guard.mjs":"ca89c85fc9deeb5bbc850435387e493878f5608fa3d227aec536c8fc09bc1afb","lib/rtl.mjs":"465893a99c73a1145b722a07fcbbf6155c2a0c6916ba0ccf4a1172e9980b3af6","lib/seed_backup.mjs":"dc00ace4938df69f2656ae58af70bb365c11d36d6331f304aa699c1f00a91cc1","lib/signer_abi.mjs":"a68778eaffd2a652dd28f84616b60729ea1a35600d5286fd14e8ef19d07d8056","lib/storage_idb.mjs":"bde5a03b87b9b394091ede8b7d45f593ffee99ff8d8099f85a2170fbfd0ad654","lib/trade_room.mjs":"0a06ba5aad03a64d795bdcdb071e5ca75db6a19e418756ccc82c3fc3823b9a52","lib/wasm_signer_runtime.mjs":"024e98c39ae91c3953e17c4895ad28abcd7c1577d64f1596e012c6509846a59a","lib/watermark.mjs":"0ad679dd7af08c9026b2141e787d5bcc171ba8adec3de5c13d20258d03b4b971","manifest.webmanifest":"4e3bccc269a79fd2fe1693f28a3bdce35ebceda3ae1eea5f28bfe2a5e9053a48","monero_2of3.wasm":"670c0a584d7be2b96b77381d1e4cedf150de6aff04dc6e63853b680342e08485","styles.css":"9ec28634eee7f5b50c09d7617e38a2834e5f5be99f3f2fcd559ddba803d4f9f9","vault-worker.js":"290b399dfa9a85daaf3993b12ec742a4382330c7c00c4cc50753ab2a067c2886"}/* ASSET_HASHES_END */;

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
