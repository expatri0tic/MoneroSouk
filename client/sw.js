const CACHE = "monerosouk-v0.3.0-beta.1";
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
const ASSET_HASHES = /* ASSET_HASHES_START */{"_headers":"6764cff5ca778663c3f43238ba0f2dd6994fde4897099a1ca2e63987725311ab","app.js":"93889894340ad6c1a62402597189e5d848448f30ae6b56f326936f5f96a4508b","data/rails.json":"297e9817562c8c6af4179ba17315ad4e5346d5f8ce19691a1a56e8ff7aa924e9","i18n/ar.json":"6aa5216cd3e674cc5685ab4fd3fb836e509b9afe1a3dadcbf8c84aafd5b5d614","i18n/bn.json":"4b727a38d403a3fe6e89463f864c6516a9943213e8098171a8fc1324e5aafac9","i18n/de.json":"d6c7f698eb864590f12cac12f6727275e4287baa16bbc05fcba411dff8ddb6cd","i18n/en.json":"abb08c158b7ec4f2968dacfd691044bb321e072af924191cf6f395201956fe0b","i18n/es.json":"220d418eeba8f282ac8fc9ae288072198ae6c2b14b4d625fcdbafc34b0a1e307","i18n/fa.json":"419ae349638fe70d3725ecd579be30b806ff4654761ce4a901a2f99b7703577f","i18n/fr.json":"9e3f574f4c2b269e4cd5e44328b8d1490b08066e01e0fbb5589f019e8b7a1bbe","i18n/ha.json":"af04d6f27142e5d698d968f190027fe0824a97dec091d2c18a035122bbabdfd0","i18n/hi.json":"4cd752f835b81553bc95d8a321a670db321e8e088aab11c3a4a10fbf3ad24aa5","i18n/id.json":"4991146e9869c46b1af5313973d15507a4db7a83de70fe2a8f08dae540d6bd14","i18n/ja.json":"884e26ed3bd36ffeb24ff61095ffee74b04256064d5b68c561c05def86e3367a","i18n/ko.json":"239d59e64e822a8bfbce42c37eb77043bec2b7ff414016d74a6faafc1b610e02","i18n/mr.json":"2b3dabfb26f465831898f96faab0008bb8d33649ceba10e788ec234028e24100","i18n/pa.json":"b4bb025a87e4994fd80c5e50dbed0f45b2c7e84f7e873d8da4eebaa0b9f7ea38","i18n/pcm.json":"b40aac07b9b0e7d3f13e125620eee0ed4c5ff4aa2781b987f99b1da9269894d2","i18n/pt.json":"828b46b9d01ce87d90e44c6c8022801483f5798306db6d8817f764536a26d1ef","i18n/ru.json":"68d2d36f9127ed108c7e013db4107c5ab9494fa6b93a81f1559964cc5a583d7e","i18n/sw.json":"4f4cda284ad7b005227d0e7a693cd013d1c290c5f11679ff27e31a574de013c2","i18n/ta.json":"f3311493df7ba3d223aa071e73120461774184d7f692731d02009923962841c8","i18n/te.json":"06e4f0de3ba70b187b81f82b3f60beb5ff30f3d2bbf2e99f97f736264edcc63e","i18n/th.json":"fa76487a6ba9f177926617e3f73380f2b71abeda64fffb9e817f46640ead1aae","i18n/tl.json":"5bc7dca4fb5e7a3964f70e44f7a04b7fd1352bb5fd1291f7fe6062ca48144689","i18n/tr.json":"4fca4d568d85d3404ab04dfe62b19297c99be0a8d32103ac4f58869fe829094d","i18n/ur.json":"5728da00cc7716b3177f6c58537a3fe61a890ff649e91f101c093f766da2f52c","i18n/vi.json":"1a51d91ecb16a8e714edfb45d0ebe5ad7520894fe39ab46c72932805a6a02a69","i18n/zh.json":"0a2e5d3f8d287087723b3253403b23b422cd9b9252eada50088b1c53bfdcc71d","index.html":"5c1185da319cdaeb6f6e31b7fb18f7c25c4dba5cec59721913c1a04e0f556df2","lib/arbiter_auth.mjs":"72c6c0d3fa3fc1e85350b72d1193c1a231863b9e3e018a00742fd258b97df177","lib/arbiter_desk.mjs":"d700b5916a9853c5e257db25655c1a84726e81523fe5ba3df2d875573163965a","lib/arbiter_portal.mjs":"cedc90c87e1964b446ebeb6855709ab665314fbd4cf398363cf6b6975062bb16","lib/arbiter_qr.mjs":"deba3122fd4eb7a1ef9ca031773b3fdf7220da539ce43ed84a22c6e03ae56b6f","lib/badges.mjs":"7065fa0476c7f2f71cf3460638470e348a9956769e8b387f1beb9d9f3726f09a","lib/chain_sync.mjs":"8e0a340f2bf122269124f6cb38bee8bab2332b1ef56d4f2888cf62b5f8ddd407","lib/ed25519.mjs":"de1a72a002eef9290963abdb406b1af6c65c396da77549c4c977a1c81e7b843a","lib/identity.mjs":"b668a41c36efbc7924085fe5dd150e1e221b744f2f23337e586f10c265eb8995","lib/maker_desk.mjs":"2a7484395d0f0009d0ed75e87983c2c83934ae85cf85f22eb4f0f0433307e3bf","lib/monero_scan.mjs":"afe7f6c718e5fc32d03064e4dc79f5ce6c8a4cf4d4162f51f7fb9c52e76eee27","lib/nip44.mjs":"d1e9d78c6f31e4b23c915de0e72cbcd25cc91322baf8c71c6bfdf54af722549a","lib/node_pools.mjs":"4433148d645a33cb2e29251daf6e746eeac9430182f09f4d77222c9877d59d3a","lib/nostr_client.mjs":"43e0b66cb72c6797fd432b914fd4698ad642dcbf2ebf8008a51d5b79864d76c9","lib/nostr_transport.mjs":"271a86f7f7e0a79c3d6b6334d0514ec6cc631b638c128028cf8fe42862a344ef","lib/price_oracle.mjs":"049d3d831176c930eae37d81d4ac6889ad89787d7b3d259110e7b42891592879","lib/protocol.mjs":"a2b98859a49fcffc8104745fde237f98dc04d0d9c562d7c83d3faf78163cdf96","lib/receipt.mjs":"cd78dc469dcc4d604291f0937fd85bc866bfce19e201da31235d185fbb0ffd4b","lib/rpc_guard.mjs":"ca89c85fc9deeb5bbc850435387e493878f5608fa3d227aec536c8fc09bc1afb","lib/rtl.mjs":"465893a99c73a1145b722a07fcbbf6155c2a0c6916ba0ccf4a1172e9980b3af6","lib/seed_backup.mjs":"dc00ace4938df69f2656ae58af70bb365c11d36d6331f304aa699c1f00a91cc1","lib/signer_abi.mjs":"6d10856d44a846962f385181133c7d01ebfe9b3c3b5f38be02ee7249aa7d0473","lib/storage_idb.mjs":"bde5a03b87b9b394091ede8b7d45f593ffee99ff8d8099f85a2170fbfd0ad654","lib/trade_chat.mjs":"4a3bf89777a94ffca89f0e916fa424ef7760c7f1c2e20e9b7160a9fc8db2a891","lib/trade_room.mjs":"cbaa44523531c26cd80f646e2c465a57c35639a14e6af0020848e7b5f6cc7499","lib/wasm_signer_runtime.mjs":"78e3ba18bbb39cccba97ed3f245f9a698567b6c90768f2d786a3cacff7d050a9","lib/watermark.mjs":"e978dd7835934c59ef9dede6932eab1e9a44080980e1209c9f415a3cb22de896","manifest.webmanifest":"9d8b7babcaed03dc5b0b01fad6da7b4d844448e13de81a1a21c014c964a4fc85","monero_2of3.wasm":"d845fce75fd6175fdbb5c4b8c9fbd4dc4d7d8509752d3482fda5faa5b852024b","styles.css":"84d38453566933cf4db385fb418d25be727d2f5d5fc3fd13fe30622685467297","vault-worker.js":"e819f12b193771caa23a99f0851fe567e85611a17a9eb066994dee3b64652a65"}/* ASSET_HASHES_END */;

async function sha256Hex(buf) {
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

function relForUrl(urlStr) {
  try {
    const u = new URL(urlStr);
    const scope = new URL(self.registration.scope);
    if (u.origin !== scope.origin) return null;
    const decodedPath = decodeURIComponent(u.pathname);
    if (decodedPath.includes("\0") || decodedPath.includes("..") || decodedPath.includes("//")) {
      return "__INVALID_PATH__";
    }
    if (!decodedPath.startsWith(scope.pathname)) return null;
    const rel = decodedPath.slice(scope.pathname.length);
    return !rel || rel === "/" ? "index.html" : rel;
  } catch (_) {
    return "__INVALID_PATH__";
  }
}

async function verifyAssetResponse(rel, res) {
  if (rel === "sw.js") return res;
  const want = rel && Object.prototype.hasOwnProperty.call(ASSET_HASHES, rel) ? ASSET_HASHES[rel] : null;
  if (!want) throw new Error(`SW_UNLISTED_ASSET:${rel || "unknown"}`);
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
      if (rel === "__INVALID_PATH__") {
        return new Response("Invalid asset path", { status: 400 });
      }
      const cached = await caches.match(e.request);
      if (cached) return await verifyAssetResponse(rel, cached);
      const res = await fetch(e.request);
      if (!res || !res.ok) {
        return new Response("Asset unavailable", { status: res ? res.status : 503 });
      }
      return await verifyAssetResponse(rel, res);
    } catch (_) {
      return new Response("Integrity check failed", { status: 503 });
    }
  })());
});
