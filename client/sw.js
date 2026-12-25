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
const ASSET_HASHES = /* ASSET_HASHES_START */{"_headers":"6764cff5ca778663c3f43238ba0f2dd6994fde4897099a1ca2e63987725311ab","app.js":"93889894340ad6c1a62402597189e5d848448f30ae6b56f326936f5f96a4508b","data/rails.json":"297e9817562c8c6af4179ba17315ad4e5346d5f8ce19691a1a56e8ff7aa924e9","i18n/ar.json":"28413c4cd926bb65c3100ca7ab51a9e05bd7100cae60a5c948d2c4d94d9c6bc4","i18n/bn.json":"d16a345e94bc4d3e0089317c12a04c5341e9cf192c52d68d08a8441401f9e0a4","i18n/de.json":"8f9095eea726af2b35deb2e7cd77a66b7cb3d0583a80656d5f1b213da08ca5e2","i18n/en.json":"5bd6778832babd5773c7a92bd0c758b65eedb5a701b952dc926e6f5560c35994","i18n/es.json":"7894907454821d9c23151e2e174e966f80c911e6bd5919a7080984b1480339ff","i18n/fa.json":"ce241731c6e6c22f3a1aa6bdaef786a45297c72c112719cbbb785f361d7e9389","i18n/fr.json":"6f6dd0ec333f3d50a76048f7d41bd50e12aa16680ee89937b952b0b6aeef6ba7","i18n/ha.json":"6dc8dd080f438040ee97ec7e47e380a738a863efc3f90118f8f524813cded0d9","i18n/hi.json":"5330af7ef4f5180de6985dd4c2982c44eca5d7f9dd5b9b48509921c8226ce6f3","i18n/id.json":"0c5f734ea4172d225893eece59aa48c6e38b64e43d445d60c161dfc4c2d54976","i18n/ja.json":"03ef7bdd91d4f8dbd91190a50e757729b39b7fb8ff27968e4a16e3f97e50c932","i18n/ko.json":"fe2bcdee1dc9c3b8b4324c096de4758c6b6c02c5001fbb5b306f6777b144cf24","i18n/mr.json":"45ce071b684ad0dbd1e1b61e6925c2ba360ea58b97c595590b5c73b3248d9cd0","i18n/pa.json":"4b64883e41e42b5fda004410b86d7bb20aa1660c3af21cf9f4dfe07c56df772d","i18n/pcm.json":"68234f8509dea2eca144d5b0f2cb2ddc85a14550de83afcb5fa7eb8bb5e69ee9","i18n/pt.json":"aec2ac634e5c178e43bee2cd4e63a77c6037b421c3fb7af8c85cad28deaab47f","i18n/ru.json":"632b7a315c7da1c1cfc7349a1e163e4613710536d807c976df435e81146f6056","i18n/sw.json":"31ae55a939035934e7a029e2685056a5726b4e35f1a16fe24662dc09bd7ca7a5","i18n/ta.json":"13e1e1b20ccf6132da4d2989481b27e56d488d281c5d141c5dd1244632a08a0a","i18n/te.json":"aa3a2a2e47731fc570bcc70f17320cd3c894997a24f749ac5e52e77e40fa15c5","i18n/th.json":"704af52281e15dd717b29bc65ee202e661323ce1a34aeb11b49d11388b6bafad","i18n/tl.json":"a243670d31d45b0b6b90d774d463f4ccc64171ea8f113f427d1b75caeecfb295","i18n/tr.json":"5b82435b071d3d7faa95a1e2c05a63284907d26f62b108ba9ebebf05e350f598","i18n/ur.json":"13f2b7c0829c6bcdfbeca73a66b1c14c2ac60c6c8f7845db50fd6c1b4305dc87","i18n/vi.json":"11ec0e2c009d25fc69c03c19276b00b7c1b42bfae25e0db95c8f2e6e38396fd3","i18n/zh.json":"6f5754f70abc1424565867259c5c6d5f3ce28cec4e2ff76c38b4c70d9956c891","index.html":"67efa2617d2e7514d05c89c966bc3a9de62313cb2b67a41d16554c7f1bceddc4","lib/arbiter_auth.mjs":"72c6c0d3fa3fc1e85350b72d1193c1a231863b9e3e018a00742fd258b97df177","lib/arbiter_desk.mjs":"d700b5916a9853c5e257db25655c1a84726e81523fe5ba3df2d875573163965a","lib/arbiter_portal.mjs":"cedc90c87e1964b446ebeb6855709ab665314fbd4cf398363cf6b6975062bb16","lib/arbiter_qr.mjs":"deba3122fd4eb7a1ef9ca031773b3fdf7220da539ce43ed84a22c6e03ae56b6f","lib/badges.mjs":"7065fa0476c7f2f71cf3460638470e348a9956769e8b387f1beb9d9f3726f09a","lib/chain_sync.mjs":"8e0a340f2bf122269124f6cb38bee8bab2332b1ef56d4f2888cf62b5f8ddd407","lib/ed25519.mjs":"de1a72a002eef9290963abdb406b1af6c65c396da77549c4c977a1c81e7b843a","lib/identity.mjs":"b668a41c36efbc7924085fe5dd150e1e221b744f2f23337e586f10c265eb8995","lib/maker_desk.mjs":"2a7484395d0f0009d0ed75e87983c2c83934ae85cf85f22eb4f0f0433307e3bf","lib/monero_scan.mjs":"afe7f6c718e5fc32d03064e4dc79f5ce6c8a4cf4d4162f51f7fb9c52e76eee27","lib/nip44.mjs":"d1e9d78c6f31e4b23c915de0e72cbcd25cc91322baf8c71c6bfdf54af722549a","lib/node_pools.mjs":"4433148d645a33cb2e29251daf6e746eeac9430182f09f4d77222c9877d59d3a","lib/nostr_client.mjs":"75b84fe455cf1676173a8e72c96c6658a191f5056a642e325d90108bab26fab7","lib/nostr_transport.mjs":"71504aab1c4742bdd92bed11ca8d609ee274947a401996be76aa1232adf81cc6","lib/price_oracle.mjs":"049d3d831176c930eae37d81d4ac6889ad89787d7b3d259110e7b42891592879","lib/protocol.mjs":"b44c8d3e53b7e8b8ffb524d5f7a15eee15a671066799c9732db5999b1c91ab9c","lib/receipt.mjs":"cd78dc469dcc4d604291f0937fd85bc866bfce19e201da31235d185fbb0ffd4b","lib/rpc_guard.mjs":"ca89c85fc9deeb5bbc850435387e493878f5608fa3d227aec536c8fc09bc1afb","lib/rtl.mjs":"465893a99c73a1145b722a07fcbbf6155c2a0c6916ba0ccf4a1172e9980b3af6","lib/seed_backup.mjs":"dc00ace4938df69f2656ae58af70bb365c11d36d6331f304aa699c1f00a91cc1","lib/signer_abi.mjs":"6d10856d44a846962f385181133c7d01ebfe9b3c3b5f38be02ee7249aa7d0473","lib/storage_idb.mjs":"bde5a03b87b9b394091ede8b7d45f593ffee99ff8d8099f85a2170fbfd0ad654","lib/trade_chat.mjs":"4a3bf89777a94ffca89f0e916fa424ef7760c7f1c2e20e9b7160a9fc8db2a891","lib/trade_room.mjs":"a75f7683bc2e8560d812eff34a29ff2ab8ee0ab5c699960fe95d1c92b8cc9a21","lib/wasm_signer_runtime.mjs":"ae2702b1b47f9ecfde8e587966e287ee6d6d538671eae2df2f818147b3014c03","lib/watermark.mjs":"e978dd7835934c59ef9dede6932eab1e9a44080980e1209c9f415a3cb22de896","manifest.webmanifest":"9d8b7babcaed03dc5b0b01fad6da7b4d844448e13de81a1a21c014c964a4fc85","monero_2of3.wasm":"a6506a9129f27c2f09aa02b0bd715cc9b55d05b04416b53e146169a972894a2a","styles.css":"84d38453566933cf4db385fb418d25be727d2f5d5fc3fd13fe30622685467297","vault-worker.js":"290b399dfa9a85daaf3993b12ec742a4382330c7c00c4cc50753ab2a067c2886"}/* ASSET_HASHES_END */;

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
