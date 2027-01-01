const CACHE = "monerosouk-v0.3.0-beta.5";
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
const ASSET_HASHES = /* ASSET_HASHES_START */{"_headers":"6764cff5ca778663c3f43238ba0f2dd6994fde4897099a1ca2e63987725311ab","app.js":"2d708346dc3ae9a7b29c6209db6ec8cb30d65c8e39018783ce9f11d16f585916","data/rails.json":"6fdc958f92db95bbb97d6b2939776e564485131819fe412abec3ba5772b135c6","i18n/ar.json":"17a44bc9b4c7f942ba0611142731842beeacaf97b0f3c6de7b96dc0412618f79","i18n/bn.json":"a97ee872a0d30b6a8ebadd496ae132313e29db3d8798ce847b409265840b290a","i18n/de.json":"7f0f7819522d77122e1d59ad4125a41884a38042d7e6add7fe80b6fb29e3a826","i18n/en.json":"2c5377226007a00c6d434c10b84f80a210cdad28695dbf1f71f4a49d937b3d0b","i18n/es.json":"f79122cc37693dadf282cc7f6d73a7f7d8e2ea8c788d5e11d245b5d39f8ed6ec","i18n/fa.json":"570bce11a4609efa3f0ac7bb6f3c72ab6556c313d06f6ee522a93508ee4916e9","i18n/fr.json":"24f970292ae781d917c5a9488ac7db1dcb9cc9362897a48c5c4561ec21df26d4","i18n/ha.json":"9a456cd8acb0403e022889094e6cf37a1ed4022f758b91419dcbcd5e5eaddb31","i18n/hi.json":"fab286169349a64130dce1cb5b5477c5624451f43b715f579d5702b3999dc8e1","i18n/id.json":"8db50c479e76f749e5881607e149d34ab4ebb69a322404d435909fe43f5726ec","i18n/ja.json":"db128a805bf3eabd410af70fa1c1bd4c739a8186c3ac4ea143122df442a25080","i18n/ko.json":"f96e9162b64f070f6803831ea5afe4a5afd28993d7ab887c444c00900dc3b0d1","i18n/mr.json":"bdb417c39288a0226ee3f8173ec4f5acd4e89a892bbe648003bae5d484e02b23","i18n/pa.json":"fcd91c369a51863d541806e24d58f346b17dfef1132a188d248bdc1ebbcdff35","i18n/pcm.json":"7c95287a8688e88350307f2603b8d5eee28e9c2aa0aa875799d14ad2284a88d3","i18n/pt.json":"6fee271dc34ccc2344ec222dbcac4f4001d7832cb4e06534a7976e618ca8ab5d","i18n/ru.json":"54e4f611954143fe67d3a83111d510d03805f52915432bc924a81f9bafb31c31","i18n/sw.json":"88894b91185057da1160a2adbabd10f23e3f5720d971324d73649222d15f6707","i18n/ta.json":"179437bbf873005422dca23ceb9247ac17eeb4fe80a7b32d4256fa72ee8f4a3c","i18n/te.json":"d9e399c085c5f3656529b7d765db067bab5964152a03a4f63b6532dc2b21ed84","i18n/th.json":"e4cc844b7aad956272c2841133823501cebf423f7fec53122eb2b4f90dd6efa3","i18n/tl.json":"f631c7b9daa9383fc32e5f113cc8ba85371f8a113635de837486f69ad24ab9c3","i18n/tr.json":"d0d85c3439839cfc17a8138d9650cab7cb73433a9b6de4deba0b3191ddb93f77","i18n/ur.json":"ee805040d36eb3788929996cc445141aa28f0a6ffd117668cc806ceb18b0a91d","i18n/vi.json":"c651be01047da7872a6b8bc03062cd7443e575de8cecca5dba6b758ee5c084cb","i18n/zh.json":"613c9cd2459054fbb21ab91c3db0e23975c83715a8cdeb9e83946b55f2ee27d2","index.html":"176254e791c0f4ed41ff3d24afb8ed62901f0ea931302189796fc6447532e040","lib/arbiter_auth.mjs":"431f2f9a1df30acb5335f0a80f63faa032f8062c342c5c69ccb201824c9de408","lib/arbiter_desk.mjs":"b6f40e5bf7217d6277882fca72584e9e8468fc0dcf0589af40a779c4dab21b1c","lib/arbiter_portal.mjs":"6a1abbe3f44aaeaa6c8ca44014acc5a6843770121c290a827ef33711b6040242","lib/arbiter_qr.mjs":"deba3122fd4eb7a1ef9ca031773b3fdf7220da539ce43ed84a22c6e03ae56b6f","lib/badges.mjs":"6a0fa4ad11f4b72e8a36a493bfdcd993fcac8bbf0e61ce1ae7a9c51efcccc30c","lib/chain_sync.mjs":"44e0bbb28398ac197f41dd99b23641b3130f3d7c34dcc5fcb55a521c0e4049c4","lib/ed25519.mjs":"de1a72a002eef9290963abdb406b1af6c65c396da77549c4c977a1c81e7b843a","lib/identity.mjs":"b668a41c36efbc7924085fe5dd150e1e221b744f2f23337e586f10c265eb8995","lib/maker_desk.mjs":"e67e410e0f4c49c3f3065aba17a321fa9bc727a4b91b098fbd1b58fce0733c9e","lib/monero_scan.mjs":"6ebac21891a1e59db66590bf24506197b8a31892dad7c292844ae84709df89ef","lib/nip44.mjs":"d1e9d78c6f31e4b23c915de0e72cbcd25cc91322baf8c71c6bfdf54af722549a","lib/node_pools.mjs":"4433148d645a33cb2e29251daf6e746eeac9430182f09f4d77222c9877d59d3a","lib/nostr_client.mjs":"34125d24a19330d6af7f6c96946a040b443f316c1986c1006f7045d9be00438a","lib/nostr_transport.mjs":"bbf1420910aca3ed7310083193ff23ed49902576dd72c32d98eb5113da5cf54a","lib/price_oracle.mjs":"5851e366cc9f224a9d33e8181055b4a91df4e4f7528748824d7cb9d7c7ac2a1e","lib/protocol.mjs":"d1d631c70b79495643fa1ce80eb2b70a8ae072873d0667eb56bd93d23b8308b7","lib/receipt.mjs":"93f33d796098316dad8a9e5c9d7997b0d12e2826d41e29e224e9684a9647ef8d","lib/rpc_guard.mjs":"72130ab014b7bf7792c8032dffdc954cdccd6c583dbd8367e637bb6b93ad9222","lib/rtl.mjs":"465893a99c73a1145b722a07fcbbf6155c2a0c6916ba0ccf4a1172e9980b3af6","lib/seed_backup.mjs":"dc00ace4938df69f2656ae58af70bb365c11d36d6331f304aa699c1f00a91cc1","lib/signer_abi.mjs":"a9c499aa930a3cbfed1f7240c763697a7c062b1dad7d9f6030629847dd830d32","lib/storage_idb.mjs":"6e0612738109ee1c7d433ac6816a2d5781f0286807b8c164840b54b33357a209","lib/trade_chat.mjs":"db10de8a26b7cd4036fa5a54682882cd3f11f757140ee9e5a9928d6b62838728","lib/trade_room.mjs":"b473f0ffb979dd11097a2a66d62751298ab920d5658064a9bae86c818bbd6668","lib/wasm_signer_runtime.mjs":"54de12e9e03e9cbf96d1e7ca888eeac495844a0e7cc39be17935236f09a1fcd8","lib/watermark.mjs":"e978dd7835934c59ef9dede6932eab1e9a44080980e1209c9f415a3cb22de896","manifest.webmanifest":"9d8b7babcaed03dc5b0b01fad6da7b4d844448e13de81a1a21c014c964a4fc85","monero_2of3.wasm":"9848bab0b9c49a1831cec8cb3f0b607697959c895647de998809e47eba6805ba","styles.css":"457f26c8ee20ac7016008202a74191ba318efd0415a77f88e490ca19aab7a038","vault-worker.js":"04deef3670eca7c8f1b8c62317f20e9eb826ccbf2a9b894dcd66e2e9b2543811"}/* ASSET_HASHES_END */;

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
  if (e.data === "SKIP_WAITING" && e.source) self.skipWaiting();
});

self.addEventListener("activate", (e) => {
  e.waitUntil((async () => {
    try {
      const keys = await caches.keys();
      await Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)));
    } catch (_) {}
    await self.clients.claim();
  })());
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

      const ownCache = await caches.open(CACHE);
      const cached = (await ownCache.match(e.request, { ignoreSearch: true }))
        || (rel === "index.html" ? await ownCache.match("./index.html") : null);
      if (cached) {
        try {
          return await verifyAssetResponse(rel, cached);
        } catch (_) {
          try { await ownCache.delete(e.request, { ignoreSearch: true }); } catch (_) {}
        }
      }
      const res = await fetch(new Request(e.request, { cache: "no-store" }));
      if (!res || !res.ok) {
        return new Response("Asset unavailable", { status: res ? res.status : 503 });
      }
      const verified = await verifyAssetResponse(rel, res);
      if (CORE_ASSETS.includes(`./${rel}`) || rel === "index.html") {
        try { await ownCache.put(rel === "index.html" ? "./index.html" : `./${rel}`, verified.clone()); } catch (_) {}
      }
      return verified;
    } catch (_) {
      try { if (self.registration) void self.registration.update(); } catch (_) {}
      return new Response("Integrity check failed", { status: 503 });
    }
  })());
});
