const CACHE = "monerosouk-v2.0.20";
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
const ASSET_HASHES = /* ASSET_HASHES_START */{"_headers":"6764cff5ca778663c3f43238ba0f2dd6994fde4897099a1ca2e63987725311ab","app.js":"23a4bdd0eafd10e04b81f4b53df7709d0cb155a1bf738a58b72875113baf18f3","data/rails.json":"85dc4f6966bd1eeaa0f9d8c9268a0e2d19092faed425385d31f75b811effac9f","i18n/ar.json":"51d455467b687754904c93ffbc04b37a849dc1ae13f54384be258525dea92130","i18n/bn.json":"e167e5b31da174d4359d6f42d35453bf82ffbd4ca15b16fa4dc165ff2e37db7b","i18n/de.json":"88303e3f9f75ae6f0205a0898c0474a2095e2886c0a99adebf436f74065ffe29","i18n/en.json":"f8276d41dcf2b4890b18608811cd7c4fe8be15be01adf1a45d9b8cc4605c6cef","i18n/es.json":"2750038120b85a0e765df6aa1417a2f8577b7e6cc0fd9da4d3a0f274ecf40a78","i18n/fa.json":"74948c19b5c2b923534b504696daf62b6f8fcafab8f049f6c1f5200f8bc1e4bb","i18n/fr.json":"91a6677578cad245c8a9c2a8be753e2d478463ff44f3d64d887b07b1e754218c","i18n/ha.json":"6ad48197a4238e093ef27103d2de3b7152cf6d3d769ed52794122abcce3e9b8a","i18n/hi.json":"9941d10a701615f6d7f011e67ac4088dfa17aff76b73fd9f8e2a04b0ce1ecb6c","i18n/id.json":"2d124ec13be82fa9e58d4ba4208cb130fa1527a9c9157c6474b8f3c3a1dbd8fb","i18n/ja.json":"6d54e9e90098cdebaf5399621007a5fadc8fa0ee00ec00f73ede9bfdf52449e2","i18n/ko.json":"229e25270a478544babef0ce99564357995ea157500f2ea9dc81c4ed3e0b9d4d","i18n/mr.json":"074dc2a5483c1db6f3a759b2746be926999583120d4f31e5e5d2f6889bb8ef32","i18n/pa.json":"f0f51b5561cf62428a8791ee95e4dc38122dbe77227540c8435ee67fd94c0851","i18n/pcm.json":"84f2bce5e3bffdab23bdd7cf746431595c1a2a500c9b5b04f6e61ac7eeb5d95d","i18n/pt.json":"4611cbb21e212ece003c557394b8cdd93768a8c62da1e3c5c1f1dcdf5032177c","i18n/ru.json":"f0cde4403321ad35dc47df941ef21dbc9da8ee2fb54d38c27aca3a2ee3663107","i18n/sw.json":"ac7f3e8a5e39faf5b6e20607936a98a1169379bc242081e97a49db2d764ce829","i18n/ta.json":"250b6ddad0e889cfc6472e0efa2b4dbfc77d430c7c9a3a5900a774203364810e","i18n/te.json":"d71d9045a834f31c0267482ed351281dc0347a14eb48bebb0a9d8fa8a8a1276f","i18n/th.json":"f6cb820620275dc855ddde84b5a2560a1f37a82336b9d02f306402369515a2ed","i18n/tl.json":"4685ab554a3779a3bcd2698ef5e878dbb278a6c362b5e645d9709815860c6ff2","i18n/tr.json":"6091982f6274bad4e288fb3a31ede72a77e967aa98a867a30f2dde50cc86bd4a","i18n/ur.json":"87f3040dba35b74ea1ce863cf8e36419e2e96eb9783ab71f2e6e729a062488f6","i18n/vi.json":"360c25576eaea917054b9766b3f7631ccc80386790cf3c7111a7a4dd2b23038f","i18n/zh.json":"b69d2e4603df7be8cf4dd320724b93627c5141b453f0b1c5a68354ea048b44cf","index.html":"90113c84d45dd78ea2a594e808c9c6386c3ba29fec078fcb6cf65f80adf17501","lib/arbiter_auth.mjs":"02b6d5b143c0cfb73e6f53ef21908eed141a64afb01aadb8c1d6466a50cee055","lib/arbiter_desk.mjs":"b1dd2ac79fdd680d2ac154d6480d07e422c90ae69e318c3227f3a884a64a6b8a","lib/arbiter_portal.mjs":"cedc90c87e1964b446ebeb6855709ab665314fbd4cf398363cf6b6975062bb16","lib/arbiter_qr.mjs":"deba3122fd4eb7a1ef9ca031773b3fdf7220da539ce43ed84a22c6e03ae56b6f","lib/badges.mjs":"7065fa0476c7f2f71cf3460638470e348a9956769e8b387f1beb9d9f3726f09a","lib/chain_sync.mjs":"8e0a340f2bf122269124f6cb38bee8bab2332b1ef56d4f2888cf62b5f8ddd407","lib/ed25519.mjs":"de1a72a002eef9290963abdb406b1af6c65c396da77549c4c977a1c81e7b843a","lib/identity.mjs":"158ceaba5935544fcd7c95eebe2887a0d290f96cccf59a8ff21d1eb8cd832224","lib/maker_desk.mjs":"d13cb512e9dcbfc6d33e7afd5601b450a92d4e3d9b8959039ef11347ff3429c6","lib/monero_scan.mjs":"afe7f6c718e5fc32d03064e4dc79f5ce6c8a4cf4d4162f51f7fb9c52e76eee27","lib/nip44.mjs":"d1e9d78c6f31e4b23c915de0e72cbcd25cc91322baf8c71c6bfdf54af722549a","lib/node_pools.mjs":"4433148d645a33cb2e29251daf6e746eeac9430182f09f4d77222c9877d59d3a","lib/nostr_client.mjs":"5f138d9c1649e63ccc892915cddddabee3243490879651be4365bb846bc3b77e","lib/nostr_transport.mjs":"6c4f2e165daa8f7c1b4a7f09ddd09f41de2a82274c5041bf0fdcb0f470117c57","lib/price_oracle.mjs":"049d3d831176c930eae37d81d4ac6889ad89787d7b3d259110e7b42891592879","lib/protocol.mjs":"7119199e180278b33ca48240fb750a5e4f54506b093186251ed0dc7feb7716db","lib/receipt.mjs":"fd1ef0ce76acc187190626b7d594aa2074953d48ab29464b730dcb687e57c81b","lib/rpc_guard.mjs":"ca89c85fc9deeb5bbc850435387e493878f5608fa3d227aec536c8fc09bc1afb","lib/rtl.mjs":"465893a99c73a1145b722a07fcbbf6155c2a0c6916ba0ccf4a1172e9980b3af6","lib/seed_backup.mjs":"dc00ace4938df69f2656ae58af70bb365c11d36d6331f304aa699c1f00a91cc1","lib/signer_abi.mjs":"6d10856d44a846962f385181133c7d01ebfe9b3c3b5f38be02ee7249aa7d0473","lib/storage_idb.mjs":"bde5a03b87b9b394091ede8b7d45f593ffee99ff8d8099f85a2170fbfd0ad654","lib/trade_chat.mjs":"4a3bf89777a94ffca89f0e916fa424ef7760c7f1c2e20e9b7160a9fc8db2a891","lib/trade_room.mjs":"a75f7683bc2e8560d812eff34a29ff2ab8ee0ab5c699960fe95d1c92b8cc9a21","lib/wasm_signer_runtime.mjs":"ae2702b1b47f9ecfde8e587966e287ee6d6d538671eae2df2f818147b3014c03","lib/watermark.mjs":"e978dd7835934c59ef9dede6932eab1e9a44080980e1209c9f415a3cb22de896","manifest.webmanifest":"4e3bccc269a79fd2fe1693f28a3bdce35ebceda3ae1eea5f28bfe2a5e9053a48","monero_2of3.wasm":"a6506a9129f27c2f09aa02b0bd715cc9b55d05b04416b53e146169a972894a2a","styles.css":"cf7f6cb4c50863f4894da9f06ef3c953fe3f10d08ab8e06709274f5b6e4bfc17","vault-worker.js":"290b399dfa9a85daaf3993b12ec742a4382330c7c00c4cc50753ab2a067c2886"}/* ASSET_HASHES_END */;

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
