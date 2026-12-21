// Zero-dependency market oracle: XMR/USD median from 3 feeds + USD/FX fallback.
export const ORACLE_CACHE_MS = 120_000;
export const PRICE_BAND_BPS = 500;
export const PRICE_ENDPOINTS = Object.freeze({
  coingecko: "https://api.coingecko.com/api/v3/simple/price?ids=monero&vs_currencies=usd",
  kraken: "https://api.kraken.com/0/public/Ticker?pair=XMRUSD",
  htx: "https://api.htx.com/market/detail/merged?symbol=xmrusdt",
  fxPrimary: "https://cdn.jsdelivr.net/npm/@fawazahmed0/currency-api@latest/v1/currencies/usd.min.json",
  fxFallback: "https://latest.currency-api.pages.dev/v1/currencies/usd.min.json"
});

function validPrice(value) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? n : null;
}

export function parseCoinGecko(data) {
  return validPrice(data && data.monero ? data.monero.usd : null);
}

export function parseKraken(data) {
  const result = data && data.result && typeof data.result === "object" ? data.result : {};
  for (const row of Object.values(result)) {
    const price = validPrice(row && Array.isArray(row.c) ? row.c[0] : null);
    if (price) return price;
  }
  return null;
}

export function parseHtx(data) {
  return validPrice(data && data.tick ? data.tick.close : null);
}

export function medianPrice(values = []) {
  const nums = values.map(Number).filter((n) => Number.isFinite(n) && n > 0).sort((a, b) => a - b);
  if (!nums.length) return null;
  const mid = Math.floor(nums.length / 2);
  return nums.length % 2 ? nums[mid] : (nums[mid - 1] + nums[mid]) / 2;
}

export function selectSpotPrice(responses = []) {
  const valid = (Array.isArray(responses) ? responses : [])
    .filter((r) => r && validPrice(r.price) != null)
    .map((r) => ({ source: String(r.source), price: validPrice(r.price) }));
  if (!valid.length) return { ok: false, reason: "NO_PRICE_FEED", responses: [] };
  if (valid.length === 1) {
    return { ok: true, price: valid[0].price, sources: [valid[0].source], method: "single", responses: valid };
  }

  const sorted = [...valid].sort((a, b) => a.price - b.price);
  const band = 1 + PRICE_BAND_BPS / 10_000;
  let best = [];
  for (let i = 0; i < sorted.length; i++) {
    let j = i;
    while (j + 1 < sorted.length && sorted[j + 1].price <= sorted[i].price * band) j++;
    const cluster = sorted.slice(i, j + 1);
    if (cluster.length > best.length) best = cluster;
  }
  if (best.length < 2) {
    return { ok: false, reason: "PRICE_DISAGREEMENT", responses: valid };
  }
  const selected = valid.filter((r) => best.includes(r));
  return {
    ok: true,
    price: medianPrice(selected.map((r) => r.price)),
    sources: selected.map((r) => r.source),
    method: "median",
    responses: selected,
    rejected: valid.filter((r) => !best.includes(r))
  };
}

async function fetchJson(fetchImpl, url) {
  const res = await fetchImpl(url, { cache: "no-store" });
  if (res && res.ok === false) throw new Error(`HTTP_${res.status || "ERR"}`);
  return res.json();
}

export async function fetchPriceFeeds(fetchImpl = globalThis.fetch) {
  const feeds = [
    ["coingecko", PRICE_ENDPOINTS.coingecko, parseCoinGecko],
    ["kraken", PRICE_ENDPOINTS.kraken, parseKraken],
    ["htx", PRICE_ENDPOINTS.htx, parseHtx]
  ];
  return Promise.all(feeds.map(async ([source, url, parse]) => {
    try {
      const price = parse(await fetchJson(fetchImpl, url));
      return price ? { source, price } : { source, price: null, error: "BAD_PRICE" };
    } catch (err) {
      return { source, price: null, error: String(err && err.message ? err.message : err) };
    }
  }));
}

export async function fetchUsdRates(fetchImpl = globalThis.fetch) {
  const sources = [
    ["jsdelivr", PRICE_ENDPOINTS.fxPrimary],
    ["pages.dev", PRICE_ENDPOINTS.fxFallback]
  ];
  const errors = [];
  for (const [source, url] of sources) {
    try {
      const data = await fetchJson(fetchImpl, url);
      if (!data || !data.usd || typeof data.usd !== "object") throw new Error("BAD_FX_PAYLOAD");
      return { ok: true, source, date: data.date || null, rates: data.usd, errors };
    } catch (err) {
      errors.push({ source, error: String(err && err.message ? err.message : err) });
    }
  }
  return { ok: false, source: null, date: null, rates: null, errors };
}

export async function fetchPriceOracle({ fetchImpl = globalThis.fetch, now = Date.now() } = {}) {
  const stamp = Number(now);
  const [feeds, fx] = await Promise.all([
    fetchPriceFeeds(fetchImpl),
    fetchUsdRates(fetchImpl)
  ]);
  const spot = selectSpotPrice(feeds);
  const timestamp = new Date(stamp).toISOString();
  if (!spot.ok) {
    return { ok: false, reason: spot.reason, xmrUsd: null, sources: [], method: null, feeds, fx, timestamp, ts: stamp };
  }
  return {
    ok: true,
    xmrUsd: spot.price,
    sources: spot.sources,
    method: spot.method,
    feeds,
    fx,
    timestamp,
    ts: stamp
  };
}

export function rateForCurrency(oracle, currency) {
  if (!oracle || !oracle.ok || !(Number(oracle.xmrUsd) > 0)) return null;
  const code = String(currency || "").toUpperCase();
  if (!code) return null;
  if (code === "USD" || code === "USDT") {
    return { rate: Number(oracle.xmrUsd), sources: [...oracle.sources], fxSource: null, method: oracle.method };
  }
  if (!oracle.fx || !oracle.fx.ok || !oracle.fx.rates) return null;
  const fiatPerUsd = validPrice(oracle.fx.rates[code.toLowerCase()]);
  if (!fiatPerUsd) return null;
  return {
    rate: Number(oracle.xmrUsd) * fiatPerUsd,
    fiatPerUsd,
    sources: [...oracle.sources],
    fxSource: oracle.fx.source,
    method: oracle.method
  };
}

let cache = { at: -Infinity, value: null, promise: null };

export function resetPriceOracleCache() {
  cache = { at: -Infinity, value: null, promise: null };
}

export async function getPriceOracle({ fetchImpl = globalThis.fetch, now = Date.now(), force = false } = {}) {
  const stamp = Number(now);
  if (!force && cache.value && stamp - cache.at < ORACLE_CACHE_MS) {
    return { ...cache.value, cached: true };
  }
  if (!force && cache.promise) return cache.promise;
  const p = fetchPriceOracle({ fetchImpl, now: stamp }).then((value) => {
    cache = { at: stamp, value, promise: null };
    return value;
  }).catch((err) => {
    const value = {
      ok: false,
      reason: "ORACLE_FETCH_FAILED",
      error: String(err && err.message ? err.message : err),
      xmrUsd: null,
      sources: [],
      fx: null,
      timestamp: new Date(stamp).toISOString(),
      ts: stamp
    };
    cache = { at: stamp, value, promise: null };
    return value;
  });
  cache.promise = p;
  return p;
}
