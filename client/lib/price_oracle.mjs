export const ORACLE_CACHE_MS = 120_000;
export const PRICE_BAND_BPS = 500;
export const MAX_FX_AGE_MS = 7 * 86_400_000;
export const PRICE_ENDPOINTS = Object.freeze({
  coingecko: "https://api.coingecko.com/api/v3/simple/price?ids=monero&vs_currencies=usd",
  coinpaprika: "https://api.coinpaprika.com/v1/tickers/xmr-monero?quotes=USD",
  coinlore: "https://api.coinlore.net/api/ticker/?id=28",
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

export function parseCoinPaprika(data) {
  return validPrice(data && data.quotes && data.quotes.USD ? data.quotes.USD.price : null);
}

export function parseCoinLore(data) {
  const row = Array.isArray(data) ? data.find((x) => x && String(x.symbol || "").toUpperCase() === "XMR") || data[0] : data;
  return validPrice(row ? row.price_usd : null);
}

export function medianPrice(values = []) {
  const nums = values.map(Number).filter((n) => Number.isFinite(n) && n > 0).sort((a, b) => a - b);
  if (!nums.length) return null;
  const mid = Math.floor(nums.length / 2);
  return nums.length % 2 ? nums[mid] : (nums[mid - 1] + nums[mid]) / 2;
}

export function selectSpotPrice(responses = [], { referencePrice = null } = {}) {
  const valid = (Array.isArray(responses) ? responses : [])
    .filter((r) => r && validPrice(r.price) != null)
    .map((r) => ({ source: String(r.source), price: validPrice(r.price) }));
  if (!valid.length) return { ok: false, reason: "NO_PRICE_FEED", responses: [] };
  const band = 1 + PRICE_BAND_BPS / 10_000;
  if (valid.length === 1) {
    const ref = validPrice(referencePrice);
    if (ref != null) {
      const ratio = valid[0].price > ref ? valid[0].price / ref : ref / valid[0].price;
      if (ratio > band) {
        return { ok: false, reason: "SINGLE_FEED_OUT_OF_BAND", responses: valid };
      }
    }
    return { ok: true, price: valid[0].price, sources: [valid[0].source], method: "single", responses: valid };
  }

  const sorted = [...valid].sort((a, b) => a.price - b.price);
  const relSpread = (arr) => (arr.length < 2 ? Infinity : (arr[arr.length - 1].price - arr[0].price) / arr[0].price);
  let best = [];
  for (let i = 0; i < sorted.length; i++) {
    let j = i;
    while (j + 1 < sorted.length && sorted[j + 1].price <= sorted[i].price * band) j++;
    const cluster = sorted.slice(i, j + 1);
    if (cluster.length > best.length || (cluster.length === best.length && cluster.length >= 2 && relSpread(cluster) < relSpread(best))) {
      best = cluster;
    }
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

async function fetchJson(fetchImpl, url, timeoutMs = 8000) {
  const ctrl = typeof AbortController === "function" ? new AbortController() : null;
  const timer = ctrl ? setTimeout(() => ctrl.abort(new Error("FETCH_TIMEOUT")), timeoutMs) : null;
  if (timer && typeof timer.unref === "function") timer.unref();
  try {
    const opts = ctrl ? { cache: "no-store", signal: ctrl.signal } : { cache: "no-store" };
    const res = await fetchImpl(url, opts);
    if (res && res.ok === false) throw new Error(`HTTP_${res.status || "ERR"}`);
    return await res.json();
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function fetchPriceFeeds(fetchImpl = globalThis.fetch) {
  const feeds = [
    ["coingecko", PRICE_ENDPOINTS.coingecko, parseCoinGecko],
    ["coinpaprika", PRICE_ENDPOINTS.coinpaprika, parseCoinPaprika],
    ["coinlore", PRICE_ENDPOINTS.coinlore, parseCoinLore]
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

export async function fetchUsdRates(fetchImpl = globalThis.fetch, now = Date.now()) {
  const sources = [
    ["jsdelivr", PRICE_ENDPOINTS.fxPrimary],
    ["pages.dev", PRICE_ENDPOINTS.fxFallback]
  ];
  const errors = [];
  const stamp = Number(now);
  for (const [source, url] of sources) {
    try {
      const data = await fetchJson(fetchImpl, url);
      if (!data || !data.usd || typeof data.usd !== "object") throw new Error("BAD_FX_PAYLOAD");
      if (data.date != null) {
        const ds = String(data.date).trim();
        if (!/^\d{4}-\d{2}-\d{2}$/.test(ds)) throw new Error("BAD_FX_DATE");
        const dateMs = Date.parse(`${ds}T00:00:00Z`);
        if (!Number.isFinite(dateMs)) throw new Error("BAD_FX_DATE");
        if (stamp >= Date.UTC(2025, 0, 1) && stamp - dateMs > MAX_FX_AGE_MS) {
          throw new Error("STALE_FX_DATE");
        }
      }
      return { ok: true, source, date: data.date || null, rates: data.usd, errors };
    } catch (err) {
      errors.push({ source, error: String(err && err.message ? err.message : err) });
    }
  }
  return { ok: false, source: null, date: null, rates: null, errors };
}

export async function fetchPriceOracle({ fetchImpl = globalThis.fetch, now = Date.now(), referencePrice = null } = {}) {
  const stamp = Number(now);
  const [feeds, fx] = await Promise.all([
    fetchPriceFeeds(fetchImpl),
    fetchUsdRates(fetchImpl, stamp)
  ]);
  const spot = selectSpotPrice(feeds, { referencePrice });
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
  if (code === "USD" || code === "USDT" || code === "USDC") {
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
  const prevRef = cache.value && cache.value.ok ? cache.value.xmrUsd : null;
  const p = fetchPriceOracle({ fetchImpl, now: stamp, referencePrice: prevRef }).then((value) => {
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
