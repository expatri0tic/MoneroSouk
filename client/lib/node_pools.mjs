// Curated community mainnet node pools.
// Zero owner/homelab nodes. Lookup Set A and Broadcast Set B are separate
// hosts/operators and must stay disjoint.
import { assertDisjointNodeSets } from "./rpc_guard.mjs";

export const CLEARNET_NODE_SETS = Object.freeze({
  lookup: Object.freeze([
    Object.freeze({
      id: "kernal-mainnet",
      url: "https://mainnet.xmr.kernal.eu:18089",
      operator: "kernal.eu",
      cors: true,
      tor: false
    }),
    Object.freeze({
      id: "sethforprivacy-mainnet",
      url: "https://node.sethforprivacy.com:443",
      operator: "sethforprivacy.com",
      cors: true,
      tor: false
    })
  ]),
  broadcast: Object.freeze([
    Object.freeze({
      id: "monerodevs-mainnet",
      url: "https://node.monerodevs.org:18089",
      operator: "monerodevs.org",
      cors: false,
      noCorsBroadcast: true,
      tor: false
    }),
    Object.freeze({
      id: "cakewallet-mainnet",
      url: "https://xmr-node.cakewallet.com:18081",
      operator: "cakewallet.com",
      cors: true,
      noCorsBroadcast: true,
      tor: false
    })
  ])
});

export const TOR_NODE_SETS = Object.freeze({
  // No verified mainnet .onion nodes yet; Tor Browser uses the clearnet pools over Tor.
  lookup: CLEARNET_NODE_SETS.lookup,
  broadcast: CLEARNET_NODE_SETS.broadcast
});

export function nodeSetsForHost(hostname = "") {
  const host = String(hostname || "").toLowerCase();
  return host.endsWith(".onion") ? TOR_NODE_SETS : CLEARNET_NODE_SETS;
}

export function parseNodeList(value = "") {
  const text = Array.isArray(value) ? value.join("\n") : String(value || "");
  return text.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
}

export function nodeUrls(set = []) {
  return set.map((n) => (typeof n === "string" ? n : n.url));
}

export function lookupUrlsForHost(hostname = "") {
  return nodeUrls(nodeSetsForHost(hostname).lookup);
}

export function broadcastUrlsForHost(hostname = "") {
  return nodeUrls(nodeSetsForHost(hostname).broadcast);
}

export function assertCuratedPoolsDisjoint() {
  for (const pools of [CLEARNET_NODE_SETS, TOR_NODE_SETS]) {
    assertDisjointNodeSets(nodeUrls(pools.lookup), nodeUrls(pools.broadcast));
  }
  return true;
}
