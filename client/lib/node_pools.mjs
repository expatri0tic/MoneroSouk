// Curated community stagenet node pools.
// Zero owner/homelab nodes. Lookup Set A and Broadcast Set B are separate
// hosts/operators and must stay disjoint.
import { assertDisjointNodeSets } from "./rpc_guard.mjs";

export const CLEARNET_NODE_SETS = Object.freeze({
  lookup: Object.freeze([
    Object.freeze({
      id: "kernal-stagenet",
      url: "https://stagenet.xmr.kernal.eu:38089",
      operator: "kernal.eu",
      cors: true,
      tor: false
    }),
    Object.freeze({
      id: "nodely-stagenet",
      url: "https://xmr.nodely.dev:38089",
      operator: "nodely.io",
      cors: true,
      tor: false
    })
  ]),
  broadcast: Object.freeze([
    Object.freeze({
      id: "raubritter-stagenet",
      url: "https://stage.monero.raubritter.org",
      operator: "raubritter.org",
      cors: false,
      // This node accepts JSON-RPC with text/plain but does not send ACAO.
      // Broadcast uses no-cors; acceptance is verified on Lookup Set A.
      noCorsBroadcast: true,
      tor: false
    })
  ])
});

export const TOR_NODE_SETS = Object.freeze({
  // Probed 2026-12-21: the .onion stagenet lookup nodes return no ACAO, so
  // Tor Browser cannot read /get_outs or /get_transactions from them.
  // Lookup uses the CORS-enabled clearnet Set A over the Tor exit; broadcast
  // stays on .onion and uses no-cors. This leaks lookup queries to an exit.
  lookup: CLEARNET_NODE_SETS.lookup,
  broadcast: Object.freeze([
    Object.freeze({
      id: "ditatompel-stagenet-onion",
      url: "http://ykqlrp7lumcik3ubzz3nfsahkbplfgqshavmgbxb4fauexqzat6idjad.onion:38089",
      operator: "ditatompel.com",
      cors: false,
      noCorsBroadcast: true,
      tor: true
    })
  ])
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
