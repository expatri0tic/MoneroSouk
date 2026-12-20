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
  lookup: Object.freeze([
    Object.freeze({
      id: "boldsuck-stagenet-onion",
      url: "http://ct36dsbe3oubpbebpxmiqz4uqk6zb6nhmkhoekileo4fts23rvuse2qd.onion:38081",
      operator: "boldsuck.org",
      cors: false,
      tor: true
    }),
    Object.freeze({
      id: "plowsof-stagenet-onion-a",
      url: "http://plowsof3t5hogddwabaeiyrno25efmzfxyro2vligremt7sxpsclfaid.onion:38089",
      operator: "plowsof",
      cors: false,
      tor: true
    })
  ]),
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
