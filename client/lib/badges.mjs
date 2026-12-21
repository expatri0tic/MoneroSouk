// NIP-58 badge primitives for beta-era volunteer arbiters.
// Definitions and awards are unsigned templates; the issuer signs them with
// NIP-01 (kind 8 / 30009 / 30008). Recipients are named with a p tag.

export const KIND_BADGE_DEFINITION = 30009;
export const KIND_BADGE_AWARD = 8;
export const KIND_PROFILE_BADGES = 30008;

export const BADGE_DEFINITIONS = {
  "silver-medal": {
    id: "silver-medal",
    name: "MoneroSouk Silver Medal",
    description: "Beta-era participation: 5 settled trades or 1 signed arbiter vouch."
  },
  "gold-medal": {
    id: "gold-medal",
    name: "MoneroSouk Gold Medal",
    description: "Trusted beta-era participation: 25 settled trades and 3 signed vouches."
  }
};

export function buildBadgeDefinitionTemplate({
  badgeId,
  name,
  description,
  image = null,
  thumb = null
}) {
  if (!badgeId || !name || !description) throw new Error("BADGE_DEFINITION_MISSING_FIELDS");
  const tags = [
    ["d", String(badgeId)],
    ["name", String(name)],
    ["description", String(description)]
  ];
  if (image) tags.push(["image", String(image)]);
  if (thumb) tags.push(["thumb", String(thumb)]);
  return { kind: KIND_BADGE_DEFINITION, tags, content: "" };
}

export function buildBadgeAwardTemplate({ issuerPubHex, badgeId, recipientPubHex }) {
  if (!issuerPubHex || !badgeId || !recipientPubHex) throw new Error("BADGE_AWARD_MISSING_FIELDS");
  return {
    kind: KIND_BADGE_AWARD,
    tags: [
      ["a", `${KIND_BADGE_DEFINITION}:${issuerPubHex}:${badgeId}`],
      ["p", recipientPubHex]
    ],
    content: ""
  };
}

export function buildProfileBadgesTemplate({ badges = [] } = {}) {
  const tags = [["d", "profile_badges"]];
  for (const item of badges) {
    if (!item || !item.issuerPubHex || !item.badgeId || !item.awardEventId) {
      throw new Error("PROFILE_BADGE_INVALID_ENTRY");
    }
    tags.push(["a", `${KIND_BADGE_DEFINITION}:${item.issuerPubHex}:${item.badgeId}`]);
    tags.push(["e", item.awardEventId]);
  }
  return { kind: KIND_PROFILE_BADGES, tags, content: "" };
}

export function parseProfileBadges(event) {
  if (!event || event.kind !== KIND_PROFILE_BADGES) return [];
  const out = [];
  let definition = null;
  for (const tag of event.tags || []) {
    if (tag[0] === "a" && String(tag[1] || "").startsWith(`${KIND_BADGE_DEFINITION}:`)) {
      definition = tag[1];
    } else if (tag[0] === "e" && definition && tag[1]) {
      out.push({ definition, awardEventId: tag[1] });
      definition = null;
    }
  }
  return out;
}

export function evaluateArbiterOnboarding({
  hasPersistentIdentity = false,
  settledTrades = 0,
  signedVouches = 0,
  wotScore = 0
} = {}) {
  const trades = Math.max(0, Number(settledTrades) || 0);
  const vouches = Math.max(0, Number(signedVouches) || 0);
  const wot = Math.max(0, Number(wotScore) || 0);
  const checks = [
    { id: "persistent-identity", ok: Boolean(hasPersistentIdentity) },
    { id: "beta-participation", ok: trades >= 3 },
    { id: "wot-or-vouch", ok: wot >= 2 || vouches >= 1 }
  ];
  let medal = null;
  if (trades >= 25 && vouches >= 3) medal = "gold-medal";
  else if (trades >= 5 || vouches >= 1) medal = "silver-medal";
  return {
    checks,
    eligible: checks.every((c) => c.ok),
    medal,
    missing: checks.filter((c) => !c.ok).map((c) => c.id)
  };
}
