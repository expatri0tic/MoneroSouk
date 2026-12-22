// Self-managed arbiter portal plus owner vetting. Lazy-loaded by app.js.
import { buildBadgeAwardTemplate } from "./badges.mjs";
import { isMainnetAddress } from "./protocol.mjs";
import {
  BOOTSTRAP_OWNER_NPUB,
  BOOTSTRAP_OWNER_PUBKEY,
  ACTIVE_ARBITER_LIST_D,
  ARBITER_VOUCH_BADGE,
  OFFER_NAMESPACE,
  parseArbiterProfileEvent,
  parseActiveArbiterList,
  filterVouchedArbiters
} from "./nostr_client.mjs";
import { NostrRelayClient } from "./nostr_transport.mjs";
import {
  KEYFILE_FILENAME,
  arbiterKeyfileJson,
  createNip07Signer,
  createKeyfileSigner,
  connectNip46Bunker,
  startNip46Pairing,
  generateArbiterKeyfile,
  decodeNpub,
  saveNip46Session,
  loadNip46Session,
  clearNip46Session,
  restoreNip46Signer
} from "./arbiter_auth.mjs";
import { qrSvgElement } from "./arbiter_qr.mjs";

export {
  BOOTSTRAP_OWNER_NPUB,
  BOOTSTRAP_OWNER_PUBKEY,
  ACTIVE_ARBITER_LIST_D,
  ARBITER_VOUCH_BADGE,
  parseArbiterProfileEvent,
  parseActiveArbiterList,
  filterVouchedArbiters
};

export const OWNER_NPUB = BOOTSTRAP_OWNER_NPUB;
export const OWNER_PUBKEY = BOOTSTRAP_OWNER_PUBKEY;
export const APPLICATION_STORAGE_KEY = "monerosouk_arbiter_application";
export const APPLICATION_FORMAT = "monerosouk-arbiter-application-v1";

const PROOF_KEYS = ["stasherNews", "moneroResearchLab", "github", "site"];
const MAX_NOTE = 160;

function cleanString(value, max = MAX_NOTE) {
  return String(value ?? "").trim().slice(0, max);
}

function normalizeProofLinks(proofLinks = {}) {
  const out = {};
  for (const key of PROOF_KEYS) out[key] = cleanString(proofLinks && proofLinks[key], 300);
  return out;
}

function uniquePubkeys(list = []) {
  return [...new Set((list || []).map((p) => String(p || "").toLowerCase()).filter((p) => /^[0-9a-f]{64}$/.test(p)))];
}

export function buildMainnetArbiterProfileTemplate({
  pubHex,
  arbiterId = null,
  handle,
  moneroAddress,
  languages = [],
  timezone = "",
  hours = "",
  proofLinks = {},
  pgpFingerprint = "",
  pgpProofUrl = "",
  status = "active"
}) {
  const pub = String(pubHex || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(pub)) throw new Error("BAD_ARBITER_PUBKEY");
  if (!isMainnetAddress(moneroAddress)) throw new Error("BAD_ARBITER_ADDRESS");
  const h = cleanString(handle, 80);
  if (!h) throw new Error("ARBITER_HANDLE_REQUIRED");
  const st = String(status || "active").toLowerCase();
  if (!["active", "paused"].includes(st)) throw new Error("BAD_ARBITER_STATUS");
  const langs = Array.isArray(languages)
    ? languages.map((l) => cleanString(l, 16)).filter(Boolean)
    : String(languages || "").split(",").map((l) => cleanString(l, 16)).filter(Boolean);
  const proofs = normalizeProofLinks(proofLinks);
  const id = cleanString(arbiterId, 80) || `arb-${pub.slice(0, 16)}`;
  const body = {
    arbiterId: id,
    pubHex: pub,
    networks: ["mainnet"],
    bondPolicy: "none-beta",
    rails: ["*"],
    feeAddress: moneroAddress,
    handle: h,
    moneroAddress,
    languages: langs,
    timezone: cleanString(timezone, 80),
    hours: cleanString(hours, 120),
    proofLinks: proofs,
    pgpFingerprint: cleanString(pgpFingerprint, 80),
    pgpProofUrl: cleanString(pgpProofUrl, 300),
    status: st
  };
  const tags = [
    ["d", `${OFFER_NAMESPACE}:arbiter:${id}`],
    ["t", OFFER_NAMESPACE],
    ["type", "arbiter-profile"],
    ["p", pub],
    ["net", "mainnet"],
    ["status", st],
    ["handle", h],
    ["monero", moneroAddress],
    ["lang", langs.join(",")],
    ["tz", body.timezone],
    ["hours", body.hours],
    ["stasher_news", proofs.stasherNews],
    ["mrl_lounge", proofs.moneroResearchLab],
    ["github", proofs.github],
    ["site", proofs.site],
    ["pgp", body.pgpFingerprint],
    ["pgp_proof", body.pgpProofUrl],
    ["fee_address", moneroAddress]
  ];
  return { kind: 30078, tags, content: JSON.stringify(body) };
}

export function buildActiveArbiterListTemplate({ pubkeys = [] } = {}) {
  const list = uniquePubkeys(pubkeys);
  return {
    kind: 30008,
    tags: [["d", ACTIVE_ARBITER_LIST_D], ...list.map((p) => ["p", p])],
    content: JSON.stringify({ namespace: OFFER_NAMESPACE, type: "active-arbiters", pubkeys: list })
  };
}

export function buildArbiterVouchAwardTemplate({ applicantPubHex, profileEventId = null, ownerPubHex = OWNER_PUBKEY }) {
  const applicant = String(applicantPubHex || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(applicant)) throw new Error("BAD_APPLICANT_PUBKEY");
  const owner = String(ownerPubHex || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(owner)) throw new Error("BAD_OWNER_PUBKEY");
  const base = buildBadgeAwardTemplate({ issuerPubHex: owner, badgeId: ARBITER_VOUCH_BADGE, recipientPubHex: applicant });
  if (profileEventId) base.tags.push(["e", String(profileEventId)]);
  base.content = JSON.stringify({ vouch: true, applicantPubHex: applicant, profileEventId: profileEventId || null });
  return base;
}

export function parseApplicationPacket(input) {
  let data = input;
  if (typeof input === "string") {
    try { data = JSON.parse(input); } catch { throw new Error("BAD_APPLICATION_JSON"); }
  }
  if (!data || typeof data !== "object") throw new Error("BAD_APPLICATION_PACKET");
  if (data.application && typeof data.application === "object") data = data.application;
  const applicantPubkey = String(data.arbiterPubkey || data.applicantPubkey || data.pubkey || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(applicantPubkey)) throw new Error("BAD_APPLICANT_PUBKEY");
  const handle = cleanString(data.handle || data.displayHandle, 80);
  if (!handle) throw new Error("APPLICATION_HANDLE_REQUIRED");
  return {
    ...data,
    format: String(data.format || APPLICATION_FORMAT),
    handle,
    applicantPubkey,
    npub: cleanString(data.npub, 120),
    arbiterPubkey: applicantPubkey
  };
}

function applicationFromPayload(payload) {
  try { return parseApplicationPacket(payload); } catch { return null; }
}

export async function dispatchApplication({ application, signer, relayClient, ownerPubHex = OWNER_PUBKEY }) {
  if (!signer || typeof signer.signEvent !== "function" || typeof signer.nip44Encrypt !== "function") {
    throw new Error("ARBITER_SIGNER_REQUIRED");
  }
  if (!relayClient || typeof relayClient.publish !== "function") throw new Error("NOSTR_RELAY_REQUIRED");
  const packet = parseApplicationPacket(application);
  const ciphertext = await signer.nip44Encrypt(ownerPubHex, JSON.stringify(packet));
  const template = {
    kind: 1059,
    tags: [["p", ownerPubHex], ["type", "arbiter-application"]],
    content: ciphertext
  };
  const event = await signer.signEvent(template);
  const res = await relayClient.publish(event);
  return { event, relaysSent: res.relaysSent, relaysTotal: res.relaysTotal };
}

async function signAndPublish(signer, relayClient, template) {
  if (!signer || typeof signer.signEvent !== "function") throw new Error("ARBITER_SIGNER_REQUIRED");
  if (!relayClient || typeof relayClient.publish !== "function") throw new Error("NOSTR_RELAY_REQUIRED");
  const event = await signer.signEvent(template);
  const res = await relayClient.publish(event);
  return { event, relaysSent: res.relaysSent, relaysTotal: res.relaysTotal };
}

export async function approveArbiterApplication({
  applicantPubHex,
  profileEventId = null,
  ownerSigner,
  relayClient,
  activePubkeys = []
}) {
  if (!ownerSigner || String(ownerSigner.pubkey || "").toLowerCase() !== OWNER_PUBKEY) {
    throw new Error("NOT_BOOTSTRAP_OWNER");
  }
  const applicant = String(applicantPubHex || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(applicant)) throw new Error("BAD_APPLICANT_PUBKEY");
  const next = uniquePubkeys([...activePubkeys, applicant]);
  const award = await signAndPublish(ownerSigner, relayClient, buildArbiterVouchAwardTemplate({ applicantPubHex: applicant, profileEventId }));
  const list = await signAndPublish(ownerSigner, relayClient, buildActiveArbiterListTemplate({ pubkeys: next }));
  return { awardEvent: award.event, listEvent: list.event, activePubkeys: next, relaysSent: Math.min(award.relaysSent, list.relaysSent) };
}

export async function revokeArbiter({ applicantPubHex, ownerSigner, relayClient, activePubkeys = [] }) {
  if (!ownerSigner || String(ownerSigner.pubkey || "").toLowerCase() !== OWNER_PUBKEY) {
    throw new Error("NOT_BOOTSTRAP_OWNER");
  }
  const applicant = String(applicantPubHex || "").toLowerCase();
  const next = uniquePubkeys(activePubkeys).filter((p) => p !== applicant);
  const list = await signAndPublish(ownerSigner, relayClient, buildActiveArbiterListTemplate({ pubkeys: next }));
  return { listEvent: list.event, activePubkeys: next, relaysSent: list.relaysSent };
}

export async function publishArbiterProfile({ profile, signer, relayClient }) {
  if (!signer || typeof signer.signEvent !== "function") throw new Error("ARBITER_SIGNER_REQUIRED");
  const template = buildMainnetArbiterProfileTemplate({ ...profile, pubHex: signer.pubkey });
  return signAndPublish(signer, relayClient, template);
}

function makeRelayClient(ctx) {
  const relays = typeof ctx.relays === "function" ? ctx.relays() : (ctx.relays || []);
  if (!relays.length) throw new Error("NO_RELAYS_CONFIGURED");
  return new NostrRelayClient({ relays });
}

let portalState = null;
let portalCtx = null;
let portalRoot = null;

function tr(key, fallback) {
  const fn = portalCtx && portalCtx.t;
  const v = typeof fn === "function" ? fn(key, "") : "";
  return v || fallback || key;
}

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") node.className = String(v);
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
    else if (k === "text") node.textContent = String(v);
    else if (v === true) node.setAttribute(k, "");
    else node.setAttribute(k, String(v));
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function setNotice(text) {
  if (!portalState) return;
  portalState.notice = String(text || "");
  renderPortal();
}

async function derivePubkey(ctx, skHex) {
  if (typeof ctx.derivePubkey === "function") return ctx.derivePubkey(skHex);
  const r = await ctx.signer("SECP_XONLY_PUB", { skHex });
  return r.pubHex;
}

async function setSigner(ctx, signer) {
  portalState.signer = signer;
  portalState.signerError = "";
  portalState.profileLoaded = false;
  portalState.profile = null;
  portalState.ownerApps = [];
  portalState.activePubkeys = [];
  portalState.deskOpen = false;
  portalState.notice = tr("arbiter_connected", "Connected");
  if (signer.mode === "nip46" && signer.clientPrivkey && signer.remotePubkey) {
    const relays = typeof ctx.relays === "function" ? ctx.relays() : (ctx.relays || []);
    saveNip46Session({
      clientPrivkey: signer.clientPrivkey,
      remoteSignerPubkey: signer.remotePubkey,
      userPubkey: signer.pubkey,
      relays
    });
  }
  if (signer.pubkey === OWNER_PUBKEY) {
    void loadOwnerData(ctx);
  }
  void loadMyProfile(ctx);
  renderPortal();
}

function field(labelText, input) {
  return el("label", { class: "fld" }, el("span", { text: labelText }), input);
}

function profileForm(ctx) {
  const p = portalState.profile || {};
  const makeInput = (value, placeholder = "", id = null, type = "text") => el("input", {
    id, type, dir: "ltr", value: value ?? "", placeholder, spellcheck: "false"
  });
  const handle = makeInput(p.handle || "", tr("arbiter_handle_ph", "Public handle"), "arbiter-handle");
  const address = makeInput(p.moneroAddress || "", tr("arbiter_address_ph", "Mainnet Monero 4... or 8..."), "arbiter-address");
  const languages = makeInput((p.languages || []).join(", "), "en, es, hi", "arbiter-languages");
  const timezone = makeInput(p.timezone || "", tr("arbiter_timezone_ph", "UTC+7"), "arbiter-timezone");
  const hours = makeInput(p.hours || "", tr("arbiter_hours_ph", "09:00 to 22:00 local"), "arbiter-hours");
  const status = el("select", { id: "arbiter-status" },
    el("option", { value: "active", selected: (p.status || "active") === "active" }, tr("arbiter_status_active", "active")),
    el("option", { value: "paused", selected: p.status === "paused" }, tr("arbiter_status_paused", "paused"))
  );
  const proofs = p.proofLinks || {};
  const stasher = makeInput(proofs.stasherNews || proofs.stackerNews || "", tr("arbiter_stasher_ph", "https://stasher.news/..."), "arbiter-stasher");
  const mrl = makeInput(proofs.moneroResearchLab || "", tr("arbiter_url_ph", "https://..."), "arbiter-mrl");
  const github = makeInput(proofs.github || "", tr("arbiter_url_ph", "https://..."), "arbiter-github");
  const site = makeInput(proofs.site || "", tr("arbiter_url_ph", "https://..."), "arbiter-site");
  const pgp = makeInput(p.pgpFingerprint || "", tr("arbiter_pgp_ph", "PGP fingerprint"), "arbiter-pgp");
  const pgpProof = makeInput(p.pgpProofUrl || "", tr("arbiter_pgp_proof_ph", "PGP proof URL"), "arbiter-pgp-proof");
  const form = el("div", { class: "portal-form" },
    el("h3", {}, tr("arbiter_profile", "Arbiter Profile")),
    field(tr("arbiter_handle", "Display handle"), handle),
    field(tr("arbiter_address", "Mainnet Monero receive address"), address),
    field(tr("arbiter_languages", "Spoken languages"), languages),
    field(tr("arbiter_timezone", "Timezone"), timezone),
    field(tr("arbiter_hours", "Hours"), hours),
    field(tr("arbiter_status", "Status"), status),
    field(tr("arbiter_stasher", "Stasher News"), stasher),
    field(tr("arbiter_mrl", "Monero Research Lab / Lounge"), mrl),
    field(tr("arbiter_github", "GitHub"), github),
    field(tr("arbiter_site", "Personal site"), site),
    field(tr("arbiter_pgp", "PGP fingerprint"), pgp),
    field(tr("arbiter_pgp_proof", "PGP proof URL"), pgpProof),
    el("button", {
      class: "btn-primary",
      type: "button",
      onclick: async () => {
        try {
          await ctx.ensureSigner();
          const rc = makeRelayClient(ctx);
          try {
            const res = await publishArbiterProfile({
              signer: portalState.signer,
              relayClient: rc,
              profile: {
                handle: handle.value,
                moneroAddress: address.value.trim(),
                languages: languages.value.split(",").map((s) => s.trim()).filter(Boolean),
                timezone: timezone.value,
                hours: hours.value,
                proofLinks: {
                  stasherNews: stasher.value.trim(),
                  moneroResearchLab: mrl.value.trim(),
                  github: github.value.trim(),
                  site: site.value.trim()
                },
                pgpFingerprint: pgp.value,
                pgpProofUrl: pgpProof.value,
                status: status.value
              }
            });
            setNotice(`Profile published: ${res.event.id.slice(0, 16)}... (${res.relaysSent}/${res.relaysTotal})`);
            if (typeof ctx.onPublished === "function") void ctx.onPublished();
          } finally {
            rc.close();
          }
        } catch (err) {
          setNotice(`Profile publish failed: ${String(err && err.message ? err.message : err)}`);
        }
      }
    }, tr("arbiter_profile_publish", "Publish Mainnet Arbiter Profile")),
    el("div", { class: "sub mono", dir: "ltr", text: `${tr("arbiter_profile_id", "Profile ID")}: ${portalState.profile?.id || tr("arbiter_pending", "pending")}` })
  );
  return form;
}

async function loadMyProfile(ctx) {
  if (!portalState || !portalState.signer) return;
  try {
    const rc = makeRelayClient(ctx);
    try {
      const events = await rc.queryOnce({
        filter: { authors: [portalState.signer.pubkey], kinds: [30078], limit: 5 },
        timeoutMs: 2500
      });
      const profiles = events.map(parseArbiterProfileEvent).filter((p) => p && p.pubHex.toLowerCase() === portalState.signer.pubkey.toLowerCase());
      profiles.sort((a, b) => b.createdAt - a.createdAt);
      portalState.profile = profiles[0] || null;
    } finally {
      rc.close();
    }
  } catch (_) {
    portalState.profile = null;
  }
  portalState.profileLoaded = true;
  renderPortal();
}

async function loadOwnerData(ctx) {
  if (!portalState || !portalState.signer || portalState.signer.pubkey !== OWNER_PUBKEY) return;
  let rc = null;
  try {
    rc = makeRelayClient(ctx);
    const [apps, lists] = await Promise.all([
      rc.queryOnce({ filter: { kinds: [1059], "#p": [OWNER_PUBKEY], limit: 50 }, timeoutMs: 2500 }),
      rc.queryOnce({ filter: { authors: [OWNER_PUBKEY], kinds: [30008], limit: 50 }, timeoutMs: 2500 })
    ]);
    const parsedLists = lists.map(parseActiveArbiterList).filter(Boolean).sort((a, b) => b.createdAt - a.createdAt);
    portalState.activePubkeys = parsedLists[0]?.arbiters || [];
    const incoming = [];
    for (const ev of apps) {
      try {
        const plain = await portalState.signer.nip44Decrypt(ev.pubkey, ev.content);
        const packet = applicationFromPayload(plain);
        if (packet) incoming.push({ event: ev, packet });
      } catch (_) {}
    }
    portalState.ownerApps = incoming;
    portalState.ownerLoaded = true;
  } catch (err) {
    portalState.ownerLoaded = true;
    portalState.ownerError = String(err && err.message ? err.message : err);
  } finally {
    if (rc) rc.close();
  }
  renderPortal();
}

function ownerPanel(ctx) {
  if (!portalState.signer || portalState.signer.pubkey !== OWNER_PUBKEY) return null;
  const paste = el("textarea", { id: "owner-application-paste", rows: 4, dir: "ltr", placeholder: tr("arbiter_paste_ph", "Paste application JSON packet") });
  const rows = (portalState.ownerApps || []).map(({ packet }) => {
    const approved = portalState.activePubkeys.includes(packet.applicantPubkey);
    return el("div", { class: "portal-app" },
      el("strong", {}, packet.handle),
      el("div", { class: "sub mono", dir: "ltr", text: packet.applicantPubkey }),
      el("div", { class: "sub", text: packet.npub || packet.contact?.matrix || "" }),
      el("button", {
        class: "btn-primary small", type: "button",
        onclick: async () => {
          try {
            const rc = makeRelayClient(ctx);
            try {
              const res = await approveArbiterApplication({
                applicantPubHex: packet.applicantPubkey,
                profileEventId: packet.profileEventId || null,
                ownerSigner: portalState.signer,
                relayClient: rc,
                activePubkeys: portalState.activePubkeys
              });
              portalState.activePubkeys = res.activePubkeys;
              setNotice(`Approved ${packet.handle}: ${res.awardEvent.id.slice(0, 12)}... / list ${res.listEvent.id.slice(0, 12)}...`);
              if (typeof ctx.onPublished === "function") void ctx.onPublished();
            } finally { rc.close(); }
          } catch (err) { setNotice(`Approve failed: ${String(err && err.message ? err.message : err)}`); }
        }
      }, approved ? tr("arbiter_approve", "Approve") : tr("arbiter_approve", "Approve")),
      el("button", {
        class: "btn-ghost small", type: "button",
        onclick: async () => {
          try {
            const rc = makeRelayClient(ctx);
            try {
              const res = await revokeArbiter({
                applicantPubHex: packet.applicantPubkey,
                ownerSigner: portalState.signer,
                relayClient: rc,
                activePubkeys: portalState.activePubkeys
              });
              portalState.activePubkeys = res.activePubkeys;
              setNotice(`Revoked ${packet.handle}: list ${res.listEvent.id.slice(0, 12)}...`);
              if (typeof ctx.onPublished === "function") void ctx.onPublished();
            } finally { rc.close(); }
          } catch (err) { setNotice(`Revoke failed: ${String(err && err.message ? err.message : err)}`); }
        }
      }, tr("arbiter_revoke", "Revoke"))
    );
  });
  return el("div", { class: "card" },
    el("h3", {}, tr("arbiter_owner", "Owner Vetting Panel")),
    el("p", { class: "sub", text: tr("arbiter_owner_desc", "Incoming encrypted applications (kind 1059). Approve publishes kind 8 award and kind 30008 active arbiter list.") }),
    el("div", { class: "sub mono", text: `${tr("arbiter_active_arbiters", "Active arbiters")}: ${(portalState.activePubkeys || []).length}` }),
    el("div", {}, ...rows),
    field(tr("arbiter_paste_packet", "Paste Application Packet"), paste),
    el("button", {
      class: "btn-ghost", type: "button",
      onclick: () => {
        try {
          const packet = parseApplicationPacket(paste.value);
          portalState.ownerApps = [...(portalState.ownerApps || []), { event: null, packet }];
          paste.value = "";
          setNotice(`Application loaded: ${packet.handle}`);
        } catch (err) { setNotice(`Packet parse failed: ${String(err && err.message ? err.message : err)}`); }
      }
    }, tr("arbiter_load_packet", "Load Application Packet"))
  );
}

function applyPanel(ctx) {
  let saved = "";
  try { saved = (typeof localStorage !== "undefined" && localStorage.getItem(APPLICATION_STORAGE_KEY)) || ""; } catch (_) {}
  const textarea = el("textarea", { id: "arbiter-apply-packet", rows: 6, dir: "ltr", placeholder: tr("arbiter_packet_ph", "Application packet JSON") });
  textarea.value = saved;
  return el("div", { class: "card" },
    el("h3", {}, tr("arbiter_send_application", "Send Encrypted Application")),
    el("p", { class: "sub", text: tr("arbiter_apply_desc", "Dispatches the application as NIP-44 encrypted kind 1059 to expatri0tic's pubkey over Nostr relays.") }),
    field(tr("arbiter_packet_label", "Application packet"), textarea),
    el("button", {
      class: "btn-primary", type: "button",
      onclick: async () => {
        try {
          await ctx.ensureSigner();
          const rc = makeRelayClient(ctx);
          try {
            const res = await dispatchApplication({ application: textarea.value, signer: portalState.signer, relayClient: rc });
            setNotice(`Application sent: ${res.event.id.slice(0, 16)}... (${res.relaysSent}/${res.relaysTotal})`);
          } finally { rc.close(); }
        } catch (err) { setNotice(`Send failed: ${String(err && err.message ? err.message : err)}`); }
      }
    }, tr("arbiter_send_application", "Send Encrypted Application"))
  );
}

function loginPanel(ctx) {
  const out = [el("h3", {}, tr("arbiter_login", "Arbiter Login"))];
  if (portalState.pairStatus) {
    const label = portalState.pairStatus === "connected" ? tr("arbiter_connected", "Connected")
      : portalState.pairStatus === "fetching" ? tr("arbiter_fetching", "Fetching public key...")
      : tr("arbiter_waiting", "Waiting for signer approval...");
    out.push(el("div", { class: "nudge", text: label }));
  }
  out.push(el("p", { class: "sub", text: tr("arbiter_login_desc", "Choose one self-custody signer. No account, password, or database is stored on a server.") }));
  out.push(el("button", {
    class: "btn-primary", type: "button",
    onclick: async () => {
      try {
        const signer = await createNip07Signer();
        await setSigner(ctx, signer);
      } catch (err) { setNotice(`NIP-07 login failed: ${String(err && err.message ? err.message : err)}`); }
    }
  }, tr("arbiter_login_nip07", "Login with NIP-07 Extension")));
  const bunker = el("input", { id: "arbiter-bunker-uri", dir: "ltr", placeholder: "bunker://<64-hex-pubkey>?relay=wss://..." });
  out.push(field(tr("arbiter_bunker_label", "Amber / NIP-46 Bunker URI"), bunker));
  out.push(el("button", {
    class: "btn-ghost", type: "button",
    onclick: async () => {
      try {
        await ctx.ensureSigner();
        const signer = await connectNip46Bunker({ uri: bunker.value.trim(), signer: ctx.signer });
        await setSigner(ctx, signer);
      } catch (err) { setNotice(`NIP-46 connect failed: ${String(err && err.message ? err.message : err)}`); }
    }
  }, tr("arbiter_connect_bunker", "Connect NIP-46 Bunker")));
  out.push(el("button", {
    class: "btn-ghost", type: "button",
    onclick: async () => {
      try {
        await ctx.ensureSigner();
        const pair = await startNip46Pairing({
          signer: ctx.signer,
          relays: ctx.relays(),
          onStatus: (status) => {
            portalState.pairStatus = status;
            renderPortal();
          }
        });
        portalState.pairing = pair;
        portalState.pairUri = pair.uri;
        portalState.pairStatus = "waiting";
        if (portalState.visHandler) document.removeEventListener("visibilitychange", portalState.visHandler);
        portalState.visHandler = () => {
          if (document.visibilityState === "visible" && portalState.pairing) {
            portalState.pairing.checkConnection();
            setNotice("Checking signer connection...");
          }
        };
        document.addEventListener("visibilitychange", portalState.visHandler);
        pair.signerPromise.then((signer) => {
          portalState.pairUri = "";
          portalState.pairStatus = "connected";
          if (portalState.visHandler) {
            document.removeEventListener("visibilitychange", portalState.visHandler);
            portalState.visHandler = null;
          }
          void setSigner(ctx, signer);
        })
          .catch((err) => { portalState.pairStatus = ""; setNotice(`NIP-46 pairing failed: ${String(err && err.message ? err.message : err)}`); });
        renderPortal();
      } catch (err) { setNotice(`NIP-46 pairing failed: ${String(err && err.message ? err.message : err)}`); }
    }
  }, tr("arbiter_generate_uri", "Generate nostrconnect:// URI")));
  if (portalState.pairUri) {
    out.push(el("pre", { class: "summary mono", dir: "ltr", text: portalState.pairUri }));
    const qrWrap = el("div", { class: "qr-box", "aria-label": "nostrconnect QR code" });
    try { qrWrap.append(qrSvgElement(portalState.pairUri, document)); } catch (_) {}
    out.push(qrWrap);
    out.push(el("p", { class: "sub", text: tr("arbiter_pair_hint", "Approve in Amber, then return to this tab and wait a few seconds (or tap I Approved, Check Connection).") }));
    out.push(el("div", { class: "actions" },
      el("a", { class: "btn-primary", href: portalState.pairUri, rel: "noopener" }, tr("arbiter_open_signer", "Open in Signer App")),
      el("button", {
        class: "btn-ghost small", type: "button",
        onclick: async () => {
          try {
            await navigator.clipboard.writeText(portalState.pairUri);
            setNotice("nostrconnect URI copied");
          } catch (_) {
            setNotice("Clipboard unavailable; select and copy the URI above");
          }
        }
      }, tr("arbiter_copy_uri", "Copy nostrconnect URI")),
      el("button", {
        class: "btn-ghost small", type: "button",
        onclick: () => {
          portalState.pairing?.checkConnection();
          setNotice("Checking signer connection...");
        }
      }, tr("arbiter_check", "I Approved, Check Connection"))
    ));
  }
  const keyFile = el("input", { id: "arbiter-keyfile-file", type: "file", accept: "application/json" });
  const pass = el("input", { id: "arbiter-keyfile-pass", type: "password", dir: "ltr", placeholder: tr("arbiter_keyfile_pass_ph", "Keyfile passphrase (min 8 chars)") });
  out.push(field(tr("arbiter_keyfile_label", "Encrypted Keyfile JSON"), keyFile));
  out.push(field(tr("arbiter_keyfile_pass_label", "Keyfile Passphrase"), pass));
  out.push(el("button", {
    class: "btn-ghost", type: "button",
    onclick: async () => {
      try {
        await ctx.ensureSigner();
        const file = keyFile.files && keyFile.files[0];
        if (!file) throw new Error("KEYFILE_FILE_REQUIRED");
        const signer = await createKeyfileSigner({
          keyfile: await file.text(),
          passphrase: pass.value,
          signer: ctx.signer,
          derivePubkey: (sk) => derivePubkey(ctx, sk)
        });
        pass.value = "";
        await setSigner(ctx, signer);
      } catch (err) { setNotice(`Keyfile unlock failed: ${String(err && err.message ? err.message : err)}`); }
    }
  }, tr("arbiter_unlock_keyfile", "Unlock Encrypted Keyfile")));
  out.push(el("button", {
    class: "btn-ghost small", type: "button",
    onclick: async () => {
      try {
        await ctx.ensureSigner();
        const keyfile = await generateArbiterKeyfile({
          passphrase: pass.value,
          handle: portalState.signer?.handle || "",
          derivePubkey: (sk) => derivePubkey(ctx, sk)
        });
        const blob = new Blob([arbiterKeyfileJson(keyfile)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = el("a", { href: url, download: KEYFILE_FILENAME });
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        setNotice(`New keyfile generated. Arbiter Pubkey: ${keyfile.pubkey}`);
      } catch (err) { setNotice(`Keyfile generation failed: ${String(err && err.message ? err.message : err)}`); }
    }
  }, tr("arbiter_generate_keyfile", "Generate Encrypted Keyfile")));
  out.push(applyPanel(ctx));
  return el("div", { class: "card" }, ...out);
}

let restoringSession = false;

function disconnectPortal() {
  clearNip46Session();
  if (portalState.pairing && portalState.pairing.close) {
    try { portalState.pairing.close(); } catch (_) {}
  }
  portalState.signer = null;
  portalState.pairing = null;
  portalState.pairUri = "";
  portalState.pairStatus = "";
  portalState.notice = "";
  renderPortal();
}

async function tryRestoreNip46(ctx) {
  if (portalState.signer || restoringSession) return;
  const saved = loadNip46Session();
  if (!saved) return;
  restoringSession = true;
  portalState.pairStatus = "fetching";
  renderPortal();
  try {
    await ctx.ensureSigner();
    const signer = await restoreNip46Signer({ session: saved, signer: ctx.signer });
    portalState.pairStatus = "connected";
    await setSigner(ctx, signer);
  } catch (_) {
    portalState.pairStatus = "";
    portalState.notice = tr("arbiter_restore_failed", "Stored Amber session unavailable. Reconnect with QR or URI.");
    renderPortal();
  } finally {
    restoringSession = false;
  }
}

function renderPortal() {
  if (!portalRoot || !portalState || !portalCtx) return;
  portalRoot.textContent = "";
  const parts = [];
  if (portalState.notice) parts.push(el("div", { class: "nudge", text: portalState.notice }));
  if (portalState.signer) {
    parts.push(el("div", { class: "summary mono", dir: "ltr" },
      el("div", {}, el("span", {}, tr("arbiter_mode", "Mode")), el("strong", { text: portalState.signer.mode })),
      el("div", {}, el("span", {}, tr("arbiter_pubkey", "Arbiter Pubkey")), el("strong", { dir: "ltr", text: portalState.signer.pubkey }))
    ));
    parts.push(profileForm(portalCtx));
    const owner = ownerPanel(portalCtx);
    if (owner) parts.push(owner);
    parts.push(el("button", {
      class: "btn-primary", type: "button",
      onclick: () => { portalState.deskOpen = !portalState.deskOpen; renderPortal(); }
    }, portalState.deskOpen ? tr("arbiter_close_desk", "Close Arbiter Desk") : tr("arbiter_open_desk", "Open Arbiter Desk")));
    if (portalState.deskOpen) parts.push(el("div", { id: "arbiter-desk-host" }));
    parts.push(applyPanel(portalCtx));
    parts.push(el("button", { class: "btn-ghost small", type: "button", onclick: disconnectPortal }, tr("arbiter_disconnect", "Disconnect")));
  } else {
    parts.push(loginPanel(portalCtx));
  }
  portalRoot.append(...parts);
  if (portalState.deskOpen && portalState.signer) {
    const host = portalRoot.querySelector("#arbiter-desk-host");
    if (host) {
      const relays = typeof portalCtx.relays === "function" ? portalCtx.relays() : (portalCtx.relays || []);
      import("./arbiter_desk.mjs").then(({ mountArbiterDesk }) => mountArbiterDesk({
        root: host,
        authSigner: portalState.signer,
        signerCall: portalCtx.signer,
        relays,
        t: (key, fallback) => tr(key, fallback),
        getArbiterFeeAddress: () => portalState.profile?.moneroAddress || portalState.profile?.feeAddress || "",
        verifyDeposit: portalCtx.verifyDeposit || null,
        broadcastTx: portalCtx.broadcastTx || null,
        verifyEvent: portalCtx.verifyEvent || null
      })).catch((err) => {
        host.textContent = `Arbiter Desk unavailable: ${String(err && err.message ? err.message : err)}`;
      });
    }
  }
}

export async function mountArbiterPortal(ctx) {
  portalCtx = ctx;
  portalRoot = ctx.root;
  if (!portalState) portalState = { signer: null, notice: "", profile: null, ownerApps: [], activePubkeys: [], pairUri: "", pairing: null, deskOpen: false };
  if (ctx.route) portalState.route = ctx.route;
  renderPortal();
  void tryRestoreNip46(ctx);
  return { render: renderPortal };
}
