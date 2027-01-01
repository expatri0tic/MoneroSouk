use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use xmr_counter_wasm_signer::{abi, crypto};

use crate::nym::format_anon_nym;

pub const OFFER_NAMESPACE: &str = "monerosouk-v1";
pub const KIND_P2P_ORDER: u32 = 38383;
pub const KIND_GIFT_WRAP: u32 = 1059;
pub const KIND_VERSION_POLICY: u32 = 30078;
pub const VERSION_POLICY_D: &str = "monerosouk-v1:version-policy";
pub const CLI_VERSION: &str = "0.3.0-beta.6";
pub const MAX_VERSION_POLICY_AGE_SEC: u64 = 90 * 86400;
pub const BOOTSTRAP_OWNER_PUBKEY: &str =
    "89ccea93718c9cfd21fc56f3037f6892b30467030ba7f1e085651f1bdf4e00b7";
pub const PROTOCOL_FEE_ADDRESS: &str =
    "85EV6M5kTmkBpaSctZuGVcZ429VcJvgvAYsMaVchp4PLZTSxPF8VXir1QjcuwPWp8Y74vVtQH9h4bLQUWef2dQJsCXxLM4f";
pub const BLOCKED_EXAMPLE_ADDRESS: &str =
    "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
pub const DEFAULT_RELAYS: [&str; 5] = [
    "wss://transport.monerosouk.com",
    "wss://relay.monostr.com",
    "wss://relay.primal.net",
    "wss://nos.lol",
    "wss://relay.damus.io",
];
pub const TOR_RELAY: &str = "ws://i3shdwlvnapgyl4vd4g3qm35tbmteor3khwcjhbfejpfvtuanketjiid.onion";
pub const DEFAULT_SENTINEL_PUBKEY: &str = "34deb7c4b668d2864c9e22e69939cb4e94d03f0949d83d26417f4b87bb96bfc2";
const MAX_NIP44_B64: usize = 131_072;
const MONERO_B58_ALPHABET: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NostrEvent {
    pub id: String,
    pub pubkey: String,
    pub created_at: u64,
    pub kind: u32,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub sig: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OrderSummary {
    pub id: String,
    pub offer_id: String,
    pub kind: u32,
    pub pubkey: String,
    pub maker_nym: String,
    #[serde(default)]
    pub maker_human_name: String,
    pub created_at: u64,
    pub side: String,
    pub currency: String,
    pub rails: Vec<String>,
    pub amount_min: f64,
    pub amount_max: f64,
    pub margin_bps: i64,
    pub deposit_bps: u32,
    pub allow_tier0: bool,
    #[serde(default)]
    pub operating_hours: String,
    pub arbiter_pub_hex: String,
}

pub fn format_margin_sentence(margin_bps: i64) -> String {
    if margin_bps == 0 {
        return "market".to_string();
    }
    let abs_pct = (margin_bps.unsigned_abs() as f64) / 100.0;
    let s = format!("{abs_pct:.2}");
    let trimmed = s.trim_end_matches('0').trim_end_matches('.');
    if margin_bps < 0 {
        format!("-{trimmed}% discount")
    } else {
        format!("{trimmed}% markup")
    }
}

fn normalize_rail_token(rail: &str) -> String {
    rail.split_whitespace().collect::<Vec<_>>().join(" ").to_ascii_uppercase()
}

fn is_exact_direct_anon_rail(up: &str) -> bool {
    matches!(
        up,
        "CASH_IN_PERSON"
            | "CASH IN PERSON"
            | "CASH IN PERSON (BALI / JAKARTA)"
            | "CASH IN PERSON (TH)"
            | "CASH IN PERSON (TOKYO / OSAKA)"
            | "CARDLESS"
            | "CARDLESS ATM"
            | "CARDLESS_ATM"
            | "BITCOIN CASH ON-CHAIN"
            | "BITCOIN LIGHTNING"
            | "BITCOIN ON-CHAIN"
            | "ETHEREUM / L2"
            | "LITECOIN ON-CHAIN"
            | "USDC (ON-CHAIN / L2)"
            | "USDT-ARBITRUM"
            | "USDT-ERC20"
            | "USDT-LIQUID"
            | "USDT-POLYGON"
            | "USDT-TRC20"
            | "USDT"
            | "USDC"
            | "BTC"
            | "LTC"
            | "ETH"
            | "BCH"
            | "LIGHTNING"
    )
}

fn is_exact_mail_anon_rail(up: &str) -> bool {
    matches!(
        up,
        "CASH_BY_MAIL"
            | "CASH BY MAIL"
            | "CASH BY MAIL (TRACKED)"
            | "CASH IN PERSON / BY MAIL (EU)"
            | "GOLD BULLION (TRACKED MAIL)"
            | "SILVER BULLION (TRACKED MAIL)"
    )
}

pub fn requires_named_payment_bucket(rail: &str) -> bool {
    let up = normalize_rail_token(rail);
    if up.is_empty() || up.starts_with("CUSTOM:") {
        return true;
    }
    !(is_exact_direct_anon_rail(&up) || is_exact_mail_anon_rail(&up))
}

pub fn rail_timing_summary(rail: &str) -> (&'static str, u64, u64) {
    let up = normalize_rail_token(rail);
    if !up.starts_with("CUSTOM:") {
        if is_exact_mail_anon_rail(&up) {
            return ("Tracked mail (10d arrival, 0d hold)", 10 * 86400, 0);
        }
        if is_exact_direct_anon_rail(&up) {
            return ("Direct settlement (90m arrival, 0d hold)", 5400, 0);
        }
        if up == "SEPA_INSTANT" || up == "SEPA INSTANT" {
            return ("SEPA Instant (1h arrival + 4d hold)", 3600, 4 * 86400);
        }
    }
    ("Reversible bank/fintech (5d arrival + 4d hold)", 5 * 86400, 4 * 86400)
}

pub fn normalize_holder_name(raw: &str) -> Result<String, String> {
    let mut out = String::new();
    let mut prev_space = true;
    for ch in raw.chars() {
        let up = ch.to_ascii_uppercase();
        if up.is_ascii_alphanumeric() {
            out.push(up);
            prev_space = false;
        } else if !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    let clean = out.trim().to_string();
    if clean.len() < 3 || clean.len() > 120 {
        return Err("BANK_HOLDER_NAME_INVALID".into());
    }
    Ok(clean)
}

pub fn compute_bank_name_commitment(holder: &str, salt_hex: &str) -> Result<(String, String), String> {
    let norm = normalize_holder_name(holder)?;
    let salt = salt_hex.trim().to_ascii_lowercase();
    if salt.len() < 32 || salt.len() > 64 || hex::decode(&salt).is_err() {
        return Err("BANK_COMMIT_BAD_SALT".into());
    }
    let mut h = Sha256::new();
    h.update(format!("MONEROSOUK_BANK_HOLDER_V1|{salt}|{norm}").as_bytes());
    Ok((norm, hex::encode(h.finalize())))
}

pub fn validate_mainnet_xmr_address(addr: &str) -> Result<(), String> {
    let clean = addr.trim();
    if clean == BLOCKED_EXAMPLE_ADDRESS {
        return Err("ENTER_YOUR_OWN_MONERO_ADDRESS".into());
    }
    if !(clean.starts_with('4') || clean.starts_with('8')) {
        return Err("MONERO_ADDRESS_MUST_START_WITH_4_OR_8".into());
    }
    if clean.len() != 95 && clean.len() != 106 {
        return Err("MONERO_ADDRESS_BAD_LENGTH".into());
    }
    if !clean.chars().all(|c| MONERO_B58_ALPHABET.contains(c)) {
        return Err("MONERO_ADDRESS_BAD_BASE58".into());
    }
    Ok(())
}

pub fn is_whole_round_fiat(amount: f64) -> bool {
    if !(amount > 0.0) || !amount.is_finite() {
        return false;
    }
    let rounded = amount.round();
    (amount - rounded).abs() < 1e-9 && ((rounded as i64) % 10 == 0)
}

pub fn now_unix_sec() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

pub fn random_bytes_32() -> Result<[u8; 32], String> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).map_err(|e| format!("RNG_ERR:{e}"))?;
    Ok(b)
}

pub fn random_hex(n: usize) -> Result<String, String> {
    let mut b = vec![0u8; n];
    getrandom::getrandom(&mut b).map_err(|e| format!("RNG_ERR:{e}"))?;
    Ok(hex::encode(b))
}

pub fn compute_event_id(
    pubkey: &str,
    created_at: u64,
    kind: u32,
    tags: &[Vec<String>],
    content: &str,
) -> String {
    let s = json!([0, pubkey, created_at, kind, tags, content]).to_string();
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

pub fn pubkey_from_sk_hex(sk_hex: &str) -> Result<String, String> {
    let sk = hex::decode(sk_hex).map_err(|_| "BAD_SK_HEX".to_string())?;
    let pub_b = abi::secp_xonly_pub(&sk).map_err(|e| format!("SECP_PUB_ERR:{e}"))?;
    Ok(hex::encode(pub_b))
}

pub fn sign_event(
    sk_hex: &str,
    kind: u32,
    tags: Vec<Vec<String>>,
    content: String,
    created_at: Option<u64>,
) -> Result<NostrEvent, String> {
    let sk = hex::decode(sk_hex).map_err(|_| "BAD_SK_HEX".to_string())?;
    let pubkey = pubkey_from_sk_hex(sk_hex)?;
    let ts = created_at.unwrap_or_else(now_unix_sec);
    let id = compute_event_id(&pubkey, ts, kind, &tags, &content);
    let id_b = hex::decode(&id).unwrap();
    let aux = random_bytes_32()?;
    let sig_b = abi::bip340_sign(&sk, &id_b, &aux).map_err(|e| format!("BIP340_SIGN:{e}"))?;
    Ok(NostrEvent { id, pubkey, created_at: ts, kind, tags, content, sig: hex::encode(sig_b) })
}

pub fn verify_event(ev: &NostrEvent) -> bool {
    if ev.id.len() != 64 || ev.pubkey.len() != 64 || ev.sig.len() != 128 {
        return false;
    }
    let exp = compute_event_id(&ev.pubkey, ev.created_at, ev.kind, &ev.tags, &ev.content);
    if exp != ev.id.to_ascii_lowercase() {
        return false;
    }
    let (Ok(pk), Ok(id), Ok(sig)) = (hex::decode(&ev.pubkey), hex::decode(&ev.id), hex::decode(&ev.sig)) else {
        return false;
    };
    abi::bip340_verify(&pk, &id, &sig) == 1
}

pub fn nip44_encrypt_str(sk_hex: &str, peer_pub_hex: &str, plaintext: &str) -> Result<String, String> {
    let sk = hex::decode(sk_hex).map_err(|_| "BAD_SK_HEX".to_string())?;
    let peer = hex::decode(peer_pub_hex).map_err(|_| "BAD_PEER_PUB".to_string())?;
    let shared = abi::secp_ecdh(&sk, &peer).map_err(|e| format!("ECDH:{e}"))?;
    let ck = crypto::nip44_conversation_key(&shared).map_err(|e| format!("NIP44_CK:{e}"))?;
    let nonce = random_bytes_32()?;
    let payload = crypto::nip44_encrypt(plaintext.as_bytes(), &ck, &nonce)
        .map_err(|e| format!("NIP44_ENC:{e}"))?;
    Ok(B64.encode(payload))
}

pub fn nip44_decrypt_str(sk_hex: &str, peer_pub_hex: &str, payload_b64: &str) -> Result<String, String> {
    if payload_b64.is_empty() || payload_b64.len() > MAX_NIP44_B64 || payload_b64.starts_with('#') {
        return Err("NIP44_BAD_LEN".into());
    }
    let raw = B64.decode(payload_b64).map_err(|_| "NIP44_BAD_B64".to_string())?;
    let sk = hex::decode(sk_hex).map_err(|_| "BAD_SK_HEX".to_string())?;
    let peer = hex::decode(peer_pub_hex).map_err(|_| "BAD_PEER_PUB".to_string())?;
    let shared = abi::secp_ecdh(&sk, &peer).map_err(|e| format!("ECDH:{e}"))?;
    let ck = crypto::nip44_conversation_key(&shared).map_err(|e| format!("NIP44_CK:{e}"))?;
    let pt = crypto::nip44_decrypt(&raw, &ck).map_err(|e| format!("NIP44_DEC:{e}"))?;
    String::from_utf8(pt).map_err(|_| "NIP44_BAD_UTF8".to_string())
}

pub fn build_nip69_order_event(
    sk_hex: &str,
    offer_id: &str,
    side: &str,
    currency: &str,
    rails: &[String],
    amount_min: f64,
    amount_max: f64,
    margin_bps: i64,
    deposit_bps: u32,
    allow_tier0: bool,
) -> Result<NostrEvent, String> {
    if !(1500..=3000).contains(&deposit_bps) { return Err("DEPOSIT_BPS_OUT_OF_RANGE".into()); }
    if rails.is_empty() { return Err("OFFER_MISSING_RAIL".into()); }
    let cur = currency.trim().to_ascii_uppercase();
    let is_buy = side.to_ascii_uppercase().contains("BUY");
    let (k_side, full_side) = if is_buy { ("buy", "MAKER_BUYS_XMR") } else { ("sell", "MAKER_SELLS_XMR") };
    let mut pm = vec!["pm".to_string()];
    pm.extend(rails.iter().cloned());
    let tags = vec![
        vec!["d".into(), format!("{OFFER_NAMESPACE}:order:{offer_id}")],
        vec!["t".into(), OFFER_NAMESPACE.into()],
        vec!["z".into(), "order".into()],
        vec!["y".into(), "monerosouk".into()],
        vec!["k".into(), k_side.into()],
        vec!["f".into(), cur.clone()],
        vec!["s".into(), "pending".into()],
        vec!["amt".into(), "0".into()],
        vec!["fa".into(), amount_min.to_string(), amount_max.to_string()],
        pm,
        vec!["premium".into(), format!("{:.2}", (margin_bps as f64) / 100.0)],
        vec!["network".into(), "mainnet".into()],
        vec!["layer".into(), "onchain".into()],
        vec!["asset".into(), "XMR".into()],
        vec!["bond".into(), deposit_bps.to_string()],
        vec!["tier0".into(), if allow_tier0 { "1" } else { "0" }.into()],
        vec!["arbiter".into(), DEFAULT_SENTINEL_PUBKEY.into()],
        vec!["ver".into(), "0.3.0-beta.6".into()],
        vec!["pv".into(), "2".into()],
        vec!["fee".into(), "1.00% taker / 0% maker".into()],
    ];
    let content = json!({
        "offerId": offer_id, "side": full_side, "currency": cur,
        "rails": rails, "rail": rails[0], "amountMin": amount_min, "amountMax": amount_max,
        "marginBps": margin_bps, "pricingMode": "FLOATING_SPOT", "depositBps": deposit_bps,
        "allowFirstBuyZeroDeposit": allow_tier0, "operatingHours": "Always available", "offerLifespanSec": 604800,
        "arbiterPubHex": DEFAULT_SENTINEL_PUBKEY,
        "status": "pending", "clientVersion": "0.3.0-beta.6", "protocolVersion": 2, "fee": "1.00% taker / 0% maker"
    }).to_string();
    sign_event(sk_hex, KIND_P2P_ORDER, tags, content, None)
}

fn tag_val<'a>(tags: &'a [Vec<String>], key: &str) -> Option<&'a [String]> {
    tags.iter().find(|t| !t.is_empty() && t[0] == key).map(|v| v.as_slice())
}

pub fn parse_order_event(ev: &NostrEvent) -> Option<OrderSummary> {
    if !verify_event(ev) || ev.kind != KIND_P2P_ORDER { return None; }
    if tag_val(&ev.tags, "t").and_then(|t| t.get(1)).map(String::as_str) != Some(OFFER_NAMESPACE) { return None; }
    if tag_val(&ev.tags, "z").and_then(|t| t.get(1)).map(String::as_str) != Some("order") { return None; }
    let status = tag_val(&ev.tags, "s").and_then(|t| t.get(1)).map(String::as_str).unwrap_or("pending");
    if matches!(status, "canceled" | "cancelled" | "completed") { return None; }
    let body: Value = serde_json::from_str(&ev.content).unwrap_or(Value::Null);
    let d_raw = tag_val(&ev.tags, "d").and_then(|t| t.get(1)).map(String::as_str).unwrap_or("");
    let offer_id = body.get("offerId").and_then(Value::as_str).map(String::from)
        .unwrap_or_else(|| d_raw.trim_start_matches("monerosouk-v1:order:").to_string());
    if offer_id.is_empty() { return None; }
    let pm: Vec<String> = tag_val(&ev.tags, "pm").map(|t| t.iter().skip(1).cloned().collect()).unwrap_or_default();
    let rails = body.get("rails").and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect::<Vec<_>>())
        .filter(|v| !v.is_empty()).unwrap_or(pm);
    let fa = tag_val(&ev.tags, "fa");
    let amount_min = body.get("amountMin").and_then(Value::as_f64)
        .or_else(|| fa.and_then(|t| t.get(1)).and_then(|s| s.parse().ok())).unwrap_or(0.0);
    let amount_max = body.get("amountMax").and_then(Value::as_f64)
        .or_else(|| fa.and_then(|t| t.get(2)).and_then(|s| s.parse().ok())).unwrap_or(amount_min);
    let k = tag_val(&ev.tags, "k").and_then(|t| t.get(1)).map(String::as_str).unwrap_or("sell");
    let side = body.get("side").and_then(Value::as_str).map(String::from)
        .unwrap_or_else(|| if k == "buy" { "MAKER_BUYS_XMR".into() } else { "MAKER_SELLS_XMR".into() });
    let currency = body.get("currency").and_then(Value::as_str)
        .or_else(|| tag_val(&ev.tags, "f").and_then(|t| t.get(1)).map(String::as_str))
        .unwrap_or("").to_ascii_uppercase();
    let deposit_bps = body.get("depositBps").and_then(Value::as_u64)
        .or_else(|| tag_val(&ev.tags, "bond").and_then(|t| t.get(1)).and_then(|s| s.parse().ok()))
        .unwrap_or(1500) as u32;
    let margin_bps = body.get("marginBps").and_then(Value::as_i64).unwrap_or(0);
    let allow_tier0 = body.get("allowFirstBuyZeroDeposit").and_then(Value::as_bool)
        .unwrap_or_else(|| tag_val(&ev.tags, "tier0").and_then(|t| t.get(1)).map(String::as_str) == Some("1"));
    let operating_hours = body.get("operatingHours").and_then(Value::as_str)
        .unwrap_or("Always available").to_string();
    let nym = format_anon_nym(&ev.pubkey);
    Some(OrderSummary {
        id: ev.id.clone(), offer_id, kind: ev.kind, pubkey: ev.pubkey.clone(),
        maker_nym: nym.display, maker_human_name: nym.human_name, created_at: ev.created_at,
        side, currency, rails, amount_min, amount_max, margin_bps,
        deposit_bps: deposit_bps.clamp(1500, 3000), allow_tier0, operating_hours,
        arbiter_pub_hex: DEFAULT_SENTINEL_PUBKEY.into(),
    })
}

fn parse_semver_parts(v: &str) -> Option<(u64, u64, u64, i64)> {
    let s = v.trim().strip_prefix('v').unwrap_or(v.trim());
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (s, None),
    };
    let mut parts = core.split('.');
    let maj: u64 = parts.next()?.parse().ok()?;
    let min: u64 = parts.next()?.parse().ok()?;
    let pat: u64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() { return None; }
    let pre_rank = match pre {
        None => i64::MAX,
        Some(p) => {
            if let Some(n) = p.strip_prefix("beta.").and_then(|x| x.parse::<i64>().ok()) {
                1000 + n
            } else if let Some(n) = p.strip_prefix("rc.").and_then(|x| x.parse::<i64>().ok()) {
                2000 + n
            } else if let Some(n) = p.strip_prefix("alpha.").and_then(|x| x.parse::<i64>().ok()) {
                n
            } else {
                return None;
            }
        }
    };
    Some((maj, min, pat, pre_rank))
}

pub fn evaluate_version_policy(events: &[NostrEvent], current_version: &str, now_sec: u64) -> Option<String> {
    let cur = parse_semver_parts(current_version)?;
    let max_ts = now_sec.saturating_add(600);
    let min_ts = now_sec.saturating_sub(MAX_VERSION_POLICY_AGE_SEC);
    let mut newest: Option<(&NostrEvent, Value)> = None;
    for ev in events {
        if ev.kind != KIND_VERSION_POLICY || !ev.pubkey.eq_ignore_ascii_case(BOOTSTRAP_OWNER_PUBKEY) {
            continue;
        }
        if ev.created_at == 0 || ev.created_at > max_ts || ev.created_at < min_ts {
            continue;
        }
        if tag_val(&ev.tags, "d").and_then(|t| t.get(1)).map(String::as_str) != Some(VERSION_POLICY_D) {
            continue;
        }
        if let Some(exp) = tag_val(&ev.tags, "expiration").and_then(|t| t.get(1)).and_then(|s| s.parse::<u64>().ok()) {
            if exp > 0 && exp <= now_sec { continue; }
        }
        let Ok(body) = serde_json::from_str::<Value>(&ev.content) else { continue; };
        if let Some(exp) = body.get("expiresAt").and_then(Value::as_u64) {
            if exp > 0 && exp <= now_sec { continue; }
        }
        if !verify_event(ev) { continue; }
        if newest.as_ref().map(|(p, _)| ev.created_at > p.created_at).unwrap_or(true) {
            newest = Some((ev, body));
        }
    }
    let (_, body) = newest?;
    let min_v_str = body.get("minAllowedVersion").and_then(Value::as_str).unwrap_or(current_version);
    let min_v = parse_semver_parts(min_v_str)?;
    let halt = body.get("haltNewTrades").and_then(Value::as_bool).unwrap_or(false);
    if halt || cur < min_v {
        let msg = body.get("alertText").and_then(Value::as_str).unwrap_or("").trim();
        if !msg.is_empty() {
            return Some(format!("VERSION_GATE_BLOCKED: {msg}"));
        }
        return Some(format!("VERSION_GATE_BLOCKED: Update to v{min_v_str} or newer before starting new trades."));
    }
    None
}

pub const MAX_OFFER_LIFESPAN_SEC: u64 = 30 * 86400;

pub fn merge_order_events(events: &[NostrEvent]) -> Vec<OrderSummary> {
    merge_order_events_at(events, now_unix_sec())
}

pub fn merge_order_events_at(events: &[NostrEvent], now_sec: u64) -> Vec<OrderSummary> {
    use std::collections::HashMap;
    let mut newest: HashMap<(String, String), (&NostrEvent, bool)> = HashMap::new();
    for ev in events {
        if ev.kind != KIND_P2P_ORDER || !verify_event(ev) { continue; }
        if tag_val(&ev.tags, "t").and_then(|t| t.get(1)).map(String::as_str) != Some(OFFER_NAMESPACE) { continue; }
        if tag_val(&ev.tags, "z").and_then(|t| t.get(1)).map(String::as_str) != Some("order") { continue; }
        let body: Value = serde_json::from_str(&ev.content).unwrap_or(Value::Null);
        let d_raw = tag_val(&ev.tags, "d").and_then(|t| t.get(1)).map(String::as_str).unwrap_or("");
        let offer_id = body.get("offerId").and_then(Value::as_str).map(String::from)
            .unwrap_or_else(|| d_raw.trim_start_matches("monerosouk-v1:order:").to_string());
        if offer_id.is_empty() { continue; }
        let status = tag_val(&ev.tags, "s").and_then(|t| t.get(1)).map(String::as_str)
            .or_else(|| body.get("status").and_then(Value::as_str))
            .unwrap_or("pending");
        let tombstone = matches!(status.to_ascii_lowercase().as_str(), "canceled" | "cancelled" | "completed");
        let key = (ev.pubkey.to_ascii_lowercase(), offer_id);
        match newest.get(&key) {
            Some((prev, prev_tomb)) if prev.created_at > ev.created_at || (prev.created_at == ev.created_at && *prev_tomb && !tombstone) => {}
            _ => { newest.insert(key, (ev, tombstone)); }
        }
    }
    let mut out: Vec<OrderSummary> = newest.into_values()
        .filter(|(_, tomb)| !*tomb)
        .filter(|(ev, _)| {
            if now_sec == 0 || ev.created_at == 0 { return true; }
            if let Some(exp) = tag_val(&ev.tags, "expiration").and_then(|t| t.get(1)).and_then(|s| s.parse::<u64>().ok()) {
                if exp > 0 && now_sec >= exp { return false; }
            }
            let body: Value = serde_json::from_str(&ev.content).unwrap_or(Value::Null);
            let life = body.get("offerLifespanSec").and_then(Value::as_u64)
                .filter(|v| *v > 0)
                .map(|v| v.clamp(60, MAX_OFFER_LIFESPAN_SEC))
                .unwrap_or(MAX_OFFER_LIFESPAN_SEC);
            now_sec <= ev.created_at.saturating_add(life)
        })
        .filter_map(|(ev, _)| parse_order_event(ev))
        .collect();
    out.sort_by(|a, b| b.created_at.cmp(&a.created_at).then_with(|| a.offer_id.cmp(&b.offer_id)));
    dedup_identical_maker_orders(&mut out);
    out
}

pub fn dedup_identical_maker_orders(out: &mut Vec<OrderSummary>) {
    let mut seen_terms = std::collections::HashSet::new();
    out.retain(|o| {
        let mut r_list: Vec<String> = o.rails.iter().map(|r| {
            let up = normalize_rail_token(r);
            let stripped = up.strip_prefix("CUSTOM:").unwrap_or(&up).trim();
            match stripped {
                "PROMPTPAY QR" => "PROMPTPAY".to_string(),
                "SEPA INSTANT" => "SEPA".to_string(),
                other => other.to_string(),
            }
        }).collect();
        r_list.sort();
        let key = format!(
            "{}|{}|{}|{}|{}|{:.4}|{:.4}|{}",
            o.pubkey.to_ascii_lowercase(),
            o.side,
            o.currency,
            r_list.join(","),
            o.margin_bps,
            o.amount_min,
            o.amount_max,
            o.deposit_bps
        );
        seen_terms.insert(key)
    });
}


#[cfg(test)]
mod beta4_dedup_tests {
    use super::*;

    fn sample_order(offer_id: &str, created_at: u64, rail: &str, margin_bps: i64) -> OrderSummary {
        OrderSummary {
            id: format!("ev-{offer_id}"),
            offer_id: offer_id.to_string(),
            kind: KIND_P2P_ORDER,
            pubkey: "aa".repeat(32),
            maker_nym: "azure-puma-51".to_string(),
            maker_human_name: "Azure Puma 51".to_string(),
            created_at,
            side: "MAKER_SELLS_XMR".to_string(),
            currency: "USD".to_string(),
            rails: vec![rail.to_string()],
            amount_min: 38.58,
            amount_max: 77.16,
            margin_bps,
            deposit_bps: 1500,
            allow_tier0: false,
            operating_hours: "Always available".to_string(),
            arbiter_pub_hex: "bb".repeat(32),
        }
    }

    #[test]
    fn collapses_duplicate_maker_orders_and_aliases() {
        let mut list = vec![
            sample_order("ORD-3", 300, "CUSTOM: PAYPAL", 150),
            sample_order("ORD-2", 200, "PAYPAL", 150),
            sample_order("ORD-1", 100, "CUSTOM: PAYPAL", 150),
            sample_order("ORD-DIFF", 250, "CUSTOM: PAYPAL", 220),
        ];
        dedup_identical_maker_orders(&mut list);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].offer_id, "ORD-3");
        assert_eq!(list[1].offer_id, "ORD-DIFF");
    }
}
