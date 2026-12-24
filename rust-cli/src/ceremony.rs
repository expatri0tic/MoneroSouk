use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::time::{Duration, Instant};
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Error as WsError, Message};
use xmr_counter_wasm_signer::abi;

use crate::nostr::{
    nip44_decrypt_str, nip44_encrypt_str, random_bytes_32, random_hex, sign_event, verify_event,
    NostrEvent, KIND_GIFT_WRAP, PROTOCOL_FEE_ADDRESS,
};
use crate::socks_ws::{connect_relay_ws_with_ctl, send_text_frame, RelaySocket, MAX_WS_BYTES};

pub const KIND_ROOM_RUMOR: u32 = 24200;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Peer {
    pub role: u16,
    pub room_pub_hex: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DkgResult {
    pub group_pub_hex: String,
    pub view_scalar_hex: String,
    pub keys_hex: String,
    pub deposit_address: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EscrowSignResult {
    pub txid_hex: String,
    pub tx_hex: String,
    pub miner_fee: String,
    pub input_total: String,
    pub fee_amount: String,
    pub secondary_amount: String,
    pub tx_lock_digest_hex: String,
}

const VALID_ROUNDS: &[&str] = &[
    "ID_PUB", "DKG_R1", "DKG_R2", "DKG_FINALIZED",
    "SIGN_PROPOSAL", "SIGN_PREPROCESS", "SIGN_SHARE", "SIGN_COMPLETE",
    "TX_PROPOSAL", "TX_PREPROCESS", "TX_SHARE", "TX_COMPLETE",
    "ESCROW_PROPOSAL", "ESCROW_PREPROCESS", "ESCROW_SHARE", "ESCROW_COMPLETE",
];

fn valid_round_and_attempt(round: &str, attempt: &str) -> bool {
    if !VALID_ROUNDS.contains(&round) {
        return false;
    }
    if matches!(round, "ID_PUB" | "DKG_R1" | "DKG_R2" | "DKG_FINALIZED") {
        return attempt.is_empty();
    }
    attempt.is_empty() || (attempt.len() == 16 && attempt.bytes().all(|b| b.is_ascii_hexdigit()))
}

pub struct RoomSession {
    pub trade_id: String,
    pub role: u16,
    pub room_seed_hex: String,
    pub room_pub_hex: String,
    pub peers: Vec<Peer>,
    pub sockets: Vec<RelaySocket>,
    seq: u64,
    seen_ids: HashSet<String>,
    received: HashMap<String, Value>,
}

impl RoomSession {
    pub fn connect(
        trade_id: &str,
        role: u16,
        room_seed_hex: &str,
        peers: Vec<Peer>,
        relay_url: &str,
        socks5_proxy: Option<&str>,
    ) -> Result<Self, String> {
        let urls: Vec<String> = relay_url
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        Self::connect_relays(trade_id, role, room_seed_hex, peers, &urls, socks5_proxy)
    }

    pub fn connect_relays(
        trade_id: &str,
        role: u16,
        room_seed_hex: &str,
        peers: Vec<Peer>,
        relay_urls: &[String],
        socks5_proxy: Option<&str>,
    ) -> Result<Self, String> {
        if relay_urls.is_empty() {
            return Err("NO_RELAYS_CONFIGURED".into());
        }
        let self_peer = peers
            .iter()
            .find(|p| p.role == role)
            .ok_or_else(|| "SELF_NOT_IN_PEERS".to_string())?;
        let room_pub_hex = self_peer.room_pub_hex.to_ascii_lowercase();
        let sub_id = format!("rm-{}-{}", role, random_hex(4)?);
        let req = json!(["REQ", sub_id, {"kinds": [KIND_GIFT_WRAP], "#p": [&room_pub_hex], "limit": 100}]).to_string();
        let mut sockets = Vec::new();
        let mut last_err = String::from("NO_RELAY_CONNECTED");
        for url in relay_urls {
            match connect_relay_ws_with_ctl(url, socks5_proxy, Duration::from_secs(10)) {
                Ok((mut ws, ctl)) => {
                    if send_text_frame(&mut ws, req.clone()).is_ok() {
                        if let Some(s) = ctl {
                            let _ = s.set_read_timeout(Some(Duration::from_millis(60)));
                        } else if let MaybeTlsStream::Plain(s) = ws.get_ref() {
                            let _ = s.set_read_timeout(Some(Duration::from_millis(60)));
                        }
                        sockets.push(ws);
                    }
                }
                Err(e) => last_err = e,
            }
        }
        if sockets.is_empty() {
            return Err(last_err);
        }
        Ok(Self {
            trade_id: trade_id.to_string(),
            role,
            room_seed_hex: room_seed_hex.to_ascii_lowercase(),
            room_pub_hex,
            peers,
            sockets,
            seq: 0,
            seen_ids: HashSet::new(),
            received: HashMap::new(),
        })
    }

    fn key(round: &str, role: u16, attempt: &str) -> String {
        format!("{round}|{role}|{attempt}")
    }

    fn publish_to(&mut self, round: &str, payload: &Value, attempt: &str, targets: &[Peer]) -> Result<(), String> {
        self.seq += 1;
        let rumor = json!({
            "kind": KIND_ROOM_RUMOR,
            "trade_id": self.trade_id,
            "role": self.role,
            "round": round,
            "seq": self.seq,
            "attempt": attempt,
            "tags": [["d", &self.trade_id], ["round", round], ["from", self.role.to_string()]],
            "payload": payload
        })
        .to_string();
        for peer in targets {
            if peer.role == self.role { continue; }
            let ct = nip44_encrypt_str(&self.room_seed_hex, &peer.room_pub_hex, &rumor)?;
            let outer_sk = random_hex(32)?;
            let ev = sign_event(&outer_sk, KIND_GIFT_WRAP, vec![vec!["p".into(), peer.room_pub_hex.clone()]], ct, None)?;
            let frame = json!(["EVENT", ev]).to_string();
            let mut sent_any = false;
            for ws in &mut self.sockets {
                if send_text_frame(ws, frame.clone()).is_ok() {
                    sent_any = true;
                }
            }
            if !sent_any {
                return Err("ALL_ROOM_RELAYS_SEND_FAILED".into());
            }
        }
        Ok(())
    }

    fn send(&mut self, round: &str, payload: Value, attempt: &str) -> Result<(), String> {
        self.received.insert(Self::key(round, self.role, attempt), payload.clone());
        let peers = self.peers.clone();
        self.publish_to(round, &payload, attempt, &peers)
    }

    fn poll_once(&mut self) -> Result<(), String> {
        let mut alive = 0usize;
        for ws in &mut self.sockets {
            match ws.read() {
                Ok(Message::Text(txt)) => {
                    alive += 1;
                    if txt.len() > MAX_WS_BYTES { continue; }
                    let Ok(arr) = serde_json::from_str::<Value>(&txt) else { continue; };
                    if arr.get(0).and_then(Value::as_str) != Some("EVENT") { continue; }
                    let Some(v) = arr.get(2) else { continue; };
                    let Ok(mut ev) = serde_json::from_value::<NostrEvent>(v.clone()) else { continue; };
                    ev.id = ev.id.to_ascii_lowercase();
                    if ev.kind != KIND_GIFT_WRAP || self.seen_ids.contains(&ev.id) || !verify_event(&ev) {
                        continue;
                    }
                    if self.seen_ids.len() >= 2048 {
                        self.seen_ids.clear();
                    }
                    self.seen_ids.insert(ev.id.clone());
                    for peer in &self.peers {
                        if peer.role == self.role { continue; }
                        let Ok(plain) = nip44_decrypt_str(&self.room_seed_hex, &peer.room_pub_hex, &ev.content) else { continue; };
                        let Ok(rumor) = serde_json::from_str::<Value>(&plain) else { continue; };
                        if rumor.get("trade_id").and_then(Value::as_str) != Some(self.trade_id.as_str()) { continue; }
                        if rumor.get("role").and_then(Value::as_u64) != Some(peer.role as u64) { continue; }
                        let Some(round) = rumor.get("round").and_then(Value::as_str) else { continue; };
                        let attempt = rumor.get("attempt").and_then(Value::as_str).unwrap_or("");
                        if !valid_round_and_attempt(round, attempt) || self.received.len() >= 64 {
                            continue;
                        }
                        let Some(payload) = rumor.get("payload").cloned() else { continue; };
                        let k = Self::key(round, peer.role, attempt);
                        self.received.entry(k).or_insert(payload);
                        break;
                    }
                }
                Ok(Message::Ping(p)) => {
                    alive += 1;
                    let _ = ws.send(Message::Pong(p));
                }
                Err(WsError::Io(e)) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    alive += 1;
                }
                Err(_) => {}
                _ => { alive += 1; }
            }
        }
        if alive == 0 {
            return Err("ALL_ROOM_RELAYS_DISCONNECTED".into());
        }
        Ok(())
    }

    fn wait_for(&mut self, round: &str, roles: &[u16], attempt: Option<&str>, timeout: Duration) -> Result<String, String> {
        let start = Instant::now();
        loop {
            if let Some(att) = attempt {
                if roles.iter().all(|r| self.received.contains_key(&Self::key(round, *r, att))) {
                    return Ok(att.to_string());
                }
            } else {
                let prefix = format!("{round}|{}|", roles[0]);
                if let Some((k, _)) = self.received.iter().find(|(k, _)| k.starts_with(&prefix)) {
                    let att = k.split('|').nth(2).unwrap_or("").to_string();
                    if roles.iter().all(|r| self.received.contains_key(&Self::key(round, *r, &att))) {
                        return Ok(att);
                    }
                }
            }
            if start.elapsed() > timeout { return Err(format!("CEREMONY_TIMEOUT:{round}")); }
            self.poll_once()?;
        }
    }

    pub fn run_dkg(&mut self, contract_digest_hex: &str, timeout: Duration) -> Result<DkgResult, String> {
        let id_priv = random_bytes_32()?;
        let id_pub = abi::dkg_id_pub(&id_priv).map_err(|e| format!("DKG_ID_PUB:{e}"))?;
        self.send("ID_PUB", json!({ "idPubHex": hex::encode(&id_pub) }), "")?;
        self.wait_for("ID_PUB", &[1, 2, 3], Some(""), timeout)?;
        let mut pins = Vec::with_capacity(96);
        for r in [1u16, 2, 3] {
            let h = self.received[&Self::key("ID_PUB", r, "")]["idPubHex"].as_str().ok_or("BAD_ID_PUB")?;
            pins.extend_from_slice(&hex::decode(h).map_err(|_| "BAD_ID_PUB_HEX")?);
        }

        let r1_seed = random_bytes_32()?;
        let r1_out = abi::dkg_r1(self.role, 2, 3, &r1_seed, &id_priv).map_err(|e| format!("DKG_R1:{e}"))?;
        let handle = u32::from_le_bytes(r1_out[0..4].try_into().unwrap());
        self.send("DKG_R1", json!({ "packetHex": hex::encode(&r1_out[4..]) }), "")?;
        self.wait_for("DKG_R1", &[1, 2, 3], Some(""), timeout)?;
        let mut r1_all = Vec::new();
        for r in [1u16, 2, 3] {
            let h = self.received[&Self::key("DKG_R1", r, "")]["packetHex"].as_str().ok_or("BAD_R1")?;
            r1_all.extend_from_slice(&hex::decode(h).map_err(|_| "BAD_R1_HEX")?);
        }

        let r2_seed = random_bytes_32()?;
        let r2_out = abi::dkg_r2(handle, &r2_seed, &r1_all, &pins).map_err(|e| format!("DKG_R2:{e}"))?;
        if r2_out.is_empty() || r2_out.len() % 164 != 0 { return Err("DKG_R2_BAD_LEN".into()); }
        self.received.insert(Self::key("DKG_R2", self.role, ""), json!({ "r2Hex": "" }));
        for chunk in r2_out.chunks_exact(164) {
            let to = u16::from_le_bytes([chunk[2], chunk[3]]);
            let peer = self.peers.iter().find(|p| p.role == to).cloned().ok_or("DKG_R2_TARGET")?;
            self.publish_to("DKG_R2", &json!({ "r2Hex": hex::encode(chunk) }), "", &[peer])?;
        }
        self.wait_for("DKG_R2", &[1, 2, 3], Some(""), timeout)?;
        let mut r2_all = Vec::new();
        for r in [1u16, 2, 3] {
            let h = self.received[&Self::key("DKG_R2", r, "")]["r2Hex"].as_str().unwrap_or("");
            if !h.is_empty() { r2_all.extend_from_slice(&hex::decode(h).map_err(|_| "BAD_R2_HEX")?); }
        }

        let fin = abi::dkg_finalize(handle, &r1_all, &pins, &r2_all).map_err(|e| format!("DKG_FIN:{e}"))?;
        let (group_pub, view_scalar, keys) = (&fin[0..32], &fin[32..64], &fin[64..]);
        let addr_bytes = abi::encode_address(0, group_pub, view_scalar).map_err(|e| format!("ENCODE_ADDR:{e}"))?;
        let deposit_address = String::from_utf8(addr_bytes).map_err(|_| "BAD_ADDR_UTF8")?;
        let group_pub_hex = hex::encode(group_pub);
        self.send("DKG_FINALIZED", json!({
            "groupPubHex": group_pub_hex,
            "depositAddress": deposit_address,
            "contractDigestHex": contract_digest_hex
        }), "")?;
        self.wait_for("DKG_FINALIZED", &[1, 2, 3], Some(""), timeout)?;
        for r in [1u16, 2, 3] {
            let p = &self.received[&Self::key("DKG_FINALIZED", r, "")];
            if p["groupPubHex"].as_str() != Some(group_pub_hex.as_str())
                || p["depositAddress"].as_str() != Some(deposit_address.as_str())
                || p["contractDigestHex"].as_str().unwrap_or("") != contract_digest_hex
            {
                return Err("DKG_FINALIZED_MISMATCH".into());
            }
        }
        Ok(DkgResult {
            group_pub_hex,
            view_scalar_hex: hex::encode(view_scalar),
            keys_hex: hex::encode(keys),
            deposit_address,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_escrow_sign(
        &mut self,
        coalition_in: [u16; 2],
        keys_hex: &str,
        deposit_address: &str,
        primary_recipient: &str,
        secondary_recipient: &str,
        secondary_amount: u64,
        fee_address: &str,
        fee_bps: u32,
        fee_base_amount: u64,
        inputs_hex: &str,
        ovk_hex: &str,
        timeout: Duration,
    ) -> Result<EscrowSignResult, String> {
        let mut coalition = coalition_in;
        coalition.sort_unstable();
        if coalition[0] == coalition[1] || !coalition.contains(&self.role) {
            return Err("BAD_COALITION".into());
        }
        if fee_bps == 0 && !coalition.contains(&3) {
            return Err("ZERO_FEE_REFUND_REQUIRES_ARBITER".into());
        }
        if fee_bps > 0 && !coalition.contains(&3) && fee_address != PROTOCOL_FEE_ADDRESS {
            return Err("PROTOCOL_FEE_ADDRESS_MISMATCH".into());
        }
        let inputs = hex::decode(inputs_hex).map_err(|_| "BAD_INPUTS_HEX")?;
        let local_total = sum_inputs_atomic(&inputs)?;
        let proposer = coalition[0];

        let attempt = if self.role == proposer {
            let att = random_hex(8)?;
            let ovk = hex::decode(ovk_hex).map_err(|_| "BAD_OVK_HEX")?;
            let built = abi::build_escrow_tx(
                16, 0, &ovk, &inputs,
                primary_recipient.as_bytes(),
                secondary_recipient.as_bytes(), secondary_amount,
                fee_address.as_bytes(), fee_bps, fee_base_amount,
                deposit_address.as_bytes(), 20_000, 10_000,
            ).map_err(|e| format!("BUILD_ESCROW_TX:{e}"))?;
            let parsed = parse_build_escrow_out(&built)?;
            self.send("ESCROW_PROPOSAL", json!({
                "attempt": att,
                "minerFee": parsed.0.to_string(),
                "inputTotal": parsed.1.to_string(),
                "feeAmount": parsed.2.to_string(),
                "secondaryAmount": parsed.3.to_string(),
                "txHex": parsed.4,
                "txKeys": parsed.5,
                "txLockDigestHex": parsed.6,
                "primaryRecipient": primary_recipient,
                "secondaryRecipient": secondary_recipient,
                "feeAddress": fee_address,
                "feeBps": fee_bps,
                "feeBaseAmount": fee_base_amount.to_string()
            }), &att)?;
            att
        } else {
            self.wait_for("ESCROW_PROPOSAL", &[proposer], None, timeout)?
        };

        let prop = self.received[&Self::key("ESCROW_PROPOSAL", proposer, &attempt)].clone();
        let tx_hex = prop["txHex"].as_str().ok_or("ESCROW_BAD_TX")?;
        let lock_hex = prop["txLockDigestHex"].as_str().ok_or("ESCROW_BAD_DIGEST")?;
        let prop_total: u64 = prop["inputTotal"].as_str().unwrap_or("0").parse().unwrap_or(0);
        if prop_total != local_total { return Err("ESCROW_INPUT_TOTAL_MISMATCH".into()); }

        let keys_b = hex::decode(keys_hex).map_err(|_| "BAD_KEYS_HEX")?;
        let tx_b = hex::decode(tx_hex).map_err(|_| "BAD_TX_HEX")?;
        let lock_b = hex::decode(lock_hex).map_err(|_| "BAD_LOCK_HEX")?;
        let seed = random_bytes_32()?;
        let pre = abi::tx_preprocess_escrow(
            &keys_b, &tx_b, &seed, &lock_b,
            primary_recipient.as_bytes(),
            secondary_recipient.as_bytes(), secondary_amount,
            fee_address.as_bytes(), fee_bps, fee_base_amount,
            deposit_address.as_bytes(), local_total,
        ).map_err(|e| format!("TX_PREPROCESS_ESCROW:{e}"))?;
        let handle = u32::from_le_bytes(pre[0..4].try_into().unwrap());
        self.send("ESCROW_PREPROCESS", json!({ "attempt": attempt, "preprocessHex": hex::encode(&pre[4..]) }), &attempt)?;
        self.wait_for("ESCROW_PREPROCESS", &coalition, Some(&attempt), timeout)?;

        let other = if coalition[0] == self.role { coalition[1] } else { coalition[0] };
        let other_pre = hex::decode(
            self.received[&Self::key("ESCROW_PREPROCESS", other, &attempt)]["preprocessHex"]
                .as_str().ok_or("BAD_OTHER_PRE")?
        ).map_err(|_| "BAD_OTHER_PRE_HEX")?;
        let share = abi::tx_share(handle, &abi::frame(other, &other_pre)).map_err(|e| format!("TX_SHARE:{e}"))?;
        self.send("ESCROW_SHARE", json!({ "attempt": attempt, "shareHex": hex::encode(&share) }), &attempt)?;
        self.wait_for("ESCROW_SHARE", &coalition, Some(&attempt), timeout)?;

        let other_share = hex::decode(
            self.received[&Self::key("ESCROW_SHARE", other, &attempt)]["shareHex"]
                .as_str().ok_or("BAD_OTHER_SHARE")?
        ).map_err(|_| "BAD_OTHER_SHARE_HEX")?;
        let done = abi::tx_complete(handle, &abi::frame(other, &other_share)).map_err(|e| format!("TX_COMPLETE:{e}"))?;
        let txid_hex = hex::encode(&done[0..32]);
        let signed_tx_hex = hex::encode(&done[32..]);
        self.send("ESCROW_COMPLETE", json!({ "attempt": attempt, "txidHex": txid_hex }), &attempt)?;
        self.wait_for("ESCROW_COMPLETE", &coalition, Some(&attempt), timeout)?;

        Ok(EscrowSignResult {
            txid_hex,
            tx_hex: signed_tx_hex,
            miner_fee: prop["minerFee"].as_str().unwrap_or("0").to_string(),
            input_total: prop["inputTotal"].as_str().unwrap_or("0").to_string(),
            fee_amount: prop["feeAmount"].as_str().unwrap_or("0").to_string(),
            secondary_amount: prop["secondaryAmount"].as_str().unwrap_or("0").to_string(),
            tx_lock_digest_hex: lock_hex.to_string(),
        })
    }
}

pub fn sum_inputs_atomic(buf: &[u8]) -> Result<u64, String> {
    if buf.len() < 4 { return Err("BAD_INPUTS".into()); }
    let n = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
    if n == 0 || n > 8 { return Err("BAD_INPUTS".into()); }
    let mut off = 4usize;
    let mut total = 0u64;
    for _ in 0..n {
        if off + 4 > buf.len() { return Err("BAD_INPUTS".into()); }
        let ring_len = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        let skip = ring_len.checked_mul(72).and_then(|v| v.checked_add(68)).ok_or("BAD_INPUTS")?;
        if off + skip + 8 > buf.len() { return Err("BAD_INPUTS".into()); }
        off += skip;
        let amt = u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
        off += 8;
        total = total.checked_add(amt).ok_or("INPUT_SUM_OVERFLOW")?;
    }
    if off != buf.len() { return Err("BAD_INPUTS_TRAILING".into()); }
    Ok(total)
}

#[allow(clippy::type_complexity)]
fn parse_build_escrow_out(out: &[u8]) -> Result<(u64, u64, u64, u64, String, Vec<String>, String), String> {
    if out.len() < 37 || out[0] != 2 { return Err("BUILD_ESCROW_BAD_VER".into()); }
    let miner_fee = u64::from_le_bytes(out[1..9].try_into().unwrap());
    let input_total = u64::from_le_bytes(out[9..17].try_into().unwrap());
    let fee_amount = u64::from_le_bytes(out[17..25].try_into().unwrap());
    let sec_amount = u64::from_le_bytes(out[25..33].try_into().unwrap());
    let tx_len = u32::from_le_bytes(out[33..37].try_into().unwrap()) as usize;
    let mut off = 37usize;
    let tx_hex = hex::encode(&out[off..off + tx_len]);
    off += tx_len;
    let nkeys = u32::from_le_bytes(out[off..off + 4].try_into().unwrap()) as usize;
    off += 4;
    let mut keys = Vec::with_capacity(nkeys);
    for _ in 0..nkeys {
        keys.push(hex::encode(&out[off..off + 32]));
        off += 32;
    }
    if off + 32 != out.len() { return Err("BUILD_ESCROW_BAD_LEN".into()); }
    let lock_hex = hex::encode(&out[off..off + 32]);
    Ok((miner_fee, input_total, fee_amount, sec_amount, tx_hex, keys, lock_hex))
}
