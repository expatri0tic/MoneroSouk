use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::Duration;
use tungstenite::Message;

use crate::nostr::{random_hex, verify_event, NostrEvent};
use crate::socks_ws::{connect_relay_ws, send_text_frame};

const MAX_WS_FRAME: usize = 262_144;

pub fn query_relays_once(
    relays: &[String],
    filter: &Value,
    socks5_proxy: Option<&str>,
    timeout: Duration,
) -> Vec<NostrEvent> {
    let mut by_id: HashMap<String, NostrEvent> = HashMap::new();
    let sub_id = format!("ms-{}", random_hex(4).unwrap_or_else(|_| "0000".into()));
    let req_msg = json!(["REQ", &sub_id, filter]).to_string();
    let close_msg = json!(["CLOSE", &sub_id]).to_string();

    for relay in relays {
        let Ok(mut ws) = connect_relay_ws(relay, socks5_proxy, timeout) else { continue; };
        if send_text_frame(&mut ws, req_msg.clone()).is_err() { continue; }
        loop {
            match ws.read() {
                Ok(Message::Text(txt)) => {
                    if txt.len() > MAX_WS_FRAME { continue; }
                    let Ok(arr) = serde_json::from_str::<Value>(&txt) else { continue; };
                    match arr.get(0).and_then(Value::as_str) {
                        Some("EVENT") => {
                            if let Some(v) = arr.get(2) {
                                if let Ok(ev) = serde_json::from_value::<NostrEvent>(v.clone()) {
                                    if verify_event(&ev) { by_id.insert(ev.id.clone(), ev); }
                                }
                            }
                        }
                        Some("EOSE") => {
                            let _ = send_text_frame(&mut ws, close_msg.clone());
                            break;
                        }
                        _ => {}
                    }
                }
                Ok(Message::Ping(p)) => { let _ = ws.send(Message::Pong(p)); }
                Ok(Message::Close(_)) | Err(_) => break,
                _ => {}
            }
        }
        let _ = ws.close(None);
    }
    by_id.into_values().collect()
}

pub fn publish_event_to_relays(
    relays: &[String],
    ev: &NostrEvent,
    socks5_proxy: Option<&str>,
    timeout: Duration,
) -> (usize, usize) {
    let msg = json!(["EVENT", ev]).to_string();
    let mut ok = 0usize;
    for relay in relays {
        let Ok(mut ws) = connect_relay_ws(relay, socks5_proxy, timeout) else { continue; };
        if send_text_frame(&mut ws, msg.clone()).is_ok() {
            ok += 1;
            let _ = ws.read();
        }
        let _ = ws.close(None);
    }
    (ok, relays.len())
}
