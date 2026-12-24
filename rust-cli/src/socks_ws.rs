use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;
use tungstenite::protocol::WebSocketConfig;
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{client_tls_with_config, Message, WebSocket};
use url::Url;

pub type RelaySocket = WebSocket<MaybeTlsStream<TcpStream>>;

pub const MAX_WS_BYTES: usize = 262_144;

/// Connect over SOCKS5 with ATYP=0x03 (remote DNS) so hostnames never leak outside Tor.
pub fn connect_via_socks5(
    proxy_addr: &str,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<TcpStream, String> {
    if target_host.is_empty() || target_host.len() > 255 {
        return Err("SOCKS5_BAD_HOST".into());
    }
    let sock_addr: SocketAddr = proxy_addr
        .to_socket_addrs()
        .map_err(|e| format!("SOCKS5_PROXY_ADDR:{e}"))?
        .next()
        .ok_or_else(|| "SOCKS5_PROXY_NO_ADDR".to_string())?;
    let mut stream = TcpStream::connect_timeout(&sock_addr, timeout)
        .map_err(|e| format!("SOCKS5_CONNECT:{e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    stream.write_all(&[0x05, 0x01, 0x00]).map_err(|e| format!("SOCKS5_GREET_W:{e}"))?;
    let mut greet = [0u8; 2];
    stream.read_exact(&mut greet).map_err(|e| format!("SOCKS5_GREET_R:{e}"))?;
    if greet != [0x05, 0x00] {
        return Err(format!("SOCKS5_AUTH_REJECTED:{greet:02x?}"));
    }

    let hb = target_host.as_bytes();
    let mut req = Vec::with_capacity(7 + hb.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, hb.len() as u8]);
    req.extend_from_slice(hb);
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).map_err(|e| format!("SOCKS5_REQ_W:{e}"))?;

    let mut head = [0u8; 4];
    stream.read_exact(&mut head).map_err(|e| format!("SOCKS5_RESP_R:{e}"))?;
    if head[0] != 0x05 || head[1] != 0x00 {
        return Err(format!("SOCKS5_CONNECT_FAILED:0x{:02x}", head[1]));
    }
    match head[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).map_err(|e| format!("SOCKS5_V4:{e}"))?;
        }
        0x03 => {
            let mut n = [0u8; 1];
            stream.read_exact(&mut n).map_err(|e| format!("SOCKS5_DLEN:{e}"))?;
            let mut skip = vec![0u8; n[0] as usize + 2];
            stream.read_exact(&mut skip).map_err(|e| format!("SOCKS5_DOM:{e}"))?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).map_err(|e| format!("SOCKS5_V6:{e}"))?;
        }
        other => return Err(format!("SOCKS5_BAD_ATYP:0x{other:02x}")),
    }
    Ok(stream)
}

pub fn connect_relay_ws_with_ctl(
    relay_url: &str,
    socks5_proxy: Option<&str>,
    timeout: Duration,
) -> Result<(RelaySocket, Option<TcpStream>), String> {
    let parsed = Url::parse(relay_url).map_err(|e| format!("BAD_RELAY_URL:{e}"))?;
    let scheme = parsed.scheme();
    if scheme != "ws" && scheme != "wss" {
        return Err(format!("UNSUPPORTED_SCHEME:{scheme}"));
    }
    let host = parsed.host_str().ok_or_else(|| "RELAY_MISSING_HOST".to_string())?;
    let port = parsed.port_or_known_default().ok_or_else(|| "RELAY_MISSING_PORT".to_string())?;

    if host.ends_with(".onion") && socks5_proxy.is_none() {
        return Err("ONION_REQUIRES_TOR_SOCKS5".into());
    }

    let tcp = if let Some(proxy) = socks5_proxy {
        connect_via_socks5(proxy, host, port, timeout)?
    } else {
        let addr = format!("{host}:{port}")
            .to_socket_addrs()
            .map_err(|e| format!("RELAY_DNS:{e}"))?
            .next()
            .ok_or_else(|| "RELAY_NO_ADDR".to_string())?;
        let s = TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("RELAY_TCP:{e}"))?;
        let _ = s.set_read_timeout(Some(timeout));
        let _ = s.set_write_timeout(Some(timeout));
        s
    };

    let ctl = tcp.try_clone().ok();
    let mut cfg = WebSocketConfig::default();
    cfg.max_message_size = Some(MAX_WS_BYTES);
    cfg.max_frame_size = Some(MAX_WS_BYTES);
    let (ws, _) = client_tls_with_config(relay_url, tcp, Some(cfg), None)
        .map_err(|e| format!("WS_HANDSHAKE:{e}"))?;
    Ok((ws, ctl))
}

pub fn connect_relay_ws(
    relay_url: &str,
    socks5_proxy: Option<&str>,
    timeout: Duration,
) -> Result<RelaySocket, String> {
    connect_relay_ws_with_ctl(relay_url, socks5_proxy, timeout).map(|(ws, _)| ws)
}

pub fn send_text_frame(ws: &mut RelaySocket, text: String) -> Result<(), String> {
    ws.send(Message::Text(text)).map_err(|e| format!("WS_SEND:{e}"))
}
