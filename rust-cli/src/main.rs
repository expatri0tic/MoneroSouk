use monerosouk_cli::ceremony::{Peer, RoomSession};
use monerosouk_cli::nostr::{
    build_nip69_order_event, parse_order_event, pubkey_from_sk_hex, random_hex, DEFAULT_RELAYS,
    KIND_P2P_ORDER, OFFER_NAMESPACE, PROTOCOL_FEE_ADDRESS,
};
use monerosouk_cli::nym::{derive_nostr_secret_hex, format_anon_nym};
use monerosouk_cli::relay::{publish_event_to_relays, query_relays_once};
use serde_json::json;
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;

fn sanitize_term(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect()
}

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}
fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}
fn relays_from(args: &[String]) -> Vec<String> {
    match arg_val(args, "--relay") {
        Some(r) => r.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
        None => DEFAULT_RELAYS.iter().map(|s| s.to_string()).collect(),
    }
}
fn parse_peers(spec: &str) -> Result<Vec<Peer>, String> {
    let mut out = Vec::new();
    for part in spec.split(',') {
        let mut it = part.splitn(2, ':');
        let role: u16 = it.next().ok_or("BAD_PEER")?.parse().map_err(|_| "BAD_PEER_ROLE")?;
        let pub_hex = it.next().ok_or("BAD_PEER_PUB")?.trim().to_ascii_lowercase();
        out.push(Peer { role, room_pub_hex: pub_hex });
    }
    Ok(out)
}
fn load_or_create_seed(vault: Option<String>, seed_arg: Option<String>) -> Result<String, String> {
    if let Some(s) = seed_arg { return Ok(s); }
    let path = vault.map(PathBuf::from).unwrap_or_else(|| {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join(".monerosouk").join("vault.seed")
    });
    if path.exists() {
        return Ok(std::fs::read_to_string(&path).map_err(|e| e.to_string())?.trim().to_string());
    }
    if let Some(dir) = path.parent() { std::fs::create_dir_all(dir).map_err(|e| e.to_string())?; }
    let seed = random_hex(32)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(&path)
            .map_err(|e| e.to_string())?;
        f.write_all(format!("{seed}\n").as_bytes()).map_err(|e| e.to_string())?;
    }
    #[cfg(not(unix))]
    std::fs::write(&path, format!("{seed}\n")).map_err(|e| e.to_string())?;
    Ok(seed)
}

fn print_help() {
    println!("monerosouk v0.2.0-beta.9 - Non-custodial 2-of-3 FROST Monero P2P CLI (Zero Browser / Zero JS)");
    println!();
    println!("USAGE:");
    println!("  monerosouk <COMMAND> [FLAGS]");
    println!();
    println!("COMMANDS:");
    println!("  nym          Show or initialize your persistent anonymous Nostr Nym (~/.monerosouk/vault.seed)");
    println!("  book         Query verified NIP-69 Monero orders across multi-relay Nostr transport");
    println!("  tui          Interactive terminal order book viewer with currency filtering");
    println!("  post         Publish a signed 0-XMR-upfront NIP-69 liquidity order");
    println!("  dkg          Run 3-party FROST DKG ceremony across all configured relays to derive 2-of-3 escrow");
    println!("  escrow-sign  Co-sign 2-of-3 CLSAG RingCT escrow release, refund, or dispute payout");
    println!("  help         Show this usage guide (see docs/CLI.md for full Tor walkthrough)");
    println!();
    println!("GLOBAL FLAGS:");
    println!("  --tor <HOST:PORT>       Route all WebSockets & remote DNS via Tor SOCKS5 (e.g. 127.0.0.1:9050)");
    println!("  --relay <WSS_CSV>       Comma-separated Nostr relays (default: 5-relay MoneroSouk pool)");
    println!("  --vault <PATH>          Path to 0600 local seed file (default: ~/.monerosouk/vault.seed)");
    println!("  --timeout <SECONDS>     Per-operation timeout in seconds (default: 15)");
    println!("  --json                  Emit machine-readable JSON output");
    println!();
    println!("EXAMPLES:");
    println!("  monerosouk --tor 127.0.0.1:9050 book --currency EUR");
    println!("  monerosouk --tor 127.0.0.1:9050 tui");
    println!("  monerosouk --tor 127.0.0.1:9050 post --side sell --currency USD --rails Zelle,Cash --min 50 --max 500 --margin 150 --deposit 1500");
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("help");
    if cmd == "--help" || cmd == "-h" || cmd == "help" {
        print_help();
        return Ok(());
    }
    let tor = arg_val(&args, "--tor");
    let relays = relays_from(&args);
    let timeout = Duration::from_secs(arg_val(&args, "--timeout").and_then(|s| s.parse().ok()).unwrap_or(15));

    match cmd {
        "nym" => {
            let seed = load_or_create_seed(arg_val(&args, "--vault"), arg_val(&args, "--seed"))?;
            let sk = derive_nostr_secret_hex(&seed)?;
            let pk = pubkey_from_sk_hex(&sk)?;
            let n = format_anon_nym(&pk);
            if has_flag(&args, "--json") {
                println!("{}", json!({ "nym": n.display, "handle": n.handle, "tag": n.tag, "pubkey": pk }));
            } else {
                println!("Nym    : {}\nPubkey : {}", n.display, pk);
            }
        }
        "book" => {
            let cur = arg_val(&args, "--currency").map(|c| c.to_ascii_uppercase());
            let mut filter = json!({ "kinds": [KIND_P2P_ORDER], "#t": [OFFER_NAMESPACE], "limit": 50 });
            if let Some(ref c) = cur { filter["#f"] = json!([c]); }
            let evs = query_relays_once(&relays, &filter, tor.as_deref(), timeout);
            let mut orders: Vec<_> = evs.iter().filter_map(parse_order_event).collect();
            orders.sort_by(|a, b| b.created_at.cmp(&a.created_at));
            if has_flag(&args, "--json") {
                println!("{}", serde_json::to_string_pretty(&orders).unwrap());
            } else if orders.is_empty() {
                println!("0 verified NIP-69 orders found.");
            } else {
                for o in orders {
                    let rails_clean: Vec<String> = o.rails.iter().map(|r| sanitize_term(r)).collect();
                    println!("{} | {} | {} {}-{} | {} bps | {} | {}",
                        sanitize_term(&o.offer_id), sanitize_term(&o.side), sanitize_term(&o.currency),
                        o.amount_min, o.amount_max, o.deposit_bps, rails_clean.join(","), sanitize_term(&o.maker_nym));
                }
            }
        }
        "post" => {
            let seed = load_or_create_seed(arg_val(&args, "--vault"), arg_val(&args, "--seed"))?;
            let sk = derive_nostr_secret_hex(&seed)?;
            let offer_id = arg_val(&args, "--order").unwrap_or_else(|| format!("CLI-{}", random_hex(4).unwrap().to_uppercase()));
            let side = arg_val(&args, "--side").unwrap_or_else(|| "sell".into());
            let currency = arg_val(&args, "--currency").ok_or("MISSING --currency")?;
            let rails: Vec<String> = arg_val(&args, "--rails").ok_or("MISSING --rails")?
                .split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            let min: f64 = arg_val(&args, "--min").ok_or("MISSING --min")?.parse().map_err(|_| "BAD --min")?;
            let max: f64 = arg_val(&args, "--max").ok_or("MISSING --max")?.parse().map_err(|_| "BAD --max")?;
            let margin: i64 = arg_val(&args, "--margin").and_then(|s| s.parse().ok()).unwrap_or(150);
            let deposit: u32 = arg_val(&args, "--deposit").and_then(|s| s.parse().ok()).unwrap_or(1500);
            let ev = build_nip69_order_event(&sk, &offer_id, &side, &currency, &rails, min, max, margin, deposit, has_flag(&args, "--tier0"))?;
            let (sent, total) = publish_event_to_relays(&relays, &ev, tor.as_deref(), timeout);
            println!("{}", json!({ "eventId": ev.id, "offerId": offer_id, "relaysSent": sent, "relaysTotal": total }));
        }
        "dkg" => {
            let trade = arg_val(&args, "--trade").ok_or("MISSING --trade")?;
            let role: u16 = arg_val(&args, "--role").ok_or("MISSING --role")?.parse().map_err(|_| "BAD --role")?;
            let seed = arg_val(&args, "--room-seed").ok_or("MISSING --room-seed")?;
            let peers = parse_peers(&arg_val(&args, "--peers").ok_or("MISSING --peers")?)?;
            let digest = arg_val(&args, "--contract-digest").unwrap_or_default();
            let mut room = RoomSession::connect_relays(&trade, role, &seed, peers, &relays, tor.as_deref())?;
            let res = room.run_dkg(&digest, timeout)?;
            println!("{}", serde_json::to_string(&res).unwrap());
        }
        "escrow-sign" => {
            let trade = arg_val(&args, "--trade").ok_or("MISSING --trade")?;
            let role: u16 = arg_val(&args, "--role").ok_or("MISSING --role")?.parse().map_err(|_| "BAD --role")?;
            let coal_s = arg_val(&args, "--coalition").ok_or("MISSING --coalition")?;
            let coal: Vec<u16> = coal_s.split(',').map(|s| s.parse::<u16>().map_err(|_| "BAD_COAL")).collect::<Result<_, _>>()?;
            if coal.len() != 2 { return Err("BAD_COALITION".into()); }
            let seed = arg_val(&args, "--room-seed").ok_or("MISSING --room-seed")?;
            let peers = parse_peers(&arg_val(&args, "--peers").ok_or("MISSING --peers")?)?;
            let keys = arg_val(&args, "--keys").ok_or("MISSING --keys")?;
            let dep_addr = arg_val(&args, "--deposit-addr").ok_or("MISSING --deposit-addr")?;
            let primary = arg_val(&args, "--primary").ok_or("MISSING --primary")?;
            let secondary = arg_val(&args, "--secondary").unwrap_or_default();
            let sec_amt: u64 = arg_val(&args, "--secondary-amt").and_then(|s| s.parse().ok()).unwrap_or(0);
            let fee_addr = arg_val(&args, "--fee-addr").unwrap_or_else(|| PROTOCOL_FEE_ADDRESS.into());
            let fee_bps: u32 = arg_val(&args, "--fee-bps").and_then(|s| s.parse().ok()).unwrap_or(50);
            let fee_base: u64 = arg_val(&args, "--fee-base").and_then(|s| s.parse().ok()).unwrap_or(0);
            let inputs = arg_val(&args, "--inputs").ok_or("MISSING --inputs")?;
            let ovk = arg_val(&args, "--ovk").unwrap_or_else(|| random_hex(32).unwrap());
            let mut room = RoomSession::connect_relays(&trade, role, &seed, peers, &relays, tor.as_deref())?;
            let res = room.run_escrow_sign([coal[0], coal[1]], &keys, &dep_addr, &primary, &secondary, sec_amt, &fee_addr, fee_bps, fee_base, &inputs, &ovk, timeout)?;
            println!("{}", serde_json::to_string(&res).unwrap());
        }
        "tui" => {
            println!("\x1b[1;33mMoneroSouk TUI v0.2.0-beta.9\x1b[0m (Tor: {})", tor.as_deref().unwrap_or("direct"));
            let mut filter_cur: Option<String> = None;
            loop {
                let mut f = json!({ "kinds": [KIND_P2P_ORDER], "#t": [OFFER_NAMESPACE], "limit": 50 });
                if let Some(ref c) = filter_cur { f["#f"] = json!([c]); }
                let evs = query_relays_once(&relays, &f, tor.as_deref(), Duration::from_secs(6));
                let orders: Vec<_> = evs.iter().filter_map(parse_order_event).collect();
                println!("--- Verified NIP-69 Orders ({}) [c <CUR> | r refresh | q quit] ---", orders.len());
                for o in &orders {
                    let rails_clean: Vec<String> = o.rails.iter().map(|r| sanitize_term(r)).collect();
                    println!("  {:14} {:15} {:4} {:>7}-{:<7} {:>2}%  [{}]  {}",
                        sanitize_term(&o.offer_id), sanitize_term(&o.side), sanitize_term(&o.currency),
                        o.amount_min, o.amount_max, o.deposit_bps / 100, rails_clean.join(", "), sanitize_term(&o.maker_nym));
                }
                print!("monerosouk> ");
                let _ = io::stdout().flush();
                let mut line = String::new();
                if io::stdin().read_line(&mut line).unwrap_or(0) == 0 { break; }
                let parts: Vec<&str> = line.split_whitespace().collect();
                match parts.first().copied() {
                    Some("q") | Some("quit") => break,
                    Some("c") => filter_cur = parts.get(1).map(|s| s.to_ascii_uppercase()).filter(|s| s != "ALL"),
                    _ => {}
                }
            }
        }
        _ => print_help(),
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
