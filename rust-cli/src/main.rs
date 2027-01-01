use monerosouk_cli::ceremony::{Peer, RoomSession};
use monerosouk_cli::nostr::{
    build_nip69_order_event, compute_bank_name_commitment, evaluate_version_policy,
    format_margin_sentence, is_whole_round_fiat, merge_order_events, now_unix_sec,
    pubkey_from_sk_hex, rail_timing_summary, random_hex, requires_named_payment_bucket,
    validate_mainnet_xmr_address, BOOTSTRAP_OWNER_PUBKEY, CLI_VERSION, DEFAULT_RELAYS,
    DEFAULT_SENTINEL_PUBKEY, KIND_P2P_ORDER, KIND_VERSION_POLICY, OFFER_NAMESPACE,
    PROTOCOL_FEE_ADDRESS, TOR_RELAY, VERSION_POLICY_D,
};
use monerosouk_cli::nym::{derive_nostr_secret_hex, format_anon_nym};
use monerosouk_cli::relay::{publish_event_to_relays, query_relays_once};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredPaymentAccount {
    id: String,
    rail: String,
    currency: String,
    requires_name_match: bool,
    holder_name: String,
    details: String,
    commitment_hex: String,
    salt_hex: String,
    committed_at: u64,
}

fn sanitize_term(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(128).collect()
}

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    for (i, a) in args.iter().enumerate() {
        if a == flag {
            return args.get(i + 1).cloned();
        }
        if let Some(rest) = a.strip_prefix(flag).and_then(|r| r.strip_prefix('=')) {
            return Some(rest.to_string());
        }
    }
    None
}
fn positional_args(args: &[String]) -> Vec<&str> {
    const BOOL_FLAGS: &[&str] = &["--json", "--offline", "--custom", "--tier0", "--ack-warning", "--help", "-h"];
    let mut out = Vec::new();
    let mut i = 1usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--help" || a == "-h" {
            out.insert(0, "help");
            i += 1;
        } else if a.starts_with('-') {
            if a.contains('=') || BOOL_FLAGS.contains(&a) {
                i += 1;
            } else {
                i += 2;
            }
        } else {
            out.push(a);
            i += 1;
        }
    }
    out
}
fn number_arg<T: std::str::FromStr>(args: &[String], flag: &str, default: T) -> Result<T, String> {
    let mut parsed = None;
    for (i, arg) in args.iter().enumerate() {
        let value = if arg == flag {
            args.get(i + 1).ok_or_else(|| format!("MISSING {flag} value"))?.as_str()
        } else if let Some(value) = arg.strip_prefix(flag).and_then(|rest| rest.strip_prefix('=')) {
            value
        } else {
            continue;
        };
        if parsed.is_some() {
            return Err(format!("DUPLICATE {flag}"));
        }
        parsed = Some(value.parse::<T>().map_err(|_| format!("BAD {flag}"))?);
    }
    Ok(parsed.unwrap_or(default))
}
fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}
fn wipe_string(s: String) {
    let mut b = s.into_bytes();
    for x in &mut b { *x = 0; }
    std::hint::black_box(&b);
}
fn read_secret_arg(args: &[String], direct_flag: &str, file_flag: &str) -> Result<Option<String>, String> {
    if let Some(p) = arg_val(args, file_flag) {
        if p == "-" {
            let mut buf = String::new();
            io::stdin().read_line(&mut buf).map_err(|e| e.to_string())?;
            return Ok(Some(buf.trim().to_string()));
        }
        let content = std::fs::read_to_string(&p).map_err(|e| format!("READ_SECRET_FILE_FAILED({file_flag}): {e}"))?;
        return Ok(Some(content.trim().to_string()));
    }
    Ok(arg_val(args, direct_flag))
}
fn check_remote_version_gate(relays: &[String], tor: Option<&str>, timeout: Duration) -> Result<(), String> {
    let filter = json!({
        "kinds": [KIND_VERSION_POLICY],
        "authors": [BOOTSTRAP_OWNER_PUBKEY],
        "#d": [VERSION_POLICY_D],
        "limit": 5
    });
    let evs = query_relays_once(relays, &filter, tor, timeout.min(Duration::from_secs(6)));
    if let Some(reason) = evaluate_version_policy(&evs, CLI_VERSION, now_unix_sec()) {
        return Err(reason);
    }
    Ok(())
}
fn relays_from(args: &[String]) -> Vec<String> {
    match arg_val(args, "--relay") {
        Some(r) => r.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
        None => {
            let mut relays: Vec<String> = DEFAULT_RELAYS.iter().map(|s| s.to_string()).collect();
            if has_flag(args, "--tor") || arg_val(args, "--tor").is_some() {
                relays.insert(0, TOR_RELAY.to_string());
            }
            relays
        }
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

fn monerosouk_home() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".monerosouk")
}

fn write_secret_file(path: &PathBuf, content: &str) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| e.to_string())?;
        f.write_all(content.as_bytes()).map_err(|e| e.to_string())?;
    }
    #[cfg(not(unix))]
    std::fs::write(path, content).map_err(|e| e.to_string())?;
    Ok(())
}

fn load_or_create_seed(vault: Option<String>, seed_arg: Option<String>) -> Result<String, String> {
    if let Some(s) = seed_arg { return Ok(s); }
    let path = vault.map(PathBuf::from).unwrap_or_else(|| monerosouk_home().join("vault.seed"));
    if path.exists() {
        return Ok(std::fs::read_to_string(&path).map_err(|e| e.to_string())?.trim().to_string());
    }
    let seed = random_hex(32)?;
    write_secret_file(&path, &format!("{seed}\n"))?;
    Ok(seed)
}

fn accounts_file_path(custom: Option<String>) -> PathBuf {
    custom.map(PathBuf::from).unwrap_or_else(|| monerosouk_home().join("payment_accounts.json"))
}

fn load_payment_accounts(path: &PathBuf) -> Vec<StoredPaymentAccount> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn prompt_line(prompt: &str) -> Result<String, String> {
    print!("{prompt}");
    let _ = io::stdout().flush();
    let mut buf = String::new();
    let n = io::stdin().read_line(&mut buf).map_err(|e| e.to_string())?;
    if n == 0 {
        return Err("INPUT_EOF".into());
    }
    Ok(buf.trim().to_string())
}

fn print_help() {
    println!("monerosouk v0.3.0-beta.6 - Non-custodial 2-of-3 Monero P2P Terminal Client");
    println!();
    println!("START HERE (GUIDED ONE-STEP-AT-A-TIME FLOW):");
    println!("  monerosouk --tor 127.0.0.1:9050 wizard");
    println!();
    println!("COMMANDS:");
    println!("  wizard       Guided step-by-step flow to browse offers, take an offer, or post an offer");
    println!("  book         List signature-verified live offers across the relay pool");
    println!("  take         Validate and start a trade on an active offer (--order <ID>)");
    println!("  post         Publish a 0-XMR-locked offer (SEPA, SEPA Instant, Wise, Cash, or CUSTOM)");
    println!("  pay-account  Save and age local payment accounts (list | add)");
    println!("  tui          Interactive live order book viewer with currency filtering");
    println!("  nym          Display your persistent trader name and public key");
    println!("  dkg          Derive the per-trade 2-of-3 Monero escrow address over encrypted relays");
    println!("  escrow-sign  Co-sign 2-of-3 RingCT release, mutual refund, or arbiter settlement");
    println!("  man          Print the full MONEROSOUK(1) manual page");
    println!("  help         Show this command overview");
    println!();
    println!("GLOBAL FLAGS:");
    println!("  --tor <HOST:PORT>       Route WebSockets and remote DNS over Tor SOCKS5 (e.g. 127.0.0.1:9050)");
    println!("  --relay <WSS_CSV>       Comma-separated relay endpoints (default: 5-relay pool)");
    println!("  --vault <PATH>          Path to 0600 local seed file (default: ~/.monerosouk/vault.seed)");
    println!("  --accounts <PATH>       Path to 0600 payment accounts file");
    println!("  --timeout <SECONDS>     Network timeout in seconds (default: 15)");
    println!("  --json                  Emit machine-readable JSON output");
}

fn print_manpage() {
    println!("MONEROSOUK(1)               MoneroSouk Terminal Manual               MONEROSOUK(1)");
    println!();
    println!("NAME");
    println!("    monerosouk - non-custodial 2-of-3 Monero peer-to-peer terminal client");
    println!();
    println!("SYNOPSIS");
    println!("    monerosouk [--tor HOST:PORT] [--vault PATH] [--json] <COMMAND> [FLAGS]");
    println!();
    println!("DESCRIPTION");
    println!("    monerosouk lets you buy and sell Monero directly with peers from a terminal");
    println!("    with zero browser JavaScript. Every trade derives a dedicated 2-of-3 Monero");
    println!("    escrow address shared between Buyer, Seller, and a neutral Arbiter slot.");
    println!("    Makers lock 0 XMR upfront when posting offers and pay 0% fees. Takers pay");
    println!("    a 1.00% service fee plus the Monero network mining fee upon release.");
    println!();
    println!("TRADE PROTECTIONS & TWO-TIMER REVERSIBLE HOLDS");
    println!("    1. Payment Account Aging: Reversible bank and fintech rails (SEPA, SEPA");
    println!("       Instant, Wise, Revolut, ACH, Bank Transfer) require saving your real");
    println!("       account or business name ahead of time via 'monerosouk pay-account add'.");
    println!("       If a sender pays from a mismatching name, sellers must not release XMR.");
    println!("    2. Two-Stage Timers: Standard bank rails use a 5-day arrival timer (1 hour");
    println!("       for SEPA Instant). Once the seller confirms funds received, a separate");
    println!("       4-day hold timer runs to guard against bank clawbacks.");
    println!("    3. 13-Rank Trade Limit Ladder (bounded by both traders' unlocked ranks):");
    println!("       Starter 0.20 XMR (0t/0d), Bronze 0.30 (1t/7d), Iron 0.40 (2t/14d),");
    println!("       Steel 0.60 (6t/21d), Obsidian 0.80 (8t/28d), Silver 1.00 (10t/35d),");
    println!("       Gold 2.00 (20t/42d), Platinum 3.00 (30t/56d), Emerald 4.00 (40t/84d),");
    println!("       Ruby 5.00 (50t/112d), Diamond 7.50 (75t/175d), Red Diamond 10.00 (100t/364d),");
    println!("       Master 25.00 (250t/525d), Sultan Unlimited (500t/728d).");
    println!();
    println!("EXAMPLES");
    println!("    monerosouk --tor 127.0.0.1:9050 wizard");
    println!("    monerosouk --tor 127.0.0.1:9050 pay-account add --rail \"SEPA Instant\" --currency EUR --holder-file ./holder.txt --details-file ./iban.txt --ack-warning");
    println!("    monerosouk --tor 127.0.0.1:9050 book --currency EUR");
    println!("    monerosouk --tor 127.0.0.1:9050 take --order ORD-EUR-1A2B --amount 74.35 --rail \"SEPA Instant\" --address 85EV...");
}

fn handle_pay_account(args: &[String], seed: &str) -> Result<(), String> {
    let pos = positional_args(args);
    let sub = pos.get(1).copied().unwrap_or("list");
    let path = accounts_file_path(arg_val(args, "--accounts"));
    let mut accounts = load_payment_accounts(&path);
    let now = now_unix_sec();

    match sub {
        "list" => {
            if has_flag(args, "--json") {
                println!("{}", serde_json::to_string_pretty(&accounts).unwrap());
            } else if accounts.is_empty() {
                println!("No saved payment accounts yet. Add one with: monerosouk pay-account add");
            } else {
                for a in &accounts {
                    let age_days = now.saturating_sub(a.committed_at) / 86400;
                    println!("{} | {} ({}) | Holder: {} | Aged: {}d",
                        a.id, a.rail, a.currency,
                        if a.holder_name.is_empty() { "Anonymous" } else { &a.holder_name },
                        age_days);
                }
            }
            Ok(())
        }
        "add" => {
            let rail = arg_val(args, "--rail").ok_or("MISSING --rail")?;
            let currency = arg_val(args, "--currency").unwrap_or_else(|| "ALL".into()).to_ascii_uppercase();
            let named = requires_named_payment_bucket(&rail);
            if named && !has_flag(args, "--ack-warning") {
                return Err("NAME_WARNING_ACK_REQUIRED: Pass --ack-warning to confirm your saved name matches your bank/payment account (mismatching sender names block XMR release and risk deposit forfeiture).".into());
            }
            let holder_raw = match read_secret_arg(args, "--holder", "--holder-file")? {
                Some(v) => v,
                None if named && !has_flag(args, "--json") => prompt_line("Account holder name: ")?,
                None => String::new(),
            };
            let details = match read_secret_arg(args, "--details", "--details-file")? {
                Some(v) => v,
                None if named && !has_flag(args, "--json") => prompt_line("Account details (IBAN / account / handle): ")?,
                None => String::new(),
            };
            if named && details.trim().len() < 3 {
                return Err("PAYMENT_DETAILS_REQUIRED: Pass --details-file <PATH> (or --details) with your IBAN, account, or handle.".into());
            }
            let salt = format!("{}{}", &seed[0..32], random_hex(16)?);
            let (holder_norm, commit_hex) = if named || !holder_raw.trim().is_empty() {
                compute_bank_name_commitment(&holder_raw, &salt)?
            } else {
                (String::new(), String::new())
            };
            let id = format!("acct-{}", &random_hex(3)?);
            let rec = StoredPaymentAccount {
                id: id.clone(),
                rail: rail.trim().to_string(),
                currency,
                requires_name_match: named,
                holder_name: holder_norm,
                details: details.trim().to_string(),
                commitment_hex: commit_hex.clone(),
                salt_hex: salt,
                committed_at: now,
            };
            accounts.insert(0, rec.clone());
            write_secret_file(&path, &serde_json::to_string_pretty(&accounts).unwrap())?;
            wipe_string(holder_raw);
            wipe_string(details);
            if has_flag(args, "--json") {
                println!("{}", serde_json::to_string(&rec).unwrap());
            } else {
                println!("Saved payment account {} ({}) | commitment {}", rec.id, rec.rail, &commit_hex.chars().take(14).collect::<String>());
            }
            Ok(())
        }
        _ => Err("UNKNOWN pay-account subcommand (use 'list' or 'add')".into()),
    }
}

fn handle_take(
    args: &[String],
    relays: &[String],
    tor: Option<&str>,
    timeout: Duration,
) -> Result<(), String> {
    let order_id = arg_val(args, "--order").ok_or("MISSING --order <OFFER_ID>")?;
    let maker_filter = arg_val(args, "--maker").map(|s| s.trim().to_ascii_lowercase());
    let event_filter = arg_val(args, "--event").map(|s| s.trim().to_ascii_lowercase());
    let offline = has_flag(args, "--offline");
    if !offline {
        check_remote_version_gate(relays, tor, timeout)?;
    }
    let matched = if offline {
        None
    } else {
        let filter = json!({ "kinds": [KIND_P2P_ORDER], "#t": [OFFER_NAMESPACE], "limit": 80 });
        let evs = query_relays_once(relays, &filter, tor, timeout);
        let merged = merge_order_events(&evs);
        let hits: Vec<_> = merged.into_iter().filter(|o| {
            o.offer_id == order_id
                && maker_filter.as_ref().map(|m| o.pubkey.to_ascii_lowercase().starts_with(m)).unwrap_or(true)
                && event_filter.as_ref().map(|e| o.id.eq_ignore_ascii_case(e)).unwrap_or(true)
        }).collect();
        if hits.len() > 1 {
            return Err(format!("AMBIGUOUS_OFFER_ID: Multiple makers published '{}'; pass --maker <PUBKEY_PREFIX>.", sanitize_term(&order_id)));
        }
        hits.into_iter().next()
    };

    let rail = match arg_val(args, "--rail") {
        Some(r) => r,
        None => matched
            .as_ref()
            .and_then(|o| o.rails.first().cloned())
            .ok_or("MISSING --rail <PAYMENT_METHOD> (offer not found on live relays; pass --rail and --currency)")?,
    };
    let currency = arg_val(args, "--currency")
        .or_else(|| matched.as_ref().map(|o| o.currency.clone()))
        .unwrap_or_else(|| "USD".into())
        .to_ascii_uppercase();

    let amount: f64 = match arg_val(args, "--amount") {
        Some(a) => a.parse().map_err(|_| "BAD --amount")?,
        None => {
            if has_flag(args, "--json") {
                return Err("MISSING --amount <FIAT_AMOUNT>".into());
            }
            let default_hint = matched.as_ref().map(|o| o.amount_min + 0.37).unwrap_or(65.37);
            let safe_cur = sanitize_term(&currency);
            let s = prompt_line(&format!("Step 1/3 - Enter non-round {safe_cur} amount (e.g. {default_hint:.2}): "))?;
            s.parse().map_err(|_| "BAD_AMOUNT")?
        }
    };
    if is_whole_round_fiat(amount) {
        return Err("WHOLE_FIAT_AMOUNT_BAD_FOR_PRIVACY: Add odd units or cents (e.g. 74.35 instead of 70) so bank transfers do not stand out.".into());
    }
    if let Some(ref o) = matched {
        if amount < o.amount_min || amount > o.amount_max {
            return Err(format!("AMOUNT_OUT_OF_OFFER_RANGE: Offer accepts {} to {} {}", o.amount_min, o.amount_max, sanitize_term(&o.currency)));
        }
    }

    let acct_path = accounts_file_path(arg_val(args, "--accounts"));
    let accounts = load_payment_accounts(&acct_path);
    let mut committed_holder = None;
    if requires_named_payment_bucket(&rail) {
        let hit = accounts.iter().find(|a| a.rail.eq_ignore_ascii_case(&rail));
        match hit {
            Some(a) => committed_holder = Some((a.holder_name.clone(), now_unix_sec().saturating_sub(a.committed_at) / 86400)),
            None => {
                let sr = sanitize_term(&rail);
                let sc = sanitize_term(&currency);
                return Err(format!("NAMED_PAYMENT_ACCOUNT_REQUIRED: '{}' is a reversible rail. Save your matching account name first with: monerosouk pay-account add --rail \"{}\" --currency {} --holder \"YOUR NAME\" --details \"ACCT\" --ack-warning", sr, sr, sc));
            }
        }
    }

    let address = match arg_val(args, "--address") {
        Some(a) => a,
        None => {
            if has_flag(args, "--json") {
                return Err("MISSING --address <MAINNET_XMR_ADDRESS>".into());
            }
            prompt_line("Step 2/3 - Enter your Monero mainnet address (starts with 4 or 8): ")?
        }
    };
    validate_mainnet_xmr_address(&address)?;

    let commit_window_mins: u32 = match arg_val(args, "--window") {
        Some(w) => w.parse().map_err(|_| "BAD --window")?,
        None => {
            if has_flag(args, "--json") {
                60
            } else {
                let s = prompt_line("Step 3/3 - Response window in minutes [30 / 60 / 240 / 720 / 1440] (default 60): ")?;
                if s.is_empty() { 60 } else { s.parse().unwrap_or(60) }
            }
        }
    };

    let room_seed = random_hex(32)?;
    let room_pub = pubkey_from_sk_hex(&room_seed)?;
    let trade_id = format!("TRD-{}", random_hex(3)?.to_ascii_uppercase());
    let (timing_desc, arrival_sec, hold_sec) = rail_timing_summary(&rail);
    let room_dir = acct_path.parent().map(PathBuf::from).unwrap_or_else(monerosouk_home).join("rooms");
    let room_seed_file = room_dir.join(format!("{trade_id}.seed"));
    write_secret_file(&room_seed_file, &format!("{room_seed}\n"))?;
    let room_seed_path_str = room_seed_file.display().to_string();

    if has_flag(args, "--json") {
        println!("{}", json!({
            "tradeId": trade_id,
            "offerId": order_id,
            "makerPubkey": matched.as_ref().map(|o| o.pubkey.clone()),
            "currency": currency,
            "amountFiat": amount,
            "rail": rail,
            "commitWindowMins": commit_window_mins,
            "receiveAddress": address.trim(),
            "roomSeedFile": room_seed_path_str,
            "roomPubHex": room_pub,
            "arbiterPubHex": DEFAULT_SENTINEL_PUBKEY,
            "arrivalWindowSec": arrival_sec,
            "clawbackHoldSec": hold_sec,
            "committedHolder": committed_holder.map(|(h, d)| json!({ "name": h, "ageDays": d }))
        }));
    } else {
        println!("+--------------------------------------------------------------------+");
        println!("| TRADE SESSION READY :: {:43} |", trade_id);
        println!("+--------------------------------------------------------------------+");
        println!("Offer ID        : {}", sanitize_term(&order_id));
        if let Some(ref o) = matched {
            println!("Counterparty    : {} [{}] ({})", sanitize_term(&o.maker_human_name), &o.pubkey[..o.pubkey.len().min(12)], format_margin_sentence(o.margin_bps));
        }
        println!("Payment         : {:.2} {} via {}", amount, sanitize_term(&currency), sanitize_term(&rail));
        if let Some((holder, age_d)) = committed_holder {
            println!("Committed Name  : {} (aged {}d - must match bank sender/receiver)", sanitize_term(&holder), age_d);
        }
        println!("Timing Policy   : {}", timing_desc);
        println!("Response Window : {} min", commit_window_mins);
        println!("Your XMR Wallet : {}...{}", &address.trim()[0..10], &address.trim()[address.trim().len()-6..]);
        println!("Room Public Key : {}", room_pub);
        println!("Room Seed File  : {} (0600)", room_seed_path_str);
        println!("Next Ceremony   : monerosouk dkg --trade {} --role 1 --room-seed-file {} --peers 1:{},2:<MAKER_ROOM_PUB>,3:<ARBITER_ROOM_PUB>", trade_id, room_seed_path_str, room_pub);
    }
    wipe_string(room_seed);
    Ok(())
}

fn run_wizard(args: &[String], relays: &[String], tor: Option<&str>, timeout: Duration) -> Result<(), String> {
    let seed = load_or_create_seed(arg_val(args, "--vault"), arg_val(args, "--seed"))?;
    let sk = derive_nostr_secret_hex(&seed)?;
    let pk = pubkey_from_sk_hex(&sk)?;
    let nym = format_anon_nym(&pk);

    println!("+--------------------------------------------------------------------+");
    println!("| MONEROSOUK TERMINAL WIZARD :: Trader: {:28} |", nym.human_name);
    println!("+--------------------------------------------------------------------+");
    println!("  [1] See Offers (Browse & start a trade)");
    println!("  [2] Create Offer (Post an offer with 0 XMR locked upfront)");
    println!("  [3] Add Payment Account (Save & age your bank/fintech name)");
    let choice = prompt_line("Select [1-3]: ")?;

    match choice.as_str() {
        "1" => {
            let cur = prompt_line("Window 1/2 - Filter currency (e.g. EUR, USD, THB, or ALL): ")?.to_ascii_uppercase();
            let mut filter = json!({ "kinds": [KIND_P2P_ORDER], "#t": [OFFER_NAMESPACE], "limit": 50 });
            if !cur.is_empty() && cur != "ALL" {
                filter["#f"] = json!([cur]);
            }
            let evs = query_relays_once(relays, &filter, tor, timeout);
            let orders = merge_order_events(&evs);
            if orders.is_empty() {
                println!("No matching live offers found right now.");
                return Ok(());
            }
            for o in &orders {
                let rails_clean: Vec<String> = o.rails.iter().map(|r| sanitize_term(r)).collect();
                let action = if o.side.contains("BUY") { "SELL XMR" } else { "BUY XMR" };
                println!("  {} | {} | {} {}-{} ({}) | [{}] | {}",
                    sanitize_term(&o.offer_id), action, sanitize_term(&o.currency),
                    o.amount_min, o.amount_max, format_margin_sentence(o.margin_bps),
                    rails_clean.join(", "), sanitize_term(&o.maker_human_name));
            }
            let pick = prompt_line("Window 2/2 - Enter Offer ID to take (or press Enter to exit): ")?;
            if pick.is_empty() { return Ok(()); }
            let mut take_args = args.to_vec();
            take_args.push("--order".into());
            take_args.push(pick);
            handle_take(&take_args, relays, tor, timeout)
        }
        "2" => {
            let side_in = prompt_line("Window 1/6 - Do you want to [sell] or [buy] Monero? ")?.to_ascii_lowercase();
            let side = if side_in.starts_with('b') { "buy" } else { "sell" };
            let currency = prompt_line("Window 2/6 - Currency code (e.g. EUR, USD, THB): ")?.to_ascii_uppercase();
            let rails_in = prompt_line("Window 3/6 - Payment methods (comma-separated, e.g. SEPA Instant,Wise, or CUSTOM:GOLD BULLION): ")?;
            let rails: Vec<String> = rails_in
                .split(',')
                .map(|r| {
                    let t = r.trim();
                    if let Some(rest) = t.strip_prefix("CUSTOM:").or_else(|| t.strip_prefix("custom:")) {
                        rest.trim().to_ascii_uppercase()
                    } else {
                        t.to_string()
                    }
                })
                .filter(|s| !s.is_empty())
                .collect();
            let pct_in = prompt_line("Window 4/6 - Price % vs market (e.g. -2 for -2% discount, 0 for market, 1.5 for 1.5% markup): ")?;
            let pct: f64 = if pct_in.is_empty() { 1.5 } else { pct_in.parse().map_err(|_| "BAD_PERCENT")? };
            let margin_bps = (pct * 100.0).round() as i64;
            println!("  -> Price adjustment: {}", format_margin_sentence(margin_bps));
            let min_s = prompt_line(&format!("Window 5/6 - Minimum trade amount in {currency} (non-round, e.g. 52.40): "))?;
            let max_s = prompt_line(&format!("             Maximum trade amount in {currency} (non-round, e.g. 485.60): "))?;
            let min: f64 = min_s.parse().map_err(|_| "BAD_MIN")?;
            let max: f64 = max_s.parse().map_err(|_| "BAD_MAX")?;
            if is_whole_round_fiat(min) || is_whole_round_fiat(max) {
                return Err("WHOLE_FIAT_AMOUNT_BAD_FOR_PRIVACY: Use non-round numbers for min and max.".into());
            }
            let dep_s = prompt_line("Window 6/6 - Refundable security deposit % [15 / 20 / 25 / 30] (default 15, No 0-deposit newcomers ON): ")?;
            let dep_pct: u32 = if dep_s.is_empty() { 15 } else { dep_s.parse().unwrap_or(15) };
            let dep_bps = (dep_pct * 100).clamp(1500, 3000);

            println!("Review Offer: {} XMR | {} {}-{} ({}) | Methods: {} | Deposit: {}%",
                side.to_ascii_uppercase(), currency, min, max, format_margin_sentence(margin_bps), rails.join(", "), dep_bps / 100);
            let confirm = prompt_line("Publish offer now? [y/N]: ")?;
            if !confirm.eq_ignore_ascii_case("y") {
                println!("Canceled.");
                return Ok(());
            }
            let offer_id = format!("CLI-{}", random_hex(4)?.to_ascii_uppercase());
            let ev = build_nip69_order_event(&sk, &offer_id, side, &currency, &rails, min, max, margin_bps, dep_bps, false)?;
            let (sent, total) = publish_event_to_relays(relays, &ev, tor, timeout);
            println!("Published offer {} to {}/{} relays (0 XMR locked upfront).", offer_id, sent, total);
            Ok(())
        }
        "3" => {
            let rail = prompt_line("Payment method (e.g. SEPA Instant, Wise, ACH): ")?;
            let cur = prompt_line("Currency (e.g. EUR, USD): ")?.to_ascii_uppercase();
            let holder = prompt_line("Legal or business account holder name (must match bank transfers): ")?;
            let details = prompt_line("Account details for counterparty (IBAN / account / tip: bank branch address ok): ")?;
            println!("WARNING: If you send or receive funds using an account whose name does not match '{}', the seller must not release XMR and you may lose your security deposit.", holder);
            let ack = prompt_line("Type YES to confirm name match rule: ")?;
            if ack != "YES" {
                return Err("Canceled: Name-match rule was not confirmed.".into());
            }
            let add_args = vec![
                args[0].clone(), "pay-account".into(), "add".into(),
                "--rail".into(), rail, "--currency".into(), cur,
                "--holder".into(), holder, "--details".into(), details, "--ack-warning".into(),
            ];
            handle_pay_account(&add_args, &seed)
        }
        _ => Ok(()),
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let pos = positional_args(&args);
    let cmd = pos.first().copied().unwrap_or("help");
    if cmd == "--help" || cmd == "-h" || cmd == "help" {
        print_help();
        return Ok(());
    }
    if cmd == "man" {
        print_manpage();
        return Ok(());
    }
    let tor = arg_val(&args, "--tor");
    let relays = relays_from(&args);
    let timeout = Duration::from_secs(arg_val(&args, "--timeout").and_then(|s| s.parse().ok()).unwrap_or(15));

    match cmd {
        "wizard" => run_wizard(&args, &relays, tor.as_deref(), timeout)?,
        "pay-account" => {
            let seed = load_or_create_seed(arg_val(&args, "--vault"), arg_val(&args, "--seed"))?;
            handle_pay_account(&args, &seed)?;
        }
        "take" => handle_take(&args, &relays, tor.as_deref(), timeout)?,
        "nym" => {
            let seed = load_or_create_seed(arg_val(&args, "--vault"), arg_val(&args, "--seed"))?;
            let sk = derive_nostr_secret_hex(&seed)?;
            let pk = pubkey_from_sk_hex(&sk)?;
            let n = format_anon_nym(&pk);
            if has_flag(&args, "--json") {
                println!("{}", json!({
                    "nym": n.display,
                    "humanName": n.human_name,
                    "handle": n.handle,
                    "tag": n.tag,
                    "pubkey": pk
                }));
            } else {
                println!("Trader : {}\nVerify : #{}\nPubkey : {}", n.human_name, n.tag, pk);
            }
        }
        "book" => {
            let cur = arg_val(&args, "--currency").map(|c| c.to_ascii_uppercase());
            let mut filter = json!({ "kinds": [KIND_P2P_ORDER], "#t": [OFFER_NAMESPACE], "limit": 50 });
            if let Some(ref c) = cur { filter["#f"] = json!([c]); }
            let evs = query_relays_once(&relays, &filter, tor.as_deref(), timeout);
            let orders = merge_order_events(&evs);
            if has_flag(&args, "--json") {
                println!("{}", serde_json::to_string_pretty(&orders).unwrap());
            } else if orders.is_empty() {
                println!("0 verified live offers found.");
            } else {
                for o in orders {
                    let rails_clean: Vec<String> = o.rails.iter().map(|r| sanitize_term(r)).collect();
                    let action = if o.side.contains("BUY") { "SELL XMR" } else { "BUY XMR" };
                    println!("{} | maker:{} | {} | {} {}-{} ({}) | {}% deposit | [{}] | {}",
                        sanitize_term(&o.offer_id), &o.pubkey[..o.pubkey.len().min(12)], action, sanitize_term(&o.currency),
                        o.amount_min, o.amount_max, format_margin_sentence(o.margin_bps),
                        o.deposit_bps / 100, rails_clean.join(", "), sanitize_term(&o.maker_human_name));
                }
            }
        }
        "post" => {
            let margin: i64 = number_arg(&args, "--margin", 150)?;
            let deposit: u32 = number_arg(&args, "--deposit", 1500)?;
            check_remote_version_gate(&relays, tor.as_deref(), timeout)?;
            let seed = load_or_create_seed(arg_val(&args, "--vault"), read_secret_arg(&args, "--seed", "--seed-file")?)?;
            let sk = derive_nostr_secret_hex(&seed)?;
            let offer_id = arg_val(&args, "--order").unwrap_or_else(|| format!("CLI-{}", random_hex(4).unwrap().to_uppercase()));
            let side = arg_val(&args, "--side").unwrap_or_else(|| "sell".into());
            let currency = arg_val(&args, "--currency").ok_or("MISSING --currency")?;
            let is_custom = has_flag(&args, "--custom");
            let rails: Vec<String> = arg_val(&args, "--rails").ok_or("MISSING --rails")?
                .split(',')
                .map(|s| if is_custom { s.trim().to_ascii_uppercase() } else { s.trim().to_string() })
                .filter(|s| !s.is_empty())
                .collect();
            let min: f64 = arg_val(&args, "--min").ok_or("MISSING --min")?.parse().map_err(|_| "BAD --min")?;
            let max: f64 = arg_val(&args, "--max").ok_or("MISSING --max")?.parse().map_err(|_| "BAD --max")?;
            let ev = build_nip69_order_event(&sk, &offer_id, &side, &currency, &rails, min, max, margin, deposit, has_flag(&args, "--tier0"))?;
            let (sent, total) = publish_event_to_relays(&relays, &ev, tor.as_deref(), timeout);
            println!("{}", json!({ "eventId": ev.id, "offerId": offer_id, "relaysSent": sent, "relaysTotal": total }));
        }
        "dkg" => {
            let trade = arg_val(&args, "--trade").ok_or("MISSING --trade")?;
            let role: u16 = arg_val(&args, "--role").ok_or("MISSING --role")?.parse().map_err(|_| "BAD --role")?;
            let seed = read_secret_arg(&args, "--room-seed", "--room-seed-file")?.ok_or("MISSING --room-seed-file")?;
            let peers = parse_peers(&arg_val(&args, "--peers").ok_or("MISSING --peers")?)?;
            let digest = arg_val(&args, "--contract-digest").unwrap_or_default();
            let mut room = RoomSession::connect_relays(&trade, role, &seed, peers, &relays, tor.as_deref())?;
            let res = room.run_dkg(&digest, timeout)?;
            wipe_string(seed);
            println!("{}", serde_json::to_string(&res).unwrap());
        }
        "escrow-sign" => {
            let trade = arg_val(&args, "--trade").ok_or("MISSING --trade")?;
            let role: u16 = arg_val(&args, "--role").ok_or("MISSING --role")?.parse().map_err(|_| "BAD --role")?;
            let coal_s = arg_val(&args, "--coalition").ok_or("MISSING --coalition")?;
            let coal: Vec<u16> = coal_s.split(',').map(|s| s.parse::<u16>().map_err(|_| "BAD_COAL")).collect::<Result<_, _>>()?;
            if coal.len() != 2 { return Err("BAD_COALITION".into()); }
            let seed = read_secret_arg(&args, "--room-seed", "--room-seed-file")?.ok_or("MISSING --room-seed-file")?;
            let peers = parse_peers(&arg_val(&args, "--peers").ok_or("MISSING --peers")?)?;
            let keys = read_secret_arg(&args, "--keys", "--keys-file")?.ok_or("MISSING --keys-file")?;
            let dep_addr = arg_val(&args, "--deposit-addr").ok_or("MISSING --deposit-addr")?;
            let primary = arg_val(&args, "--primary").ok_or("MISSING --primary")?;
            let secondary = arg_val(&args, "--secondary").unwrap_or_default();
            let sec_amt: u64 = arg_val(&args, "--secondary-amt").and_then(|s| s.parse().ok()).unwrap_or(0);
            let fee_addr = arg_val(&args, "--fee-addr").unwrap_or_else(|| PROTOCOL_FEE_ADDRESS.into());
            let fee_bps: u32 = arg_val(&args, "--fee-bps").and_then(|s| s.parse().ok()).unwrap_or(100);
            let fee_base: u64 = arg_val(&args, "--fee-base").and_then(|s| s.parse().ok()).unwrap_or(0);
            let inputs = arg_val(&args, "--inputs").ok_or("MISSING --inputs")?;
            let ovk = match read_secret_arg(&args, "--ovk", "--ovk-file")? {
                Some(v) => v,
                None => random_hex(32)?,
            };
            let mut room = RoomSession::connect_relays(&trade, role, &seed, peers, &relays, tor.as_deref())?;
            let res = room.run_escrow_sign([coal[0], coal[1]], &keys, &dep_addr, &primary, &secondary, sec_amt, &fee_addr, fee_bps, fee_base, &inputs, &ovk, timeout)?;
            wipe_string(seed);
            wipe_string(keys);
            wipe_string(ovk);
            println!("{}", serde_json::to_string(&res).unwrap());
        }
        "tui" => {
            println!("\x1b[1;33mMoneroSouk Terminal Order Book v0.3.0-beta.6\x1b[0m (Tor: {})", tor.as_deref().unwrap_or("direct"));
            let mut filter_cur: Option<String> = None;
            loop {
                let mut f = json!({ "kinds": [KIND_P2P_ORDER], "#t": [OFFER_NAMESPACE], "limit": 50 });
                if let Some(ref c) = filter_cur { f["#f"] = json!([c]); }
                let evs = query_relays_once(&relays, &f, tor.as_deref(), Duration::from_secs(6));
                let orders = merge_order_events(&evs);
                println!("--- Live Verified Offers ({}) [c <CUR> | r refresh | q quit] ---", orders.len());
                for o in &orders {
                    let rails_clean: Vec<String> = o.rails.iter().map(|r| sanitize_term(r)).collect();
                    let action = if o.side.contains("BUY") { "SELL XMR" } else { "BUY XMR" };
                    println!("  {:14} {:8} {:4} {:>7}-{:<7} ({:14}) {:>2}%  [{}]  {}",
                        sanitize_term(&o.offer_id), action, sanitize_term(&o.currency),
                        o.amount_min, o.amount_max, format_margin_sentence(o.margin_bps),
                        o.deposit_bps / 100, rails_clean.join(", "), sanitize_term(&o.maker_human_name));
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

#[test]
fn post_numbers_default_only_when_absent() {
    let args = |values: &[&str]| values.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(number_arg(&[], "--margin", 150i64), Ok(150));
    assert_eq!(number_arg(&[], "--deposit", 1500u32), Ok(1500));
    let valid = args(&["--margin", "-50", "--deposit", "2000"]);
    assert_eq!(number_arg(&valid, "--margin", 150i64), Ok(-50));
    assert_eq!(number_arg(&valid, "--deposit", 1500u32), Ok(2000));
    for bad in ["abc", "", "1.5", "--tier0", "18446744073709551616"] {
        assert!(number_arg(&args(&["--margin", bad]), "--margin", 150i64).is_err());
        assert!(number_arg(&args(&["--deposit", bad]), "--deposit", 1500u32).is_err());
    }
    assert!(number_arg(&args(&["--deposit", "-1"]), "--deposit", 1500u32).is_err());
    assert!(number_arg(&args(&["--margin"]), "--margin", 150i64).is_err());
    assert!(number_arg(&args(&["--margin=bad"]), "--margin", 150i64).is_err());
    assert!(number_arg(&args(&["--deposit", "1500", "--deposit", "bad"]), "--deposit", 1500u32).is_err());
}
