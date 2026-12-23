use monerosouk_cli::nostr::pubkey_from_sk_hex;
use monerosouk_cli::nym::format_anon_nym;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("nym") {
        if let Some(sk) = args.get(2) {
            match pubkey_from_sk_hex(sk) {
                Ok(pk) => println!("{} ({})", format_anon_nym(&pk).display, pk),
                Err(e) => { eprintln!("error: {e}"); std::process::exit(1); }
            }
            return;
        }
    }
    println!("monerosouk-cli 0.2.0-beta.6 (core scaffold)");
}
