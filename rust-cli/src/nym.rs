use sha2::{Digest, Sha256};

const NYM_ADJ: [&str; 64] = [
    "amber","ash","azure","basalt","birch","bold","brass","brisk",
    "cedar","cinder","clear","cobalt","copper","coral","crisp","cyan",
    "dawn","delta","drift","dusk","ember","feral","flint","frost",
    "garnet","glint","granite","hazel","iron","ivory","jade","keen",
    "lapis","linen","lunar","maple","marsh","mist","moss","nickel",
    "north","ochre","olive","onyx","opal","otter","pine","plumb",
    "quartz","quiet","rapid","reed","ridge","rust","sage","shale",
    "silver","slate","smoke","solar","spruce","steel","stone","swift",
];

const NYM_NOUN: [&str; 64] = [
    "alder","anvil","badger","beacon","bison","brook","cairn","cedar",
    "chisel","cinder","cliff","condor","crane","creek","crow","drake",
    "dune","eagle","falcon","ferret","finch","fjord","forge","fox",
    "gecko","grove","gull","hare","hawk","heron","ibex","jackal",
    "kestrel","kite","larch","lark","ledge","lemur","lynx","marten",
    "mesa","mink","moose","newt","osprey","otter","owl","peak",
    "pike","plover","puma","quail","raven","reef","ridge","robin",
    "sable","seal","shrike","stoat","swift","tern","vole","wren",
];

fn cap_word(w: &str) -> String {
    let mut ch = w.chars();
    match ch.next() {
        None => String::new(),
        Some(f) => f.to_uppercase().collect::<String>() + ch.as_str(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnonNym {
    pub handle: String,
    pub human_name: String,
    pub tag: String,
    pub display: String,
    pub pub_hex: String,
}

pub fn derive_nostr_secret_hex(identity_seed_hex: &str) -> Result<String, String> {
    let clean = identity_seed_hex.trim().to_ascii_lowercase();
    if clean.len() != 64 || hex::decode(&clean).is_err() {
        return Err("BAD_IDENTITY_SEED".to_string());
    }
    let mut h = Sha256::new();
    h.update(format!("MONEROSOUK_NOSTR_IDENTITY_V1|{clean}").as_bytes());
    Ok(hex::encode(h.finalize()))
}

pub fn format_anon_nym(pub_hex: &str) -> AnonNym {
    let pub_low = pub_hex.trim().to_ascii_lowercase();
    if pub_low.len() != 64 || hex::decode(&pub_low).is_err() {
        return AnonNym {
            handle: "anon-trader-00".into(),
            human_name: "Anon Trader 00".into(),
            tag: "0000".into(),
            display: "anon-trader-00 \u{00b7} #0000".into(),
            pub_hex: String::new(),
        };
    }
    let b = hex::decode(&pub_low[0..12]).unwrap();
    let adj = NYM_ADJ[((b[0] ^ b[4]) & 63) as usize];
    let noun = NYM_NOUN[((b[1] ^ b[5]) & 63) as usize];
    let num = (((b[2] as u16) << 8) | (b[3] as u16)) % 100;
    let tag = pub_low[0..4].to_string();
    let handle = format!("{adj}-{noun}-{num:02}");
    let human_name = format!("{} {} {:02}", cap_word(adj), cap_word(noun), num);
    let display = format!("{handle} \u{00b7} #{tag}");
    AnonNym { handle, human_name, tag, display, pub_hex: pub_low }
}
