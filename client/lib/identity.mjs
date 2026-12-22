import { sha256, bytesToHex, hexToBytes, utf8Bytes } from "./ed25519.mjs";

const NYM_ADJ = [
  "amber","ash","azure","basalt","birch","bold","brass","brisk",
  "cedar","cinder","clear","cobalt","copper","coral","crisp","cyan",
  "dawn","delta","drift","dusk","ember","feral","flint","frost",
  "garnet","glint","granite","hazel","iron","ivory","jade","keen",
  "lapis","linen","lunar","maple","marsh","mist","moss","nickel",
  "north","ochre","olive","onyx","opal","otter","pine","plumb",
  "quartz","quiet","rapid","reed","ridge","rust","sage","shale",
  "silver","slate","smoke","solar","spruce","steel","stone","swift"
];
const NYM_NOUN = [
  "alder","anvil","badger","beacon","bison","brook","cairn","cedar",
  "chisel","cinder","cliff","condor","crane","creek","crow","drake",
  "dune","eagle","falcon","ferret","finch","fjord","forge","fox",
  "gecko","grove","gull","hare","hawk","heron","ibex","jackal",
  "kestrel","kite","larch","lark","ledge","lemur","lynx","marten",
  "mesa","mink","moose","newt","osprey","otter","owl","peak",
  "pike","plover","puma","quail","raven","reef","ridge","robin",
  "sable","seal","shrike","stoat","swift","tern","vole","wren"
];

export async function deriveNostrSecretHex(identitySeedHex) {
  if (typeof identitySeedHex !== "string" || !/^[0-9a-f]{64}$/i.test(identitySeedHex)) {
    throw new Error("BAD_IDENTITY_SEED");
  }
  const digest = await sha256(
    utf8Bytes(`MONEROSOUK_NOSTR_IDENTITY_V1|${identitySeedHex.toLowerCase()}`)
  );
  return bytesToHex(digest);
}

export function formatAnonNym(pubHex) {
  const pub = String(pubHex || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(pub)) {
    return { handle: "anon-trader-00", tag: "0000", display: "anon-trader-00 · #0000", pubHex: "" };
  }
  const b = hexToBytes(pub.slice(0, 12));
  const adj = NYM_ADJ[(b[0] ^ b[4]) & 63];
  const noun = NYM_NOUN[(b[1] ^ b[5]) & 63];
  const num = String((((b[2] << 8) | b[3]) % 100)).padStart(2, "0");
  const tag = pub.slice(0, 4);
  const handle = `${adj}-${noun}-${num}`;
  return { handle, tag, display: `${handle} · #${tag}`, pubHex: pub };
}
