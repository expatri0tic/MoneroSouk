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

function capWord(w) {
  return w ? w.charAt(0).toUpperCase() + w.slice(1) : "";
}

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
    return {
      handle: "anon-trader-00",
      humanName: "Anon Trader 00",
      tag: "0000",
      display: "anon-trader-00 · #0000",
      pubHex: ""
    };
  }
  const b = hexToBytes(pub.slice(0, 12));
  const adj = NYM_ADJ[(b[0] ^ b[4]) & 63];
  const noun = NYM_NOUN[(b[1] ^ b[5]) & 63];
  const num = String((((b[2] << 8) | b[3]) % 100)).padStart(2, "0");
  const tag = pub.slice(0, 4);
  const handle = `${adj}-${noun}-${num}`;
  const humanName = `${capWord(adj)} ${capWord(noun)} ${num}`;
  return { handle, humanName, tag, display: `${handle} · #${tag}`, pubHex: pub };
}

export function deriveAvatarSpec(pubHex) {
  const pub = String(pubHex || "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(pub)) {
    return {
      primaryColor: "#ff7a00",
      secondaryColor: "#ffc933",
      bgColor: "#161b22",
      cells: [
        [0, 1, 1, 1, 0],
        [1, 0, 1, 0, 1],
        [1, 1, 1, 1, 1],
        [0, 1, 0, 1, 0],
        [1, 0, 0, 0, 1]
      ]
    };
  }
  const bytes = hexToBytes(pub);
  const hueA = Math.round(((bytes[0] << 8) | bytes[1]) % 360);
  const hueB = (hueA + 42 + (bytes[2] % 90)) % 360;
  const primaryColor = `hsl(${hueA}, 78%, 58%)`;
  const secondaryColor = `hsl(${hueB}, 82%, 70%)`;
  const bgColor = `hsl(${hueA}, 28%, 14%)`;
  const cells = [];
  for (let row = 0; row < 5; row++) {
    const c0 = (bytes[4 + row * 3] & 1);
    const c1 = (bytes[5 + row * 3] & 1);
    const c2 = (bytes[6 + row * 3] & 1);
    cells.push([c0, c1, c2, c1, c0]);
  }
  if (!cells.some((r) => r.some(Boolean))) {
    cells[2] = [0, 1, 1, 1, 0];
  }
  return { primaryColor, secondaryColor, bgColor, cells };
}
