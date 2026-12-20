// Minimal RFC 6455 WebSocket Nostr relay stub for Node tests (zero NPM).
import http from "node:http";
import crypto from "node:crypto";

function encodeFrame(text) {
  const payload = Buffer.from(String(text), "utf8");
  let header;
  if (payload.length < 126) {
    header = Buffer.from([0x81, payload.length]);
  } else if (payload.length < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 126;
    header.writeUInt16BE(payload.length, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x81;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(payload.length), 2);
  }
  return Buffer.concat([header, payload]);
}

function isMatch(filter, event) {
  if (!filter || typeof filter !== "object") return false;
  if (Array.isArray(filter.kinds) && !filter.kinds.includes(event.kind)) return false;
  for (const [key, values] of Object.entries(filter)) {
    if (!key.startsWith("#") || !Array.isArray(values)) continue;
    const tag = key.slice(1);
    const tags = Array.isArray(event.tags) ? event.tags : [];
    if (!values.some((v) => tags.some((t) => t[0] === tag && t[1] === v))) return false;
  }
  return true;
}

export async function startNostrRelayStub() {
  const server = http.createServer();
  const clients = new Set();
  const stored = new Map();
  const rawFrames = [];
  let url = null;

  function send(client, obj) {
    if (!client.socket.destroyed) client.socket.write(encodeFrame(JSON.stringify(obj)));
  }

  function broadcast(event) {
    for (const client of clients) {
      for (const [subId, filter] of client.subs) {
        if (isMatch(filter, event)) send(client, ["EVENT", subId, event]);
      }
    }
  }

  function handleMessage(client, text) {
    rawFrames.push(text);
    let msg;
    try { msg = JSON.parse(text); } catch (_) { return; }
    if (!Array.isArray(msg)) return;
    if (msg[0] === "REQ") {
      const subId = msg[1];
      const filter = msg[2] || {};
      client.subs.set(subId, filter);
      for (const event of stored.values()) {
        if (isMatch(filter, event)) send(client, ["EVENT", subId, event]);
      }
      send(client, ["EOSE", subId]);
    } else if (msg[0] === "EVENT" && msg[1] && msg[1].id) {
      const event = msg[1];
      stored.set(event.id, event);
      send(client, ["OK", event.id, true, ""]);
      broadcast(event);
    } else if (msg[0] === "CLOSE") {
      client.subs.delete(msg[1]);
    }
  }

  function parseFrames(client, chunk) {
    client.buf = Buffer.concat([client.buf, chunk]);
    while (client.buf.length >= 2) {
      const b0 = client.buf[0];
      const b1 = client.buf[1];
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let off = 2;
      if (len === 126) {
        if (client.buf.length < 4) return;
        len = client.buf.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (client.buf.length < 10) return;
        len = Number(client.buf.readBigUInt64BE(2));
        off = 10;
      }
      let mask = null;
      if (masked) {
        if (client.buf.length < off + 4) return;
        mask = client.buf.subarray(off, off + 4);
        off += 4;
      }
      if (client.buf.length < off + len) return;
      const payload = Buffer.from(client.buf.subarray(off, off + len));
      if (masked) {
        for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
      }
      client.buf = client.buf.subarray(off + len);
      if (opcode === 0x1) handleMessage(client, payload.toString("utf8"));
      else if (opcode === 0x8) client.socket.end();
      else if (opcode === 0x9) client.socket.write(Buffer.from([0x8a, 0x00]));
    }
  }

  server.on("upgrade", (req, socket) => {
    const key = req.headers["sec-websocket-key"];
    const accept = crypto
      .createHash("sha1")
      .update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
      .digest("base64");
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\n" +
      "Upgrade: websocket\r\n" +
      "Connection: Upgrade\r\n" +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
    const client = { socket, buf: Buffer.alloc(0), subs: new Map() };
    clients.add(client);
    socket.on("data", (chunk) => parseFrames(client, chunk));
    socket.on("close", () => clients.delete(client));
    socket.on("error", () => clients.delete(client));
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = server.address().port;
  url = `ws://127.0.0.1:${port}`;
  return {
    url,
    frames: rawFrames,
    events: stored,
    async close() {
      for (const c of clients) {
        try { c.socket.destroy(); } catch (_) {}
      }
      await new Promise((resolve) => server.close(resolve));
    }
  };
}
