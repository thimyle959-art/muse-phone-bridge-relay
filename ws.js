'use strict';
// Minimal RFC6455 WebSocket implementation (Node stdlib only).
// Server side: handshake + frame codec. Client side (for tests/operator):
// masked frames. Design follows the same wire rules every mature stack
// (ws, uWebSockets, OkHttp) implements: fragmentation reassembly,
// ping/pong keepalive, close handshake, 16/64-bit payload lengths.
const crypto = require('crypto');
const net = require('net');
const tls = require('tls');

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const OP = { CONT: 0, TEXT: 1, BIN: 2, CLOSE: 8, PING: 9, PONG: 10 };

function acceptKey(key) {
  return crypto.createHash('sha1').update(key + GUID).digest('base64');
}

const MAX_FRAME_PAYLOAD = 16 * 1024;
function encodeFrame(opcode, payload, mask, fin = true) {
  const data = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), 'utf8');
  const len = data.length;
  let header;
  if (len < 126) { header = Buffer.alloc(2); header[1] = len; }
  else if (len < 65536) { header = Buffer.alloc(4); header[1] = 126; header.writeUInt16BE(len, 2); }
  else { header = Buffer.alloc(10); header[1] = 127; header.writeBigUInt64BE(BigInt(len), 2); }
  header[0] = (fin ? 0x80 : 0) | opcode;
  if (!mask) return Buffer.concat([header, data]);
  header[1] |= 0x80;
  const maskKey = crypto.randomBytes(4);
  const masked = Buffer.alloc(len);
  for (let i = 0; i < len; i++) masked[i] = data[i] ^ maskKey[i & 3];
  return Buffer.concat([header, maskKey, masked]);
}

// Fragment large messages into <=16KB frames: proxies (e.g. Pinggy) may
// drop connections carrying single huge frames; screenshots exceed 64KB.
function encodeMessage(opcode, payload, mask) {
  const data = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), 'utf8');
  if (data.length <= MAX_FRAME_PAYLOAD) return [encodeFrame(opcode, data, mask, true)];
  const frames = [];
  for (let off = 0; off < data.length; off += MAX_FRAME_PAYLOAD) {
    const chunk = data.subarray(off, Math.min(off + MAX_FRAME_PAYLOAD, data.length));
    const fin = off + chunk.length >= data.length;
    frames.push(encodeFrame(off === 0 ? opcode : OP.CONT, chunk, mask, fin));
  }
  return frames;
}

// Incremental frame parser. onMessage(text), onPing(payload), onPong(payload), onClose()
class FrameParser {
  constructor(handlers, maxPayload = 16 * 1024 * 1024) {
    this.h = handlers; this.buf = Buffer.alloc(0);
    this.fragOp = -1; this.frags = []; this.fragLen = 0; this.max = maxPayload;
  }
  push(chunk) {
    this.buf = this.buf.length ? Buffer.concat([this.buf, chunk]) : chunk;
    for (;;) {
      const frame = this.tryParse();
      if (!frame) return;
      const { fin, op, payload } = frame;
      if (op === OP.PING) { this.h.onPing && this.h.onPing(payload); continue; }
      if (op === OP.PONG) { this.h.onPong && this.h.onPong(payload); continue; }
      if (op === OP.CLOSE) { this.h.onClose && this.h.onClose(); return; }
      if (op === OP.TEXT || op === OP.BIN) {
        if (this.fragOp !== -1) throw new Error('ws_unexpected_data_frame');
        if (fin) { this.h.onMessage(payload.toString('utf8')); }
        else { this.fragOp = op; this.frags = [payload]; this.fragLen = payload.length; }
        continue;
      }
      if (op === OP.CONT) {
        if (this.fragOp === -1) throw new Error('ws_unexpected_continuation');
        this.frags.push(payload); this.fragLen += payload.length;
        if (this.fragLen > this.max) throw new Error('ws_message_too_large');
        if (fin) {
          const full = Buffer.concat(this.frags);
          this.frags = []; this.fragLen = 0; this.fragOp = -1;
          this.h.onMessage(full.toString('utf8'));
        }
        continue;
      }
      throw new Error('ws_bad_opcode_' + op);
    }
  }
  tryParse() {
    const b = this.buf;
    if (b.length < 2) return null;
    const fin = (b[0] & 0x80) !== 0;
    const op = b[0] & 0x0f;
    const masked = (b[1] & 0x80) !== 0;
    let len = b[1] & 0x7f;
    let off = 2;
    if (len === 126) { if (b.length < off + 2) return null; len = b.readUInt16BE(off); off += 2; }
    else if (len === 127) {
      if (b.length < off + 8) return null;
      const big = b.readBigUInt64BE(off); off += 8;
      if (big > BigInt(this.max)) throw new Error('ws_message_too_large');
      len = Number(big);
    }
    if (len > this.max) throw new Error('ws_message_too_large');
    let maskKey = null;
    if (masked) { if (b.length < off + 4) return null; maskKey = b.subarray(off, off + 4); off += 4; }
    if (b.length < off + len) return null;
    let payload = b.subarray(off, off + len);
    if (masked) {
      const un = Buffer.alloc(len);
      for (let i = 0; i < len; i++) un[i] = payload[i] ^ maskKey[i & 3];
      payload = un;
    } else payload = Buffer.from(payload);
    this.buf = b.subarray(off + len);
    return { fin, op, payload };
  }
}

// Server-side connection wrapper around an upgraded socket.
class WsConnection {
  constructor(socket, handlers) {
    this.socket = socket; this.alive = true; this.lastPong = Date.now();
    this.parser = new FrameParser({
      onMessage: handlers.onMessage,
      onPing: p => this.sendFrame(OP.PONG, p),
      onPong: () => { this.lastPong = Date.now(); handlers.onPong && handlers.onPong(); },
      onClose: () => { this.close(); handlers.onClose && handlers.onClose('close_frame'); },
    });
    socket.on('data', chunk => {
      try { this.parser.push(chunk); } catch (e) { this.destroy(); handlers.onClose && handlers.onClose('parser_error:' + e.message); }
    });
    socket.on('error', e => { handlers.onClose && handlers.onClose('socket_error:' + (e.code || e.message)); });
    // Upgraded sockets are half-open: peer FIN emits 'end', not 'close'.
    socket.on('end', () => { this.destroy(); handlers.onClose && handlers.onClose('peer_fin'); });
    socket.on('close', () => { this.alive = false; handlers.onClose && handlers.onClose('socket_close'); });
  }
  sendFrame(op, payload) { if (this.alive && !this.socket.destroyed) this.socket.write(encodeFrame(op, payload, false)); }
  sendText(text) {
    if (!this.alive || this.socket.destroyed) return;
    this.socket.write(Buffer.concat(encodeMessage(OP.TEXT, text, false)));
  }
  ping() { this.sendFrame(OP.PING, Buffer.from(String(Date.now()))); }
  close() {
    if (!this.alive) return; this.alive = false;
    try { this.socket.write(encodeFrame(OP.CLOSE, Buffer.alloc(0), false)); } catch {}
    this.socket.end();
  }
  destroy() { this.alive = false; this.socket.destroy(); }
}

// Client for tests / mock device. headers: extra handshake headers (HMAC auth).
function wsConnect(urlStr, headers = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const secure = u.protocol === 'wss:' || u.protocol === 'https:';
    const port = Number(u.port || (secure ? 443 : 80));
    const path = (u.pathname || '/') + (u.search || '');
    const key = crypto.randomBytes(16).toString('base64');
    const socket = secure
      ? tls.connect({ host: u.hostname, port, servername: u.hostname })
      : net.connect({ host: u.hostname, port });
    let settled = false;
    const fail = e => { if (!settled) { settled = true; socket.destroy(); reject(e); } };
    socket.setTimeout(10000, () => fail(new Error('ws_connect_timeout')));
    socket.on('error', fail);
    const onConnect = () => {
      const lines = [
        `GET ${path} HTTP/1.1`, `Host: ${u.host}`, 'Upgrade: websocket', 'Connection: Upgrade',
        `Sec-WebSocket-Key: ${key}`, 'Sec-WebSocket-Version: 13',
      ];
      for (const [k, v] of Object.entries(headers)) lines.push(`${k}: ${v}`);
      socket.write(lines.join('\r\n') + '\r\n\r\n');
    };
    if (secure) socket.once('secureConnect', onConnect); else socket.once('connect', onConnect);
    let head = Buffer.alloc(0);
    const onData = chunk => {
      head = Buffer.concat([head, chunk]);
      const idx = head.indexOf('\r\n\r\n');
      if (idx < 0) { if (head.length > 16384) fail(new Error('ws_handshake_too_large')); return; }
      const headStr = head.subarray(0, idx).toString('utf8');
      const rest = head.subarray(idx + 4);
      socket.removeListener('data', onData);
      socket.setTimeout(0);
      if (!/^HTTP\/1\.1 101/.test(headStr)) return fail(new Error('ws_handshake_failed: ' + headStr.split('\r\n')[0]));
      if (!headStr.toLowerCase().includes(acceptKey(key).toLowerCase())) return fail(new Error('ws_bad_accept'));
      settled = true;
      const client = {
        socket, alive: true, lastPong: Date.now(),
        onmessage: null, onclose: null, onpong: null,
        send(text) { socket.write(Buffer.concat(encodeMessage(OP.TEXT, text, true))); },
        ping() { socket.write(encodeFrame(OP.PING, Buffer.from(String(Date.now())), true)); },
        close() { try { socket.write(encodeFrame(OP.CLOSE, Buffer.alloc(0), true)); } catch {} socket.end(); },
        destroy() { socket.destroy(); },
      };
      const parser = new FrameParser({
        onMessage: t => client.onmessage && client.onmessage(t),
        onPing: p => socket.write(encodeFrame(OP.PONG, p, true)),
        onPong: () => { client.lastPong = Date.now(); client.onpong && client.onpong(); },
        onClose: () => { client.alive = false; client.onclose && client.onclose(); },
      });
      socket.on('data', c => { try { parser.push(c); } catch { socket.destroy(); } });
      socket.on('close', () => { client.alive = false; client.onclose && client.onclose(); });
      socket.on('error', () => {});
      if (rest.length) parser.push(rest);
      resolve(client);
    };
    socket.on('data', onData);
  });
}

module.exports = { OP, acceptKey, encodeFrame, encodeMessage, FrameParser, WsConnection, wsConnect };
