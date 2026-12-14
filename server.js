#!/usr/bin/env node
'use strict';
// Muse Phone Bridge v3 relay.
// Transport: persistent WebSocket for the device (push, no poll latency),
// HTTP for the operator, long-poll kept as device fallback. Payloads remain
// v2 end-to-end encrypted envelopes; the relay holds only the derived HMAC
// auth key and cannot decrypt commands, results, or screenshots.
const http = require('http');
const fs = require('fs');
const path = require('path');
const { verifyAuth } = require('./crypto');
const cryptoNode = require('crypto');
const { acceptKey, WsConnection } = require('./ws');

// Render deployment: PORT/HOST from platform, auth key from env var
// MPB_AUTH_KEY (base64url, 32 bytes). Never hardcode or log the key.
const PORT = Number(process.env.PORT || 10000);
const HOST = process.env.HOST || '0.0.0.0';
const STATE_DIR = process.env.MPB_STATE_DIR || require('os').tmpdir();

let authKey;
try {
  authKey = Buffer.from(String(process.env.MPB_AUTH_KEY || '').trim(), 'base64url');
  if (authKey.length !== 32) throw new Error('bad length');
} catch (e) {
  console.error('v3 relay: MPB_AUTH_KEY env var missing or invalid');
  process.exit(1);
}

const startedAt = Date.now();
let device = { lastSeen: 0, polling: false, wsConnectedAt: 0, reconnects: 0 };
let deviceWs = null;
let queue = [];
let pending = new Map();
let progressBuf = new Map();
let pollWaiter = null;
let commandsTotal = 0, resultsTotal = 0;
// v5.4 device->operator notification events: sealed envelopes only,
// ring-buffered for operator pull (GET /v3/operator/events?since=seq),
// de-duped by envelope id, acked so the phone can drop its queue.
let eventBuf = []; let eventSeq = 0; let lastEventAt = 0;
const seenNonces = new Map();
setInterval(() => {
  const cutoff = Date.now() - 300000;
  for (const [k, t] of seenNonces) if (t < cutoff) seenNonces.delete(k);
  for (const [k, v] of progressBuf) if (Date.now() - v.at > 300000) progressBuf.delete(k);
}, 60000).unref();

function log(msg) { console.log(new Date().toISOString(), msg); }
function sendJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), 'Cache-Control': 'no-store' });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > 16 * 1024 * 1024) { reject(new Error('body too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
function validEnvelope(env, dir) {
  return env && env.v === 2 && env.dir === dir && typeof env.id === 'string'
    && typeof env.nonce === 'string' && typeof env.ct === 'string'
    && env.ct.length < 16 * 1024 * 1024;
}
function deviceOnline() { return deviceWs !== null || Date.now() - device.lastSeen < 40000; }
function deliver(env) {
  if (deviceWs && deviceWs.alive) { deviceWs.sendText(JSON.stringify({ envelope: env })); return true; }
  if (pollWaiter) {
    const w = pollWaiter; pollWaiter = null;
    clearTimeout(w.timer); device.polling = false;
    sendJson(w.res, 200, { envelope: env });
    return true;
  }
  queue.push(env); return false;
}
function flushQueue() {
  while (queue.length && deviceWs && deviceWs.alive) deviceWs.sendText(JSON.stringify({ envelope: queue.shift() }));
  // Resend commands delivered into a freeze black-hole (sent on the old
  // socket, never acked). Device dedupes by envelope id and replays the
  // cached outcome, so this cannot double-execute a tap.
  for (const entry of pending.values()) {
    if (entry.env && deviceWs && deviceWs.alive) deviceWs.sendText(JSON.stringify({ envelope: entry.env }));
  }
}
function handleResult(env) {
  device.lastSeen = Date.now();
  if (env.final === false) {
    const cur = progressBuf.get(env.id) || { at: Date.now(), items: [] };
    cur.at = Date.now(); cur.items.push(env);
    log(`progress sealed id-prefix=${env.id.slice(0, 8)} n=${cur.items.length}`);
    if (cur.items.length > 200) cur.items.shift();
    progressBuf.set(env.id, cur);
    return { matched: true, progress: true };
  }
  const entry = pending.get(env.id);
  if (!entry) return { matched: false };
  pending.delete(env.id); clearTimeout(entry.timer); resultsTotal++;
  log(`result sealed id-prefix=${env.id.slice(0, 8)} ms=${Date.now() - entry.createdAt}`);
  entry.resolve(env);
  return { matched: true };
}
function handleEvent(env) {
  device.lastSeen = Date.now();
  const dup = eventBuf.find(e => e.envelope.id === env.id);
  if (dup) return dup.seq;
  const seq = ++eventSeq; lastEventAt = Date.now();
  eventBuf.push({ seq, at: lastEventAt, envelope: env });
  while (eventBuf.length > 100) eventBuf.shift();
  log(`event sealed seq=${seq} id-prefix=${env.id.slice(0, 8)} buffered=${eventBuf.length}`);
  return seq;
}
function handleHello() { device.lastSeen = Date.now(); log('device hello (sealed)'); }

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  try {
    if (req.method === 'GET' && p === '/healthz') return sendJson(res, 200, { ok: true, v: 3 });
    const role = p.startsWith('/v3/device/') ? 'device' : p.startsWith('/v3/operator/') ? 'operator' : null;
    if (!role) return sendJson(res, 404, { ok: false, error: 'not found' });
    const bodyStr = req.method === 'POST' ? await readBody(req) : '';
    if (!verifyAuth(authKey, role, req.method, p, req.headers, bodyStr, seenNonces)) {
      return sendJson(res, 401, { ok: false, error: 'unauthorized' });
    }
    const body = bodyStr ? JSON.parse(bodyStr) : {};
    if (role === 'device') {
      device.lastSeen = Date.now();
      if (req.method === 'POST' && p === '/v3/device/hello') {
        if (!validEnvelope(body.envelope, 'hello')) return sendJson(res, 400, { ok: false, error: 'bad envelope' });
        handleHello();
        return sendJson(res, 200, { ok: true, serverTime: Date.now() });
      }
      if (req.method === 'GET' && p === '/v3/device/poll') {
        if (queue.length) return sendJson(res, 200, { envelope: queue.shift() });
        if (pollWaiter) { clearTimeout(pollWaiter.timer); sendJson(pollWaiter.res, 200, { envelope: null }); }
        device.polling = true;
        const timer = setTimeout(() => {
          if (pollWaiter && pollWaiter.res === res) { pollWaiter = null; device.polling = false; device.lastSeen = Date.now(); sendJson(res, 200, { envelope: null }); }
        }, 25000);
        pollWaiter = { res, timer };
        req.on('close', () => { if (pollWaiter && pollWaiter.res === res) { clearTimeout(timer); pollWaiter = null; device.polling = false; } });
        return;
      }
      if (req.method === 'GET' && p === '/v3/device/update.apk') {
        const apkPath = path.join(STATE_DIR, 'update.apk');
        if (!fs.existsSync(apkPath)) return sendJson(res, 404, { ok: false, error: 'no_update_staged' });
        const data = fs.readFileSync(apkPath);
        res.writeHead(200, { 'Content-Type': 'application/vnd.android.package-archive',
          'Content-Length': data.length, 'Cache-Control': 'no-store' });
        return res.end(data);
      }
      if (req.method === 'POST' && p === '/v3/device/result') {
        if (!validEnvelope(body.envelope, 'res')) return sendJson(res, 400, { ok: false, error: 'bad envelope' });
        return sendJson(res, 200, { ok: true, ...handleResult(body.envelope) });
      }
      if (req.method === 'POST' && p === '/v3/device/event') {
        if (!validEnvelope(body.envelope, 'event')) return sendJson(res, 400, { ok: false, error: 'bad envelope' });
        return sendJson(res, 200, { ok: true, seq: handleEvent(body.envelope) });
      }
    }
    if (role === 'operator') {
      if (req.method === 'GET' && p === '/v3/operator/status') {
        return sendJson(res, 200, {
          ok: true, v: 3, uptimeSec: Math.floor((Date.now() - startedAt) / 1000),
          deviceOnline: deviceOnline(), transport: deviceWs ? 'websocket' : (device.polling ? 'longpoll' : 'none'),
          devicePolling: device.polling,
          deviceLastSeenAgoSec: device.lastSeen ? Math.floor((Date.now() - device.lastSeen) / 1000) : null,
          wsConnectedAgoSec: device.wsConnectedAt ? Math.floor((Date.now() - device.wsConnectedAt) / 1000) : null,
          reconnects: device.reconnects, queued: queue.length, pending: pending.size,
          commandsTotal, resultsTotal, eventsBuffered: eventBuf.length, eventSeq,
          lastEventAgoSec: lastEventAt ? Math.floor((Date.now() - lastEventAt) / 1000) : null,
        });
      }
      if (req.method === 'GET' && p === '/v3/operator/events') {
        const since = Number(url.searchParams.get('since') || 0);
        return sendJson(res, 200, { ok: true, lastSeq: eventSeq,
          events: eventBuf.filter(e => e.seq > since) });
      }
      if (req.method === 'GET' && p === '/v3/operator/progress') {
        const id = url.searchParams.get('id') || '';
        const cur = progressBuf.get(id);
        return sendJson(res, 200, { ok: true, items: cur ? cur.items : [] });
      }
      if (req.method === 'POST' && p === '/v3/operator/update') {
        const data = Buffer.from(String(body.apkBase64 || ''), 'base64');
        if (!data.length || data.length > 64 * 1024 * 1024) return sendJson(res, 400, { ok: false, error: 'bad_apk' });
        const sha = cryptoNode.createHash('sha256').update(data).digest('hex');
        if (body.sha256 && body.sha256 !== sha) return sendJson(res, 400, { ok: false, error: 'sha256_mismatch' });
        const dir = STATE_DIR; fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(path.join(dir, 'update.apk.tmp'), data);
        fs.renameSync(path.join(dir, 'update.apk.tmp'), path.join(dir, 'update.apk'));
        log(`update staged bytes=${data.length} sha256=${sha.slice(0, 12)}…`);
        return sendJson(res, 200, { ok: true, bytes: data.length, sha256: sha });
      }
      if (req.method === 'POST' && p === '/v3/operator/command') {
        if (!validEnvelope(body.envelope, 'cmd')) return sendJson(res, 400, { ok: false, error: 'bad envelope' });
        const timeoutMs = Math.min(Math.max(Number(body.timeoutMs || 30000), 1000), 300000);
        const env = body.envelope;
        commandsTotal++;
        log(`command sealed id-prefix=${env.id.slice(0, 8)} online=${deviceOnline()} transport=${deviceWs ? 'ws' : 'poll'}`);
        const resultEnv = await new Promise(resolve => {
          const timer = setTimeout(() => {
            pending.delete(env.id);
            queue = queue.filter(c => c.id !== env.id);
            resolve(null);
          }, timeoutMs);
          pending.set(env.id, { resolve, timer, createdAt: Date.now(), env });
          deliver(env);
        });
        if (!resultEnv) return sendJson(res, 504, { ok: false, error: 'timeout waiting for device' });
        const prog = progressBuf.get(env.id);
        progressBuf.delete(env.id);
        return sendJson(res, 200, { ok: true, envelope: resultEnv, progress: prog ? prog.items : [] });
      }
    }
    return sendJson(res, 404, { ok: false, error: 'not found' });
  } catch (e) {
    log('error ' + e.message);
    if (!res.headersSent) sendJson(res, 500, { ok: false, error: 'internal error' });
  }
});

server.on('upgrade', (req, socket) => {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  const key = req.headers['sec-websocket-key'];
  if (p !== '/v3/device/ws' || !key) { socket.end('HTTP/1.1 404 Not Found\r\n\r\n'); return; }
  if (!verifyAuth(authKey, 'device', 'GET', p, req.headers, '', seenNonces)) {
    socket.end('HTTP/1.1 401 Unauthorized\r\n\r\n');
    log('ws upgrade rejected: unauthorized');
    return;
  }
  socket.write([
    'HTTP/1.1 101 Switching Protocols', 'Upgrade: websocket', 'Connection: Upgrade',
    `Sec-WebSocket-Accept: ${acceptKey(key)}`, '', '',
  ].join('\r\n'));
  socket.setNoDelay(true);
  socket.setKeepAlive(true, 10000);
  socket.resume();
  if (deviceWs) { try { deviceWs.destroy(); } catch {} }
  const conn = new WsConnection(socket, {
    onMessage: text => {
      device.lastSeen = Date.now(); conn.lastPong = Date.now();
      let msg; try { msg = JSON.parse(text); } catch { return; }
      const env = msg.envelope;
      if (!env) return;
      if (env.dir === 'hello' && validEnvelope(env, 'hello')) handleHello();
      else if (env.dir === 'res' && validEnvelope(env, 'res')) handleResult(env);
      else if (env.dir === 'event' && validEnvelope(env, 'event')) {
        const seq = handleEvent(env);
        try { conn.sendText(JSON.stringify({ eventAck: env.id, seq })); } catch {}
      }
    },
    onPong: () => { device.lastSeen = Date.now(); },
    onClose: reason => { if (deviceWs === conn) { deviceWs = null; log('device ws closed reason=' + (reason || 'unknown')); } },
  });
  deviceWs = conn;
  device.wsConnectedAt = Date.now();
  device.lastSeen = Date.now();
  device.reconnects++;
  log('device ws connected');
  flushQueue();
});

setInterval(() => {
  if (!deviceWs) return;
  if (Date.now() - deviceWs.lastPong > 40000) {
    log('device ws heartbeat timeout, dropping');
    const c = deviceWs; deviceWs = null; c.destroy();
    return;
  }
  deviceWs.ping();
}, 10000).unref();

server.listen(PORT, HOST, () => log(`v3 relay listening on ${HOST}:${PORT} (websocket + ciphertext only)`));
