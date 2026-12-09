'use strict';
// Muse Phone Bridge v2 crypto. Shared by operator CLI and test mock device.
// The relay NEVER imports the encryption key: it only holds the derived
// auth key (for HMAC request proofs) and forwards opaque envelopes.
const crypto = require('crypto');

const SALT = Buffer.from('muse-phone-bridge-v2', 'utf8');
const REPLAY_WINDOW_MS = 120000;

function b64u(buf) { return Buffer.from(buf).toString('base64url'); }
function unb64u(s) { return Buffer.from(String(s), 'base64url'); }

function deriveKeys(secretB64u) {
  const secret = unb64u(secretB64u);
  if (secret.length < 32) throw new Error('pairing secret too short');
  const encKey = Buffer.from(crypto.hkdfSync('sha256', secret, SALT, Buffer.from('enc'), 32));
  const authKey = Buffer.from(crypto.hkdfSync('sha256', secret, SALT, Buffer.from('auth'), 32));
  return { encKey, authKey };
}

function aad(dir, id, ts) { return Buffer.from(`mpb2|${dir}|${id}|${ts}`, 'utf8'); }

// Encrypt a JSON-able plaintext object into an envelope the relay cannot read.
function seal(encKey, dir, id, obj, ts = Date.now()) {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', encKey, nonce);
  cipher.setAAD(aad(dir, id, ts));
  const ct = Buffer.concat([cipher.update(JSON.stringify(obj), 'utf8'), cipher.final(), cipher.getAuthTag()]);
  return { v: 2, dir, id, ts, nonce: b64u(nonce), ct: b64u(ct) };
}

function open(encKey, env, expectDir) {
  if (!env || env.v !== 2 || env.dir !== expectDir || !env.id || !env.nonce || !env.ct) {
    throw new Error('bad_envelope');
  }
  const raw = unb64u(env.ct);
  if (raw.length < 17) throw new Error('bad_envelope');
  const decipher = crypto.createDecipheriv('aes-256-gcm', encKey, unb64u(env.nonce));
  decipher.setAAD(aad(env.dir, env.id, env.ts));
  decipher.setAuthTag(raw.subarray(raw.length - 16));
  const pt = Buffer.concat([decipher.update(raw.subarray(0, raw.length - 16)), decipher.final()]);
  return JSON.parse(pt.toString('utf8'));
}

// HMAC request proof: proves possession of the pairing secret without
// sending it (or any reusable bearer token) over the wire.
function authHeaders(authKey, role, method, path, bodyStr) {
  const ts = String(Date.now());
  const nonce = b64u(crypto.randomBytes(16));
  const bodyHash = crypto.createHash('sha256').update(bodyStr || '').digest('hex');
  const mac = crypto.createHmac('sha256', authKey)
    .update(`${role}|${method}|${path}|${ts}|${nonce}|${bodyHash}`).digest('base64url');
  return { 'X-MPB-Ts': ts, 'X-MPB-Nonce': nonce, 'X-MPB-Auth': mac };
}

function verifyAuth(authKey, role, method, path, headers, bodyStr, seenNonces) {
  const ts = headers['x-mpb-ts'], nonce = headers['x-mpb-nonce'], mac = headers['x-mpb-auth'];
  if (!ts || !nonce || !mac) return false;
  if (Math.abs(Date.now() - Number(ts)) > REPLAY_WINDOW_MS) return false;
  const key = role + '|' + nonce;
  if (seenNonces.has(key)) return false;
  const bodyHash = crypto.createHash('sha256').update(bodyStr || '').digest('hex');
  const expect = crypto.createHmac('sha256', authKey)
    .update(`${role}|${method}|${path}|${ts}|${nonce}|${bodyHash}`).digest();
  const given = unb64u(mac);
  if (given.length !== expect.length || !crypto.timingSafeEqual(given, expect)) return false;
  seenNonces.set(key, Date.now());
  return true;
}

// Replay guard for envelopes (command/result ids) within the time window.
class ReplayGuard {
  constructor(windowMs = REPLAY_WINDOW_MS) { this.windowMs = windowMs; this.seen = new Map(); }
  check(env) {
    const now = Date.now();
    for (const [k, t] of this.seen) if (now - t > this.windowMs * 2) this.seen.delete(k);
    if (Math.abs(now - Number(env.ts)) > this.windowMs) throw new Error('stale_envelope');
    const key = env.dir + '|' + env.id + '|' + env.nonce;
    if (this.seen.has(key)) throw new Error('replay_rejected');
    this.seen.set(key, now);
  }
}

function makePairingString(url, secretB64u) {
  return 'MPB3.' + b64u(Buffer.from(JSON.stringify({ u: url, s: secretB64u }), 'utf8'));
}
function parsePairingString(str) {
  const s = String(str).trim();
  if (!s.startsWith('MPB3.')) throw new Error('not a MPB3 pairing string');
  const obj = JSON.parse(unb64u(s.slice(5)).toString('utf8'));
  if (!obj.u || !obj.s) throw new Error('pairing string missing fields');
  return obj;
}

module.exports = { b64u, unb64u, deriveKeys, seal, open, authHeaders, verifyAuth, ReplayGuard, makePairingString, parsePairingString, REPLAY_WINDOW_MS };
