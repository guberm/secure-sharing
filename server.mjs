#!/usr/bin/env node
// secure-sharing — password-protected file sharing. Zero dependencies, Node >= 22.
//
// Storage: DATA/<id>/blob = AES-256-GCM ciphertext, DATA/<id>/meta.json = public metadata.
// The key is scrypt(password, salt) and is never written to disk, so the blob is
// unreadable without the password even with full disk access. The GCM tag in meta.json
// also makes the ciphertext tamper-evident.
//
// shortcut: one process, in-memory index + grants; upgrade to SQLite/Redis if this ever
// runs multi-instance or holds >100k shares.
import http from 'node:http';
import path from 'node:path';
import { createCipheriv, createDecipheriv, createHmac, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { createReadStream, createWriteStream, promises as fs } from 'node:fs';
import { pipeline } from 'node:stream/promises';
import { once } from 'node:events';

const PORT = Number(process.env.PORT || 8798);
const DATA_DIR = process.env.DATA_DIR || path.join(import.meta.dirname, 'data');
const PUBLIC_DIR = path.join(import.meta.dirname, 'public');
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || ''; // empty => admin API off
// Cloudflare refuses one request body above 100 MB, so a file is sent in CHUNK_MAX slices;
// MAX_BYTES is the whole file, DIRECT_MAX the single-request path small files still use.
const MAX_BYTES = Number(process.env.MAX_BYTES || 200 * 1024 ** 2);
const DIRECT_MAX = Number(process.env.DIRECT_MAX || 100 * 1024 ** 2);
const CHUNK_MAX = 64 * 1024 ** 2;
const UPLOAD_IDLE_MS = 6 * 3600_000; // an unfinished chunked upload is dropped after this
const MAX_TOTAL = Number(process.env.MAX_TOTAL || 20 * 1024 ** 3);
const MIN_PW = 8;
const DEFAULT_TTL = 7 * 86400;
const MAX_TTL = 365 * 86400;
const GRANT_MS = 120_000;

const id2meta = new Map(); // id -> meta
const grants = new Map(); // token -> {id, key, name, size, exp}
const ipHits = new Map(); // ip -> {n, resetAt}
const uploads = new Map(); // id -> {cipher, out, written, size, ...} — chunked upload in progress, never listed or downloadable

/* ---------- helpers ---------- */

const b64 = (s) => Buffer.from(String(s), 'utf8').toString('base64url');
const unb64 = (s) => Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8');
const now = () => Date.now();
const id = () => randomBytes(16).toString('base64url');

function derive(password, salt) {
  return new Promise((resolve, reject) =>
    scrypt(password, salt, 32, { N: 1 << 15, r: 8, p: 1, maxmem: 96 * 1024 * 1024 },
      (err, key) => (err ? reject(err) : resolve(key))));
}
const verifier = (key) => createHmac('sha256', key).update('secure-sharing/v1').digest().toString('base64');

function dead(meta) {
  return meta.expiresAt <= now() || (meta.maxDownloads > 0 && meta.downloads >= meta.maxDownloads);
}

function totalBytes() {
  let n = 0;
  for (const m of id2meta.values()) n += m.size;
  return n;
}

const dirOf = (fid) => path.join(DATA_DIR, fid);

function saveMeta(meta) {
  id2meta.set(meta.id, meta);
  const dir = dirOf(meta.id);
  const tmp = path.join(dir, 'meta.json.tmp');
  return fs.writeFile(tmp, JSON.stringify(meta)).then(() => fs.rename(tmp, path.join(dir, 'meta.json')));
}

async function destroy(fid) {
  id2meta.delete(fid);
  await fs.rm(dirOf(fid), { recursive: true, force: true });
}

async function sweep() {
  for (const [fid, meta] of [...id2meta]) {
    if (dead(meta)) await destroy(fid);
  }
  const t = now();
  for (const [tok, g] of grants) if (g.exp <= t) grants.delete(tok);
  for (const [ip, h] of ipHits) if (h.resetAt <= t) ipHits.delete(ip);
  for (const s of [...uploads.values()]) if (s.startedAt + UPLOAD_IDLE_MS <= t) await dropSession(s);
}

/* ---------- http plumbing ---------- */

const SEC_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
};
const ASSETS = {
  '/style.css': 'text/css; charset=utf-8',
  '/theme.js': 'text/javascript; charset=utf-8',
  '/app.js': 'text/javascript; charset=utf-8',
  '/download.js': 'text/javascript; charset=utf-8',
};
const HTML_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'self'";

function send(res, status, body, headers = {}) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(String(body));
  res.writeHead(status, { ...SEC_HEADERS, 'Content-Length': buf.length, 'Cache-Control': 'no-store', ...headers });
  res.end(buf);
}
const json = (res, status, obj) => send(res, status, JSON.stringify(obj), { 'Content-Type': 'application/json; charset=utf-8' });
const text = (res, status, msg) => send(res, status, msg, { 'Content-Type': 'text/plain; charset=utf-8' });

async function page(res, file, status = 200) {
  const html = await fs.readFile(path.join(PUBLIC_DIR, file), 'utf8');
  send(res, status, html, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': HTML_CSP });
}

function readJson(req, limit = 8192) {
  return new Promise((resolve, reject) => {
    let n = 0;
    const chunks = [];
    req.on('data', (c) => {
      n += c.length;
      if (n > limit) { reject(Object.assign(new Error('payload too large'), { status: 413 })); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
      catch { reject(Object.assign(new Error('bad json'), { status: 400 })); }
    });
    req.on('error', reject);
  });
}

const clientIp = (req) =>
  req.headers['cf-connecting-ip'] || String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() ||
  req.socket.remoteAddress || 'unknown';

function rateLimit(ip, max = 30, windowMs = 3600_000) {
  const t = now();
  let h = ipHits.get(ip);
  if (!h || h.resetAt <= t) { h = { n: 0, resetAt: t + windowMs }; ipHits.set(ip, h); }
  return ++h.n <= max;
}

function admin(req) {
  if (!ADMIN_TOKEN) return false;
  const got = Buffer.from(String(req.headers.authorization || ''));
  const want = Buffer.from(`Bearer ${ADMIN_TOKEN}`);
  return got.length === want.length && timingSafeEqual(got, want);
}

/* ---------- handlers ---------- */

function parseHeaders(req) {
  let name, password;
  try {
    name = unb64(req.headers['x-name'] || '');
    password = unb64(req.headers['x-password'] || '');
  } catch { throw Object.assign(new Error('Bad metadata headers.'), { status: 400 }); }
  if (!name.trim()) throw Object.assign(new Error('A file name is required.'), { status: 400 });
  if (password.length < MIN_PW) throw Object.assign(new Error(`Password must be at least ${MIN_PW} characters.`), { status: 400 });
  return {
    name: path.basename(name).slice(0, 180),
    password,
    ttl: Math.min(MAX_TTL, Math.max(60, Number(req.headers['x-expires-in']) || DEFAULT_TTL)),
    maxDownloads: Math.max(0, Math.min(10000, Number(req.headers['x-max-downloads']) || 0)),
  };
}

async function upload(req, res) {
  const ip = clientIp(req);
  if (!rateLimit(ip)) return json(res, 429, { error: 'Too many uploads from this address, try later.' });

  const size = Number(req.headers['content-length']);
  if (!Number.isFinite(size) || size <= 0) return json(res, 411, { error: 'A file body with Content-Length is required.' });
  if (size > DIRECT_MAX) return json(res, 413, { error: `File too large for one request (limit ${Math.round(DIRECT_MAX / 1024 ** 2)} MB) — send it in chunks.` });
  if (totalBytes() + size > MAX_TOTAL) return json(res, 507, { error: 'Server storage is full. Try again later.' });

  const { name, password, ttl, maxDownloads } = parseHeaders(req);

  const fid = id();
  const dir = dirOf(fid);
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  try {
    await fs.mkdir(dir, { recursive: true, mode: 0o700 });
    const key = await derive(password, salt);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    await pipeline(req, cipher, createWriteStream(path.join(dir, 'blob'), { flags: 'wx', mode: 0o600 }));
    const meta = {
      id: fid, name, size, salt: salt.toString('base64'), iv: iv.toString('base64'),
      verifier: verifier(key), tag: cipher.getAuthTag().toString('base64'),
      createdAt: now(), expiresAt: now() + ttl * 1000, maxDownloads, downloads: 0,
      fails: 0, lockUntil: 0,
    };
    await saveMeta(meta);
    json(res, 201, { id: fid, url: `/f/${fid}`, expiresAt: meta.expiresAt, maxDownloads });
  } catch (err) {
    await fs.rm(dir, { recursive: true, force: true });
    if (!res.headersSent) json(res, 500, { error: 'Upload failed, nothing was stored.' });
    req.destroy();
    console.error('upload', fid, err.message);
  }
}

/* ---------- chunked upload ----------
 * One request body may not exceed CHUNK_MAX (Cloudflare refuses >100 MB), so a big file is
 * sent as slices: POST /api/files opens a session, PUT .../chunk appends each slice through
 * the same cipher, and the slice that reaches the declared size finalizes the share.
 * shortcut: the session lives in memory, so a restart mid-upload orphans it — the dir is
 * swept after UPLOAD_IDLE_MS and the client starts over.
 */

async function initUpload(req, res) {
  const ip = clientIp(req);
  if (!rateLimit(ip)) return json(res, 429, { error: 'Too many uploads from this address, try later.' });

  const size = Number(req.headers['x-size']);
  if (!Number.isFinite(size) || size <= 0) return json(res, 411, { error: 'A file size (x-size) is required.' });
  if (size > MAX_BYTES) return json(res, 413, { error: `File too large (limit ${Math.round(MAX_BYTES / 1024 ** 2)} MB).` });
  if (totalBytes() + size > MAX_TOTAL) return json(res, 507, { error: 'Server storage is full. Try again later.' });

  const { name, password, ttl, maxDownloads } = parseHeaders(req);
  const fid = id();
  const dir = dirOf(fid);
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = await derive(password, salt);
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });

  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const out = createWriteStream(path.join(dir, 'blob.part'), { flags: 'wx', mode: 0o600 });
  cipher.pipe(out);
  uploads.set(fid, {
    fid, dir, cipher, out, written: 0, startedAt: now(),
    meta: {
      id: fid, name, size, salt: salt.toString('base64'), iv: iv.toString('base64'),
      verifier: verifier(key), tag: '',
      createdAt: now(), expiresAt: now() + ttl * 1000, maxDownloads, downloads: 0,
      fails: 0, lockUntil: 0,
    },
  });
  json(res, 201, { id: fid, chunk: CHUNK_MAX });
}

async function dropSession(s) {
  uploads.delete(s.fid);
  s.cipher.destroy();
  s.out.destroy();
  await fs.rm(s.dir, { recursive: true, force: true });
}

async function chunk(req, res, fid) {
  const s = uploads.get(fid);
  if (!s) return json(res, 404, { error: 'Upload session expired — start again.', offset: 0 });

  const len = Number(req.headers['content-length']);
  if (!Number.isFinite(len) || len <= 0) return json(res, 411, { error: 'A chunk body with Content-Length is required.' });
  if (len > CHUNK_MAX) return json(res, 413, { error: `Chunk too large (limit ${CHUNK_MAX >> 20} MB).` });
  if (s.written + len > s.meta.size) { await dropSession(s); return json(res, 413, { error: 'More bytes than declared — upload aborted.' }); }

  const offset = Number(req.headers['x-offset']);
  if (offset !== s.written) return json(res, 409, { error: 'Wrong offset.', offset: s.written });

  try {
    for await (const buf of req) {
      if (!s.cipher.write(buf)) await once(s.cipher, 'drain');
      s.written += buf.length;
    }
  } catch {
    await dropSession(s); // half a slice inside the cipher corrupts the stream, so a retry starts clean
    return json(res, 400, { error: 'Chunk did not arrive in full — upload aborted.', offset: 0 });
  }

  if (s.written < s.meta.size) return json(res, 200, { offset: s.written });

  s.cipher.end();
  await once(s.out, 'close');
  s.meta.tag = s.cipher.getAuthTag().toString('base64');
  await fs.rename(path.join(s.dir, 'blob.part'), path.join(s.dir, 'blob'));
  await saveMeta(s.meta);
  uploads.delete(fid);
  json(res, 201, { id: fid, url: `/f/${fid}`, expiresAt: s.meta.expiresAt, maxDownloads: s.meta.maxDownloads });
}

async function unlock(req, res, fid) {
  const meta = id2meta.get(fid);
  if (!meta) return json(res, 404, { error: 'This link no longer exists.' });
  if (dead(meta)) return json(res, 410, { error: 'This link has expired.' });

  const ip = clientIp(req);
  if (meta.lockUntil > now()) {
    res.setHeader('Retry-After', Math.ceil((meta.lockUntil - now()) / 1000));
    return json(res, 429, { error: 'Too many wrong passwords. Try again in a few minutes.' });
  }
  if (!rateLimit('unlock:' + ip, 120)) return json(res, 429, { error: 'Too many attempts, slow down.' });

  const body = await readJson(req).catch(() => ({}));
  const password = typeof body.password === 'string' ? body.password : '';
  const key = await derive(password, Buffer.from(meta.salt, 'base64'));
  const ok = password.length > 0 && timingSafeEqual(Buffer.from(verifier(key)), Buffer.from(meta.verifier));

  if (!ok) {
    meta.fails += 1;
    if (meta.fails >= 5) meta.lockUntil = now() + Math.min(900, 30 * 2 ** (meta.fails - 5)) * 1000;
    await saveMeta(meta);
    return json(res, 401, { error: 'Wrong password.', attemptsLeft: meta.fails >= 5 ? 0 : 5 - meta.fails });
  }

  if (meta.fails) { meta.fails = 0; meta.lockUntil = 0; await saveMeta(meta); }
  const token = randomBytes(18).toString('base64url');
  grants.set(token, { id: fid, key, name: meta.name, size: meta.size, exp: now() + GRANT_MS });
  json(res, 200, { url: `/api/files/${fid}/grab?t=${token}`, name: meta.name, size: meta.size });
}

async function grab(res, fid, token) {
  const grant = grants.get(token);
  if (!grant || grant.id !== fid || grant.exp <= now()) return text(res, 403, 'Link expired — enter the password again.');
  const meta = id2meta.get(fid);
  if (!meta) return text(res, 404, 'Not found.');
  if (dead(meta)) { await destroy(fid); return text(res, 410, 'This link has expired.'); }

  meta.downloads += 1;
  await saveMeta(meta);

  const decipher = createDecipheriv('aes-256-gcm', grant.key, Buffer.from(meta.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(meta.tag, 'base64'));
  res.writeHead(200, {
    ...SEC_HEADERS,
    'Content-Type': 'application/octet-stream',
    'Content-Length': meta.size,
    'Content-Disposition': `attachment; filename*=UTF-8''${encodeURIComponent(meta.name)}`,
    'Cache-Control': 'no-store',
  });
  try {
    await pipeline(createReadStream(path.join(dirOf(fid), 'blob')), decipher, res);
  } catch (err) {
    console.error('grab', fid, err.message);
    res.destroy(); // header already sent; truncated body + bad GCM tag is the signal
  }
}

async function route(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  const m = req.method;

  if (p === '/healthz')
    return json(res, 200, { ok: true, shares: id2meta.size, maxBytes: MAX_BYTES, directMax: DIRECT_MAX, chunkMax: CHUNK_MAX });

  if (m === 'GET' && p === '/') return page(res, 'index.html');
  if (m === 'GET' && ASSETS[p])
    return send(res, 200, await fs.readFile(path.join(PUBLIC_DIR, p.slice(1))),
      { 'Content-Type': ASSETS[p] });

  let mm;
  if (m === 'GET' && (mm = p.match(/^\/f\/([A-Za-z0-9_-]{16,64})$/))) return page(res, 'download.html');

  if (m === 'PUT' && p === '/api/files') return upload(req, res);
  if (m === 'POST' && p === '/api/files') return initUpload(req, res);

  if ((mm = p.match(/^\/api\/files\/([A-Za-z0-9_-]{16,64})(\/[a-z]+)?$/))) {
    const fid = mm[1];
    const action = mm[2] || '';
    if (m === 'GET' && action === '/info') {
      const meta = id2meta.get(fid);
      if (!meta) return json(res, 404, { error: 'This link no longer exists.' });
      if (dead(meta)) return json(res, 410, { error: 'This link has expired.' });
      // name/size are visible to anyone holding the link — same trade-off as any share link.
      return json(res, 200, { name: meta.name, size: meta.size, expiresAt: meta.expiresAt });
    }
    if (m === 'PUT' && action === '/chunk') return chunk(req, res, fid);
    if (m === 'POST' && action === '/unlock') return unlock(req, res, fid);
    if (m === 'GET' && action === '/grab') return grab(res, fid, url.searchParams.get('t') || '');
    if (m === 'DELETE' && action === '') {
      if (!admin(req)) return json(res, 401, { error: 'Unauthorized.' });
      if (!id2meta.has(fid)) return json(res, 404, { error: 'Not found.' });
      await destroy(fid);
      return json(res, 200, { ok: true });
    }
  }

  if (m === 'GET' && p === '/api/files') {
    if (!admin(req)) return json(res, 401, { error: 'Unauthorized.' });
    return json(res, 200, [...id2meta.values()]
      .sort((a, b) => b.createdAt - a.createdAt)
      .map(({ id, name, size, createdAt, expiresAt, downloads, maxDownloads }) =>
        ({ id, name, size, createdAt, expiresAt, downloads, maxDownloads })));
  }

  text(res, 404, 'Not found');
}

/* ---------- boot ---------- */

async function loadIndex() {
  await fs.mkdir(DATA_DIR, { recursive: true, mode: 0o700 });
  for (const entry of await fs.readdir(DATA_DIR, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    try {
      const meta = JSON.parse(await fs.readFile(path.join(DATA_DIR, entry.name, 'meta.json'), 'utf8'));
      if (meta.id === entry.name) id2meta.set(meta.id, meta);
    } catch {
      // no readable meta.json: an abandoned chunked upload or a half-written share from a crash
      await fs.rm(path.join(DATA_DIR, entry.name), { recursive: true, force: true });
    }
  }
  await sweep();
}

await loadIndex();
setInterval(() => sweep().catch((e) => console.error('sweep', e.message)), 3600_000).unref();

http.createServer((req, res) => {
  route(req, res).catch((err) => {
    if (!err.status || err.status >= 500) console.error(req.method, req.url, err.message); // 4xx is a customer, not a bug
    if (!res.headersSent) json(res, err.status || 500, { error: err.status ? err.message : 'Server error.' });
    else res.destroy();
  });
}).listen(PORT, '127.0.0.1', () => console.log(`secure-sharing on http://127.0.0.1:${PORT} (data: ${DATA_DIR})`));

export { loadIndex, id2meta, grants, DATA_DIR, PORT };
