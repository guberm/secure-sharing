// Self-check: drives the real server over HTTP on a throwaway data dir.
// Run: node test/check.mjs
import { spawn } from 'node:child_process';
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import { createHash } from 'node:crypto';
import path from 'node:path';

const PORT = 8899;
const BASE = `http://127.0.0.1:${PORT}`;
const DATA = await fs.mkdtemp(path.join(os.tmpdir(), 'ss-check-'));
const ADMIN = 'test-admin-token';
const BIG = Buffer.alloc(3 * 1024 ** 2 + 12345);
for (let i = 0; i < BIG.length; i++) BIG[i] = (i * 31 + 7) & 0xff;
const PLAINTEXT = Buffer.from('the quick brown fox jumps over the lazy dog\n'.repeat(500));

const srv = spawn(process.execPath, [path.join(import.meta.dirname, '..', 'server.mjs')], {
  env: { ...process.env, PORT: String(PORT), DATA_DIR: DATA, ADMIN_TOKEN: ADMIN },
  stdio: ['ignore', 'pipe', 'inherit'],
});
await new Promise((resolve, reject) => {
  srv.stdout.on('data', (d) => String(d).includes('listening') || String(d).includes('secure-sharing on') ? resolve() : null);
  srv.on('exit', (c) => reject(new Error(`server exited early (${c})`)));
  setTimeout(() => reject(new Error('server did not start')), 5000);
});

const b64 = (s) => Buffer.from(s, 'utf8').toString('base64url');
const upload = (body, { name = 'report.txt', pw = 'correct horse', ttl = 3600, max = 0 } = {}) =>
  fetch(`${BASE}/api/files`, {
    method: 'PUT',
    headers: {
      'Content-Type': 'application/octet-stream',
      'x-name': b64(name),
      'x-password': b64(pw),
      'x-expires-in': String(ttl),
      'x-max-downloads': String(max),
    },
    body,
  });
const unlock = (id, password) =>
  fetch(`${BASE}/api/files/${id}/unlock`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password }),
  });

let passed = 0;
const ok = (name) => { passed++; console.log(`  ok  ${name}`); };

try {
  assert.equal((await fetch(`${BASE}/healthz`)).status, 200); ok('healthz');

  // password policy is enforced before anything is written
  const short = await upload(PLAINTEXT, { pw: 'short' });
  assert.equal(short.status, 400); ok('rejects a short password');

  const noLen = await fetch(`${BASE}/api/files`, { method: 'PUT', headers: { 'x-name': b64('a.txt'), 'x-password': b64('whatever1') } });
  assert.equal(noLen.status, 411); ok('requires Content-Length');

  // happy path
  const created = await upload(PLAINTEXT, { max: 0 });
  assert.equal(created.status, 201);
  const { id, url, expiresAt } = await created.json();
  assert.match(url, /^\/f\/[A-Za-z0-9_-]{16,}$/);
  assert.ok(expiresAt > Date.now());
  ok('creates a share and returns a unique URL');

  // encrypted at rest: ciphertext must not contain the plaintext
  const blob = await fs.readFile(path.join(DATA, id, 'blob'));
  assert.equal(blob.length, PLAINTEXT.length);
  assert.equal(blob.includes(Buffer.from('quick brown fox')), false);
  ok('store holds ciphertext only');

  const info = await (await fetch(`${BASE}/api/files/${id}/info`)).json();
  assert.deepEqual({ name: info.name, size: info.size }, { name: 'report.txt', size: PLAINTEXT.length });
  ok('info exposes name and size');

  const wrong = await unlock(id, 'definitely wrong');
  assert.equal(wrong.status, 401);
  assert.equal((await wrong.json()).attemptsLeft, 4);
  ok('wrong password is rejected');

  const right = await unlock(id, 'correct horse');
  assert.equal(right.status, 200);
  const grant = await right.json();
  assert.match(grant.url, new RegExp(`^/api/files/${id}/grab\\?t=[A-Za-z0-9_-]{20,}$`));
  ok('correct password returns a download URL');

  const grabbed = await fetch(`${BASE}${grant.url}`);
  assert.equal(grabbed.status, 200);
  assert.equal(grabbed.headers.get('content-type'), 'application/octet-stream');
  assert.match(grabbed.headers.get('content-disposition'), /attachment; filename\*=UTF-8''report\.txt/);
  assert.equal(grabbed.headers.get('cache-control'), 'no-store');
  assert.equal(Buffer.from(await grabbed.arrayBuffer()).equals(PLAINTEXT), true);
  ok('download streams back the exact bytes');

  // a grant is not a password bypass for another share
  const other = await (await upload(Buffer.from('other'), { name: 'b.txt', pw: 'another pass' })).json();
  const crossover = await fetch(`${BASE}/api/files/${other.id}/grab?t=${new URL(BASE + grant.url).searchParams.get('t')}`);
  assert.equal(crossover.status, 403);
  ok('grant is bound to its own share');

  // burn after read
  const once = await (await upload(Buffer.from('one shot'), { name: 'c.txt', pw: 'one shot pw', max: 1 })).json();
  const g1 = await (await unlock(once.id, 'one shot pw')).json();
  assert.equal((await fetch(`${BASE}${g1.url}`)).status, 200);
  assert.equal((await unlock(once.id, 'one shot pw')).status, 410);
  ok('max-downloads limit is enforced');

  // lockout after repeated wrong passwords
  const target = await (await upload(Buffer.from('x'), { name: 'd.txt', pw: 'right password' })).json();
  for (let i = 0; i < 5; i++) await unlock(target.id, `wrong-${i}`);
  const locked = await unlock(target.id, 'right password');
  assert.equal(locked.status, 429);
  assert.ok(Number(locked.headers.get('retry-after')) > 0);
  ok('brute force hits a lockout even with the right password');

  // the delete-after value is capped at a year
  const year = await (await upload(Buffer.from('y'), { name: 'f.txt', pw: 'year password', ttl: 9e9 })).json();
  assert.ok(year.expiresAt - Date.now() <= 366 * 86400 * 1000);
  ok('ttl is capped at one year');

  // the size limit is published for the UI, and oversize is refused before the body is read
  assert.equal(typeof (await (await fetch(`${BASE}/healthz`)).json()).maxBytes, 'number');
  ok('healthz publishes the size limit');
  const net = await import('node:net');
  const head = await new Promise((resolve) => {
    const s = net.connect(PORT, '127.0.0.1', () => s.write(
      'PUT /api/files HTTP/1.1\r\nhost: x\r\nx-name: YQ\r\nx-password: YWJjZGVmZ2g\r\ncontent-length: 999999999\r\n\r\n'));
    let buf = '';
    s.on('data', (d) => { buf += d; if (buf.includes('\r\n\r\n')) { s.destroy(); resolve(buf); } });
  });
  assert.match(head, /^HTTP\/1\.1 413/);
  ok('oversize upload is refused from the headers');

  // chunked upload: open a session, append slices in order, the last slice finalizes
  const initHdrs = { 'x-name': b64('chunked.bin'), 'x-password': b64('chunked password'), 'x-expires-in': '3600' };
  const startSession = (size = BIG.length, hdrs = initHdrs) =>
    fetch(`${BASE}/api/files`, { method: 'POST', headers: { ...hdrs, 'x-size': String(size) } });
  assert.equal((await startSession(201 * 1024 ** 2)).status, 413);
  assert.equal((await startSession(BIG.length, { ...initHdrs, 'x-password': b64('short') })).status, 400);
  ok('chunked init validates size and password');

  const sess = await (await startSession()).json();
  assert.ok(sess.id && sess.chunk > 0);
  assert.equal((await fetch(`${BASE}/api/files/${sess.id}/info`)).status, 404);
  ok('an open session is not a share yet');

  const cut = Math.floor(BIG.length / 3);
  const put = (off, buf, sid = sess.id) =>
    fetch(`${BASE}/api/files/${sid}/chunk`, { method: 'PUT', headers: { 'x-offset': String(off) }, body: buf });
  assert.equal((await put(0, BIG.subarray(0, cut))).status, 200);
  const replay = await put(0, BIG.subarray(cut, cut * 2));
  assert.equal(replay.status, 409);
  assert.equal((await replay.json()).offset, cut);
  ok('a replayed slice is refused with the right offset');
  assert.equal((await (await put(cut, BIG.subarray(cut, cut * 2))).json()).offset, cut * 2);
  const last = await put(cut * 2, BIG.subarray(cut * 2));
  assert.equal(last.status, 201);
  const fin = await last.json();
  ok('chunked upload finalizes into a share');

  assert.equal((await (await fetch(`${BASE}/api/files/${fin.id}/info`)).json()).size, BIG.length);
  const grantUrl = (await (await unlock(fin.id, 'chunked password')).json()).url;
  const gotChunked = Buffer.from(await (await fetch(`${BASE}${grantUrl}`)).arrayBuffer());
  assert.equal(createHash('sha256').update(gotChunked).digest('hex'), createHash('sha256').update(BIG).digest('hex'));
  ok('chunked file downloads byte-identical');
  assert.equal((await fs.readFile(path.join(DATA, fin.id, 'blob'))).includes(BIG.subarray(1000, 1040)), false);
  ok('chunked file is ciphertext at rest');

  // a slice with no session behind it is dead
  assert.equal((await put(0, Buffer.from('x'), 'A'.repeat(22))).status, 404);
  ok('chunk for an unknown session is 404');

  // admin surface
  assert.equal((await fetch(`${BASE}/api/files`)).status, 401);
  const list = await (await fetch(`${BASE}/api/files`, { headers: { authorization: `Bearer ${ADMIN}` } })).json();
  assert.ok(list.some((m) => m.id === id));
  assert.equal(list[0].verifier, undefined);
  ok('admin list is token-gated and leaks no key material');
  assert.equal((await fetch(`${BASE}/api/files/${id}`, { method: 'DELETE' })).status, 401);
  assert.equal((await fetch(`${BASE}/api/files/${id}`, { method: 'DELETE', headers: { authorization: `Bearer ${ADMIN}` } })).status, 200);
  assert.equal((await fetch(`${BASE}/api/files/${id}/info`)).status, 404);
  ok('admin delete removes the share');

  // unknown / traversal routes
  assert.equal((await fetch(`${BASE}/f/does-not-exist-000000`)).status, 200); // page renders, info says 404
  assert.equal((await fetch(`${BASE}/../server.mjs`)).status, 404);
  assert.equal((await fetch(`${BASE}/api/files/zzzzzzzzzzzzzzzzzzzzzzzz/info`)).status, 404);
  ok('no route traversal, unknown ids 404');

  console.log(`\n${passed} checks passed`);
} finally {
  srv.kill();
  await fs.rm(DATA, { recursive: true, force: true });
}
