import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { request } from 'node:http';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomInt } from 'node:crypto';
import { createApp } from './server.js';
import { proofOf, seal, unseal } from './public/seal.js';

const MB = 1024 * 1024;
const ANY_PROOF = 'a'.repeat(64);

// Runs as if behind a proxy. Unless a test names a visitor, every request comes from a new one, so limits stay out of the way.
async function start(t, dbPath = ':memory:') {
  const server = createApp(dbPath, 'secrets.test').listen(0, '127.0.0.1');
  await once(server, 'listening');
  const stop = async () => { server.closeAllConnections(); server.close(); await once(server, 'close'); };
  t.after(() => server.listening && stop());
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (path, { body, headers, from = `10.0.0.1, 10.${randomInt(256)}.${randomInt(256)}.${randomInt(256)}` } = {}) =>
    fetch(base + path, { method: 'POST', body, headers: { 'X-Forwarded-For': from, ...headers } });
  const withProof = (proof) => (proof ? { 'X-Proof': proof } : {});
  return {
    base, stop, post,
    create: ({ data, proof }, ttl = 3600, from) =>
      post(`/api/secrets?ttl=${ttl}`, { body: data, from, headers: withProof(proof) }),
    open: (id, proof, from) => post(`/api/secrets/${id}/open`, { from, headers: withProof(proof) }),
  };
}

test('opens once with the right text, then never again', async (t) => {
  const app = await start(t);
  const text = '\uFEFFuser: zoé\npass: p@ss 🔑 <b>';
  const sealed = await seal(text);
  const id = await (await app.create(sealed)).text();
  const first = await app.open(id, sealed.proof);
  assert.equal((await unseal(await first.bytes(), sealed.key)).text, text);
  assert.equal((await app.open(id, sealed.proof)).status, 404);
});

test('without the full key nothing is handed out and nothing is deleted', async (t) => {
  const app = await start(t);
  const sealed = await seal('x');
  const id = await (await app.create(sealed)).text();
  const guess = (await seal('y')).key.slice(0, 16) + sealed.key.slice(16);
  const wrong = await app.open(id, await proofOf(guess));
  assert.equal(wrong.status, 403);
  assert.equal(await wrong.text(), '');
  assert.equal((await app.open(id)).status, 400);
  assert.equal((await app.open(id, sealed.proof)).status, 200);
});

test('every text looks the same size to the server', async () => {
  const sizes = await Promise.all(['', '1234', 'x'.repeat(10_000), '\u0001'.repeat(10_000), '漢'.repeat(10_000)]
    .map(async (text) => (await seal(text)).data.length));
  assert.equal(new Set(sizes).size, 1);
});

test('text and files come back exactly, and the server never sees file names', async (t) => {
  const app = await start(t);
  const photo = crypto.getRandomValues(new Uint8Array(60_000));
  const sealed = await seal('note', [new File([photo], 'résumé "1".png'), new File([], 'empty.txt'), new File(['abc'], 'c')]);
  assert.ok(!Buffer.from(sealed.data).includes('empty.txt'));
  const id = await (await app.create(sealed)).text();
  const { text, files } = await unseal(await (await app.open(id, sealed.proof)).bytes(), sealed.key);
  assert.equal(text, 'note');
  assert.deepEqual(files.map((f) => f.name), ['résumé "1".png', 'empty.txt', 'c']);
  assert.deepEqual(await files[0].bytes(), photo);
  assert.equal(files[1].size, 0);
  assert.equal(await files[2].text(), 'abc');
  assert.ok(files.every((f) => f.type === 'application/octet-stream'));
});

test('unfinished uploads cannot exhaust memory, and dropping them frees the space', async (t) => {
  const app = await start(t);
  const stalled = Array.from({ length: 7 }, (_, i) => {
    const req = request(`${app.base}/api/secrets?ttl=3600`,
      { method: 'POST', headers: { 'Content-Length': 26 * MB, 'X-Proof': ANY_PROOF, 'X-Forwarded-For': `10.9.9.${i}` } });
    req.on('error', () => {});
    req.write('x');
    return req;
  });
  const big = { data: new Uint8Array(20 * MB), proof: ANY_PROOF };
  const until = async (status) => {
    for (let i = 0; i < 50; i++) if ((await app.create(big)).status === status) return true;
  };
  assert.ok(await until(503));
  assert.equal((await app.create(await seal('x'))).status, 201);
  for (const req of stalled) req.destroy();
  assert.ok(await until(201));
});

test('a full server refuses to open a secret without deleting it', async (t) => {
  const app = await start(t);
  const sealed = await seal('', [new File([new Uint8Array(25 * MB)], 'big')]);
  const id = await (await app.create(sealed)).text();
  const stalled = Array.from({ length: 7 }, (_, i) => {
    const req = request(`${app.base}/api/secrets?ttl=3600`,
      { method: 'POST', headers: { 'Content-Length': 26 * MB, 'X-Proof': ANY_PROOF, 'X-Forwarded-For': `10.9.9.${i}` } });
    req.on('error', () => {});
    req.write('x');
    return req;
  });
  let full = 0;
  while ((await app.create({ data: new Uint8Array(20 * MB), proof: ANY_PROOF })).status !== 503) assert.ok(++full < 50);
  assert.equal((await app.open(id, sealed.proof)).status, 503);
  for (const req of stalled) req.destroy();
  let res;
  for (let i = 0; i < 50 && res?.status !== 200; i++) res = await app.open(id, sealed.proof);
  assert.deepEqual(Buffer.compare(await res.bytes(), sealed.data), 0);
});

test('expired secrets are wiped from disk', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'otl-'));
  t.after(() => rmSync(dir, { recursive: true }));
  const path = join(dir, 'test.db');
  t.mock.timers.enable({ apis: ['Date', 'setInterval'], now: Date.now() });
  const app = await start(t, path);
  const ids = [];
  for (const ttl of [3600, 3600, 3600, 604800]) ids.push(await (await app.create(await seal('x'), ttl)).text());
  t.mock.timers.tick(3600_000 + 60_000);
  for (let i = 0; i < 20; i++) await new Promise(setImmediate);
  await app.stop();
  const disk = readFileSync(path);
  assert.deepEqual(ids.map((id) => disk.includes(id)), [false, false, false, true]);
});

test('creating and opening are limited per visitor, and a refused open deletes nothing', async (t) => {
  const app = await start(t);
  const sealed = await seal('x');
  const id = await (await app.create(sealed)).text();
  const count = async (send, status) => {
    let n = 0;
    for (let i = 0; i < 65; i++) n += (await send()).status === status;
    return n;
  };
  assert.equal(await count(() => app.create(sealed, 3600, '10.4.4.4'), 201), 60);
  assert.equal(await count(() => app.open(id, ANY_PROOF, '10.4.4.4'), 403), 60);
  assert.equal((await app.open(id, sealed.proof, '10.4.4.4')).status, 429);
  assert.equal((await app.open(id, sealed.proof, '10.5.5.5')).status, 200);
});

test('one visitor cannot use up all the space for uploads and downloads', async (t) => {
  const app = await start(t);
  const sealed = await seal('x');
  const id = await (await app.create(sealed)).text();
  const stalled = Array.from({ length: 8 }, () => {
    const req = request(`${app.base}/api/secrets?ttl=3600`, { method: 'POST',
      headers: { 'Content-Length': 26 * MB, 'X-Proof': ANY_PROOF, 'X-Forwarded-For': '10.6.6.6' } });
    req.on('error', () => {});
    req.write('x');
    return req;
  });
  const refused = await Promise.race(stalled.map((req) => once(req, 'response')));
  assert.equal(refused[0].statusCode, 429);
  assert.equal((await app.open(id, sealed.proof, '10.6.6.6')).status, 429);
  assert.equal((await app.create({ data: new Uint8Array(20 * MB), proof: ANY_PROOF })).status, 201);
  assert.equal((await app.open(id, sealed.proof)).status, 200);
  for (const req of stalled) req.destroy();
});

test('limits hold when tries come all at once, cannot be dodged by faking an address, and end on time', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  const app = await start(t);
  const open = (from) => app.open('a'.repeat(32), ANY_PROOF, from);
  // The visitor changes the part they can fake; only the last address counts.
  const tries = await Promise.all(Array.from({ length: 90 }, (_, i) => open(`10.1.1.${i}, 10.2.2.2`)));
  assert.equal(tries.filter((res) => res.status === 404).length, 60);
  assert.equal((await open('10.2.2.2')).headers.get('retry-after'), '600');
  assert.equal((await open('10.3.3.3')).status, 404);
  t.mock.timers.tick(10 * 60_000);
  assert.equal((await open('10.2.2.2')).status, 404);
});

test('each visitor can store 100 MB a day; refused and failed uploads do not count', async (t) => {
  const app = await start(t);
  const from = '10.8.8.8';
  const big = { data: new Uint8Array(24 * MB), proof: ANY_PROOF };
  for (let i = 0; i < 6; i++) {
    const dropped = request(`${app.base}/api/secrets?ttl=3600`, { method: 'POST',
      headers: { 'Content-Length': 24 * MB, 'X-Proof': ANY_PROOF, 'X-Forwarded-For': from } });
    dropped.on('error', () => {});
    dropped.write('x');
    await new Promise((r) => setTimeout(r, 30));
    dropped.destroy();
    await new Promise((r) => setTimeout(r, 30));
  }
  for (let i = 0; i < 4; i++) assert.equal((await app.create(big, 3600, from)).status, 201);
  assert.equal((await app.create(big, 3600, from)).status, 429);
  assert.equal((await app.create(await seal('x'), 3600, from)).status, 201);
  assert.equal((await app.create(big)).status, 201);
});

test('one IPv6 home counts as one visitor', async (t) => {
  const app = await start(t);
  const open = async (from) => (await app.open('a'.repeat(32), ANY_PROOF, from)).status;
  for (let i = 0; i < 60; i++) assert.equal(await open(`2001:db8:0:7::${i}`), 404);
  assert.equal(await open('2001:0db8::7:a:b:c:d'), 429);
  assert.equal(await open('2001:db8:0:8::1'), 404);
  assert.equal(await open('::1'), 404);
});

test('another website cannot act through a visitor', async (t) => {
  const app = await start(t);
  const { data, proof } = await seal('x');
  const create = (site) => app.post('/api/secrets?ttl=3600', { body: data, headers: { 'X-Proof': proof, 'Sec-Fetch-Site': site } });
  assert.equal((await create('cross-site')).status, 403);
  assert.equal((await create('same-origin')).status, 201);
});

test('refuses requests addressed to another site name', async (t) => {
  const app = await start(t);
  const statusFor = async (host) => {
    const req = request(app.base, { headers: { Host: host } }).end();
    const [res] = await once(req, 'response');
    res.resume();
    return res.statusCode;
  };
  assert.equal(await statusFor('evil.example:3000'), 421);
  assert.equal(await statusFor('localhost:3000'), 200);
});

test('a hostile sender cannot disguise a file type or send a broken message', async () => {
  const { data, key } = await seal('', [new File(['x'], '\u061Cpdf.\u202Einvoice\u061C.exe')]);
  assert.equal((await unseal(data, key)).files[0].name, 'pdf.invoice.exe');
  const broken = await seal({ toString: null });
  await assert.rejects(unseal(broken.data, broken.key));
});

test('50 people opening at once: exactly one gets it', async (t) => {
  const app = await start(t);
  const sealed = await seal('x');
  const id = await (await app.create(sealed)).text();
  const statuses = await Promise.all(Array.from({ length: 50 }, async () => (await app.open(id, sealed.proof)).status));
  assert.equal(statuses.filter((s) => s === 200).length, 1);
});

test('wrong key or altered data does not decrypt', async () => {
  const { data, key } = await seal('x');
  await assert.rejects(unseal(data, (await seal('y')).key));
  data[data.length - 1] ^= 1;
  await assert.rejects(unseal(data, key));
});

test('expired secret cannot be opened', async (t) => {
  const app = await start(t);
  const sealed = await seal('x');
  const id = await (await app.create(sealed)).text();
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() + 3600_000 });
  assert.equal((await app.open(id, sealed.proof)).status, 404);
});

test('disk never holds the text, key or proof, survives restart, and is wiped after opening', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'otl-'));
  t.after(() => rmSync(dir, { recursive: true }));
  const path = join(dir, 'test.db');
  const sealed = await seal('hunter2-hunter2', [new File(['hunter2'.repeat(20_000)], 'hunter2.txt')]);
  const { data, key, proof } = sealed;
  const first = await start(t, path);
  const id = await (await first.create(sealed)).text();
  await first.stop();
  let disk = readFileSync(path);
  assert.ok(disk.includes(id));
  assert.ok(!disk.includes('hunter2') && !disk.includes(key) && !disk.includes(Buffer.from(key, 'base64url')));
  assert.ok(!disk.includes(proof) && !disk.includes(Buffer.from(proof, 'hex')));

  const second = await start(t, path);
  assert.equal((await second.open(id, proof)).status, 200);
  await second.stop();
  disk = readFileSync(path);
  assert.ok(!disk.includes(id));
  // A large secret is spread over many disk pages, so look for a piece of it from every 1 KB.
  for (let i = 0; i < data.length; i += 1024) assert.ok(!disk.includes(Buffer.from(data.slice(i, i + 16))));
});

test('rejects bad input and unknown paths', async (t) => {
  const app = await start(t);
  const { data, proof } = await seal('x');
  assert.equal((await app.create({ data, proof }, 999999999)).status, 400);
  assert.equal((await app.create({ data })).status, 400);
  assert.equal((await app.create({ data, proof: 'short' })).status, 400);
  assert.equal((await app.create({ data: new Uint8Array(5), proof })).status, 413);
  assert.equal((await app.create({ data: new Uint8Array(26 * MB + 1), proof })).status, 413);
  assert.equal((await app.open('nope', proof)).status, 404);
  for (const path of ['/secrets.db', '/server.js', '/%2e%2e/server.js', '/constructor']) {
    assert.equal((await fetch(app.base + path)).status, 404);
  }
});

test('reading a link with GET never opens it, and pages carry the security headers', async (t) => {
  const app = await start(t);
  const sealed = await seal('x');
  const id = await (await app.create(sealed)).text();
  assert.equal((await fetch(`${app.base}/api/secrets/${id}/open`)).status, 404);
  assert.equal((await app.open(id, sealed.proof)).status, 200);
  const page = await fetch(app.base);
  assert.match(page.headers.get('content-security-policy'), /default-src 'none'; script-src 'self'/);
  const icon = await fetch(app.base + (await page.text()).match(/rel="icon" href="([^"]+)"/)[1]);
  assert.equal(icon.status, 200);
  assert.equal(icon.headers.get('content-type'), 'image/svg+xml');
  assert.equal(page.headers.get('cache-control'), 'no-store');
  assert.equal(page.headers.get('referrer-policy'), 'no-referrer');
});
