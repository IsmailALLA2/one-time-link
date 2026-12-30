import { test } from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { request } from 'node:http';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createApp } from './server.js';
import { proofOf, seal, unseal } from './public/seal.js';

const MB = 1024 * 1024;
const ANY_PROOF = 'a'.repeat(64);

async function start(t, dbPath = ':memory:') {
  const server = createApp(dbPath).listen(0, '127.0.0.1');
  await once(server, 'listening');
  const stop = async () => { server.closeAllConnections(); server.close(); await once(server, 'close'); };
  t.after(() => server.listening && stop());
  const base = `http://127.0.0.1:${server.address().port}`;
  const post = (path, proof, body) => fetch(base + path, { method: 'POST', body, headers: proof ? { 'X-Proof': proof } : {} });
  return {
    base, stop, post,
    create: ({ data, proof }, ttl = 3600) => post(`/api/secrets?ttl=${ttl}`, proof, data),
    open: (id, proof) => post(`/api/secrets/${id}/open`, proof),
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
  // What someone who only read the Slack message could try.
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
  const stalled = Array.from({ length: 7 }, () => {
    const req = request(`${app.base}/api/secrets?ttl=3600`,
      { method: 'POST', headers: { 'Content-Length': 26 * MB, 'X-Proof': ANY_PROOF } });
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
  const stalled = Array.from({ length: 7 }, () => {
    const req = request(`${app.base}/api/secrets?ttl=3600`,
      { method: 'POST', headers: { 'Content-Length': 26 * MB, 'X-Proof': ANY_PROOF } });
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
  assert.equal(page.headers.get('cache-control'), 'no-store');
  assert.equal(page.headers.get('referrer-policy'), 'no-referrer');
});
