import { createServer } from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isIPv6 } from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';

const MIN_BYTES = 12 + 64 * 1024 + 16; // IV + smallest padded content + GCM tag
const MAX_BYTES = 26 * 1024 * 1024; // 25 MB of files, plus the text and file names
const MAX_IN_MEMORY = 200 * 1024 * 1024; // all uploads and downloads in progress together
const CHUNK = 64 * 1024;
const IDLE_MS = 30_000;
const MAX_STORED = 1024 ** 3;
const TTLS = new Set(['300', '1800', '3600', '14400', '43200', '86400', '259200', '604800']);

const MAX_TRANSFERS = 2; // per visitor at the same time, so nobody can use up MAX_IN_MEMORY alone

// Per visitor: how much, in how many milliseconds.
// shortcut: fixed periods, so up to twice as many fit around the moment one ends; use a sliding window if that matters
const LIMITS = {
  create: [60, 60 * 60_000],
  open: [60, 10 * 60_000],
  bytes: [100 * 1024 * 1024, 24 * 60 * 60_000], // 7 days of this stays under MAX_STORED, so nobody fills it alone
};

const HEADERS = {
  'Content-Security-Policy':
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; " +
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'",
  'Strict-Transport-Security': 'max-age=31536000',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'X-Robots-Tag': 'noindex',
  'Cache-Control': 'no-store',
};

// Fixed list of files, so no request path ever reaches the disk.
const file = (name, type) => ({ type, body: readFileSync(new URL(`public/${name}`, import.meta.url)) });
const FILES = {
  '/': file('index.html', 'text/html; charset=utf-8'),
  '/icon.svg': file('icon.svg', 'image/svg+xml'),
  '/style.css': file('style.css', 'text/css; charset=utf-8'),
  '/app.js': file('app.js', 'text/javascript; charset=utf-8'),
  '/field.js': file('field.js', 'text/javascript; charset=utf-8'),
  '/seal.js': file('seal.js', 'text/javascript; charset=utf-8'),
};

const hash = (text) => createHash('sha256').update(text).digest();

// One visitor is one IPv4 address, or one IPv6 /64, because a single home or server gets a whole /64.
function visitorFrom(address) {
  if (!isIPv6(address) || address.startsWith('::ffff:')) return address.replace('::ffff:', '');
  const [head, tail] = address.split('::').map((part) => part.split(':').filter(Boolean));
  const groups = tail ? [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail] : head;
  return groups.slice(0, 4).map((group) => parseInt(group, 16).toString(16)).join(':');
}

async function readBody(req, size) {
  // One buffer, not a list of pieces: thousands of 1-byte pieces would use far more memory than their size.
  const body = Buffer.allocUnsafe(size);
  let filled = 0;
  for await (const piece of req) filled += piece.copy(body, filled);
  if (filled !== size) throw new Error('incomplete body');
  return body;
}

// publicHost: the site's name behind an HTTPS proxy, such as secrets.example.com. The proxy must add the visitor's
// address to X-Forwarded-For, which Caddy does by itself; without it all visitors share one limit.
export function createApp(dbPath, publicHost) {
  // Refusing other names stops a hostile site from pointing its own domain at this server (DNS rebinding).
  const hosts = new Set(['localhost', '127.0.0.1', publicHost ?? 'localhost']);
  const counters = new Map();

  // Counts this if it still fits. Returns 0 if so, or how many seconds to wait.
  function secondsToWait(kind, visitor, amount = 1) {
    const [max, period] = LIMITS[kind];
    const key = `${kind} ${visitor}`;
    const now = Date.now();
    let counter = counters.get(key);
    if (!counter || counter.ends <= now) counters.set(key, counter = { used: 0, ends: now + period });
    if (counter.used + amount > max) return Math.ceil((counter.ends - now) / 1000);
    counter.used += amount;
    return 0;
  }

  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA secure_delete = ON;
    PRAGMA synchronous = EXTRA; -- a power cut must not bring an opened secret back
    CREATE TABLE IF NOT EXISTS secrets (
      id TEXT PRIMARY KEY, proof BLOB NOT NULL, expires INTEGER NOT NULL,
      data BLOB NOT NULL -- last, so checking the other columns never reads through it
    ) STRICT;
  `);
  const insert = db.prepare('INSERT INTO secrets (id, proof, data, expires) VALUES (?, ?, ?, ?)');
  const usage = db.prepare('SELECT total(length(data)) AS bytes FROM secrets');
  const purgeOne = db.prepare('DELETE FROM secrets WHERE id = (SELECT id FROM secrets WHERE expires <= ? LIMIT 1)');
  const matching = db.prepare('SELECT length(data) AS size FROM secrets WHERE id = ? AND proof = ? AND expires > ?');
  // Read and delete in one statement: two people opening at once can never both get it.
  const take = db.prepare('DELETE FROM secrets WHERE id = ? AND proof = ? AND expires > ? RETURNING data');
  const exists = db.prepare('SELECT 1 FROM secrets WHERE id = ? AND expires > ?');

  let inMemory = 0;
  const transfers = new Map(); // visitor -> uploads and downloads in progress

  async function transfer(visitor, size, work) {
    inMemory += size;
    transfers.set(visitor, (transfers.get(visitor) ?? 0) + 1);
    try {
      return await work();
    } finally {
      inMemory -= size;
      const left = transfers.get(visitor) - 1;
      if (left) transfers.set(visitor, left);
      else transfers.delete(visitor);
    }
  }

  async function handle(req, res) {
    const send = (status, body = '', type = 'text/plain', extra = {}) =>
      res.writeHead(status, { ...HEADERS, 'Content-Type': type, ...extra }).end(body);
    const tooMany = (seconds) => send(429, '', 'text/plain', { 'Retry-After': seconds });
    const [path, query] = req.url.split('?');

    if (!hosts.has(req.headers.host?.replace(/:\d+$/, ''))) return send(421);

    if (req.method === 'GET') {
      const found = Object.hasOwn(FILES, path) && FILES[path];
      return found ? send(200, found.body, found.type) : send(404);
    }
    if (req.method !== 'POST') return send(405);
    // Browsers always add this header, so another website cannot use up a visitor's limits.
    if ((req.headers['sec-fetch-site'] ?? 'same-origin') !== 'same-origin') return send(403);

    // Behind the proxy every connection is local. Only the last address was added by the proxy; visitors can fake the rest.
    const forwarded = publicHost && req.headers['x-forwarded-for']?.split(',').at(-1).trim();
    const visitor = visitorFrom(forwarded || req.socket.remoteAddress || '');

    // Shows the browser holds the key, without revealing it.
    const proof = req.headers['x-proof'];
    if (!/^[0-9a-f]{64}$/.test(proof)) return send(400);

    if (path === '/api/secrets') {
      const wait = secondsToWait('create', visitor);
      if (wait) return tooMany(wait);
      const ttl = new URLSearchParams(query).get('ttl');
      if (!TTLS.has(ttl)) return send(400);
      const size = Number(req.headers['content-length']);
      if (!(size >= MIN_BYTES && size <= MAX_BYTES)) return send(413);
      if (transfers.get(visitor) >= MAX_TRANSFERS) return tooMany(60);
      if (usage.get().bytes + inMemory + size > MAX_STORED || inMemory + size > MAX_IN_MEMORY) return send(503);
      const full = secondsToWait('bytes', visitor, size);
      if (full) return tooMany(full);
      const data = await transfer(visitor, size, () => readBody(req, size)).catch((err) => {
        const counter = counters.get(`bytes ${visitor}`);
        if (counter) counter.used -= size; // a dropped connection stored nothing
        throw err;
      });
      const id = randomBytes(16).toString('hex');
      insert.run(id, hash(proof), data, Date.now() + ttl * 1000);
      return send(201, id);
    }

    const wait = secondsToWait('open', visitor);
    if (wait) return tooMany(wait);
    const id = path.match(/^\/api\/secrets\/([0-9a-f]{32})\/open$/)?.[1];
    const size = id && matching.get(id, hash(proof), Date.now())?.size;
    // A wrong proof deletes nothing. The id is random, so saying it exists helps nobody guess one.
    if (!size) return send(id && exists.get(id, Date.now()) ? 403 : 404);
    // Both checked before deleting, so it can be opened later.
    if (transfers.get(visitor) >= MAX_TRANSFERS) return tooMany(60);
    if (inMemory + size > MAX_IN_MEMORY) return send(503);

    // .all() runs the delete to completion, so a failed delete throws instead of handing out the secret.
    const { data } = take.all(id, hash(proof), Date.now())[0];
    res.writeHead(200, { ...HEADERS, 'Content-Type': 'application/octet-stream', 'Content-Length': size });
    // In pieces, so a visitor who stops reading cannot park the whole secret in the system's network buffers.
    await transfer(visitor, size, () => pipeline(Readable.from((function* () {
      for (let i = 0; i < size; i += CHUNK) yield data.subarray(i, i + CHUNK);
    })()), res));
  }

  // One at a time, letting requests in between: wiping thousands in one go would freeze the server.
  const purge = () => {
    try {
      if (db.isOpen && purgeOne.run(Date.now()).changes) setImmediate(purge);
    } catch (err) {
      console.error('purge failed:', err.message);
    }
  };
  const timer = setInterval(() => {
    const now = Date.now();
    for (const [key, { ends }] of counters) if (ends <= now) counters.delete(key);
    purge();
  }, 60_000).unref();

  return createServer((req, res) => {
    handle(req, res).catch((err) => {
      console.error('request failed:', err.message);
      if (res.headersSent) res.destroy();
      else res.writeHead(500, HEADERS).end();
    });
  }).setTimeout(IDLE_MS).on('close', () => { clearInterval(timer); db.close(); });
}

if (import.meta.main) {
  process.umask(0o077); // on Linux and Mac, only this user can read the database file
  const port = process.env.PORT || 3000;
  // Local only: put an HTTPS proxy in front to share links with other people.
  createApp(new URL('secrets.db', import.meta.url), process.env.PUBLIC_HOST).listen(port, '127.0.0.1', () =>
    console.log(`http://localhost:${port}`));
}
