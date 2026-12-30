import { createServer } from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';

const MIN_BYTES = 12 + 64 * 1024 + 16; // IV + smallest padded content + GCM tag
const MAX_BYTES = 26 * 1024 * 1024; // 25 MB of files, plus the text and file names
const MAX_IN_MEMORY = 200 * 1024 * 1024; // all uploads and downloads in progress together
const CHUNK = 64 * 1024;
const IDLE_MS = 30_000;
const MAX_STORED = 1024 ** 3;
const TTLS = new Set(['3600', '86400', '604800']);
// shortcut: global caps only, no per-visitor limit; add rate limiting at the HTTPS proxy before going public
const MAX_SECRETS = 10_000;

// Refusing other names stops a hostile site from pointing its own domain at this server (DNS rebinding).
// Behind an HTTPS proxy, set PUBLIC_HOST to the site's name, such as secrets.example.com.
const HOSTS = new Set(['localhost', '127.0.0.1', process.env.PUBLIC_HOST ?? 'localhost']);

const HEADERS = {
  'Content-Security-Policy':
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; " +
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
  '/style.css': file('style.css', 'text/css; charset=utf-8'),
  '/app.js': file('app.js', 'text/javascript; charset=utf-8'),
  '/field.js': file('field.js', 'text/javascript; charset=utf-8'),
  '/seal.js': file('seal.js', 'text/javascript; charset=utf-8'),
};

const hash = (text) => createHash('sha256').update(text).digest();

export function createApp(dbPath) {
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
  const usage = db.prepare('SELECT count(*) AS n, total(length(data)) AS bytes FROM secrets');
  const purgeOne = db.prepare('DELETE FROM secrets WHERE id = (SELECT id FROM secrets WHERE expires <= ? LIMIT 1)');
  const matching = db.prepare('SELECT length(data) AS size FROM secrets WHERE id = ? AND proof = ? AND expires > ?');
  // Read and delete in one statement: two people opening at once can never both get it.
  const take = db.prepare('DELETE FROM secrets WHERE id = ? AND proof = ? AND expires > ? RETURNING data');
  const exists = db.prepare('SELECT 1 FROM secrets WHERE id = ? AND expires > ?');

  let inMemory = 0;

  async function handle(req, res) {
    const send = (status, body = '', type = 'text/plain') =>
      res.writeHead(status, { ...HEADERS, 'Content-Type': type }).end(body);
    const [path, query] = req.url.split('?');

    if (!HOSTS.has(req.headers.host?.replace(/:\d+$/, ''))) return send(421);

    if (req.method === 'GET') {
      const found = Object.hasOwn(FILES, path) && FILES[path];
      return found ? send(200, found.body, found.type) : send(404);
    }
    if (req.method !== 'POST') return send(405);

    // Shows the browser holds the key, without revealing it. Other websites cannot send this header here.
    const proof = req.headers['x-proof'];
    if (!/^[0-9a-f]{64}$/.test(proof)) return send(400);

    if (path === '/api/secrets') {
      const ttl = new URLSearchParams(query).get('ttl');
      if (!TTLS.has(ttl)) return send(400);
      const size = Number(req.headers['content-length']);
      if (!(size >= MIN_BYTES && size <= MAX_BYTES)) return send(413);
      const { n, bytes } = usage.get();
      if (n >= MAX_SECRETS || bytes + inMemory + size > MAX_STORED || inMemory + size > MAX_IN_MEMORY) return send(503);
      // One buffer, not a list of pieces: thousands of 1-byte pieces would use far more memory than their size.
      const data = Buffer.allocUnsafe(size);
      let filled = 0;
      inMemory += size;
      try {
        for await (const piece of req) filled += piece.copy(data, filled);
      } finally {
        inMemory -= size;
      }
      if (filled !== size) return send(400);
      const id = randomBytes(16).toString('hex');
      insert.run(id, hash(proof), data, Date.now() + ttl * 1000);
      return send(201, id);
    }

    const id = path.match(/^\/api\/secrets\/([0-9a-f]{32})\/open$/)?.[1];
    const size = id && matching.get(id, hash(proof), Date.now())?.size;
    // A wrong proof deletes nothing. The id is random, so saying it exists helps nobody guess one.
    if (!size) return send(id && exists.get(id, Date.now()) ? 403 : 404);
    if (inMemory + size > MAX_IN_MEMORY) return send(503); // checked before deleting, so it can be opened later

    // .all() runs the delete to completion, so a failed delete throws instead of handing out the secret.
    const { data } = take.all(id, hash(proof), Date.now())[0];
    inMemory += size;
    try {
      res.writeHead(200, { ...HEADERS, 'Content-Type': 'application/octet-stream', 'Content-Length': size });
      // In pieces, so a visitor who stops reading cannot park the whole secret in the system's network buffers.
      await pipeline(Readable.from((function* () {
        for (let i = 0; i < size; i += CHUNK) yield data.subarray(i, i + CHUNK);
      })()), res);
    } finally {
      inMemory -= size;
    }
  }

  // One at a time, letting requests in between: wiping thousands in one go would freeze the server.
  const purge = () => {
    try {
      if (db.isOpen && purgeOne.run(Date.now()).changes) setImmediate(purge);
    } catch (err) {
      console.error('purge failed:', err.message);
    }
  };
  const timer = setInterval(purge, 60_000).unref();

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
  createApp(new URL('secrets.db', import.meta.url)).listen(port, '127.0.0.1', () =>
    console.log(`http://localhost:${port}`));
}
