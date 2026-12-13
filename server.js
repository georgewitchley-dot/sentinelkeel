'use strict';
/*
 * Sentinel Keel account API.
 *
 * Zero-knowledge design: the browser encrypts everything before it is sent.
 * The server stores
 *   - the sign-in name (username or email, lower-cased),
 *   - a salt and a slow hash of the client's "auth key" (derived from the
 *     password in the browser with PBKDF2; the password itself never arrives),
 *   - a hash of a proof derived from the vault key (used for recovery),
 *   - "meta": the vault key wrapped under the password, recovery password and
 *     backup codes (useless without one of those secrets),
 *   - "vault": the AES-256-GCM encrypted badges, photos and settings.
 * Nobody with access to the server or database can read badge data.
 */
const http = require('http');
const crypto = require('crypto');
const { Pool } = require('pg');

const PORT = +process.env.PORT || 8080;
const SECRET = process.env.SERVER_SECRET || (() => {
  if (process.env.NODE_ENV === 'production') throw new Error('SERVER_SECRET is required');
  return 'dev-only-secret';
})();
const ORIGINS = (process.env.ALLOWED_ORIGINS || 'https://sentinelkeel.click,https://www.sentinelkeel.click')
  .split(',').map(s => s.trim()).filter(Boolean);
const MAX_BODY = 30 * 1024 * 1024;           // photos make vaults large
const SESSION_DAYS = 30;

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.PGSSL === 'require' ? { rejectUnauthorized: false } : undefined,
  max: 10,
});

async function migrate() {
  await pool.query(`
    create table if not exists accounts (
      id          text primary key,
      auth_salt   text not null,
      auth_hash   text not null,
      dek_hash    text not null,
      meta        jsonb not null,
      vault       jsonb not null,
      rev         integer not null default 1,
      created_at  timestamptz not null default now(),
      updated_at  timestamptz not null default now(),
      last_login  timestamptz
    );
    create table if not exists sessions (
      token_hash  text primary key,
      account_id  text not null references accounts(id) on delete cascade on update cascade,
      created_at  timestamptz not null default now(),
      expires_at  timestamptz not null,
      device      text
    );
    create index if not exists sessions_account on sessions(account_id);
  `);
}

/* ---------- helpers ---------- */
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const hmac = s => crypto.createHmac('sha256', SECRET).update(s).digest();
const normId = s => String(s || '').normalize('NFKC').trim().toLowerCase();
function validId(id) {
  if (!id || id.length > 120) return false;
  if (id.includes('@')) return /^[^\s@]{1,64}@[^\s@]+\.[^\s@]{2,}$/.test(id);
  return /^[a-z0-9._-]{3,32}$/.test(id);
}
const isHex64 = s => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s);
const isB64 = (s, max = 64) => typeof s === 'string' && s.length <= max && /^[A-Za-z0-9+/=_-]+$/.test(s);
const isObj = o => o && typeof o === 'object' && !Array.isArray(o);
function validVault(v) { return isObj(v) && typeof v.i === 'string' && typeof v.c === 'string' && v.i.length < 64; }
function validMeta(m) { return isObj(m) && isObj(m.pw) && isObj(m.rec) && Array.isArray(m.codes) && m.codes.length <= 20; }
function cleanMeta(m) {
  // keep only what another device needs; drop per-device fields
  const { fail, rem, qpin, ...rest } = m;
  return rest;
}

function scryptHash(secret) {
  const salt = crypto.randomBytes(16);
  const h = crypto.scryptSync(secret, salt, 32, { N: 16384, r: 8, p: 1 });
  return `s1$${salt.toString('base64')}$${h.toString('base64')}`;
}
function scryptCheck(secret, stored) {
  const [v, s, h] = String(stored).split('$');
  if (v !== 's1') return false;
  const got = crypto.scryptSync(secret, Buffer.from(s, 'base64'), 32, { N: 16384, r: 8, p: 1 });
  const want = Buffer.from(h, 'base64');
  return got.length === want.length && crypto.timingSafeEqual(got, want);
}
// Same cost for unknown accounts, so timing does not reveal who has one.
const DUMMY = scryptHash('dummy');

function fakeSalt(id) { return hmac('salt|' + id).subarray(0, 16).toString('base64'); }
function fakeWrap(id, tag, iter) {
  const b = hmac('wrap|' + tag + '|' + id);
  const c = Buffer.concat([b, hmac('wrapc|' + tag + '|' + id)]).subarray(0, 48);
  return { s: b.subarray(0, 16).toString('base64'), i: b.subarray(16, 28).toString('base64'), c: c.toString('base64'), n: iter };
}

/* ---------- rate limiting (per process) ---------- */
const buckets = new Map();
function limited(key, max, windowMs) {
  const now = Date.now();
  let b = buckets.get(key);
  if (!b || b.reset < now) { b = { n: 0, reset: now + windowMs }; buckets.set(key, b); }
  b.n++;
  return b.n > max;
}
function clearLimit(key) { buckets.delete(key); }
setInterval(() => { const now = Date.now(); for (const [k, b] of buckets) if (b.reset < now) buckets.delete(k); }, 60000).unref();

/* ---------- sessions ---------- */
async function newSession(accountId, device) {
  const token = crypto.randomBytes(32).toString('base64url');
  await pool.query(
    `insert into sessions(token_hash, account_id, expires_at, device) values ($1,$2, now() + interval '${SESSION_DAYS} days', $3)`,
    [sha(token), accountId, String(device || '').slice(0, 80)]);
  return token;
}
async function auth(req) {
  const m = /^Bearer ([A-Za-z0-9_-]{20,100})$/.exec(req.headers.authorization || '');
  if (!m) return null;
  const r = await pool.query(
    `select s.token_hash, a.id from sessions s join accounts a on a.id = s.account_id
     where s.token_hash = $1 and s.expires_at > now()`, [sha(m[1])]);
  return r.rows[0] ? { id: r.rows[0].id, th: r.rows[0].token_hash } : null;
}

/* ---------- http plumbing ---------- */
class HttpError extends Error { constructor(status, code, extra) { super(code); this.status = status; this.code = code; this.extra = extra; } }
const bad = (code = 'bad_request') => new HttpError(400, code);

function headers(req, res) {
  const o = req.headers.origin;
  if (o && ORIGINS.includes(o)) {
    res.setHeader('Access-Control-Allow-Origin', o);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Device');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, OPTIONS');
    res.setHeader('Access-Control-Max-Age', '600');
  }
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
}
function send(res, status, body) {
  const s = JSON.stringify(body);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(s) });
  res.end(s);
}
function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const parts = [];
    req.on('data', c => { size += c.length; if (size > MAX_BODY) { reject(new HttpError(413, 'too_large')); req.destroy(); } else parts.push(c); });
    req.on('end', () => {
      if (!parts.length) return resolve({});
      try { const v = JSON.parse(Buffer.concat(parts).toString('utf8')); resolve(isObj(v) ? v : {}); }
      catch { reject(bad('bad_json')); }
    });
    req.on('error', reject);
  });
}
const ipOf = req => (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress || '';

/* ---------- routes ---------- */
const routes = {
  'GET /v1/health': async () => {
    await pool.query('select 1');
    return { ok: true };
  },

  'POST /v1/prelogin': async ({ body }) => {
    const id = normId(body.id);
    if (!validId(id)) throw bad('bad_id');
    const r = await pool.query('select auth_salt from accounts where id = $1', [id]);
    return { salt: r.rows[0]?.auth_salt || fakeSalt(id) };
  },

  'POST /v1/register': async ({ body, req, ip }) => {
    if (limited('reg|' + ip, 10, 3600e3)) throw new HttpError(429, 'slow_down');
    const id = normId(body.id);
    if (!validId(id)) throw bad('bad_id');
    if (!isB64(body.salt, 40) || !isHex64(body.auth) || !isHex64(body.dek)) throw bad();
    if (!validMeta(body.meta) || !validVault(body.vault)) throw bad();
    const client = await pool.connect();
    try {
      await client.query('begin');
      const r = await client.query(
        `insert into accounts(id, auth_salt, auth_hash, dek_hash, meta, vault, last_login)
         values ($1,$2,$3,$4,$5,$6, now()) on conflict (id) do nothing returning rev`,
        [id, body.salt, scryptHash(body.auth), sha(body.dek), cleanMeta(body.meta), body.vault]);
      if (!r.rowCount) { await client.query('rollback'); throw new HttpError(409, 'taken'); }
      await client.query('commit');
    } catch (e) { try { await client.query('rollback'); } catch {} throw e; } finally { client.release(); }
    return { status: 201, body: { token: await newSession(id, req.headers['x-device']), rev: 1 } };
  },

  'POST /v1/login': async ({ body, req, ip }) => {
    const id = normId(body.id);
    if (!validId(id) || !isHex64(body.auth)) throw bad();
    if (limited('ip|' + ip, 60, 900e3)) throw new HttpError(429, 'slow_down');
    if ((buckets.get('id|' + id)?.n || 0) >= 10 && buckets.get('id|' + id).reset > Date.now()) throw new HttpError(429, 'slow_down');
    const r = await pool.query('select auth_hash, meta, vault, rev from accounts where id = $1', [id]);
    const row = r.rows[0];
    const ok = scryptCheck(body.auth, row ? row.auth_hash : DUMMY) && !!row;
    if (!ok) { limited('id|' + id, 10, 900e3); throw new HttpError(401, 'wrong'); }
    clearLimit('id|' + id);
    await pool.query('update accounts set last_login = now() where id = $1', [id]);
    return { token: await newSession(id, req.headers['x-device']), meta: row.meta, vault: row.vault, rev: row.rev };
  },

  // Returns only the recovery wraps (never the password wrap or the vault).
  // They are protected by long random recovery secrets, so handing them out is safe.
  'POST /v1/recover/start': async ({ body, ip }) => {
    if (limited('rs|' + ip, 30, 900e3)) throw new HttpError(429, 'slow_down');
    const id = normId(body.id);
    if (!validId(id)) throw bad('bad_id');
    const r = await pool.query('select meta from accounts where id = $1', [id]);
    const m = r.rows[0]?.meta;
    if (!m) return { rec: fakeWrap(id, 'rec', 200000), codes: Array.from({ length: 10 }, (_, i) => ({ ...fakeWrap(id, 'code' + i, 150000), used: 0 })) };
    return { rec: m.rec, codes: m.codes };
  },

  // The browser proves it unwrapped the vault key with a recovery secret.
  'POST /v1/recover': async ({ body, req, ip }) => {
    if (limited('rc|' + ip, 20, 900e3)) throw new HttpError(429, 'slow_down');
    const id = normId(body.id);
    if (!validId(id) || !isHex64(body.dek)) throw bad();
    const r = await pool.query('select dek_hash, meta, vault, rev from accounts where id = $1', [id]);
    const row = r.rows[0];
    const ok = row && crypto.timingSafeEqual(Buffer.from(row.dek_hash, 'hex'), Buffer.from(sha(body.dek), 'hex'));
    if (!ok) throw new HttpError(401, 'wrong');
    return { token: await newSession(id, req.headers['x-device']), meta: row.meta, vault: row.vault, rev: row.rev };
  },

  'GET /v1/rev': async ({ user }) => {
    const r = await pool.query('select rev from accounts where id = $1', [user.id]);
    return { rev: r.rows[0].rev };
  },

  'GET /v1/vault': async ({ user }) => {
    const r = await pool.query('select meta, vault, rev, id from accounts where id = $1', [user.id]);
    return r.rows[0];
  },

  'PUT /v1/vault': async ({ user, body }) => {
    if (!validVault(body.vault)) throw bad();
    if (body.meta !== undefined && !validMeta(body.meta)) throw bad();
    const base = Number.isInteger(body.base) ? body.base : -1;
    const r = await pool.query(
      `update accounts set vault = $2, meta = coalesce($3, meta), rev = rev + 1, updated_at = now()
       where id = $1 and (rev = $4 or $5) returning rev`,
      [user.id, body.vault, body.meta ? cleanMeta(body.meta) : null, base, body.force === true]);
    if (!r.rowCount) {
      const cur = await pool.query('select rev from accounts where id = $1', [user.id]);
      throw new HttpError(409, 'conflict', { rev: cur.rows[0]?.rev });
    }
    return { rev: r.rows[0].rev };
  },

  // Change sign-in name, password (salt + auth), or the key wraps (meta).
  'PUT /v1/account': async ({ user, body }) => {
    const sets = []; const vals = [user.id]; let newId = null;
    if (body.newId !== undefined) {
      newId = normId(body.newId); if (!validId(newId)) throw bad('bad_id');
      if (newId !== user.id) { vals.push(newId); sets.push(`id = $${vals.length}`); }
    }
    if (body.auth !== undefined || body.salt !== undefined) {
      if (!isHex64(body.auth) || !isB64(body.salt, 40)) throw bad();
      vals.push(body.salt); sets.push(`auth_salt = $${vals.length}`);
      vals.push(scryptHash(body.auth)); sets.push(`auth_hash = $${vals.length}`);
    }
    if (body.meta !== undefined) { if (!validMeta(body.meta)) throw bad(); vals.push(cleanMeta(body.meta)); sets.push(`meta = $${vals.length}`); }
    if (!sets.length) return { ok: true, id: user.id };
    sets.push('updated_at = now()', 'rev = rev + 1');
    try {
      const r = await pool.query(`update accounts set ${sets.join(', ')} where id = $1 returning id, rev`, vals);
      if (body.auth !== undefined) {
        // a new password signs out every other device
        await pool.query('delete from sessions where account_id = $1 and token_hash <> $2', [r.rows[0].id, user.th]);
      }
      return { ok: true, id: r.rows[0].id, rev: r.rows[0].rev };
    } catch (e) {
      if (e.code === '23505') throw new HttpError(409, 'taken');
      throw e;
    }
  },

  'POST /v1/logout': async ({ user }) => {
    await pool.query('delete from sessions where token_hash = $1', [user.th]);
    return { ok: true };
  },

  'POST /v1/logout-all': async ({ user }) => {
    await pool.query('delete from sessions where account_id = $1', [user.id]);
    return { ok: true };
  },

  'POST /v1/delete': async ({ user, body }) => {
    if (!isHex64(body.auth)) throw bad();
    const r = await pool.query('select auth_hash from accounts where id = $1', [user.id]);
    if (!r.rows[0] || !scryptCheck(body.auth, r.rows[0].auth_hash)) throw new HttpError(401, 'wrong');
    await pool.query('delete from accounts where id = $1', [user.id]);
    return { ok: true };
  },
};
const PUBLIC = new Set(['GET /v1/health', 'POST /v1/prelogin', 'POST /v1/register', 'POST /v1/login', 'POST /v1/recover/start', 'POST /v1/recover']);

const server = http.createServer(async (req, res) => {
  headers(req, res);
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
  const path = (req.url || '/').split('?')[0];
  if (req.method === 'GET' && path === '/') return send(res, 200, { service: 'Sentinel Keel API', ok: true });
  const key = `${req.method} ${path}`;
  const fn = routes[key];
  if (!fn) return send(res, 404, { error: 'not_found' });
  const o = req.headers.origin;
  if (o && !ORIGINS.includes(o)) return send(res, 403, { error: 'origin' });
  try {
    const ctx = { req, ip: ipOf(req), body: req.method === 'GET' ? {} : await readJson(req) };
    if (!PUBLIC.has(key)) { ctx.user = await auth(req); if (!ctx.user) throw new HttpError(401, 'signed_out'); }
    const out = await fn(ctx);
    if (out && out.status && out.body) send(res, out.status, out.body); else send(res, 200, out);
  } catch (e) {
    if (e instanceof HttpError) return send(res, e.status, { error: e.code, ...(e.extra || {}) });
    console.error(key, e);
    send(res, 500, { error: 'server' });
  }
});
server.requestTimeout = 120000;

setInterval(() => pool.query('delete from sessions where expires_at < now()').catch(() => {}), 3600e3).unref();

migrate().then(() => server.listen(PORT, () => console.log(`Sentinel Keel API on :${PORT}`)))
  .catch(e => { console.error('startup failed', e); process.exit(1); });

module.exports = { server };
