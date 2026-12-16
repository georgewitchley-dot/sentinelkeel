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
// Owner access for the Command Center (server to server). Off unless a long token is set.
const ADMIN_TOKEN = (process.env.ADMIN_TOKEN || '').length >= 32 ? process.env.ADMIN_TOKEN : '';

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
    alter table accounts add column if not exists suspended_at timestamptz;
    alter table accounts add column if not exists flags jsonb not null default '{}';
    create table if not exists settings (
      key   text primary key,
      value jsonb not null
    );
    create table if not exists orders (
      id             text primary key,
      account_id     text references accounts(id) on delete set null on update cascade,
      status         text not null,
      spec           jsonb not null,
      price          jsonb not null,
      cards          integer not null,
      previews       jsonb not null default '[]',
      file           bytea,
      file_pages     integer,
      pay            text,
      stripe_session text,
      paid_at        timestamptz,
      tracking       text,
      carrier        text,
      history        jsonb not null default '[]',
      created_at     timestamptz not null default now(),
      updated_at     timestamptz not null default now()
    );
    create index if not exists orders_account on orders(account_id);
    create index if not exists orders_status on orders(status, created_at desc);
    create table if not exists sec_events (
      id          bigserial primary key,
      at          timestamptz not null default now(),
      kind        text not null,
      account_id  text,
      ip          text,
      detail      text
    );
    create index if not exists sec_events_at on sec_events(at desc);
    create index if not exists sec_events_account on sec_events(account_id, at desc);
    create table if not exists mail_out (
      id          bigserial primary key,
      dedupe      text unique,
      order_id    text,
      kind        text not null,
      to_addr     text not null,
      subject     text not null,
      body_text   text not null,
      body_html   text not null,
      status      text not null default 'queued',
      tries       integer not null default 0,
      last_error  text not null default '',
      created_at  timestamptz not null default now(),
      next_at     timestamptz not null default now(),
      sent_at     timestamptz
    );
    create index if not exists mail_out_order on mail_out(order_id);
    create index if not exists mail_out_queue on mail_out(status, next_at);
    create table if not exists collects (
      id          text primary key,
      account_id  text not null references accounts(id) on delete cascade on update cascade,
      info        jsonb not null,
      pub         jsonb not null,
      max_subs    integer not null,
      open        boolean not null default true,
      expires_at  timestamptz not null,
      created_at  timestamptz not null default now()
    );
    create index if not exists collects_account on collects(account_id);
    create table if not exists collect_subs (
      id          bigserial primary key,
      collect_id  text not null references collects(id) on delete cascade,
      sealed      jsonb not null,
      created_at  timestamptz not null default now()
    );
    create index if not exists collect_subs_collect on collect_subs(collect_id);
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
function pruneBuckets() { const now = Date.now(); let n = 0; for (const [k, b] of buckets) if (b.reset < now) { buckets.delete(k); n++; } return n; }

/* ---------- security log ---------- */
// Sign-ins, failures, lockouts, password and recovery changes, owner actions.
// Never passwords, keys or badge data. Kept 90 days.
const SEC_KINDS = new Set(['login', 'login_fail', 'lockout', 'register', 'recover', 'recover_fail', 'password', 'rename',
  'signout_all', 'delete', 'admin', 'admin_fail', 'attack', 'attack_end']);
function secLog(kind, account, ip, detail) {
  if (!SEC_KINDS.has(kind)) return;
  pool.query('insert into sec_events(kind, account_id, ip, detail) values ($1,$2,$3,$4)',
    [kind, account || null, String(ip || '').slice(0, 64) || null, detail ? String(detail).replace(/[\u0000-\u001f]/g, ' ').slice(0, 200) : null])
    .catch(e => console.error('sec log', e.message));
}
// Many failed sign-ins from everywhere at once: guarded mode. Each address then gets
// far fewer tries (10 instead of 60 per 15 minutes); real users still get in.
const ATTACK_FAILS = 150, ATTACK_WINDOW = 15 * 60e3;
const guard = { fails: [], until: 0 };
function noteFail(ip) {
  const now = Date.now();
  guard.fails.push(now);
  while (guard.fails.length && guard.fails[0] < now - ATTACK_WINDOW) guard.fails.shift();
  if (guard.fails.length >= ATTACK_FAILS && guard.until < now) {
    secLog('attack', null, ip, `${guard.fails.length} failed sign-ins in 15 minutes: guarded mode on`);
    console.warn('guarded mode on');
  }
  if (guard.fails.length >= ATTACK_FAILS) guard.until = now + ATTACK_WINDOW;
}
const guarded = () => guard.until > Date.now();

/* ---------- autopilot: supervised background jobs ---------- */
const jobs = new Map();
function job(key, name, everyMs, fn) { jobs.set(key, { key, name, every: everyMs, fn, runs: 0, fails: 0, failRow: 0, paused: false, running: false, last: null, lastOk: null, lastErr: '', result: '', next: Date.now() + 5000 }); }
async function runJob(j) {
  if (j.running) return false;
  j.running = true; j.last = new Date().toISOString();
  try {
    const out = await j.fn();
    j.runs++; j.failRow = 0; j.lastOk = j.last; j.lastErr = ''; j.result = String(out ?? 'done').slice(0, 120);
  } catch (e) {
    j.runs++; j.fails++; j.failRow++; j.lastErr = String(e && e.message || e).slice(0, 200);
    console.error('job', j.key, e);
  } finally { j.running = false; j.next = Date.now() + j.every; }
  return true;
}
const jobOut = j => ({ key: j.key, name: j.name, everySec: Math.round(j.every / 1000), runs: j.runs, fails: j.fails, failRow: j.failRow, paused: j.paused, running: j.running,
  last: j.last, lastOk: j.lastOk, lastErr: j.lastErr, result: j.result, next: j.paused ? null : new Date(j.next).toISOString(), health: j.paused ? 'paused' : j.failRow >= 3 ? 'failing' : j.failRow ? 'retrying' : j.runs ? 'ok' : 'waiting' });
const rows = r => r.rowCount || 0;
job('sessions', 'Sign out expired sessions', 3600e3, async () => `${rows(await pool.query('delete from sessions where expires_at < now()'))} removed`);
// Unfinished orders go after 7 days; print files 90 days after an order ships or is cancelled.
job('orders', 'Clear unfinished orders (7 days)', 3600e3, async () =>
  `${rows(await pool.query(`delete from orders where status in ('draft','pay') and updated_at < now() - interval '7 days'`))} removed`);
job('files', 'Purge old print files (90 days)', 3600e3, async () =>
  `${rows(await pool.query(`update orders set file = null where file is not null and status in ('shipped','delivered','cancelled') and updated_at < now() - interval '90 days'`))} purged`);
job('collects', 'Delete expired collection links (30 days after they close)', 3600e3, async () =>
  `${rows(await pool.query(`delete from collects where expires_at < now() - interval '30 days'`))} links, ${rows(await pool.query(`delete from collect_subs where created_at < now() - interval '90 days'`))} old entries removed`);
job('limits', 'Tidy rate-limit counters', 60e3, async () => {
  const n = pruneBuckets();
  if (guard.until && !guarded()) { guard.until = 0; secLog('attack_end', null, null, 'guarded mode off'); }
  return `${n} cleared, ${buckets.size} active${guarded() ? ', guarded mode on' : ''}`;
});
job('seclog', 'Trim security log (90 days)', 6 * 3600e3, async () => `${rows(await pool.query(`delete from sec_events where at < now() - interval '90 days'`))} trimmed`);
job('mail', 'Send order emails (retries)', 60e3, async () => {
  if (!mailOn()) return 'email is off (no RESEND_API_KEY / MAIL_FROM)';
  const due = (await pool.query(`select id from mail_out where status = 'queued' and next_at <= now() order by id limit 20`)).rows;
  let sent = 0, failed = 0;
  for (const m of due) { const ok = await sendMail(m.id); if (ok) sent++; else if (ok === false) failed++; }
  const w = (await pool.query(`select count(*)::int as n from mail_out where status = 'queued'`)).rows[0].n;
  return `${sent} sent, ${failed} failed, ${w} waiting`;
});
job('health', 'Database check', 5 * 60e3, async () => { const t = Date.now(); await pool.query('select 1'); return `ok in ${Date.now() - t} ms`; });
function startJobs() {
  setInterval(() => { const now = Date.now(); for (const j of jobs.values()) if (!j.paused && !j.running && j.next <= now) runJob(j); }, 5000).unref();
}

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
    `select s.token_hash, a.id, a.suspended_at from sessions s join accounts a on a.id = s.account_id
     where s.token_hash = $1 and s.expires_at > now()`, [sha(m[1])]);
  if (r.rows[0]?.suspended_at) throw new HttpError(403, 'suspended');
  return r.rows[0] ? { id: r.rows[0].id, th: r.rows[0].token_hash } : null;
}

/* ---------- owner settings ---------- */
const SOLD_ST = ['new', 'proofed', 'printing', 'shipped', 'delivered'];
const SOLD = `status in ('new','proofed','printing','shipped','delivered')`;
const SETTINGS_DEFAULT = { notice: { on: false, text: '', level: 'info' }, signupsOpen: true, freeExports: 5, presentWm: true };
let settingsCache = null;
async function settings() {
  if (settingsCache && settingsCache.at > Date.now() - 30000) return settingsCache.v;
  const r = await pool.query("select value from settings where key = 'owner'");
  const v = { ...SETTINGS_DEFAULT, ...(r.rows[0]?.value || {}) };
  settingsCache = { v, at: Date.now() };
  return v;
}

/* ---------- card orders ---------- */
// Printed-card orders are NOT end-to-end encrypted: the owner must see the cards to print and ship them.
const STRIPE_KEY = process.env.STRIPE_SECRET_KEY || '';
const APP_URL = process.env.APP_URL || 'https://sentinelkeel.click';
const STRIPE_API = process.env.STRIPE_API_BASE || 'https://api.stripe.com'; // override only for tests
const MAX_PDF = 80 * 1024 * 1024;
const STATUSES = ['draft', 'pay', 'new', 'proofed', 'printing', 'shipped', 'delivered', 'cancelled'];
const PRICING_DEFAULT = {
  open: true, currency: 'usd', maxCards: 100,
  tiers: [{ min: 1, each: 900 }, { min: 10, each: 700 }, { min: 50, each: 575 }, { min: 100, each: 495 }],
  addons: { back: 100, thick: 100, slot: 40, overlay: 100 },
  shipping: { flat: 700, freeOver: 6000, each: 450 }, // each: per address when every card ships to its holder
  // Accessories sold with printed cards, price each in cents. A missing or 0 price hides the item.
  acc: { lanyard: 250, breakaway: 300, reel: 300, holder: 150, armband: 1300 },
  digital: { each: 300 }, // design only: print-ready files, no printing or shipping
  // Sales tax. off: none. rates: the owner's own rates by US state (basis points, 700 = 7%), on the
  // ship-to state (design only: the customer's state). stripe: Stripe Tax works it out at checkout.
  tax: { mode: 'off', rates: {}, shipping: false, digital: true },
};
let pricingCache = null;
async function pricing() {
  if (pricingCache && pricingCache.at > Date.now() - 30000) return pricingCache.v;
  const r = await pool.query("select value from settings where key = 'pricing'");
  const v = { ...PRICING_DEFAULT, ...(r.rows[0]?.value || {}) };
  pricingCache = { v, at: Date.now() };
  return v;
}
const cents = (v, max = 100000) => { const n = Math.round(Number(v)); if (!Number.isFinite(n) || n < 0 || n > max) throw bad('price'); return n; };
function cleanPricing(b, cur) {
  const p = { ...cur };
  if (b.open !== undefined) p.open = b.open !== false;
  if (b.maxCards !== undefined) { const m = parseInt(b.maxCards, 10); if (!(m >= 1 && m <= 500)) throw bad('maxCards'); p.maxCards = m; }
  if (b.tiers !== undefined) {
    if (!Array.isArray(b.tiers) || !b.tiers.length || b.tiers.length > 8) throw bad('tiers');
    const t = b.tiers.map(x => ({ min: parseInt(x?.min, 10), each: cents(x?.each) })).sort((a, c) => a.min - c.min);
    if (t[0].min !== 1 || t.some((x, i) => !(x.min >= 1) || (i && x.min === t[i - 1].min))) throw bad('tiers');
    p.tiers = t;
  }
  if (b.addons !== undefined) { const a = isObj(b.addons) ? b.addons : {}; p.addons = { back: cents(a.back), thick: cents(a.thick), slot: cents(a.slot), overlay: cents(a.overlay) }; }
  if (b.shipping !== undefined) { const h = isObj(b.shipping) ? b.shipping : {}; p.shipping = { flat: cents(h.flat), freeOver: cents(h.freeOver, 10000000), each: h.each === undefined ? (cur.shipping?.each ?? 450) : cents(h.each) }; }
  if (b.acc !== undefined) {
    const a = isObj(b.acc) ? b.acc : {}; p.acc = {};
    for (const k of ACC) p.acc[k] = a[k] == null || a[k] === '' ? 0 : cents(a[k], 50000);
  }
  if (b.digital !== undefined) { const g = isObj(b.digital) ? b.digital : {}; p.digital = { each: cents(g.each) }; }
  if (b.tax !== undefined) {
    const t = isObj(b.tax) ? b.tax : {}, rates = {};
    if (!['off', 'rates', 'stripe'].includes(t.mode)) throw bad('tax');
    const r = isObj(t.rates) ? t.rates : {};
    if (Object.keys(r).length > 60) throw bad('tax');
    for (const [k, v] of Object.entries(r)) {
      const st = String(k).toUpperCase(), bp = Math.round(Number(v));
      if (!US_STATES.has(st) || !Number.isFinite(bp) || bp < 0 || bp > 2000) throw bad('tax');
      if (bp) rates[st] = bp;
    }
    p.tax = { mode: t.mode, rates, shipping: t.shipping === true, digital: t.digital !== false };
  }
  return p;
}
const ACC = ['lanyard', 'breakaway', 'reel', 'holder', 'armband'];
const ACC_LABEL = { lanyard: 'Lanyard', breakaway: 'Breakaway safety lanyard', reel: 'Retractable badge reel', holder: 'Clear badge holder', armband: 'Armband badge holder' };
const HEX = v => /^#[0-9a-fA-F]{6}$/.test(v || '') ? v : '#13294b';
function cleanCollect(b) {
  const a = isObj(b.ask) ? b.ask : {};
  const logo = typeof b.logo === 'string' && b.logo.length < 200000 && /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(b.logo) ? b.logo : null;
  return {
    title: str(b.title, 80) || 'ID card details', org: str(b.org, 60), dept: str(b.dept, 60), tpl: /^[a-zA-Z]{1,20}$/.test(b.tpl || '') ? b.tpl : 'corp',
    orient: b.orient === 'horizontal' ? 'horizontal' : 'vertical', c1: HEX(b.c1), c2: HEX(b.c2), logo, note: str(b.note, 300),
    ask: { title: a.title !== false, idno: a.idno === true, photo: ['required', 'optional', 'off'].includes(a.photo) ? a.photo : 'required', ship: a.ship === true },
  };
}
// the link owner's RSA-OAEP public key (JWK): only n and e are kept
function cleanPub(k) {
  if (!isObj(k) || k.kty !== 'RSA' || k.e !== 'AQAB' || typeof k.n !== 'string' || !/^[A-Za-z0-9_-]{340,700}$/.test(k.n)) throw bad('pub');
  return { kty: 'RSA', n: k.n, e: 'AQAB', alg: 'RSA-OAEP-256', ext: true, key_ops: ['encrypt'] };
}
const US_STATES = new Set('AL AK AZ AR CA CO CT DE DC FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY PR'.split(' '));
function cleanAddr(h) {
  if (!isObj(h)) return null;
  const a = { name: str(h.name, 80), line1: str(h.line1, 120), line2: str(h.line2, 120), city: str(h.city, 60), state: str(h.state, 2).toUpperCase(), zip: str(h.zip, 12) };
  if (!a.name || !a.line1 || !a.city || !US_STATES.has(a.state) || !/^\d{5}(-\d{4})?$/.test(a.zip)) return null;
  return a;
}
const str = (v, max) => String(v ?? '').replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, max);
function cleanSpec(s, maxCards) {
  if (!isObj(s)) throw bad('spec');
  const one = (v, ok, d) => ok.includes(v) ? v : d;
  // One entry per design. qty: printed copies of it (own artwork: many copies of one design); 1 for a person's card.
  const people = Array.isArray(s.people) ? s.people.slice(0, maxCards + 1).map(p => {
    const q = p?.qty === undefined ? 1 : parseInt(p.qty, 10);
    if (!(q >= 1 && q <= maxCards)) throw bad('qty');
    const o = { name: str(p?.name, 80), idno: str(p?.idno, 40), ...(q > 1 ? { qty: q } : {}) };
    if (s.shipEach === true && s.fulfil !== 'digital') o.ship = cleanAddr(p?.ship);
    return o;
  }) : [];
  if (!people.length) throw bad('no_cards');
  const copies = people.reduce((t, p) => t + (p.qty || 1), 0);
  if (people.length > maxCards || copies > maxCards) throw new HttpError(400, 'too_many', { max: maxCards });
  const c = isObj(s.contact) ? s.contact : {}, h = isObj(s.ship) ? s.ship : {};
  const digital = s.fulfil === 'digital';
  const out = {
    fulfil: digital ? 'digital' : 'print',
    kind: str(s.kind, 40), design: str(s.design, 60),
    orient: one(s.orient, ['vertical', 'horizontal'], 'vertical'),
    sides: s.sides === 2 ? 2 : 1, thick: !digital && s.thick === 40 ? 40 : 30,
    slot: digital ? 'none' : one(s.slot, ['none', 'short', 'long'], 'none'), overlay: digital ? 'none' : one(s.overlay, ['none', 'clear', 'holo'], 'none'),
    contact: { name: str(c.name, 80), email: str(c.email, 120).toLowerCase(), phone: str(c.phone, 30), state: US_STATES.has(str(c.state, 2).toUpperCase()) ? str(c.state, 2).toUpperCase() : '' },
    ship: { name: str(h.name, 80), company: str(h.company, 80), line1: str(h.line1, 120), line2: str(h.line2, 120), city: str(h.city, 60), state: str(h.state, 30), zip: str(h.zip, 12), country: 'US' },
    notes: str(s.notes, 500), people, acc: {}, ...(s.shipEach === true && !digital ? { shipEach: true } : {}),
  };
  if (!digital && isObj(s.acc)) for (const k of ACC) {
    const q = s.acc[k] == null ? 0 : parseInt(s.acc[k], 10);
    if (!(q >= 0 && q <= 1000)) throw bad('acc');
    if (q) out.acc[k] = q;
  }
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(out.contact.email)) throw bad('email');
  if (digital) { out.ship = {}; return out; }
  if (out.shipEach) {
    // every card goes to its holder's own address: one card per address, accessories one per card or none
    if (people.some(p => p.qty)) throw bad('ship_each');
    if (people.some(p => !p.ship)) throw bad('address');
    if (Object.values(out.acc).some(q => q !== people.length)) throw bad('acc_each');
    out.ship = {};
    return out;
  }
  if (!out.ship.name || !out.ship.line1 || !out.ship.city || !/^[A-Za-z]{2}$/.test(out.ship.state) || !/^\d{5}(-\d{4})?$/.test(out.ship.zip)) throw bad('address');
  out.ship.state = out.ship.state.toUpperCase();
  return out;
}
// Tax on an order: { taxMode, tax, taxState, taxRate }. Stripe mode is worked out at checkout (tax 0 until paid).
function taxOf(spec, subtotal, shipping, P) {
  const T = { ...PRICING_DEFAULT.tax, ...(P.tax || {}) };
  if (T.mode === 'stripe') return { taxMode: 'stripe', tax: 0, taxState: '', taxRate: 0 };
  if (T.mode !== 'rates') return { taxMode: 'off', tax: 0, taxState: '', taxRate: 0 };
  if (spec.shipEach) {
    // each card is taxed where it is delivered
    const per = subtotal / spec.people.length, each = shipping / spec.people.length;
    let tax = 0; const sts = new Set();
    for (const p of spec.people) { const bp = T.rates[p.ship.state] || 0; tax += Math.round((per + (T.shipping ? each : 0)) * bp / 10000); if (bp) sts.add(p.ship.state); }
    return { taxMode: 'rates', tax, taxState: sts.size === 1 ? [...sts][0] : sts.size ? 'several' : '', taxRate: sts.size === 1 ? T.rates[[...sts][0]] : 0 };
  }
  const digital = spec.fulfil === 'digital', st = digital ? spec.contact.state : spec.ship.state;
  const bp = (digital && !T.digital) ? 0 : (T.rates[st] || 0);
  return { taxMode: 'rates', tax: Math.round((subtotal + (T.shipping ? shipping : 0)) * bp / 10000), taxState: st || '', taxRate: bp };
}
function quote(spec, n, P) {
  if (spec.fulfil === 'digital') {
    const each = (P.digital || PRICING_DEFAULT.digital).each, t = taxOf(spec, each * n, 0, P);
    return { currency: P.currency, lines: [{ label: 'Card design files (print-ready)', each, qty: n }], subtotal: each * n, shipping: 0, ...t, total: each * n + t.tax, tier: 1 };
  }
  const tier = [...P.tiers].reverse().find(t => n >= t.min) || P.tiers[0];
  const a = P.addons, lines = [{ label: 'Printed cards', each: tier.each, qty: n }];
  if (spec.sides === 2) lines.push({ label: 'Printed back', each: a.back, qty: n });
  if (spec.thick === 40) lines.push({ label: 'Thick 40 mil cards', each: a.thick, qty: n });
  if (spec.slot !== 'none') lines.push({ label: 'Slot punch', each: a.slot, qty: n });
  if (spec.overlay !== 'none') lines.push({ label: spec.overlay === 'holo' ? 'Holographic overlay' : 'Clear protective overlay', each: a.overlay, qty: n });
  const acc = P.acc || {};
  for (const k of ACC) if (spec.acc?.[k]) {
    if (!acc[k]) throw new HttpError(400, 'acc_off', { item: k });
    lines.push({ label: ACC_LABEL[k], each: acc[k], qty: spec.acc[k], acc: k });
  }
  const subtotal = lines.reduce((t, l) => t + l.each * l.qty, 0);
  const shipping = spec.shipEach ? (P.shipping.each ?? PRICING_DEFAULT.shipping.each) * spec.people.length : subtotal >= P.shipping.freeOver ? 0 : P.shipping.flat;
  const t = taxOf(spec, subtotal, shipping, P);
  return { currency: P.currency, lines, subtotal, shipping, ...t, total: subtotal + shipping + t.tax, tier: tier.min };
}
const newOrderId = () => 'SK-' + crypto.randomBytes(5).toString('hex').toUpperCase().slice(0, 8);
async function stripe(method, path, form) {
  const r = await fetch(STRIPE_API + '/v1' + path, {
    method, headers: { Authorization: 'Bearer ' + STRIPE_KEY, 'Content-Type': 'application/x-www-form-urlencoded', ...(form?.idem ? { 'Idempotency-Key': form.idem } : {}) },
    body: form ? new URLSearchParams(form.data).toString() : undefined,
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) { console.error('stripe', r.status, j?.error?.message); throw new HttpError(502, 'payments'); }
  return j;
}
async function checkout(o) {
  const d = {
    mode: 'payment', client_reference_id: o.id, 'metadata[order]': o.id,
    success_url: `${APP_URL}/?order=${o.id}&paid=1`, cancel_url: `${APP_URL}/?order=${o.id}&paid=0`,
  };
  const auto = o.price.taxMode === 'stripe';
  if (auto) {
    // Stripe Tax needs where the order goes: the shipping address for printed cards, the billing address for files.
    d['automatic_tax[enabled]'] = 'true';
    if (o.spec.fulfil !== 'digital' && !o.spec.shipEach) {
      const h = o.spec.ship, c = {
        email: o.spec.contact.email, name: h.name, 'shipping[name]': h.name, 'shipping[address][line1]': h.line1, 'shipping[address][line2]': h.line2 || '',
        'shipping[address][city]': h.city, 'shipping[address][state]': h.state, 'shipping[address][postal_code]': h.zip, 'shipping[address][country]': 'US',
        'metadata[order]': o.id,
      };
      const cu = await stripe('POST', '/customers', { data: c, idem: 'sk-cust-' + o.id });
      d.customer = cu.id;
    } else { d.customer_email = o.spec.contact.email; d.billing_address_collection = 'required'; }
  } else d.customer_email = o.spec.contact.email;
  const items = o.price.lines.filter(l => l.each > 0).map(l => ({ name: l.label, amount: l.each, qty: l.qty }));
  if (o.price.shipping) items.push(o.spec.shipEach ? { name: 'Shipping to each card holder', amount: o.price.shipping / o.spec.people.length, qty: o.spec.people.length } : { name: 'Shipping', amount: o.price.shipping, qty: 1 });
  if (o.price.tax && !auto) items.push({ name: o.price.taxState === 'several' ? 'Sales tax (by delivery state)' : `Sales tax (${o.price.taxState} ${(o.price.taxRate / 100).toFixed(2).replace(/\.?0+$/, '')}%)`, amount: o.price.tax, qty: 1 });
  items.forEach((it, i) => {
    d[`line_items[${i}][quantity]`] = it.qty;
    d[`line_items[${i}][price_data][currency]`] = o.price.currency;
    d[`line_items[${i}][price_data][unit_amount]`] = it.amount;
    d[`line_items[${i}][price_data][product_data][name]`] = `${it.name} · order ${o.id}`;
    if (auto) d[`line_items[${i}][price_data][tax_behavior]`] = 'exclusive';
  });
  return stripe('POST', '/checkout/sessions', { data: d, idem: 'sk-order-' + o.id + '-' + o.price.total });
}
// The one "order is paid" step, for Stripe and for the owner (Cash App through watchkeel.shop, a bank transfer...).
// An order waiting for card payment becomes "new" (printed) or "delivered" (design only: the customer can download).
// An invoice order keeps its status and gets paid_at; a design-only one is delivered. Already paid: no change (null).
async function markPaid(o, ev) {
  const row = await markPaidRow(o, ev);
  if (row) orderMail(row, 'paid', { by: ev.by }).catch(e => console.error('mail', e));
  return row;
}
async function markPaidRow(o, ev) {
  const hist = st => JSON.stringify([{ at: new Date().toISOString(), ...(st ? { status: st } : {}), ...ev }]);
  const digital = o.spec.fulfil === 'digital';
  if (o.status === 'pay') {
    const st = digital ? 'delivered' : 'new';
    const r = await pool.query(`update orders set status = $3, paid_at = now(), updated_at = now(),
        history = history || $2::jsonb where id = $1 and status = 'pay' returning *`, [o.id, hist(st), st]);
    return r.rows[0] || null;
  }
  if (o.pay === 'invoice' && !o.paid_at && SOLD_ST.includes(o.status)) {
    const st = digital && o.status === 'new' ? 'delivered' : o.status;
    const r = await pool.query(`update orders set status = $3, paid_at = now(), updated_at = now(),
        history = history || $2::jsonb where id = $1 and paid_at is null and pay = 'invoice' returning *`, [o.id, hist(st !== o.status ? st : null), st]);
    return r.rows[0] || null;
  }
  return null;
}
async function refreshPaid(o) {
  if (o.status !== 'pay' || !o.stripe_session || !STRIPE_KEY) return o;
  const cs = await stripe('GET', '/checkout/sessions/' + encodeURIComponent(o.stripe_session));
  const auto = o.price.taxMode === 'stripe';
  const before = auto ? cs.amount_subtotal : cs.amount_total;
  if (cs.payment_status === 'paid' && before === o.price.total && cs.client_reference_id === o.id) {
    if (auto) {
      const tax = Math.max(0, Number(cs.total_details?.amount_tax) || 0), st = str(cs.customer_details?.address?.state, 2).toUpperCase();
      const price = { ...o.price, tax, taxState: st, total: o.price.total + tax };
      const r = await pool.query(`update orders set price = $2 where id = $1 and status = 'pay' and (price->>'tax')::int = 0 returning *`, [o.id, price]);
      if (r.rows[0]) o = r.rows[0];
    }
    return (await markPaid(o, { by: 'payment' })) || o;
  }
  return o;
}
const pubOrder = o => ({ id: o.id, status: o.status, cards: o.cards, price: o.price, pay: o.pay, paid_at: o.paid_at, tracking: o.tracking, carrier: o.carrier,
  created_at: o.created_at, updated_at: o.updated_at, design: o.spec.design, kind: o.spec.kind, sides: o.spec.sides, ship: o.spec.ship,
  fulfil: o.spec.fulfil || 'print', shipEach: !!o.spec.shipEach, files: o.status === 'delivered' && !!(o.file_pages) });
/* ---------- order emails ---------- */
// Sent through Resend (https://resend.com) when RESEND_API_KEY and MAIL_FROM are set. Every email is kept in
// mail_out first, so a failed send is retried by the "mail" job and the owner can see what went out.
const MAIL_KEY = process.env.RESEND_API_KEY || '';
const MAIL_API = process.env.MAIL_API_BASE || 'https://api.resend.com'; // override only for tests
const MAIL_FROM = process.env.MAIL_FROM || '';
const MAIL_REPLY = process.env.MAIL_REPLY_TO || '';
const isEmail = v => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v);
const ALERT_TO = (process.env.ORDER_ALERT_TO || '').split(',').map(x => x.trim().toLowerCase()).filter(isEmail).slice(0, 5);
const mailOn = () => !!(MAIL_KEY && MAIL_FROM);
const mailCfg = () => ({ on: mailOn(), provider: 'Resend', from: MAIL_FROM, replyTo: MAIL_REPLY, alerts: ALERT_TO.length });
const money = (c, cur = 'usd') => (cur === 'usd' ? '$' : cur.toUpperCase() + ' ') + (c / 100).toFixed(2);
const escH = v => String(v ?? '').replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
const TRACK = { USPS: 'https://tools.usps.com/go/TrackConfirmAction?tLabels=', UPS: 'https://www.ups.com/track?tracknum=', FedEx: 'https://www.fedex.com/fedextrack/?trknbr=', DHL: 'https://www.dhl.com/us-en/home/tracking/tracking-express.html?submit=1&tracking-id=' };
const trackUrl = (carrier, t) => TRACK[carrier] && t ? TRACK[carrier] + encodeURIComponent(t.replace(/\s+/g, '')) : '';
function priceRows(p) {
  const r = p.lines.map(l => [`${l.label} × ${l.qty}`, money(l.each * l.qty, p.currency)]);
  if (p.shipping) r.push(['Shipping', money(p.shipping, p.currency)]);
  else if (p.lines.length && !/files/i.test(p.lines[0].label)) r.push(['Shipping', 'Free']);
  if (p.tax) r.push([`Sales tax${p.taxState ? ' (' + p.taxState + ')' : ''}`, money(p.tax, p.currency)]);
  r.push(['Total', money(p.total, p.currency)]);
  return r;
}
// What each email says. Customer kinds: received, paid, files, printing, shipped, tracking, delivered, cancelled.
// Owner kinds: owner_new, owner_paid.
function mailBody(kind, o, x = {}) {
  const id = o.id, p = o.price, digital = o.spec.fulfil === 'digital', name = (o.spec.contact.name || '').split(' ')[0];
  const link = `${APP_URL}/?order=${id}`, n = `${o.cards} card${o.cards === 1 ? '' : 's'}`;
  const tr = trackUrl(o.carrier, o.tracking), h = o.spec.ship || {};
  const addr = digital ? '' : o.spec.shipEach ? `Each card ships to its holder (${o.spec.people.length} addresses)` : [h.name, h.company, h.line1, h.line2, `${h.city}, ${h.state} ${h.zip}`].filter(Boolean).join('\n');
  const M = {
    received: [`Order ${id} received`, `Thank you for your order. We have your ${n} and will email an invoice for ${money(p.total, p.currency)} shortly. ${digital ? 'Your print-ready files unlock as soon as it is paid.' : 'Printing starts once it is paid.'}`, true],
    paid: [`Payment received for order ${id}`, `Thank you. Payment of ${money(p.total, p.currency)} for your ${n} is in. ${digital ? '' : 'Your cards are now in the print queue. We will email you when they ship.'}`, true],
    files: [`Your card files are ready (order ${id})`, `Thank you. Payment of ${money(p.total, p.currency)} is in and your print-ready files are ready to download. Open your orders in Sentinel Keel and choose Download files.`, true],
    proofed: [`Your cards are approved for printing (order ${id})`, `We checked your ${n} and they are approved for printing. We will email you when they ship.`, false],
    printing: [`Your cards are being printed (order ${id})`, `Good news: your ${n} are being printed now. We will email you the tracking number when they ship.`, false],
    shipped: [`Your cards have shipped (order ${id})`, `Your ${n} are on the way${o.carrier && o.carrier !== 'Other' ? ' with ' + o.carrier : ''}.${o.tracking ? ' Tracking number: ' + o.tracking + '.' : ''}`, false],
    tracking: [`Tracking for order ${id}`, `Here is the tracking number for your ${n}${o.carrier && o.carrier !== 'Other' ? ' (' + o.carrier + ')' : ''}: ${o.tracking}.`, false],
    delivered: [`Order ${id} is complete`, digital ? `Your print-ready files are ready to download from your orders in Sentinel Keel.` : `Your order is marked as delivered. Thank you for ordering with Sentinel Keel.`, false],
    cancelled: [`Order ${id} cancelled`, `Your order ${id} has been cancelled.${o.paid_at ? ' If you paid, your refund follows the refund rules shown at purchase.' : ''} Reply to this email if this is a mistake.`, false],
    owner_new: [`New order ${id} · ${n} · ${money(p.total, p.currency)}`, `A new ${digital ? 'design-only' : 'printed'} order is in, to be paid by invoice. Send the invoice, then mark it paid in the Command Center.`, true],
    owner_paid: [`Paid order ${id} · ${n} · ${money(p.total, p.currency)}`, `A ${digital ? 'design-only' : 'printed'} order was paid by card.${digital ? ' The customer can download the files now.' : ' It is ready to print.'}`, true],
  }[kind];
  if (!M) throw new Error('mail kind ' + kind);
  const [subject, lead, showPrice] = M, owner = kind.startsWith('owner_');
  const rows = showPrice ? priceRows(p) : [];
  const facts = [['Order', id], ['Cards', String(o.cards)], ...(owner ? [['Customer', [o.spec.contact.name, o.spec.contact.email, o.spec.contact.phone].filter(Boolean).join(' · ')], ['Design', o.spec.design || o.spec.kind || '']] : [])].filter(f => f[1]);
  const hi = owner ? '' : `Hi${name ? ' ' + name : ''},`;
  const text = [hi, lead, '', ...facts.map(f => `${f[0]}: ${f[1]}`), ...(rows.length ? ['', ...rows.map(r => `${r[0]}: ${r[1]}`)] : []),
    ...(addr && (owner || ['received', 'paid', 'shipped'].includes(kind)) ? ['', 'Ship to:', addr] : []), ...(tr ? ['', 'Track it: ' + tr] : []),
    '', owner ? 'Open the Command Center to handle it.' : 'See your order: ' + link, '', '— Sentinel Keel · sentinelkeel.click'].filter((l, i) => i || l).join('\n');
  const td = 'padding:6px 0;border-bottom:1px solid #e6e9ee';
  const html = `<!doctype html><html><body style="margin:0;background:#f3f5f8;font-family:Arial,Helvetica,sans-serif;color:#1d232b">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f3f5f8;padding:24px 0"><tr><td align="center">
<table role="presentation" width="560" cellpadding="0" cellspacing="0" style="max-width:560px;width:100%;background:#ffffff;border-radius:12px;overflow:hidden">
<tr><td style="background:#0b0f14;padding:18px 24px;color:#ffd84a;font-weight:bold;font-size:18px;letter-spacing:2px">SENTINEL KEEL</td></tr>
<tr><td style="padding:24px">
${hi ? `<p style="margin:0 0 12px">${escH(hi)}</p>` : ''}<p style="margin:0 0 16px;font-size:16px;line-height:1.5">${escH(lead)}</p>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="font-size:14px">${facts.map(f => `<tr><td style="${td};color:#5b6573">${escH(f[0])}</td><td style="${td};text-align:right">${escH(f[1])}</td></tr>`).join('')}</table>
${rows.length ? `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="font-size:14px;margin-top:16px">${rows.map((r, i) => `<tr><td style="${td}${i === rows.length - 1 ? ';font-weight:bold;border:0' : ''}">${escH(r[0])}</td><td style="${td};text-align:right${i === rows.length - 1 ? ';font-weight:bold;border:0' : ''}">${escH(r[1])}</td></tr>`).join('')}</table>` : ''}
${addr && (owner || ['received', 'paid', 'shipped'].includes(kind)) ? `<p style="margin:16px 0 0;font-size:14px;line-height:1.5"><b>Ship to</b><br>${escH(addr).replace(/\n/g, '<br>')}</p>` : ''}
${tr ? `<p style="margin:20px 0 0"><a href="${escH(tr)}" style="background:#ffd84a;color:#0b0f14;padding:12px 18px;border-radius:8px;text-decoration:none;font-weight:bold">Track your package</a></p>` : ''}
${owner ? '' : `<p style="margin:20px 0 0"><a href="${escH(link)}" style="color:#0b5cad">See your order</a></p>`}
</td></tr><tr><td style="padding:16px 24px;background:#f7f8fa;color:#6b7480;font-size:12px">Sentinel Keel · <a href="${escH(APP_URL)}" style="color:#6b7480">sentinelkeel.click</a>${owner ? '' : ' · Reply to this email with any question about your order.'}</td></tr>
</table></td></tr></table></body></html>`;
  return { subject, text, html };
}
// Queue the emails for an order event. dedupe keeps one email per order and step, even if a step is repeated.
async function orderMail(o, ev, x = {}) {
  const cust = o.spec?.contact?.email, digital = o.spec.fulfil === 'digital', out = [];
  const add = (kind, to, key) => out.push({ kind, to, key });
  if (ev === 'placed') { add('received', cust, 'received'); for (const a of ALERT_TO) add('owner_new', a, 'owner_new:' + a); }
  else if (ev === 'paid') {
    add(digital ? 'files' : 'paid', cust, 'paid');
    if (x.by !== 'owner') for (const a of ALERT_TO) add('owner_paid', a, 'owner_paid:' + a);
  } else if (ev === 'status') {
    if (['proofed', 'printing', 'shipped', 'cancelled'].includes(x.status) || (x.status === 'delivered' && !digital)) add(x.status, cust, x.status);
  } else if (ev === 'tracking') add('tracking', cust, 'trk:' + o.tracking);
  for (const m of out) if (m.to && isEmail(m.to)) await queueMail(o, m.kind, m.to, `${o.id}:${m.key}`);
}
async function queueMail(o, kind, to, dedupe) {
  const b = mailBody(kind, o);
  const r = await pool.query(`insert into mail_out(dedupe, order_id, kind, to_addr, subject, body_text, body_html, status)
      values ($1,$2,$3,$4,$5,$6,$7,$8) on conflict (dedupe) do nothing returning id`,
    [dedupe, o.id, kind, to, b.subject, b.text, b.html, mailOn() ? 'queued' : 'off']);
  if (r.rows[0] && mailOn()) sendMail(r.rows[0].id).catch(e => console.error('mail', e));
  return r.rows[0]?.id || null;
}
async function sendMail(id) {
  const m = (await pool.query(`update mail_out set tries = tries + 1, next_at = now() + interval '10 minutes'
      where id = $1 and status = 'queued' and next_at <= now() returning *`, [id])).rows[0];
  if (!m) return null;
  let err = '';
  try {
    const r = await fetch(MAIL_API + '/emails', {
      method: 'POST', headers: { Authorization: 'Bearer ' + MAIL_KEY, 'Content-Type': 'application/json', 'Idempotency-Key': 'sk-mail-' + m.id },
      body: JSON.stringify({ from: MAIL_FROM, to: [m.to_addr], subject: m.subject, text: m.body_text, html: m.body_html, ...(MAIL_REPLY ? { reply_to: MAIL_REPLY } : {}) }),
    });
    if (!r.ok) { const j = await r.json().catch(() => ({})); err = `${r.status} ${String(j.message || j.name || '').slice(0, 150)}`; }
  } catch (e) { err = String(e.message || e).slice(0, 150); }
  if (!err) { await pool.query(`update mail_out set status = 'sent', sent_at = now(), last_error = '' where id = $1`, [m.id]); return true; }
  const giveUp = m.tries >= 6 || /^4(0[0-3]|22)\b/.test(err);
  await pool.query(`update mail_out set status = $2, last_error = $3, next_at = now() + make_interval(mins => $4) where id = $1`,
    [m.id, giveUp ? 'failed' : 'queued', err, 2 ** m.tries]);
  console.error(`mail ${m.id} ${m.kind}: ${err}`);
  return false;
}
const mailOut = m => ({ id: String(m.id), order_id: m.order_id, kind: m.kind, to: m.to_addr, subject: m.subject, status: m.status, tries: m.tries, error: m.last_error, created_at: m.created_at, sent_at: m.sent_at });

function countPages(buf) { const m = buf.toString('latin1').match(/\/Type\s*\/Page(?![s\w])/g); return m ? m.length : 0; }
function readRaw(req, max) {
  return new Promise((resolve, reject) => {
    let size = 0; const parts = [];
    req.on('data', c => { if (size > max) return; size += c.length; if (size > max) { parts.length = 0; reject(new HttpError(413, 'too_large')); } else parts.push(c); });
    req.on('end', () => resolve(Buffer.concat(parts)));
    req.on('error', reject);
  });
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
  if (status === 413) res.setHeader('Connection', 'close'); // don't keep reading an oversized upload
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(s) });
  res.end(s);
}
function readJson(req, max = MAX_BODY) {
  return new Promise((resolve, reject) => {
    let size = 0; const parts = [];
    req.on('data', c => { if (size > max) return; size += c.length; if (size > max) { parts.length = 0; reject(new HttpError(413, 'too_large')); } else parts.push(c); });
    req.on('end', () => {
      if (!parts.length) return resolve({});
      try { const v = JSON.parse(Buffer.concat(parts).toString('utf8')); resolve(isObj(v) ? v : {}); }
      catch { reject(bad('bad_json')); }
    });
    req.on('error', reject);
  });
}
// The client address: the last public entry of X-Forwarded-For (our proxy appends the real
// address; anything to its left was sent by the client and can be made up).
const privIp = ip => /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::1$|f[cd][0-9a-f]{2}:|fe80:|::ffff:(10|127|192\.168)\.)/i.test(ip);
function ipOf(req) {
  const parts = (req.headers['x-forwarded-for'] || '').split(',').map(x => x.trim()).filter(Boolean);
  for (let i = parts.length - 1; i >= 0; i--) if (!privIp(parts[i])) return parts[i].slice(0, 64);
  return parts[0] || req.socket.remoteAddress || '';
}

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
    if (!(await settings()).signupsOpen) throw new HttpError(403, 'signups_closed');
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
    secLog('register', id, ip, req.headers['x-device']);
    return { status: 201, body: { token: await newSession(id, req.headers['x-device']), rev: 1 } };
  },

  'POST /v1/login': async ({ body, req, ip }) => {
    const id = normId(body.id);
    if (!validId(id) || !isHex64(body.auth)) throw bad();
    if (limited('ip|' + ip, guarded() ? 10 : 60, 900e3)) throw new HttpError(429, 'slow_down');
    if ((buckets.get('id|' + id)?.n || 0) >= 10 && buckets.get('id|' + id).reset > Date.now()) throw new HttpError(429, 'slow_down');
    const r = await pool.query('select auth_hash, meta, vault, rev, suspended_at from accounts where id = $1', [id]);
    const row = r.rows[0];
    const ok = scryptCheck(body.auth, row ? row.auth_hash : DUMMY) && !!row;
    if (!ok) {
      noteFail(ip);
      if (row) {
        const locked = limited('id|' + id, 10, 900e3) || buckets.get('id|' + id).n >= 10;
        secLog(locked ? 'lockout' : 'login_fail', id, ip, locked ? 'too many wrong passwords: paused 15 minutes' : 'wrong password');
      }
      throw new HttpError(401, 'wrong');
    }
    clearLimit('id|' + id);
    if (row.suspended_at) throw new HttpError(403, 'suspended');
    await pool.query('update accounts set last_login = now() where id = $1', [id]);
    secLog('login', id, ip, req.headers['x-device']);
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
    const r = await pool.query('select dek_hash, meta, vault, rev, suspended_at from accounts where id = $1', [id]);
    const row = r.rows[0];
    const ok = row && crypto.timingSafeEqual(Buffer.from(row.dek_hash, 'hex'), Buffer.from(sha(body.dek), 'hex'));
    if (!ok) { noteFail(ip); if (row) secLog('recover_fail', id, ip, 'recovery proof did not match'); throw new HttpError(401, 'wrong'); }
    if (row.suspended_at) throw new HttpError(403, 'suspended');
    secLog('recover', id, ip, req.headers['x-device']);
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
  'PUT /v1/account': async ({ user, body, ip }) => {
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
        secLog('password', r.rows[0].id, ip, 'password changed: other devices signed out');
      }
      if (newId && newId !== user.id) {
        await pool.query('update sec_events set account_id = $2 where account_id = $1', [user.id, newId]);
        secLog('rename', newId, ip, 'sign-in name changed');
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

  'POST /v1/logout-all': async ({ user, ip }) => {
    await pool.query('delete from sessions where account_id = $1', [user.id]);
    secLog('signout_all', user.id, ip, 'signed out everywhere');
    return { ok: true };
  },

  'POST /v1/delete': async ({ user, body, ip }) => {
    if (!isHex64(body.auth)) throw bad();
    const r = await pool.query('select auth_hash from accounts where id = $1', [user.id]);
    if (!r.rows[0] || !scryptCheck(body.auth, r.rows[0].auth_hash)) throw new HttpError(401, 'wrong');
    await pool.query('delete from accounts where id = $1', [user.id]);
    await pool.query('delete from sec_events where account_id = $1', [user.id]);
    secLog('delete', null, ip, 'an account was deleted by its owner');
    return { ok: true };
  },

  // The signed-in person's own recent security activity, and their devices.
  'GET /v1/me/security': async ({ user }) => {
    const ev = await pool.query(`select kind, at, ip, detail from sec_events where account_id = $1 order by at desc limit 30`, [user.id]);
    const ss = await pool.query(`select created_at, device, token_hash = $2 as current from sessions where account_id = $1 and expires_at > now() order by created_at desc limit 20`, [user.id, user.th]);
    return { events: ev.rows.map(e => ({ ...e, ip: maskIp(e.ip) })), sessions: ss.rows };
  },

  // Public: the owner's notice for the app's banner, and whether new sign-ups are open.
  'GET /v1/notice': async () => {
    const st = await settings();
    return { notice: st.notice.on && st.notice.text ? { text: st.notice.text, level: st.notice.level } : null, signupsOpen: st.signupsOpen,
      freeExports: st.freeExports, presentWm: st.presentWm };
  },

  // The signed-in customer's plan and email choices.
  'GET /v1/me': async ({ user }) => {
    const r = await pool.query('select id, flags from accounts where id = $1', [user.id]);
    const f = r.rows[0]?.flags || {};
    return { id: user.id, pro: f.pro === true, news: f.news === true, email: user.id.includes('@') };
  },
  'PUT /v1/me': async ({ user, body }) => {
    if (typeof body.news !== 'boolean') throw bad();
    await pool.query(`update accounts set flags = flags || $2::jsonb where id = $1`, [user.id, JSON.stringify({ news: body.news, news_at: new Date().toISOString() })]);
    return { ok: true, news: body.news };
  },


  /* ----- printed card orders ----- */
  'GET /v1/pricing': async () => {
    const P = await pricing();
    return { ...P, payments: STRIPE_KEY ? 'card' : 'invoice' };
  },

  'POST /v1/orders': async ({ user, body }) => {
    const P = await pricing();
    if (!P.open) throw new HttpError(403, 'orders_closed');
    if (limited('order|' + user.id, 20, 3600e3)) throw new HttpError(429, 'slow_down');
    const spec = cleanSpec(body.spec, P.maxCards);
    if (spec.fulfil === 'digital' && P.tax?.mode === 'rates' && Object.keys(P.tax.rates || {}).length && !spec.contact.state) throw bad('state');
    const n = spec.people.reduce((t, p) => t + (p.qty || 1), 0), designs = spec.people.length;
    const previews = (Array.isArray(body.previews) ? body.previews : []).slice(0, designs)
      .map(v => typeof v === 'string' && v.length < 60000 && /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(v) ? v : null);
    const price = quote(spec, n, P);
    const id = newOrderId();
    await pool.query(`insert into orders(id, account_id, status, spec, price, cards, previews, history) values ($1,$2,'draft',$3,$4,$5,$6,$7)`,
      [id, user.id, spec, price, n, JSON.stringify(previews), JSON.stringify([{ at: new Date().toISOString(), status: 'draft', by: 'customer' }])]);
    return { status: 201, body: { id, price, pages: designs * spec.sides } };
  },

  // Body: the print-ready PDF itself (application/pdf), one page per card side.
  'PUT /v1/orders/file': async ({ user, query, raw }) => {
    const id = String(query.get('id') || '');
    const o = (await pool.query('select * from orders where id = $1 and account_id = $2', [id, user.id])).rows[0];
    if (!o) throw new HttpError(404, 'no_order');
    if (o.status !== 'draft') throw new HttpError(409, 'not_draft');
    if (raw.length < 100 || raw.subarray(0, 5).toString('latin1') !== '%PDF-') throw bad('not_pdf');
    const pages = countPages(raw);
    const want = o.spec.people.length * o.spec.sides; // one page per design side; copies are in spec.people[].qty
    if (pages !== want) throw new HttpError(400, 'pages', { want, got: pages });
    let status = 'new', pay = 'invoice', url = null, sessionId = null;
    if (STRIPE_KEY) {
      const cs = await checkout(o);
      status = 'pay'; pay = 'card'; url = cs.url; sessionId = cs.id;
    }
    await pool.query(`update orders set file = $2, file_pages = $3, status = $4, pay = $5, stripe_session = $6, updated_at = now(),
        history = history || $7::jsonb where id = $1`,
      [id, raw, pages, status, pay, sessionId, JSON.stringify([{ at: new Date().toISOString(), status, by: 'customer' }])]);
    console.log(`order ${id}: ${o.cards} card(s), ${o.price.total} cents, ${pay}`);
    if (status === 'new') orderMail({ ...o, status }, 'placed').catch(e => console.error('mail', e));
    return { id, status, pay, url };
  },

  'POST /v1/orders/confirm': async ({ user, body }) => {
    let o = (await pool.query('select * from orders where id = $1 and account_id = $2', [String(body.id || ''), user.id])).rows[0];
    if (!o) throw new HttpError(404, 'no_order');
    if (o.status === 'pay') o = await refreshPaid(o);
    if (o.status === 'pay' && STRIPE_KEY && o.stripe_session && body.retry) {
      const cs = await stripe('GET', '/checkout/sessions/' + encodeURIComponent(o.stripe_session));
      return { order: pubOrder(o), url: cs.status === 'open' ? cs.url : null };
    }
    return { order: pubOrder(o) };
  },

  'GET /v1/orders': async ({ user }) => {
    const r = await pool.query(`select id, status, cards, price, pay, paid_at, tracking, carrier, created_at, updated_at, spec, file_pages
      from orders where account_id = $1 and status <> 'draft' order by created_at desc limit 100`, [user.id]);
    return { orders: r.rows.map(pubOrder) };
  },

  // Design-only orders: the customer downloads the print-ready PDF once it is paid.
  'GET /v1/orders/file': async ({ user, query }) => {
    const r = await pool.query(`select file, status, spec->>'fulfil' as fulfil from orders where id = $1 and account_id = $2`, [String(query.get('id') || ''), user.id]);
    const o = r.rows[0];
    if (!o) throw new HttpError(404, 'no_order');
    if (o.fulfil !== 'digital' || o.status !== 'delivered') throw new HttpError(409, 'not_ready');
    if (!o.file) throw new HttpError(404, 'no_file');
    return { pdf: o.file };
  },

  /* ----- collection links: each card holder fills in their own details ----- */
  // The holder's browser encrypts the entry to the link owner's public key, so this server stores only sealed data.
  'POST /v1/collects': async ({ user, body }) => {
    if (limited('collect|' + user.id, 30, 3600e3)) throw new HttpError(429, 'slow_down');
    const n = Number((await pool.query('select count(*) from collects where account_id = $1 and expires_at > now()', [user.id])).rows[0].count);
    if (n >= 20) throw new HttpError(409, 'too_many_links');
    const info = cleanCollect(body), pub = cleanPub(body.pub);
    const days = Math.min(Math.max(parseInt(body.days, 10) || 14, 1), 90), max = Math.min(Math.max(parseInt(body.max, 10) || 50, 1), 500);
    const id = crypto.randomBytes(9).toString('base64url');
    await pool.query(`insert into collects(id, account_id, info, pub, max_subs, expires_at) values ($1,$2,$3,$4,$5, now() + ($6 || ' days')::interval)`, [id, user.id, info, pub, max, String(days)]);
    return { status: 201, body: { id, expires_at: new Date(Date.now() + days * 864e5).toISOString() } };
  },
  'GET /v1/collects': async ({ user }) => {
    const r = await pool.query(`select c.id, c.info->>'title' as title, c.open, c.max_subs, c.expires_at, c.created_at, count(s.id)::int as entries
      from collects c left join collect_subs s on s.collect_id = c.id where c.account_id = $1 group by c.id order by c.created_at desc`, [user.id]);
    return { links: r.rows };
  },
  'POST /v1/collects/update': async ({ user, body }) => {
    const r = await pool.query('update collects set open = $3 where id = $1 and account_id = $2 returning id, open', [String(body.id || ''), user.id, body.open !== false]);
    if (!r.rows[0]) throw new HttpError(404, 'no_link');
    return r.rows[0];
  },
  'POST /v1/collects/delete': async ({ user, body }) => {
    const r = await pool.query('delete from collects where id = $1 and account_id = $2', [String(body.id || ''), user.id]);
    if (!r.rowCount) throw new HttpError(404, 'no_link');
    return { ok: true };
  },
  'GET /v1/collects/entries': async ({ user, query }) => {
    const c = (await pool.query('select id from collects where id = $1 and account_id = $2', [String(query.get('id') || ''), user.id])).rows[0];
    if (!c) throw new HttpError(404, 'no_link');
    const r = await pool.query('select id::text, sealed, created_at from collect_subs where collect_id = $1 order by id limit 500', [c.id]);
    return { entries: r.rows };
  },
  // after the owner has imported entries into their encrypted vault, the copies here are deleted
  'POST /v1/collects/entries/delete': async ({ user, body }) => {
    const ids = (Array.isArray(body.ids) ? body.ids : []).slice(0, 500).map(x => String(x)).filter(x => /^\d{1,18}$/.test(x));
    const r = await pool.query(`delete from collect_subs s using collects c where s.collect_id = c.id and c.id = $1 and c.account_id = $2 and s.id::text = any($3)`, [String(body.id || ''), user.id, ids]);
    return { deleted: r.rowCount };
  },
  'GET /v1/collect': async ({ query }) => {
    const c = (await pool.query(`select c.*, (select count(*) from collect_subs s where s.collect_id = c.id)::int as n from collects c where c.id = $1`, [String(query.get('id') || '')])).rows[0];
    if (!c) throw new HttpError(404, 'no_link');
    const open = c.open && new Date(c.expires_at) > new Date() && c.n < c.max_subs;
    return { id: c.id, ...c.info, pub: c.pub, open, why: open ? '' : !c.open ? 'closed' : c.n >= c.max_subs ? 'full' : 'expired' };
  },
  'POST /v1/collect/submit': async ({ body, ip }) => {
    if (limited('csub|' + ip, 20, 3600e3)) throw new HttpError(429, 'slow_down');
    const c = (await pool.query(`select c.*, (select count(*) from collect_subs s where s.collect_id = c.id)::int as n from collects c where c.id = $1`, [String(body.id || '')])).rows[0];
    if (!c) throw new HttpError(404, 'no_link');
    if (!c.open || new Date(c.expires_at) <= new Date()) throw new HttpError(410, 'closed');
    if (c.n >= c.max_subs) throw new HttpError(410, 'full');
    const x = isObj(body.sealed) ? body.sealed : {};
    if (!/^[A-Za-z0-9+/=]{300,700}$/.test(x.k || '') || !/^[A-Za-z0-9+/=]{16,24}$/.test(x.iv || '') || typeof x.c !== 'string' || !/^[A-Za-z0-9+/=]+$/.test(x.c) || x.c.length > 3e6) throw bad('sealed');
    await pool.query('insert into collect_subs(collect_id, sealed) values ($1, $2)', [c.id, { k: x.k, iv: x.iv, c: x.c }]);
    return { status: 201, body: { ok: true } };
  },

  'POST /v1/orders/cancel': async ({ user, body }) => {
    const r = await pool.query(`update orders set status = 'cancelled', file = null, updated_at = now(),
        history = history || $3::jsonb where id = $1 and account_id = $2 and status in ('draft','pay') returning id`,
      [String(body.id || ''), user.id, JSON.stringify([{ at: new Date().toISOString(), status: 'cancelled', by: 'customer' }])]);
    if (!r.rowCount) throw new HttpError(409, 'cannot_cancel');
    return { ok: true };
  },

  /* ----- owner (Command Center) routes: Authorization: Bearer ADMIN_TOKEN, server to server ----- */
  // What the owner sees: sign-in names, account names, dates, sizes and device counts.
  // Never badges, photos or settings: those are encrypted and the server cannot read them.
  'GET /v1/admin/overview': async () => {
    const q = (sql) => pool.query(sql).then(r => r.rows[0]);
    const t = await q(`select count(*)::int as accounts,
        count(*) filter (where created_at > now() - interval '1 day')::int as new1,
        count(*) filter (where created_at > now() - interval '7 days')::int as new7,
        count(*) filter (where created_at > now() - interval '30 days')::int as new30,
        count(*) filter (where greatest(last_login, updated_at) > now() - interval '7 days')::int as active7,
        count(*) filter (where greatest(last_login, updated_at) > now() - interval '30 days')::int as active30,
        count(*) filter (where suspended_at is not null)::int as suspended,
        coalesce(sum(octet_length(vault::text)), 0)::bigint as bytes
      from accounts`);
    const s = await q(`select count(*)::int as sessions, count(distinct account_id)::int as signed_in from sessions where expires_at > now()`);
    const days = (await pool.query(`select to_char(d, 'YYYY-MM-DD') as day, count(a.id)::int as n
        from generate_series(current_date - 29, current_date, interval '1 day') d
        left join accounts a on a.created_at::date = d::date group by d order by d`)).rows;
    return { ...t, bytes: Number(t.bytes), ...s, days, settings: await settings() };
  },

  'GET /v1/admin/accounts': async ({ query }) => {
    const term = String(query.get('q') || '').toLowerCase().slice(0, 120);
    const sort = { spent: 'spent desc, created_at desc', newest: 'created_at desc', active: 'greatest(last_login, updated_at) desc nulls last', largest: 'octet_length(vault::text) desc', name: 'id asc' }[query.get('sort')] || 'created_at desc';
    const limit = Math.min(Math.max(parseInt(query.get('limit'), 10) || 100, 1), 500);
    const r = await pool.query(`select a.id, a.meta->'acct'->>'shown' as shown, a.meta->'acct'->>'name' as name,
        a.created_at, a.updated_at, a.last_login, a.suspended_at, a.rev,
        coalesce((a.flags->>'pro')::boolean, false) as pro, coalesce((a.flags->>'news')::boolean, false) as news, a.flags->>'note' as note,
        (select count(*)::int from orders o where o.account_id = a.id and ${SOLD}) as orders,
        (select coalesce(sum((o.price->>'total')::int), 0)::int from orders o where o.account_id = a.id and ${SOLD}) as spent,
        octet_length(a.vault::text)::int as bytes,
        (select count(*)::int from sessions s where s.account_id = a.id and s.expires_at > now()) as devices,
        (select count(*)::int from jsonb_array_elements(case when jsonb_typeof(a.meta->'codes') = 'array' then a.meta->'codes' else '[]'::jsonb end) c where (c->>'used') is not null and c->>'used' not in ('0','false')) as codes_used
      from accounts a
      where ($1 = '' or a.id like '%' || $1 || '%' or lower(coalesce(a.meta->'acct'->>'name', '')) like '%' || $1 || '%')
        and ($3 = '' or ($3 = 'pro' and a.flags->>'pro' = 'true') or ($3 = 'paused' and a.suspended_at is not null)
             or ($3 = 'buyers' and exists (select 1 from orders o where o.account_id = a.id and ${SOLD})) or ($3 = 'news' and a.flags->>'news' = 'true'))
      order by ${sort} limit $2`, [term, limit, ['pro', 'paused', 'buyers', 'news'].includes(query.get('filter')) ? query.get('filter') : '']);
    const total = (await pool.query('select count(*)::int as n from accounts')).rows[0].n;
    return { total, accounts: r.rows };
  },

  'POST /v1/admin/account': async ({ body }) => {
    const id = normId(body.id);
    if (!validId(id)) throw bad('bad_id');
    const act = body.action;
    let r;
    if (act === 'suspend') {
      r = await pool.query('update accounts set suspended_at = now() where id = $1 and suspended_at is null', [id]);
      await pool.query('delete from sessions where account_id = $1', [id]);
    } else if (act === 'resume') {
      r = await pool.query('update accounts set suspended_at = null where id = $1', [id]);
    } else if (act === 'signout') {
      r = await pool.query('select 1 from accounts where id = $1', [id]);
      await pool.query('delete from sessions where account_id = $1', [id]);
    } else if (act === 'flags') {
      const f = {};
      if (typeof body.pro === 'boolean') f.pro = body.pro;
      if (body.note !== undefined) f.note = String(body.note || '').replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, 500);
      if (!Object.keys(f).length) throw bad('nothing');
      r = await pool.query(`update accounts set flags = flags || $2::jsonb where id = $1`, [id, JSON.stringify(f)]);
    } else if (act === 'delete') {
      if (normId(body.confirm) !== id) throw bad('confirm');
      r = await pool.query('delete from accounts where id = $1', [id]);
    } else throw bad('action');
    if (!r.rowCount && act !== 'suspend') throw new HttpError(404, 'no_account');
    console.log(`owner: ${act} ${id}`);
    return { ok: true };
  },

  // One customer: account facts, plan, note and their orders (no badge data: that is encrypted).
  'GET /v1/admin/account': async ({ query }) => {
    const id = normId(query.get('id'));
    const a = (await pool.query(`select id, meta->'acct'->>'shown' as shown, meta->'acct'->>'name' as name, created_at, updated_at, last_login, suspended_at,
        octet_length(vault::text)::int as bytes, flags,
        (select count(*)::int from sessions s where s.account_id = accounts.id and s.expires_at > now()) as devices
      from accounts where id = $1`, [id])).rows[0];
    if (!a) throw new HttpError(404, 'no_account');
    const orders = (await pool.query(`select id, status, cards, price->>'total' as total, pay, paid_at, created_at, coalesce(spec->>'fulfil','print') as fulfil
      from orders where account_id = $1 and status <> 'draft' order by created_at desc limit 100`, [id])).rows.map(o => ({ ...o, total: Number(o.total) || 0 }));
    const f = a.flags || {};
    return { account: { ...a, flags: undefined, pro: f.pro === true, news: f.news === true, note: f.note || '', email: a.id.includes('@') ? a.id : '' },
      orders, spent: orders.filter(o => SOLD_ST.includes(o.status)).reduce((t, o) => t + o.total, 0) };
  },

  // Sales from card orders. "Sold" means paid by card, or accepted on invoice, and not cancelled.
  'GET /v1/admin/sales': async ({ query }) => {
    const days = [7, 30, 90, 365].includes(Number(query.get('days'))) ? Number(query.get('days')) : 30;
    const since = `now() - interval '${days} days'`;
    const one = (sql, v = []) => pool.query(sql, v).then(r => r.rows[0]);
    const t = await one(`select count(*)::int as orders, coalesce(sum((price->>'total')::int),0)::bigint as revenue, coalesce(sum(cards),0)::int as cards,
        count(distinct account_id)::int as customers,
        count(*) filter (where coalesce(spec->>'fulfil','print') = 'digital')::int as dig_orders,
        coalesce(sum((price->>'total')::int) filter (where coalesce(spec->>'fulfil','print') = 'digital'),0)::bigint as dig_revenue,
        coalesce(sum((price->>'shipping')::int),0)::bigint as shipping
      from orders where ${SOLD} and created_at > ${since}`);
    const prev = await one(`select coalesce(sum((price->>'total')::int),0)::bigint as revenue, count(*)::int as orders from orders
      where ${SOLD} and created_at > now() - interval '${days * 2} days' and created_at <= ${since}`);
    const all = await one(`select coalesce(sum((price->>'total')::int),0)::bigint as revenue, count(*)::int as orders from orders where ${SOLD}`);
    const owed = await one(`select coalesce(sum((price->>'total')::int),0)::bigint as amount, count(*)::int as n from orders where ${SOLD} and pay = 'invoice' and paid_at is null`);
    const unpaid = await one(`select count(*)::int as n, coalesce(sum((price->>'total')::int),0)::bigint as amount from orders where status = 'pay' and created_at > ${since}`);
    const cancelled = await one(`select count(*)::int as n from orders where status = 'cancelled' and created_at > ${since}`);
    const series = (await pool.query(`select to_char(d, 'YYYY-MM-DD') as day, coalesce(sum((o.price->>'total')::int),0)::int as revenue, count(o.id)::int as orders
        from generate_series(current_date - ${days - 1}, current_date, interval '1 day') d
        left join orders o on o.created_at::date = d::date and ${SOLD.replace(/status/g, 'o.status')}
        group by d order by d`)).rows;
    const top = (await pool.query(`select account_id as id, count(*)::int as orders, sum((price->>'total')::int)::int as spent, sum(cards)::int as cards, max(created_at) as last
        from orders where ${SOLD} and account_id is not null group by account_id order by spent desc limit 10`)).rows;
    const kinds = (await pool.query(`select coalesce(spec->>'kind','other') as kind, count(*)::int as orders, sum(cards)::int as cards, sum((price->>'total')::int)::int as revenue
        from orders where ${SOLD} and created_at > ${since} group by 1 order by revenue desc`)).rows;
    const accts = await one(`select count(*)::int as n, count(*) filter (where created_at > ${since})::int as new from accounts`);
    const buyers = await one(`select count(distinct account_id)::int as n from orders where ${SOLD}`);
    const N = x => Number(x) || 0;
    return { days, revenue: N(t.revenue), orders: t.orders, cards: t.cards, customers: t.customers, shipping: N(t.shipping),
      digital: { orders: t.dig_orders, revenue: N(t.dig_revenue) }, print: { orders: t.orders - t.dig_orders, revenue: N(t.revenue) - N(t.dig_revenue) },
      aov: t.orders ? Math.round(N(t.revenue) / t.orders) : 0, prev: { revenue: N(prev.revenue), orders: prev.orders },
      allTime: { revenue: N(all.revenue), orders: all.orders }, owed: { amount: N(owed.amount), orders: owed.n },
      abandoned: { orders: unpaid.n, amount: N(unpaid.amount) }, cancelled: cancelled.n, series, top, kinds,
      accounts: accts.n, newAccounts: accts.new, buyers: buyers.n, conversion: accts.n ? buyers.n / accts.n : 0,
      payments: STRIPE_KEY ? 'card' : 'invoice' };
  },

  // Who an email can go to. Only accounts that sign in with an email address have one.
  'GET /v1/admin/recipients': async ({ query }) => {
    const g = String(query.get('group') || 'all');
    const where = { all: '', news: `and flags->>'news' = 'true'`, pro: `and flags->>'pro' = 'true'`,
      buyers: `and exists (select 1 from orders o where o.account_id = accounts.id and ${SOLD.replace(/status/g, 'o.status')})`,
      inactive: `and greatest(last_login, updated_at) < now() - interval '30 days'` }[g];
    if (where === undefined) throw bad('group');
    const r = await pool.query(`select id as email, meta->'acct'->>'name' as name from accounts
      where id like '%@%' and suspended_at is null ${where} order by created_at limit 5000`);
    const noEmail = (await pool.query(`select count(*)::int as n from accounts where id not like '%@%' and suspended_at is null`)).rows[0].n;
    return { group: g, recipients: r.rows, noEmail };
  },

  'PUT /v1/admin/settings': async ({ body }) => {
    const cur = await settings();
    const next = { ...cur };
    if (body.notice !== undefined) {
      const n = isObj(body.notice) ? body.notice : {};
      const text = String(n.text || '').replace(/\s+/g, ' ').trim().slice(0, 280);
      next.notice = { on: n.on === true && !!text, text, level: ['info', 'warn'].includes(n.level) ? n.level : 'info' };
    }
    if (body.signupsOpen !== undefined) next.signupsOpen = body.signupsOpen !== false;
    if (body.freeExports !== undefined) { const n = Number(body.freeExports); if (!Number.isInteger(n) || n < 0 || n > 100) throw bad('freeExports'); next.freeExports = n; }
    if (body.presentWm !== undefined) next.presentWm = body.presentWm !== false;
    await pool.query(`insert into settings(key, value) values ('owner', $1) on conflict (key) do update set value = excluded.value`, [next]);
    settingsCache = null;
    return { settings: await settings() };
  },

  'GET /v1/admin/orders': async ({ query }) => {
    const st = String(query.get('status') || '');
    const term = String(query.get('q') || '').toLowerCase().slice(0, 120);
    // Card payments are confirmed when the customer returns; catch the ones who closed the tab.
    if (STRIPE_KEY) {
      const waiting = (await pool.query(`select * from orders where status = 'pay' and updated_at > now() - interval '2 days' order by updated_at desc limit 10`)).rows;
      for (const o of waiting) await refreshPaid(o).catch(() => {});
    }
    const r = await pool.query(`select id, account_id, status, cards, price, pay, paid_at, tracking, carrier, created_at, updated_at,
        spec->'contact' as contact, spec->'ship' as ship, spec->>'design' as design, spec->>'kind' as kind, spec->'sides' as sides, coalesce(spec->>'fulfil', 'print') as fulfil, coalesce((spec->>'shipEach')::boolean, false) as ship_each,
        file is not null as has_file
      from orders
      where status <> 'draft' and ($1 = '' or status = $1)
        and ($2 = '' or lower(id) like '%' || $2 || '%' or lower(spec->'contact'->>'email') like '%' || $2 || '%'
             or lower(spec->'ship'->>'name') like '%' || $2 || '%' or lower(coalesce(spec->'ship'->>'company','')) like '%' || $2 || '%')
      order by created_at desc limit 300`, [STATUSES.includes(st) ? st : '', term]);
    const c = (await pool.query(`select status, count(*)::int as n from orders where status <> 'draft' group by status`)).rows;
    const m = (await pool.query(`select coalesce(sum((price->>'total')::int), 0)::bigint as revenue30, count(*)::int as orders30, coalesce(sum(cards),0)::int as cards30,
        coalesce(sum(coalesce((price->>'tax')::int, 0)), 0)::bigint as tax30
      from orders where paid_at > now() - interval '30 days' or (pay = 'invoice' and status not in ('draft','cancelled') and created_at > now() - interval '30 days')`)).rows[0];
    return { orders: r.rows, counts: Object.fromEntries(c.map(x => [x.status, x.n])), revenue30: Number(m.revenue30), tax30: Number(m.tax30), orders30: m.orders30, cards30: m.cards30, payments: STRIPE_KEY ? 'card' : 'invoice', email: mailCfg() };
  },

  'GET /v1/admin/order': async ({ query }) => {
    let o = (await pool.query('select * from orders where id = $1', [String(query.get('id') || '')])).rows[0];
    if (!o) throw new HttpError(404, 'no_order');
    if (o.status === 'pay') o = await refreshPaid(o).catch(() => o);
    const { file, ...rest } = o;
    const mail = (await pool.query(`select * from mail_out where order_id = $1 order by id`, [o.id])).rows.map(mailOut);
    return { order: { ...rest, has_file: !!file, file_bytes: file ? file.length : 0 }, mail, email: mailCfg() };
  },

  // The print-ready PDF, as stored (binary).
  'GET /v1/admin/order/file': async ({ query }) => {
    const r = await pool.query('select file from orders where id = $1', [String(query.get('id') || '')]);
    if (!r.rows[0]?.file) throw new HttpError(404, 'no_file');
    return { pdf: r.rows[0].file };
  },

  'POST /v1/admin/order': async ({ body }) => {
    const o = (await pool.query('select * from orders where id = $1', [String(body.id || '')])).rows[0];
    if (!o) throw new HttpError(404, 'no_order');
    // markPaid on its own: the order is paid outside Stripe (Cash App via watchkeel.shop). Same step as a card payment;
    // safe to repeat (an order that is already paid is returned unchanged, and the note is not added twice).
    if (body.markPaid === true && body.status === undefined) {
      let cur = o;
      if (cur.status === 'pay') cur = await refreshPaid(cur).catch(() => cur); // paid by card meanwhile? keep that
      if (cur.status === 'draft' || cur.status === 'cancelled') throw new HttpError(409, cur.status === 'draft' ? 'not_placed' : 'cancelled');
      const ev = { by: 'owner', paid: 'marked by owner', ...(body.note !== undefined ? { note: str(body.note, 300) } : {}) };
      const wasPay = cur.status === 'pay';
      const done = await markPaid(cur, ev);
      if (done && wasPay && cur.stripe_session && STRIPE_KEY) // close the card checkout so the customer cannot pay twice
        stripe('POST', '/checkout/sessions/' + encodeURIComponent(cur.stripe_session) + '/expire').catch(() => {});
      const row = done || (await pool.query('select * from orders where id = $1', [o.id])).rows[0];
      console.log(`owner: order ${o.id} ${done ? 'marked paid' : 'already paid'}`);
      const { file, ...rest } = row;
      return { order: { ...rest, has_file: !!file, file_bytes: file ? file.length : 0 }, alreadyPaid: !done };
    }
    const sets = [], vals = [o.id], ev = { at: new Date().toISOString(), by: 'owner' };
    if (body.status !== undefined) {
      if (!['new', 'proofed', 'printing', 'shipped', 'delivered', 'cancelled'].includes(body.status)) throw bad('status');
      const digital = o.spec.fulfil === 'digital';
      if (digital ? ['proofed', 'printing', 'shipped'].includes(body.status) : body.status === 'delivered') throw bad('status');
      if (o.status === 'draft' || o.status === 'pay') { if (body.status !== 'cancelled' && !body.markPaid) throw new HttpError(409, 'unpaid'); }
      vals.push(body.status); sets.push(`status = $${vals.length}`); ev.status = body.status;
      if (body.markPaid && o.status === 'pay') { sets.push('paid_at = now()'); ev.paid = 'marked by owner'; }
    }
    if (body.tracking !== undefined) { vals.push(str(body.tracking, 60)); sets.push(`tracking = $${vals.length}`); ev.tracking = str(body.tracking, 60); }
    if (body.carrier !== undefined) { vals.push(['USPS', 'UPS', 'FedEx', 'DHL', 'Other'].includes(body.carrier) ? body.carrier : 'Other'); sets.push(`carrier = $${vals.length}`); }
    if (body.note !== undefined) ev.note = str(body.note, 300);
    if (body.emailed) ev.emailed = true;
    if (!sets.length && !ev.note && !ev.emailed) throw bad('nothing');
    vals.push(JSON.stringify([ev]));
    const r = await pool.query(`update orders set ${[...sets, 'updated_at = now()', `history = history || $${vals.length}::jsonb`].join(', ')} where id = $1 returning *`, vals);
    console.log(`owner: order ${o.id} ${ev.status || 'updated'}`);
    const nu = r.rows[0];
    if (body.notify !== false) {
      if (ev.status && ev.status !== o.status) await orderMail(nu, 'status', { status: ev.status }).catch(e => console.error('mail', e));
      if (nu.tracking && nu.tracking !== o.tracking && nu.status === 'shipped' && !(ev.status === 'shipped' && o.status !== 'shipped'))
        await orderMail(nu, 'tracking').catch(e => console.error('mail', e));
      if (ev.status === 'delivered' && o.status !== 'delivered' && o.spec.fulfil === 'digital' && !nu.paid_at) { /* files unlocked by the owner: no receipt */ }
    }
    const { file, ...rest } = nu;
    return { order: { ...rest, has_file: !!file, file_bytes: file ? file.length : 0 }, email: mailCfg() };
  },

  // Autopilot: the server's own background jobs, with run now / pause / resume.
  'GET /v1/admin/autopilot': async () => ({ jobs: [...jobs.values()].map(jobOut), guarded: guarded(), uptimeSec: Math.round(process.uptime()) }),
  'POST /v1/admin/autopilot': async ({ body }) => {
    const j = jobs.get(String(body.key || ''));
    if (!j) throw new HttpError(404, 'no_job');
    if (body.action === 'pause') j.paused = true;
    else if (body.action === 'resume') { j.paused = false; j.next = Date.now(); }
    else if (body.action === 'run') { if (!(await runJob(j))) throw new HttpError(409, 'running'); }
    else throw bad('action');
    return { job: jobOut(j) };
  },
  // Security log and a 24-hour summary.
  'GET /v1/admin/security': async ({ query }) => {
    const kind = query.get('kind') || '';
    if (kind && !SEC_KINDS.has(kind)) throw bad('kind');
    const acct = normId(query.get('account') || '');
    const lim = Math.min(Math.max(parseInt(query.get('limit'), 10) || 100, 1), 500);
    const vals = [lim]; const wh = [];
    if (kind) { vals.push(kind); wh.push(`kind = $${vals.length}`); }
    if (acct) { vals.push(acct); wh.push(`account_id = $${vals.length}`); }
    const ev = await pool.query(`select id::text, kind, at, account_id, ip, detail from sec_events ${wh.length ? 'where ' + wh.join(' and ') : ''} order by at desc limit $1`, vals);
    const sum = (await pool.query(`select
        count(*) filter (where kind = 'login')::int as logins,
        count(*) filter (where kind in ('login_fail','recover_fail'))::int as failed,
        count(*) filter (where kind = 'lockout')::int as lockouts,
        count(*) filter (where kind = 'register')::int as signups,
        count(*) filter (where kind in ('password','recover'))::int as recoveries,
        count(*) filter (where kind = 'admin_fail')::int as owner_fails,
        count(distinct ip) filter (where kind in ('login_fail','lockout','admin_fail'))::int as bad_ips
      from sec_events where at > now() - interval '1 day'`)).rows[0];
    const top = (await pool.query(`select ip, count(*)::int as n from sec_events
      where at > now() - interval '1 day' and kind in ('login_fail','lockout','recover_fail','admin_fail') and ip is not null
      group by ip order by n desc limit 5`)).rows;
    return { events: ev.rows, day: sum, topIps: top, guarded: guarded(), failsNow: guard.fails.length };
  },

  'GET /v1/admin/pricing': async () => ({ pricing: await pricing(), payments: STRIPE_KEY ? 'card' : 'invoice', email: mailCfg() }),
  // Order emails: settings (read-only, from the server's variables), the last 100 and 7-day counts.
  'GET /v1/admin/mail': async ({ query }) => {
    const st = String(query.get('status') || '');
    const r = await pool.query(`select * from mail_out where ($1 = '' or status = $1) order by id desc limit 100`, [['queued', 'sent', 'failed', 'off'].includes(st) ? st : '']);
    const c = (await pool.query(`select status, count(*)::int as n from mail_out where created_at > now() - interval '7 days' group by status`)).rows;
    return { email: mailCfg(), mail: r.rows.map(mailOut), week: Object.fromEntries(c.map(x => [x.status, x.n])) };
  },
  // {action: 'test', to} sends a sample; {action: 'resend', id} sends a copy of an email; {action: 'retry', id} retries a failed one.
  'POST /v1/admin/mail': async ({ body }) => {
    if (!mailOn()) throw new HttpError(409, 'email_off');
    if (body.action === 'test') {
      const to = str(body.to, 120).toLowerCase();
      if (!isEmail(to)) throw bad('email');
      const kind = ['received', 'paid', 'files', 'proofed', 'printing', 'shipped', 'delivered', 'cancelled', 'owner_new', 'owner_paid'].includes(body.kind) ? body.kind : 'paid';
      const sample = { id: 'SK-SAMPLE1', cards: 10, status: 'shipped', carrier: 'USPS', tracking: '9400 1000 0000 0000 0000 00', paid_at: null,
        price: { currency: 'usd', lines: [{ label: 'Printed cards', each: 700, qty: 10 }, { label: 'Printed back', each: 100, qty: 10 }], subtotal: 8000, shipping: 0, tax: 560, taxState: 'FL', total: 8560 },
        spec: { fulfil: kind === 'files' ? 'digital' : 'print', design: 'Officer credential', contact: { name: 'Sample Customer', email: to }, ship: { name: 'Sample Customer', line1: '100 Main Street', city: 'Bayview', state: 'FL', zip: '33600' } } };
      const b = mailBody(kind, sample);
      const id = (await pool.query(`insert into mail_out(order_id, kind, to_addr, subject, body_text, body_html) values (null, $1, $2, $3, $4, $5) returning id`,
        ['test_' + kind, to, '[Test] ' + b.subject, b.text, b.html])).rows[0].id;
      const ok = await sendMail(id);
      const m = (await pool.query('select * from mail_out where id = $1', [id])).rows[0];
      return { ok: !!ok, mail: mailOut(m) };
    }
    const m = (await pool.query('select * from mail_out where id = $1', [parseInt(body.id, 10) || 0])).rows[0];
    if (!m) throw new HttpError(404, 'no_mail');
    if (body.action === 'retry') {
      if (m.status !== 'failed') throw new HttpError(409, 'not_failed');
      await pool.query(`update mail_out set status = 'queued', tries = 0, next_at = now() where id = $1`, [m.id]);
      await sendMail(m.id);
    } else if (body.action === 'resend') {
      const n = (await pool.query(`insert into mail_out(order_id, kind, to_addr, subject, body_text, body_html) select order_id, kind, to_addr, subject, body_text, body_html from mail_out where id = $1 returning id`, [m.id])).rows[0];
      await sendMail(n.id);
      return { mail: mailOut((await pool.query('select * from mail_out where id = $1', [n.id])).rows[0]) };
    } else throw bad('action');
    return { mail: mailOut((await pool.query('select * from mail_out where id = $1', [m.id])).rows[0]) };
  },
  'PUT /v1/admin/pricing': async ({ body }) => {
    const next = cleanPricing(body, await pricing());
    await pool.query(`insert into settings(key, value) values ('pricing', $1) on conflict (key) do update set value = excluded.value`, [next]);
    pricingCache = null;
    return { pricing: await pricing(), payments: STRIPE_KEY ? 'card' : 'invoice', email: mailCfg() };
  },

};
const PUBLIC = new Set(['GET /v1/collect', 'POST /v1/collect/submit', 'GET /v1/health', 'GET /v1/notice', 'GET /v1/pricing', 'POST /v1/prelogin', 'POST /v1/register', 'POST /v1/login', 'POST /v1/recover/start', 'POST /v1/recover']);
const isAdmin = key => key.includes(' /v1/admin/');
// Body size for routes anyone can call: small, except account creation (it carries the encrypted
// vault) and the staff details form (an encrypted photo). Signed-in routes keep MAX_BODY.
const PUBLIC_MAX = { 'POST /v1/register': MAX_BODY, 'POST /v1/collect/submit': 4 * 1024 * 1024 };
const bodyMax = key => (PUBLIC.has(key) ? PUBLIC_MAX[key] || 64 * 1024 : MAX_BODY);
const maskIp = ip => !ip ? '' : ip.includes(':') ? ip.split(':').slice(0, 3).join(':') + ':…' : ip.replace(/\.\d+$/, '.x');
function adminOk(req) {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
  if (!ADMIN_TOKEN || !m) return false;
  const a = Buffer.from(sha(m[1]), 'hex'), b = Buffer.from(sha(ADMIN_TOKEN), 'hex');
  return crypto.timingSafeEqual(a, b);
}

const server = http.createServer(async (req, res) => {
  headers(req, res);
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
  const url = new URL(req.url || '/', 'http://x');
  const path = url.pathname;
  if (req.method === 'GET' && path === '/') return send(res, 200, { service: 'Sentinel Keel API', ok: true });
  const key = `${req.method} ${path}`;
  const fn = routes[key];
  if (!fn) return send(res, 404, { error: 'not_found' });
  const o = req.headers.origin;
  if (o && !ORIGINS.includes(o)) return send(res, 403, { error: 'origin' });
  // HTTPS only: Railway's proxy says how the request arrived (health checks exempt)
  if (req.headers['x-forwarded-proto'] === 'http' && key !== 'GET /v1/health') return send(res, 403, { error: 'https_required' });
  try {
    const rawRoute = key === 'PUT /v1/orders/file';
    const ctx = { req, ip: ipOf(req), query: url.searchParams, body: req.method === 'GET' || rawRoute ? {} : await readJson(req, bodyMax(key)) };
    if (isAdmin(key)) {
      // owner routes are for the Command Center's server only: never from a browser page
      if (o) throw new HttpError(403, 'forbidden');
      const f = buckets.get('admfail|' + ctx.ip);
      if (f && f.n >= 10 && f.reset > Date.now()) throw new HttpError(429, 'slow_down');
      if (!adminOk(req)) { limited('admfail|' + ctx.ip, 10, 900e3); secLog('admin_fail', null, ctx.ip, key); throw new HttpError(401, 'owner_only'); }
    } else if (!PUBLIC.has(key)) { ctx.user = await auth(req); if (!ctx.user) throw new HttpError(401, 'signed_out'); }
    if (rawRoute) ctx.raw = await readRaw(req, MAX_PDF);
    const out = await fn(ctx);
    if (isAdmin(key) && req.method !== 'GET') secLog('admin', ctx.body && typeof ctx.body.id === 'string' ? normId(ctx.body.id).slice(0, 120) : null, ctx.ip,
      key.replace(' /v1/admin/', ' ') + (ctx.body && ctx.body.action ? ' ' + String(ctx.body.action).slice(0, 20) : ctx.body && ctx.body.markPaid ? ' markPaid' : ctx.body && ctx.body.key ? ' ' + String(ctx.body.key).slice(0, 20) : ''));
    if (out && Buffer.isBuffer(out.pdf)) { res.writeHead(200, { 'Content-Type': 'application/pdf', 'Content-Length': out.pdf.length }); return res.end(out.pdf); }
    if (out && out.status && out.body) send(res, out.status, out.body); else send(res, 200, out);
  } catch (e) {
    if (e instanceof HttpError) return send(res, e.status, { error: e.code, ...(e.extra || {}) });
    console.error(key, e);
    send(res, 500, { error: 'server' });
  }
});
server.requestTimeout = 120000;

migrate().then(() => { startJobs(); server.listen(PORT, () => console.log(`Sentinel Keel API on :${PORT}`)); })
  .catch(e => { console.error('startup failed', e); process.exit(1); });

module.exports = { server };
