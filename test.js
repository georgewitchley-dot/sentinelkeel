// API smoke test: node test.js (needs the server on API_URL)
const API = process.env.API_URL || 'http://localhost:8099';
const assert = require('assert');
const c = require('crypto');
const h = () => c.randomBytes(32).toString('hex');
async function call(m, p, body, tok, origin = 'https://sentinelkeel.click') {
  const r = await fetch(API + p, { method: m, headers: { 'Content-Type': 'application/json', Origin: origin, ...(tok ? { Authorization: 'Bearer ' + tok } : {}) }, body: body ? JSON.stringify(body) : undefined });
  return { s: r.status, j: await r.json().catch(() => null), h: r.headers };
}
const wrap = () => ({ s: 'AAAA', i: 'BBBB', c: 'CCCC', n: 600000 });
(async () => {
  const id = 'Tester' + Date.now() + '@Example.com', auth = h(), dek = h();
  const meta = { v: 2, pw: wrap(), rec: wrap(), codes: [{ ...wrap(), used: 0 }], acct: { id: id.toLowerCase() }, fail: { n: 3 }, rem: 'x', qpin: wrap() };
  let r = await call('GET', '/v1/health'); assert.equal(r.s, 200); assert.equal(r.h.get('access-control-allow-origin'), 'https://sentinelkeel.click');
  r = await call('GET', '/v1/health', null, null, 'https://evil.example'); assert.equal(r.s, 403);
  r = await call('POST', '/v1/prelogin', { id }); const fake = r.j.salt; assert.ok(fake);
  r = await call('POST', '/v1/prelogin', { id }); assert.equal(r.j.salt, fake, 'fake salt stable');
  r = await call('POST', '/v1/register', { id, salt: 'c2FsdHNhbHQ=', auth, dek, meta, vault: { i: 'iv', c: 'cipher1' } }); assert.equal(r.s, 201); const t1 = r.j.token;
  r = await call('POST', '/v1/register', { id, salt: 'c2FsdA==', auth, dek, meta, vault: { i: 'iv', c: 'x' } }); assert.equal(r.s, 409);
  r = await call('POST', '/v1/prelogin', { id: id.toUpperCase() }); assert.equal(r.j.salt, 'c2FsdHNhbHQ=');
  r = await call('POST', '/v1/login', { id, auth: h() }); assert.equal(r.s, 401);
  r = await call('POST', '/v1/login', { id: 'nobody@x.com', auth }); assert.equal(r.s, 401);
  r = await call('POST', '/v1/login', { id, auth }); assert.equal(r.s, 200); const t2 = r.j.token;
  assert.equal(r.j.vault.c, 'cipher1'); assert.equal(r.j.meta.fail, undefined); assert.equal(r.j.meta.qpin, undefined); assert.equal(r.j.rev, 1);
  r = await call('PUT', '/v1/vault', { vault: { i: 'iv', c: 'cipher2' }, base: 1 }, t1); assert.equal(r.j.rev, 2);
  r = await call('PUT', '/v1/vault', { vault: { i: 'iv', c: 'stale' }, base: 1 }, t2); assert.equal(r.s, 409); assert.equal(r.j.rev, 2);
  r = await call('GET', '/v1/vault', null, t2); assert.equal(r.j.vault.c, 'cipher2');
  r = await call('GET', '/v1/rev', null, t2); assert.equal(r.j.rev, 2);
  r = await call('GET', '/v1/vault'); assert.equal(r.s, 401);
  r = await call('POST', '/v1/recover/start', { id }); assert.deepEqual(r.j.rec, meta.rec); assert.equal(r.j.pw, undefined); assert.equal(r.j.vault, undefined);
  r = await call('POST', '/v1/recover/start', { id: 'ghost@x.com' }); assert.equal(r.j.codes.length, 10);
  r = await call('POST', '/v1/recover', { id, dek: h() }); assert.equal(r.s, 401);
  r = await call('POST', '/v1/recover', { id, dek }); assert.equal(r.s, 200); const t3 = r.j.token;
  const auth2 = h();
  r = await call('PUT', '/v1/account', { salt: 'bmV3c2FsdA==', auth: auth2, newId: 'renamed_' + Date.now() % 100000 }, t3); assert.equal(r.s, 200); const nid = r.j.id;
  r = await call('GET', '/v1/rev', null, t1); assert.equal(r.s, 401, 'other sessions revoked');
  r = await call('GET', '/v1/rev', null, t3); assert.equal(r.s, 200, 'current session kept');
  r = await call('POST', '/v1/login', { id: nid, auth: auth2 }); assert.equal(r.s, 200);
  r = await call('POST', '/v1/login', { id, auth }); assert.equal(r.s, 401);
  r = await call('POST', '/v1/logout', null, t3); r = await call('GET', '/v1/rev', null, t3); assert.equal(r.s, 401);
  r = await call('POST', '/v1/login', { id: nid, auth: auth2 }); const t4 = r.j.token;
  r = await call('POST', '/v1/delete', { auth: h() }, t4); assert.equal(r.s, 401);
  r = await call('POST', '/v1/delete', { auth: auth2 }, t4); assert.equal(r.s, 200);
  r = await call('POST', '/v1/login', { id: nid, auth: auth2 }); assert.equal(r.s, 401);
  // brute-force lockout
  const lid = 'lock' + Date.now() % 1e6; await call('POST', '/v1/register', { id: lid, salt: 'c2FsdA==', auth, dek, meta, vault: { i: 'a', c: 'b' } });
  for (let i = 0; i < 10; i++) await call('POST', '/v1/login', { id: lid, auth: h() });
  r = await call('POST', '/v1/login', { id: lid, auth }); assert.equal(r.s, 429, 'locked after 10 wrong');
  console.log('API tests passed');
})().catch(e => { console.error('FAIL', e); process.exit(1); });
