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
  // owner routes (Command Center): need ADMIN_TOKEN, never from a browser
  const ADM = process.env.ADMIN_TOKEN;
  if (ADM) {
    const own = (m, p, body, tk = ADM) => fetch(API + p, { method: m, headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + tk }, body: body ? JSON.stringify(body) : undefined }).then(async x => ({ s: x.status, j: await x.json().catch(() => ({})) }));
    r = await own('GET', '/v1/admin/overview', null, 'x'.repeat(40)); assert.equal(r.s, 401, 'wrong owner token');
    r = await call('GET', '/v1/admin/overview', null, ADM); assert.equal(r.s, 403, 'owner route refused from a browser origin');
    r = await own('GET', '/v1/admin/overview'); assert.equal(r.s, 200); assert.ok(r.j.accounts >= 1 && r.j.days.length === 30 && r.j.settings);
    const aid = 'own' + Date.now() % 1e6;
    r = await call('POST', '/v1/register', { id: aid, salt: 'c2FsdA==', auth, dek, meta: { ...meta, acct: { id: aid, shown: aid, name: 'Harbor Guard Co' } }, vault: { i: 'a', c: 'b' } }); const ta = r.j.token;
    r = await own('GET', '/v1/admin/accounts?q=harbor%20guard'); assert.equal(r.s, 200); const row = r.j.accounts.find(a => a.id === aid);
    assert.ok(row && row.name === 'Harbor Guard Co' && row.devices === 1 && row.bytes > 0, 'account listed');
    assert.ok(!('vault' in row) && !('meta' in row) && !('auth_hash' in row), 'no secrets listed');
    r = await own('POST', '/v1/admin/account', { id: aid, action: 'suspend' }); assert.equal(r.s, 200);
    r = await call('GET', '/v1/rev', null, ta); assert.ok(r.s === 401 || r.s === 403, 'suspended sessions end');
    r = await call('POST', '/v1/login', { id: aid, auth }); assert.equal(r.s, 403); assert.equal(r.j.error, 'suspended');
    r = await call('POST', '/v1/login', { id: aid, auth: h() }); assert.equal(r.s, 401, 'wrong password still says wrong');
    r = await own('POST', '/v1/admin/account', { id: aid, action: 'resume' }); assert.equal(r.s, 200);
    r = await call('POST', '/v1/login', { id: aid, auth }); assert.equal(r.s, 200); const tb = r.j.token;
    r = await own('POST', '/v1/admin/account', { id: aid, action: 'signout' }); r = await call('GET', '/v1/rev', null, tb); assert.equal(r.s, 401, 'signed out by owner');
    r = await own('PUT', '/v1/admin/settings', { notice: { on: true, text: 'Maintenance tonight at 10 pm', level: 'warn' }, signupsOpen: false }); assert.equal(r.s, 200);
    r = await call('GET', '/v1/notice'); assert.equal(r.j.notice.text, 'Maintenance tonight at 10 pm'); assert.equal(r.j.signupsOpen, false);
    r = await call('POST', '/v1/register', { id: aid + 'x', salt: 'c2FsdA==', auth, dek, meta, vault: { i: 'a', c: 'b' } }); assert.equal(r.s, 403); assert.equal(r.j.error, 'signups_closed');
    r = await own('PUT', '/v1/admin/settings', { notice: { on: false, text: '' }, signupsOpen: true });
    r = await call('GET', '/v1/notice'); assert.equal(r.j.notice, null); assert.equal(r.j.signupsOpen, true);
    r = await own('POST', '/v1/admin/account', { id: aid, action: 'delete', confirm: 'nope' }); assert.equal(r.s, 400, 'delete needs the name typed');
    r = await own('POST', '/v1/admin/account', { id: aid, action: 'delete', confirm: aid }); assert.equal(r.s, 200);
    r = await call('POST', '/v1/login', { id: aid, auth }); assert.equal(r.s, 401, 'deleted');
    r = await own('POST', '/v1/admin/account', { id: aid, action: 'resume' }); assert.equal(r.s, 404);
    // printed card orders (no Stripe key locally: orders become "invoice")
    const fakePdf = n => Buffer.from('%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n2 0 obj << /Type /Pages /Count ' + n + ' >> endobj\n' + Array.from({ length: n }, (_, i) => `${3 + i} 0 obj << /Type /Page /Parent 2 0 R >> endobj\n`).join('') + '%%EOF\n');
    r = await call('GET', '/v1/pricing'); assert.equal(r.s, 200); assert.equal(r.j.tiers[0].each, 900);
    const oid = 'ord' + Date.now() % 1e6;
    r = await call('POST', '/v1/register', { id: oid, salt: 'c2FsdA==', auth, dek, meta: { ...meta, acct: { id: oid } }, vault: { i: 'a', c: 'b' } }); const to = r.j.token;
    const spec = { kind: 'Employee ID', design: 'Corporate ID', orient: 'vertical', sides: 2, thick: 30, slot: 'short', overlay: 'none',
      contact: { name: 'Pat Lee', email: 'Pat@Example.com' }, ship: { name: 'Pat Lee', line1: '1 Main St', city: 'Austin', state: 'tx', zip: '78701' },
      people: Array.from({ length: 12 }, (_, i) => ({ name: 'Person ' + i, idno: 'E' + i })) };
    r = await call('POST', '/v1/orders', { spec }); assert.equal(r.s, 401, 'orders need sign-in');
    r = await call('POST', '/v1/orders', { spec: { ...spec, ship: { ...spec.ship, zip: 'abc' } } }, to); assert.equal(r.j.error, 'address');
    r = await call('POST', '/v1/orders', { spec, previews: ['data:image/jpeg;base64,AAAA', 'javascript:x'] }, to); assert.equal(r.s, 201);
    const ord = r.j.id; // 12 cards at the 10+ tier ($7) + back $1 + slot $0.40 = $101 → free shipping
    assert.equal(r.j.price.subtotal, 12 * (700 + 100 + 40)); assert.equal(r.j.price.shipping, 0); assert.equal(r.j.pages, 24);
    const put = (id, buf, tk = to) => fetch(API + '/v1/orders/file?id=' + id, { method: 'PUT', headers: { 'Content-Type': 'application/pdf', Origin: 'https://sentinelkeel.click', Authorization: 'Bearer ' + tk }, body: buf }).then(async x => ({ s: x.status, j: await x.json() }));
    r = await put(ord, fakePdf(23)); assert.equal(r.s, 400); assert.equal(r.j.error, 'pages');
    r = await put(ord, fakePdf(24), t4 || to); assert.ok(r.s === 404 || r.s === 401, 'only the owner of the order uploads');
    r = await put(ord, fakePdf(24)); assert.equal(r.s, 200); assert.equal(r.j.status, 'new'); assert.equal(r.j.pay, 'invoice');
    r = await put(ord, fakePdf(24)); assert.equal(r.s, 409, 'file only once');
    r = await call('GET', '/v1/orders', null, to); assert.equal(r.j.orders.length, 1); assert.equal(r.j.orders[0].status, 'new'); assert.equal(r.j.orders[0].file, undefined);
    r = await call('POST', '/v1/orders/cancel', { id: ord }, to); assert.equal(r.s, 409, 'paid orders are not cancelled by the customer');
    r = await own('GET', '/v1/admin/orders?q=pat@example'); assert.equal(r.s, 200); const lo = r.j.orders.find(o => o.id === ord);
    assert.ok(lo && lo.has_file && lo.contact.email === 'pat@example.com' && lo.ship.state === 'TX'); assert.ok(r.j.counts.new >= 1);
    r = await own('GET', '/v1/admin/order?id=' + ord); assert.equal(r.j.order.spec.people.length, 12); assert.equal(r.j.order.previews[1], null); assert.equal(r.j.order.file, undefined);
    let f = await fetch(API + '/v1/admin/order/file?id=' + ord, { headers: { Authorization: 'Bearer ' + ADM } }); assert.equal(f.headers.get('content-type'), 'application/pdf');
    assert.equal((await f.arrayBuffer()).byteLength, fakePdf(24).length);
    r = await own('POST', '/v1/admin/order', { id: ord, status: 'shipped', tracking: '9400 1000', carrier: 'USPS', emailed: true }); assert.equal(r.s, 200); assert.equal(r.j.order.tracking, '9400 1000');
    assert.equal(r.j.order.history.at(-1).status, 'shipped');
    r = await call('GET', '/v1/orders', null, to); assert.equal(r.j.orders[0].status, 'shipped'); assert.equal(r.j.orders[0].carrier, 'USPS');
    r = await own('PUT', '/v1/admin/pricing', { tiers: [{ min: 5, each: 100 }] }); assert.equal(r.s, 400, 'first tier starts at 1');
    r = await own('PUT', '/v1/admin/pricing', { tiers: [{ min: 1, each: 1000 }, { min: 25, each: 600 }], open: false }); assert.equal(r.s, 200);
    r = await call('POST', '/v1/orders', { spec }, to); assert.equal(r.s, 403); assert.equal(r.j.error, 'orders_closed');
    r = await own('PUT', '/v1/admin/pricing', { tiers: [{ min: 1, each: 900 }, { min: 10, each: 700 }, { min: 50, each: 575 }, { min: 100, each: 495 }], open: true });
    r = await call('POST', '/v1/orders', { spec: { ...spec, sides: 1, people: [{ name: 'Solo' }] } }, to); assert.equal(r.j.price.total, 900 + 40 + 700, 'one card + slot + shipping');
    r = await call('POST', '/v1/orders/cancel', { id: r.j.id }, to); assert.equal(r.s, 200, 'unfinished order cancelled');
    // design only: no address, flat price per card, files after payment
    const dspec = { fulfil: 'digital', sides: 2, thick: 40, slot: 'short', contact: { email: 'd@example.com' }, people: [{ name: 'A' }, { name: 'B' }, { name: 'C' }] };
    r = await call('POST', '/v1/orders', { spec: dspec }, to); assert.equal(r.s, 201, 'digital needs no address');
    assert.equal(r.j.price.total, 900, '3 designs at $3, no add-ons or shipping'); const dord = r.j.id;
    r = await put(dord, fakePdf(6)); assert.equal(r.j.status, 'new');
    let g = await fetch(API + '/v1/orders/file?id=' + dord, { headers: { Authorization: 'Bearer ' + to } }); assert.equal(g.status, 409, 'files wait for payment');
    r = await own('POST', '/v1/admin/order', { id: dord, status: 'shipped' }); assert.equal(r.s, 400, 'design-only orders are not shipped');
    r = await own('POST', '/v1/admin/order', { id: dord, status: 'delivered' }); assert.equal(r.s, 200);
    g = await fetch(API + '/v1/orders/file?id=' + dord, { headers: { Authorization: 'Bearer ' + to } }); assert.equal(g.headers.get('content-type'), 'application/pdf');
    r = await call('GET', '/v1/orders', null, to); const dd = r.j.orders.find(o => o.id === dord); assert.ok(dd.files && dd.fulfil === 'digital');
    r = await own('POST', '/v1/admin/order', { id: ord, status: 'delivered' }); assert.equal(r.s, 400, 'printed orders are not "delivered"');
    console.log('order routes passed');
    console.log('owner routes passed');
  } else console.log('(owner routes skipped: set ADMIN_TOKEN)');
  console.log('API tests passed');
})().catch(e => { console.error('FAIL', e); process.exit(1); });
