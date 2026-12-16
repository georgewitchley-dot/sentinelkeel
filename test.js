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
// Card mode: STRIPE_FAKE_PORT=8098 node test.js, with the server started with
// STRIPE_SECRET_KEY=sk_test_fake STRIPE_API_BASE=http://localhost:8098 (and ADMIN_TOKEN). Runs only the card-payment checks.
async function cardMode() {
  const http = require('http'), ADM = process.env.ADMIN_TOKEN, sessions = {}, expired = [], mails = [], forms = {};
  const fake = http.createServer((q, s) => { let b = ''; q.on('data', d => b += d); q.on('end', () => {
    const out = o => { s.writeHead(200, { 'Content-Type': 'application/json' }); s.end(JSON.stringify(o)); };
    const m = /^\/v1\/checkout\/sessions(?:\/([^/]+))?(\/expire)?$/.exec(q.url);
    if (q.method === 'POST' && m && !m[1]) { const f = new URLSearchParams(b), id = 'cs_' + c.randomBytes(6).toString('hex');
      let t = 0; for (let i = 0; f.has(`line_items[${i}][quantity]`); i++) t += +f.get(`line_items[${i}][quantity]`) * +f.get(`line_items[${i}][price_data][unit_amount]`);
      forms[id] = f; sessions[id] = { id, url: 'https://pay.example/' + id, status: 'open', payment_status: 'unpaid', amount_total: t, amount_subtotal: t, client_reference_id: f.get('client_reference_id') }; return out(sessions[id]); }
    if (m && m[1] && m[2]) { expired.push(m[1]); sessions[m[1]].status = 'expired'; return out(sessions[m[1]]); }
    if (m && m[1]) return out(sessions[m[1]]);
    if (q.method === 'POST' && q.url === '/v1/customers') return out({ id: 'cus_' + c.randomBytes(4).toString('hex'), ...Object.fromEntries(new URLSearchParams(b)) });
    if (q.method === 'POST' && q.url === '/emails') { const e = JSON.parse(b); mails.push(e); if (e.to[0] === 'bounce@example.com') { s.writeHead(422, { 'Content-Type': 'application/json' }); return s.end('{"message":"invalid"}'); } return out({ id: 'em_' + mails.length }); }
    s.writeHead(404); s.end('{}'); }); }).listen(+process.env.STRIPE_FAKE_PORT);
  const own = (m, p, body) => fetch(API + p, { method: m, headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + ADM }, body: body ? JSON.stringify(body) : undefined }).then(async x => ({ s: x.status, j: await x.json().catch(() => ({})) }));
  const fakePdf = n => Buffer.from('%PDF-1.4\n' + Array.from({ length: n }, (_, i) => `${3 + i} 0 obj << /Type /Page >> endobj\n`).join('') + '%%EOF\n'.padEnd(120, ' '));
  const put = (id, buf, tk) => fetch(API + '/v1/orders/file?id=' + id, { method: 'PUT', headers: { 'Content-Type': 'application/pdf', Origin: 'https://sentinelkeel.click', Authorization: 'Bearer ' + tk }, body: buf }).then(async x => ({ s: x.status, j: await x.json() }));
  await own('PUT', '/v1/admin/pricing', { tax: { mode: 'off' } }); // a failed earlier run may have left tax on
  const uid = 'card' + Date.now() % 1e6, w = { s: 'AAAA', i: 'BBBB', c: 'CCCC', n: 600000 };
  let r = await call('POST', '/v1/register', { id: uid, salt: 'c2FsdA==', auth: h(), dek: h(), meta: { v: 2, pw: w, rec: w, codes: [] }, vault: { i: 'a', c: 'b' } }); const tk = r.j.token;
  const dspec = { fulfil: 'digital', sides: 1, contact: { email: 'c@example.com' }, people: [{ name: 'A' }, { name: 'B' }] };
  const pspec = { sides: 1, contact: { email: 'c@example.com' }, ship: { name: 'C', line1: '1 Main St', city: 'Austin', state: 'TX', zip: '78701' }, people: [{ name: 'A' }] };
  // design only, waiting for card payment -> paid with Cash App -> delivered, files unlock, Stripe checkout closed
  r = await call('POST', '/v1/orders', { spec: dspec }, tk); const d1 = r.j.id;
  r = await put(d1, fakePdf(2), tk); assert.equal(r.j.status, 'pay'); assert.ok(r.j.url);
  r = await own('GET', '/v1/admin/order?id=' + d1); assert.equal(r.j.order.status, 'pay', 'awaiting payment'); assert.equal(r.j.order.price.total, 600);
  let g = await fetch(API + '/v1/orders/file?id=' + d1, { headers: { Authorization: 'Bearer ' + tk } }); assert.equal(g.status, 409);
  r = await own('POST', '/v1/admin/order', { id: d1, markPaid: true, note: 'Paid with Cash App (WK-AAAAAA)' }); assert.equal(r.s, 200); assert.equal(r.j.order.status, 'delivered'); assert.ok(r.j.order.paid_at);
  assert.equal(r.j.order.history.at(-1).by, 'owner'); assert.equal(r.j.order.history.at(-1).status, 'delivered');
  g = await fetch(API + '/v1/orders/file?id=' + d1, { headers: { Authorization: 'Bearer ' + tk } }); assert.equal(g.headers.get('content-type'), 'application/pdf', 'files unlock');
  await new Promise(x => setTimeout(x, 200)); assert.equal(expired.length, 1, 'card checkout closed so it cannot be paid twice');
  r = await own('POST', '/v1/admin/order', { id: d1, markPaid: true, note: 'Paid with Cash App (WK-AAAAAA)' }); assert.equal(r.j.alreadyPaid, true); assert.equal(r.j.order.status, 'delivered');
  r = await call('POST', '/v1/orders/confirm', { id: d1 }, tk); assert.equal(r.j.order.status, 'delivered'); assert.equal(r.j.order.files, true);
  // printed, waiting for card payment -> new (print queue)
  r = await call('POST', '/v1/orders', { spec: pspec }, tk); const p1 = r.j.id; await put(p1, fakePdf(1), tk);
  r = await own('POST', '/v1/admin/order', { id: p1, markPaid: true }); assert.equal(r.j.order.status, 'new'); assert.ok(r.j.order.paid_at);
  // paid by card first: markPaid keeps the card payment and reports it as already paid
  r = await call('POST', '/v1/orders', { spec: pspec }, tk); const p2 = r.j.id; r = await put(p2, fakePdf(1), tk);
  const sid = new URL(r.j.url).pathname.slice(1); sessions[sid].payment_status = 'paid';
  r = await own('POST', '/v1/admin/order', { id: p2, markPaid: true, note: 'Paid with Cash App (WK-BBBBBB)' }); assert.equal(r.j.alreadyPaid, true); assert.equal(r.j.order.status, 'new');
  assert.equal(r.j.order.history.at(-1).by, 'payment'); assert.equal(expired.length, 2, 'a card-paid checkout is not closed');
  // emails (server started with RESEND_API_KEY, MAIL_FROM, MAIL_API_BASE=fake, ORDER_ALERT_TO=owner@example.com)
  await new Promise(x => setTimeout(x, 300));
  const to = k => mails.filter(m => m.subject.includes(k));
  assert.ok(to(d1).some(m => m.to[0] === 'c@example.com' && /files are ready/.test(m.subject)), 'design-only receipt says files are ready');
  assert.ok(to(p2).some(m => m.to[0] === 'owner@example.com' && /^Paid order/.test(m.subject)), 'owner told about a card-paid order');
  assert.ok(!to(p1).some(m => /^Paid order/.test(m.subject)), 'no owner alert when the owner marked it paid');
  r = await own('POST', '/v1/admin/order', { id: p1, status: 'shipped', tracking: '9400 111', carrier: 'USPS' }); await new Promise(x => setTimeout(x, 300));
  let sh = to(p1).filter(m => /shipped/.test(m.subject)); assert.equal(sh.length, 1); assert.ok(sh[0].html.includes('tools.usps.com') && sh[0].text.includes('9400 111'));
  r = await own('POST', '/v1/admin/order', { id: p1, tracking: '9400 222' }); await new Promise(x => setTimeout(x, 300));
  assert.equal(to(p1).filter(m => /^Tracking/.test(m.subject)).length, 1, 'new tracking number emailed');
  r = await own('POST', '/v1/admin/order', { id: p1, status: 'printing', notify: false }); await new Promise(x => setTimeout(x, 200));
  assert.equal(to(p1).filter(m => /printed/.test(m.subject)).length, 0, 'notify:false stays quiet');
  r = await own('GET', '/v1/admin/order?id=' + p1); assert.ok(r.j.mail.every(m => m.status === 'sent'), 'all sent'); assert.equal(r.j.email.on, true);
  r = await own('POST', '/v1/admin/mail', { action: 'test', to: 'me@example.com', kind: 'shipped' }); assert.equal(r.j.ok, true); assert.ok(mails.at(-1).subject.startsWith('[Test]'));
  r = await own('POST', '/v1/admin/mail', { action: 'test', to: 'bounce@example.com' }); assert.equal(r.j.ok, false); assert.equal(r.j.mail.status, 'failed', '4xx is not retried');
  r = await own('POST', '/v1/admin/mail', { action: 'resend', id: r.j.mail.id }); assert.equal(r.s, 200);
  // Stripe Tax: the checkout asks Stripe to add tax; the tax charged is recorded when paid
  r = await own('PUT', '/v1/admin/pricing', { tax: { mode: 'stripe' } });
  r = await call('POST', '/v1/orders', { spec: pspec }, tk); const p3 = r.j.id; assert.equal(r.j.price.taxMode, 'stripe'); r = await put(p3, fakePdf(1), tk);
  const s3 = new URL(r.j.url).pathname.slice(1); assert.equal(forms[s3].get('automatic_tax[enabled]'), 'true'); assert.ok(forms[s3].get('customer').startsWith('cus_'));
  assert.equal(forms[s3].get('line_items[0][price_data][tax_behavior]'), 'exclusive');
  Object.assign(sessions[s3], { payment_status: 'paid', total_details: { amount_tax: 99 }, amount_total: sessions[s3].amount_subtotal + 99, customer_details: { address: { state: 'TX' } } });
  r = await call('POST', '/v1/orders/confirm', { id: p3 }, tk); assert.equal(r.j.order.status, 'new'); assert.equal(r.j.order.price.tax, 99); assert.equal(r.j.order.price.total, 1600 + 99);
  // own rates through Stripe: tax is a line item
  r = await own('PUT', '/v1/admin/pricing', { tax: { mode: 'rates', rates: { TX: 625 } } });
  r = await call('POST', '/v1/orders', { spec: pspec }, tk); const p4 = r.j.id; r = await put(p4, fakePdf(1), tk); const s4 = new URL(r.j.url).pathname.slice(1);
  assert.equal(sessions[s4].amount_total, 1600 + 56); assert.ok(/Sales tax \(TX 6.25%\)/.test(forms[s4].get('line_items[2][price_data][product_data][name]')));
  await own('PUT', '/v1/admin/pricing', { tax: { mode: 'off' } });
  console.log('card mode: emails and Stripe Tax passed');
  fake.close(); console.log('card mode: owner markPaid passed');
}
(async () => {
  if (process.env.STRIPE_FAKE_PORT) { await cardMode(); console.log('API tests passed'); return; }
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
    // own artwork: one design printed 25 times, plus accessories; the file has one page per design side
    r = await call('POST', '/v1/orders', { spec: { ...spec, kind: 'art', sides: 1, slot: 'none', people: [{ name: 'Your artwork', qty: 25 }], acc: { lanyard: 25, reel: 2, bogus: 9 } } }, to);
    assert.equal(r.s, 201); assert.equal(r.j.pages, 1); const art = r.j.id;
    assert.equal(r.j.price.lines[0].qty, 25); assert.equal(r.j.price.subtotal, 25 * 700 + 25 * 250 + 2 * 300, '10+ tier for 25 copies, lanyards and reels');
    assert.deepEqual(r.j.price.lines.slice(1).map(l => l.acc), ['lanyard', 'reel']);
    r = await put(art, fakePdf(25)); assert.equal(r.j.error, 'pages'); r = await put(art, fakePdf(1)); assert.equal(r.s, 200);
    r = await own('GET', '/v1/admin/order?id=' + art); assert.equal(r.j.order.cards, 25); assert.equal(r.j.order.spec.people[0].qty, 25);
    r = await call('POST', '/v1/orders', { spec: { ...spec, people: [{ name: 'A', qty: 60 }, { name: 'B', qty: 41 }] } }, to); assert.equal(r.j.error, 'too_many');
    r = await call('POST', '/v1/orders', { spec: { ...spec, people: [{ name: 'A', qty: 0 }] } }, to); assert.equal(r.j.error, 'qty');
    r = await own('PUT', '/v1/admin/pricing', { acc: { lanyard: 275, breakaway: '', reel: 300, holder: 150, armband: 0 } }); assert.equal(r.j.pricing?.acc?.breakaway ?? r.j.acc?.breakaway, 0);
    r = await call('POST', '/v1/orders', { spec: { ...spec, acc: { armband: 1 } } }, to); assert.equal(r.j.error, 'acc_off');
    r = await call('POST', '/v1/orders', { spec: { ...spec, fulfil: 'digital', acc: { lanyard: 3 } } }, to); assert.ok(!r.j.price.lines.some(l => l.acc), 'no accessories with files only');
    r = await own('PUT', '/v1/admin/pricing', { acc: { lanyard: 250, breakaway: 300, reel: 300, holder: 150, armband: 1300 } });
    const xid = 'other' + Date.now() + '@example.com';
    r = await call('POST', '/v1/register', { id: xid, salt: 'c2FsdA==', auth: h(), dek: h(), meta: { ...meta, acct: { id: xid } }, vault: { i: 'a', c: 'b' } }); const tx = r.j.token;
    // ship each card to its holder: one card per address, shipping per address, no free-shipping threshold
    const home = (n, st = 'FL') => ({ name: n, line1: '1 Elm St', city: 'Bayview', state: st, zip: '33600' });
    const espec = { ...spec, sides: 1, slot: 'none', overlay: 'none', thick: 30, shipEach: true, ship: {}, people: [{ name: 'A', ship: home('A') }, { name: 'B', ship: home('B', 'GA') }] };
    r = await call('POST', '/v1/orders', { spec: espec }, tx); assert.equal(r.s, 201, 'ship each'); assert.equal(r.j.price.shipping, 2 * 450);
    r = await own('GET', '/v1/admin/order?id=' + r.j.id); assert.equal(r.j.order.spec.shipEach, true); assert.equal(r.j.order.spec.people[1].ship.state, 'GA');
    r = await call('POST', '/v1/orders', { spec: { ...espec, people: [{ name: 'A', ship: home('A') }, { name: 'B' }] } }, tx); assert.equal(r.j.error, 'address');
    r = await call('POST', '/v1/orders', { spec: { ...espec, people: [{ name: 'A', qty: 3, ship: home('A') }] } }, tx); assert.equal(r.j.error, 'ship_each');
    r = await call('POST', '/v1/orders', { spec: { ...espec, acc: { lanyard: 1 } } }, tx); assert.equal(r.j.error, 'acc_each');
    r = await call('POST', '/v1/orders', { spec: { ...espec, acc: { lanyard: 2 } } }, tx); assert.equal(r.s, 201, 'one lanyard per card');
    r = await own('PUT', '/v1/admin/pricing', { shipping: { flat: 700, freeOver: 6000, each: 525 } }); assert.equal(r.s, 200);
    r = await call('POST', '/v1/orders', { spec: espec }, tx); assert.equal(r.j.price.shipping, 2 * 525);
    r = await own('PUT', '/v1/admin/pricing', { shipping: { flat: 700, freeOver: 6000 } }); r = await call('POST', '/v1/orders', { spec: espec }, tx); assert.equal(r.j.price.shipping, 2 * 525, 'per-address price kept when not sent');
    r = await own('PUT', '/v1/admin/pricing', { shipping: { flat: 700, freeOver: 6000, each: 450 } });
    console.log('ship to each holder passed');
    // collection links: holders fill in their own details; the server keeps only sealed entries
    const { subtle } = globalThis.crypto;
    const kp = await subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['encrypt', 'decrypt']);
    const pub = await subtle.exportKey('jwk', kp.publicKey);
    const b64 = u => Buffer.from(u).toString('base64');
    async function seal(obj) {
      const k = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']), iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
      const c = await subtle.encrypt({ name: 'AES-GCM', iv }, k, new TextEncoder().encode(JSON.stringify(obj)));
      const wk = await subtle.encrypt({ name: 'RSA-OAEP' }, kp.publicKey, await subtle.exportKey('raw', k));
      return { k: b64(wk), iv: b64(iv), c: b64(c) };
    }
    async function open(x) {
      const raw = await subtle.decrypt({ name: 'RSA-OAEP' }, kp.privateKey, Buffer.from(x.k, 'base64'));
      const k = await subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']);
      return JSON.parse(new TextDecoder().decode(await subtle.decrypt({ name: 'AES-GCM', iv: Buffer.from(x.iv, 'base64') }, k, Buffer.from(x.c, 'base64'))));
    }
    r = await call('POST', '/v1/collects', { title: 'Staff IDs', org: 'Harbor Clinic', tpl: 'corp', c1: '#123456', c2: 'nope', pub, max: 2, days: 7, ask: { idno: true, photo: 'optional', ship: true } }, to);
    assert.equal(r.s, 201, 'link made'); const cid = r.j.id; assert.match(cid, /^[A-Za-z0-9_-]{12}$/);
    r = await call('POST', '/v1/collects', { title: 'x', pub: { kty: 'RSA', e: 'AQAB', n: 'short' } }, to); assert.equal(r.j.error, 'pub');
    r = await call('POST', '/v1/collects', { title: 'x', pub }); assert.equal(r.s, 401, 'owner must sign in');
    r = await call('GET', '/v1/collect?id=' + cid); assert.equal(r.s, 200, 'public read'); assert.equal(r.j.open, true); assert.equal(r.j.org, 'Harbor Clinic');
    assert.equal(r.j.c2, '#13294b', 'bad colour replaced'); assert.equal(r.j.ask.photo, 'optional'); assert.equal(r.j.pub.n, pub.n); assert.ok(!('account_id' in r.j), 'owner not shown');
    r = await call('GET', '/v1/collect?id=nope'); assert.equal(r.s, 404);
    r = await call('POST', '/v1/collect/submit', { id: cid, sealed: { k: 'x', iv: 'y', c: 'z' } }); assert.equal(r.j.error, 'sealed');
    const entry = { name: 'Dana Reyes', title: 'Nurse', idno: 'H-204', ship: home('Dana Reyes') };
    r = await call('POST', '/v1/collect/submit', { id: cid, sealed: await seal(entry) }); assert.equal(r.s, 201, 'entry sent without signing in');
    r = await call('POST', '/v1/collect/submit', { id: cid, sealed: await seal({ name: 'Sam Lee' }) }); assert.equal(r.s, 201);
    r = await call('POST', '/v1/collect/submit', { id: cid, sealed: await seal({ name: 'Too many' }) }); assert.equal(r.s, 410); assert.equal(r.j.error, 'full');
    r = await call('GET', '/v1/collect?id=' + cid); assert.equal(r.j.open, false); assert.equal(r.j.why, 'full');
    r = await call('GET', '/v1/collects', null, to); const lk = r.j.links.find(l => l.id === cid); assert.equal(lk.entries, 2); assert.equal(lk.title, 'Staff IDs');
    r = await call('GET', '/v1/collects/entries?id=' + cid, null, to); assert.equal(r.j.entries.length, 2);
    assert.ok(!JSON.stringify(r.j).includes('Dana'), 'server holds only sealed data'); assert.deepEqual(await open(r.j.entries[0].sealed), entry, 'owner can open');
    const eids = r.j.entries.map(e => e.id);
    r = await call('GET', '/v1/collects/entries?id=' + cid, null, tx); assert.equal(r.s, 404, "another account can't read them");
    r = await call('POST', '/v1/collects/delete', { id: cid }, tx); assert.equal(r.s, 404);
    r = await call('POST', '/v1/collects/entries/delete', { id: cid, ids: [eids[0]] }, to); assert.equal(r.j.deleted, 1);
    r = await call('GET', '/v1/collect?id=' + cid); assert.equal(r.j.open, true, 'room again after import');
    r = await call('POST', '/v1/collects/update', { id: cid, open: false }, to); assert.equal(r.j.open, false);
    r = await call('POST', '/v1/collect/submit', { id: cid, sealed: await seal({ name: 'Late' }) }); assert.equal(r.s, 410); assert.equal(r.j.error, 'closed');
    r = await call('POST', '/v1/collects/delete', { id: cid }, to); assert.equal(r.s, 200);
    r = await call('GET', '/v1/collect?id=' + cid); assert.equal(r.s, 404, 'deleted link gone');
    console.log('collection links passed');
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
    // paid outside Stripe (Cash App via watchkeel.shop): {id, markPaid: true, note} runs the same paid step as a card payment
    r = await call('POST', '/v1/orders', { spec: { ...dspec, people: [{ name: 'Q' }] } }, to); const cord = r.j.id;
    r = await own('POST', '/v1/admin/order', { id: cord, markPaid: true, note: 'Paid with Cash App (WK-7F3K9Q)' }); assert.equal(r.s, 409, 'a draft (no file yet) is not marked paid');
    r = await put(cord, fakePdf(2)); assert.equal(r.j.status, 'new');
    r = await own('GET', '/v1/admin/order?id=' + cord); assert.equal(r.j.order.price.total, 300, 'price.total is in cents'); assert.equal(r.j.order.spec.contact.email, 'd@example.com'); assert.equal(r.j.order.paid_at, null);
    r = await own('POST', '/v1/admin/order', { id: cord, markPaid: true, note: 'Paid with Cash App (WK-7F3K9Q)' }); assert.equal(r.s, 200);
    assert.equal(r.j.order.status, 'delivered', 'design-only files unlock once paid'); assert.ok(r.j.order.paid_at); assert.equal(r.j.alreadyPaid, false);
    assert.equal(r.j.order.history.at(-1).note, 'Paid with Cash App (WK-7F3K9Q)'); const hl = r.j.order.history.length;
    g = await fetch(API + '/v1/orders/file?id=' + cord, { headers: { Authorization: 'Bearer ' + to } }); assert.equal(g.headers.get('content-type'), 'application/pdf');
    r = await own('POST', '/v1/admin/order', { id: cord, markPaid: true, note: 'Paid with Cash App (WK-7F3K9Q)' }); assert.equal(r.s, 200, 'repeat is fine');
    assert.equal(r.j.alreadyPaid, true); assert.equal(r.j.order.status, 'delivered'); assert.equal(r.j.order.history.length, hl, 'nothing added twice');
    r = await call('POST', '/v1/orders', { spec: { ...spec, sides: 1, people: [{ name: 'Inv' }] } }, to); const pord = r.j.id; await put(pord, fakePdf(1));
    r = await own('POST', '/v1/admin/order', { id: pord, markPaid: true }); assert.equal(r.j.order.status, 'new', 'printed invoice order stays in the print queue'); assert.ok(r.j.order.paid_at);
    r = await own('GET', '/v1/admin/sales?days=30'); const owedNow = r.j.owed.orders;
    r = await call('POST', '/v1/orders', { spec: { ...spec, sides: 1, people: [{ name: 'X' }] } }, to); const xord = r.j.id; await call('POST', '/v1/orders/cancel', { id: xord }, to);
    r = await own('POST', '/v1/admin/order', { id: xord, markPaid: true }); assert.equal(r.s, 409, 'cancelled orders are not marked paid'); assert.equal(r.j.error, 'cancelled');
    r = await own('POST', '/v1/admin/order', { id: 'SK-NOPE0000', markPaid: true }); assert.equal(r.s, 404);
    r = await own('GET', '/v1/admin/sales?days=30'); assert.equal(r.j.owed.orders, owedNow, 'paid invoices are not owed');
    console.log('owner markPaid (Cash App) passed');
    // sales tax: own rates by state (basis points), design-only orders use the customer's state
    r = await own('PUT', '/v1/admin/pricing', { tax: { mode: 'rates', rates: { XX: 500 } } }); assert.equal(r.s, 400, 'unknown state');
    r = await own('PUT', '/v1/admin/pricing', { tax: { mode: 'rates', rates: { fl: 700, TX: 625 }, shipping: true } }); assert.equal(r.s, 200); assert.equal(r.j.pricing.tax.rates.FL, 700);
    r = await call('GET', '/v1/pricing'); assert.equal(r.j.tax.mode, 'rates');
    const one = { ...spec, sides: 1, slot: 'none', people: [{ name: 'Tax One' }] };
    r = await call('POST', '/v1/orders', { spec: one }, to); assert.equal(r.j.price.tax, Math.round((900 + 700) * 625 / 10000), 'TX tax on cards and shipping'); assert.equal(r.j.price.taxState, 'TX');
    assert.equal(r.j.price.total, 900 + 700 + r.j.price.tax);
    r = await call('POST', '/v1/orders', { spec: { ...one, ship: { ...one.ship, state: 'OR' } } }, to); assert.equal(r.j.price.tax, 0, 'no rate set for OR'); assert.equal(r.j.price.total, 1600);
    r = await call('POST', '/v1/orders', { spec: { ...one, shipEach: true, people: [{ name: 'T', ship: home('T', 'TX') }, { name: 'O', ship: home('O', 'OR') }] } }, tx);
    assert.equal(r.j.price.tax, Math.round((900 + 450) * 625 / 10000), 'each card taxed where it goes'); assert.equal(r.j.price.taxState, 'TX');
    r = await call('POST', '/v1/orders', { spec: { ...dspec, people: [{ name: 'D' }] } }, to); assert.equal(r.s, 400); assert.equal(r.j.error, 'state', 'design-only orders need a state when taxed');
    r = await call('POST', '/v1/orders', { spec: { ...dspec, contact: { ...dspec.contact, state: 'fl' }, people: [{ name: 'D' }] } }, to); assert.equal(r.j.price.tax, 21); assert.equal(r.j.price.total, 321);
    r = await own('PUT', '/v1/admin/pricing', { tax: { mode: 'stripe' } }); r = await call('POST', '/v1/orders', { spec: one }, to); assert.equal(r.j.price.taxMode, 'stripe'); assert.equal(r.j.price.tax, 0);
    r = await own('PUT', '/v1/admin/pricing', { tax: { mode: 'off' } }); assert.equal(r.j.pricing.tax.mode, 'off'); assert.equal(r.j.email.on, false);
    // order emails are recorded even with email off (status "off"), one per order step
    r = await own('GET', '/v1/admin/order?id=' + ord); const km = r.j.mail.map(m => m.kind + ':' + m.status);
    assert.ok(km.includes('received:off') && km.includes('shipped:off'), 'received and shipped emails recorded: ' + km.join(','));
    assert.equal(r.j.mail.find(m => m.kind === 'received').to, 'pat@example.com');
    r = await own('POST', '/v1/admin/order', { id: ord, status: 'shipped' }); r = await own('GET', '/v1/admin/order?id=' + ord);
    assert.equal(r.j.mail.filter(m => m.kind === 'shipped').length, 1, 'not sent twice');
    r = await own('GET', '/v1/admin/mail'); assert.equal(r.s, 200); assert.equal(r.j.email.on, false); assert.ok(r.j.mail.length >= 2);
    r = await own('POST', '/v1/admin/mail', { action: 'test', to: 'x@example.com' }); assert.equal(r.s, 409, 'email off');
    console.log('sales tax and order email log passed');
    // customer plan and email choice; owner account detail, plan, sales, recipients, export controls
    r = await call('GET', '/v1/me', null, to); assert.equal(r.s, 200); assert.equal(r.j.pro, false); assert.equal(r.j.email, false);
    r = await call('PUT', '/v1/me', { news: 'yes' }, to); assert.equal(r.s, 400);
    r = await call('PUT', '/v1/me', { news: true }, to); assert.equal(r.j.news, true);
    r = await own('POST', '/v1/admin/account', { id: oid, action: 'flags', pro: true, note: 'Pays by invoice\nnet 30' }); assert.equal(r.s, 200);
    r = await call('GET', '/v1/me', null, to); assert.ok(r.j.pro && r.j.news, 'owner grants clean exports');
    r = await own('GET', '/v1/admin/account?id=' + oid); assert.equal(r.s, 200); assert.equal(r.j.account.pro, true); assert.equal(r.j.account.note, 'Pays by invoice net 30');
    assert.ok(r.j.orders.length >= 2 && r.j.spent >= 10080, 'spend counts sold orders');
    r = await own('GET', '/v1/admin/accounts?filter=pro'); assert.ok(r.j.accounts.some(a => a.id === oid && a.pro && a.spent > 0));
    r = await own('GET', '/v1/admin/sales?days=30'); assert.equal(r.s, 200); assert.equal(r.j.series.length, 30); assert.ok(r.j.revenue >= 10080 && r.j.orders >= 1 && r.j.digital.orders >= 1);
    assert.equal(r.j.revenue, r.j.print.revenue + r.j.digital.revenue);
    r = await own('GET', '/v1/admin/recipients?group=nope'); assert.equal(r.s, 400);
    r = await own('GET', '/v1/admin/recipients?group=all'); assert.equal(r.s, 200); assert.ok(r.j.recipients.every(x => x.email.includes('@')));
    r = await own('PUT', '/v1/admin/settings', { freeExports: 500 }); assert.equal(r.s, 400);
    r = await own('PUT', '/v1/admin/settings', { freeExports: 2, presentWm: false }); assert.equal(r.j.settings.freeExports, 2);
    r = await call('GET', '/v1/notice'); assert.equal(r.j.freeExports, 2); assert.equal(r.j.presentWm, false);
    await own('PUT', '/v1/admin/settings', { freeExports: 5, presentWm: true });
    await own('POST', '/v1/admin/account', { id: oid, action: 'flags', pro: false });
    console.log('plans, sales and controls passed');
    // autopilot and security log
    r = await own('GET', '/v1/admin/autopilot'); assert.equal(r.s, 200); const keys = r.j.jobs.map(j => j.key);
    for (const k of ['sessions', 'orders', 'files', 'limits', 'seclog', 'health']) assert.ok(keys.includes(k), 'job ' + k);
    r = await own('POST', '/v1/admin/autopilot', { key: 'health', action: 'run' }); assert.equal(r.s, 200); assert.equal(r.j.job.health, 'ok'); assert.match(r.j.job.result, /^ok in/);
    r = await own('POST', '/v1/admin/autopilot', { key: 'sessions', action: 'pause' }); assert.equal(r.j.job.paused, true); assert.equal(r.j.job.health, 'paused');
    r = await own('POST', '/v1/admin/autopilot', { key: 'sessions', action: 'resume' }); assert.equal(r.j.job.paused, false);
    r = await own('POST', '/v1/admin/autopilot', { key: 'nope', action: 'run' }); assert.equal(r.s, 404);
    r = await own('POST', '/v1/admin/autopilot', { key: 'health', action: 'boom' }); assert.equal(r.s, 400);
    await new Promise(z => setTimeout(z, 300));
    r = await own('GET', '/v1/admin/security?account=' + aid); assert.equal(r.s, 200);
    const kinds = r.j.events.map(e => e.kind);
    for (const k of ['register', 'login', 'login_fail', 'admin']) assert.ok(kinds.includes(k), 'logged ' + k);
    assert.ok(r.j.day.logins >= 1 && r.j.day.failed >= 1 && typeof r.j.guarded === 'boolean');
    assert.ok(r.j.events.every(e => !/auth|dek|salt/.test(JSON.stringify(e)) || e.kind === 'admin'), 'no secrets in the log');
    r = await own('GET', '/v1/admin/security?kind=admin'); assert.ok(r.j.events.length && r.j.events.every(e => e.kind === 'admin'));
    assert.ok(r.j.events.some(e => /autopilot pause|autopilot sessions|autopilot/.test(e.detail)), 'owner actions logged');
    r = await own('GET', '/v1/admin/security?kind=bogus'); assert.equal(r.s, 400);
    r = await own('GET', '/v1/admin/overview', null, 'y'.repeat(40)); r = await own('GET', '/v1/admin/security?kind=admin_fail'); assert.ok(r.j.events.length >= 1, 'bad owner token logged');
    // the customer's own view: their events and devices, addresses shortened
    r = await call('GET', '/v1/me/security', null, to); assert.equal(r.s, 200); assert.ok(r.j.events.some(e => e.kind === 'register'));
    assert.ok(r.j.sessions.some(x => x.current), 'this device marked'); assert.ok(r.j.events.every(e => !e.ip || /x$|…$/.test(e.ip)), 'addresses masked');
    r = await call('GET', '/v1/me/security'); assert.equal(r.s, 401);
    // a made-up address on the left of X-Forwarded-For is not trusted
    const xf = await fetch(API + '/v1/login', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '1.2.3.4, 203.0.113.9' }, body: JSON.stringify({ id: oid, auth: h() }) });
    assert.equal(xf.status, 401); await new Promise(z => setTimeout(z, 200));
    r = await own('GET', '/v1/admin/security?kind=login_fail&account=' + oid); assert.equal(r.j.events[0].ip, '203.0.113.9', 'last public address used');
    console.log('autopilot and security log passed');
    console.log('owner routes passed');
  } else console.log('(owner routes skipped: set ADMIN_TOKEN)');
  // body caps and HTTPS only
  { const big = await fetch(API + '/v1/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: 'x'.repeat(100000) }) });
    assert.strictEqual(big.status, 413, 'sign-in bodies are capped at 64 KB');
    const http = await fetch(API + '/v1/notice', { headers: { 'X-Forwarded-Proto': 'http' } });
    assert.strictEqual(http.status, 403, 'plain HTTP is refused');
    assert.strictEqual((await fetch(API + '/v1/health', { headers: { 'X-Forwarded-Proto': 'http' } })).status, 200, 'health check still works over HTTP');
    console.log('body caps and HTTPS passed'); }
  console.log('API tests passed');
})().catch(e => { console.error('FAIL', e); process.exit(1); });
