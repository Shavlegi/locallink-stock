// Harness tests for the locallink-stock Worker (plain node, no deploy).
// D1Mock over node:sqlite; the Worker module is imported directly.
// Run: node test/stock-harness.mjs
// All secrets here are TEST-ONLY dummies — never use them in production.
import { DatabaseSync } from 'node:sqlite';
import vm from 'node:vm';
import worker from '../src/index.js';

const BASE = 'https://locallink-stock.shao42ia.workers.dev';
const TEST_PASSWORD = 'harness-test-password-do-not-use-in-production';
const SESSION_SECRET = 'harness-test-secret-do-not-use-in-production';
const SLUGS = ['sticker-black', 'sticker-white', 'nfc-card', 'nfc-stand', 'photo-stand'];

class D1Statement {
  constructor(db, sql) { this.db = db; this.sql = sql; this.params = []; }
  bind(...params) { this.params = params; return this; }
  async run() {
    const r = this.db.prepare(this.sql).run(...this.params);
    return { success: true, meta: { changes: r.changes, last_row_id: Number(r.lastInsertRowid) } };
  }
  async first() {
    const row = this.db.prepare(this.sql).get(...this.params);
    return row === undefined ? null : row;
  }
  async all() {
    return { results: this.db.prepare(this.sql).all(...this.params) };
  }
}

class D1Mock {
  constructor(db) { this.db = db; }
  prepare(sql) { return new D1Statement(this.db, sql); }
  async batch(statements) {
    const out = [];
    for (const s of statements) out.push(await s.run());
    return out;
  }
}

async function makeHash(password) {
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, key, 256);
  const b64 = (bytes) => Buffer.from(bytes).toString('base64');
  return 'pbkdf2$100000$' + b64(salt) + '$' + b64(new Uint8Array(bits));
}

const db = new DatabaseSync(':memory:');
const env = {
  STOCK_DB: new D1Mock(db),
  SESSION_SECRET,
  RATE_LIMIT_SALT: 'harness-salt',
  ADMIN_PASSWORD_HASH: await makeHash(TEST_PASSWORD),
};

let passed = 0;
let failed = 0;
const failures = [];
function check(name, cond, extra) {
  if (cond) { passed++; console.log('  PASS ' + name); }
  else { failed++; failures.push(name); console.log('  FAIL ' + name + (extra ? ' — ' + extra : '')); }
}

async function req(method, path, { headers = {}, body = null, ip = '10.0.0.1', cf = null } = {}) {
  const init = { method, headers: { 'CF-Connecting-IP': ip, ...headers } };
  if (body !== null) init.body = typeof body === 'string' ? body : JSON.stringify(body);
  const request = new Request(BASE + path, init);
  // Simulate Cloudflare geo (request.cf) — plain node Requests have none.
  if (cf) request.cf = cf;
  return worker.fetch(request, env);
}

// Same as req() but with an explicit full URL (for http/https redirect tests).
async function reqFull(method, url, { headers = {}, body = null, ip = '10.0.0.1' } = {}) {
  const init = { method, headers: { 'CF-Connecting-IP': ip, ...headers } };
  if (body !== null) init.body = typeof body === 'string' ? body : JSON.stringify(body);
  return worker.fetch(new Request(url, init), env);
}

function cookieFrom(res) {
  const setCookie = res.headers.get('set-cookie') || '';
  const m = setCookie.match(/stock_session=[^;]+/);
  return m ? m[0] : null;
}

// ---------- https redirect ----------
{
  const r1 = await reqFull('GET', 'http://locallink-stock.shao42ia.workers.dev/');
  check('http root redirects 301 to https', r1.status === 301 && r1.headers.get('location') === 'https://locallink-stock.shao42ia.workers.dev/', 'status=' + r1.status);
  const r2 = await reqFull('GET', 'http://locallink-stock.shao42ia.workers.dev/api/stock?x=1&y=2');
  check('http redirect preserves path+query', r2.status === 301 && r2.headers.get('location') === 'https://locallink-stock.shao42ia.workers.dev/api/stock?x=1&y=2', r2.headers.get('location'));
  const r3 = await reqFull('GET', 'https://locallink-stock.shao42ia.workers.dev/');
  check('https passes through (no redirect)', r3.status === 200, 'status=' + r3.status);
  const r4 = await reqFull('GET', 'http://localhost:8787/');
  check('http localhost exempt from redirect', r4.status === 200, 'status=' + r4.status);
  const r5 = await reqFull('GET', 'http://127.0.0.1:8787/api/stock');
  check('http 127.0.0.1 exempt from redirect', r5.status === 200, 'status=' + r5.status);
}

// ---------- public status + admin page ----------
{
  const res = await req('GET', '/');
  const data = await res.json();
  check('GET / returns ok status', res.status === 200 && data.ok === true && data.service === 'locallink-stock');
  const page = await req('GET', '/admin');
  const html = await page.text();
  check('GET /admin returns HTML page', page.status === 200 && (page.headers.get('content-type') || '').includes('text/html'));
  check('admin page contains all 5 slugs', SLUGS.every((s) => html.includes('data-row="' + s + '"')));
  check('admin page is Georgian', html.includes('მარაგის მართვა') && html.includes('შენახვა'));
  const nf = await req('GET', '/nope');
  check('unknown route 404', nf.status === 404);
}

// ---------- public stock API ----------
{
  const res = await req('GET', '/api/stock', { ip: '10.0.0.2' });
  const data = await res.json();
  check('GET /api/stock 200', res.status === 200);
  check('GET /api/stock has all 5 slugs', SLUGS.every((s) => data[s] && 'stock' in data[s] && 'incoming' in data[s]));
  check('fresh DB: all values null', SLUGS.every((s) => data[s].stock === null && data[s].incoming === null));
  check('no-store cache header', (res.headers.get('cache-control') || '') === 'no-store');

  const cors = await req('GET', '/api/stock', { ip: '10.0.0.3', headers: { Origin: 'https://locallink.store' } });
  check('CORS allows locallink.store', cors.headers.get('access-control-allow-origin') === 'https://locallink.store');
  const corsHttp = await req('GET', '/api/stock', { ip: '10.0.0.3', headers: { Origin: 'http://locallink.store' } });
  check('CORS allows http locallink.store', corsHttp.headers.get('access-control-allow-origin') === 'http://locallink.store');
  const corsGh = await req('GET', '/api/stock', { ip: '10.0.0.3', headers: { Origin: 'https://shavlegi.github.io' } });
  check('CORS allows github.io', corsGh.headers.get('access-control-allow-origin') === 'https://shavlegi.github.io');
  const corsEvil = await req('GET', '/api/stock', { ip: '10.0.0.3', headers: { Origin: 'https://evil.example' } });
  check('CORS denies other origins', corsEvil.headers.get('access-control-allow-origin') === null);
  const pre = await req('OPTIONS', '/api/stock', { ip: '10.0.0.3', headers: { Origin: 'https://locallink.store' } });
  check('OPTIONS preflight 204 with methods', pre.status === 204 && (pre.headers.get('access-control-allow-methods') || '').includes('GET'));
}

// ---------- auth: login / session / logout ----------
let cookie = null;
{
  const bad = await req('POST', '/api/admin/login', { ip: '10.0.0.4', headers: { 'Content-Type': 'application/json' }, body: { password: 'wrong-password' } });
  check('login rejects wrong password', bad.status === 401);
  const empty = await req('POST', '/api/admin/login', { ip: '10.0.0.4', headers: { 'Content-Type': 'application/json' }, body: {} });
  check('login rejects missing password', empty.status === 401);

  const noAuthGet = await req('GET', '/api/admin/stock', { ip: '10.0.0.5' });
  check('admin stock GET rejects unauthenticated', noAuthGet.status === 401);
  const noAuthPost = await req('POST', '/api/admin/stock', { ip: '10.0.0.5', headers: { 'Content-Type': 'application/json' }, body: { slug: 'nfc-stand', stock: 5, incoming: null } });
  check('admin stock POST rejects unauthenticated', noAuthPost.status === 401);
  const noAuthSession = await req('GET', '/api/admin/session', { ip: '10.0.0.5' });
  check('session check rejects unauthenticated', noAuthSession.status === 401);

  const good = await req('POST', '/api/admin/login', { ip: '10.0.0.6', headers: { 'Content-Type': 'application/json' }, body: { password: TEST_PASSWORD } });
  cookie = cookieFrom(good);
  check('login accepts correct password', good.status === 200 && cookie !== null);
  check('session cookie is HttpOnly + Secure + SameSite=Lax', /HttpOnly/.test(good.headers.get('set-cookie') || '') && /Secure/.test(good.headers.get('set-cookie') || '') && /SameSite=Lax/.test(good.headers.get('set-cookie') || ''));

  const sess = await req('GET', '/api/admin/session', { ip: '10.0.0.6', headers: { Cookie: cookie } });
  check('session check accepts valid cookie', sess.status === 200);
  const badCookie = await req('GET', '/api/admin/session', { ip: '10.0.0.6', headers: { Cookie: 'stock_session=' + '0'.repeat(64) } });
  check('session check rejects forged cookie', badCookie.status === 401);
}

// ---------- login with unset hash: same generic 401, no config leak ----------
{
  const envNoHash = { ...env };
  delete envNoHash.ADMIN_PASSWORD_HASH;
  const res = await worker.fetch(new Request(BASE + '/api/admin/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '10.0.0.20' },
    body: JSON.stringify({ password: 'anything' }),
  }), envNoHash);
  const data = await res.json();
  check('unset hash login returns 401 (not 503)', res.status === 401, 'status=' + res.status);
  check('unset hash error is the generic message', data.error === 'არასწორი პაროლი.', JSON.stringify(data));
}

// ---------- admin upsert + validation ----------
{
  const auth = { Cookie: cookie };
  const up = await req('POST', '/api/admin/stock', { ip: '10.0.0.7', headers: { 'Content-Type': 'application/json', ...auth }, body: { slug: 'nfc-stand', stock: 10, incoming: 20 } });
  const upData = await up.json();
  check('upsert valid values', up.status === 200 && upData.stock === 10 && upData.incoming === 20);

  const pub = await req('GET', '/api/stock', { ip: '10.0.0.8' });
  const pubData = await pub.json();
  check('public API reflects upsert', pubData['nfc-stand'].stock === 10 && pubData['nfc-stand'].incoming === 20);
  check('other slugs still null', pubData['nfc-card'].stock === null && pubData['photo-stand'].incoming === null);

  const zero = await req('POST', '/api/admin/stock', { ip: '10.0.0.7', headers: { 'Content-Type': 'application/json', ...auth }, body: { slug: 'nfc-card', stock: 0, incoming: null } });
  check('upsert stock 0 allowed', zero.status === 200);
  const clear = await req('POST', '/api/admin/stock', { ip: '10.0.0.7', headers: { 'Content-Type': 'application/json', ...auth }, body: { slug: 'nfc-stand', stock: null, incoming: null } });
  check('upsert null clears values', clear.status === 200);
  const pub2 = await req('GET', '/api/stock', { ip: '10.0.0.8' });
  const pubData2 = await pub2.json();
  check('public API shows nulls after clear', pubData2['nfc-stand'].stock === null && pubData2['nfc-stand'].incoming === null);

  const badSlug = await req('POST', '/api/admin/stock', { ip: '10.0.0.7', headers: { 'Content-Type': 'application/json', ...auth }, body: { slug: 'nope', stock: 1, incoming: null } });
  check('upsert rejects unknown slug', badSlug.status === 400);
  const neg = await req('POST', '/api/admin/stock', { ip: '10.0.0.7', headers: { 'Content-Type': 'application/json', ...auth }, body: { slug: 'nfc-stand', stock: -1, incoming: null } });
  check('upsert rejects negative stock', neg.status === 400);
  const big = await req('POST', '/api/admin/stock', { ip: '10.0.0.7', headers: { 'Content-Type': 'application/json', ...auth }, body: { slug: 'nfc-stand', stock: 100000, incoming: null } });
  check('upsert rejects stock > 99999', big.status === 400);
  const frac = await req('POST', '/api/admin/stock', { ip: '10.0.0.7', headers: { 'Content-Type': 'application/json', ...auth }, body: { slug: 'nfc-stand', stock: 1.5, incoming: null } });
  check('upsert rejects fractional stock', frac.status === 400);
  const str = await req('POST', '/api/admin/stock', { ip: '10.0.0.7', headers: { 'Content-Type': 'application/json', ...auth }, body: { slug: 'nfc-stand', stock: '5', incoming: null } });
  check('upsert rejects string stock', str.status === 400);
  const badInc = await req('POST', '/api/admin/stock', { ip: '10.0.0.7', headers: { 'Content-Type': 'application/json', ...auth }, body: { slug: 'nfc-stand', stock: 5, incoming: -3 } });
  check('upsert rejects negative incoming', badInc.status === 400);
  const badJson = await req('POST', '/api/admin/stock', { ip: '10.0.0.7', headers: { 'Content-Type': 'application/json', ...auth }, body: '{not json' });
  check('upsert rejects malformed JSON', badJson.status === 400);

  const adminGet = await req('GET', '/api/admin/stock', { ip: '10.0.0.7', headers: auth });
  const adminData = await adminGet.json();
  check('admin GET returns all slugs', adminGet.status === 200 && SLUGS.every((s) => s in adminData));
  check('admin GET shows stock 0 row', adminData['nfc-card'].stock === 0);
}

// ---------- origin check on mutating calls ----------
{
  const cross = await req('POST', '/api/admin/login', { ip: '10.0.0.9', headers: { 'Content-Type': 'application/json', Origin: 'https://evil.example' }, body: { password: TEST_PASSWORD } });
  check('login rejects cross-site Origin', cross.status === 403);
}

// ---------- rate limits ----------
{
  // Login: 5/min per IP hash.
  let statuses = [];
  for (let i = 0; i < 6; i++) {
    const r = await req('POST', '/api/admin/login', { ip: '10.0.0.10', headers: { 'Content-Type': 'application/json' }, body: { password: 'wrong' } });
    statuses.push(r.status);
  }
  check('login rate limit: 5 attempts then 429', statuses.slice(0, 5).every((s) => s === 401) && statuses[5] === 429, statuses.join(','));

  // Public stock: 120/min per IP hash.
  let last = 0;
  for (let i = 0; i < 121; i++) {
    const r = await req('GET', '/api/stock', { ip: '10.0.0.11' });
    last = r.status;
  }
  check('public stock rate limit: 121st request 429', last === 429, 'last=' + last);
  const otherIp = await req('GET', '/api/stock', { ip: '10.0.0.12' });
  check('rate limit is per-IP (other IP still 200)', otherIp.status === 200);
}

// ---------- security events ----------
{
  const countEvents = (type) => db.prepare('SELECT COUNT(*) AS n FROM security_events WHERE event = ?').get(type).n;

  const beforeFailed = countEvents('login_failed');
  await req('POST', '/api/admin/login', { ip: '10.0.0.21', headers: { 'Content-Type': 'application/json' }, body: { password: 'wrong' } });
  check('failed login writes login_failed event', countEvents('login_failed') === beforeFailed + 1);

  const beforeLimited = countEvents('login_rate_limited');
  let statuses = [];
  for (let i = 0; i < 6; i++) {
    const r = await req('POST', '/api/admin/login', { ip: '10.0.0.22', headers: { 'Content-Type': 'application/json' }, body: { password: 'wrong' } });
    statuses.push(r.status);
  }
  check('rate-limited login writes login_rate_limited event', statuses[5] === 429 && countEvents('login_rate_limited') === beforeLimited + 1, statuses.join(','));

  const rows = db.prepare('SELECT ip_hash FROM security_events').all();
  check('security events store hashes only (no raw IP)', rows.length > 0 && rows.every((r) => /^[0-9a-f]{64}$/.test(r.ip_hash)), 'rows=' + rows.length);

  const list = await req('GET', '/api/admin/security-events', { ip: '10.0.0.7', headers: { Cookie: cookie } });
  const listData = await list.json();
  check('admin security-events endpoint 200 with cookie', list.status === 200 && Array.isArray(listData.events), 'status=' + list.status);
  check('admin events show truncated hash only', listData.events.length > 0 && listData.events.every((e) => typeof e.ip === 'string' && /^[0-9a-f]{12}$/.test(e.ip)), 'events=' + listData.events.length);
  const listNoAuth = await req('GET', '/api/admin/security-events', { ip: '10.0.0.23' });
  check('admin security-events rejects unauthenticated', listNoAuth.status === 401);

  const page = await req('GET', '/admin');
  const html = await page.text();
  check('admin page shows security events section', html.includes('უსაფრთხოების მოვლენები') && html.includes('/api/admin/security-events'));
}

// ---------- calculator: catalog + quotes ----------
{
  const auth = { Cookie: cookie };
  const noAuthCat = await req('GET', '/api/admin/catalog', { ip: '10.0.0.30' });
  check('catalog rejects unauthenticated', noAuthCat.status === 401);
  const noAuthQ = await req('GET', '/api/admin/quotes', { ip: '10.0.0.30' });
  check('quotes GET rejects unauthenticated', noAuthQ.status === 401);
  const noAuthQP = await req('POST', '/api/admin/quotes', { ip: '10.0.0.30', headers: { 'Content-Type': 'application/json' }, body: { first_name: 'X', items: [{ id: 'logo', qty: 1 }] } });
  check('quotes POST rejects unauthenticated', noAuthQP.status === 401);

  const cat = await req('GET', '/api/admin/catalog', { ip: '10.0.0.31', headers: auth });
  const catData = await cat.json();
  check('catalog 200 with cookie', cat.status === 200 && Array.isArray(catData.items), 'status=' + cat.status);
  check('catalog has 31 items', catData.items.length === 31, 'n=' + catData.items.length);
  const byId = {};
  for (const it of catData.items) byId[it.id] = it;
  check('catalog prices match price list', byId['gbp-create'].price === 10 && byId['gbp-all'].price === 50 && byId['vip2'].price === 149 && byId['prod-photo-stand'].price === 60);
  check('catalog editable flags', byId['site-build'].editable === true && byId['banner'].editable === true && byId['gbp-create'].editable === false && byId['logo'].editable === false);
  check('catalog monthly flags', byId['m-reviews'].monthly === true && byId['vip1'].monthly === true && byId['logo'].monthly === false && byId['call-day'].monthly === false);
  check('catalog has all 10 groups', new Set(catData.items.map((i) => i.group)).size === 10);

  const emptyList = await req('GET', '/api/admin/quotes', { ip: '10.0.0.31', headers: auth });
  const emptyData = await emptyList.json();
  check('quotes list starts empty', emptyList.status === 200 && Array.isArray(emptyData.quotes) && emptyData.quotes.length === 0);

  const noName = await req('POST', '/api/admin/quotes', { ip: '10.0.0.31', headers: { 'Content-Type': 'application/json', ...auth }, body: { first_name: '  ', items: [{ id: 'logo', qty: 1 }] } });
  check('quote rejects empty first name', noName.status === 400);
  const noItems = await req('POST', '/api/admin/quotes', { ip: '10.0.0.31', headers: { 'Content-Type': 'application/json', ...auth }, body: { first_name: 'Nika', items: [] } });
  check('quote rejects empty items', noItems.status === 400);
  const badId = await req('POST', '/api/admin/quotes', { ip: '10.0.0.31', headers: { 'Content-Type': 'application/json', ...auth }, body: { first_name: 'Nika', items: [{ id: 'nope', qty: 1 }] } });
  check('quote rejects unknown item id', badId.status === 400);
  const dup = await req('POST', '/api/admin/quotes', { ip: '10.0.0.31', headers: { 'Content-Type': 'application/json', ...auth }, body: { first_name: 'Nika', items: [{ id: 'logo', qty: 1 }, { id: 'logo', qty: 1 }] } });
  check('quote rejects duplicate item id', dup.status === 400);
  const qty0 = await req('POST', '/api/admin/quotes', { ip: '10.0.0.31', headers: { 'Content-Type': 'application/json', ...auth }, body: { first_name: 'Nika', items: [{ id: 'logo', qty: 0 }] } });
  check('quote rejects qty 0', qty0.status === 400);
  const qty100 = await req('POST', '/api/admin/quotes', { ip: '10.0.0.31', headers: { 'Content-Type': 'application/json', ...auth }, body: { first_name: 'Nika', items: [{ id: 'logo', qty: 100 }] } });
  check('quote rejects qty 100', qty100.status === 400);
  // Client-sent prices are ignored entirely (see end of this block);
  // the two old editable-price rejection tests moved there.
  const crossQ = await req('POST', '/api/admin/quotes', { ip: '10.0.0.31', headers: { 'Content-Type': 'application/json', Origin: 'https://evil.example', ...auth }, body: { first_name: 'Nika', items: [{ id: 'logo', qty: 1 }] } });
  check('quotes POST rejects cross-site Origin', crossQ.status === 403);

  // Client-sent prices ignored; totals split once/monthly.
  const q1 = await req('POST', '/api/admin/quotes', { ip: '10.0.0.31', headers: { 'Content-Type': 'application/json', ...auth }, body: { first_name: 'Nika', last_name: 'Test', phone: '597 111 222', note: 'test note', items: [{ id: 'logo', qty: 2, price: 999 }, { id: 'site-build', qty: 1, price: 999 }, { id: 'm-care', qty: 1 }, { id: 'prod-nfc-stand', qty: 3 }] } });
  const q1Data = await q1.json();
  check('quote create 200 with totals', q1.status === 200 && q1Data.total_once === 220 && q1Data.total_monthly === 25, JSON.stringify(q1Data));
  const q1id = q1Data.id;
  check('quote create returns numeric id', Number.isInteger(q1id) && q1id > 0, 'id=' + q1id);

  const list1 = await req('GET', '/api/admin/quotes', { ip: '10.0.0.31', headers: auth });
  const list1Data = await list1.json();
  check('quotes list has the saved card', list1Data.quotes.length === 1 && list1Data.quotes[0].id === q1id);
  const card = list1Data.quotes[0];
  check('card keeps client fields', card.first_name === 'Nika' && card.last_name === 'Test' && card.phone === '597 111 222' && card.note === 'test note');
  check('card items snapshot has names + enforced prices', card.items.length === 4 && card.items.find((i) => i.id === 'logo').price === 10 && card.items.find((i) => i.id === 'site-build').price === 50 && card.items.find((i) => i.id === 'prod-nfc-stand').qty === 3);
  check('card monthly flag on snapshot', card.items.find((i) => i.id === 'm-care').monthly === true && card.items.find((i) => i.id === 'logo').monthly === false);

  const q2 = await req('POST', '/api/admin/quotes', { ip: '10.0.0.31', headers: { 'Content-Type': 'application/json', ...auth }, body: { first_name: 'Gio', items: [{ id: 'gbp-all', qty: 1 }] } });
  check('second quote create 200', q2.status === 200);
  const list2 = await req('GET', '/api/admin/quotes', { ip: '10.0.0.31', headers: auth });
  const list2Data = await list2.json();
  check('quotes list newest first', list2Data.quotes.length === 2 && list2Data.quotes[0].first_name === 'Gio' && list2Data.quotes[1].first_name === 'Nika');

  const delNoAuth = await req('DELETE', '/api/admin/quotes/' + q1id, { ip: '10.0.0.32' });
  check('quote DELETE rejects unauthenticated', delNoAuth.status === 401);
  const delCross = await req('DELETE', '/api/admin/quotes/' + q1id, { ip: '10.0.0.31', headers: { Origin: 'https://evil.example', ...auth } });
  check('quote DELETE rejects cross-site Origin', delCross.status === 403);
  const delBad = await req('DELETE', '/api/admin/quotes/abc', { ip: '10.0.0.31', headers: auth });
  check('quote DELETE rejects non-numeric id', delBad.status === 400);
  const delMissing = await req('DELETE', '/api/admin/quotes/99999', { ip: '10.0.0.31', headers: auth });
  check('quote DELETE missing id 404', delMissing.status === 404);
  const del = await req('DELETE', '/api/admin/quotes/' + q1id, { ip: '10.0.0.31', headers: auth });
  check('quote DELETE 200', del.status === 200);
  const list3 = await req('GET', '/api/admin/quotes', { ip: '10.0.0.31', headers: auth });
  const list3Data = await list3.json();
  check('deleted card gone from list', list3Data.quotes.length === 1 && list3Data.quotes[0].first_name === 'Gio');

  const page = await req('GET', '/admin');
  const html = await page.text();
  check('admin page has calculator tab + endpoints', html.includes('კალკულატორი') && html.includes('/api/admin/quotes') && html.includes('/api/admin/catalog') && html.includes('tab-btn-calc'));
  check('admin page enforces bundle exclusivity in UI', html.includes('enforceBundle') && html.includes('gbp-all') && html.includes('gbp-verify'));
  check('admin page shows prices before checking (qty hidden until checked)', html.includes('.calc-ctl .qty-input{display:none}') && html.includes('.calc-item.on .calc-ctl .qty-input{display:block}'));

  // Bundle + component in one quote must be rejected server-side.
  const bundleMix = await req('POST', '/api/admin/quotes', { ip: '10.0.0.31', headers: { 'Content-Type': 'application/json', ...auth }, body: { first_name: 'Nika', items: [{ id: 'gbp-all', qty: 1 }, { id: 'gbp-create', qty: 1 }] } });
  check('quote rejects bundle + component together', bundleMix.status === 400);
  const bundleMix2 = await req('POST', '/api/admin/quotes', { ip: '10.0.0.31', headers: { 'Content-Type': 'application/json', ...auth }, body: { first_name: 'Nika', items: [{ id: 'gbp-verify', qty: 1 }, { id: 'gbp-all', qty: 1 }, { id: 'logo', qty: 1 }] } });
  check('quote rejects bundle + component among others', bundleMix2.status === 400);
  const bundleOnly = await req('POST', '/api/admin/quotes', { ip: '10.0.0.31', headers: { 'Content-Type': 'application/json', ...auth }, body: { first_name: 'Nika', items: [{ id: 'gbp-all', qty: 1 }] } });
  check('quote accepts bundle alone', bundleOnly.status === 200);
  const partsOnly = await req('POST', '/api/admin/quotes', { ip: '10.0.0.31', headers: { 'Content-Type': 'application/json', ...auth }, body: { first_name: 'Nika', items: [{ id: 'gbp-create', qty: 1 }, { id: 'gbp-fill', qty: 1 }, { id: 'gbp-verify', qty: 1 }] } });
  const partsOnlyData = await partsOnly.json();
  check('quote accepts all three parts (60 total)', partsOnly.status === 200 && partsOnlyData.total_once === 60, JSON.stringify(partsOnlyData));

  // Client-sent prices are IGNORED — quotes always use effective catalog prices.
  const negPrice = await req('POST', '/api/admin/quotes', { ip: '10.0.0.31', headers: { 'Content-Type': 'application/json', ...auth }, body: { first_name: 'Nika', items: [{ id: 'site-build', qty: 1, price: -5 }] } });
  const negPriceData = await negPrice.json();
  check('quote ignores negative client-sent price (200 at effective price)', negPrice.status === 200 && negPriceData.total_once === 50, JSON.stringify(negPriceData));
  const fracPrice = await req('POST', '/api/admin/quotes', { ip: '10.0.0.31', headers: { 'Content-Type': 'application/json', ...auth }, body: { first_name: 'Nika', items: [{ id: 'site-build', qty: 1, price: 50.5 }] } });
  const fracPriceData = await fracPrice.json();
  check('quote ignores fractional client-sent price (200 at effective price)', fracPrice.status === 200 && fracPriceData.total_once === 50, JSON.stringify(fracPriceData));
  const sent999 = await req('POST', '/api/admin/quotes', { ip: '10.0.0.31', headers: { 'Content-Type': 'application/json', ...auth }, body: { first_name: 'Nika', items: [{ id: 'site-build', qty: 1, price: 999 }] } });
  const sent999Data = await sent999.json();
  check('quote ignores client-sent 999 (200 at effective price)', sent999.status === 200 && sent999Data.total_once === 50, JSON.stringify(sent999Data));
  const list4 = await req('GET', '/api/admin/quotes', { ip: '10.0.0.31', headers: auth });
  const list4Data = await list4.json();
  check('stored snapshot keeps effective price, not sent price', list4Data.quotes[0].items[0].id === 'site-build' && list4Data.quotes[0].items[0].price === 50);
}

// ---------- prices: overrides + public API ----------
{
  const auth = { Cookie: cookie };
  const jsonHeaders = { 'Content-Type': 'application/json', ...auth };

  const pub0 = await req('GET', '/api/prices', { ip: '10.0.0.40' });
  const pub0Data = await pub0.json();
  check('GET /api/prices 200 with empty overrides', pub0.status === 200 && pub0Data.prices && Object.keys(pub0Data.prices).length === 0, JSON.stringify(pub0Data));
  check('GET /api/prices no-store', (pub0.headers.get('cache-control') || '') === 'no-store');
  const corsP = await req('GET', '/api/prices', { ip: '10.0.0.41', headers: { Origin: 'https://locallink.store' } });
  check('prices CORS allows locallink.store', corsP.headers.get('access-control-allow-origin') === 'https://locallink.store');
  const corsPE = await req('GET', '/api/prices', { ip: '10.0.0.41', headers: { Origin: 'https://evil.example' } });
  check('prices CORS denies other origins', corsPE.headers.get('access-control-allow-origin') === null);
  const preP = await req('OPTIONS', '/api/prices', { ip: '10.0.0.41', headers: { Origin: 'https://locallink.store' } });
  check('prices OPTIONS preflight 204', preP.status === 204 && (preP.headers.get('access-control-allow-methods') || '').includes('GET'));

  const noAuthGet = await req('GET', '/api/admin/prices', { ip: '10.0.0.42' });
  check('admin prices GET rejects unauthenticated', noAuthGet.status === 401);
  const noAuthPost = await req('POST', '/api/admin/prices', { ip: '10.0.0.42', headers: { 'Content-Type': 'application/json' }, body: { id: 'logo', price: 15 } });
  check('admin prices POST rejects unauthenticated', noAuthPost.status === 401);
  const noAuthDel = await req('DELETE', '/api/admin/prices/logo', { ip: '10.0.0.42' });
  check('admin prices DELETE rejects unauthenticated', noAuthDel.status === 401);

  const list = await req('GET', '/api/admin/prices', { ip: '10.0.0.43', headers: auth });
  const listData = await list.json();
  check('admin prices GET 200 with 31 items (26 services + 5 products)', list.status === 200 && Array.isArray(listData.items) && listData.items.length === 31, 'n=' + (listData.items && listData.items.length));
  check('admin prices includes products group', listData.items.filter((i) => i.id.startsWith('prod-')).length === 5 && listData.items.filter((i) => i.id.startsWith('prod-')).every((i) => i.group === 'NFC პროდუქტები' && i.defaultPrice === i.price));
  check('admin prices defaults + flags', listData.items.every((i) => i.price === i.defaultPrice && i.overridden === false && 'monthly' in i && 'editable' in i && 'group' in i));

  const badId = await req('POST', '/api/admin/prices', { ip: '10.0.0.43', headers: jsonHeaders, body: { id: 'nope', price: 15 } });
  check('prices POST rejects unknown id', badId.status === 400);
  const prodId = await req('POST', '/api/admin/prices', { ip: '10.0.0.43', headers: jsonHeaders, body: { id: 'prod-nfc-stand', price: 55 } });
  const prodIdData = await prodId.json();
  check('prices POST allows product id', prodId.status === 200 && prodIdData.overridden === true && prodIdData.price === 55, JSON.stringify(prodIdData));
  // Clean up so later public-prices checks in this block stay exact.
  await req('DELETE', '/api/admin/prices/prod-nfc-stand', { ip: '10.0.0.43', headers: auth });
  const neg = await req('POST', '/api/admin/prices', { ip: '10.0.0.43', headers: jsonHeaders, body: { id: 'logo', price: -1 } });
  check('prices POST rejects negative price', neg.status === 400);
  const frac = await req('POST', '/api/admin/prices', { ip: '10.0.0.43', headers: jsonHeaders, body: { id: 'logo', price: 15.5 } });
  check('prices POST rejects fractional price', frac.status === 400);
  const str = await req('POST', '/api/admin/prices', { ip: '10.0.0.43', headers: jsonHeaders, body: { id: 'logo', price: '15' } });
  check('prices POST rejects string price', str.status === 400);
  const big = await req('POST', '/api/admin/prices', { ip: '10.0.0.43', headers: jsonHeaders, body: { id: 'logo', price: 100000 } });
  check('prices POST rejects price > 99999', big.status === 400);
  const missing = await req('POST', '/api/admin/prices', { ip: '10.0.0.43', headers: jsonHeaders, body: { id: 'logo' } });
  check('prices POST rejects missing price', missing.status === 400);
  const cross = await req('POST', '/api/admin/prices', { ip: '10.0.0.43', headers: { 'Content-Type': 'application/json', Origin: 'https://evil.example', ...auth }, body: { id: 'logo', price: 15 } });
  check('prices POST rejects cross-site Origin', cross.status === 403);

  const ov = await req('POST', '/api/admin/prices', { ip: '10.0.0.43', headers: jsonHeaders, body: { id: 'logo', price: 15 } });
  const ovData = await ov.json();
  check('prices POST override 200', ov.status === 200 && ovData.overridden === true && ovData.price === 15, JSON.stringify(ovData));
  const pub1 = await req('GET', '/api/prices', { ip: '10.0.0.40' });
  const pub1Data = await pub1.json();
  check('public prices shows override only', pub1Data.prices.logo === 15 && Object.keys(pub1Data.prices).length === 1, JSON.stringify(pub1Data));
  const cat1 = await req('GET', '/api/admin/catalog', { ip: '10.0.0.43', headers: auth });
  const cat1Data = await cat1.json();
  check('catalog uses effective price', cat1Data.items.find((i) => i.id === 'logo').price === 15);
  const qEff = await req('POST', '/api/admin/quotes', { ip: '10.0.0.43', headers: jsonHeaders, body: { first_name: 'T', items: [{ id: 'logo', qty: 2, price: 999 }] } });
  const qEffData = await qEff.json();
  check('quote charges effective fixed price', qEff.status === 200 && qEffData.total_once === 30, JSON.stringify(qEffData));

  await req('POST', '/api/admin/prices', { ip: '10.0.0.43', headers: jsonHeaders, body: { id: 'site-build', price: 80 } });
  const qEdit = await req('POST', '/api/admin/quotes', { ip: '10.0.0.43', headers: jsonHeaders, body: { first_name: 'T', items: [{ id: 'site-build', qty: 1 }] } });
  const qEditData = await qEdit.json();
  check('quote uses effective price for from-item', qEdit.status === 200 && qEditData.total_once === 80, JSON.stringify(qEditData));
  const qEditSent = await req('POST', '/api/admin/quotes', { ip: '10.0.0.43', headers: jsonHeaders, body: { first_name: 'T', items: [{ id: 'site-build', qty: 1, price: 999 }] } });
  const qEditSentData = await qEditSent.json();
  check('quote ignores sent price on overridden from-item', qEditSent.status === 200 && qEditSentData.total_once === 80, JSON.stringify(qEditSentData));

  const saveDef = await req('POST', '/api/admin/prices', { ip: '10.0.0.43', headers: jsonHeaders, body: { id: 'logo', price: 10 } });
  const saveDefData = await saveDef.json();
  check('saving default removes override', saveDef.status === 200 && saveDefData.overridden === false, JSON.stringify(saveDefData));
  const pub2 = await req('GET', '/api/prices', { ip: '10.0.0.40' });
  const pub2Data = await pub2.json();
  check('public prices drops removed override', !('logo' in pub2Data.prices) && pub2Data.prices['site-build'] === 80, JSON.stringify(pub2Data));

  await req('POST', '/api/admin/prices', { ip: '10.0.0.43', headers: jsonHeaders, body: { id: 'logo', price: 20 } });
  const del = await req('DELETE', '/api/admin/prices/logo', { ip: '10.0.0.43', headers: auth });
  const delData = await del.json();
  check('prices DELETE resets to default', del.status === 200 && delData.price === 10, JSON.stringify(delData));
  const delAgain = await req('DELETE', '/api/admin/prices/logo', { ip: '10.0.0.43', headers: auth });
  check('prices DELETE without override still 200', delAgain.status === 200);
  const delBad = await req('DELETE', '/api/admin/prices/nope', { ip: '10.0.0.43', headers: auth });
  check('prices DELETE rejects unknown id', delBad.status === 400);
  await req('POST', '/api/admin/prices', { ip: '10.0.0.43', headers: jsonHeaders, body: { id: 'prod-nfc-stand', price: 55 } });
  const delProd = await req('DELETE', '/api/admin/prices/prod-nfc-stand', { ip: '10.0.0.43', headers: auth });
  const delProdData = await delProd.json();
  check('prices DELETE resets product id to default', delProd.status === 200 && delProdData.price === 50, JSON.stringify(delProdData));
  const delCross = await req('DELETE', '/api/admin/prices/logo', { ip: '10.0.0.43', headers: { Origin: 'https://evil.example', ...auth } });
  check('prices DELETE rejects cross-site Origin', delCross.status === 403);

  await req('POST', '/api/admin/prices', { ip: '10.0.0.43', headers: jsonHeaders, body: { id: 'gbp-all', price: 55 } });
  const bMix = await req('POST', '/api/admin/quotes', { ip: '10.0.0.43', headers: jsonHeaders, body: { first_name: 'T', items: [{ id: 'gbp-all', qty: 1 }, { id: 'gbp-create', qty: 1 }] } });
  check('bundle rule still enforced with effective prices', bMix.status === 400);
  const bOnly = await req('POST', '/api/admin/quotes', { ip: '10.0.0.43', headers: jsonHeaders, body: { first_name: 'T', items: [{ id: 'gbp-all', qty: 1 }] } });
  const bOnlyData = await bOnly.json();
  check('bundle alone charges effective price', bOnly.status === 200 && bOnlyData.total_once === 55, JSON.stringify(bOnlyData));
  await req('DELETE', '/api/admin/prices/gbp-all', { ip: '10.0.0.43', headers: auth });
  await req('DELETE', '/api/admin/prices/site-build', { ip: '10.0.0.43', headers: auth });
  const pubFinal = await req('GET', '/api/prices', { ip: '10.0.0.40' });
  const pubFinalData = await pubFinal.json();
  check('public prices empty after cleanup', Object.keys(pubFinalData.prices).length === 0, JSON.stringify(pubFinalData));

  let last = 0;
  for (let i = 0; i < 121; i++) {
    const r = await req('GET', '/api/prices', { ip: '10.0.0.44' });
    last = r.status;
  }
  check('public prices rate limit: 121st request 429', last === 429, 'last=' + last);

  const page = await req('GET', '/admin');
  const html = await page.text();
  check('admin page has prices tab', html.includes('tab-btn-prices') && html.includes('ფასები') && html.includes('/api/admin/prices') && html.includes('price-rows'));
  check('admin page delete button is solid red', html.includes('.btn-danger{background:#E5484D'));
  check('calculator has no price inputs', !html.includes('data-price-for'));
}

// ---------- discounts: sale prices + computed % ----------
{
  const auth = { Cookie: cookie };
  const jsonHeaders = { 'Content-Type': 'application/json', ...auth };

  const eqSale = await req('POST', '/api/admin/prices', { ip: '10.0.0.50', headers: jsonHeaders, body: { id: 'logo', price: 10, sale_price: 10 } });
  check('discount rejects sale == price', eqSale.status === 400);
  const gtSale = await req('POST', '/api/admin/prices', { ip: '10.0.0.50', headers: jsonHeaders, body: { id: 'logo', price: 10, sale_price: 11 } });
  check('discount rejects sale > price', gtSale.status === 400);
  const zeroBase = await req('POST', '/api/admin/prices', { ip: '10.0.0.50', headers: jsonHeaders, body: { id: 'logo', price: 0, sale_price: 0 } });
  check('discount rejects sale on price 0', zeroBase.status === 400);
  const negSale = await req('POST', '/api/admin/prices', { ip: '10.0.0.50', headers: jsonHeaders, body: { id: 'logo', price: 10, sale_price: -1 } });
  check('discount rejects negative sale price', negSale.status === 400);
  const fracSale = await req('POST', '/api/admin/prices', { ip: '10.0.0.50', headers: jsonHeaders, body: { id: 'logo', price: 10, sale_price: 7.5 } });
  check('discount rejects fractional sale price', fracSale.status === 400);
  const strSale = await req('POST', '/api/admin/prices', { ip: '10.0.0.50', headers: jsonHeaders, body: { id: 'logo', price: 10, sale_price: '7' } });
  check('discount rejects string sale price', strSale.status === 400);
  const bigSale = await req('POST', '/api/admin/prices', { ip: '10.0.0.50', headers: jsonHeaders, body: { id: 'logo', price: 10, sale_price: 100000 } });
  check('discount rejects sale price > 99999', bigSale.status === 400);
  const unknownSale = await req('POST', '/api/admin/prices', { ip: '10.0.0.50', headers: jsonHeaders, body: { id: 'nope', price: 10, sale_price: 7 } });
  check('discount rejects unknown id', unknownSale.status === 400);
  const prodSale = await req('POST', '/api/admin/prices', { ip: '10.0.0.50', headers: jsonHeaders, body: { id: 'prod-nfc-stand', price: 50, sale_price: 40 } });
  const prodSaleData = await prodSale.json();
  check('discount allows product id (50→40 = 20%)', prodSale.status === 200 && prodSaleData.salePrice === 40 && prodSaleData.discountPct === 20, JSON.stringify(prodSaleData));
  // Clean up so the final empty-maps check in this block stays exact.
  await req('DELETE', '/api/admin/prices/prod-nfc-stand', { ip: '10.0.0.50', headers: auth });
  const noAuthSale = await req('POST', '/api/admin/prices', { ip: '10.0.0.50', headers: { 'Content-Type': 'application/json' }, body: { id: 'logo', price: 10, sale_price: 7 } });
  check('discount POST rejects unauthenticated', noAuthSale.status === 401);
  const crossSale = await req('POST', '/api/admin/prices', { ip: '10.0.0.50', headers: { 'Content-Type': 'application/json', Origin: 'https://evil.example', ...auth }, body: { id: 'logo', price: 10, sale_price: 7 } });
  check('discount POST rejects cross-site Origin', crossSale.status === 403);

  // % is computed from base + sale (whole percent, rounded).
  const d1 = await req('POST', '/api/admin/prices', { ip: '10.0.0.50', headers: jsonHeaders, body: { id: 'site-build', price: 50, sale_price: 36 } });
  const d1Data = await d1.json();
  check('50→36 computes 28%', d1.status === 200 && d1Data.salePrice === 36 && d1Data.discountPct === 28 && d1Data.overridden === false, JSON.stringify(d1Data));
  const d2 = await req('POST', '/api/admin/prices', { ip: '10.0.0.50', headers: jsonHeaders, body: { id: 'logo', price: 30, sale_price: 25 } });
  const d2Data = await d2.json();
  check('30→25 computes 17%', d2.status === 200 && d2Data.salePrice === 25 && d2Data.discountPct === 17 && d2Data.overridden === true, JSON.stringify(d2Data));
  const d3 = await req('POST', '/api/admin/prices', { ip: '10.0.0.50', headers: jsonHeaders, body: { id: 'gbp-all', price: 50, sale_price: 25 } });
  const d3Data = await d3.json();
  check('50→25 computes 50%', d3.status === 200 && d3Data.salePrice === 25 && d3Data.discountPct === 50, JSON.stringify(d3Data));

  const list = await req('GET', '/api/admin/prices', { ip: '10.0.0.50', headers: auth });
  const listData = await list.json();
  const byIdP = {};
  for (const it of listData.items) byIdP[it.id] = it;
  check('admin prices list carries sale fields', byIdP['site-build'].salePrice === 36 && byIdP['site-build'].discountPct === 28 && byIdP['logo'].salePrice === 25 && byIdP['logo'].discountPct === 17);
  check('undiscounted item has null sale fields', byIdP['banner'].salePrice === null && byIdP['banner'].discountPct === null);

  const cat = await req('GET', '/api/admin/catalog', { ip: '10.0.0.50', headers: auth });
  const catData = await cat.json();
  const byIdC = {};
  for (const it of catData.items) byIdC[it.id] = it;
  check('catalog carries sale fields', byIdC['site-build'].price === 50 && byIdC['site-build'].salePrice === 36 && byIdC['site-build'].discountPct === 28 && byIdC['logo'].price === 30 && byIdC['logo'].salePrice === 25);

  const pub = await req('GET', '/api/prices', { ip: '10.0.0.51' });
  const pubData = await pub.json();
  check('public prices returns discounts map', pubData.discounts && pubData.discounts['site-build'] === 36 && pubData.discounts['logo'] === 25 && pubData.discounts['gbp-all'] === 25, JSON.stringify(pubData));
  check('public prices map keeps overrides only', pubData.prices.logo === 30 && !('site-build' in pubData.prices) && !('gbp-all' in pubData.prices), JSON.stringify(pubData.prices));
  const corsD = await req('GET', '/api/prices', { ip: '10.0.0.51', headers: { Origin: 'https://locallink.store' } });
  check('prices CORS still allows store with discounts', corsD.headers.get('access-control-allow-origin') === 'https://locallink.store');

  const q = await req('POST', '/api/admin/quotes', { ip: '10.0.0.50', headers: jsonHeaders, body: { first_name: 'T', items: [{ id: 'logo', qty: 2 }] } });
  const qData = await q.json();
  check('quote charges sale price', q.status === 200 && qData.total_once === 50, JSON.stringify(qData));
  const q2 = await req('POST', '/api/admin/quotes', { ip: '10.0.0.50', headers: jsonHeaders, body: { first_name: 'T', items: [{ id: 'site-build', qty: 1 }] } });
  const q2Data = await q2.json();
  check('quote charges sale price on from-item', q2.status === 200 && q2Data.total_once === 36, JSON.stringify(q2Data));
  const qList = await req('GET', '/api/admin/quotes', { ip: '10.0.0.50', headers: auth });
  const qListData = await qList.json();
  check('quote snapshot keeps sale price', qListData.quotes[0].items[0].id === 'site-build' && qListData.quotes[0].items[0].price === 36);

  const bMix = await req('POST', '/api/admin/quotes', { ip: '10.0.0.50', headers: jsonHeaders, body: { first_name: 'T', items: [{ id: 'gbp-all', qty: 1 }, { id: 'gbp-create', qty: 1 }] } });
  check('bundle rule still enforced with discount', bMix.status === 400);
  const bOnly = await req('POST', '/api/admin/quotes', { ip: '10.0.0.50', headers: jsonHeaders, body: { first_name: 'T', items: [{ id: 'gbp-all', qty: 1 }] } });
  const bOnlyData = await bOnly.json();
  check('discounted bundle alone charges sale price', bOnly.status === 200 && bOnlyData.total_once === 25, JSON.stringify(bOnlyData));

  const clr = await req('POST', '/api/admin/prices', { ip: '10.0.0.50', headers: jsonHeaders, body: { id: 'logo', price: 30, sale_price: null } });
  const clrData = await clr.json();
  check('null sale_price clears discount, keeps override', clr.status === 200 && clrData.salePrice === null && clrData.discountPct === null && clrData.overridden === true, JSON.stringify(clrData));
  const pubClr = await req('GET', '/api/prices', { ip: '10.0.0.51' });
  const pubClrData = await pubClr.json();
  check('public maps after clear: override stays, discount gone', pubClrData.prices.logo === 30 && !('logo' in pubClrData.discounts), JSON.stringify(pubClrData));
  await req('POST', '/api/admin/prices', { ip: '10.0.0.50', headers: jsonHeaders, body: { id: 'logo', price: 30, sale_price: 20 } });
  const omit = await req('POST', '/api/admin/prices', { ip: '10.0.0.50', headers: jsonHeaders, body: { id: 'logo', price: 30 } });
  const omitData = await omit.json();
  check('omitted sale_price clears discount', omit.status === 200 && omitData.salePrice === null && omitData.discountPct === null, JSON.stringify(omitData));

  await req('POST', '/api/admin/prices', { ip: '10.0.0.50', headers: jsonHeaders, body: { id: 'logo', price: 30, sale_price: 25 } });
  const del = await req('DELETE', '/api/admin/prices/logo', { ip: '10.0.0.50', headers: auth });
  const delData = await del.json();
  check('DELETE resets override + discount', del.status === 200 && delData.price === 10 && delData.salePrice === null && delData.discountPct === null, JSON.stringify(delData));
  const pubDel = await req('GET', '/api/prices', { ip: '10.0.0.51' });
  const pubDelData = await pubDel.json();
  check('public maps drop reset service', !('logo' in pubDelData.prices) && !('logo' in pubDelData.discounts), JSON.stringify(pubDelData));
  const catDel = await req('GET', '/api/admin/catalog', { ip: '10.0.0.50', headers: auth });
  const catDelData = await catDel.json();
  const logoAfter = catDelData.items.find((i) => i.id === 'logo');
  check('catalog back to default after DELETE', logoAfter.price === 10 && logoAfter.salePrice === null && logoAfter.discountPct === null);

  await req('DELETE', '/api/admin/prices/site-build', { ip: '10.0.0.50', headers: auth });
  await req('DELETE', '/api/admin/prices/gbp-all', { ip: '10.0.0.50', headers: auth });
  const pubFinal = await req('GET', '/api/prices', { ip: '10.0.0.51' });
  const pubFinalData = await pubFinal.json();
  check('public prices + discounts empty after cleanup', Object.keys(pubFinalData.prices).length === 0 && Object.keys(pubFinalData.discounts).length === 0, JSON.stringify(pubFinalData));

  const page = await req('GET', '/admin');
  const html = await page.text();
  check('admin page has sale price inputs + live pct labels', html.includes('data-sale-input') && html.includes('data-sale-pct') && html.includes('refreshSalePct'));
  check('calculator shows struck base + colored discount label', html.includes('class="disc ') && html.includes('discClassFor(pct)') && html.includes('<s>'));
}

// ---------- discount badge colors (red <=20%, yellow 21-50%, green >50%) ----------
{
  const page = await req('GET', '/admin');
  const html = await page.text();
  // Execute the real mapping from the served page (no DOM deps).
  const fnSrc = (html.match(/function discClassFor\(pct\) \{[\s\S]*?\n  \}/) || [])[0];
  check('admin page defines discClassFor', typeof fnSrc === 'string', fnSrc ? '' : 'not found');
  const discClassFor = new Function(fnSrc + '\nreturn discClassFor;')();
  const bands = [[1, 'disc-red'], [20, 'disc-red'], [21, 'disc-yellow'], [33, 'disc-yellow'], [40, 'disc-yellow'], [50, 'disc-yellow'], [51, 'disc-green'], [75, 'disc-green'], [100, 'disc-green']];
  for (const [pct, cls] of bands) {
    check('discClassFor(' + pct + '%) = ' + cls, discClassFor(pct) === cls, discClassFor(pct));
  }
  check('admin CSS: red pill #E5484D + white text', html.includes('.sale-pct.disc-red{background:#E5484D;color:#fff}'));
  check('admin CSS: yellow pill #F5C518 + dark text', html.includes('.sale-pct.disc-yellow{background:#F5C518;color:#1A1A1A}'));
  check('admin CSS: green pill #22C55E + white text', html.includes('.sale-pct.disc-green{background:#22C55E;color:#fff}'));
  check('admin CSS: color classes cover calculator labels too', html.includes('.calc-ctl .disc.disc-red') && html.includes('.calc-ctl .disc.disc-yellow') && html.includes('.calc-ctl .disc.disc-green'));
  check('refreshSalePct assigns color class live', html.includes("pctEl.className = 'sale-pct ' + discClassFor(pct)"));
  check('refreshSalePct clears color class when hidden', html.includes("pctEl.className = 'sale-pct';"));
  check('Prices tab initial label carries color class', html.includes("pctCls") && html.includes("' ' + discClassFor(item.discountPct)"));
  check('calculator discount label uses discClassFor', html.includes("class=\"disc ' + discClassFor(pct) + '\""));
  // The inline <script> lives inside a JS template literal: no backticks/${}.
  const { readFileSync } = await import('node:fs');
  const src = readFileSync(new URL('../src/index.js', import.meta.url), 'utf8');
  const scriptStart = src.indexOf('\n<script>\n');
  const scriptEnd = src.indexOf('</script>', scriptStart);
  const inline = src.slice(scriptStart, scriptEnd);
  check('inline script has no backticks', !inline.includes('`'));
  check('inline script has no ${} interpolations', !inline.includes('${'));
}

// ---------- product prices + add-product (v6) ----------
{
  const auth = { Cookie: cookie };
  const jsonHeaders = { 'Content-Type': 'application/json', ...auth };

  // Product price override flows through /api/prices, catalog and quotes.
  const pov = await req('POST', '/api/admin/prices', { ip: '10.0.0.60', headers: jsonHeaders, body: { id: 'prod-nfc-stand', price: 55 } });
  const povData = await pov.json();
  check('product price override 200', pov.status === 200 && povData.overridden === true && povData.price === 55, JSON.stringify(povData));
  const pubP = await req('GET', '/api/prices', { ip: '10.0.0.61' });
  const pubPData = await pubP.json();
  check('public prices shows product override', pubPData.prices['prod-nfc-stand'] === 55, JSON.stringify(pubPData));
  const catP = await req('GET', '/api/admin/catalog', { ip: '10.0.0.60', headers: auth });
  const catPData = await catP.json();
  check('catalog uses overridden product price', catPData.items.find((i) => i.id === 'prod-nfc-stand').price === 55);
  const qP = await req('POST', '/api/admin/quotes', { ip: '10.0.0.60', headers: jsonHeaders, body: { first_name: 'T', items: [{ id: 'prod-nfc-stand', qty: 2, price: 999 }] } });
  const qPData = await qP.json();
  check('quote charges overridden product price', qP.status === 200 && qPData.total_once === 110, JSON.stringify(qPData));
  const povDef = await req('POST', '/api/admin/prices', { ip: '10.0.0.60', headers: jsonHeaders, body: { id: 'prod-nfc-stand', price: 50 } });
  const povDefData = await povDef.json();
  check('saving default product price removes override', povDef.status === 200 && povDefData.overridden === false, JSON.stringify(povDefData));
  const pubP2 = await req('GET', '/api/prices', { ip: '10.0.0.61' });
  const pubP2Data = await pubP2.json();
  check('public prices drops removed product override', !('prod-nfc-stand' in pubP2Data.prices), JSON.stringify(pubP2Data));

  // Add-product validation.
  const noAuthAdd = await req('POST', '/api/admin/products', { ip: '10.0.0.62', headers: { 'Content-Type': 'application/json' }, body: { name: 'X', price: 10 } });
  check('add-product rejects unauthenticated', noAuthAdd.status === 401);
  const emptyName = await req('POST', '/api/admin/products', { ip: '10.0.0.62', headers: jsonHeaders, body: { name: '   ', price: 10 } });
  check('add-product rejects empty name', emptyName.status === 400);
  const symName = await req('POST', '/api/admin/products', { ip: '10.0.0.62', headers: jsonHeaders, body: { name: '!!!', price: 10 } });
  check('add-product rejects name with no letters', symName.status === 400);
  const negPrice = await req('POST', '/api/admin/products', { ip: '10.0.0.62', headers: jsonHeaders, body: { name: 'Test', price: -1 } });
  check('add-product rejects negative price', negPrice.status === 400);
  const fracPrice = await req('POST', '/api/admin/products', { ip: '10.0.0.62', headers: jsonHeaders, body: { name: 'Test', price: 10.5 } });
  check('add-product rejects fractional price', fracPrice.status === 400);
  const bigPrice = await req('POST', '/api/admin/products', { ip: '10.0.0.62', headers: jsonHeaders, body: { name: 'Test', price: 100000 } });
  check('add-product rejects price > 99999', bigPrice.status === 400);
  const negStock = await req('POST', '/api/admin/products', { ip: '10.0.0.62', headers: jsonHeaders, body: { name: 'Test', price: 10, stock: -2 } });
  check('add-product rejects negative stock', negStock.status === 400);
  const crossAdd = await req('POST', '/api/admin/products', { ip: '10.0.0.62', headers: { 'Content-Type': 'application/json', Origin: 'https://evil.example', ...auth }, body: { name: 'Test', price: 10 } });
  check('add-product rejects cross-site Origin', crossAdd.status === 403);

  // Add a real product (Georgian name → transliterated slug).
  const add = await req('POST', '/api/admin/products', { ip: '10.0.0.62', headers: jsonHeaders, body: { name: 'NFC სტიკერი — მწვანე', price: 18, stock: 7, incoming: 3 } });
  const addData = await add.json();
  check('add-product 200 with transliterated id', add.status === 200 && addData.id === 'prod-nfc-stikeri-mtsvane' && addData.slug === 'nfc-stikeri-mtsvane' && addData.price === 18 && addData.stock === 7 && addData.incoming === 3, JSON.stringify(addData));
  const dup = await req('POST', '/api/admin/products', { ip: '10.0.0.62', headers: jsonHeaders, body: { name: 'NFC სტიკერი — მწვანე', price: 20, stock: 1 } });
  check('add-product rejects duplicate name', dup.status === 400);
  const dupSlug = await req('POST', '/api/admin/products', { ip: '10.0.0.62', headers: jsonHeaders, body: { name: 'NFC სტიკერი მწვანე', price: 20 } });
  check('add-product rejects duplicate slug from different name', dupSlug.status === 400);
  const collide = await req('POST', '/api/admin/products', { ip: '10.0.0.62', headers: jsonHeaders, body: { name: 'nfc stand', price: 20 } });
  check('add-product rejects slug colliding with built-in product', collide.status === 400);

  // The new product appears everywhere.
  const pubS = await req('GET', '/api/stock', { ip: '10.0.0.63' });
  const pubSData = await pubS.json();
  check('public stock lists custom product', pubSData['nfc-stikeri-mtsvane'] && pubSData['nfc-stikeri-mtsvane'].stock === 7 && pubSData['nfc-stikeri-mtsvane'].incoming === 3, JSON.stringify(pubSData['nfc-stikeri-mtsvane']));
  const admS = await req('GET', '/api/admin/stock', { ip: '10.0.0.62', headers: auth });
  const admSData = await admS.json();
  check('admin stock lists custom product with name + price', admSData['nfc-stikeri-mtsvane'] && admSData['nfc-stikeri-mtsvane'].custom === true && admSData['nfc-stikeri-mtsvane'].name === 'NFC სტიკერი — მწვანე' && admSData['nfc-stikeri-mtsvane'].price === 18 && admSData['nfc-stikeri-mtsvane'].stock === 7, JSON.stringify(admSData['nfc-stikeri-mtsvane']));
  const admP = await req('GET', '/api/admin/prices', { ip: '10.0.0.62', headers: auth });
  const admPData = await admP.json();
  const customPriceRow = admPData.items.find((i) => i.id === 'prod-nfc-stikeri-mtsvane');
  check('admin prices lists custom product (32 items)', admPData.items.length === 32 && customPriceRow && customPriceRow.defaultPrice === 18 && customPriceRow.group === 'NFC პროდუქტები' && customPriceRow.custom === true, 'n=' + admPData.items.length);
  const catC = await req('GET', '/api/admin/catalog', { ip: '10.0.0.62', headers: auth });
  const catCData = await catC.json();
  check('catalog lists custom product (32 items)', catCData.items.length === 32 && catCData.items.find((i) => i.id === 'prod-nfc-stikeri-mtsvane').price === 18, 'n=' + catCData.items.length);
  const qC = await req('POST', '/api/admin/quotes', { ip: '10.0.0.62', headers: jsonHeaders, body: { first_name: 'T', items: [{ id: 'prod-nfc-stikeri-mtsvane', qty: 2 }] } });
  const qCData = await qC.json();
  check('quote charges custom product price', qC.status === 200 && qCData.total_once === 36, JSON.stringify(qCData));

  // Custom product price override + reset.
  const cov = await req('POST', '/api/admin/prices', { ip: '10.0.0.62', headers: jsonHeaders, body: { id: 'prod-nfc-stikeri-mtsvane', price: 22 } });
  check('custom product override 200', cov.status === 200 && (await cov.json()).overridden === true);
  const pubC = await req('GET', '/api/prices', { ip: '10.0.0.63' });
  const pubCData = await pubC.json();
  check('public prices shows custom override', pubCData.prices['prod-nfc-stikeri-mtsvane'] === 22, JSON.stringify(pubCData));
  const qC2 = await req('POST', '/api/admin/quotes', { ip: '10.0.0.62', headers: jsonHeaders, body: { first_name: 'T', items: [{ id: 'prod-nfc-stikeri-mtsvane', qty: 1 }] } });
  const qC2Data = await qC2.json();
  check('quote charges overridden custom price', qC2.status === 200 && qC2Data.total_once === 22, JSON.stringify(qC2Data));
  const cdel = await req('DELETE', '/api/admin/prices/prod-nfc-stikeri-mtsvane', { ip: '10.0.0.62', headers: auth });
  const cdelData = await cdel.json();
  check('custom override DELETE resets to base price', cdel.status === 200 && cdelData.price === 18, JSON.stringify(cdelData));

  // Custom product stock updates through the same stock endpoint.
  const sup = await req('POST', '/api/admin/stock', { ip: '10.0.0.62', headers: jsonHeaders, body: { slug: 'nfc-stikeri-mtsvane', stock: 5, incoming: null } });
  check('stock upsert works for custom slug', sup.status === 200);
  const pubS2 = await req('GET', '/api/stock', { ip: '10.0.0.63' });
  const pubS2Data = await pubS2.json();
  check('public stock reflects custom stock update', pubS2Data['nfc-stikeri-mtsvane'].stock === 5 && pubS2Data['nfc-stikeri-mtsvane'].incoming === null);

  const page = await req('GET', '/admin');
  const html = await page.text();
  check('admin page has add-product form', html.includes('ახალი პროდუქტი') && html.includes('/api/admin/products') && html.includes('custom-rows') && html.includes('np-add'));
  check('admin page still shows all 5 built-in slugs', SLUGS.every((s) => html.includes('data-row="' + s + '"')));
}

// ---------- stock tab: price editing (same /api/admin/prices endpoint) ----------
// Simulates the stock card's single save: POST /api/admin/stock for the
// counts, then POST /api/admin/prices for the price (with the current
// sale_price sent back so a discount is never wiped).
{
  const auth = { Cookie: cookie };
  const jsonHeaders = { 'Content-Type': 'application/json', ...auth };

  // Built-in product: stock + price saved together, visible everywhere.
  const st = await req('POST', '/api/admin/stock', { ip: '10.0.0.70', headers: jsonHeaders, body: { slug: 'nfc-stand', stock: 12, incoming: 3 } });
  check('stock flow: stock save 200', st.status === 200, 'status=' + st.status);
  const pr = await req('POST', '/api/admin/prices', { ip: '10.0.0.70', headers: jsonHeaders, body: { id: 'prod-nfc-stand', price: 55, sale_price: null } });
  const prData = await pr.json();
  check('stock flow: built-in price save 200 + overridden', pr.status === 200 && prData.overridden === true && prData.price === 55, JSON.stringify(prData));
  const ap = await req('GET', '/api/admin/prices', { ip: '10.0.0.70', headers: auth });
  const apData = await ap.json();
  const standRow = apData.items.find((i) => i.id === 'prod-nfc-stand');
  check('stock flow: prices API shows new built-in price', standRow && standRow.price === 55 && standRow.overridden === true && standRow.defaultPrice === 50, JSON.stringify(standRow));
  const cat = await req('GET', '/api/admin/catalog', { ip: '10.0.0.70', headers: auth });
  const catData = await cat.json();
  check('stock flow: catalog shows new built-in price', catData.items.find((i) => i.id === 'prod-nfc-stand').price === 55);
  const pub = await req('GET', '/api/prices', { ip: '10.0.0.71' });
  const pubData = await pub.json();
  check('stock flow: public prices shows new built-in price', pubData.prices['prod-nfc-stand'] === 55, JSON.stringify(pubData.prices));
  const admS = await req('GET', '/api/admin/stock', { ip: '10.0.0.70', headers: auth });
  const admSData = await admS.json();
  check('stock flow: stock counts saved alongside', admSData['nfc-stand'].stock === 12 && admSData['nfc-stand'].incoming === 3, JSON.stringify(admSData['nfc-stand']));
  const reset = await req('DELETE', '/api/admin/prices/prod-nfc-stand', { ip: '10.0.0.70', headers: auth });
  const resetData = await reset.json();
  check('stock flow: reset built-in price to default', reset.status === 200 && resetData.price === 50, JSON.stringify(resetData));

  // Custom product: price edit keeps its creation price as the default.
  const cpr = await req('POST', '/api/admin/prices', { ip: '10.0.0.70', headers: jsonHeaders, body: { id: 'prod-nfc-stikeri-mtsvane', price: 25, sale_price: null } });
  check('stock flow: custom price save 200', cpr.status === 200 && (await cpr.json()).overridden === true);
  const ap2 = await req('GET', '/api/admin/prices', { ip: '10.0.0.70', headers: auth });
  const ap2Data = await ap2.json();
  const customRow = ap2Data.items.find((i) => i.id === 'prod-nfc-stikeri-mtsvane');
  check('stock flow: prices API shows new custom price', customRow && customRow.price === 25 && customRow.defaultPrice === 18 && customRow.overridden === true, JSON.stringify(customRow));
  const qC = await req('POST', '/api/admin/quotes', { ip: '10.0.0.70', headers: jsonHeaders, body: { first_name: 'T', items: [{ id: 'prod-nfc-stikeri-mtsvane', qty: 1 }] } });
  const qCData = await qC.json();
  check('stock flow: quote charges new custom price', qC.status === 200 && qCData.total_once === 25, JSON.stringify(qCData));
  const creset = await req('DELETE', '/api/admin/prices/prod-nfc-stikeri-mtsvane', { ip: '10.0.0.70', headers: auth });
  check('stock flow: reset custom price to base', creset.status === 200 && (await creset.json()).price === 18);

  // Invalid prices are rejected and change nothing.
  const neg = await req('POST', '/api/admin/prices', { ip: '10.0.0.70', headers: jsonHeaders, body: { id: 'prod-nfc-stand', price: -1 } });
  check('stock flow: negative price rejected', neg.status === 400);
  const big = await req('POST', '/api/admin/prices', { ip: '10.0.0.70', headers: jsonHeaders, body: { id: 'prod-nfc-stand', price: 100000 } });
  check('stock flow: price > 99999 rejected', big.status === 400);
  const frac = await req('POST', '/api/admin/prices', { ip: '10.0.0.70', headers: jsonHeaders, body: { id: 'prod-nfc-stand', price: 55.5 } });
  check('stock flow: fractional price rejected', frac.status === 400);
  const ap3 = await req('GET', '/api/admin/prices', { ip: '10.0.0.70', headers: auth });
  const ap3Data = await ap3.json();
  check('stock flow: rejected saves leave price at default', ap3Data.items.find((i) => i.id === 'prod-nfc-stand').price === 50);

  // A discount survives a stock-tab price save that sends the sale price back.
  const disc = await req('POST', '/api/admin/prices', { ip: '10.0.0.70', headers: jsonHeaders, body: { id: 'prod-nfc-stand', price: 55, sale_price: 40 } });
  const discData = await disc.json();
  check('stock flow: discount set', disc.status === 200 && discData.salePrice === 40 && discData.discountPct === 27, JSON.stringify(discData));
  const keep = await req('POST', '/api/admin/prices', { ip: '10.0.0.70', headers: jsonHeaders, body: { id: 'prod-nfc-stand', price: 60, sale_price: 40 } });
  check('stock flow: price save with sale price kept', keep.status === 200 && (await keep.json()).price === 60);
  const ap4 = await req('GET', '/api/admin/prices', { ip: '10.0.0.70', headers: auth });
  const ap4Data = await ap4.json();
  const discRow = ap4Data.items.find((i) => i.id === 'prod-nfc-stand');
  check('stock flow: discount preserved after price change', discRow && discRow.price === 60 && discRow.salePrice === 40 && discRow.discountPct === 33, JSON.stringify(discRow));
  const qD = await req('POST', '/api/admin/quotes', { ip: '10.0.0.70', headers: jsonHeaders, body: { first_name: 'T', items: [{ id: 'prod-nfc-stand', qty: 1 }] } });
  const qDData = await qD.json();
  check('stock flow: quote charges sale price after edit', qD.status === 200 && qDData.total_once === 40, JSON.stringify(qDData));
  const dreset = await req('DELETE', '/api/admin/prices/prod-nfc-stand', { ip: '10.0.0.70', headers: auth });
  const dresetData = await dreset.json();
  check('stock flow: reset clears price + discount', dreset.status === 200 && dresetData.price === 50 && dresetData.salePrice === null, JSON.stringify(dresetData));

  // Admin page: single combined totals box + price inputs on stock cards.
  const page = await req('GET', '/admin');
  const html = await page.text();
  check('totals merge: single combined box', html.includes('id="total-combined"') && !html.includes('id="total-once"') && !html.includes('id="total-monthly"'));
  check('stock cards have price inputs', html.includes('price-input') && html.includes('ფასი (₾)') && html.includes('row-err') && html.includes('loadStockPrices'));
}

// ---------- receipt copy button ----------
{
  const page = await req('GET', '/admin');
  const html = await page.text();
  check('receipt: copy button in admin page', html.includes('data-copy-receipt') && html.includes('ქვითრის კოპირება'));
  check('receipt: builder + phone + site + due wording', html.includes('receiptText') && html.includes("RECEIPT_PHONE = '597 777 619'") && html.includes("RECEIPT_SITE = 'https://locallink.store'") && html.includes('გადასახდელია') && !html.includes('გადახდილია'));
  check('receipt: copy wiring present', html.includes('[data-copy-receipt]') && html.includes('navigator.clipboard.writeText') && html.includes("execCommand('copy')") && html.includes('დაკოპირდა'));
  // The inline <script> lives inside a JS template literal: no backticks, no ${ }.
  const scriptStart = html.indexOf('<script>');
  const scriptEnd = html.indexOf('</script>', scriptStart);
  const inlineScript = scriptStart >= 0 && scriptEnd > scriptStart ? html.slice(scriptStart + 8, scriptEnd) : '';
  check('receipt: inline script has no backticks or ${ }', inlineScript.length > 0 && !inlineScript.includes('`') && !inlineScript.includes('${'));

  // Seed the effective prices the v2 receipt reads (same values as live
  // admin: bundle parts 15/30/50, bundle base 95 → sale 49, sticker
  // base 25 → sale 15), then fetch the effective catalog the receipt
  // builder reads — the vm tests below run against that real data.
  const authR = { Cookie: cookie };
  const jsonR = { 'Content-Type': 'application/json', ...authR };
  const seed = [
    { id: 'gbp-create', price: 15 },
    { id: 'gbp-fill', price: 30 },
    { id: 'gbp-verify', price: 50 },
    { id: 'gbp-all', price: 95, sale_price: 49 },
    { id: 'prod-sticker-black', price: 25, sale_price: 15 },
  ];
  for (const s of seed) {
    const r = await req('POST', '/api/admin/prices', { ip: '10.0.0.60', headers: jsonR, body: s });
    if (r.status !== 200) check('receipt v2: seed ' + s.id, false, 'status ' + r.status);
  }
  const catRes = await req('GET', '/api/admin/catalog', { ip: '10.0.0.60', headers: authR });
  const catData = await catRes.json();
  const catById = {};
  for (const it of catData.items || []) catById[it.id] = it;
  check('receipt v2: seeded catalog is effective', catById['gbp-create'] && catById['gbp-create'].price === 15 && catById['gbp-fill'].price === 30 && catById['gbp-verify'].price === 50 && catById['gbp-all'].price === 95 && catById['gbp-all'].salePrice === 49 && catById['prod-sticker-black'].price === 25 && catById['prod-sticker-black'].salePrice === 15, JSON.stringify(catData.items));

  // Extract the pure receipt functions from the inline script and run them
  // in a vm with a minimal DOM stub, then verify exact receipt text.
  function extractFn(src, name) {
    const start = src.indexOf('function ' + name + '(');
    if (start < 0) return null;
    let i = src.indexOf('{', start);
    let depth = 0;
    for (; i < src.length; i++) {
      if (src[i] === '{') depth++;
      else if (src[i] === '}') { depth--; if (depth === 0) return src.slice(start, i + 1); }
    }
    return null;
  }
  const phoneLine = (html.match(/var RECEIPT_PHONE = '[^']+';/) || [null])[0];
  const siteLine = (html.match(/var RECEIPT_SITE = '[^']+';/) || [null])[0];
  const gbpPartsLine = (html.match(/var GBP_PARTS = \[[^\]]+\];/) || [null])[0];
  const box = { innerHTML: '' };
  const sandbox = {
    document: {
      getElementById: (id) => (id === 'quote-list' ? box : { addEventListener() {} }),
      createElement: () => ({ style: {}, appendChild() {}, removeChild() {} }),
      body: { appendChild() {}, removeChild() {} },
    },
    console,
  };
  vm.createContext(sandbox);
  const fns = ['escHtml', 'receiptDate', 'catalogEntry', 'receiptPct', 'receiptItemLine', 'bundleLines', 'receiptText', 'renderQuotes'].map((n) => extractFn(inlineScript, n));
  check('receipt: functions extractable from admin page', fns.every((f) => f !== null) && phoneLine !== null && siteLine !== null && gbpPartsLine !== null);
  if (fns.every((f) => f !== null) && phoneLine !== null && siteLine !== null && gbpPartsLine !== null) {
    vm.runInContext(phoneLine + '\n' + siteLine + '\n' + gbpPartsLine + '\nvar quotesById = {};\nvar catalog = null;\n' + fns.join('\n'), sandbox);
    const beka = {
      id: 7, first_name: 'ბექა', last_name: 'ქურციკიძე', phone: '555421455', note: '',
      items: [{ id: 'gbp-all', name: 'სამივე ერთად', qty: 1, price: 49, monthly: false }],
      total_once: 49, total_monthly: 0, created_at: new Date(2026, 10, 30, 17, 54, 28).getTime(),
    };
    // No catalog loaded yet: the bundle falls back to the plain single line.
    const bekaFallback = vm.runInContext('receiptText(' + JSON.stringify(beka) + ')', sandbox);
    const bekaFallbackExpected = [
      'Local Link — ქვითარი',
      'მომხმარებელი: ბექა ქურციკიძე',
      'თარიღი: 30.11.2026',
      '------------------------------',
      'სამივე ერთად × 1 — 49₾',
      '------------------------------',
      'ჯამი: 49₾',
      'გადასახდელია: 49₾',
      'მადლობა!',
      'Local Link · ტელ: 597 777 619',
      'https://locallink.store',
    ].join('\n');
    check('receipt v2: bundle falls back to plain line without catalog', bekaFallback === bekaFallbackExpected, JSON.stringify(bekaFallback));

    // Load the effective catalog: the expanded receipt applies from here.
    vm.runInContext('catalog = ' + JSON.stringify(catData.items) + ';', sandbox);
    const bekaText = vm.runInContext('receiptText(' + JSON.stringify(beka) + ')', sandbox);
    const bekaExpected = [
      'Local Link — ქვითარი',
      'მომხმარებელი: ბექა ქურციკიძე',
      'თარიღი: 30.11.2026',
      '------------------------------',
      'პროფილის შექმნა — 15₾',
      'სრულად შევსება — 30₾',
      'ვერიფიკაციის მოთხოვნის გამზადება — 50₾',
      'სამივე ერთად × 1 — 95₾ → 49₾ (ფასდაკლება: −46₾, −48%)',
      '------------------------------',
      'ჯამი: 49₾',
      'გადასახდელია: 49₾',
      'მადლობა!',
      'Local Link · ტელ: 597 777 619',
      'https://locallink.store',
    ].join('\n');
    check('receipt v2: Beka bundle expands with discount, totals stay charged', bekaText === bekaExpected, JSON.stringify(bekaText));
    check('receipt: never says paid', !bekaText.includes('გადახდილია'));
    check('receipt: site link is the last line', bekaText.endsWith('\nhttps://locallink.store'));

    const sticker = {
      id: 10, first_name: 'ანა', last_name: '', phone: '', note: '',
      items: [{ id: 'prod-sticker-black', name: 'NFC სტიკერი — შავი', qty: 2, price: 15, monthly: false }],
      total_once: 30, total_monthly: 0, created_at: new Date(2026, 10, 30, 12, 0, 0).getTime(),
    };
    const stickerText = vm.runInContext('receiptText(' + JSON.stringify(sticker) + ')', sandbox);
    const stickerExpected = [
      'Local Link — ქვითარი',
      'მომხმარებელი: ანა',
      'თარიღი: 30.11.2026',
      '------------------------------',
      'NFC სტიკერი — შავი × 2 — 50₾ → 30₾ (ფასდაკლება: −20₾, −40%)',
      '------------------------------',
      'ჯამი: 30₾',
      'გადასახდელია: 30₾',
      'მადლობა!',
      'Local Link · ტელ: 597 777 619',
      'https://locallink.store',
    ].join('\n');
    check('receipt v2: non-bundle discounted item shows base → sale', stickerText === stickerExpected, JSON.stringify(stickerText));

    const beka2 = {
      id: 11, first_name: 'ბექა', last_name: 'ქურციკიძე', phone: '555421455', note: '',
      items: [{ id: 'gbp-all', name: 'სამივე ერთად', qty: 2, price: 49, monthly: false }],
      total_once: 98, total_monthly: 0, created_at: new Date(2026, 10, 30, 17, 54, 28).getTime(),
    };
    const beka2Text = vm.runInContext('receiptText(' + JSON.stringify(beka2) + ')', sandbox);
    check('receipt v2: bundle qty 2 scales components + discount', beka2Text.includes('პროფილის შექმნა × 2 — 30₾') && beka2Text.includes('სრულად შევსება × 2 — 60₾') && beka2Text.includes('ვერიფიკაციის მოთხოვნის გამზადება × 2 — 100₾') && beka2Text.includes('სამივე ერთად × 2 — 190₾ → 98₾ (ფასდაკლება: −92₾, −48%)') && beka2Text.includes('ჯამი: 98₾') && beka2Text.includes('გადასახდელია: 98₾'), JSON.stringify(beka2Text));

    const mixed = {
      id: 8, first_name: 'ნიკა', last_name: '', phone: '', note: '',
      items: [
        { id: 'logo', name: 'ლოგო', qty: 2, price: 10, monthly: false },
        { id: 'm-care', name: 'საიტის მოვლა', qty: 1, price: 25, monthly: true },
      ],
      total_once: 20, total_monthly: 25, created_at: new Date(2026, 10, 30, 12, 0, 0).getTime(),
    };
    const mixedText = vm.runInContext('receiptText(' + JSON.stringify(mixed) + ')', sandbox);
    const mixedExpected = [
      'Local Link — ქვითარი',
      'მომხმარებელი: ნიკა',
      'თარიღი: 30.11.2026',
      '------------------------------',
      'ლოგო × 2 — 20₾',
      'საიტის მოვლა × 1 — 25₾/თვე',
      '------------------------------',
      'ერთჯერადი: 20₾',
      'ყოველთვიური: 25₾/თვე',
      'ჯამი: 20₾ ერთჯერადი + 25₾/თვე',
      'გადასახდელია: 20₾ ერთჯერადი + 25₾/თვე',
      'მადლობა!',
      'Local Link · ტელ: 597 777 619',
      'https://locallink.store',
    ].join('\n');
    check('receipt v2: non-discounted order unchanged except site link', mixedText === mixedExpected, JSON.stringify(mixedText));

    const monthlyOnly = {
      id: 9, first_name: 'გიო', last_name: '', phone: '', note: '',
      items: [{ id: 'm-care', name: 'საიტის მოვლა', qty: 1, price: 25, monthly: true }],
      total_once: 0, total_monthly: 25, created_at: new Date(2026, 10, 30, 12, 0, 0).getTime(),
    };
    const monthlyText = vm.runInContext('receiptText(' + JSON.stringify(monthlyOnly) + ')', sandbox);
    const monthlyExpected = [
      'Local Link — ქვითარი',
      'მომხმარებელი: გიო',
      'თარიღი: 30.11.2026',
      '------------------------------',
      'საიტის მოვლა × 1 — 25₾/თვე',
      '------------------------------',
      'ჯამი: 25₾/თვე',
      'გადასახდელია: 25₾/თვე',
      'მადლობა!',
      'Local Link · ტელ: 597 777 619',
      'https://locallink.store',
    ].join('\n');
    check('receipt v2: monthly-only order exact text', monthlyText === monthlyExpected, JSON.stringify(monthlyText));

    vm.runInContext('renderQuotes([' + JSON.stringify(beka) + '])', sandbox);
    check('receipt: rendered card has copy + delete buttons', box.innerHTML.includes('data-copy-receipt="7"') && box.innerHTML.includes('ქვითრის კოპირება') && box.innerHTML.includes('data-del-quote="7"') && box.innerHTML.includes('ბექა ქურციკიძე'));
  }
  // Clean up the seeded prices so later blocks see empty maps.
  for (const s of seed) await req('DELETE', '/api/admin/prices/' + s.id, { ip: '10.0.0.60', headers: authR });
}

// ---------- quote item editing: add/remove items on a saved card ----------
{
  const auth = { Cookie: cookie };
  const jsonHeaders = { 'Content-Type': 'application/json', ...auth };
  const itemsUrl = (qid) => '/api/admin/quotes/' + qid + '/items';

  // Admin page markers for the editing UI.
  const page0 = await req('GET', '/admin');
  const html0 = await page0.text();
  check('edit: card has item delete buttons', html0.includes('data-del-item') && html0.includes('class="it-del"') && html0.includes('პუნქტის წაშლა'));
  check('edit: old last-item guard gone from served page', !html0.includes('შეკვეთაში მინიმუმ ერთი პუნქტი უნდა დარჩეს.'));
  check('edit: card has clear-all button', html0.includes('data-clear-quote') && html0.includes('ყველას წაშლა') && html0.includes('ყველა პუნქტი წაიშალოს?'));
  check('edit: empty card state in served page', html0.includes('პუნქტები არ არის') && html0.includes('quote-empty'));
  check('edit: card has add picker toggle', html0.includes('data-toggle-picker') && html0.includes('data-picker') && html0.includes('+ დამატება') && html0.includes('quote-picker') && html0.includes('quote-add') && !html0.includes('data-add-select') && !html0.includes('addOptionsHtml'));
  check('edit: picker wiring present', html0.includes('refreshQuotePickers') && html0.includes('quotePickerHtml') && html0.includes('data-pick') && html0.includes('enforcePickerBundle') && html0.includes('data-picker-add') && html0.includes('data-picker-cancel'));

  const mk = await req('POST', '/api/admin/quotes', { ip: '10.0.0.80', headers: jsonHeaders, body: { first_name: 'რედაქტირება', items: [{ id: 'logo', qty: 1 }, { id: 'm-care', qty: 1 }] } });
  const mkData = await mk.json();
  check('edit: base quote created (10 once + 25 monthly)', mk.status === 200 && mkData.total_once === 10 && mkData.total_monthly === 25, JSON.stringify(mkData));
  const qid = mkData.id;

  const noAuth = await req('POST', itemsUrl(qid), { ip: '10.0.0.80', headers: { 'Content-Type': 'application/json' }, body: { action: 'add', id: 'logo', qty: 1 } });
  check('edit: items POST rejects unauthenticated', noAuth.status === 401);
  const cross = await req('POST', itemsUrl(qid), { ip: '10.0.0.80', headers: { 'Content-Type': 'application/json', Origin: 'https://evil.example', ...auth }, body: { action: 'add', id: 'logo', qty: 1 } });
  check('edit: items POST rejects cross-site Origin', cross.status === 403);
  const missing = await req('POST', itemsUrl(99999), { ip: '10.0.0.80', headers: jsonHeaders, body: { action: 'add', id: 'logo', qty: 1 } });
  check('edit: unknown quote 404', missing.status === 404);
  const badId = await req('POST', itemsUrl('abc'), { ip: '10.0.0.80', headers: jsonHeaders, body: { action: 'add', id: 'logo', qty: 1 } });
  check('edit: non-numeric quote id 400', badId.status === 400);
  const badId2 = await req('POST', itemsUrl('12x'), { ip: '10.0.0.80', headers: jsonHeaders, body: { action: 'add', id: 'logo', qty: 1 } });
  check('edit: trailing-garbage quote id 400', badId2.status === 400);
  const badAction = await req('POST', itemsUrl(qid), { ip: '10.0.0.80', headers: jsonHeaders, body: { action: 'update', id: 'logo', qty: 1 } });
  check('edit: invalid action 400', badAction.status === 400);
  const noAction = await req('POST', itemsUrl(qid), { ip: '10.0.0.80', headers: jsonHeaders, body: { id: 'logo', qty: 1 } });
  check('edit: missing action 400', noAction.status === 400);
  const badJson = await req('POST', itemsUrl(qid), { ip: '10.0.0.80', headers: jsonHeaders, body: '{not json' });
  check('edit: malformed JSON 400', badJson.status === 400);
  const badItem = await req('POST', itemsUrl(qid), { ip: '10.0.0.80', headers: jsonHeaders, body: { action: 'add', id: 'nope', qty: 1 } });
  check('edit: add rejects unknown item id', badItem.status === 400);
  const qty0 = await req('POST', itemsUrl(qid), { ip: '10.0.0.80', headers: jsonHeaders, body: { action: 'add', id: 'logo', qty: 0 } });
  check('edit: add rejects qty 0', qty0.status === 400);
  const qty100 = await req('POST', itemsUrl(qid), { ip: '10.0.0.80', headers: jsonHeaders, body: { action: 'add', id: 'logo', qty: 100 } });
  check('edit: add rejects qty 100', qty100.status === 400);
  const qtyFrac = await req('POST', itemsUrl(qid), { ip: '10.0.0.80', headers: jsonHeaders, body: { action: 'add', id: 'logo', qty: 1.5 } });
  check('edit: add rejects fractional qty', qtyFrac.status === 400);
  const qtyStr = await req('POST', itemsUrl(qid), { ip: '10.0.0.80', headers: jsonHeaders, body: { action: 'add', id: 'logo', qty: '2' } });
  check('edit: add rejects string qty', qtyStr.status === 400);
  const qtyMissing = await req('POST', itemsUrl(qid), { ip: '10.0.0.80', headers: jsonHeaders, body: { action: 'add', id: 'logo' } });
  check('edit: add rejects missing qty', qtyMissing.status === 400);

  // Add a new item: totals recompute server-side.
  const add1 = await req('POST', itemsUrl(qid), { ip: '10.0.0.80', headers: jsonHeaders, body: { action: 'add', id: 'site-build', qty: 2 } });
  const add1Data = await add1.json();
  check('edit: add site-build x2 (once 110)', add1.status === 200 && add1Data.quote && add1Data.quote.total_once === 110 && add1Data.quote.total_monthly === 25 && add1Data.quote.items.length === 3, JSON.stringify(add1Data));
  const list1 = await req('GET', '/api/admin/quotes', { ip: '10.0.0.80', headers: auth });
  const card1 = (await list1.json()).quotes.find((q) => q.id === qid);
  check('edit: added item persisted with effective price', card1 && card1.items.find((i) => i.id === 'site-build').qty === 2 && card1.items.find((i) => i.id === 'site-build').price === 50, JSON.stringify(card1 && card1.items));

  // Adding a duplicate merges qty instead of duplicating the line.
  const dup = await req('POST', itemsUrl(qid), { ip: '10.0.0.80', headers: jsonHeaders, body: { action: 'add', id: 'logo', qty: 3 } });
  const dupData = await dup.json();
  check('edit: duplicate add merges qty (logo x4, once 140)', dup.status === 200 && dupData.quote.items.find((i) => i.id === 'logo').qty === 4 && dupData.quote.items.length === 3 && dupData.quote.total_once === 140, JSON.stringify(dupData));
  const cap = await req('POST', itemsUrl(qid), { ip: '10.0.0.80', headers: jsonHeaders, body: { action: 'add', id: 'logo', qty: 96 } });
  check('edit: merge past 99 rejected', cap.status === 400);
  const listCap = await req('GET', '/api/admin/quotes', { ip: '10.0.0.80', headers: auth });
  const cardCap = (await listCap.json()).quotes.find((q) => q.id === qid);
  check('edit: rejected merge leaves quote unchanged', cardCap && cardCap.total_once === 140 && cardCap.items.find((i) => i.id === 'logo').qty === 4, JSON.stringify(cardCap));

  // Monthly item updates total_monthly.
  const addM = await req('POST', itemsUrl(qid), { ip: '10.0.0.80', headers: jsonHeaders, body: { action: 'add', id: 'm-posts', qty: 2 } });
  const addMData = await addM.json();
  check('edit: add monthly m-posts x2 (monthly 75)', addM.status === 200 && addMData.quote.total_monthly === 75 && addMData.quote.total_once === 140, JSON.stringify(addMData));

  // Sale price applies when a discount is active.
  const seedDisc = await req('POST', '/api/admin/prices', { ip: '10.0.0.80', headers: jsonHeaders, body: { id: 'banner', price: 5, sale_price: 3 } });
  check('edit: discount seeded for banner (5→3)', seedDisc.status === 200 && (await seedDisc.json()).salePrice === 3);
  const addDisc = await req('POST', itemsUrl(qid), { ip: '10.0.0.80', headers: jsonHeaders, body: { action: 'add', id: 'banner', qty: 2 } });
  const addDiscData = await addDisc.json();
  check('edit: add charges sale price (banner x2 at 3, once 146)', addDisc.status === 200 && addDiscData.quote.items.find((i) => i.id === 'banner').price === 3 && addDiscData.quote.total_once === 146, JSON.stringify(addDiscData));

  // Remove an item: totals drop, line disappears.
  const rem = await req('POST', itemsUrl(qid), { ip: '10.0.0.80', headers: jsonHeaders, body: { action: 'remove', id: 'm-care' } });
  const remData = await rem.json();
  check('edit: remove m-care (monthly 50, once 146)', rem.status === 200 && remData.quote.total_monthly === 50 && remData.quote.total_once === 146 && !remData.quote.items.some((i) => i.id === 'm-care') && remData.quote.items.length === 4, JSON.stringify(remData));
  const remUnknown = await req('POST', itemsUrl(qid), { ip: '10.0.0.80', headers: jsonHeaders, body: { action: 'remove', id: 'nope' } });
  check('edit: remove unknown item 400', remUnknown.status === 400);

  // Removing the last item empties the card (totals 0) instead of
  // rejecting — the card stays and can be refilled from the picker.
  const single = await req('POST', '/api/admin/quotes', { ip: '10.0.0.81', headers: jsonHeaders, body: { first_name: 'ერთი', items: [{ id: 'banner', qty: 1 }] } });
  const singleData = await single.json();
  const qSingle = singleData.id;
  const remLast = await req('POST', itemsUrl(qSingle), { ip: '10.0.0.81', headers: jsonHeaders, body: { action: 'remove', id: 'banner' } });
  const remLastData = await remLast.json();
  check('edit: remove last item succeeds, card empty (totals 0)', remLast.status === 200 && remLastData.quote && remLastData.quote.items.length === 0 && remLastData.quote.total_once === 0 && remLastData.quote.total_monthly === 0, JSON.stringify(remLastData));
  const listSingle = await req('GET', '/api/admin/quotes', { ip: '10.0.0.81', headers: auth });
  const cardSingle = (await listSingle.json()).quotes.find((q) => q.id === qSingle);
  check('edit: emptied card persists with zero totals', cardSingle && cardSingle.items.length === 0 && cardSingle.total_once === 0 && cardSingle.total_monthly === 0, JSON.stringify(cardSingle));
  // Refill the empty card via batch add: totals + items come back.
  const refill = await req('POST', itemsUrl(qSingle), { ip: '10.0.0.81', headers: jsonHeaders, body: { action: 'add', items: [{ id: 'logo', qty: 1 }, { id: 'banner', qty: 1 }] } });
  const refillData = await refill.json();
  check('edit: refill empty card via batch add (once 13)', refill.status === 200 && refillData.quote.items.length === 2 && refillData.quote.total_once === 13 && refillData.quote.total_monthly === 0, JSON.stringify(refillData));

  // × on a qty-2 line removes the WHOLE line, not one unit.
  const qtyCard = await req('POST', '/api/admin/quotes', { ip: '10.0.0.81', headers: jsonHeaders, body: { first_name: 'რაოდენობა', items: [{ id: 'logo', qty: 2 }, { id: 'banner', qty: 1 }] } });
  const qQty = (await qtyCard.json()).id;
  const remQty = await req('POST', itemsUrl(qQty), { ip: '10.0.0.81', headers: jsonHeaders, body: { action: 'remove', id: 'logo' } });
  const remQtyData = await remQty.json();
  check('edit: remove qty-2 line removes whole line (once 3, 1 item left)', remQty.status === 200 && !remQtyData.quote.items.some((i) => i.id === 'logo') && remQtyData.quote.items.length === 1 && remQtyData.quote.total_once === 3, JSON.stringify(remQtyData));

  // Bundle exclusivity, both directions.
  const bPart = await req('POST', '/api/admin/quotes', { ip: '10.0.0.81', headers: jsonHeaders, body: { first_name: 'ბანდლი1', items: [{ id: 'gbp-create', qty: 1 }] } });
  const qPart = (await bPart.json()).id;
  const addBundle = await req('POST', itemsUrl(qPart), { ip: '10.0.0.81', headers: jsonHeaders, body: { action: 'add', id: 'gbp-all', qty: 1 } });
  check('edit: adding bundle to a card with a part rejected', addBundle.status === 400);
  const bAll = await req('POST', '/api/admin/quotes', { ip: '10.0.0.81', headers: jsonHeaders, body: { first_name: 'ბანდლი2', items: [{ id: 'gbp-all', qty: 1 }] } });
  const qAll = (await bAll.json()).id;
  const addPart = await req('POST', itemsUrl(qAll), { ip: '10.0.0.81', headers: jsonHeaders, body: { action: 'add', id: 'gbp-fill', qty: 1 } });
  check('edit: adding a part to a card with the bundle rejected', addPart.status === 400);
  const listB = await req('GET', '/api/admin/quotes', { ip: '10.0.0.81', headers: auth });
  const cardsB = (await listB.json()).quotes;
  check('edit: rejected bundle adds leave cards unchanged', cardsB.find((q) => q.id === qPart).items.length === 1 && cardsB.find((q) => q.id === qAll).items.length === 1, JSON.stringify(cardsB.filter((q) => q.id === qPart || q.id === qAll)));

  // Receipt reflects the edited items (added banner + m-posts, removed m-care).
  const pageR = await req('GET', '/admin');
  const htmlR = await pageR.text();
  const scriptStartR = htmlR.indexOf('<script>');
  const scriptEndR = htmlR.indexOf('</script>', scriptStartR);
  const inlineR = scriptStartR >= 0 && scriptEndR > scriptStartR ? htmlR.slice(scriptStartR + 8, scriptEndR) : '';
  function extractFnR(src, name) {
    const start = src.indexOf('function ' + name + '(');
    if (start < 0) return null;
    let i = src.indexOf('{', start);
    let depth = 0;
    for (; i < src.length; i++) {
      if (src[i] === '{') depth++;
      else if (src[i] === '}') { depth--; if (depth === 0) return src.slice(start, i + 1); }
    }
    return null;
  }
  const phoneLineR = (htmlR.match(/var RECEIPT_PHONE = '[^']+';/) || [null])[0];
  const siteLineR = (htmlR.match(/var RECEIPT_SITE = '[^']+';/) || [null])[0];
  const gbpPartsLineR = (htmlR.match(/var GBP_PARTS = \[[^\]]+\];/) || [null])[0];
  const boxR = { innerHTML: '' };
  const sandboxR = {
    document: {
      getElementById: (id) => (id === 'quote-list' ? boxR : { addEventListener() {} }),
      querySelectorAll: () => [],
      createElement: () => ({ style: {}, appendChild() {}, removeChild() {} }),
      body: { appendChild() {}, removeChild() {} },
    },
    console,
  };
  vm.createContext(sandboxR);
  const fnsR = ['escHtml', 'receiptDate', 'catalogEntry', 'receiptPct', 'receiptItemLine', 'bundleLines', 'receiptText', 'renderQuotes', 'quotePickerHtml', 'itemPriceHtml', 'onCardMap', 'pickerCardDisabled', 'enforcePickerBundle', 'discClassFor'].map((n) => extractFnR(inlineR, n));
  check('edit: receipt + render functions extractable', fnsR.every((f) => f !== null) && phoneLineR !== null && siteLineR !== null && gbpPartsLineR !== null);
  if (fnsR.every((f) => f !== null) && phoneLineR !== null && siteLineR !== null && gbpPartsLineR !== null) {
    vm.runInContext(phoneLineR + '\n' + siteLineR + '\n' + gbpPartsLineR + '\nvar quotesById = {};\nvar catalog = null;\n' + fnsR.join('\n'), sandboxR);
    const catR = await req('GET', '/api/admin/catalog', { ip: '10.0.0.80', headers: auth });
    const catRData = await catR.json();
    vm.runInContext('catalog = ' + JSON.stringify(catRData.items) + ';', sandboxR);
    const listR = await req('GET', '/api/admin/quotes', { ip: '10.0.0.80', headers: auth });
    const editedR = (await listR.json()).quotes.find((q) => q.id === qid);
    const receiptR = vm.runInContext('receiptText(' + JSON.stringify(editedR) + ')', sandboxR);
    check('edit: receipt shows added banner with discount', receiptR.includes('ბანერი × 2 — 10₾ → 6₾ (ფასდაკლება: −4₾, −40%)'), JSON.stringify(receiptR));
    check('edit: receipt shows added monthly item', receiptR.includes('Google პოსტები (4 ცალი) × 2 — 50₾/თვე'), JSON.stringify(receiptR));
    check('edit: receipt drops removed item', !receiptR.includes('საიტის მოვლა'), JSON.stringify(receiptR));
    check('edit: receipt totals match edited card', receiptR.includes('ჯამი: 146₾ ერთჯერადი + 50₾/თვე') && receiptR.includes('გადასახდელია: 146₾ ერთჯერადი + 50₾/თვე'), JSON.stringify(receiptR));
    vm.runInContext('renderQuotes([' + JSON.stringify(editedR) + '])', sandboxR);
    check('edit: rendered card has item delete + picker toggle', boxR.innerHTML.includes('data-del-item="banner"') && boxR.innerHTML.includes('data-del-item="logo"') && boxR.innerHTML.includes('data-toggle-picker="' + qid + '"') && boxR.innerHTML.includes('data-picker="' + qid + '"') && boxR.innerHTML.includes('+ დამატება') && !boxR.innerHTML.includes('data-add-select') && !boxR.innerHTML.includes('<optgroup'), JSON.stringify(boxR.innerHTML.slice(0, 400)));
    check('edit: rendered card has clear-all button', boxR.innerHTML.includes('data-clear-quote="' + qid + '"') && boxR.innerHTML.includes('ყველას წაშლა'), JSON.stringify(boxR.innerHTML.slice(0, 400)));
    // Empty state: no items → empty line, 0₾ totals, no receipt button,
    // no clear-all button, picker toggle still present.
    const emptyQ = { id: 999001, first_name: 'ცარიელი', last_name: '', phone: '', note: '', items: [], total_once: 0, total_monthly: 0, created_at: Date.now() };
    vm.runInContext('renderQuotes([' + JSON.stringify(emptyQ) + '])', sandboxR);
    check('edit: empty card renders empty state', boxR.innerHTML.includes('პუნქტები არ არის') && boxR.innerHTML.includes('ერთჯერადი: 0₾') && !boxR.innerHTML.includes('data-copy-receipt') && !boxR.innerHTML.includes('data-clear-quote') && !boxR.innerHTML.includes('data-del-item') && boxR.innerHTML.includes('data-toggle-picker="999001"') && boxR.innerHTML.includes('data-picker="999001"'), JSON.stringify(boxR.innerHTML));
    // The refilled single card (logo + banner) shows receipt + clear-all again.
    const listSingleR = await req('GET', '/api/admin/quotes', { ip: '10.0.0.80', headers: auth });
    const refilledR = (await listSingleR.json()).quotes.find((q) => q.id === qSingle);
    vm.runInContext('renderQuotes([' + JSON.stringify(refilledR) + '])', sandboxR);
    check('edit: refilled card shows receipt + clear-all again', boxR.innerHTML.includes('data-copy-receipt="' + qSingle + '"') && boxR.innerHTML.includes('data-clear-quote="' + qSingle + '"') && !boxR.innerHTML.includes('პუნქტები არ არის') && boxR.innerHTML.includes('ერთჯერადი: 13₾'), JSON.stringify(boxR.innerHTML));
  }

  // ---------- batch add (picker submit): one request, all-or-nothing ----------
  const mkB = await req('POST', '/api/admin/quotes', { ip: '10.0.0.82', headers: jsonHeaders, body: { first_name: 'ბატჩი', items: [{ id: 'logo', qty: 1 }] } });
  const qBatch = (await mkB.json()).id;
  const b1 = await req('POST', itemsUrl(qBatch), { ip: '10.0.0.82', headers: jsonHeaders, body: { action: 'add', items: [{ id: 'banner', qty: 2 }, { id: 'm-posts', qty: 1 }] } });
  const b1Data = await b1.json();
  check('edit: batch add two items (once 16, monthly 25, banner at sale 3)', b1.status === 200 && b1Data.quote.total_once === 16 && b1Data.quote.total_monthly === 25 && b1Data.quote.items.length === 3 && b1Data.quote.items.find((i) => i.id === 'banner').price === 3, JSON.stringify(b1Data));
  const b2 = await req('POST', itemsUrl(qBatch), { ip: '10.0.0.82', headers: jsonHeaders, body: { action: 'add', items: [{ id: 'logo', qty: 1 }, { id: 'banner', qty: 1 }] } });
  const b2Data = await b2.json();
  check('edit: batch add merges existing lines (logo x2, banner x3, once 29)', b2.status === 200 && b2Data.quote.items.find((i) => i.id === 'logo').qty === 2 && b2Data.quote.items.find((i) => i.id === 'banner').qty === 3 && b2Data.quote.items.length === 3 && b2Data.quote.total_once === 29, JSON.stringify(b2Data));
  const bPart2 = await req('POST', '/api/admin/quotes', { ip: '10.0.0.82', headers: jsonHeaders, body: { first_name: 'ბატჩ-ბანდლი', items: [{ id: 'gbp-create', qty: 1 }] } });
  const qBPart = (await bPart2.json()).id;
  const bBad = await req('POST', itemsUrl(qBPart), { ip: '10.0.0.82', headers: jsonHeaders, body: { action: 'add', items: [{ id: 'gbp-all', qty: 1 }, { id: 'logo', qty: 1 }] } });
  check('edit: batch with bundle conflict rejected', bBad.status === 400);
  const listB2 = await req('GET', '/api/admin/quotes', { ip: '10.0.0.82', headers: auth });
  const cardB2 = (await listB2.json()).quotes.find((q) => q.id === qBPart);
  check('edit: rejected batch adds nothing (card unchanged)', cardB2 && cardB2.items.length === 1 && !cardB2.items.some((i) => i.id === 'logo'), JSON.stringify(cardB2));
  const bBadItem = await req('POST', itemsUrl(qBatch), { ip: '10.0.0.82', headers: jsonHeaders, body: { action: 'add', items: [{ id: 'logo', qty: 1 }, { id: 'nope', qty: 1 }] } });
  check('edit: batch with invalid item rejected', bBadItem.status === 400);
  const bEmpty = await req('POST', itemsUrl(qBatch), { ip: '10.0.0.82', headers: jsonHeaders, body: { action: 'add', items: [] } });
  check('edit: batch with empty items rejected', bEmpty.status === 400);
  const bBadQty = await req('POST', itemsUrl(qBatch), { ip: '10.0.0.82', headers: jsonHeaders, body: { action: 'add', items: [{ id: 'logo', qty: 0 }] } });
  check('edit: batch with qty 0 rejected', bBadQty.status === 400);
  const bNoAuth = await req('POST', itemsUrl(qBatch), { ip: '10.0.0.82', headers: { 'Content-Type': 'application/json' }, body: { action: 'add', items: [{ id: 'logo', qty: 1 }] } });
  check('edit: batch rejects unauthenticated', bNoAuth.status === 401);
  const bCross = await req('POST', itemsUrl(qBatch), { ip: '10.0.0.82', headers: { 'Content-Type': 'application/json', Origin: 'https://evil.example', ...auth }, body: { action: 'add', items: [{ id: 'logo', qty: 1 }] } });
  check('edit: batch rejects cross-site Origin', bCross.status === 403);
  const listBatch = await req('GET', '/api/admin/quotes', { ip: '10.0.0.82', headers: auth });
  const batchCard = (await listBatch.json()).quotes.find((q) => q.id === qBatch);
  check('edit: rejected batches leave batch card unchanged', batchCard && batchCard.total_once === 29 && batchCard.total_monthly === 25 && batchCard.items.length === 3, JSON.stringify(batchCard));

  // ---------- clear-all: empty a card in one request ----------
  const mkC = await req('POST', '/api/admin/quotes', { ip: '10.0.0.83', headers: jsonHeaders, body: { first_name: 'გასაწმენდი', items: [{ id: 'logo', qty: 1 }, { id: 'banner', qty: 2 }, { id: 'm-posts', qty: 1 }] } });
  const qClear = (await mkC.json()).id;
  const clearNoAuth = await req('POST', itemsUrl(qClear), { ip: '10.0.0.83', headers: { 'Content-Type': 'application/json' }, body: { action: 'clear' } });
  check('edit: clear rejects unauthenticated', clearNoAuth.status === 401);
  const clearCross = await req('POST', itemsUrl(qClear), { ip: '10.0.0.83', headers: { 'Content-Type': 'application/json', Origin: 'https://evil.example', ...auth }, body: { action: 'clear' } });
  check('edit: clear rejects cross-site Origin', clearCross.status === 403);
  const clearMissing = await req('POST', itemsUrl(99999), { ip: '10.0.0.83', headers: jsonHeaders, body: { action: 'clear' } });
  check('edit: clear on unknown quote 404', clearMissing.status === 404);
  const clear1 = await req('POST', itemsUrl(qClear), { ip: '10.0.0.83', headers: jsonHeaders, body: { action: 'clear' } });
  const clear1Data = await clear1.json();
  check('edit: clear-all empties multi-item card (totals 0)', clear1.status === 200 && clear1Data.quote && clear1Data.quote.items.length === 0 && clear1Data.quote.total_once === 0 && clear1Data.quote.total_monthly === 0, JSON.stringify(clear1Data));
  const clearAgain = await req('POST', itemsUrl(qClear), { ip: '10.0.0.83', headers: jsonHeaders, body: { action: 'clear' } });
  const clearAgainData = await clearAgain.json();
  check('edit: clear on already-empty card is a no-op success', clearAgain.status === 200 && clearAgainData.quote.items.length === 0 && clearAgainData.quote.total_once === 0, JSON.stringify(clearAgainData));
  // Refill the cleared card: totals + items come back.
  const clearRefill = await req('POST', itemsUrl(qClear), { ip: '10.0.0.83', headers: jsonHeaders, body: { action: 'add', items: [{ id: 'logo', qty: 1 }] } });
  const clearRefillData = await clearRefill.json();
  check('edit: refill cleared card via batch add (once 10)', clearRefill.status === 200 && clearRefillData.quote.items.length === 1 && clearRefillData.quote.total_once === 10, JSON.stringify(clearRefillData));

  // ---------- picker markup + bundle logic (vm-extracted functions) ----------
  // Seed GBP discounts so the picker rows show base → sale + badge.
  for (const seed of [{ id: 'gbp-create', price: 15, sale_price: 9 }, { id: 'gbp-fill', price: 30, sale_price: 19 }, { id: 'gbp-verify', price: 50, sale_price: 29 }, { id: 'gbp-all', price: 95, sale_price: 49 }]) {
    const s = await req('POST', '/api/admin/prices', { ip: '10.0.0.82', headers: jsonHeaders, body: seed });
    check('edit: picker discount seeded for ' + seed.id, s.status === 200);
  }
  const catP = await req('GET', '/api/admin/catalog', { ip: '10.0.0.82', headers: auth });
  const catPData = await catP.json();
  vm.runInContext('catalog = ' + JSON.stringify(catPData.items) + ';', sandboxR);
  const pickQuote = { id: qBatch, first_name: 'ბატჩი', last_name: '', phone: '', note: '', items: [{ id: 'logo', name: 'ლოგო', qty: 2, price: 10, monthly: false }, { id: 'banner', name: 'ბანერი', qty: 3, price: 3, monthly: false }, { id: 'm-posts', name: 'Google პოსტები (4 ცალი)', qty: 1, price: 25, monthly: true }], total_once: 29, total_monthly: 25, created_at: Date.now() };
  const pickHtml = vm.runInContext('quotePickerHtml(' + JSON.stringify(pickQuote) + ')', sandboxR);
  check('edit: picker groups like calculator', pickHtml.includes('<div class="calc-group"><h3>Google Business პროფილი</h3>') && pickHtml.includes('<div class="calc-group"><h3>სოციალური ქსელები</h3>') && pickHtml.includes('<div class="calc-group"><h3>ვებსაიტები</h3>'), JSON.stringify(pickHtml.slice(0, 300)));
  check('edit: picker rows are checkboxes with base struck + sale + badge', pickHtml.includes('data-pick="gbp-create"') && pickHtml.includes('<s>15₾</s> 9₾') && pickHtml.includes('<span class="disc disc-yellow">−40%</span>') && pickHtml.includes('data-pick="gbp-all"') && pickHtml.includes('<s>95₾</s> 49₾') && pickHtml.includes('−48%'), JSON.stringify(pickHtml.slice(0, 600)));
  check('edit: picker marks items already on card', pickHtml.includes('(ბარათზე ×2)') && pickHtml.includes('(ბარათზე ×3)') && pickHtml.includes('data-pick="logo"') && !pickHtml.includes('data-pick="logo" disabled'), JSON.stringify(pickHtml.slice(0, 1200)));
  check('edit: picker has submit + cancel', pickHtml.includes('data-picker-add="' + qBatch + '"') && pickHtml.includes('data-picker-cancel="' + qBatch + '"') && pickHtml.includes('>დამატება<') && pickHtml.includes('>გაუქმება<'), JSON.stringify(pickHtml.slice(-300)));
  const pickBundle = { ...pickQuote, items: [{ id: 'gbp-all', name: 'სამივე ერთად', qty: 1, price: 49, monthly: false }] };
  const pickBundleHtml = vm.runInContext('quotePickerHtml(' + JSON.stringify(pickBundle) + ')', sandboxR);
  check('edit: picker disables parts when card has bundle', pickBundleHtml.includes('data-pick="gbp-create" disabled') && pickBundleHtml.includes('data-pick="gbp-fill" disabled') && pickBundleHtml.includes('data-pick="gbp-verify" disabled') && !pickBundleHtml.includes('data-pick="gbp-all" disabled'));
  const pickPart = { ...pickQuote, items: [{ id: 'gbp-create', name: 'პროფილის შექმნა', qty: 1, price: 9, monthly: false }] };
  const pickPartHtml = vm.runInContext('quotePickerHtml(' + JSON.stringify(pickPart) + ')', sandboxR);
  check('edit: picker disables bundle when card has a part', pickPartHtml.includes('data-pick="gbp-all" disabled') && !pickPartHtml.includes('data-pick="gbp-create" disabled'));
  const pickNoCat = vm.runInContext('catalog = null; quotePickerHtml(' + JSON.stringify(pickQuote) + ')', sandboxR);
  check('edit: picker shows loading line without catalog', pickNoCat.includes('იტვირთება'));
  vm.runInContext('catalog = ' + JSON.stringify(catPData.items) + ';', sandboxR);

  // enforcePickerBundle against a fake picker element (no real DOM).
  function fakePicker(states) {
    const boxes = Object.keys(states).map((id) => {
      const row = { classList: { add() {}, remove() {} } };
      return {
        checked: states[id].checked, disabled: !!states[id].disabled,
        getAttribute: (a) => (a === 'data-pick' ? id : null),
        closest: () => row,
      };
    });
    return { querySelectorAll: () => boxes, _boxes: boxes };
  }
  sandboxR.fakePicker = fakePicker;
  const fp1 = vm.runInContext('var p1 = fakePicker({"gbp-all": {checked: true}, "gbp-create": {checked: false}, "gbp-fill": {checked: false}, "gbp-verify": {checked: false}, "logo": {checked: false}}); enforcePickerBundle(p1, {}); p1._boxes.map(function (b) { return b.getAttribute("data-pick") + ":" + (b.disabled ? "dis" : "en"); }).join(",")', sandboxR);
  check('edit: picker bundle tick disables parts', fp1 === 'gbp-all:en,gbp-create:dis,gbp-fill:dis,gbp-verify:dis,logo:en', fp1);
  const fp2 = vm.runInContext('var p2 = fakePicker({"gbp-all": {checked: false}, "gbp-create": {checked: true}, "gbp-fill": {checked: false}, "gbp-verify": {checked: false}}); enforcePickerBundle(p2, {}); p2._boxes.map(function (b) { return b.getAttribute("data-pick") + ":" + (b.disabled ? "dis" : "en"); }).join(",")', sandboxR);
  check('edit: picker part tick disables bundle', fp2 === 'gbp-all:dis,gbp-create:en,gbp-fill:en,gbp-verify:en', fp2);
  const fp3 = vm.runInContext('var p3 = fakePicker({"gbp-all": {checked: false}, "gbp-create": {checked: false}, "gbp-fill": {checked: false}, "gbp-verify": {checked: false}}); enforcePickerBundle(p3, {"gbp-all": 1}); p3._boxes.map(function (b) { return b.getAttribute("data-pick") + ":" + (b.disabled ? "dis" : "en"); }).join(",")', sandboxR);
  check('edit: picker card bundle keeps parts disabled', fp3 === 'gbp-all:en,gbp-create:dis,gbp-fill:dis,gbp-verify:dis', fp3);
  const fp4 = vm.runInContext('var p4 = fakePicker({"gbp-all": {checked: false}, "gbp-create": {checked: false}}); enforcePickerBundle(p4, {}); p4._boxes.map(function (b) { return b.getAttribute("data-pick") + ":" + (b.disabled ? "dis" : "en"); }).join(",")', sandboxR);
  check('edit: picker nothing checked leaves all enabled', fp4 === 'gbp-all:en,gbp-create:en', fp4);
  const fp5 = vm.runInContext('var p5 = fakePicker({"gbp-all": {checked: true}, "gbp-create": {checked: false}}); enforcePickerBundle(p5, {}); p5._boxes[0].checked = false; enforcePickerBundle(p5, {}); p5._boxes.map(function (b) { return b.getAttribute("data-pick") + ":" + (b.disabled ? "dis" : "en"); }).join(",")', sandboxR);
  check('edit: picker unchecking bundle re-enables parts', fp5 === 'gbp-all:en,gbp-create:en', fp5);

  // Receipt reflects the batch-added items.
  const batchReceipt = vm.runInContext('receiptText(' + JSON.stringify(batchCard) + ')', sandboxR);
  check('edit: receipt reflects batch-added items', batchReceipt.includes('ბანერი × 3 — 15₾ → 9₾ (ფასდაკლება: −6₾, −40%)') && batchReceipt.includes('Google პოსტები (4 ცალი) × 1 — 25₾/თვე') && batchReceipt.includes('ლოგო × 2 — 20₾') && batchReceipt.includes('ჯამი: 29₾ ერთჯერადი + 25₾/თვე'), JSON.stringify(batchReceipt));

  // Clean up: seeded discount + test cards.
  await req('DELETE', '/api/admin/prices/banner', { ip: '10.0.0.80', headers: auth });
  for (const s of ['gbp-create', 'gbp-fill', 'gbp-verify', 'gbp-all']) await req('DELETE', '/api/admin/prices/' + s, { ip: '10.0.0.82', headers: auth });
  const delMain = await req('DELETE', '/api/admin/quotes/' + qid, { ip: '10.0.0.80', headers: auth });
  check('edit: cleanup deletes main card', delMain.status === 200);
  await req('DELETE', '/api/admin/quotes/' + qSingle, { ip: '10.0.0.81', headers: auth });
  await req('DELETE', '/api/admin/quotes/' + qPart, { ip: '10.0.0.81', headers: auth });
  await req('DELETE', '/api/admin/quotes/' + qAll, { ip: '10.0.0.81', headers: auth });
  await req('DELETE', '/api/admin/quotes/' + qBatch, { ip: '10.0.0.82', headers: auth });
  await req('DELETE', '/api/admin/quotes/' + qBPart, { ip: '10.0.0.82', headers: auth });
  await req('DELETE', '/api/admin/quotes/' + qQty, { ip: '10.0.0.81', headers: auth });
  await req('DELETE', '/api/admin/quotes/' + qClear, { ip: '10.0.0.83', headers: auth });
  const listFinal = await req('GET', '/api/admin/quotes', { ip: '10.0.0.80', headers: auth });
  const idsFinal = (await listFinal.json()).quotes.map((q) => q.id);
  check('edit: all test cards gone after cleanup', !idsFinal.includes(qid) && !idsFinal.includes(qSingle) && !idsFinal.includes(qPart) && !idsFinal.includes(qAll) && !idsFinal.includes(qBatch) && !idsFinal.includes(qBPart) && !idsFinal.includes(qQty) && !idsFinal.includes(qClear), idsFinal.join(','));
}

// ---------- visitor statistics + admin notes (v8) ----------
{
  const auth = { Cookie: cookie };
  const jsonHeaders = { 'Content-Type': 'application/json', ...auth };

  // Admin page markers.
  const page0 = await req('GET', '/admin');
  const html0 = await page0.text();
  check('visitors: admin page has visitors tab', html0.includes('tab-btn-visitors') && html0.includes('ვიზიტორები') && html0.includes('/api/admin/visitors') && html0.includes('visitor-list') && html0.includes('vis-today'));
  check('visitors: admin page has note fields', html0.includes('data-admin-note') && html0.includes('data-save-admin-note') && html0.includes('data-save-product-note') && html0.includes('data-note-for') && html0.includes('data-visitor-note') && html0.includes('/api/admin/product-notes'));
  check('visitors v9: admin page shows IP + city text', html0.includes('IP მისამართი და ქალაქი') && html0.includes('ქალაქი:') && html0.includes('v.city') && html0.includes('v.ip_hash'));
  check('visitors: inline script still has no backticks or ${ }', (() => {
    const s = html0.indexOf('<script>');
    const e2 = html0.indexOf('</script>', s);
    const inline = s >= 0 && e2 > s ? html0.slice(s + 8, e2) : '';
    return inline.length > 0 && !inline.includes('`') && !inline.includes('${');
  })());

  // Public visit endpoint: preflight + first visit.
  const noAuthV = await req('GET', '/api/admin/visitors', { ip: '10.1.0.1' });
  check('visitors: list rejects unauthenticated', noAuthV.status === 401);
  const pre = await req('OPTIONS', '/api/visit', { ip: '10.1.0.1', headers: { Origin: 'https://locallink.store' } });
  check('visit: OPTIONS preflight 204 with CORS', pre.status === 204 && pre.headers.get('access-control-allow-origin') === 'https://locallink.store' && (pre.headers.get('access-control-allow-methods') || '').includes('POST'));
  const badJson = await req('POST', '/api/visit', { ip: '10.1.0.1', headers: { 'Content-Type': 'application/json' }, body: '{not json' });
  check('visit: malformed JSON 400', badJson.status === 400);

  const v1 = await req('POST', '/api/visit', { ip: '10.1.0.2', headers: { 'Content-Type': 'application/json', 'User-Agent': 'HarnessBrowser/1.0 test agent string' }, body: { client_id: 'a1b2c3d4e5f6a7b8', event: 'load', path: '#/', section: '', lang: 'ka' }, cf: { city: 'Tbilisi', country: 'GE' } });
  check('visit: first load 200', v1.status === 200, 'status=' + v1.status);
  const list1 = await req('GET', '/api/admin/visitors', { ip: '10.1.0.2', headers: auth });
  const list1Data = await list1.json();
  check('visit: one visitor after first load', list1.status === 200 && list1Data.visitors.length === 1, JSON.stringify(list1Data).slice(0, 300));
  const vis = list1Data.visitors[0];
  check('visit: row has visit_count 1 + home page', vis.visit_count === 1 && vis.pages && vis.pages['#/'] === 1, JSON.stringify(vis));
  check('visit v9: raw IP + city + country stored on visit', vis.ip === '10.1.0.2' && vis.city === 'Tbilisi' && vis.country === 'GE' && typeof vis.ip_hash === 'string' && /^[0-9a-f]{12}$/.test(vis.ip_hash), JSON.stringify(vis));
  check('visit: totals today/7d/30d = 1', list1Data.totals && list1Data.totals.today === 1 && list1Data.totals.last7 === 1 && list1Data.totals.last30 === 1, JSON.stringify(list1Data.totals));
  check('visit: first/last seen set', Number.isInteger(vis.first_seen) && Number.isInteger(vis.last_seen) && vis.first_seen <= vis.last_seen);

  // Second load from the same browser: visit_count 2, no new row.
  await req('POST', '/api/visit', { ip: '10.1.0.2', headers: { 'Content-Type': 'application/json' }, body: { client_id: 'a1b2c3d4e5f6a7b8', event: 'load', path: '#/product/nfc-stand', section: '', lang: 'en' } });
  const list2 = await req('GET', '/api/admin/visitors', { ip: '10.1.0.2', headers: auth });
  const list2Data = await list2.json();
  check('visit: repeat load increments visit_count, same row', list2Data.visitors.length === 1 && list2Data.visitors[0].visit_count === 2 && list2Data.visitors[0].pages['#/'] === 1 && list2Data.visitors[0].pages['#/product/nfc-stand'] === 1, JSON.stringify(list2Data.visitors[0]));

  // Section view: pages gain the section, visit_count stays.
  await req('POST', '/api/visit', { ip: '10.1.0.2', headers: { 'Content-Type': 'application/json' }, body: { client_id: 'a1b2c3d4e5f6a7b8', event: 'section', path: '#/', section: 'services', lang: 'ka' } });
  const list3 = await req('GET', '/api/admin/visitors', { ip: '10.1.0.2', headers: auth });
  const vis3 = (await list3.json()).visitors[0];
  check('visit: section view records page, not a visit', vis3.visit_count === 2 && vis3.pages['section:services'] === 1, JSON.stringify(vis3.pages));

  // Same IP, different browser (client id): a second row, same ip prefix.
  await req('POST', '/api/visit', { ip: '10.1.0.2', headers: { 'Content-Type': 'application/json' }, body: { client_id: 'bbbbccccddddeeee', event: 'load', path: '#/cart', section: '', lang: 'ru' } });
  const list4 = await req('GET', '/api/admin/visitors', { ip: '10.1.0.2', headers: auth });
  const list4Data = await list4.json();
  check('visit: second client id is a second row', list4Data.visitors.length === 2, 'n=' + list4Data.visitors.length);
  check('visit v9: same IP shares raw IP + hash prefix', list4Data.visitors.every((v) => v.ip === '10.1.0.2' && v.ip_hash === vis.ip_hash), JSON.stringify(list4Data.visitors.map((v) => v.ip + '/' + v.ip_hash)));

  // No client id: the IP hash itself is the key.
  await req('POST', '/api/visit', { ip: '10.1.0.3', headers: { 'Content-Type': 'application/json' }, body: { event: 'load', path: '#/', section: '', lang: 'ka' } });
  await req('POST', '/api/visit', { ip: '10.1.0.3', headers: { 'Content-Type': 'application/json' }, body: { event: 'load', path: '#/', section: '', lang: 'ka' } });
  const list5 = await req('GET', '/api/admin/visitors', { ip: '10.1.0.3', headers: auth });
  const list5Data = await list5.json();
  const noIdRow = list5Data.visitors.find((v) => v.visit_count === 2 && v.pages['#/'] === 2);
  check('visit: no client id falls back to IP-hash key', list5Data.visitors.length === 3 && !!noIdRow, 'n=' + list5Data.visitors.length);

  // A different IP hashes differently, and no raw IP is stored anywhere.
  await req('POST', '/api/visit', { ip: '10.1.0.9', headers: { 'Content-Type': 'application/json' }, body: { client_id: 'c9c9c9c9d9d9e9e9', event: 'load', path: '#/', section: '', lang: 'ka' } });
  const list6 = await req('GET', '/api/admin/visitors', { ip: '10.1.0.9', headers: auth });
  const list6Data = await list6.json();
  const newRow = list6Data.visitors.find((v) => v.pages['#/'] === 1 && v.visit_count === 1);
  check('visit: different IP has a different hash prefix', !!newRow && newRow.ip_hash !== vis.ip_hash, newRow && newRow.ip_hash);
  const storedRows = db.prepare('SELECT ip_hash, ip, city, country FROM visitors').all();
  check('visit v9: DB stores raw IP + city, ip_hash still 64-hex', storedRows.length > 0 && storedRows.every((r) => /^[0-9a-f]{64}$/.test(r.ip_hash)) && storedRows.some((r) => r.ip === '10.1.0.2' && r.city === 'Tbilisi' && r.country === 'GE'), 'rows=' + storedRows.length);
  const storedIds = db.prepare('SELECT id FROM visitors').all();
  check('visit: visitor ids never contain a raw IP', storedIds.every((r) => !String(r.id).includes('10.1.0')), 'ids=' + storedIds.length);

  // v9: a repeat visit from a different IP/city updates the stored IP + city.
  await req('POST', '/api/visit', { ip: '10.1.0.77', headers: { 'Content-Type': 'application/json' }, body: { client_id: 'a1b2c3d4e5f6a7b8', event: 'load', path: '#/', section: '', lang: 'ka' }, cf: { city: 'Batumi', country: 'GE' } });
  const list7 = await req('GET', '/api/admin/visitors', { ip: '10.1.0.77', headers: auth });
  const vis7 = (await list7.json()).visitors.find((v) => v.id === 'a1b2c3d4e5f6a7b8');
  check('visit v9: repeat visit from new IP updates stored IP + city', !!vis7 && vis7.ip === '10.1.0.77' && vis7.city === 'Batumi' && vis7.country === 'GE' && vis7.visit_count === 3, JSON.stringify(vis7));

  // Prune: a row older than 90 days disappears on the next write.
  db.prepare("INSERT INTO visitors (id, ip_hash, ua, first_seen, last_seen, visit_count, pages, note) VALUES ('oldvisitor0000001', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '', ?, ?, 5, '{}', '')").run(Date.now() - 100 * 24 * 60 * 60 * 1000, Date.now() - 91 * 24 * 60 * 60 * 1000);
  await req('POST', '/api/visit', { ip: '10.1.0.4', headers: { 'Content-Type': 'application/json' }, body: { client_id: 'd4d4d4d4e4e4f4f4', event: 'load', path: '#/', section: '', lang: 'ka' } });
  const oldGone = db.prepare("SELECT COUNT(*) AS n FROM visitors WHERE id = 'oldvisitor0000001'").get().n;
  check('visit: rows older than 90 days are pruned on write', oldGone === 0, 'n=' + oldGone);

  // v9: an old-style row (no stored IP/city) falls back to the hash prefix in the API.
  db.prepare("INSERT INTO visitors (id, ip_hash, ua, first_seen, last_seen, visit_count, pages, note) VALUES ('oldrow00000000002', 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', '', ?, ?, 2, '{}', '')").run(Date.now() - 1000, Date.now() - 1000);
  const listOld = await req('GET', '/api/admin/visitors', { ip: '10.1.0.4', headers: auth });
  const oldRow = (await listOld.json()).visitors.find((v) => v.id === 'oldrow00000000002');
  check('visit v9: old row without stored IP falls back to hash prefix', !!oldRow && oldRow.ip === '' && oldRow.city === '' && oldRow.country === '' && oldRow.ip_hash === 'cccccccccccc', JSON.stringify(oldRow));

  // Visitor note: save, read back, clear, validation.
  const visId = vis.id;
  const noteNoAuth = await req('POST', '/api/admin/visitors/' + visId + '/note', { ip: '10.1.0.5', headers: { 'Content-Type': 'application/json' }, body: { note: 'x' } });
  check('visitor note rejects unauthenticated', noteNoAuth.status === 401);
  const noteCross = await req('POST', '/api/admin/visitors/' + visId + '/note', { ip: '10.1.0.5', headers: { 'Content-Type': 'application/json', Origin: 'https://evil.example', ...auth }, body: { note: 'x' } });
  check('visitor note rejects cross-site Origin', noteCross.status === 403);
  const noteMissing = await req('POST', '/api/admin/visitors/no-such-visitor/note', { ip: '10.1.0.5', headers: jsonHeaders, body: { note: 'x' } });
  check('visitor note missing visitor 404', noteMissing.status === 404);
  const noteSave = await req('POST', '/api/admin/visitors/' + visId + '/note', { ip: '10.1.0.5', headers: jsonHeaders, body: { note: 'დაურეკა, დაინტერესდა სტენდით' } });
  const noteSaveData = await noteSave.json();
  check('visitor note save 200', noteSave.status === 200 && noteSaveData.note === 'დაურეკა, დაინტერესდა სტენდით', JSON.stringify(noteSaveData));
  const listNote = await req('GET', '/api/admin/visitors', { ip: '10.1.0.5', headers: auth });
  const notedRow = (await listNote.json()).visitors.find((v) => v.id === visId);
  check('visitor note persists in list', notedRow && notedRow.note === 'დაურეკა, დაინტერესდა სტენდით', JSON.stringify(notedRow && notedRow.note));
  const noteClear = await req('POST', '/api/admin/visitors/' + visId + '/note', { ip: '10.1.0.5', headers: jsonHeaders, body: { note: '' } });
  check('visitor note empty clears it', noteClear.status === 200 && (await noteClear.json()).note === '');

  // Quote admin note: save, read back, clear, validation.
  const qmk = await req('POST', '/api/admin/quotes', { ip: '10.1.0.6', headers: jsonHeaders, body: { first_name: 'ჩანიშვნა', items: [{ id: 'logo', qty: 1 }] } });
  const qidN = (await qmk.json()).id;
  const qNoteNoAuth = await req('POST', '/api/admin/quotes/' + qidN + '/note', { ip: '10.1.0.6', headers: { 'Content-Type': 'application/json' }, body: { note: 'x' } });
  check('quote note rejects unauthenticated', qNoteNoAuth.status === 401);
  const qNoteCross = await req('POST', '/api/admin/quotes/' + qidN + '/note', { ip: '10.1.0.6', headers: { 'Content-Type': 'application/json', Origin: 'https://evil.example', ...auth }, body: { note: 'x' } });
  check('quote note rejects cross-site Origin', qNoteCross.status === 403);
  const qNoteMissing = await req('POST', '/api/admin/quotes/99999/note', { ip: '10.1.0.6', headers: jsonHeaders, body: { note: 'x' } });
  check('quote note missing card 404', qNoteMissing.status === 404);
  const qNoteBad = await req('POST', '/api/admin/quotes/abc/note', { ip: '10.1.0.6', headers: jsonHeaders, body: { note: 'x' } });
  check('quote note non-numeric id 400', qNoteBad.status === 400);
  const qNoteSave = await req('POST', '/api/admin/quotes/' + qidN + '/note', { ip: '10.1.0.6', headers: jsonHeaders, body: { note: 'გადაიხადა ნახევარი' } });
  const qNoteSaveData = await qNoteSave.json();
  check('quote note save 200', qNoteSave.status === 200 && qNoteSaveData.admin_note === 'გადაიხადა ნახევარი', JSON.stringify(qNoteSaveData));
  const qList = await req('GET', '/api/admin/quotes', { ip: '10.1.0.6', headers: auth });
  const qCard = (await qList.json()).quotes.find((q) => q.id === qidN);
  check('quote note persists in list', qCard && qCard.admin_note === 'გადაიხადა ნახევარი', JSON.stringify(qCard && qCard.admin_note));
  const qNoteLong = await req('POST', '/api/admin/quotes/' + qidN + '/note', { ip: '10.1.0.6', headers: jsonHeaders, body: { note: 'ა'.repeat(1500) } });
  const qNoteLongData = await qNoteLong.json();
  check('quote note truncates to 1000 chars', qNoteLong.status === 200 && qNoteLongData.admin_note.length === 1000, 'len=' + (qNoteLongData.admin_note || '').length);
  await req('POST', '/api/admin/quotes/' + qidN + '/note', { ip: '10.1.0.6', headers: jsonHeaders, body: { note: '' } });
  const qList2 = await req('GET', '/api/admin/quotes', { ip: '10.1.0.6', headers: auth });
  check('quote note empty clears it', (await qList2.json()).quotes.find((q) => q.id === qidN).admin_note === '');

  // Product notes: get/save/overwrite/validation.
  const pnNoAuth = await req('GET', '/api/admin/product-notes', { ip: '10.1.0.7' });
  check('product notes GET rejects unauthenticated', pnNoAuth.status === 401);
  const pnEmpty = await req('GET', '/api/admin/product-notes', { ip: '10.1.0.7', headers: auth });
  const pnEmptyData = await pnEmpty.json();
  check('product notes start empty', pnEmpty.status === 200 && pnEmptyData.notes && Object.keys(pnEmptyData.notes).length === 0, JSON.stringify(pnEmptyData));
  const pnNoAuthPost = await req('POST', '/api/admin/product-notes', { ip: '10.1.0.7', headers: { 'Content-Type': 'application/json' }, body: { id: 'prod-nfc-stand', note: 'x' } });
  check('product notes POST rejects unauthenticated', pnNoAuthPost.status === 401);
  const pnCross = await req('POST', '/api/admin/product-notes', { ip: '10.1.0.7', headers: { 'Content-Type': 'application/json', Origin: 'https://evil.example', ...auth }, body: { id: 'prod-nfc-stand', note: 'x' } });
  check('product notes POST rejects cross-site Origin', pnCross.status === 403);
  const pnBad = await req('POST', '/api/admin/product-notes', { ip: '10.1.0.7', headers: jsonHeaders, body: { id: 'nope', note: 'x' } });
  check('product notes POST rejects unknown id', pnBad.status === 400);
  const pnService = await req('POST', '/api/admin/product-notes', { ip: '10.1.0.7', headers: jsonHeaders, body: { id: 'logo', note: 'x' } });
  check('product notes POST rejects service id', pnService.status === 400);
  const pnSave = await req('POST', '/api/admin/product-notes', { ip: '10.1.0.7', headers: jsonHeaders, body: { id: 'prod-nfc-stand', note: 'შეკვეთილია 20 ცალი' } });
  const pnSaveData = await pnSave.json();
  check('product notes save 200', pnSave.status === 200 && pnSaveData.note === 'შეკვეთილია 20 ცალი', JSON.stringify(pnSaveData));
  const pnGet = await req('GET', '/api/admin/product-notes', { ip: '10.1.0.7', headers: auth });
  const pnGetData = await pnGet.json();
  check('product notes persist in GET', pnGetData.notes['prod-nfc-stand'] === 'შეკვეთილია 20 ცალი', JSON.stringify(pnGetData.notes));
  const pnOver = await req('POST', '/api/admin/product-notes', { ip: '10.1.0.7', headers: jsonHeaders, body: { id: 'prod-nfc-stand', note: 'განახლებული' } });
  check('product notes overwrite 200', pnOver.status === 200 && (await pnOver.json()).note === 'განახლებული');
  const pnClear = await req('POST', '/api/admin/product-notes', { ip: '10.1.0.7', headers: jsonHeaders, body: { id: 'prod-nfc-stand', note: '' } });
  check('product notes empty clears it', pnClear.status === 200 && (await pnClear.json()).note === '');
  // Custom product notes work too (uses the custom product from the v6 block).
  const pnCustom = await req('POST', '/api/admin/product-notes', { ip: '10.1.0.7', headers: jsonHeaders, body: { id: 'prod-nfc-stikeri-mtsvane', note: 'მწვანე სტიკერი' } });
  check('product notes save works for custom product', pnCustom.status === 200 && (await pnCustom.json()).note === 'მწვანე სტიკერი');

  // Visit rate limit: 60/min per IP hash.
  let lastStatus = 0;
  for (let i = 0; i < 61; i++) {
    const r = await req('POST', '/api/visit', { ip: '10.1.0.8', headers: { 'Content-Type': 'application/json' }, body: { client_id: 'e8e8e8e8f8f8a8a8', event: 'load', path: '#/', section: '', lang: 'ka' } });
    lastStatus = r.status;
  }
  check('visit rate limit: 61st request 429', lastStatus === 429, 'last=' + lastStatus);
  const otherIp = await req('POST', '/api/visit', { ip: '10.1.0.44', headers: { 'Content-Type': 'application/json' }, body: { client_id: 'e8e8e8e8f8f8a8a8', event: 'load', path: '#/', section: '', lang: 'ka' } });
  check('visit rate limit is per-IP (other IP still 200)', otherIp.status === 200, 'status=' + otherIp.status);

  // Cleanup: the test quote goes, the test visitors stay (no delete API).
  const delQ = await req('DELETE', '/api/admin/quotes/' + qidN, { ip: '10.1.0.6', headers: auth });
  check('visitors: cleanup deletes test quote', delQ.status === 200);
}

// ---------- logout ----------
{
  const out = await req('POST', '/api/admin/logout', { ip: '10.0.0.6', headers: { Cookie: cookie } });
  check('logout 200', out.status === 200);
  const after = await req('GET', '/api/admin/session', { ip: '10.0.0.6', headers: { Cookie: cookie } });
  check('session invalid after logout', after.status === 401);
}

console.log('\n' + passed + ' passed, ' + failed + ' failed.');
if (failed > 0) {
  console.log('Failures: ' + failures.join(', '));
  process.exit(1);
}
