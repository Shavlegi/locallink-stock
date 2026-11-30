/* locallink-stock — stock backend + admin panel for the locallink shop.
 *
 * Cloudflare Worker + D1. Auth/session patterns follow Mini Link
 * (~/workspace/url-shortener/src/index.js): PBKDF2-SHA256 password
 * verification, DB-backed sessions with a peppered token hash, IP-hash
 * rate limiting. Visitor rows store the raw IP + city (admin-only,
 * v9); security events still store hashes only.
 *
 * Secrets ONLY via env: ADMIN_PASSWORD_HASH, SESSION_SECRET.
 * Never hardcode, never log.
 *
 * The admin UI is ONE self-contained HTML page embedded below — no static
 * files, no external assets, so there is no static-file allowlist to keep
 * in sync. It has four tabs: stock management (built-in + admin-added
 * products, with a + form for new products), the quote calculator
 * (client cards with chosen services/products and totals), price
 * editing for services AND products (overrides + optional sale prices;
 * the shop picks service prices up via GET /api/prices; the discount %
 * is computed from the two prices), and visitor statistics (raw IP +
 * city, visit counts, pages viewed, totals — admin-only) with
 * admin-only notes on quotes, products and visitors. Notes never leave
 * the admin panel.
 *
 * Stock semantics: a missing row, or a NULL value, means "unset" — the
 * shop shows no stock line for that product. stock = 0 means "out of
 * stock". incoming > 0 means "coming soon: N more".
 */

const SLUGS = [
  { slug: 'sticker-black', name: 'NFC სტიკერი — შავი' },
  { slug: 'sticker-white', name: 'NFC სტიკერი — თეთრი' },
  { slug: 'nfc-card', name: 'ორფხრივი NFC ბარათი' },
  { slug: 'nfc-stand', name: 'NFC სტენდი' },
  { slug: 'photo-stand', name: 'სტენდი ჩასასმელი ფოტოთი' },
];
const SLUG_SET = new Set(SLUGS.map((p) => p.slug));

// Calculator catalog — the single source of truth for the admin quote
// builder. Prices MUST match ~/workspace/your_files/localboost-services-prices.md
// and the shop's services section. `editable` = "from" price: the admin
// types the agreed amount. `monthly` = recurring price, totaled separately.
const CATALOG = [
  { id: 'gbp-create', group: 'Google Business პროფილი', name: 'პროფილის შექმნა', price: 10, monthly: false, editable: false },
  { id: 'gbp-fill', group: 'Google Business პროფილი', name: 'სრულად შევსება', price: 20, monthly: false, editable: false },
  { id: 'gbp-verify', group: 'Google Business პროფილი', name: 'ვერიფიკაციის მოთხოვნის გამზადება', price: 30, monthly: false, editable: false },
  { id: 'gbp-all', group: 'Google Business პროფილი', name: 'სამივე ერთად', price: 50, monthly: false, editable: false },
  { id: 'fb-page', group: 'სოციალური ქსელები', name: 'Facebook გვერდი (+ 1 პოსტი საჩუქრად)', price: 10, monthly: false, editable: false },
  { id: 'ig-page', group: 'სოციალური ქსელები', name: 'Instagram გვერდი (+ 1 პოსტი საჩუქრად)', price: 10, monthly: false, editable: false },
  { id: 'site-build', group: 'ვებსაიტები', name: 'ვებსაიტის აწყობა', price: 50, monthly: false, editable: true },
  { id: 'domain', group: 'ვებსაიტები', name: 'დომენი (ცალკე)', price: 5, monthly: false, editable: true },
  { id: 'menu-site', group: 'ვებსაიტები', name: 'მენიუს საიტი (QR უფასოდ)', price: 50, monthly: false, editable: true },
  { id: 'site-update', group: 'ვებსაიტები', name: 'ერთჯერადი განახლება (1 ცვლილება)', price: 15, monthly: false, editable: false },
  { id: 'site-page', group: 'ვებსაიტები', name: 'ახალი გვერდი/სექცია', price: 20, monthly: false, editable: true },
  { id: 'site-redesign', group: 'ვებსაიტები', name: 'დიზაინის სრული შეცვლა', price: 50, monthly: false, editable: true },
  { id: 'logo', group: 'დიზაინი და ფოტო', name: 'ბიზნესის ლოგო', price: 10, monthly: false, editable: false },
  { id: 'banner', group: 'დიზაინი და ფოტო', name: 'ბანერი', price: 5, monthly: false, editable: true },
  { id: 'photo-edit', group: 'დიზაინი და ფოტო', name: 'ფოტოს დამუშავება (1 ფოტო)', price: 3, monthly: false, editable: true },
  { id: 'qr-wifi', group: 'QR კოდები', name: 'Wi-Fi QR სტიკერი', price: 5, monthly: false, editable: false },
  { id: 'qr-vcard', group: 'QR კოდები', name: 'ვიზიტკის QR', price: 5, monthly: false, editable: false },
  { id: 'wa-setup', group: 'WhatsApp და Google პოსტები', name: 'WhatsApp Business-ის დაყენება', price: 30, monthly: false, editable: false },
  { id: 'gpost-one', group: 'WhatsApp და Google პოსტები', name: 'Google პოსტი (1 ცალი)', price: 10, monthly: false, editable: false },
  { id: 'm-reviews', group: 'ყოველთვიური მომსახურება', name: 'შეფასებებზე პასუხები', price: 30, monthly: true, editable: false },
  { id: 'm-posts', group: 'ყოველთვიური მომსახურება', name: 'Google პოსტები (4 ცალი)', price: 25, monthly: true, editable: false },
  { id: 'm-care', group: 'ყოველთვიური მომსახურება', name: 'საიტის მოვლა', price: 25, monthly: true, editable: false },
  { id: 'call-day', group: 'სასწრაფო გამოძახება', name: 'გამოძახება 10:00–18:00', price: 20, monthly: false, editable: false },
  { id: 'call-247', group: 'სასწრაფო გამოძახება', name: 'გამოძახება 24/7', price: 30, monthly: false, editable: false },
  { id: 'vip1', group: 'VIP მომსახურება', name: 'VIP 1 — 10 ვიზიტამდე', price: 99, monthly: true, editable: false },
  { id: 'vip2', group: 'VIP მომსახურება', name: 'VIP 2 — 20 ვიზიტამდე', price: 149, monthly: true, editable: false },
  { id: 'prod-sticker-black', group: 'NFC პროდუქტები', name: 'NFC სტიკერი — შავი', price: 15, monthly: false, editable: false },
  { id: 'prod-sticker-white', group: 'NFC პროდუქტები', name: 'NFC სტიკერი — თეთრი', price: 15, monthly: false, editable: false },
  { id: 'prod-nfc-card', group: 'NFC პროდუქტები', name: 'ორფხრივი NFC ბარათი', price: 40, monthly: false, editable: false },
  { id: 'prod-nfc-stand', group: 'NFC პროდუქტები', name: 'NFC სტენდი', price: 50, monthly: false, editable: false },
  { id: 'prod-photo-stand', group: 'NFC პროდუქტები', name: 'სტენდი ჩასასმელი ფოტოთი', price: 60, monthly: false, editable: false },
];
const CATALOG_MAP = new Map(CATALOG.map((c) => [c.id, c]));

// Price overrides apply to services AND NFC products (prod-* ids).
// A row in price_overrides / discounts wins over the CATALOG default
// (or, for a custom product, over its stored base price).
const SERVICE_CATALOG = CATALOG.filter((c) => !c.id.startsWith('prod-'));
const SERVICE_ID_SET = new Set(SERVICE_CATALOG.map((c) => c.id));

const CONFIG = {
  sessionDays: 7,
  pbkdf2Iterations: 100000,
  stockLimitPerMin: 120,
  loginLimitPerMin: 5,
  maxQty: 99999,
};

const ALLOWED_ORIGINS = [
  'https://locallink.store',
  'http://locallink.store',
  'https://shavlegi.github.io',
];

const SESSION_COOKIE = 'stock_session';

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
};

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'Content-Security-Policy': "default-src 'none'",
      ...SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

function error(message, status = 400, extraHeaders = {}) {
  return json({ error: message }, status, extraHeaders);
}

function textEncoder() {
  return new TextEncoder();
}

function bytesToBase64(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function base64ToBytes(b64) {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest('SHA-256', textEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

// Constant-time string comparison (avoids leaking match position via timing).
function constantTimeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function randomTokenHex(bytes = 32) {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return [...buf].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function getCookie(request, name) {
  const header = request.headers.get('Cookie') || '';
  const m = header.match(new RegExp('(?:^|;\\s*)' + name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '=([^;]+)'));
  if (!m) return null;
  try {
    return decodeURIComponent(m[1]);
  } catch {
    return null;
  }
}

function sessionCookie(token, expiresAt, secure) {
  const parts = [
    `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
    'HttpOnly',
    'SameSite=Lax',
    'Path=/',
    `Max-Age=${Math.floor((expiresAt - Date.now()) / 1000)}`,
  ];
  if (secure) parts.push('Secure');
  return parts.join('; ');
}

function clearSessionCookie(secure) {
  const parts = [
    `${SESSION_COOKIE}=`,
    'HttpOnly',
    'SameSite=Lax',
    'Path=/',
    'Max-Age=0',
  ];
  if (secure) parts.push('Secure');
  return parts.join('; ');
}

function isHttps(request) {
  try {
    return new URL(request.url).protocol === 'https:';
  } catch {
    return false;
  }
}

// Mutating API calls from a browser must come from this site (SameSite=Lax
// already blocks cross-site cookies; this is a second layer).
function originAllowed(request) {
  const origin = request.headers.get('Origin');
  if (!origin) return true; // non-browser client (curl, etc.)
  try {
    return new URL(origin).host === new URL(request.url).host;
  } catch {
    return false;
  }
}

/* ------------------------------------------------------------------ */
/* Schema (lazy, idempotent — same pattern as Mini Link's ensureV*)    */
/* ------------------------------------------------------------------ */

let schemaChecked = false;

async function ensureSchema(env) {
  if (schemaChecked) return;
  let v1done = false;
  try {
    const flag = await env.STOCK_DB.prepare(
      "SELECT value FROM schema_meta WHERE key = 'v1_stock'",
    ).first();
    v1done = !!(flag && flag.value === '1');
  } catch (e) {
    // schema_meta (or the flag) does not exist yet — migrate below.
  }
  if (!v1done) {
    await env.STOCK_DB.batch([
      env.STOCK_DB.prepare(
        'CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)',
      ),
      env.STOCK_DB.prepare(
        'CREATE TABLE IF NOT EXISTS stock (' +
        'slug TEXT PRIMARY KEY, ' +
        'stock INTEGER, ' +
        'incoming INTEGER, ' +
        'updated_at INTEGER NOT NULL)',
      ),
      env.STOCK_DB.prepare(
        'CREATE TABLE IF NOT EXISTS sessions (' +
        'token_hash TEXT PRIMARY KEY, ' +
        'created_at INTEGER NOT NULL, ' +
        'expires_at INTEGER NOT NULL)',
      ),
      env.STOCK_DB.prepare(
        'CREATE TABLE IF NOT EXISTS rate_limits (' +
        'key TEXT PRIMARY KEY, ' +
        'count INTEGER NOT NULL, ' +
        'window_start INTEGER NOT NULL)',
      ),
      env.STOCK_DB.prepare(
        "INSERT OR IGNORE INTO schema_meta (key, value) VALUES ('v1_stock', '1')",
      ),
    ]);
  }
  // v2: security_events — failed logins / login rate-limit hits, IP hash only.
  try {
    const flag2 = await env.STOCK_DB.prepare(
      "SELECT value FROM schema_meta WHERE key = 'v2_security_events'",
    ).first();
    if (!flag2 || flag2.value !== '1') {
      await env.STOCK_DB.batch([
        env.STOCK_DB.prepare(
          'CREATE TABLE IF NOT EXISTS security_events (' +
          'id INTEGER PRIMARY KEY AUTOINCREMENT, ' +
          'event TEXT NOT NULL, ' +
          'ip_hash TEXT NOT NULL, ' +
          'created_at INTEGER NOT NULL)',
        ),
        env.STOCK_DB.prepare(
          "INSERT OR IGNORE INTO schema_meta (key, value) VALUES ('v2_security_events', '1')",
        ),
      ]);
    }
  } catch (e) {
    // Logging is best-effort: a failed v2 migration must never break requests.
    console.error('ensureSchema v2 error:', e && e.message ? e.message : e);
  }
  // v3: quotes — saved calculator cards (client + chosen items + totals).
  try {
    const flag3 = await env.STOCK_DB.prepare(
      "SELECT value FROM schema_meta WHERE key = 'v3_quotes'",
    ).first();
    if (!flag3 || flag3.value !== '1') {
      await env.STOCK_DB.batch([
        env.STOCK_DB.prepare(
          'CREATE TABLE IF NOT EXISTS quotes (' +
          'id INTEGER PRIMARY KEY AUTOINCREMENT, ' +
          'first_name TEXT NOT NULL, ' +
          "last_name TEXT NOT NULL DEFAULT '', " +
          "phone TEXT NOT NULL DEFAULT '', " +
          "note TEXT NOT NULL DEFAULT '', " +
          'items TEXT NOT NULL, ' +
          'total_once INTEGER NOT NULL, ' +
          'total_monthly INTEGER NOT NULL, ' +
          'created_at INTEGER NOT NULL)',
        ),
        env.STOCK_DB.prepare(
          "INSERT OR IGNORE INTO schema_meta (key, value) VALUES ('v3_quotes', '1')",
        ),
      ]);
    }
  } catch (e) {
    console.error('ensureSchema v3 error:', e && e.message ? e.message : e);
  }
  // v4: price_overrides — admin-edited prices. CATALOG holds the
  // defaults (custom products keep their base price in custom_products);
  // a row here wins. The shop fetches GET /api/prices.
  try {
    const flag4 = await env.STOCK_DB.prepare(
      "SELECT value FROM schema_meta WHERE key = 'v4_price_overrides'",
    ).first();
    if (!flag4 || flag4.value !== '1') {
      await env.STOCK_DB.batch([
        env.STOCK_DB.prepare(
          'CREATE TABLE IF NOT EXISTS price_overrides (' +
          'id TEXT PRIMARY KEY, ' +
          'price INTEGER NOT NULL, ' +
          'updated_at INTEGER NOT NULL)',
        ),
        env.STOCK_DB.prepare(
          "INSERT OR IGNORE INTO schema_meta (key, value) VALUES ('v4_price_overrides', '1')",
        ),
      ]);
    }
  } catch (e) {
    console.error('ensureSchema v4 error:', e && e.message ? e.message : e);
  }
  // v5: discounts — optional sale prices per service or product. The
  // discount % is computed from the effective base price and the sale
  // price, never stored. Same scope as price overrides.
  try {
    const flag5 = await env.STOCK_DB.prepare(
      "SELECT value FROM schema_meta WHERE key = 'v5_discounts'",
    ).first();
    if (!flag5 || flag5.value !== '1') {
      await env.STOCK_DB.batch([
        env.STOCK_DB.prepare(
          'CREATE TABLE IF NOT EXISTS discounts (' +
          'id TEXT PRIMARY KEY, ' +
          'sale_price INTEGER NOT NULL, ' +
          'updated_at INTEGER NOT NULL)',
        ),
        env.STOCK_DB.prepare(
          "INSERT OR IGNORE INTO schema_meta (key, value) VALUES ('v5_discounts', '1')",
        ),
      ]);
    }
  } catch (e) {
    console.error('ensureSchema v5 error:', e && e.message ? e.message : e);
  }
  // v6: custom_products — admin-added NFC products (id prod-<slug>).
  // Their stock lives in the stock table keyed by slug, exactly like the
  // five built-in products; their base price lives here.
  try {
    const flag6 = await env.STOCK_DB.prepare(
      "SELECT value FROM schema_meta WHERE key = 'v6_custom_products'",
    ).first();
    if (!flag6 || flag6.value !== '1') {
      await env.STOCK_DB.batch([
        env.STOCK_DB.prepare(
          'CREATE TABLE IF NOT EXISTS custom_products (' +
          'id TEXT PRIMARY KEY, ' +
          'slug TEXT NOT NULL UNIQUE, ' +
          'name TEXT NOT NULL, ' +
          'price INTEGER NOT NULL, ' +
          'created_at INTEGER NOT NULL)',
        ),
        env.STOCK_DB.prepare(
          "INSERT OR IGNORE INTO schema_meta (key, value) VALUES ('v6_custom_products', '1')",
        ),
      ]);
    }
  } catch (e) {
    console.error('ensureSchema v6 error:', e && e.message ? e.message : e);
  }
  // v8: visitors — anonymous visit statistics (hashed IP only, never the
  // raw IP) + admin notes: the product_notes table and the
  // quotes.admin_note column. The visitors table is keyed by the shop's
  // random client id (localStorage); without one the stable IP hash is
  // the key. The ALTER runs only when the column is missing, so a
  // retried migration never fails on an existing column.
  try {
    const flag8 = await env.STOCK_DB.prepare(
      "SELECT value FROM schema_meta WHERE key = 'v8_visitors'",
    ).first();
    if (!flag8 || flag8.value !== '1') {
      const cols = await env.STOCK_DB.prepare('PRAGMA table_info(quotes)').all();
      const hasAdminNote = (cols.results || []).some((c) => c.name === 'admin_note');
      const stmts = [
        env.STOCK_DB.prepare(
          'CREATE TABLE IF NOT EXISTS visitors (' +
          'id TEXT PRIMARY KEY, ' +
          'ip_hash TEXT NOT NULL, ' +
          "ua TEXT NOT NULL DEFAULT '', " +
          'first_seen INTEGER NOT NULL, ' +
          'last_seen INTEGER NOT NULL, ' +
          'visit_count INTEGER NOT NULL DEFAULT 1, ' +
          "pages TEXT NOT NULL DEFAULT '{}', " +
          "note TEXT NOT NULL DEFAULT '')",
        ),
        env.STOCK_DB.prepare(
          'CREATE TABLE IF NOT EXISTS product_notes (' +
          'id TEXT PRIMARY KEY, ' +
          "note TEXT NOT NULL DEFAULT '', " +
          'updated_at INTEGER NOT NULL)',
        ),
      ];
      if (!hasAdminNote) {
        stmts.push(env.STOCK_DB.prepare(
          "ALTER TABLE quotes ADD COLUMN admin_note TEXT NOT NULL DEFAULT ''",
        ));
      }
      stmts.push(env.STOCK_DB.prepare(
        "INSERT OR IGNORE INTO schema_meta (key, value) VALUES ('v8_visitors', '1')",
      ));
      await env.STOCK_DB.batch(stmts);
    }
  } catch (e) {
    console.error('ensureSchema v8 error:', e && e.message ? e.message : e);
  }
  // v9: raw IP + city/country on visitors (Shao's word: the IP must show
  // directly, plus the city). New columns on the existing table; each
  // ALTER runs only when the column is missing, so a retried migration
  // never fails on an existing column. Old rows keep empty ip/city
  // until their next visit updates the row.
  try {
    const flag9 = await env.STOCK_DB.prepare(
      "SELECT value FROM schema_meta WHERE key = 'v9_visitors_ip'",
    ).first();
    if (!flag9 || flag9.value !== '1') {
      const vcols = await env.STOCK_DB.prepare('PRAGMA table_info(visitors)').all();
      const vnames = new Set((vcols.results || []).map((c) => c.name));
      const stmts9 = [];
      if (!vnames.has('ip')) stmts9.push(env.STOCK_DB.prepare("ALTER TABLE visitors ADD COLUMN ip TEXT NOT NULL DEFAULT ''"));
      if (!vnames.has('city')) stmts9.push(env.STOCK_DB.prepare("ALTER TABLE visitors ADD COLUMN city TEXT NOT NULL DEFAULT ''"));
      if (!vnames.has('country')) stmts9.push(env.STOCK_DB.prepare("ALTER TABLE visitors ADD COLUMN country TEXT NOT NULL DEFAULT ''"));
      stmts9.push(env.STOCK_DB.prepare(
        "INSERT OR IGNORE INTO schema_meta (key, value) VALUES ('v9_visitors_ip', '1')",
      ));
      await env.STOCK_DB.batch(stmts9);
    }
  } catch (e) {
    console.error('ensureSchema v9 error:', e && e.message ? e.message : e);
  }
  schemaChecked = true;
}

/* ------------------------------------------------------------------ */
/* Password + sessions (PBKDF2-SHA256 via WebCrypto)                   */
/* ------------------------------------------------------------------ */

// Stored format: pbkdf2$<iterations>$<salt base64>$<hash base64>
// (generated with ~/workspace/url-shortener/scripts/make-hash.html)
async function verifyPassword(password, stored) {
  if (!stored || typeof stored !== 'string') return false;
  const parts = stored.split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2') return false;
  const iterations = parseInt(parts[1], 10);
  if (!Number.isFinite(iterations) || iterations < 1000 || iterations > 1000000) return false;
  let salt;
  try {
    salt = base64ToBytes(parts[2]);
  } catch {
    return false;
  }
  const key = await crypto.subtle.importKey('raw', textEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    key,
    256,
  );
  return constantTimeEqual(bytesToBase64(new Uint8Array(bits)), parts[3]);
}

async function createSession(env) {
  const token = randomTokenHex(32);
  const tokenHash = await sha256Hex((env.SESSION_SECRET || '') + ':' + token);
  const now = Date.now();
  const expiresAt = now + CONFIG.sessionDays * 24 * 60 * 60 * 1000;
  await env.STOCK_DB.prepare(
    'INSERT INTO sessions (token_hash, created_at, expires_at) VALUES (?, ?, ?)',
  ).bind(tokenHash, now, expiresAt).run();
  return { token, expiresAt };
}

async function getSession(env, request) {
  const token = getCookie(request, SESSION_COOKIE);
  if (!token || token.length < 32) return null;
  const tokenHash = await sha256Hex((env.SESSION_SECRET || '') + ':' + token);
  const row = await env.STOCK_DB.prepare(
    'SELECT expires_at FROM sessions WHERE token_hash = ?',
  ).bind(tokenHash).first();
  if (!row) return null;
  if (row.expires_at < Date.now()) {
    await env.STOCK_DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run().catch(() => {});
    return null;
  }
  return row;
}

async function destroySession(env, request) {
  const token = getCookie(request, SESSION_COOKIE);
  if (!token) return;
  const tokenHash = await sha256Hex((env.SESSION_SECRET || '') + ':' + token);
  await env.STOCK_DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run().catch(() => {});
}

async function requireSession(env, request) {
  return getSession(env, request);
}

/* ------------------------------------------------------------------ */
/* Rate limiting (IP hash only — raw IPs are never stored)             */
/* ------------------------------------------------------------------ */

async function ipHash(request, env) {
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const day = new Date().toISOString().slice(0, 10); // salt rotates daily
  return sha256Hex(ip + '|' + day + '|' + (env.RATE_LIMIT_SALT || 'locallink-stock-default-salt'));
}

// Visitor statistics (v8) use a STABLE hash: the same visitor must map
// to the same row across days, unlike ipHash() above, whose salt rotates
// daily. The hash is the fallback row key when the shop sends no client
// id. Since v9 the raw IP + city are ALSO stored on the row (admin-only)
// and shown in the admin panel.
const VISITOR_SALT = 'locallink-visitor-v1';
const VISITOR_RETENTION_DAYS = 90;
const VISITOR_MAX_ROWS = 5000;

async function visitorIpHash(request) {
  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  return sha256Hex(ip + '|' + VISITOR_SALT);
}

async function rateLimit(env, key, limit, windowSec) {
  const now = Math.floor(Date.now() / 1000);
  const windowStart = Math.floor(now / windowSec) * windowSec;
  const dbKey = `${key}:${windowStart}`;
  try {
    // Drop counters older than a day so the table does not grow forever.
    await env.STOCK_DB.prepare('DELETE FROM rate_limits WHERE window_start < ?').bind(now - 86400).run();
    await env.STOCK_DB.prepare(
      'INSERT INTO rate_limits (key, count, window_start) VALUES (?, 1, ?) ' +
      'ON CONFLICT(key) DO UPDATE SET count = count + 1',
    ).bind(dbKey, windowStart).run();
    const row = await env.STOCK_DB.prepare('SELECT count FROM rate_limits WHERE key = ?').bind(dbKey).first();
    return (row ? row.count : 1) <= limit;
  } catch (e) {
    // If rate limiting itself breaks, fail OPEN for availability but log it.
    console.error('rateLimit error:', e && e.message ? e.message : e);
    return true;
  }
}

async function checkRateLimit(request, env, scope, limit, windowSec) {
  const hash = await ipHash(request, env);
  return rateLimit(env, `${scope}:${hash}`, limit, windowSec);
}

/* ------------------------------------------------------------------ */
/* Security-event logging (IP hash only — raw IPs are never stored)    */
/* Best-effort: a logging failure must never break login.              */
/* ------------------------------------------------------------------ */

async function logSecurityEvent(env, event, request) {
  try {
    const hash = await ipHash(request, env);
    await env.STOCK_DB.prepare(
      'INSERT INTO security_events (event, ip_hash, created_at) VALUES (?, ?, ?)',
    ).bind(event, hash, Date.now()).run();
    // Keep 90 days of history so the table does not grow forever.
    await env.STOCK_DB.prepare(
      'DELETE FROM security_events WHERE created_at < ?',
    ).bind(Date.now() - 90 * 24 * 60 * 60 * 1000).run();
  } catch (e) {
    console.error('logSecurityEvent error:', e && e.message ? e.message : e);
  }
}

/* ------------------------------------------------------------------ */
/* CORS (public stock + prices APIs)                                   */
/* ------------------------------------------------------------------ */

function corsHeaders(request) {
  const origin = request.headers.get('Origin');
  const headers = { 'Vary': 'Origin' };
  if (origin && ALLOWED_ORIGINS.includes(origin)) {
    headers['Access-Control-Allow-Origin'] = origin;
  }
  return headers;
}

/* ------------------------------------------------------------------ */
/* Handlers                                                            */
/* ------------------------------------------------------------------ */

async function handlePublicStock(env, request) {
  const allowed = await checkRateLimit(request, env, 'stock', CONFIG.stockLimitPerMin, 60);
  if (!allowed) return error('ძალიან ბევრი მოთხოვნა — ცოტა ხანში სცადეთ.', 429, corsHeaders(request));
  const out = {};
  for (const p of SLUGS) out[p.slug] = { stock: null, incoming: null };
  const custom = await loadCustomProducts(env);
  for (const cp of custom) out[cp.slug] = { stock: null, incoming: null };
  const { results } = await env.STOCK_DB.prepare('SELECT slug, stock, incoming FROM stock').all();
  const bySlug = new Map();
  for (const row of results || []) bySlug.set(row.slug, row);
  for (const slug of Object.keys(out)) {
    const row = bySlug.get(slug);
    if (row) {
      out[slug] = {
        stock: row.stock === null || row.stock === undefined ? null : row.stock,
        incoming: row.incoming === null || row.incoming === undefined ? null : row.incoming,
      };
    }
  }
  return json(out, 200, corsHeaders(request));
}

async function handleLogin(env, request) {
  if (!originAllowed(request)) return error('არასწორი წყარო (Origin).', 403);
  const allowed = await checkRateLimit(request, env, 'login', CONFIG.loginLimitPerMin, 60);
  if (!allowed) {
    await logSecurityEvent(env, 'login_rate_limited', request);
    return error('ძალიან ბევრი მცდელობა — ცოტა ხანში სცადეთ.', 429);
  }
  let body;
  try {
    body = await request.json();
  } catch {
    return error('არასწორი მონაცემები.', 400);
  }
  const password = body && typeof body.password === 'string' ? body.password : '';
  // Unset hash → the SAME generic 401 as a wrong password: the response
  // must not reveal whether the admin password is configured.
  const ok = env.ADMIN_PASSWORD_HASH
    ? await verifyPassword(password, env.ADMIN_PASSWORD_HASH)
    : false;
  if (!ok) {
    await logSecurityEvent(env, 'login_failed', request);
    return error('არასწორი პაროლი.', 401);
  }
  const { token, expiresAt } = await createSession(env);
  return json({ ok: true }, 200, { 'Set-Cookie': sessionCookie(token, expiresAt, isHttps(request)) });
}

async function handleLogout(env, request) {
  if (!originAllowed(request)) return error('არასწორი წყარო (Origin).', 403);
  await destroySession(env, request);
  return json({ ok: true }, 200, { 'Set-Cookie': clearSessionCookie(isHttps(request)) });
}

async function handleSession(env, request) {
  const session = await requireSession(env, request);
  if (!session) return error('შესვლა საჭიროა.', 401);
  return json({ ok: true });
}

async function handleAdminStockGet(env, request) {
  const session = await requireSession(env, request);
  if (!session) return error('შესვლა საჭიროა.', 401);
  const out = {};
  for (const p of SLUGS) {
    const entry = CATALOG_MAP.get('prod-' + p.slug);
    out[p.slug] = { stock: null, incoming: null, updated_at: null, name: p.name, custom: false, id: 'prod-' + p.slug, price: entry ? entry.price : null };
  }
  const custom = await loadCustomProducts(env);
  for (const cp of custom) {
    out[cp.slug] = { stock: null, incoming: null, updated_at: null, name: cp.name, custom: true, id: cp.id, price: cp.price };
  }
  const { results } = await env.STOCK_DB.prepare('SELECT slug, stock, incoming, updated_at FROM stock').all();
  for (const row of results || []) {
    const e = out[row.slug];
    if (e) {
      e.stock = row.stock === null || row.stock === undefined ? null : row.stock;
      e.incoming = row.incoming === null || row.incoming === undefined ? null : row.incoming;
      e.updated_at = row.updated_at;
    }
  }
  return json(out);
}

function parseQty(v) {
  if (v === null || v === undefined || v === '') return { ok: true, value: null };
  if (typeof v !== 'number' || !Number.isInteger(v) || v < 0 || v > CONFIG.maxQty) return { ok: false };
  return { ok: true, value: v };
}

async function handleAdminStockPost(env, request) {
  if (!originAllowed(request)) return error('არასწორი წყარო (Origin).', 403);
  const session = await requireSession(env, request);
  if (!session) return error('შესვლა საჭიროა.', 401);
  let body;
  try {
    body = await request.json();
  } catch {
    return error('არასწორი მონაცემები.', 400);
  }
  const slug = body && body.slug;
  if (typeof slug !== 'string') return error('არასწორი პროდუქტი.', 400);
  const custom = await loadCustomProducts(env);
  const customSlugSet = new Set(custom.map((c) => c.slug));
  if (!SLUG_SET.has(slug) && !customSlugSet.has(slug)) return error('არასწორი პროდუქტი.', 400);
  const stock = parseQty(body.stock);
  const incoming = parseQty(body.incoming);
  if (!stock.ok || !incoming.ok) return error('რაოდენობა უნდა იყოს მთელი რიცხვი 0–99999 ან ცარიელი.', 400);
  await env.STOCK_DB.prepare(
    'INSERT INTO stock (slug, stock, incoming, updated_at) VALUES (?, ?, ?, ?) ' +
    'ON CONFLICT(slug) DO UPDATE SET stock = excluded.stock, incoming = excluded.incoming, updated_at = excluded.updated_at',
  ).bind(slug, stock.value, incoming.value, Date.now()).run();
  return json({ ok: true, slug, stock: stock.value, incoming: incoming.value });
}

// Georgian → latin transliteration for URL-safe product ids.
const GEORGIAN_SLUG_MAP = {
  ა: 'a', ბ: 'b', გ: 'g', დ: 'd', ე: 'e', ვ: 'v', ზ: 'z', თ: 't', ი: 'i',
  კ: 'k', ლ: 'l', მ: 'm', ნ: 'n', ო: 'o', პ: 'p', ჟ: 'zh', რ: 'r', ს: 's',
  ტ: 't', უ: 'u', ფ: 'f', ქ: 'k', ღ: 'gh', ყ: 'q', შ: 'sh', ჩ: 'ch',
  ც: 'ts', ძ: 'dz', წ: 'ts', ჭ: 'ch', ხ: 'kh', ჯ: 'j', ჰ: 'h',
};

function slugifyName(name) {
  let out = '';
  for (const ch of String(name).toLowerCase()) {
    if (GEORGIAN_SLUG_MAP[ch]) out += GEORGIAN_SLUG_MAP[ch];
    else if (/[a-z0-9]/.test(ch)) out += ch;
    else out += '-';
  }
  return out.replace(/-+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60);
}

async function loadCustomProducts(env) {
  try {
    const { results } = await env.STOCK_DB.prepare(
      'SELECT id, slug, name, price FROM custom_products ORDER BY created_at',
    ).all();
    return results || [];
  } catch {
    return [];
  }
}

// The base (default) price of any priceable id: CATALOG default, or the
// stored base price of a custom product. Null when the id is unknown.
async function defaultPriceFor(env, id) {
  const entry = CATALOG_MAP.get(id);
  if (entry) return entry.price;
  const custom = await loadCustomProducts(env);
  const cp = custom.find((c) => c.id === id);
  return cp ? cp.price : null;
}

async function isPriceableId(env, id) {
  if (CATALOG_MAP.has(id)) return true;
  const custom = await loadCustomProducts(env);
  return custom.some((c) => c.id === id);
}

// POST /api/admin/products — add a new NFC product. The id is
// prod-<slug> derived from the name; the slug must not collide with a
// built-in product or an existing custom product.
async function handleAdminProductsPost(env, request) {
  if (!originAllowed(request)) return error('არასწორი წყარო (Origin).', 403);
  const session = await requireSession(env, request);
  if (!session) return error('შესვლა საჭიროა.', 401);
  let body;
  try {
    body = await request.json();
  } catch {
    return error('არასწორი მონაცემები.', 400);
  }
  const name = cleanText(body && body.name, 100);
  if (!name) return error('პროდუქტის სახელი აუცილებელია.', 400);
  const price = body && body.price;
  if (typeof price !== 'number' || !Number.isInteger(price) || price < 0 || price > CONFIG.maxQty) {
    return error('ფასი უნდა იყოს მთელი რიცხვი 0–99999.', 400);
  }
  const stock = parseQty(body.stock);
  const incoming = parseQty(body.incoming);
  if (!stock.ok || !incoming.ok) return error('რაოდენობა უნდა იყოს მთელი რიცხვი 0–99999 ან ცარიელი.', 400);
  const slug = slugifyName(name);
  if (!slug) return error('სახელი ლათინურ ან ქართულ ასოებს უნდა შეიცავდეს.', 400);
  const id = 'prod-' + slug;
  if (CATALOG_MAP.has(id) || SLUG_SET.has(slug)) {
    return error('ასეთი პროდუქტი უკვე არსებობს.', 400);
  }
  const existing = await env.STOCK_DB.prepare(
    'SELECT id FROM custom_products WHERE id = ? OR slug = ?',
  ).bind(id, slug).first();
  if (existing) return error('ასეთი პროდუქტი უკვე არსებობს.', 400);
  await env.STOCK_DB.prepare(
    'INSERT INTO custom_products (id, slug, name, price, created_at) VALUES (?, ?, ?, ?, ?)',
  ).bind(id, slug, name, price, Date.now()).run();
  await env.STOCK_DB.prepare(
    'INSERT INTO stock (slug, stock, incoming, updated_at) VALUES (?, ?, ?, ?) ' +
    'ON CONFLICT(slug) DO UPDATE SET stock = excluded.stock, incoming = excluded.incoming, updated_at = excluded.updated_at',
  ).bind(slug, stock.value, incoming.value, Date.now()).run();
  return json({ ok: true, id, slug, name, price, stock: stock.value, incoming: incoming.value });
}

async function handleSecurityEvents(env, request) {
  const session = await requireSession(env, request);
  if (!session) return error('შესვლა საჭიროა.', 401);
  const { results } = await env.STOCK_DB.prepare(
    'SELECT event, ip_hash, created_at FROM security_events ORDER BY id DESC LIMIT 50',
  ).all();
  // Only a truncated hash leaves the server — enough to correlate, nothing more.
  return json({
    events: (results || []).map((r) => ({
      event: r.event,
      ip: String(r.ip_hash).slice(0, 12),
      created_at: r.created_at,
    })),
  });
}

/* ------------------------------------------------------------------ */
/* Visitor statistics (v8) + admin notes                               */
/* ------------------------------------------------------------------ */

function cleanVisitorId(v) {
  if (typeof v !== 'string') return '';
  const t = v.trim();
  if (!/^[A-Za-z0-9_-]{8,64}$/.test(t)) return '';
  return t;
}

function pageKeyFor(event, path, section) {
  if (event === 'section' && section) return 'section:' + section;
  return path || '#/';
}

// POST /api/visit — public, fire-and-forget beacon from the shop.
// Body: {client_id, event: 'load'|'section', path, section, lang}.
// A 'load' event counts as a new visit; a 'section' event only records
// the page viewed. The beacon is cross-origin (the shop is a static
// site), so this endpoint deliberately skips originAllowed — CORS
// headers + a per-IP rate limit are the protection.
async function handleVisit(env, request) {
  const allowed = await checkRateLimit(request, env, 'visit', 60, 60);
  if (!allowed) return error('ძალიან ბევრი მოთხოვნა — ცოტა ხანში სცადეთ.', 429, corsHeaders(request));
  let body;
  try {
    body = await request.json();
  } catch {
    return error('არასწორი მონაცემები.', 400, corsHeaders(request));
  }
  const ipHash = await visitorIpHash(request);
  const clientId = cleanVisitorId(body && body.client_id);
  const id = clientId || ipHash;
  const event = body && body.event === 'section' ? 'section' : 'load';
  const path = cleanText(body && body.path, 200) || '#/';
  const section = cleanText(body && body.section, 100);
  const ua = (request.headers.get('User-Agent') || '').slice(0, 120);
  // v9: raw IP + geo from Cloudflare (free, no external API). request.cf
  // is undefined outside Cloudflare, so guard it.
  const rawIp = request.headers.get('CF-Connecting-IP') || '';
  const cf = request.cf || {};
  const city = cleanText(cf.city, 100);
  const country = cleanText(cf.country, 10);
  const now = Date.now();
  const key = pageKeyFor(event, path, section);
  try {
    const row = await env.STOCK_DB.prepare(
      'SELECT visit_count, pages, ip, city, country FROM visitors WHERE id = ?',
    ).bind(id).first();
    let pages = {};
    let visits = 1;
    // v9: keep the stored IP/city when the new visit carries none
    // (Cloudflare may not know the city); a new non-empty value wins.
    let keepIp = rawIp;
    let keepCity = city;
    let keepCountry = country;
    if (row) {
      try {
        pages = JSON.parse(row.pages);
        if (!pages || typeof pages !== 'object' || Array.isArray(pages)) pages = {};
      } catch {
        pages = {};
      }
      visits = (row.visit_count || 0) + (event === 'load' ? 1 : 0);
      if (visits < 1) visits = 1;
      if (!keepIp) keepIp = row.ip || '';
      if (!keepCity) keepCity = row.city || '';
      if (!keepCountry) keepCountry = row.country || '';
    }
    if (Object.prototype.hasOwnProperty.call(pages, key)) {
      pages[key] = (pages[key] || 0) + 1;
    } else if (Object.keys(pages).length < 100) {
      pages[key] = 1;
    }
    if (row) {
      await env.STOCK_DB.prepare(
        'UPDATE visitors SET ip_hash = ?, ip = ?, city = ?, country = ?, ua = ?, last_seen = ?, visit_count = ?, pages = ? WHERE id = ?',
      ).bind(ipHash, keepIp, keepCity, keepCountry, ua, now, visits, JSON.stringify(pages), id).run();
    } else {
      await env.STOCK_DB.prepare(
        'INSERT INTO visitors (id, ip_hash, ip, city, country, ua, first_seen, last_seen, visit_count, pages, note) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      ).bind(id, ipHash, keepIp, keepCity, keepCountry, ua, now, now, visits, JSON.stringify(pages), '').run();
    }
    // Prune rows older than 90 days so the table does not grow forever.
    await env.STOCK_DB.prepare(
      'DELETE FROM visitors WHERE last_seen < ?',
    ).bind(now - VISITOR_RETENTION_DAYS * 24 * 60 * 60 * 1000).run();
    const countRow = await env.STOCK_DB.prepare('SELECT COUNT(*) AS n FROM visitors').first();
    const total = countRow ? countRow.n : 0;
    if (total > VISITOR_MAX_ROWS) {
      await env.STOCK_DB.prepare(
        'DELETE FROM visitors WHERE id IN (SELECT id FROM visitors ORDER BY last_seen ASC LIMIT ?)',
      ).bind(total - VISITOR_MAX_ROWS).run();
    }
  } catch (e) {
    console.error('handleVisit error:', e && e.message ? e.message : e);
    return error('ვერ ჩაიწერა.', 500, corsHeaders(request));
  }
  return json({ ok: true }, 200, corsHeaders(request));
}

// GET /api/admin/visitors — newest first, with unique-visitor totals
// for today (since 00:00 UTC), the last 7 days and the last 30 days.
async function handleVisitorsGet(env, request) {
  const session = await requireSession(env, request);
  if (!session) return error('შესვლა საჭიროა.', 401);
  const now = Date.now();
  const dayStart = new Date();
  dayStart.setUTCHours(0, 0, 0, 0);
  const todayMs = dayStart.getTime();
  const { results } = await env.STOCK_DB.prepare(
    'SELECT id, ip_hash, ip, city, country, ua, first_seen, last_seen, visit_count, pages, note FROM visitors ORDER BY last_seen DESC LIMIT 200',
  ).all();
  const countSince = async (ms) => {
    const r = await env.STOCK_DB.prepare('SELECT COUNT(*) AS n FROM visitors WHERE last_seen >= ?').bind(ms).first();
    return r ? r.n : 0;
  };
  const visitors = (results || []).map((r) => {
    let pages = {};
    try {
      pages = JSON.parse(r.pages);
      if (!pages || typeof pages !== 'object' || Array.isArray(pages)) pages = {};
    } catch {
      pages = {};
    }
    return {
      id: r.id,
      // v9: the raw IP is shown in the admin panel. Old rows have no
      // stored IP (''), so the admin falls back to the hash prefix.
      ip: r.ip || '',
      ip_hash: String(r.ip_hash).slice(0, 12),
      city: r.city || '',
      country: r.country || '',
      ua: r.ua || '',
      first_seen: r.first_seen,
      last_seen: r.last_seen,
      visit_count: r.visit_count,
      pages,
      note: r.note || '',
    };
  });
  return json({
    visitors,
    totals: {
      today: await countSince(todayMs),
      last7: await countSince(now - 7 * 24 * 60 * 60 * 1000),
      last30: await countSince(now - 30 * 24 * 60 * 60 * 1000),
    },
  });
}

// POST /api/admin/visitors/:id/note — admin-only note on one visitor.
// Empty note clears it.
async function handleVisitorNote(env, request, id) {
  if (!originAllowed(request)) return error('არასწორი წყარო (Origin).', 403);
  const session = await requireSession(env, request);
  if (!session) return error('შესვლა საჭიროა.', 401);
  let body;
  try {
    body = await request.json();
  } catch {
    return error('არასწორი მონაცემები.', 400);
  }
  const note = typeof body.note === 'string' ? body.note.trim().slice(0, 1000) : '';
  const res = await env.STOCK_DB.prepare('UPDATE visitors SET note = ? WHERE id = ?').bind(note, id).run();
  const changes = res && res.meta ? res.meta.changes : 0;
  if (!changes) return error('ვიზიტორი ვერ მოიძებნა.', 404);
  return json({ ok: true, id, note });
}

// POST /api/admin/quotes/:id/note — admin-only note on one order card.
// Empty note clears it. The note never appears on the shop, in receipts
// or in customer messages.
async function handleQuoteNote(env, request, id) {
  if (!originAllowed(request)) return error('არასწორი წყარო (Origin).', 403);
  const session = await requireSession(env, request);
  if (!session) return error('შესვლა საჭიროა.', 401);
  let body;
  try {
    body = await request.json();
  } catch {
    return error('არასწორი მონაცემები.', 400);
  }
  const note = typeof body.note === 'string' ? body.note.trim().slice(0, 1000) : '';
  const res = await env.STOCK_DB.prepare('UPDATE quotes SET admin_note = ? WHERE id = ?').bind(note, id).run();
  const changes = res && res.meta ? res.meta.changes : 0;
  if (!changes) return error('ბარათი ვერ მოიძებნა.', 404);
  return json({ ok: true, id, admin_note: note });
}

// GET /api/admin/product-notes — all product notes as {id: note}.
async function handleProductNotesGet(env, request) {
  const session = await requireSession(env, request);
  if (!session) return error('შესვლა საჭიროა.', 401);
  const { results } = await env.STOCK_DB.prepare('SELECT id, note FROM product_notes').all();
  const notes = {};
  for (const r of results || []) notes[r.id] = r.note || '';
  return json({ notes });
}

// POST /api/admin/product-notes — admin-only note on one product
// (built-in or admin-added, id "prod-<slug>"). Empty note clears it.
async function handleProductNotesPost(env, request) {
  if (!originAllowed(request)) return error('არასწორი წყარო (Origin).', 403);
  const session = await requireSession(env, request);
  if (!session) return error('შესვლა საჭიროა.', 401);
  let body;
  try {
    body = await request.json();
  } catch {
    return error('არასწორი მონაცემები.', 400);
  }
  const id = body && body.id;
  if (typeof id !== 'string' || !id.startsWith('prod-') || !(await isPriceableId(env, id))) {
    return error('არასწორი პროდუქტი.', 400);
  }
  const note = typeof body.note === 'string' ? body.note.trim().slice(0, 1000) : '';
  await env.STOCK_DB.prepare(
    'INSERT INTO product_notes (id, note, updated_at) VALUES (?, ?, ?) ' +
    'ON CONFLICT(id) DO UPDATE SET note = excluded.note, updated_at = excluded.updated_at',
  ).bind(id, note, Date.now()).run();
  return json({ ok: true, id, note });
}

/* ------------------------------------------------------------------ */
/* Calculator (quotes)                                                 */
/* ------------------------------------------------------------------ */

async function handleCatalog(env, request) {
  const session = await requireSession(env, request);
  if (!session) return error('შესვლა საჭიროა.', 401);
  const items = await effectiveCatalog(env);
  return json({
    items: items.map((c) => ({
      id: c.id,
      group: c.group,
      name: c.name,
      price: c.price,
      monthly: c.monthly,
      editable: c.editable,
      salePrice: c.salePrice,
      discountPct: c.discountPct,
    })),
  });
}

function cleanText(v, maxLen) {
  if (typeof v !== 'string') return '';
  const t = v.trim().replace(/\s+/g, ' ');
  return t.slice(0, maxLen);
}

// Validates a quote body and returns the snapshot items + totals, or null.
// catalogMap maps ids to catalog entries with EFFECTIVE prices.
function buildQuoteItems(bodyItems, catalogMap) {
  if (!Array.isArray(bodyItems) || bodyItems.length < 1 || bodyItems.length > 50) return null;
  const seen = new Set();
  const items = [];
  let totalOnce = 0;
  let totalMonthly = 0;
  for (const raw of bodyItems) {
    if (!raw || typeof raw !== 'object') return null;
    const entry = catalogMap.get(raw.id);
    if (!entry || seen.has(raw.id)) return null;
    seen.add(raw.id);
    const qty = raw.qty;
    if (typeof qty !== 'number' || !Number.isInteger(qty) || qty < 1 || qty > 99) return null;
    // Always the EFFECTIVE catalog price — client-sent prices are ignored
    // completely. Price editing lives in the Prices tab and the stock
    // tab (same /api/admin/prices endpoint). When the service is
    // discounted, the sale price is what the client pays.
    const price = (entry.salePrice === null || entry.salePrice === undefined)
      ? entry.price
      : entry.salePrice;
    items.push({ id: entry.id, name: entry.name, qty, price, monthly: entry.monthly });
    if (entry.monthly) totalMonthly += price * qty;
    else totalOnce += price * qty;
  }
  // The bundle and its parts are mutually exclusive — never count both.
  if (seen.has('gbp-all') && (seen.has('gbp-create') || seen.has('gbp-fill') || seen.has('gbp-verify'))) return null;
  return { items, totalOnce, totalMonthly };
}

async function handleQuotesGet(env, request) {
  const session = await requireSession(env, request);
  if (!session) return error('შესვლა საჭიროა.', 401);
  const { results } = await env.STOCK_DB.prepare(
    'SELECT id, first_name, last_name, phone, note, items, total_once, total_monthly, created_at, admin_note FROM quotes ORDER BY id DESC LIMIT 200',
  ).all();
  return json({
    quotes: (results || []).map((r) => {
      let items = [];
      try {
        items = JSON.parse(r.items);
        if (!Array.isArray(items)) items = [];
      } catch {
        items = [];
      }
      return {
        id: r.id,
        first_name: r.first_name,
        last_name: r.last_name,
        phone: r.phone,
        note: r.note,
        admin_note: r.admin_note || '',
        items,
        total_once: r.total_once,
        total_monthly: r.total_monthly,
        created_at: r.created_at,
      };
    }),
  });
}

async function handleQuotesPost(env, request) {
  if (!originAllowed(request)) return error('არასწორი წყარო (Origin).', 403);
  const session = await requireSession(env, request);
  if (!session) return error('შესვლა საჭიროა.', 401);
  let body;
  try {
    body = await request.json();
  } catch {
    return error('არასწორი მონაცემები.', 400);
  }
  const firstName = cleanText(body && body.first_name, 100);
  if (!firstName) return error('სახელი აუცილებელია.', 400);
  const lastName = cleanText(body && body.last_name, 100);
  const phone = cleanText(body && body.phone, 50);
  const note = typeof body.note === 'string' ? body.note.trim().slice(0, 1000) : '';
  const effective = await effectiveCatalog(env);
  const effMap = new Map(effective.map((c) => [c.id, c]));
  const built = buildQuoteItems(body && body.items, effMap);
  if (!built) return error('აირჩიეთ მინიმუმ ერთი პუნქტი სწორი რაოდენობითა და ფასით.', 400);
  const res = await env.STOCK_DB.prepare(
    'INSERT INTO quotes (first_name, last_name, phone, note, items, total_once, total_monthly, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
  ).bind(firstName, lastName, phone, note, JSON.stringify(built.items), built.totalOnce, built.totalMonthly, Date.now()).run();
  const id = res && res.meta ? res.meta.last_row_id : null;
  return json({ ok: true, id, total_once: built.totalOnce, total_monthly: built.totalMonthly });
}

async function handleQuoteDelete(env, request, id) {
  if (!originAllowed(request)) return error('არასწორი წყარო (Origin).', 403);
  const session = await requireSession(env, request);
  if (!session) return error('შესვლა საჭიროა.', 401);
  const res = await env.STOCK_DB.prepare('DELETE FROM quotes WHERE id = ?').bind(id).run();
  const changes = res && res.meta ? res.meta.changes : 0;
  if (!changes) return error('ბარათი ვერ მოიძებნა.', 404);
  return json({ ok: true, id });
}

// POST /api/admin/quotes/:id/items — add items to a saved quote card,
// remove one from it, or clear all of them ({action: 'clear'}). Add
// takes one item ({id, qty}) or a batch from the add picker
// ({items: [{id, qty}, ...]}). A batch is validated and merged as a
// whole: any bad entry rejects the entire batch and nothing is added.
// The item list is rebuilt through buildQuoteItems, so pricing
// (effective price = sale price when a discount is active), qty limits
// and the bundle-exclusivity rule are exactly the same as on creation.
// Client-sent prices are ignored completely; totals are recomputed
// server-side and persisted with the items JSON. Removing the last
// line or clearing all leaves an EMPTY card (items [], totals 0) —
// the card stays, the picker refills it, and the receipt button hides
// until it has items again. Creation still requires at least one
// item; only edits may empty a card.
async function handleQuoteItems(env, request, id) {
  if (!originAllowed(request)) return error('არასწორი წყარო (Origin).', 403);
  const session = await requireSession(env, request);
  if (!session) return error('შესვლა საჭიროა.', 401);
  let body;
  try {
    body = await request.json();
  } catch {
    return error('არასწორი მონაცემები.', 400);
  }
  const row = await env.STOCK_DB.prepare(
    'SELECT id, first_name, last_name, phone, note, items, total_once, total_monthly, created_at, admin_note FROM quotes WHERE id = ?',
  ).bind(id).first();
  if (!row) return error('ბარათი ვერ მოიძებნა.', 404);
  let current = [];
  try {
    current = JSON.parse(row.items);
    if (!Array.isArray(current)) current = [];
  } catch {
    current = [];
  }
  const action = body && body.action;
  if (action !== 'add' && action !== 'remove' && action !== 'clear') return error('არასწორი მოქმედება.', 400);
  // Work with {id, qty} pairs only — names and prices are re-derived
  // from the effective catalog below.
  let pairs = current.map((it) => ({ id: it.id, qty: it.qty }));
  if (action === 'clear') {
    pairs = [];
  } else if (action === 'add') {
    let adds = null;
    if (Array.isArray(body && body.items)) {
      if (!body.items.length) return error('აირჩიეთ მინიმუმ ერთი პუნქტი.', 400);
      adds = [];
      for (const raw of body.items) {
        if (!raw || typeof raw !== 'object' || typeof raw.id !== 'string' || !raw.id) {
          return error('არასწორი სერვისი ან პროდუქტი.', 400);
        }
        if (typeof raw.qty !== 'number' || !Number.isInteger(raw.qty) || raw.qty < 1 || raw.qty > 99) {
          return error('რაოდენობა უნდა იყოს მთელი რიცხვი 1–99.', 400);
        }
        if (!(await isPriceableId(env, raw.id))) return error('არასწორი სერვისი ან პროდუქტი.', 400);
        adds.push({ id: raw.id, qty: raw.qty });
      }
    } else if (body && typeof body.id === 'string' && body.id) {
      if (!(await isPriceableId(env, body.id))) return error('არასწორი სერვისი ან პროდუქტი.', 400);
      const qty = body.qty;
      if (typeof qty !== 'number' || !Number.isInteger(qty) || qty < 1 || qty > 99) {
        return error('რაოდენობა უნდა იყოს მთელი რიცხვი 1–99.', 400);
      }
      adds = [{ id: body.id, qty }];
    } else {
      return error('არასწორი სერვისი ან პროდუქტი.', 400);
    }
    for (const add of adds) {
      const existing = pairs.find((p) => p.id === add.id);
      if (existing) {
        if (existing.qty + add.qty > 99) return error('რაოდენობა 99-ზე მეტი ვერ იქნება.', 400);
        existing.qty += add.qty;
      } else {
        pairs.push({ id: add.id, qty: add.qty });
      }
    }
  } else {
    const itemId = body && body.id;
    if (typeof itemId !== 'string' || !itemId) return error('არასწორი სერვისი ან პროდუქტი.', 400);
    const idx = pairs.findIndex((p) => p.id === itemId);
    if (idx === -1) return error('პუნქტი ბარათში ვერ მოიძებნა.', 400);
    // The whole line goes, all its qty — including the last line,
    // which leaves the card empty (refillable from the picker).
    pairs.splice(idx, 1);
  }
  // Bundle + parts can never coexist — same rule as on creation.
  const ids = new Set(pairs.map((p) => p.id));
  if (ids.has('gbp-all') && (ids.has('gbp-create') || ids.has('gbp-fill') || ids.has('gbp-verify'))) {
    return error('„სამივე ერთად" და მისი ნაწილები ერთად ვერ დაემატება.', 400);
  }
  // An empty list is a valid edit result (remove the last line, or
  // clear all): persist it with zero totals. buildQuoteItems still
  // rejects an empty list, which is what creation needs.
  let built;
  if (!pairs.length) {
    built = { items: [], totalOnce: 0, totalMonthly: 0 };
  } else {
    const effective = await effectiveCatalog(env);
    const effMap = new Map(effective.map((c) => [c.id, c]));
    built = buildQuoteItems(pairs, effMap);
    if (!built) return error('აირჩიეთ მინიმუმ ერთი პუნქტი სწორი რაოდენობითა და ფასით.', 400);
  }
  await env.STOCK_DB.prepare(
    'UPDATE quotes SET items = ?, total_once = ?, total_monthly = ? WHERE id = ?',
  ).bind(JSON.stringify(built.items), built.totalOnce, built.totalMonthly, id).run();
  return json({
    ok: true,
    quote: {
      id: row.id,
      first_name: row.first_name,
      last_name: row.last_name,
      phone: row.phone,
      note: row.note,
      admin_note: row.admin_note || '',
      items: built.items,
      total_once: built.totalOnce,
      total_monthly: built.totalMonthly,
      created_at: row.created_at,
    },
  });
}

/* ------------------------------------------------------------------ */
/* Price overrides (admin-editable service prices)                     */
/* CATALOG holds the defaults; an override row wins. The shop fetches  */
/* GET /api/prices and merges overrides over its built-in prices.      */
/* ------------------------------------------------------------------ */

async function loadOverrides(env) {
  const { results } = await env.STOCK_DB.prepare('SELECT id, price FROM price_overrides').all();
  const custom = await loadCustomProducts(env);
  const valid = new Set([...CATALOG_MAP.keys(), ...custom.map((c) => c.id)]);
  const map = new Map();
  for (const row of results || []) {
    if (valid.has(row.id) && Number.isInteger(row.price)) map.set(row.id, row.price);
  }
  return map;
}

async function loadDiscounts(env) {
  const { results } = await env.STOCK_DB.prepare('SELECT id, sale_price FROM discounts').all();
  const custom = await loadCustomProducts(env);
  const valid = new Set([...CATALOG_MAP.keys(), ...custom.map((c) => c.id)]);
  const map = new Map();
  for (const row of results || []) {
    if (valid.has(row.id) && Number.isInteger(row.sale_price)) map.set(row.id, row.sale_price);
  }
  return map;
}

// Discount % is COMPUTED from the base price and the sale price (whole
// percent, rounded). No % is ever stored or accepted as input. A zero
// base price cannot have a discount.
function discountPctFor(base, sale) {
  if (!Number.isInteger(base) || !Number.isInteger(sale)) return null;
  if (base <= 0 || sale < 0 || sale >= base) return null;
  return Math.round(((base - sale) / base) * 100);
}

async function effectiveCatalog(env) {
  const overrides = await loadOverrides(env);
  const discounts = await loadDiscounts(env);
  const items = CATALOG.map((c) => {
    const price = overrides.has(c.id) ? overrides.get(c.id) : c.price;
    const salePrice = discounts.has(c.id) ? discounts.get(c.id) : null;
    return {
      id: c.id,
      group: c.group,
      name: c.name,
      price,
      monthly: c.monthly,
      editable: c.editable,
      salePrice,
      discountPct: salePrice === null ? null : discountPctFor(price, salePrice),
      defaultPrice: c.price,
      custom: false,
    };
  });
  // Admin-added products join the same catalog (group 'NFC პროდუქტები')
  // so they appear in the calculator, quotes and the Prices tab.
  const custom = await loadCustomProducts(env);
  for (const cp of custom) {
    const price = overrides.has(cp.id) ? overrides.get(cp.id) : cp.price;
    const salePrice = discounts.has(cp.id) ? discounts.get(cp.id) : null;
    items.push({
      id: cp.id,
      group: 'NFC პროდუქტები',
      name: cp.name,
      price,
      monthly: false,
      editable: false,
      salePrice,
      discountPct: salePrice === null ? null : discountPctFor(price, salePrice),
      defaultPrice: cp.price,
      custom: true,
    });
  }
  return items;
}

async function handlePublicPrices(env, request) {
  const allowed = await checkRateLimit(request, env, 'prices', CONFIG.stockLimitPerMin, 60);
  if (!allowed) return error('ძალიან ბევრი მოთხოვნა — ცოტა ხანში სცადეთ.', 429, corsHeaders(request));
  const overrides = await loadOverrides(env);
  const out = {};
  for (const [id, price] of overrides) out[id] = price;
  const discounts = await loadDiscounts(env);
  const disc = {};
  for (const [id, salePrice] of discounts) disc[id] = salePrice;
  return json({ prices: out, discounts: disc }, 200, corsHeaders(request));
}

async function handleAdminPricesGet(env, request) {
  const session = await requireSession(env, request);
  if (!session) return error('შესვლა საჭიროა.', 401);
  const effective = await effectiveCatalog(env);
  const overrides = await loadOverrides(env);
  return json({
    items: effective.map((c) => ({
      id: c.id,
      group: c.group,
      name: c.name,
      price: c.price,
      defaultPrice: c.defaultPrice,
      monthly: c.monthly,
      editable: c.editable,
      overridden: overrides.has(c.id),
      salePrice: c.salePrice,
      discountPct: c.discountPct,
      custom: !!c.custom,
    })),
  });
}

async function handleAdminPricesPost(env, request) {
  if (!originAllowed(request)) return error('არასწორი წყარო (Origin).', 403);
  const session = await requireSession(env, request);
  if (!session) return error('შესვლა საჭიროა.', 401);
  let body;
  try {
    body = await request.json();
  } catch {
    return error('არასწორი მონაცემები.', 400);
  }
  const id = body && body.id;
  if (typeof id !== 'string' || !(await isPriceableId(env, id))) return error('არასწორი სერვისი ან პროდუქტი.', 400);
  const price = body && body.price;
  if (typeof price !== 'number' || !Number.isInteger(price) || price < 0 || price > CONFIG.maxQty) {
    return error('ფასი უნდა იყოს მთელი რიცხვი 0–99999.', 400);
  }
  // Sale price: null or omitted clears the discount. Otherwise it must be
  // a whole number strictly below the price being saved, and the price
  // must be above zero (a 0₾ service cannot be discounted).
  const saleRaw = body ? body.sale_price : undefined;
  let salePrice = null;
  if (saleRaw !== null && saleRaw !== undefined) {
    if (typeof saleRaw !== 'number' || !Number.isInteger(saleRaw) || saleRaw < 0 || saleRaw > CONFIG.maxQty) {
      return error('ფასდაკლების ფასი უნდა იყოს მთელი რიცხვი 0–99999.', 400);
    }
    if (price <= 0 || saleRaw >= price) {
      return error('ფასდაკლების ფასი ფასზე ნაკლები უნდა იყოს.', 400);
    }
    salePrice = saleRaw;
  }
  const defaultPrice = await defaultPriceFor(env, id);
  let overridden;
  if (price === defaultPrice) {
    // Saving the default removes the override.
    await env.STOCK_DB.prepare('DELETE FROM price_overrides WHERE id = ?').bind(id).run();
    overridden = false;
  } else {
    await env.STOCK_DB.prepare(
      'INSERT INTO price_overrides (id, price, updated_at) VALUES (?, ?, ?) ' +
      'ON CONFLICT(id) DO UPDATE SET price = excluded.price, updated_at = excluded.updated_at',
    ).bind(id, price, Date.now()).run();
    overridden = true;
  }
  if (salePrice === null) {
    await env.STOCK_DB.prepare('DELETE FROM discounts WHERE id = ?').bind(id).run();
  } else {
    await env.STOCK_DB.prepare(
      'INSERT INTO discounts (id, sale_price, updated_at) VALUES (?, ?, ?) ' +
      'ON CONFLICT(id) DO UPDATE SET sale_price = excluded.sale_price, updated_at = excluded.updated_at',
    ).bind(id, salePrice, Date.now()).run();
  }
  return json({
    ok: true,
    id,
    price,
    overridden,
    salePrice,
    discountPct: salePrice === null ? null : discountPctFor(price, salePrice),
  });
}

async function handlePriceDelete(env, request, id) {
  if (!originAllowed(request)) return error('არასწორი წყარო (Origin).', 403);
  const session = await requireSession(env, request);
  if (!session) return error('შესვლა საჭიროა.', 401);
  const defaultPrice = await defaultPriceFor(env, id);
  if (defaultPrice === null) return error('არასწორი სერვისი ან პროდუქტი.', 400);
  await env.STOCK_DB.prepare('DELETE FROM price_overrides WHERE id = ?').bind(id).run();
  await env.STOCK_DB.prepare('DELETE FROM discounts WHERE id = ?').bind(id).run();
  return json({ ok: true, id, price: defaultPrice, salePrice: null, discountPct: null });
}

/* ------------------------------------------------------------------ */
/* Admin page (one self-contained page, no external assets)            */
/* NOTE: the inline <script> below must not contain backticks or ${ } */
/* sequences — it lives inside a JS template literal.                  */
/* ------------------------------------------------------------------ */

function adminRowsHtml() {
  return SLUGS.map((p) =>
    '<div class="card" data-row="' + p.slug + '">' +
      '<h2>' + p.name + '</h2>' +
      '<div class="row"><label>ფასი (₾)</label>' +
        '<input class="num price-input" type="number" inputmode="numeric" min="0" max="99999" placeholder="—">' +
      '</div>' +
      '<div class="row"><label>მარაგშია (ცალი)</label>' +
        '<span class="stepper"><button type="button" data-step="-1" aria-label="−">−</button>' +
        '<input class="stock-input" type="number" inputmode="numeric" min="0" max="99999" placeholder="—">' +
        '<button type="button" data-step="1" aria-label="+">+</button></span>' +
      '</div>' +
      '<div class="row"><label>მალე დაემატება (ცალი)</label>' +
        '<input class="num incoming-input" type="number" inputmode="numeric" min="0" max="99999" placeholder="—">' +
      '</div>' +
      '<div class="err row-err" hidden></div>' +
      '<div class="field"><label>ადმინის ჩანიშვნა</label>' +
        '<textarea data-note-for="' + p.slug + '" rows="2" placeholder="ჩანიშვნა…"></textarea></div>' +
      '<button class="btn btn-outline btn-sm" type="button" data-save-product-note="' + p.slug + '">ჩანიშვნის შენახვა</button> ' +
      '<span class="saved" data-note-saved="' + p.slug + '" hidden>შენახულია ✓</span>' +
      '<button class="btn" type="button" data-save>შენახვა</button>' +
      '<span class="saved" hidden>შენახულია ✓</span>' +
    '</div>',
  ).join('');
}

function adminPage() {
  const html = `<!DOCTYPE html>
<html lang="ka">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>მარაგი — locallink</title>
<style>
:root{--bg:#0A0D14;--surface:#17243B;--surface2:#1C2C48;--accent:#3978FF;--text:#F2F5FA;--muted:#9AA9C2;--border:rgba(255,255,255,.09)}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif;font-size:16px;line-height:1.5}
.container{max-width:560px;margin:0 auto;padding:20px 16px 48px}
h1{font-size:24px;margin:0}
.sub{color:var(--muted);font-size:14px;margin:6px 0 24px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:16px;padding:18px;margin-bottom:14px}
.card h2{font-size:17px;margin:0 0 12px}
.row{display:grid;grid-template-columns:1fr auto;gap:10px;align-items:center;margin-bottom:12px}
.row label{font-size:14px;color:var(--muted)}
.row .num{max-width:150px;justify-self:end}
.stepper{display:inline-flex;align-items:center;border:1px solid var(--border);border-radius:999px;overflow:hidden}
.stepper button{width:40px;height:40px;border:0;background:var(--surface2);color:var(--text);font-size:20px;cursor:pointer}
.stepper input{width:64px;text-align:center;background:var(--bg);border:0;color:var(--text);padding:10px 4px;font-size:16px;font-weight:700;-moz-appearance:textfield}
.stepper input::-webkit-outer-spin-button,.stepper input::-webkit-inner-spin-button{-webkit-appearance:none;margin:0}
.num{width:100%;background:var(--bg);border:1px solid var(--border);border-radius:10px;color:var(--text);padding:11px 13px}
.btn{display:inline-flex;align-items:center;justify-content:center;background:var(--accent);color:#fff;border:1px solid var(--accent);border-radius:10px;padding:11px 20px;font-weight:700;font-size:15px;cursor:pointer}
.btn:disabled{opacity:.6;cursor:wait}
.btn-outline{background:transparent;border-color:rgba(255,255,255,.25);color:var(--text)}
.btn-block{width:100%}
.saved{color:#7ddb8a;font-size:13px;font-weight:600;margin-left:10px}
.saved[hidden]{display:none}
.err{background:rgba(255,107,107,.12);border:1px solid rgba(255,107,107,.5);border-radius:10px;padding:11px 13px;font-size:14px;font-weight:600;margin-bottom:14px}
.err[hidden]{display:none}
.topbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:6px}
input[type=password]{width:100%;background:var(--bg);border:1px solid var(--border);border-radius:10px;color:var(--text);padding:11px 13px;margin-bottom:12px}
label.fl{display:block;font-weight:600;font-size:14px;margin-bottom:6px}
.evt{display:flex;justify-content:space-between;gap:10px;padding:8px 0;border-top:1px solid var(--border);font-size:14px}
.evt:first-child{border-top:0}
.evt code{color:var(--muted);font-size:12px;word-break:break-all}
.evt .etime{color:var(--muted);font-size:12px;white-space:nowrap}
.tabs{display:flex;gap:8px;margin-bottom:18px}
.tab{flex:1;background:var(--surface);border:1px solid var(--border);border-radius:999px;color:var(--muted);padding:11px;font-weight:700;font-size:15px;cursor:pointer}
.tab.active{background:var(--accent);border-color:var(--accent);color:#fff}
.field{margin-bottom:12px}
.field label{display:block;font-weight:600;font-size:14px;margin-bottom:6px}
.field input,.field textarea{width:100%;background:var(--bg);border:1px solid var(--border);border-radius:10px;color:var(--text);padding:11px 13px;font-size:16px;font-family:inherit}
.field textarea{resize:vertical;min-height:64px}
.calc-group{margin-bottom:18px}
.calc-group h3{font-size:13px;margin:0 0 4px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.calc-item{display:grid;grid-template-columns:auto 1fr auto;gap:10px;align-items:center;padding:9px 0;border-top:1px solid var(--border);cursor:pointer}
.calc-item:first-of-type{border-top:0}
.calc-item input[type=checkbox]{width:20px;height:20px;accent-color:var(--accent);cursor:pointer}
.calc-item .nm{font-size:15px}
.calc-ctl{display:flex;gap:6px;align-items:center}
.calc-ctl .qty-input{display:none}
.calc-item.on .calc-ctl .qty-input{display:block}
.calc-ctl input[type=number]{width:62px;background:var(--bg);border:1px solid var(--border);border-radius:8px;color:var(--text);padding:8px 6px;font-size:15px;text-align:center;-moz-appearance:textfield}
.calc-ctl input[type=number]::-webkit-outer-spin-button,.calc-ctl input[type=number]::-webkit-inner-spin-button{-webkit-appearance:none;margin:0}
.calc-ctl .pr{font-weight:700;white-space:nowrap;font-size:15px;min-width:52px;text-align:right}
.calc-ctl .pr s{color:var(--muted);font-weight:400}
.calc-ctl .disc{color:#f5c86b;font-weight:700}
.totals{display:grid;grid-template-columns:1fr;gap:10px;margin:16px 0}
.total-box{background:var(--surface2);border:1px solid var(--border);border-radius:12px;padding:12px;text-align:center}
.total-box span{display:block;font-size:12px;color:var(--muted)}
.total-box strong{font-size:20px}
.quote-head{display:flex;justify-content:space-between;gap:10px;align-items:baseline}
.quote-head h2{margin:0}
.quote-meta{color:var(--muted);font-size:14px;margin:4px 0 10px}
.quote-meta a{color:var(--text);font-weight:600}
.quote-note{font-size:14px;color:var(--muted);margin:0 0 10px;white-space:pre-wrap;word-break:break-word}
.quote-items{margin:0 0 10px;padding:0;list-style:none;font-size:14px}
.quote-items li{display:flex;justify-content:space-between;gap:10px;padding:5px 0;border-top:1px solid var(--border)}
.quote-items li:first-child{border-top:0}
.quote-items li.quote-empty{color:var(--muted)}
.quote-total{font-weight:700;font-size:15px;margin-bottom:12px}
.quote-date{color:var(--muted);font-size:12px;white-space:nowrap}
.quote-actions{display:flex;gap:10px;flex-wrap:wrap}
.quote-items li .it-right{display:flex;gap:8px;align-items:center}
.it-del{flex:none;width:26px;height:26px;border:1px solid rgba(255,255,255,.25);background:transparent;color:var(--muted);border-radius:8px;font-size:16px;line-height:1;cursor:pointer;padding:0}
.it-del:hover{color:#fff;border-color:#E5484D}
.quote-add{display:flex;gap:8px;align-items:center;margin:0 0 12px}
.quote-picker{margin:0 0 12px}
.quote-picker-actions{display:flex;gap:10px;margin-top:12px}
.calc-item .nm small.on-card{display:block;color:var(--muted);font-size:12px}
.calc-item.dis{opacity:.55}
.calc-item.dis input[type=checkbox]{cursor:not-allowed}
.btn-danger{background:#E5484D;border-color:#E5484D;color:#fff}
.price-group{margin-bottom:18px}
.price-group h3{font-size:13px;margin:0 0 4px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.price-row{display:grid;grid-template-columns:1fr auto;gap:10px;align-items:center;padding:9px 0;border-top:1px solid var(--border)}
.price-row:first-of-type{border-top:0}
.price-row .nm{font-size:15px}
.price-row .nm small{display:block;color:var(--muted);font-size:12px}
.price-row .changed{color:#f5c86b;font-weight:600}
.price-ctl{display:flex;flex-direction:column;gap:6px;align-items:flex-end}
.price-ctl-row{display:flex;gap:6px;align-items:center}
.price-ctl input[type=number]{width:72px;background:var(--bg);border:1px solid var(--border);border-radius:8px;color:var(--text);padding:8px 6px;font-size:15px;text-align:center;-moz-appearance:textfield}
.sale-label{font-size:12px;color:var(--muted);white-space:nowrap}
.sale-pct{color:#f5c86b;font-weight:700;white-space:nowrap;font-size:14px;min-width:46px;text-align:right}
.sale-pct[hidden]{display:none}
.disc-red,.disc-yellow,.disc-green{display:inline-block;padding:2px 7px;border-radius:999px}
.calc-ctl .disc.disc-red,.sale-pct.disc-red{background:#E5484D;color:#fff}
.calc-ctl .disc.disc-yellow,.sale-pct.disc-yellow{background:#F5C518;color:#1A1A1A}
.calc-ctl .disc.disc-green,.sale-pct.disc-green{background:#22C55E;color:#fff}
.price-ctl input[type=number]::-webkit-outer-spin-button,.price-ctl input[type=number]::-webkit-inner-spin-button{-webkit-appearance:none;margin:0}
.btn-sm{padding:8px 14px;font-size:14px}
.btn-reset{background:transparent;border-color:rgba(255,255,255,.25);color:var(--muted)}
.vis-totals{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin:16px 0}
.vis-pages{font-size:14px;color:var(--muted);margin:0 0 10px;word-break:break-word}
</style>
</head>
<body>
<div class="container">
  <div id="login-view">
    <h1>მარაგის მართვა</h1>
    <p class="sub">locallink მაღაზიის მარაგი</p>
    <div class="card">
      <form id="login-form">
        <label class="fl" for="pw">ადმინ პაროლი</label>
        <input type="password" id="pw" autocomplete="current-password" required>
        <div class="err" id="login-err" hidden></div>
        <button class="btn btn-block" type="submit">შესვლა</button>
      </form>
    </div>
  </div>
  <div id="panel-view" hidden>
    <div class="topbar"><h1>ადმინ პანელი</h1><button class="btn btn-outline" id="logout-btn" type="button">გასვლა</button></div>
    <div class="tabs">
      <button class="tab active" id="tab-btn-stock" type="button">მარაგი</button>
      <button class="tab" id="tab-btn-calc" type="button">კალკულატორი</button>
      <button class="tab" id="tab-btn-prices" type="button">ფასები</button>
      <button class="tab" id="tab-btn-visitors" type="button">ვიზიტორები</button>
    </div>
    <div id="tab-stock">
      <p class="sub">ცარიელი ველი = რაოდენობა არ ჩანს მაღაზიაში.</p>
      <div id="rows">${adminRowsHtml()}</div>
      <div id="custom-rows"></div>
      <div class="card" id="add-product-card">
        <h2>ახალი პროდუქტი</h2>
        <div class="field"><label for="np-name">სახელი *</label><input id="np-name" type="text" autocomplete="off" placeholder="მაგ. NFC სტიკერი — მწვანე"></div>
        <div class="field"><label for="np-price">ფასი (₾) *</label><input id="np-price" type="number" inputmode="numeric" min="0" max="99999" placeholder="0"></div>
        <div class="field"><label for="np-stock">მარაგშია (ცალი)</label><input id="np-stock" type="number" inputmode="numeric" min="0" max="99999" placeholder="—"></div>
        <div class="field"><label for="np-incoming">მალე დაემატება (ცალი)</label><input id="np-incoming" type="number" inputmode="numeric" min="0" max="99999" placeholder="—"></div>
        <div class="err" id="np-err" hidden></div>
        <button class="btn btn-block" id="np-add" type="button">+ პროდუქტის დამატება</button>
      </div>
      <div class="card">
        <h2>უსაფრთხოების მოვლენები</h2>
        <div id="sec-events"><p class="sub">იტვირთება…</p></div>
      </div>
    </div>
    <div id="tab-calc" hidden>
      <div class="card">
        <h2>ახალი ბარათი</h2>
        <div class="field"><label for="q-first">სახელი *</label><input id="q-first" type="text" autocomplete="off"></div>
        <div class="field"><label for="q-last">გვარი</label><input id="q-last" type="text" autocomplete="off"></div>
        <div class="field"><label for="q-phone">ტელეფონის ნომერი</label><input id="q-phone" type="tel" autocomplete="off"></div>
        <div class="field"><label for="q-note">შენიშვნა</label><textarea id="q-note"></textarea></div>
        <div id="calc-items"><p class="sub">იტვირთება…</p></div>
        <div class="totals">
          <div class="total-box"><span>ჯამი</span><strong id="total-combined">0₾</strong></div>
        </div>
        <div class="err" id="calc-err" hidden></div>
        <button class="btn btn-block" id="calc-save" type="button">ბარათის შენახვა</button>
      </div>
      <div id="quote-list"></div>
    </div>
    <div id="tab-prices" hidden>
      <p class="sub">ფასის და ფასდაკლების შეცვლა მაშინვე აისახება კალკულატორში; სერვისების ფასები — საიტზეც.</p>
      <div class="err" id="prices-err" hidden></div>
      <div id="price-rows"><p class="sub">იტვირთება…</p></div>
    </div>
    <div id="tab-visitors" hidden>
      <p class="sub">ვიზიტების სტატისტიკა: IP მისამართი და ქალაქი ჩანს მხოლოდ ადმინისტრატორს, ჩანაწერები 90 დღის შემდეგ იშლება.</p>
      <div class="vis-totals">
        <div class="total-box"><span>დღეს</span><strong id="vis-today">—</strong></div>
        <div class="total-box"><span>7 დღე</span><strong id="vis-7d">—</strong></div>
        <div class="total-box"><span>30 დღე</span><strong id="vis-30d">—</strong></div>
      </div>
      <div id="visitor-list"><p class="sub">იტვირთება…</p></div>
    </div>
  </div>
</div>
<script>
(function () {
  var loginView = document.getElementById('login-view');
  var panelView = document.getElementById('panel-view');
  var loginForm = document.getElementById('login-form');
  var loginErr = document.getElementById('login-err');
  var pwInput = document.getElementById('pw');

  function showPanel() { loginView.hidden = true; panelView.hidden = false; }
  function showLogin() { panelView.hidden = true; loginView.hidden = false; pwInput.value = ''; }

  // Effective prices for the stock tab (price input + the sale price the
  // single save sends back so it never wipes a discount). Refreshed on
  // every stock-tab visit so the stock tab, the Prices tab and the
  // calculator always agree.
  var stockPrices = {};
  function loadStockPrices() {
    return fetch('/api/admin/prices').then(function (res) {
      if (!res.ok) throw new Error('prices');
      return res.json();
    }).then(function (data) {
      var items = (data && data.items) || [];
      for (var i = 0; i < items.length; i++) {
        stockPrices[items[i].id] = { price: items[i].price, salePrice: (items[i].salePrice === undefined ? null : items[i].salePrice) };
      }
      var rows = document.querySelectorAll('#tab-stock [data-row]');
      for (var j = 0; j < rows.length; j++) {
        var pr = stockPrices['prod-' + rows[j].getAttribute('data-row')];
        var input = rows[j].querySelector('.price-input');
        if (input && pr && pr.price !== null && pr.price !== undefined) input.value = String(pr.price);
      }
    }).catch(function () { /* price inputs stay empty: the save skips the price */ });
  }

  function loadStock() {
    return fetch('/api/admin/stock').then(function (res) {
      if (!res.ok) throw new Error('auth');
      return res.json();
    }).then(function (data) {
      var rows = document.querySelectorAll('#rows [data-row]');
      for (var i = 0; i < rows.length; i++) {
        var slug = rows[i].getAttribute('data-row');
        var e = data[slug] || {};
        var s = rows[i].querySelector('.stock-input');
        var inc = rows[i].querySelector('.incoming-input');
        s.value = (e.stock === null || e.stock === undefined) ? '' : String(e.stock);
        inc.value = (e.incoming === null || e.incoming === undefined) ? '' : String(e.incoming);
      }
      renderCustomRows(data);
      return loadStockPrices().then(function () { return loadProductNotes(); });
    });
  }

  /* Admin notes on products (built-in + custom): loaded once per stock
     visit and filled into the note textareas. A save never touches
     stock counts or prices — it only writes product_notes. */
  function loadProductNotes() {
    return fetch('/api/admin/product-notes').then(function (res) {
      if (!res.ok) throw new Error('notes');
      return res.json();
    }).then(function (data) {
      var notes = (data && data.notes) || {};
      var areas = document.querySelectorAll('[data-note-for]');
      for (var i = 0; i < areas.length; i++) {
        var slug = areas[i].getAttribute('data-note-for');
        var n = notes['prod-' + slug];
        if (n) areas[i].value = n;
      }
    }).catch(function () { /* note fields stay empty */ });
  }

  // Admin-added products render as stock rows just like the built-in
  // ones (same stepper/save wiring via the delegated click handler).
  function renderCustomRows(data) {
    var box = document.getElementById('custom-rows');
    var out = '';
    var slugs = Object.keys(data || {});
    for (var i = 0; i < slugs.length; i++) {
      var e = data[slugs[i]];
      if (!e || !e.custom) continue;
      var sVal = (e.stock === null || e.stock === undefined) ? '' : String(e.stock);
      var iVal = (e.incoming === null || e.incoming === undefined) ? '' : String(e.incoming);
      var pr = stockPrices['prod-' + slugs[i]];
      var pVal = (pr && pr.price !== null && pr.price !== undefined) ? String(pr.price) : '';
      out += '<div class="card" data-row="' + slugs[i] + '">' +
        '<h2>' + escHtml(e.name) + '</h2>' +
        '<div class="row"><label>ფასი (₾)</label>' +
          '<input class="num price-input" type="number" inputmode="numeric" min="0" max="99999" placeholder="—" value="' + pVal + '">' +
        '</div>' +
        '<div class="row"><label>მარაგშია (ცალი)</label>' +
          '<span class="stepper"><button type="button" data-step="-1" aria-label="−">−</button>' +
          '<input class="stock-input" type="number" inputmode="numeric" min="0" max="99999" placeholder="—" value="' + sVal + '">' +
          '<button type="button" data-step="1" aria-label="+">+</button></span>' +
        '</div>' +
        '<div class="row"><label>მალე დაემატება (ცალი)</label>' +
          '<input class="num incoming-input" type="number" inputmode="numeric" min="0" max="99999" placeholder="—" value="' + iVal + '">' +
        '</div>' +
        '<div class="err row-err" hidden></div>' +
        '<div class="field"><label>ადმინის ჩანიშვნა</label>' +
          '<textarea data-note-for="' + slugs[i] + '" rows="2" placeholder="ჩანიშვნა…"></textarea></div>' +
        '<button class="btn btn-outline btn-sm" type="button" data-save-product-note="' + slugs[i] + '">ჩანიშვნის შენახვა</button> ' +
        '<span class="saved" data-note-saved="' + slugs[i] + '" hidden>შენახულია ✓</span>' +
        '<button class="btn" type="button" data-save>შენახვა</button>' +
        '<span class="saved" hidden>შენახულია ✓</span>' +
      '</div>';
    }
    box.innerHTML = out;
  }

  function checkSession() {
    fetch('/api/admin/session').then(function (res) {
      if (res.ok) { showPanel(); loadSecEvents(); return loadStock(); }
      showLogin();
    }).catch(function () { showLogin(); });
  }

  function loadSecEvents() {
    fetch('/api/admin/security-events').then(function (res) {
      if (!res.ok) throw new Error('sec');
      return res.json();
    }).then(function (data) {
      var box = document.getElementById('sec-events');
      var evts = (data && data.events) || [];
      if (!evts.length) { box.innerHTML = '<p class="sub">მოვლენები არ არის.</p>'; return; }
      var labels = { login_failed: 'წარუმატებელი შესვლა', login_rate_limited: 'შესვლის ლიმიტი ამოიწურა' };
      var out = '';
      for (var i = 0; i < evts.length; i++) {
        var e = evts[i];
        var when = new Date(e.created_at).toLocaleString('ka-GE');
        out += '<div class="evt"><span>' + (labels[e.event] || 'უცნობი მოვლენა') + ' <code>' + e.ip + '</code></span><span class="etime">' + when + '</span></div>';
      }
      box.innerHTML = out;
    }).catch(function () {
      document.getElementById('sec-events').innerHTML = '<p class="sub">ვერ ჩაიტვირთა.</p>';
    });
  }

  loginForm.addEventListener('submit', function (e) {
    e.preventDefault();
    loginErr.hidden = true;
    fetch('/api/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: pwInput.value })
    }).then(function (res) {
      if (!res.ok) throw new Error('login');
      showPanel();
      loadSecEvents();
      return loadStock();
    }).catch(function () {
      loginErr.textContent = 'არასწორი პაროლი. სცადეთ თავიდან.';
      loginErr.hidden = false;
    });
  });

  document.getElementById('logout-btn').addEventListener('click', function () {
    fetch('/api/admin/logout', { method: 'POST' }).then(function () { showLogin(); }).catch(function () { showLogin(); });
  });

  document.addEventListener('click', function (e) {
    var stepBtn = e.target.closest ? e.target.closest('[data-step]') : null;
    if (stepBtn) {
      var row = stepBtn.closest('[data-row]');
      var input = row.querySelector('.stock-input');
      var cur = parseInt(input.value, 10);
      if (isNaN(cur)) cur = 0;
      cur += parseInt(stepBtn.getAttribute('data-step'), 10);
      if (cur < 0) cur = 0;
      if (cur > 99999) cur = 99999;
      input.value = String(cur);
      return;
    }
    var saveBtn = e.target.closest ? e.target.closest('[data-save]') : null;
    if (saveBtn) {
      var row2 = saveBtn.closest('[data-row]');
      var slug = row2.getAttribute('data-row');
      var errBox = row2.querySelector('.row-err');
      if (errBox) errBox.hidden = true;
      var sVal = row2.querySelector('.stock-input').value.trim();
      var iVal = row2.querySelector('.incoming-input').value.trim();
      var stock = sVal === '' ? null : parseInt(sVal, 10);
      var incoming = iVal === '' ? null : parseInt(iVal, 10);
      var pInput = row2.querySelector('.price-input');
      var pVal = pInput ? pInput.value.trim() : '';
      // Empty price = untouched (prices data never loaded): only stock is saved.
      var price = pVal === '' ? null : parseInt(pVal, 10);
      var id = 'prod-' + slug;
      var cur = stockPrices[id];
      if ((stock !== null && (isNaN(stock) || stock < 0 || stock > 99999)) ||
          (incoming !== null && (isNaN(incoming) || incoming < 0 || incoming > 99999))) {
        if (errBox) { errBox.textContent = 'რაოდენობა უნდა იყოს მთელი რიცხვი 0–99999 ან ცარიელი.'; errBox.hidden = false; }
        return;
      }
      if (price !== null && (isNaN(price) || price < 0 || price > 99999)) {
        if (errBox) { errBox.textContent = 'ფასი უნდა იყოს მთელი რიცხვი 0–99999.'; errBox.hidden = false; }
        return;
      }
      if (price !== null && !cur) {
        // A price was typed but the current price/sale price is unknown:
        // sending it blind could wipe a discount. Reload the page instead.
        if (errBox) { errBox.textContent = 'ფასები ვერ ჩაიტვირთა. გვერდი განაახლეთ და სცადეთ თავიდან.'; errBox.hidden = false; }
        return;
      }
      saveBtn.disabled = true;
      fetch('/api/admin/stock', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ slug: slug, stock: stock, incoming: incoming })
      }).then(function (res) {
        if (!res.ok) throw new Error('save');
        if (price === null || (cur && price === cur.price)) return null;
        // Same endpoint the Prices tab uses; the current sale price is
        // sent back so saving a price never wipes a discount.
        return fetch('/api/admin/prices', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ id: id, price: price, sale_price: (cur.salePrice === undefined ? null : cur.salePrice) })
        }).then(function (res2) {
          if (!res2.ok) return res2.json().then(function (d) { throw new Error((d && d.error) || 'price'); });
          return res2.json();
        }).then(function (data) {
          stockPrices[id] = { price: price, salePrice: (data && data.salePrice !== undefined) ? data.salePrice : cur.salePrice };
          catalogLoaded = false;
          pricesLoaded = false;
        });
      }).then(function () {
        saveBtn.disabled = false;
        var saved = row2.querySelector('.saved');
        saved.hidden = false;
        setTimeout(function () { saved.hidden = true; }, 2000);
      }).catch(function (e) {
        saveBtn.disabled = false;
        if (errBox) {
          errBox.textContent = (e && e.message && e.message !== 'save' && e.message !== 'price')
            ? e.message
            : 'ვერ შეინახა. სცადეთ თავიდან.';
          errBox.hidden = false;
        }
      });
    }
    /* Admin-only note on a product card: saves to product_notes and
       never touches stock counts or prices. */
    var saveNoteBtn = e.target.closest ? e.target.closest('[data-save-product-note]') : null;
    if (saveNoteBtn) {
      var slugN = saveNoteBtn.getAttribute('data-save-product-note');
      var taP = document.querySelector('[data-note-for="' + slugN + '"]');
      var noteP = taP ? taP.value : '';
      saveNoteBtn.disabled = true;
      fetch('/api/admin/product-notes', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: 'prod-' + slugN, note: noteP })
      }).then(function (res) {
        saveNoteBtn.disabled = false;
        if (!res.ok) throw new Error('save');
        var savedP = document.querySelector('[data-note-saved="' + slugN + '"]');
        if (savedP) { savedP.hidden = false; setTimeout(function () { savedP.hidden = true; }, 2000); }
      }).catch(function () { saveNoteBtn.disabled = false; });
      return;
    }
  });

  /* Add a new product (+ button in the stock tab). */

  document.getElementById('np-add').addEventListener('click', function () {
    var errBox = document.getElementById('np-err');
    errBox.hidden = true;
    var name = document.getElementById('np-name').value.trim();
    var priceVal = document.getElementById('np-price').value.trim();
    var stockVal = document.getElementById('np-stock').value.trim();
    var incVal = document.getElementById('np-incoming').value.trim();
    var price = priceVal === '' ? NaN : parseInt(priceVal, 10);
    var stock = stockVal === '' ? null : parseInt(stockVal, 10);
    var incoming = incVal === '' ? null : parseInt(incVal, 10);
    if (!name) { errBox.textContent = 'პროდუქტის სახელი აუცილებელია.'; errBox.hidden = false; return; }
    if (isNaN(price) || price < 0 || price > 99999) { errBox.textContent = 'ფასი უნდა იყოს მთელი რიცხვი 0–99999.'; errBox.hidden = false; return; }
    if ((stock !== null && (isNaN(stock) || stock < 0 || stock > 99999)) ||
        (incoming !== null && (isNaN(incoming) || incoming < 0 || incoming > 99999))) {
      errBox.textContent = 'რაოდენობა უნდა იყოს მთელი რიცხვი 0–99999 ან ცარიელი.';
      errBox.hidden = false;
      return;
    }
    var btn = document.getElementById('np-add');
    btn.disabled = true;
    fetch('/api/admin/products', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: name, price: price, stock: stock, incoming: incoming })
    }).then(function (res) {
      if (!res.ok) return res.json().then(function (d) { throw new Error((d && d.error) || 'save'); });
      return res.json();
    }).then(function () {
      btn.disabled = false;
      document.getElementById('np-name').value = '';
      document.getElementById('np-price').value = '';
      document.getElementById('np-stock').value = '';
      document.getElementById('np-incoming').value = '';
      catalogLoaded = false;
      pricesLoaded = false;
      return loadStock();
    }).catch(function (e) {
      btn.disabled = false;
      errBox.textContent = (e && e.message && e.message !== 'save') ? e.message : 'ვერ დაემატა. სცადეთ თავიდან.';
      errBox.hidden = false;
    });
  });

  /* Calculator tabs, form and quote cards. */

  var catalog = null;
  var catalogLoaded = false;
  var quotesLoaded = false;
  var quotesById = {};
  /* Local Link contact phone, as printed on receipts — same number as the
     shop (PHONE_DISPLAY in locallink-shop/app.js). */
  var RECEIPT_PHONE = '597 777 619';
  /* Shop site, printed as the last line of every receipt — same URL as
     the shop (SITE_URL in locallink-shop/app.js). */
  var RECEIPT_SITE = 'https://locallink.store';

  function escHtml(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  function switchTab(which) {
    var btns = {
      stock: document.getElementById('tab-btn-stock'),
      calc: document.getElementById('tab-btn-calc'),
      prices: document.getElementById('tab-btn-prices'),
      visitors: document.getElementById('tab-btn-visitors')
    };
    var tabs = {
      stock: document.getElementById('tab-stock'),
      calc: document.getElementById('tab-calc'),
      prices: document.getElementById('tab-prices'),
      visitors: document.getElementById('tab-visitors')
    };
    var keys = ['stock', 'calc', 'prices', 'visitors'];
    for (var i = 0; i < keys.length; i++) {
      var on = keys[i] === which;
      if (on) btns[keys[i]].classList.add('active'); else btns[keys[i]].classList.remove('active');
      tabs[keys[i]].hidden = !on;
    }
    if (which === 'stock') { loadStockPrices(); }
    if (which === 'calc') { loadCatalog(); loadQuotes(); }
    if (which === 'prices') { loadPrices(); }
    if (which === 'visitors') { loadVisitors(); }
  }

  /* Visitor statistics: totals + one card per visitor (newest first).
     v9: the raw IP + city are shown; old rows without a stored IP fall
     back to the 12-char hash prefix and '—' for the city. */
  function loadVisitors() {
    var box = document.getElementById('visitor-list');
    fetch('/api/admin/visitors').then(function (res) {
      if (!res.ok) throw new Error('visitors');
      return res.json();
    }).then(function (data) {
      var t = (data && data.totals) || {};
      document.getElementById('vis-today').textContent = String(t.today || 0);
      document.getElementById('vis-7d').textContent = String(t.last7 || 0);
      document.getElementById('vis-30d').textContent = String(t.last30 || 0);
      renderVisitors((data && data.visitors) || []);
    }).catch(function () {
      box.innerHTML = '<p class="sub">ვერ ჩაიტვირთა.</p>';
    });
  }

  function renderVisitors(list) {
    var box = document.getElementById('visitor-list');
    if (!list.length) { box.innerHTML = '<p class="sub">ვიზიტორები ჯერ არ არიან.</p>'; return; }
    var out = '';
    for (var i = 0; i < list.length; i++) {
      var v = list[i];
      var first = new Date(v.first_seen).toLocaleString('ka-GE');
      var last = new Date(v.last_seen).toLocaleString('ka-GE');
      var keys = Object.keys(v.pages || {});
      var parts = [];
      for (var k = 0; k < keys.length; k++) parts.push(escHtml(keys[k]) + ' ×' + v.pages[keys[k]]);
      var pages = parts.length ? parts.join(' · ') : '—';
      var ipLabel = v.ip ? escHtml(v.ip) : escHtml(v.ip_hash || '');
      var place = v.city ? escHtml(v.city) + (v.country ? ', ' + escHtml(v.country) : '') : '—';
      out += '<div class="card"><div class="quote-head"><h2><code>' + ipLabel + '</code></h2><span class="quote-date">' + last + '</span></div>' +
        '<p class="quote-meta">ვიზიტები: ' + v.visit_count + ' · პირველად: ' + first + ' · ქალაქი: ' + place + '</p>' +
        '<p class="vis-pages">ნანახი: ' + pages + '</p>' +
        '<div class="field"><label>ჩანიშვნა</label><textarea data-visitor-note="' + escHtml(v.id) + '" rows="2">' + escHtml(v.note || '') + '</textarea></div>' +
        '<button class="btn btn-outline btn-sm" type="button" data-visitor-note-save="' + escHtml(v.id) + '">ჩანიშვნის შენახვა</button> <span class="saved" data-visitor-note-saved="' + escHtml(v.id) + '" hidden>შენახულია ✓</span></div>';
    }
    box.innerHTML = out;
  }

  document.getElementById('visitor-list').addEventListener('click', function (e) {
    var btn = e.target.closest ? e.target.closest('[data-visitor-note-save]') : null;
    if (!btn) return;
    var id = btn.getAttribute('data-visitor-note-save');
    var ta = document.querySelector('[data-visitor-note="' + id + '"]');
    var note = ta ? ta.value : '';
    btn.disabled = true;
    fetch('/api/admin/visitors/' + encodeURIComponent(id) + '/note', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ note: note })
    }).then(function (res) {
      btn.disabled = false;
      if (!res.ok) throw new Error('save');
      var saved = document.querySelector('[data-visitor-note-saved="' + id + '"]');
      if (saved) { saved.hidden = false; setTimeout(function () { saved.hidden = true; }, 2000); }
    }).catch(function () { btn.disabled = false; });
  });

  function loadCatalog() {
    if (catalogLoaded) return;
    fetch('/api/admin/catalog').then(function (res) {
      if (!res.ok) throw new Error('catalog');
      return res.json();
    }).then(function (data) {
      catalog = data.items || [];
      catalogLoaded = true;
      renderCalcItems();
      refreshQuotePickers();
    }).catch(function () {
      document.getElementById('calc-items').innerHTML = '<p class="sub">ვერ ჩაიტვირთა.</p>';
    });
  }

  /* Price text for one catalog item, exactly as the calculator shows
     it: a discounted item shows the struck-through base price, the sale
     price, and the computed % badge. Shared by the calculator list and
     the quote-card add picker so the two look identical. Static price
     text only — price editing lives in the Prices tab and the stock tab. */
  function itemPriceHtml(item) {
    var suffix = item.monthly ? '/თვე' : (item.editable ? '-დან' : '');
    var hasDisc = item.salePrice !== null && item.salePrice !== undefined && item.price > 0 && item.salePrice < item.price;
    if (hasDisc) {
      var pct = item.discountPct;
      if (pct === null || pct === undefined) pct = Math.round((item.price - item.salePrice) / item.price * 100);
      return '<span class="pr"><s>' + item.price + '₾' + suffix + '</s> ' + item.salePrice + '₾' + suffix + ' <span class="disc ' + discClassFor(pct) + '">−' + pct + '%</span></span>';
    }
    return '<span class="pr">' + item.price + '₾' + suffix + '</span>';
  }

  function renderCalcItems() {
    var box = document.getElementById('calc-items');
    var groups = [];
    var byGroup = {};
    for (var i = 0; i < catalog.length; i++) {
      var it = catalog[i];
      if (!byGroup[it.group]) { byGroup[it.group] = []; groups.push(it.group); }
      byGroup[it.group].push(it);
    }
    var out = '';
    for (var gi = 0; gi < groups.length; gi++) {
      out += '<div class="calc-group"><h3>' + escHtml(groups[gi]) + '</h3>';
      var items = byGroup[groups[gi]];
      for (var ii = 0; ii < items.length; ii++) {
        var item = items[ii];
        var priceHtml = itemPriceHtml(item);
        out += '<div class="calc-item" data-item="' + item.id + '">' +
          '<input type="checkbox" data-check="' + item.id + '" aria-label="' + escHtml(item.name) + '">' +
          '<span class="nm">' + escHtml(item.name) + '</span>' +
          '<span class="calc-ctl"><input class="qty-input" type="number" inputmode="numeric" min="1" max="99" value="1" data-qty-for="' + item.id + '" aria-label="რაოდენობა">' + priceHtml + '</span>' +
        '</div>';
      }
      out += '</div>';
    }
    box.innerHTML = out;
    updateTotals();
  }

  function selectedItems() {
    var out = [];
    if (!catalog) return out;
    for (var i = 0; i < catalog.length; i++) {
      var item = catalog[i];
      var cb = document.querySelector('[data-check="' + item.id + '"]');
      if (!cb || !cb.checked) continue;
      var qtyEl = document.querySelector('[data-qty-for="' + item.id + '"]');
      var qty = parseInt(qtyEl ? qtyEl.value : '1', 10);
      if (isNaN(qty) || qty < 1) qty = 1;
      if (qty > 99) qty = 99;
      out.push({ id: item.id, qty: qty });
    }
    return out;
  }

  function updateTotals() {
    var sel = selectedItems();
    var once = 0, monthly = 0;
    var map = {};
    for (var i = 0; i < (catalog || []).length; i++) map[catalog[i].id] = catalog[i];
    for (var j = 0; j < sel.length; j++) {
      var entry = map[sel[j].id];
      if (!entry) continue;
      var charge = (entry.salePrice === null || entry.salePrice === undefined) ? entry.price : entry.salePrice;
      if (entry.monthly) monthly += charge * sel[j].qty;
      else once += charge * sel[j].qty;
    }
    var parts = [];
    if (once > 0) parts.push(once + '₾ ერთჯერადი');
    if (monthly > 0) parts.push(monthly + '₾/თვე');
    document.getElementById('total-combined').textContent = parts.length ? parts.join(' + ') : '0₾';
  }

  /* The "all three together" bundle and its three parts are mutually
     exclusive: checking one side unchecks the other, so the bundle is
     never counted together with a component. */
  var GBP_PARTS = ['gbp-create', 'gbp-fill', 'gbp-verify'];
  function enforceBundle(changedId) {
    var boxes = {};
    var all = document.querySelectorAll('[data-check]');
    for (var i = 0; i < all.length; i++) boxes[all[i].getAttribute('data-check')] = all[i];
    function uncheck(id) {
      var cb = boxes[id];
      if (cb && cb.checked) {
        cb.checked = false;
        var r = cb.closest('.calc-item');
        if (r) r.classList.remove('on');
      }
    }
    if (changedId === 'gbp-all') {
      if (boxes['gbp-all'] && boxes['gbp-all'].checked) {
        uncheck('gbp-create'); uncheck('gbp-fill'); uncheck('gbp-verify');
      }
    } else if (GBP_PARTS.indexOf(changedId) !== -1) {
      if (boxes[changedId] && boxes[changedId].checked) uncheck('gbp-all');
    }
  }

  function loadQuotes() {
    if (quotesLoaded) return;
    fetch('/api/admin/quotes').then(function (res) {
      if (!res.ok) throw new Error('quotes');
      return res.json();
    }).then(function (data) {
      quotesLoaded = true;
      renderQuotes((data && data.quotes) || []);
    }).catch(function () {
      document.getElementById('quote-list').innerHTML = '<p class="sub">ვერ ჩაიტვირთა.</p>';
    });
  }

  function renderQuotes(quotes) {
    var box = document.getElementById('quote-list');
    if (!quotes.length) { box.innerHTML = '<p class="sub">შენახული ბარათები არ არის.</p>'; return; }
    quotesById = {};
    var out = '';
    for (var i = 0; i < quotes.length; i++) {
      var q = quotes[i];
      quotesById[q.id] = q;
      var fullName = q.first_name + (q.last_name ? ' ' + q.last_name : '');
      var when = new Date(q.created_at).toLocaleString('ka-GE');
      out += '<div class="card" data-quote-id="' + q.id + '"><div class="quote-head"><h2>' + escHtml(fullName) + '</h2><span class="quote-date">' + when + '</span></div>';
      if (q.phone) out += '<p class="quote-meta"><a href="tel:' + escHtml(q.phone.replace(/[^+0-9]/g, '')) + '">' + escHtml(q.phone) + '</a></p>';
      if (q.note) out += '<p class="quote-note">' + escHtml(q.note) + '</p>';
      out += '<ul class="quote-items">';
      if (!q.items.length) {
        out += '<li class="quote-empty">პუნქტები არ არის</li>';
      }
      for (var j = 0; j < q.items.length; j++) {
        var it = q.items[j];
        out += '<li><span>' + escHtml(it.name) + ' × ' + it.qty + '</span><span class="it-right"><span>' + (it.price * it.qty) + '₾' + (it.monthly ? '/თვე' : '') + '</span><button class="it-del" type="button" data-del-item="' + it.id + '" aria-label="პუნქტის წაშლა">×</button></span></li>';
      }
      out += '</ul>';
      var totals = [];
      if (q.total_once > 0) totals.push('ერთჯერადი: ' + q.total_once + '₾');
      if (q.total_monthly > 0) totals.push('ყოველთვიური: ' + q.total_monthly + '₾/თვე');
      out += '<p class="quote-total">' + (totals.length ? totals.join(' · ') : 'ერთჯერადი: 0₾') + '</p>';
      /* Admin-only note on the card: never shown on the shop, in a
         receipt or in a customer message — only here, in the admin. */
      out += '<div class="field"><label>ადმინის ჩანიშვნა</label><textarea data-admin-note="' + q.id + '" rows="2">' + escHtml(q.admin_note || '') + '</textarea></div>' +
        '<button class="btn btn-outline btn-sm" type="button" data-save-admin-note="' + q.id + '">ჩანიშვნის შენახვა</button> <span class="saved" data-admin-note-saved="' + q.id + '" hidden>შენახულია ✓</span>';
      // Clear-all sits next to "+ დამატება" (the edit controls
      // together) and only exists while there is something to clear.
      // The receipt button likewise only exists while the card has
      // items; an empty card shows the picker but no receipt button.
      var clearBtn = q.items.length ? '<button class="btn btn-outline btn-sm" type="button" data-clear-quote="' + q.id + '">ყველას წაშლა</button>' : '';
      out += '<div class="quote-add"><button class="btn btn-outline btn-sm" type="button" data-toggle-picker="' + q.id + '">+ დამატება</button>' + clearBtn + '</div>' +
        '<div class="quote-picker" data-picker="' + q.id + '" hidden></div>' +
        '<p class="err" data-quote-err hidden></p>';
      var copyBtn = q.items.length ? '<button class="btn btn-outline" type="button" data-copy-receipt="' + q.id + '">ქვითრის კოპირება</button>' : '';
      out += '<div class="quote-actions">' + copyBtn + '<button class="btn btn-danger" type="button" data-del-quote="' + q.id + '">წაშლა</button></div></div>';
    }
    box.innerHTML = out;
  }

  /* {id: qty} map of the items already on a quote card. */
  function onCardMap(q) {
    var map = {};
    var items = (q && q.items) || [];
    for (var i = 0; i < items.length; i++) map[items[i].id] = items[i].qty || 1;
    return map;
  }

  /* A picker row is disabled from the start when the card already holds
     the other side of the bundle: a card with "სამივე ერთად" cannot
     gain a part, and a card with a part cannot gain the bundle. The
     server rejects bundle+parts too — this is the UI side of the rule. */
  function pickerCardDisabled(id, onCard) {
    if (id === 'gbp-all') {
      for (var i = 0; i < GBP_PARTS.length; i++) if (onCard[GBP_PARTS[i]]) return true;
      return false;
    }
    if (GBP_PARTS.indexOf(id) !== -1) return !!onCard['gbp-all'];
    return false;
  }

  /* The add picker for one quote card: the same grouped checkbox list
     as the calculator form (same groups, same row markup, same price
     text with strikethrough + discount badge), without qty inputs —
     every checked item adds qty 1. Items already on the card stay
     tickable and show "(ბარათზე ×N)": ticking one adds one more. The
     picker is rendered lazily when opened; before the catalog loads it
     shows a loading line and refreshQuotePickers fills it in. */
  function quotePickerHtml(q) {
    if (!catalog || !catalog.length) return '<p class="sub">იტვირთება…</p>';
    var onCard = onCardMap(q);
    var groups = [];
    var byGroup = {};
    for (var i = 0; i < catalog.length; i++) {
      var it = catalog[i];
      if (!byGroup[it.group]) { byGroup[it.group] = []; groups.push(it.group); }
      byGroup[it.group].push(it);
    }
    var out = '';
    for (var gi = 0; gi < groups.length; gi++) {
      out += '<div class="calc-group"><h3>' + escHtml(groups[gi]) + '</h3>';
      var items = byGroup[groups[gi]];
      for (var ii = 0; ii < items.length; ii++) {
        var item = items[ii];
        var mark = onCard[item.id] ? ' <small class="on-card">(ბარათზე ×' + onCard[item.id] + ')</small>' : '';
        var dis = pickerCardDisabled(item.id, onCard);
        out += '<div class="calc-item' + (dis ? ' dis' : '') + '" data-pick-item="' + item.id + '">' +
          '<input type="checkbox" data-pick="' + item.id + '"' + (dis ? ' disabled' : '') + ' aria-label="' + escHtml(item.name) + '">' +
          '<span class="nm">' + escHtml(item.name) + mark + '</span>' +
          '<span class="calc-ctl">' + itemPriceHtml(item) + '</span></div>';
      }
      out += '</div>';
    }
    out += '<div class="quote-picker-actions"><button class="btn btn-sm" type="button" data-picker-add="' + q.id + '">დამატება</button>' +
      '<button class="btn btn-outline btn-sm" type="button" data-picker-cancel="' + q.id + '">გაუქმება</button></div>';
    return out;
  }

  /* Bundle exclusivity inside one open picker: ticking the bundle
     disables (and unticks) its 3 parts, ticking a part disables the
     bundle — the same rule as the calculator, plus the card's own items
     (a disabled row is never re-enabled while the card holds the other
     side). Rows carry the .dis class so disabled ones look dimmed. */
  function enforcePickerBundle(picker, onCard) {
    var boxes = {};
    var all = picker.querySelectorAll('[data-pick]');
    for (var i = 0; i < all.length; i++) boxes[all[i].getAttribute('data-pick')] = all[i];
    var bundleBox = boxes['gbp-all'];
    var bundleChecked = bundleBox && bundleBox.checked;
    var partChecked = false;
    for (var j = 0; j < GBP_PARTS.length; j++) {
      var pb = boxes[GBP_PARTS[j]];
      if (pb && pb.checked) partChecked = true;
    }
    function setRow(id, disabled, uncheck) {
      var cb = boxes[id];
      if (!cb) return;
      if (uncheck && cb.checked) {
        cb.checked = false;
        var r = cb.closest('.calc-item');
        if (r) r.classList.remove('on');
      }
      cb.disabled = disabled;
      var row = cb.closest('.calc-item');
      if (row) { if (disabled) row.classList.add('dis'); else row.classList.remove('dis'); }
    }
    for (var k = 0; k < GBP_PARTS.length; k++) {
      setRow(GBP_PARTS[k], bundleChecked || pickerCardDisabled(GBP_PARTS[k], onCard), bundleChecked);
    }
    setRow('gbp-all', partChecked || pickerCardDisabled('gbp-all', onCard), partChecked);
  }

  /* Fill every open picker once the catalog has loaded (renderQuotes
     may run first — both loads start together when the calculator tab
     opens). Checked rows are kept when they still exist. */
  function refreshQuotePickers() {
    var pickers = document.querySelectorAll('[data-picker]');
    for (var i = 0; i < pickers.length; i++) {
      var pk = pickers[i];
      if (pk.hidden) continue;
      var q = quotesById[pk.getAttribute('data-picker')];
      if (!q) continue;
      var checked = [];
      var cbs = pk.querySelectorAll('[data-pick]');
      for (var j = 0; j < cbs.length; j++) if (cbs[j].checked) checked.push(cbs[j].getAttribute('data-pick'));
      pk.innerHTML = quotePickerHtml(q);
      var onCard = onCardMap(q);
      for (var k = 0; k < checked.length; k++) {
        var cb = pk.querySelector('[data-pick="' + checked[k] + '"]');
        if (cb && !cb.disabled) {
          cb.checked = true;
          var r = cb.closest('.calc-item');
          if (r) r.classList.add('on');
        }
      }
      enforcePickerBundle(pk, onCard);
    }
  }

  /* Receipt text for one saved quote card. Pure function of the quote
     plus the loaded effective catalog (loadCatalog, same data as the
     calculator) — when the catalog has not loaded, receipts fall back
     to the plain single-line format. The quotes table has no paid/status
     field, so every receipt says "გადასახდელია" (cash is taken on
     completion). Date is formatted manually (dd.mm.yyyy) so it is
     identical in every runtime. */
  function receiptDate(ts) {
    var d = new Date(ts);
    var dd = d.getDate();
    var mm = d.getMonth() + 1;
    var yy = d.getFullYear();
    return (dd < 10 ? '0' + dd : '' + dd) + '.' + (mm < 10 ? '0' + mm : '' + mm) + '.' + yy;
  }

  /* Effective catalog lookup for receipts. */
  function catalogEntry(id) {
    if (!catalog) return null;
    for (var i = 0; i < catalog.length; i++) if (catalog[i].id === id) return catalog[i];
    return null;
  }

  /* Whole-percent discount, same rounding as the server's discountPctFor. */
  function receiptPct(base, sale) {
    if (!base || base <= 0 || sale < 0 || sale >= base) return null;
    var pct = Math.round((base - sale) / base * 100);
    return pct < 1 ? null : pct;
  }

  /* One receipt line for an ordinary item. When the charged price is
     below the item's effective base price, the line shows base → sale
     and the discount (amount and %). Without a catalog entry or a
     discount, the plain single-price line, exactly as before. */
  function receiptItemLine(it) {
    var qty = it.qty || 1;
    var charged = it.price * qty;
    var suffix = it.monthly ? '/თვე' : '';
    var entry = catalogEntry(it.id);
    var pct = entry ? receiptPct(entry.price, it.price) : null;
    if (!entry || pct === null) {
      return it.name + ' × ' + qty + ' — ' + charged + '₾' + suffix;
    }
    var base = entry.price * qty;
    return it.name + ' × ' + qty + ' — ' + base + '₾ → ' + charged + '₾ (ფასდაკლება: −' + (base - charged) + '₾, −' + pct + '%)' + suffix;
  }

  /* The "სამივე ერთად" bundle on a receipt: first the three component
     services with their effective prices, then the bundle line itself
     with base (sum of the components) → charged price and the discount.
     Returns null when a component price is unknown — the caller then
     falls back to the plain single line. GBP_PARTS is the single source
     of truth for the bundle's composition (same list as the calculator's
     bundle-exclusivity rule). */
  function bundleLines(it) {
    var qty = it.qty || 1;
    var parts = [];
    var base = 0;
    for (var i = 0; i < GBP_PARTS.length; i++) {
      var entry = catalogEntry(GBP_PARTS[i]);
      if (!entry) return null;
      parts.push(entry);
      base += entry.price * qty;
    }
    var out = [];
    for (var j = 0; j < parts.length; j++) {
      var p = parts[j];
      out.push(p.name + (qty > 1 ? ' × ' + qty : '') + ' — ' + (p.price * qty) + '₾');
    }
    var charged = it.price * qty;
    var pct = receiptPct(base, charged);
    var suffix = it.monthly ? '/თვე' : '';
    if (pct === null) {
      out.push(it.name + ' × ' + qty + ' — ' + charged + '₾' + suffix);
    } else {
      out.push(it.name + ' × ' + qty + ' — ' + base + '₾ → ' + charged + '₾ (ფასდაკლება: −' + (base - charged) + '₾, −' + pct + '%)' + suffix);
    }
    return out;
  }

  function receiptText(q) {
    var name = q.first_name + (q.last_name ? ' ' + q.last_name : '');
    var lines = [];
    lines.push('Local Link — ქვითარი');
    lines.push('მომხმარებელი: ' + name);
    lines.push('თარიღი: ' + receiptDate(q.created_at));
    lines.push('------------------------------');
    for (var i = 0; i < q.items.length; i++) {
      var it = q.items[i];
      if (it.id === 'gbp-all') {
        var expanded = bundleLines(it);
        if (expanded) {
          for (var k = 0; k < expanded.length; k++) lines.push(expanded[k]);
          continue;
        }
      }
      lines.push(receiptItemLine(it));
    }
    lines.push('------------------------------');
    var once = q.total_once || 0;
    var monthly = q.total_monthly || 0;
    if (once > 0 && monthly > 0) {
      lines.push('ერთჯერადი: ' + once + '₾');
      lines.push('ყოველთვიური: ' + monthly + '₾/თვე');
      lines.push('ჯამი: ' + once + '₾ ერთჯერადი + ' + monthly + '₾/თვე');
      lines.push('გადასახდელია: ' + once + '₾ ერთჯერადი + ' + monthly + '₾/თვე');
    } else if (once > 0) {
      lines.push('ჯამი: ' + once + '₾');
      lines.push('გადასახდელია: ' + once + '₾');
    } else {
      lines.push('ჯამი: ' + monthly + '₾/თვე');
      lines.push('გადასახდელია: ' + monthly + '₾/თვე');
    }
    lines.push('მადლობა!');
    lines.push('Local Link · ტელ: ' + RECEIPT_PHONE);
    lines.push(RECEIPT_SITE);
    /* A backslash-n escape cannot be written here: this script lives inside
       a JS template literal, which would turn it into a real newline and
       break the served page. Newline is char code 10. */
    return lines.join(String.fromCharCode(10));
  }

  function copyTextFallback(text, done) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (err) { ok = false; }
    document.body.removeChild(ta);
    done(ok);
  }

  function copyReceipt(btn, q) {
    var text = receiptText(q);
    function done(ok) {
      if (ok) {
        var label = btn.textContent;
        btn.textContent = 'დაკოპირდა ✓';
        btn.disabled = true;
        setTimeout(function () { btn.textContent = label; btn.disabled = false; }, 2000);
      } else {
        var card = btn.closest ? btn.closest('.card') : null;
        if (!card) return;
        var err = document.createElement('p');
        err.className = 'err';
        err.textContent = 'ქვითარი ვერ დაკოპირდა. სცადეთ თავიდან.';
        card.appendChild(err);
        setTimeout(function () { if (err.parentNode) err.parentNode.removeChild(err); }, 3000);
      }
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { done(true); }, function () { copyTextFallback(text, done); });
    } else {
      copyTextFallback(text, done);
    }
  }

  document.getElementById('tab-btn-stock').addEventListener('click', function () { switchTab('stock'); });
  document.getElementById('tab-btn-calc').addEventListener('click', function () { switchTab('calc'); });

  document.getElementById('calc-items').addEventListener('click', function (e) {
    if (e.target.tagName === 'INPUT') return;
    var row = e.target.closest ? e.target.closest('.calc-item') : null;
    if (!row) return;
    var cb = row.querySelector('[data-check]');
    if (!cb) return;
    cb.checked = !cb.checked;
    if (cb.checked) row.classList.add('on'); else row.classList.remove('on');
    enforceBundle(cb.getAttribute('data-check'));
    updateTotals();
  });

  document.getElementById('calc-items').addEventListener('change', function (e) {
    var cb = e.target.closest ? e.target.closest('[data-check]') : null;
    if (cb) {
      var row = cb.closest('.calc-item');
      if (cb.checked) row.classList.add('on'); else row.classList.remove('on');
      enforceBundle(cb.getAttribute('data-check'));
    }
    updateTotals();
  });

  document.getElementById('calc-items').addEventListener('input', function () { updateTotals(); });

  document.getElementById('calc-save').addEventListener('click', function () {
    var errBox = document.getElementById('calc-err');
    errBox.hidden = true;
    var first = document.getElementById('q-first').value.trim();
    var items = selectedItems();
    if (!first) { errBox.textContent = 'სახელი აუცილებელია.'; errBox.hidden = false; return; }
    if (!items.length) { errBox.textContent = 'აირჩიეთ მინიმუმ ერთი პუნქტი.'; errBox.hidden = false; return; }
    var btn = document.getElementById('calc-save');
    btn.disabled = true;
    fetch('/api/admin/quotes', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        first_name: first,
        last_name: document.getElementById('q-last').value.trim(),
        phone: document.getElementById('q-phone').value.trim(),
        note: document.getElementById('q-note').value.trim(),
        items: items
      })
    }).then(function (res) {
      btn.disabled = false;
      if (!res.ok) throw new Error('save');
      document.getElementById('q-first').value = '';
      document.getElementById('q-last').value = '';
      document.getElementById('q-phone').value = '';
      document.getElementById('q-note').value = '';
      var cbs = document.querySelectorAll('[data-check]');
      for (var i = 0; i < cbs.length; i++) {
        cbs[i].checked = false;
        var r = cbs[i].closest('.calc-item');
        if (r) r.classList.remove('on');
      }
      updateTotals();
      quotesLoaded = false;
      loadQuotes();
    }).catch(function () {
      btn.disabled = false;
      errBox.textContent = 'ვერ შეინახა. სცადეთ თავიდან.';
      errBox.hidden = false;
    });
  });

  /* Add items to a saved quote card (one item or a picker batch),
     remove one item from it, or clear all of them. On success the list reloads from the
     server, so items, totals and the receipt all come from the updated
     card — the receipt builder reads quotesById, so it reflects the
     edit with no extra work. Item removal has no confirm dialog: it is
     reversible by re-adding the item. */
  function showQuoteErr(card, msg) {
    var errEl = card ? card.querySelector('[data-quote-err]') : null;
    if (errEl) { errEl.textContent = msg; errEl.hidden = false; }
  }

  function editQuoteItems(btn, card, qid, body) {
    var errEl = card ? card.querySelector('[data-quote-err]') : null;
    if (errEl) errEl.hidden = true;
    if (btn) btn.disabled = true;
    fetch('/api/admin/quotes/' + qid + '/items', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    }).then(function (res) {
      if (!res.ok) return res.json().then(function (d) { throw new Error((d && d.error) || 'edit'); });
      quotesLoaded = false;
      loadQuotes();
    }).catch(function (err) {
      if (btn) btn.disabled = false;
      if (errEl) { errEl.textContent = err && err.message && err.message !== 'edit' ? err.message : 'ვერ შეიცვალა. სცადეთ თავიდან.'; errEl.hidden = false; }
    });
  }

  document.getElementById('quote-list').addEventListener('click', function (e) {
    var copy = e.target.closest ? e.target.closest('[data-copy-receipt]') : null;
    if (copy) {
      var q = quotesById[copy.getAttribute('data-copy-receipt')];
      if (q) copyReceipt(copy, q);
      return;
    }
    /* Admin-only note on a quote card: saves to the quotes.admin_note
       column and stays in the admin — never in receipts or messages. */
    var saveNote = e.target.closest ? e.target.closest('[data-save-admin-note]') : null;
    if (saveNote) {
      var qidN = saveNote.getAttribute('data-save-admin-note');
      var taN = document.querySelector('[data-admin-note="' + qidN + '"]');
      var noteN = taN ? taN.value : '';
      saveNote.disabled = true;
      fetch('/api/admin/quotes/' + qidN + '/note', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ note: noteN })
      }).then(function (res) {
        saveNote.disabled = false;
        if (!res.ok) throw new Error('save');
        if (quotesById[qidN]) quotesById[qidN].admin_note = noteN;
        var savedN = document.querySelector('[data-admin-note-saved="' + qidN + '"]');
        if (savedN) { savedN.hidden = false; setTimeout(function () { savedN.hidden = true; }, 2000); }
      }).catch(function () { saveNote.disabled = false; });
      return;
    }
    var delItem = e.target.closest ? e.target.closest('[data-del-item]') : null;
    if (delItem) {
      var card = delItem.closest ? delItem.closest('.card') : null;
      var qid = card ? card.getAttribute('data-quote-id') : null;
      var itemId = delItem.getAttribute('data-del-item');
      if (qid && itemId) editQuoteItems(delItem, card, qid, { action: 'remove', id: itemId });
      return;
    }
    var toggle = e.target.closest ? e.target.closest('[data-toggle-picker]') : null;
    if (toggle) {
      var cardT = toggle.closest ? toggle.closest('.card') : null;
      var qidT = toggle.getAttribute('data-toggle-picker');
      var pkT = cardT ? cardT.querySelector('[data-picker]') : null;
      var qT = qidT ? quotesById[qidT] : null;
      if (pkT) {
        if (pkT.hidden) {
          if (qT) pkT.innerHTML = quotePickerHtml(qT);
          pkT.hidden = false;
          toggle.textContent = '− დამატება';
          if (qT) enforcePickerBundle(pkT, onCardMap(qT));
        } else {
          pkT.hidden = true;
          pkT.innerHTML = '';
          toggle.textContent = '+ დამატება';
        }
      }
      return;
    }
    var pickAdd = e.target.closest ? e.target.closest('[data-picker-add]') : null;
    if (pickAdd) {
      var cardP = pickAdd.closest ? pickAdd.closest('.card') : null;
      var qidP = pickAdd.getAttribute('data-picker-add');
      var pkP = cardP ? cardP.querySelector('[data-picker]') : null;
      var items = [];
      if (pkP) {
        var cbsP = pkP.querySelectorAll('[data-pick]');
        for (var i = 0; i < cbsP.length; i++) {
          if (cbsP[i].checked && !cbsP[i].disabled) items.push({ id: cbsP[i].getAttribute('data-pick'), qty: 1 });
        }
      }
      if (!items.length) { showQuoteErr(cardP, 'აირჩიეთ მინიმუმ ერთი პუნქტი.'); return; }
      if (cardP && qidP) editQuoteItems(pickAdd, cardP, qidP, { action: 'add', items: items });
      return;
    }
    var pickCancel = e.target.closest ? e.target.closest('[data-picker-cancel]') : null;
    if (pickCancel) {
      var cardC = pickCancel.closest ? pickCancel.closest('.card') : null;
      var pkC = cardC ? cardC.querySelector('[data-picker]') : null;
      var togC = cardC ? cardC.querySelector('[data-toggle-picker]') : null;
      if (pkC) { pkC.hidden = true; pkC.innerHTML = ''; }
      if (togC) togC.textContent = '+ დამატება';
      return;
    }
    if (e.target.tagName !== 'INPUT') {
      var pickRow = e.target.closest ? e.target.closest('[data-pick-item]') : null;
      if (pickRow) {
        var pcb = pickRow.querySelector('[data-pick]');
        if (pcb && !pcb.disabled) {
          pcb.checked = !pcb.checked;
          if (pcb.checked) pickRow.classList.add('on'); else pickRow.classList.remove('on');
          var pkR = pickRow.closest ? pickRow.closest('[data-picker]') : null;
          if (pkR) {
            var qR = quotesById[pkR.getAttribute('data-picker')];
            if (qR) enforcePickerBundle(pkR, onCardMap(qR));
          }
        }
        return;
      }
    }
    /* Clear all items on a card at once — confirm first, like deleting
       the whole card (unlike ×, this is not a one-tap undo). The empty
       card stays and can be refilled from the picker. */
    var clearAll = e.target.closest ? e.target.closest('[data-clear-quote]') : null;
    if (clearAll) {
      var cardCl = clearAll.closest ? clearAll.closest('.card') : null;
      var qidCl = clearAll.getAttribute('data-clear-quote');
      if (!window.confirm('ყველა პუნქტი წაიშალოს?')) return;
      if (cardCl && qidCl) editQuoteItems(clearAll, cardCl, qidCl, { action: 'clear' });
      return;
    }
    var del = e.target.closest ? e.target.closest('[data-del-quote]') : null;
    if (!del) return;
    if (!window.confirm('ბარათი წაიშალოს?')) return;
    var id = del.getAttribute('data-del-quote');
    fetch('/api/admin/quotes/' + id, { method: 'DELETE' }).then(function (res) {
      if (!res.ok) throw new Error('del');
      quotesLoaded = false;
      loadQuotes();
    }).catch(function () {});
  });

  /* Direct checkbox clicks in an open picker: highlight the row and
     enforce the bundle rule (row clicks go through the handler above). */
  document.getElementById('quote-list').addEventListener('change', function (e) {
    var cb = e.target.closest ? e.target.closest('[data-pick]') : null;
    if (!cb) return;
    var row = cb.closest('.calc-item');
    if (row) { if (cb.checked) row.classList.add('on'); else row.classList.remove('on'); }
    var pk = cb.closest ? cb.closest('[data-picker]') : null;
    if (pk) {
      var q = quotesById[pk.getAttribute('data-picker')];
      if (q) enforcePickerBundle(pk, onCardMap(q));
    }
  });

  /* Prices tab: edit service prices; the shop picks them up via /api/prices. */

  var pricesLoaded = false;

  function loadPrices() {
    if (pricesLoaded) return;
    fetch('/api/admin/prices').then(function (res) {
      if (!res.ok) throw new Error('prices');
      return res.json();
    }).then(function (data) {
      pricesLoaded = true;
      renderPrices((data && data.items) || []);
    }).catch(function () {
      document.getElementById('price-rows').innerHTML = '<p class="sub">ვერ ჩაიტვირთა.</p>';
    });
  }

  function priceRowHint(row) {
    if (row.getAttribute('data-monthly') === '1') return '₾/თვე';
    if (row.getAttribute('data-editable') === '1') return '₾-დან';
    return '₾';
  }

  function refreshPriceRow(row, overridden, hasDiscount) {
    var def = row.getAttribute('data-default');
    var small = row.querySelector('.nm small');
    small.innerHTML = priceRowHint(row) + (overridden ? ' · <span class="changed">შეცვლილი (ნაგულისხმევი: ' + def + '₾)</span>' : '');
    // The reset button clears BOTH the override and the discount, so it
    // shows whenever either one is set.
    row.querySelector('[data-price-reset]').hidden = !(overridden || hasDiscount);
  }

  // Discount % label color: red up to 20%, yellow 21–50%, green above
  // 50%. Same bands as the shop site; used by the calculator and the
  // Prices tab.
  function discClassFor(pct) {
    if (pct <= 20) return 'disc-red';
    if (pct <= 50) return 'disc-yellow';
    return 'disc-green';
  }

  // Live discount % from the row's current price and sale-price fields.
  // Hidden when the sale field is empty, invalid, or not below the price.
  function refreshSalePct(row) {
    var priceVal = row.querySelector('[data-price-input]').value.trim();
    var saleVal = row.querySelector('[data-sale-input]').value.trim();
    var pctEl = row.querySelector('[data-sale-pct]');
    var price = priceVal === '' ? NaN : parseInt(priceVal, 10);
    var sale = saleVal === '' ? NaN : parseInt(saleVal, 10);
    if (isNaN(price) || isNaN(sale) || price <= 0 || sale < 0 || sale >= price) {
      pctEl.hidden = true;
      pctEl.textContent = '';
      pctEl.className = 'sale-pct';
      return;
    }
    var pct = Math.round((price - sale) / price * 100);
    pctEl.textContent = '−' + pct + '%';
    pctEl.className = 'sale-pct ' + discClassFor(pct);
    pctEl.hidden = false;
  }

  function renderPrices(items) {
    var box = document.getElementById('price-rows');
    var groups = [];
    var byGroup = {};
    for (var i = 0; i < items.length; i++) {
      var it = items[i];
      if (!byGroup[it.group]) { byGroup[it.group] = []; groups.push(it.group); }
      byGroup[it.group].push(it);
    }
    var out = '';
    for (var gi = 0; gi < groups.length; gi++) {
      out += '<div class="price-group"><h3>' + escHtml(groups[gi]) + '</h3>';
      var rows = byGroup[groups[gi]];
      for (var ri = 0; ri < rows.length; ri++) {
        var item = rows[ri];
        var hint = item.monthly ? '₾/თვე' : (item.editable ? '₾-დან' : '₾');
        var hasDisc = item.salePrice !== null && item.salePrice !== undefined;
        var pctHtml = (hasDisc && item.discountPct !== null && item.discountPct !== undefined)
          ? '−' + item.discountPct + '%'
          : '';
        var pctCls = (hasDisc && item.discountPct !== null && item.discountPct !== undefined)
          ? ' ' + discClassFor(item.discountPct)
          : '';
        out += '<div class="price-row" data-price-row="' + item.id + '" data-default="' + item.defaultPrice + '" data-monthly="' + (item.monthly ? '1' : '0') + '" data-editable="' + (item.editable ? '1' : '0') + '">' +
          '<span class="nm">' + escHtml(item.name) +
            '<small>' + hint + (item.overridden ? ' · <span class="changed">შეცვლილი (ნაგულისხმევი: ' + item.defaultPrice + '₾)</span>' : '') + '</small></span>' +
          '<span class="price-ctl">' +
            '<span class="price-ctl-row">' +
              '<input type="number" inputmode="numeric" min="0" max="99999" value="' + item.price + '" data-price-input aria-label="ფასი">' +
              '<button class="btn btn-sm" type="button" data-price-save>შენახვა</button>' +
              '<button class="btn btn-sm btn-reset" type="button" data-price-reset aria-label="ნაგულისხმევზე დაბრუნება"' + ((item.overridden || hasDisc) ? '' : ' hidden') + '>↺</button>' +
              '<span class="saved" hidden>შენახულია ✓</span>' +
            '</span>' +
            '<span class="price-ctl-row">' +
              '<span class="sale-label">ფასდაკლება ₾</span>' +
              '<input type="number" inputmode="numeric" min="0" max="99999" placeholder="—" value="' + (hasDisc ? item.salePrice : '') + '" data-sale-input aria-label="ფასდაკლების ფასი">' +
              '<span class="sale-pct' + pctCls + '" data-sale-pct' + (pctHtml ? '' : ' hidden') + '>' + pctHtml + '</span>' +
            '</span>' +
          '</span>' +
        '</div>';
      }
      out += '</div>';
    }
    box.innerHTML = out;
  }

  document.getElementById('tab-btn-prices').addEventListener('click', function () { switchTab('prices'); });
  document.getElementById('tab-btn-visitors').addEventListener('click', function () { switchTab('visitors'); });

  document.getElementById('price-rows').addEventListener('input', function (e) {
    var row = e.target.closest ? e.target.closest('[data-price-row]') : null;
    if (!row) return;
    if (e.target.hasAttribute('data-price-input') || e.target.hasAttribute('data-sale-input')) refreshSalePct(row);
  });

  document.getElementById('price-rows').addEventListener('click', function (e) {
    var saveBtn = e.target.closest ? e.target.closest('[data-price-save]') : null;
    var resetBtn = e.target.closest ? e.target.closest('[data-price-reset]') : null;
    if (!saveBtn && !resetBtn) return;
    var row = (saveBtn || resetBtn).closest('[data-price-row]');
    var id = row.getAttribute('data-price-row');
    var errBox = document.getElementById('prices-err');
    errBox.hidden = true;
    if (saveBtn) {
      var val = row.querySelector('[data-price-input]').value.trim();
      var price = val === '' ? NaN : parseInt(val, 10);
      if (isNaN(price) || price < 0 || price > 99999) {
        errBox.textContent = 'ფასი უნდა იყოს მთელი რიცხვი 0–99999.';
        errBox.hidden = false;
        return;
      }
      var saleVal = row.querySelector('[data-sale-input]').value.trim();
      var salePrice = null;
      if (saleVal !== '') {
        salePrice = parseInt(saleVal, 10);
        if (isNaN(salePrice) || salePrice < 0 || salePrice > 99999 || price <= 0 || salePrice >= price) {
          errBox.textContent = 'ფასდაკლების ფასი ფასზე ნაკლები მთელი რიცხვი უნდა იყოს.';
          errBox.hidden = false;
          return;
        }
      }
      saveBtn.disabled = true;
      fetch('/api/admin/prices', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: id, price: price, sale_price: salePrice })
      }).then(function (res) {
        saveBtn.disabled = false;
        if (!res.ok) throw new Error('save');
        return res.json();
      }).then(function (data) {
        refreshPriceRow(row, !!(data && data.overridden), !!(data && data.salePrice !== null && data.salePrice !== undefined));
        refreshSalePct(row);
        catalogLoaded = false;
        var saved = row.querySelector('.saved');
        saved.hidden = false;
        setTimeout(function () { saved.hidden = true; }, 2000);
      }).catch(function () {
        saveBtn.disabled = false;
        errBox.textContent = 'ვერ შეინახა. სცადეთ თავიდან.';
        errBox.hidden = false;
      });
    } else {
      resetBtn.disabled = true;
      fetch('/api/admin/prices/' + id, { method: 'DELETE' }).then(function (res) {
        resetBtn.disabled = false;
        if (!res.ok) throw new Error('reset');
        return res.json();
      }).then(function (data) {
        row.querySelector('[data-price-input]').value = String(data.price);
        row.querySelector('[data-sale-input]').value = '';
        refreshPriceRow(row, false, false);
        refreshSalePct(row);
        catalogLoaded = false;
      }).catch(function () {
        resetBtn.disabled = false;
        errBox.textContent = 'ვერ დაბრუნდა ნაგულისხმევზე. სცადეთ თავიდან.';
        errBox.hidden = false;
      });
    }
  });

  checkSession();
})();
</script>
</body>
</html>`;
  return new Response(html, {
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
      'Content-Security-Policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'self'",
      ...SECURITY_HEADERS,
    },
  });
}

/* ------------------------------------------------------------------ */
/* Router                                                              */
/* ------------------------------------------------------------------ */

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    // Force HTTPS in production; localhost is exempt so local dev and
    // the offline harness keep working over plain http.
    if (url.protocol === 'http:' && url.hostname !== 'localhost' && url.hostname !== '127.0.0.1' && url.hostname !== '[::1]') {
      return Response.redirect('https://' + url.host + url.pathname + url.search, 301);
    }

    try {
      await ensureSchema(env);
    } catch (e) {
      return error('მონაცემთა ბაზის შეცდომა.', 500);
    }

    if (path === '/' && request.method === 'GET') {
      return json({ ok: true, service: 'locallink-stock' });
    }

    if (path === '/admin' && request.method === 'GET') {
      return adminPage();
    }

    if (path === '/api/stock' && request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          ...corsHeaders(request),
          'Access-Control-Allow-Methods': 'GET, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type',
          'Access-Control-Max-Age': '86400',
          ...SECURITY_HEADERS,
        },
      });
    }
    if (path === '/api/stock' && request.method === 'GET') {
      return handlePublicStock(env, request);
    }

    if (path === '/api/prices' && request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          ...corsHeaders(request),
          'Access-Control-Allow-Methods': 'GET, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type',
          'Access-Control-Max-Age': '86400',
          ...SECURITY_HEADERS,
        },
      });
    }
    if (path === '/api/prices' && request.method === 'GET') {
      return handlePublicPrices(env, request);
    }

    if (path === '/api/visit' && request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          ...corsHeaders(request),
          'Access-Control-Allow-Methods': 'POST, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type',
          'Access-Control-Max-Age': '86400',
          ...SECURITY_HEADERS,
        },
      });
    }
    if (path === '/api/visit' && request.method === 'POST') {
      return handleVisit(env, request);
    }

    if (path === '/api/admin/login' && request.method === 'POST') {
      return handleLogin(env, request);
    }
    if (path === '/api/admin/logout' && request.method === 'POST') {
      return handleLogout(env, request);
    }
    if (path === '/api/admin/session' && request.method === 'GET') {
      return handleSession(env, request);
    }
    if (path === '/api/admin/stock' && request.method === 'GET') {
      return handleAdminStockGet(env, request);
    }
    if (path === '/api/admin/stock' && request.method === 'POST') {
      return handleAdminStockPost(env, request);
    }
    if (path === '/api/admin/products' && request.method === 'POST') {
      return handleAdminProductsPost(env, request);
    }
    if (path === '/api/admin/security-events' && request.method === 'GET') {
      return handleSecurityEvents(env, request);
    }
    if (path === '/api/admin/catalog' && request.method === 'GET') {
      return handleCatalog(env, request);
    }
    if (path === '/api/admin/quotes' && request.method === 'GET') {
      return handleQuotesGet(env, request);
    }
    if (path === '/api/admin/quotes' && request.method === 'POST') {
      return handleQuotesPost(env, request);
    }
    if (path.startsWith('/api/admin/quotes/') && request.method === 'DELETE') {
      const id = parseInt(path.slice('/api/admin/quotes/'.length), 10);
      if (!Number.isInteger(id) || id < 1 || String(id) !== path.slice('/api/admin/quotes/'.length)) {
        return error('არასწორი ბარათი.', 400);
      }
      return handleQuoteDelete(env, request, id);
    }
    if (path.startsWith('/api/admin/quotes/') && path.endsWith('/items') && request.method === 'POST') {
      const mid = path.slice('/api/admin/quotes/'.length, path.length - '/items'.length);
      const id = parseInt(mid, 10);
      if (!Number.isInteger(id) || id < 1 || String(id) !== mid) {
        return error('არასწორი ბარათი.', 400);
      }
      return handleQuoteItems(env, request, id);
    }
    if (path.startsWith('/api/admin/quotes/') && path.endsWith('/note') && request.method === 'POST') {
      const mid = path.slice('/api/admin/quotes/'.length, path.length - '/note'.length);
      const id = parseInt(mid, 10);
      if (!Number.isInteger(id) || id < 1 || String(id) !== mid) {
        return error('არასწორი ბარათი.', 400);
      }
      return handleQuoteNote(env, request, id);
    }
    if (path === '/api/admin/visitors' && request.method === 'GET') {
      return handleVisitorsGet(env, request);
    }
    if (path.startsWith('/api/admin/visitors/') && path.endsWith('/note') && request.method === 'POST') {
      const mid = path.slice('/api/admin/visitors/'.length, path.length - '/note'.length);
      if (!mid || mid.includes('/')) {
        return error('არასწორი ვიზიტორი.', 400);
      }
      return handleVisitorNote(env, request, mid);
    }
    if (path === '/api/admin/product-notes' && request.method === 'GET') {
      return handleProductNotesGet(env, request);
    }
    if (path === '/api/admin/product-notes' && request.method === 'POST') {
      return handleProductNotesPost(env, request);
    }
    if (path === '/api/admin/prices' && request.method === 'GET') {
      return handleAdminPricesGet(env, request);
    }
    if (path === '/api/admin/prices' && request.method === 'POST') {
      return handleAdminPricesPost(env, request);
    }
    if (path.startsWith('/api/admin/prices/') && request.method === 'DELETE') {
      const id = path.slice('/api/admin/prices/'.length);
      if (!(await isPriceableId(env, id))) {
        return error('არასწორი სერვისი ან პროდუქტი.', 400);
      }
      return handlePriceDelete(env, request, id);
    }

    return error('ვერ მოიძებნა.', 404);
  },
};
