require('dotenv').config();
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const path = require('path');
const { createClient } = require('@libsql/client');

const app = express();
const PORT = process.env.SERVER_PORT || process.env.PORT || 3000;
const BASE_URL = process.env.BASE_URL || `http://localhost:${PORT}`;
const SESSION_SECRET = process.env.SESSION_SECRET || 'apexhost-super-secret-key';

const DISCORD_CLIENT_ID = process.env.DISCORD_CLIENT_ID || '';
const DISCORD_CLIENT_SECRET = process.env.DISCORD_CLIENT_SECRET || '';
const DISCORD_CALLBACK_URL = process.env.DISCORD_CALLBACK_URL || `${BASE_URL}/auth/discord/callback`;

const TURSO_DATABASE_URL = process.env.TURSO_DATABASE_URL || 'libsql://dbplayer-alzzhosting.aws-ap-southeast-1.turso.io';
const TURSO_AUTH_TOKEN = process.env.TURSO_AUTH_TOKEN || 'eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJhIjoicnciLCJpYXQiOjE3OTYyMTQ5MzgsImlkIjoiMDFhMjM2YzAtMTYwMS03NDg5LWIxNTgtNGQ5ODkxMzA3NWY2Iiwia2lkIjoiZkdZRVE1NVlZWUhYN25TUDVhZUdmMlVfN3ZVY2JiZFJaWVVxYU5rQXpDOCIsInJpZCI6ImZjMDljZTYwLTQ4ZWYtNDY1Ny1iZWY2LWYzNGEzZTU2Yzg4OSJ9.QffxrWoGi_o3R3q3qBKXRSP41uEbzNhZLGfPxSDGC6dfvq6p-tpeiDh1mRDnox71UJyhQsfKfyVfURVMWqA9AA';

// ─── Turso / LibSQL Client ──────────────────────────────────────────────────
const dbUrl = TURSO_DATABASE_URL
  ? TURSO_DATABASE_URL
  : process.env.VERCEL
    ? 'file:/tmp/apexhost.db'
    : `file:${path.join(__dirname, 'database.sqlite')}`;

const client = createClient({
  url: dbUrl,
  authToken: TURSO_AUTH_TOKEN || undefined
});

async function runAsync(sql, params = []) {
  const res = await client.execute({ sql, args: params });
  return {
    lastID: Number(res.lastInsertRowid ?? 0),
    changes: Number(res.rowsAffected ?? 0)
  };
}

async function getAsync(sql, params = []) {
  const res = await client.execute({ sql, args: params });
  if (!res.rows || res.rows.length === 0) return null;
  return { ...res.rows[0] };
}

async function allAsync(sql, params = []) {
  const res = await client.execute({ sql, args: params });
  return (res.rows || []).map((r) => ({ ...r }));
}

async function initDatabase() {
  await client.execute(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT,
      discord_id TEXT UNIQUE,
      discord_username TEXT,
      discord_avatar TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await client.execute(`
    CREATE TABLE IF NOT EXISTS api_keys (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      label TEXT NOT NULL,
      api_key TEXT UNIQUE NOT NULL,
      daily_limit INTEGER DEFAULT 500,
      used_today INTEGER DEFAULT 0,
      last_reset_date TEXT NOT NULL,
      is_active INTEGER DEFAULT 1,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await client.execute(`
    CREATE TABLE IF NOT EXISTS request_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      api_key TEXT NOT NULL,
      endpoint TEXT NOT NULL,
      target_url TEXT,
      status_code INTEGER NOT NULL,
      elapsed_sec REAL DEFAULT 0,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `);
}

// ─── SFL Bypass Engine (based on sfl.js by Zennq7) ───────────────────────────
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';
const FP_RAW = 'webgl:ANGLE (Intel, Intel(R) UHD Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)||audio:12.345678901234||canvas:abcdef123||fonts:20/25||system:8CPU,8GB,Win32,0,1,0||env:Asia/Jakarta,1920,1080,24,en-US||network:4g,10,50';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

class CookieJar {
  constructor() {
    this.jar = new Map();
  }
  ingest(headers) {
    const cookies = typeof headers.getSetCookie === 'function'
      ? headers.getSetCookie()
      : [headers.get('set-cookie')].filter(Boolean);
    for (const s of cookies) {
      const [pair] = s.split(';');
      const i = pair.indexOf('=');
      if (i > 0) this.jar.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim());
    }
  }
  header() {
    return [...this.jar.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
  }
  get(k) {
    return this.jar.get(k);
  }
}

async function go(url, opts = {}, jar) {
  let cur = url;
  let method = opts.method || 'GET';
  let body = opts.body;
  const headers = {
    'User-Agent': UA,
    'Accept': 'text/html,application/xhtml+xml,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.9',
    ...(opts.headers || {})
  };

  for (let i = 0; i < 10; i++) {
    if (jar) {
      const c = jar.header();
      if (c) headers['Cookie'] = c;
    }
    const res = await fetch(cur, {
      method,
      headers,
      body,
      redirect: 'manual',
      signal: AbortSignal.timeout(15000)
    });
    if (jar) jar.ingest(res.headers);

    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get('location');
      if (!loc) return res;
      cur = new URL(loc, cur).href;
      method = 'GET';
      body = undefined;
      delete headers['Content-Type'];
      delete headers['Content-Length'];
      headers['Referer'] = cur;
      continue;
    }

    Object.defineProperty(res, 'url', { value: cur });
    return res;
  }

  throw new Error('Too many redirects');
}

function makeToken(xsrf) {
  const fp = crypto.createHash('sha256').update(FP_RAW).digest('hex');
  const suffix = '#' + Buffer.from(fp).toString('base64');
  return decodeURIComponent(xsrf).slice(0, 128 - suffix.length) + suffix;
}

async function bypassSflStep(url, html, jar) {
  const form = html.match(/<form[^>]+action=["']([^"']+)["']/i)?.[1];
  const rayId = html.match(/name=["']ray_id["']\s+value=["']([^"']+)["']/i)?.[1];
  const alias = html.match(/name=["']alias["']\s+value=["']([^"']+)["']/i)?.[1];
  if (!form || !rayId || !alias) return null;

  const origin = new URL(form, url).origin;
  const redirectUrl = `${origin}/redirect.php?ray_id=${encodeURIComponent(rayId)}&alias=${encodeURIComponent(alias)}`;

  const r2 = await go(redirectUrl, { headers: { Referer: url } }, jar);
  const pageUrl = r2.url;

  const xsrf1 = jar.get('XSRF-TOKEN');
  if (!xsrf1) throw new Error('Missing XSRF-TOKEN');

  const apiHeaders = {
    'Origin': origin,
    'Referer': pageUrl,
    'Content-Type': 'application/json',
    'Accept': 'application/json, */*',
    'X-Requested-With': 'XMLHttpRequest'
  };

  const s1 = await (
    await go(`${origin}/api/session`, {
      method: 'POST',
      headers: apiHeaders,
      body: JSON.stringify({ _token: makeToken(xsrf1) })
    }, jar)
  ).json().catch(() => ({}));

  let ref = pageUrl;

  if ((s1.step || 1) === 1) {
    await sleep(300);
    const vd = await (
      await go(`${origin}/api/verify`, {
        method: 'POST',
        headers: apiHeaders,
        body: JSON.stringify({ _a: 0, captcha: null, passcode: null })
      }, jar)
    ).json().catch(() => ({}));

    let target = vd.target || '/redirect.php';
    if (target.startsWith('/')) target = origin + target;
    const r3 = await go(target, { headers: { Referer: pageUrl } }, jar);
    ref = r3.url;
    apiHeaders['Referer'] = ref;
    await go(`${origin}/api/session`, {
      method: 'POST',
      headers: apiHeaders,
      body: JSON.stringify({ _token: makeToken(jar.get('XSRF-TOKEN') || xsrf1) })
    }, jar);
  }

  await sleep(500);
  const key = 500;
  apiHeaders['Referer'] = ref;
  const gd = await (
    await go(`${origin}/api/go`, {
      method: 'POST',
      headers: apiHeaders,
      body: JSON.stringify({ key, size: `${(1920 + key) * 2}.${(1080 + key) * 2}` })
    }, jar)
  ).json();

  let readyUrl = gd.url;
  if (!readyUrl) throw new Error('No URL from /api/go');
  if (!/^https?:\/\//i.test(readyUrl)) readyUrl = new URL(readyUrl, origin).href;

  const rh = await (await go(readyUrl, { headers: { Referer: ref } }, jar)).text();
  const dest = rh.match(/window\.location\.href\s*=\s*["']([^"']+)["']/i)?.[1];
  return dest ? dest.replace(/\\\//g, '/').replace(/\\u0026/g, '&') : readyUrl;
}

async function resolveSflUrl(rawUrl) {
  const t0 = Date.now();
  let cur = /^https?:\/\//i.test(rawUrl) ? rawUrl : 'https://' + rawUrl;
  const visited = new Set();
  const hops = [];

  for (let i = 0; i < 15; i++) {
    if (visited.has(cur)) break;
    visited.add(cur);
    hops.push(cur);

    const jar = new CookieJar();
    let res;
    try {
      res = await go(cur, { redirect: 'manual' }, jar);
    } catch (e) {
      return {
        ok: false,
        error: e.message,
        hops,
        elapsed_sec: parseFloat(((Date.now() - t0) / 1000).toFixed(2))
      };
    }

    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get('location');
      if (loc) {
        cur = new URL(loc, cur).href;
        continue;
      }
    }

    const html = await res.text();

    if (html.includes('name="ray_id"') || html.includes("name='ray_id'") || html.includes('redirect.php')) {
      try {
        const dest = await bypassSflStep(cur, html, jar);
        if (dest && dest !== cur) {
          cur = dest;
          continue;
        }
      } catch {}
    }

    const meta = html.match(/<meta[^>]+http-equiv=["']refresh["'][^>]+content=["'][^"']*url=([^"']+)["']/i);
    if (meta) {
      cur = new URL(meta[1].trim(), cur).href;
      continue;
    }

    break;
  }

  const elapsed = ((Date.now() - t0) / 1000).toFixed(2);
  return {
    ok: true,
    destination: cur,
    hops,
    elapsed_sec: parseFloat(elapsed)
  };
}

// ─── Helpers ─────────────────────────────────────────────────────────────────
function getTodayWIB() {
  return new Date().toLocaleDateString('en-CA', { timeZone: 'Asia/Jakarta' });
}

function generateApexKey() {
  return 'APEX-' + crypto.randomBytes(8).toString('hex').toUpperCase();
}

async function ensureDefaultKeyForUser(userId, label = 'Default Bot Key') {
  const existing = await getAsync('SELECT id FROM api_keys WHERE user_id = ? LIMIT 1', [userId]);
  if (!existing) {
    await runAsync(
      'INSERT INTO api_keys (user_id, label, api_key, daily_limit, used_today, last_reset_date, is_active) VALUES (?, ?, ?, 500, 0, ?, 1)',
      [userId, label, generateApexKey(), getTodayWIB()]
    );
  }
}

// ─── Middleware ──────────────────────────────────────────────────────────────
app.set('trust proxy', 1);
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(
  session({
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: 'lax',
      secure: process.env.NODE_ENV === 'production' && BASE_URL.startsWith('https://'),
      maxAge: 7 * 24 * 60 * 60 * 1000
    }
  })
);

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

async function attachUser(req, res, next) {
  req.currentUser = null;
  if (req.session && req.session.userId) {
    const user = await getAsync(
      'SELECT id, username, discord_id, discord_username, discord_avatar, created_at FROM users WHERE id = ?',
      [req.session.userId]
    );
    req.currentUser = user || null;
  }
  next();
}

app.use(attachUser);

async function verifyApiKey(req, res, next) {
  const rawKey = (req.query.apikey || req.headers['x-api-key'] || req.body?.apikey || '').toString().trim();
  if (!rawKey) {
    return res.status(401).json({
      ok: false,
      error: 'API key wajib disertakan (query ?apikey=... atau header x-api-key)'
    });
  }

  const row = await getAsync('SELECT * FROM api_keys WHERE api_key = ?', [rawKey]);
  if (!row) {
    return res.status(403).json({ ok: false, error: 'API key tidak ditemukan / tidak valid' });
  }
  if (!row.is_active) {
    return res.status(403).json({ ok: false, error: 'API key sedang dinonaktifkan' });
  }

  const today = getTodayWIB();
  let usedToday = Number(row.used_today || 0);
  const dailyLimit = Number(row.daily_limit || 500);

  if (row.last_reset_date !== today) {
    usedToday = 0;
    await runAsync('UPDATE api_keys SET used_today = 0, last_reset_date = ? WHERE id = ?', [today, row.id]);
  }

  if (usedToday >= dailyLimit) {
    return res.status(429).json({
      ok: false,
      error: `Limit harian (${dailyLimit}/hari) sudah habis untuk key ini`
    });
  }

  await runAsync('UPDATE api_keys SET used_today = ? WHERE id = ?', [usedToday + 1, row.id]);
  req.apiKeyRecord = { ...row, used_today: usedToday + 1, daily_limit: dailyLimit };
  next();
}

// ─── Web Routes ──────────────────────────────────────────────────────────────
app.get('/', async (req, res) => {
  let keys = [];
  let recentLogs = [];

  if (req.currentUser) {
    keys = await allAsync(
      'SELECT id, label, api_key, daily_limit, used_today, last_reset_date, is_active, created_at FROM api_keys WHERE user_id = ? ORDER BY id DESC',
      [req.currentUser.id]
    );

    const today = getTodayWIB();
    for (const k of keys) {
      if (k.last_reset_date !== today) {
        k.used_today = 0;
        k.last_reset_date = today;
        await runAsync('UPDATE api_keys SET used_today = 0, last_reset_date = ? WHERE id = ?', [today, k.id]);
      }
    }

    if (keys.length > 0) {
      const keyList = keys.map((k) => k.api_key);
      const placeholders = keyList.map(() => '?').join(',');
      recentLogs = await allAsync(
        `SELECT id, api_key, endpoint, target_url, status_code, elapsed_sec, created_at FROM request_logs WHERE api_key IN (${placeholders}) ORDER BY id DESC LIMIT 20`,
        keyList
      );
    }
  }

  res.render('index', {
    user: req.currentUser,
    keys,
    recentLogs,
    baseUrl: BASE_URL,
    discordEnabled: Boolean(DISCORD_CLIENT_ID && DISCORD_CLIENT_SECRET),
    error: req.query.error || null,
    success: req.query.success || null
  });
});

// Register Username + Password
app.post('/auth/register', async (req, res) => {
  try {
    const username = (req.body.username || '').trim().toLowerCase();
    const password = req.body.password || '';

    if (!/^[a-z0-9_]{3,24}$/.test(username)) {
      return res.redirect('/?error=' + encodeURIComponent('Username 3-24 karakter (huruf kecil, angka, underscore)'));
    }
    if (password.length < 6) {
      return res.redirect('/?error=' + encodeURIComponent('Password minimal 6 karakter'));
    }

    const exists = await getAsync('SELECT id FROM users WHERE username = ?', [username]);
    if (exists) {
      return res.redirect('/?error=' + encodeURIComponent('Username sudah terdaftar'));
    }

    const hash = await bcrypt.hash(password, 10);
    const result = await runAsync(
      'INSERT INTO users (username, password_hash) VALUES (?, ?)',
      [username, hash]
    );

    await ensureDefaultKeyForUser(result.lastID);
    req.session.userId = result.lastID;
    return res.redirect('/?success=' + encodeURIComponent('Akun berhasil dibuat & API key awal sudah aktif'));
  } catch (err) {
    return res.redirect('/?error=' + encodeURIComponent('Gagal registrasi: ' + err.message));
  }
});

// Login Username + Password
app.post('/auth/login', async (req, res) => {
  try {
    const username = (req.body.username || '').trim().toLowerCase();
    const password = req.body.password || '';

    const user = await getAsync('SELECT * FROM users WHERE username = ?', [username]);
    if (!user || !user.password_hash) {
      return res.redirect('/?error=' + encodeURIComponent('Username atau password salah'));
    }

    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) {
      return res.redirect('/?error=' + encodeURIComponent('Username atau password salah'));
    }

    await ensureDefaultKeyForUser(user.id);
    req.session.userId = user.id;
    return res.redirect('/?success=' + encodeURIComponent(`Selamat datang kembali, ${user.username}`));
  } catch (err) {
    return res.redirect('/?error=' + encodeURIComponent('Gagal login: ' + err.message));
  }
});

// Discord OAuth2 Start
app.get('/auth/discord', (req, res) => {
  if (!DISCORD_CLIENT_ID || !DISCORD_CLIENT_SECRET) {
    return res.redirect('/?error=' + encodeURIComponent('Discord OAuth2 belum dikonfigurasi'));
  }
  const state = crypto.randomBytes(16).toString('hex');
  req.session.discordOAuthState = state;

  const params = new URLSearchParams({
    client_id: DISCORD_CLIENT_ID,
    redirect_uri: DISCORD_CALLBACK_URL,
    response_type: 'code',
    scope: 'identify',
    state
  });

  res.redirect(`https://discord.com/api/oauth2/authorize?${params.toString()}`);
});

// Discord OAuth2 Callback
app.get('/auth/discord/callback', async (req, res) => {
  try {
    const { code, state } = req.query;
    if (!code || !state || state !== req.session.discordOAuthState) {
      return res.redirect('/?error=' + encodeURIComponent('State Discord OAuth tidak valid'));
    }
    delete req.session.discordOAuthState;

    const tokenRes = await fetch('https://discord.com/api/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: DISCORD_CLIENT_ID,
        client_secret: DISCORD_CLIENT_SECRET,
        grant_type: 'authorization_code',
        code: code.toString(),
        redirect_uri: DISCORD_CALLBACK_URL
      })
    });

    const tokenData = await tokenRes.json();
    if (!tokenRes.ok || !tokenData.access_token) {
      return res.redirect('/?error=' + encodeURIComponent('Gagal mendapatkan token dari Discord'));
    }

    const meRes = await fetch('https://discord.com/api/users/@me', {
      headers: { Authorization: `Bearer ${tokenData.access_token}` }
    });
    const me = await meRes.json();
    if (!meRes.ok || !me.id) {
      return res.redirect('/?error=' + encodeURIComponent('Gagal mengambil profil Discord'));
    }

    const discordId = String(me.id);
    const discordUsername = me.global_name || me.username || `discord_${discordId}`;
    const avatarUrl = me.avatar
      ? `https://cdn.discordapp.com/avatars/${discordId}/${me.avatar}.png?size=128`
      : `https://cdn.discordapp.com/embed/avatars/0.png`;

    let user = await getAsync('SELECT * FROM users WHERE discord_id = ?', [discordId]);

    if (!user) {
      if (req.currentUser) {
        await runAsync(
          'UPDATE users SET discord_id = ?, discord_username = ?, discord_avatar = ? WHERE id = ?',
          [discordId, discordUsername, avatarUrl, req.currentUser.id]
        );
        user = await getAsync('SELECT * FROM users WHERE id = ?', [req.currentUser.id]);
      } else {
        let baseName = (me.username || `dc_${discordId}`).toLowerCase().replace(/[^a-z0-9_]/g, '').slice(0, 18) || `dc_${discordId.slice(-6)}`;
        const nameTaken = await getAsync('SELECT id FROM users WHERE username = ?', [baseName]);
        if (nameTaken) baseName = `${baseName}_${discordId.slice(-4)}`;

        const inserted = await runAsync(
          'INSERT INTO users (username, discord_id, discord_username, discord_avatar) VALUES (?, ?, ?, ?)',
          [baseName, discordId, discordUsername, avatarUrl]
        );
        user = await getAsync('SELECT * FROM users WHERE id = ?', [inserted.lastID]);
        await ensureDefaultKeyForUser(user.id, `Discord - ${discordUsername}`);
      }
    } else {
      await runAsync(
        'UPDATE users SET discord_username = ?, discord_avatar = ? WHERE id = ?',
        [discordUsername, avatarUrl, user.id]
      );
      await ensureDefaultKeyForUser(user.id);
    }

    req.session.userId = user.id;
    return res.redirect('/?success=' + encodeURIComponent(`Login Discord berhasil sebagai ${discordUsername}`));
  } catch (err) {
    return res.redirect('/?error=' + encodeURIComponent('Error Discord OAuth: ' + err.message));
  }
});

// Logout
app.post('/auth/logout', (req, res) => {
  req.session.destroy(() => {
    res.redirect('/');
  });
});

// ─── API Key Management Routes ───────────────────────────────────────────────
app.post('/api/keys/create', async (req, res) => {
  if (!req.currentUser) return res.status(401).json({ ok: false, error: 'Silakan login terlebih dahulu' });

  const label = (req.body.label || 'Bot Key').trim().slice(0, 40) || 'Bot Key';
  const requestedLimit = parseInt(req.body.daily_limit, 10);
  const dailyLimit = Number.isFinite(requestedLimit) && requestedLimit >= 10 && requestedLimit <= 5000 ? requestedLimit : 500;
  const newKey = generateApexKey();

  const inserted = await runAsync(
    'INSERT INTO api_keys (user_id, label, api_key, daily_limit, used_today, last_reset_date, is_active) VALUES (?, ?, ?, ?, 0, ?, 1)',
    [req.currentUser.id, label, newKey, dailyLimit, getTodayWIB()]
  );

  res.json({
    ok: true,
    key: {
      id: inserted.lastID,
      label,
      api_key: newKey,
      daily_limit: dailyLimit,
      used_today: 0,
      is_active: 1
    }
  });
});

app.post('/api/keys/toggle', async (req, res) => {
  if (!req.currentUser) return res.status(401).json({ ok: false, error: 'Silakan login terlebih dahulu' });

  const id = parseInt(req.body.id, 10);
  const keyRow = await getAsync('SELECT * FROM api_keys WHERE id = ? AND user_id = ?', [id, req.currentUser.id]);
  if (!keyRow) return res.status(404).json({ ok: false, error: 'Key tidak ditemukan' });

  const nextState = keyRow.is_active ? 0 : 1;
  await runAsync('UPDATE api_keys SET is_active = ? WHERE id = ?', [nextState, id]);
  res.json({ ok: true, id, is_active: nextState });
});

app.delete('/api/keys/:id', async (req, res) => {
  if (!req.currentUser) return res.status(401).json({ ok: false, error: 'Silakan login terlebih dahulu' });

  const id = parseInt(req.params.id, 10);
  const deleted = await runAsync('DELETE FROM api_keys WHERE id = ? AND user_id = ?', [id, req.currentUser.id]);
  if (deleted.changes === 0) return res.status(404).json({ ok: false, error: 'Key tidak ditemukan' });

  res.json({ ok: true, id });
});

// ─── Public API Endpoint: Bypass SFL ─────────────────────────────────────────
app.get('/api/bypass/sfl', verifyApiKey, async (req, res) => {
  const targetUrl = (req.query.url || '').toString().trim();
  if (!targetUrl) {
    return res.status(400).json({
      ok: false,
      error: 'Parameter ?url= wajib diisi. Contoh: /api/bypass/sfl?apikey=APEX-XXX&url=https://sfl.gl/...'
    });
  }

  const result = await resolveSflUrl(targetUrl);
  const statusCode = result.ok ? 200 : 502;

  await runAsync(
    'INSERT INTO request_logs (api_key, endpoint, target_url, status_code, elapsed_sec) VALUES (?, ?, ?, ?, ?)',
    [req.apiKeyRecord.api_key, '/api/bypass/sfl', targetUrl, statusCode, result.elapsed_sec || 0]
  );

  res.status(statusCode).json({
    ...result,
    provider: 'ApexHost API',
    usage: {
      label: req.apiKeyRecord.label,
      used_today: req.apiKeyRecord.used_today,
      daily_limit: req.apiKeyRecord.daily_limit,
      remaining_today: Math.max(0, req.apiKeyRecord.daily_limit - req.apiKeyRecord.used_today)
    }
  });
});

// Healthcheck
app.get('/health', (req, res) => {
  res.json({ ok: true, service: 'ApexHost API', domain: BASE_URL });
});

initDatabase()
  .then(() => {
    if (!process.env.VERCEL) {
      app.listen(PORT, () => {
        console.log(`ApexHost API running on port ${PORT} (${BASE_URL})`);
      });
    }
  })
  .catch((err) => {
    console.error('Failed to init database:', err);
  });

module.exports = app;
