/**
 * ARBITRAGE APP — Backend API
 * Deploy op Railway: railway up
 *
 * Routes:
 *   POST /auth/apple          → Apple Sign In
 *   GET  /watchlist           → Jouw watchlist items
 *   POST /watchlist           → Item toevoegen
 *   DELETE /watchlist/:id     → Item verwijderen
 *   GET  /deals               → Gevonden deals
 *   POST /deals/:id/status    → Status updaten
 *   POST /scan                → Handmatige scan triggeren
 *   GET  /stats               → Statistieken
 */

'use strict';

const express    = require('express');
const cors       = require('cors');
const { Pool }   = require('pg');
const { chromium } = require('playwright-chromium');
const fetch      = require('node-fetch');
const crypto     = require('crypto');
const jwt        = require('jsonwebtoken');

const app  = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());

// ─────────────────────────────────────────
// DATABASE (Railway PostgreSQL)
// ─────────────────────────────────────────
const db = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false,
});

async function initDB() {
  await db.query(`
    CREATE TABLE IF NOT EXISTS users (
      id          TEXT PRIMARY KEY,
      apple_id    TEXT UNIQUE,
      email       TEXT,
      name        TEXT,
      tier        TEXT DEFAULT 'free',
      push_token  TEXT,
      created_at  TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS watchlist (
      id          SERIAL PRIMARY KEY,
      user_id     TEXT REFERENCES users(id) ON DELETE CASCADE,
      name        TEXT NOT NULL,
      keyword     TEXT NOT NULL,
      category    TEXT DEFAULT '',
      max_buy     INTEGER DEFAULT 200,
      min_margin  INTEGER DEFAULT 30,
      active      BOOLEAN DEFAULT true,
      created_at  TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS deals (
      id           TEXT PRIMARY KEY,
      user_id      TEXT REFERENCES users(id) ON DELETE CASCADE,
      watch_id     INTEGER,
      watch_name   TEXT,
      title        TEXT,
      buy_price    NUMERIC,
      sell_price   NUMERIC,
      net_profit   NUMERIC,
      margin_pct   INTEGER,
      location     TEXT,
      link         TEXT,
      image_url    TEXT,
      status       TEXT DEFAULT 'new',
      found_at     TIMESTAMPTZ DEFAULT NOW(),
      updated_at   TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS deals_user_idx   ON deals(user_id);
    CREATE INDEX IF NOT EXISTS deals_status_idx ON deals(status);
    CREATE INDEX IF NOT EXISTS watch_user_idx   ON watchlist(user_id);
  `);
  console.log('✅ Database initialized');
}

// ─────────────────────────────────────────
// AUTH MIDDLEWARE
// ─────────────────────────────────────────
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');

function authMiddleware(req, res, next) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'No token' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid token' });
  }
}

// ─────────────────────────────────────────
// AUTH — Apple Sign In
// ─────────────────────────────────────────
app.post('/auth/apple', async (req, res) => {
  try {
    const { identityToken, user: appleUser, fullName, email } = req.body;

    // Decode Apple JWT (production: verify with Apple public keys)
    const decoded = jwt.decode(identityToken);
    if (!decoded?.sub) return res.status(400).json({ error: 'Invalid token' });

    const appleId = decoded.sub;
    const userId  = crypto.createHash('sha256').update(appleId).digest('hex').slice(0, 16);

    // Upsert user
    const name = fullName?.givenName
      ? `${fullName.givenName} ${fullName.familyName || ''}`.trim()
      : 'User';

    await db.query(`
      INSERT INTO users (id, apple_id, email, name)
      VALUES ($1, $2, $3, $4)
      ON CONFLICT (apple_id) DO UPDATE SET
        email = COALESCE($3, users.email),
        name  = CASE WHEN $4 != 'User' THEN $4 ELSE users.name END
    `, [userId, appleId, email || decoded.email || null, name]);

    const { rows } = await db.query('SELECT * FROM users WHERE id = $1', [userId]);
    const user = rows[0];

    const token = jwt.sign({ id: user.id, tier: user.tier }, JWT_SECRET, { expiresIn: '90d' });

    res.json({ token, user: { id: user.id, name: user.name, email: user.email, tier: user.tier } });
  } catch (e) {
    console.error('Auth error:', e.message);
    res.status(500).json({ error: 'Auth failed' });
  }
});

// ─────────────────────────────────────────
// PUSH TOKEN
// ─────────────────────────────────────────
app.post('/push-token', authMiddleware, async (req, res) => {
  const { token } = req.body;
  await db.query('UPDATE users SET push_token = $1 WHERE id = $2', [token, req.user.id]);
  res.json({ ok: true });
});

// ─────────────────────────────────────────
// WATCHLIST
// ─────────────────────────────────────────
app.get('/watchlist', authMiddleware, async (req, res) => {
  const { rows } = await db.query(
    'SELECT * FROM watchlist WHERE user_id = $1 ORDER BY created_at DESC',
    [req.user.id]
  );
  res.json(rows);
});

app.post('/watchlist', authMiddleware, async (req, res) => {
  const { name, keyword, category, maxBuy, minMargin } = req.body;

  // Free tier: max 3 items
  if (req.user.tier === 'free') {
    const { rows } = await db.query(
      'SELECT COUNT(*) FROM watchlist WHERE user_id = $1 AND active = true',
      [req.user.id]
    );
    if (parseInt(rows[0].count) >= 3) {
      return res.status(403).json({ error: 'free_limit', message: 'Upgrade to Pro for unlimited watchlist items' });
    }
  }

  const { rows } = await db.query(
    `INSERT INTO watchlist (user_id, name, keyword, category, max_buy, min_margin)
     VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
    [req.user.id, name, keyword, category || '', maxBuy || 200, minMargin || 30]
  );
  res.json(rows[0]);
});

app.patch('/watchlist/:id', authMiddleware, async (req, res) => {
  const { active, name, maxBuy, minMargin } = req.body;
  await db.query(
    `UPDATE watchlist SET
      active = COALESCE($1, active),
      name   = COALESCE($2, name),
      max_buy = COALESCE($3, max_buy),
      min_margin = COALESCE($4, min_margin)
     WHERE id = $5 AND user_id = $6`,
    [active, name, maxBuy, minMargin, req.params.id, req.user.id]
  );
  res.json({ ok: true });
});

app.delete('/watchlist/:id', authMiddleware, async (req, res) => {
  await db.query('DELETE FROM watchlist WHERE id = $1 AND user_id = $2', [req.params.id, req.user.id]);
  res.json({ ok: true });
});

// ─────────────────────────────────────────
// DEALS
// ─────────────────────────────────────────
app.get('/deals', authMiddleware, async (req, res) => {
  const { status, limit = 50 } = req.query;
  let query = 'SELECT * FROM deals WHERE user_id = $1';
  const params = [req.user.id];

  if (status) { query += ' AND status = $2'; params.push(status); }
  query += ' ORDER BY found_at DESC LIMIT $' + (params.length + 1);
  params.push(parseInt(limit));

  const { rows } = await db.query(query, params);
  res.json(rows);
});

app.get('/deals/stats', authMiddleware, async (req, res) => {
  const { rows } = await db.query(`
    SELECT
      COUNT(*)                                           AS total,
      COUNT(*) FILTER (WHERE status = 'new')             AS new_deals,
      COUNT(*) FILTER (WHERE status = 'bought')          AS bought,
      COUNT(*) FILTER (WHERE status = 'sold')            AS sold,
      COALESCE(SUM(net_profit) FILTER (WHERE status = 'sold'), 0) AS total_profit
    FROM deals WHERE user_id = $1
  `, [req.user.id]);
  res.json(rows[0]);
});

app.post('/deals/:id/status', authMiddleware, async (req, res) => {
  const { status } = req.body;
  const allowed = ['new', 'contacted', 'bought', 'sold', 'skipped'];
  if (!allowed.includes(status)) return res.status(400).json({ error: 'Invalid status' });

  await db.query(
    'UPDATE deals SET status = $1, updated_at = NOW() WHERE id = $2 AND user_id = $3',
    [status, req.params.id, req.user.id]
  );
  res.json({ ok: true });
});

// ─────────────────────────────────────────
// SCAN ENGINE
// ─────────────────────────────────────────
const seenLinks = new Map(); // userId → Set of links

async function scrapeMarktplaats(keyword, category, maxPrice) {
  let browser;
  try {
    browser = await chromium.launch({
      headless: true,
      args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'],
    });

    const ctx  = await browser.newContext({
      viewport:  { width: 1280, height: 900 },
      userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36',
    });
    const page = await ctx.newPage();
    await page.addInitScript(() => {
      Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
    });

    const url = `https://www.marktplaats.nl/l/${category ? category + '/' : ''}q/${encodeURIComponent(keyword)}/#Language:nl-NL|searchInTitleAndDescription:true|sortBy:SORT_INDEX|sortOrder:DECREASING${maxPrice ? `|priceTo:${maxPrice * 100}` : ''}`;

    await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 20_000 });
    await new Promise(r => setTimeout(r, 2000));

    const listings = await page.evaluate(() => {
      const items = [];
      document.querySelectorAll('[data-testid="listing-card"], article').forEach(card => {
        try {
          const title    = card.querySelector('h3, [data-testid="listing-title"]')?.innerText?.trim() || '';
          const priceRaw = card.querySelector('[data-testid="listing-price"], .hz-Listing-price')?.innerText?.trim() || '';
          const link     = card.querySelector('a[href*="/a/"]')?.href || '';
          const image    = card.querySelector('img')?.src || '';
          const location = card.querySelector('[data-testid="listing-location"]')?.innerText?.trim() || '';
          const price    = parseFloat(priceRaw.replace(/[^0-9,]/g, '').replace(',', '.')) || 0;
          if (title && link && price > 0) items.push({ title, price, link, image, location });
        } catch (_) {}
      });
      return items.slice(0, 20);
    });

    await browser.close();
    return listings;
  } catch (e) {
    if (browser) await browser.close().catch(() => {});
    console.log(`Scrape error: ${e.message?.slice(0, 60)}`);
    return [];
  }
}

async function getEbayMedianPrice(keyword) {
  let browser;
  try {
    browser = await chromium.launch({
      headless: true,
      args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'],
    });
    const ctx  = await browser.newContext({ viewport: { width: 1280, height: 900 }, userAgent: 'Mozilla/5.0' });
    const page = await ctx.newPage();
    await page.goto(`https://www.ebay.nl/sch/i.html?_nkw=${encodeURIComponent(keyword)}&LH_Sold=1&LH_Complete=1&_sop=12`, {
      waitUntil: 'domcontentloaded', timeout: 15_000,
    });
    await new Promise(r => setTimeout(r, 1500));

    const prices = await page.evaluate(() => {
      const ps = [];
      document.querySelectorAll('.s-item__price, .POSITIVE').forEach(el => {
        const n = parseFloat(el.innerText?.replace(/[^0-9,]/g, '').replace(',', '.'));
        if (n > 5 && n < 5000) ps.push(n);
      });
      return ps.slice(0, 10);
    });

    await browser.close();
    if (!prices.length) return null;
    const sorted = prices.sort((a, b) => a - b);
    return sorted[Math.floor(sorted.length / 2)];
  } catch (e) {
    if (browser) await browser.close().catch(() => {});
    return null;
  }
}

async function sendPushNotification(pushToken, title, body, data = {}) {
  if (!pushToken || !pushToken.startsWith('ExponentPushToken')) return;
  try {
    await fetch('https://exp.host/--/api/v2/push/send', {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({ to: pushToken, title, body, data, sound: 'default', badge: 1 }),
      timeout: 8000,
    });
  } catch (_) {}
}

async function runScanForUser(userId) {
  const { rows: watchItems } = await db.query(
    'SELECT * FROM watchlist WHERE user_id = $1 AND active = true',
    [userId]
  );
  if (!watchItems.length) return 0;

  const { rows: userRow } = await db.query('SELECT push_token, tier FROM users WHERE id = $1', [userId]);
  const user = userRow[0];

  if (!seenLinks.has(userId)) seenLinks.set(userId, new Set());
  const seen = seenLinks.get(userId);

  // Load existing links to avoid duplicates
  const { rows: existingDeals } = await db.query('SELECT link FROM deals WHERE user_id = $1', [userId]);
  existingDeals.forEach(d => seen.add(d.link));

  let newCount = 0;

  for (const item of watchItems) {
    const listings = await scrapeMarktplaats(item.keyword, item.category, item.max_buy);
    if (!listings.length) continue;

    const sellPrice = await getEbayMedianPrice(item.keyword);
    if (!sellPrice) continue;

    for (const listing of listings) {
      if (seen.has(listing.link)) continue;
      if (listing.price <= 0 || listing.price > item.max_buy) continue;

      const shipping    = 6;
      const fee         = sellPrice * 0.10;
      const netProfit   = sellPrice - listing.price - shipping - fee;
      const marginPct   = Math.round((netProfit / (listing.price + shipping)) * 100);

      if (marginPct < item.min_margin) continue;

      seen.add(listing.link);

      const dealId = crypto.randomBytes(8).toString('hex');
      await db.query(
        `INSERT INTO deals (id, user_id, watch_id, watch_name, title, buy_price, sell_price, net_profit, margin_pct, location, link, image_url)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
        [dealId, userId, item.id, item.name, listing.title, listing.price, sellPrice,
         Math.round(netProfit), marginPct, listing.location, listing.link, listing.image]
      );

      newCount++;

      // Push notification
      if (user?.push_token) {
        await sendPushNotification(
          user.push_token,
          `Deal gevonden: ${item.name}`,
          `${listing.title.slice(0, 50)} — kopen €${listing.price}, winst +€${Math.round(netProfit)} (+${marginPct}%)`,
          { dealId, screen: 'DealDetail' }
        );
      }
    }
  }

  return newCount;
}

// Manual scan endpoint
app.post('/scan', authMiddleware, async (req, res) => {
  res.json({ ok: true, message: 'Scan started' });
  try {
    const count = await runScanForUser(req.user.id);
    console.log(`Scan for ${req.user.id}: ${count} new deals`);
  } catch (e) {
    console.error('Scan error:', e.message);
  }
});

// ─────────────────────────────────────────
// SUBSCRIPTION (RevenueCat webhook)
// ─────────────────────────────────────────
app.post('/webhook/revenuecat', async (req, res) => {
  const { event } = req.body;
  if (!event) return res.json({ ok: true });

  const appUserId = event.app_user_id;
  const type      = event.type;

  try {
    if (['INITIAL_PURCHASE', 'RENEWAL', 'PRODUCT_CHANGE'].includes(type)) {
      await db.query("UPDATE users SET tier = 'pro' WHERE id = $1", [appUserId]);
    }
    if (['CANCELLATION', 'EXPIRATION', 'BILLING_ISSUE'].includes(type)) {
      await db.query("UPDATE users SET tier = 'free' WHERE id = $1", [appUserId]);
    }
    console.log(`RevenueCat: ${type} for ${appUserId}`);
  } catch (e) {
    console.error('Webhook error:', e.message);
  }

  res.json({ ok: true });
});

// ─────────────────────────────────────────
// BACKGROUND SCANNER (every 10 min)
// ─────────────────────────────────────────
async function runAllScans() {
  try {
    const { rows: users } = await db.query("SELECT id FROM users");
    for (const user of users) {
      await runScanForUser(user.id).catch(() => {});
      await new Promise(r => setTimeout(r, 5000));
    }
  } catch (e) {
    console.error('Background scan error:', e.message);
  }
}

// ─────────────────────────────────────────
// HEALTH + START
// ─────────────────────────────────────────
app.get('/health', (req, res) => res.json({ ok: true, time: new Date().toISOString() }));

async function start() {
  await initDB();
  app.listen(PORT, () => console.log(`API running on port ${PORT}`));

  // Background scans every 10 minutes
  setInterval(runAllScans, 10 * 60 * 1000);
  setTimeout(runAllScans, 30_000); // First scan after 30s
}

start().catch(e => { console.error(e); process.exit(1); });
