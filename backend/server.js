const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');

// Safe optional load for firebase-admin so missing package NEVER crashes startup
let admin = null;
try {
  admin = require('firebase-admin');
} catch (e) {
  console.warn('firebase-admin not installed yet; running with PostgreSQL notifications only.');
}

const app = express();
app.use(cors());
app.use(express.json({ limit: '15mb' }));

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'liyu-gebeya-secret-key-2026';
const ADMIN_SECRET = process.env.ADMIN_SECRET || 'liyu-admin-secret-2026';

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && !process.env.DATABASE_URL.includes('localhost')
    ? { rejectUnauthorized: false }
    : false
});

let fcmEnabled = false;
if (admin && !admin.apps.length && process.env.FIREBASE_SERVICE_ACCOUNT) {
  try {
    admin.initializeApp({
      credential: admin.credential.cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT))
    });
    fcmEnabled = true;
    console.log('Firebase Admin FCM initialized.');
  } catch (err) {
    console.error('Firebase Admin init warning:', err.message);
  }
}

// Reusable SQL expression so seller_name and user_name are never blank
const SELLER_NAME_SQL = `
  COALESCE(
    NULLIF(TRIM(u.name), ''),
    NULLIF(SPLIT_PART(u.email, '@', 1), ''),
    CASE WHEN u.phone IS NOT NULL AND LENGTH(u.phone) >= 4 THEN 'User ' || RIGHT(u.phone, 4) ELSE 'Liyu Seller' END
  )
`;

// ==========================================
// DATABASE INITIALIZATION & ISOLATED MIGRATIONS
// ==========================================
async function initDb() {
  const statements = [
    // Users
    `CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT UNIQUE,
      phone TEXT UNIQUE,
      password_hash TEXT,
      google_uid TEXT UNIQUE,
      avatar_url TEXT,
      fcm_token TEXT,
      wallet_balance NUMERIC(12,2) DEFAULT 0,
      is_banned BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS email TEXT`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS phone TEXT`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS password_hash TEXT`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS google_uid TEXT`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_url TEXT`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS fcm_token TEXT`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS wallet_balance NUMERIC(12,2) DEFAULT 0`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS is_banned BOOLEAN DEFAULT FALSE`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW()`,
    `ALTER TABLE users ALTER COLUMN email DROP NOT NULL`,
    `ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL`,
    `UPDATE users
     SET name = COALESCE(
       NULLIF(SPLIT_PART(email, '@', 1), ''),
       CASE WHEN phone IS NOT NULL AND LENGTH(phone) >= 4 THEN 'User ' || RIGHT(phone, 4) ELSE 'Liyu Seller' END
     )
     WHERE name IS NULL OR TRIM(name) = ''`,

    // Ads
    `CREATE TABLE IF NOT EXISTS ads (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      description TEXT,
      price NUMERIC(12,2) NOT NULL DEFAULT 0,
      category TEXT DEFAULT '',
      location TEXT DEFAULT 'Addis Ababa',
      condition TEXT DEFAULT 'Used',
      images JSONB DEFAULT '[]'::jsonb,
      status TEXT DEFAULT 'active',
      is_sponsored BOOLEAN DEFAULT FALSE,
      sponsored_until TIMESTAMPTZ,
      views INTEGER DEFAULT 0,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    )`,
    `ALTER TABLE ads ADD COLUMN IF NOT EXISTS description TEXT`,
    `ALTER TABLE ads ADD COLUMN IF NOT EXISTS category TEXT DEFAULT ''`,
    `ALTER TABLE ads ADD COLUMN IF NOT EXISTS location TEXT DEFAULT 'Addis Ababa'`,
    `ALTER TABLE ads ADD COLUMN IF NOT EXISTS condition TEXT DEFAULT 'Used'`,
    `ALTER TABLE ads ADD COLUMN IF NOT EXISTS images JSONB DEFAULT '[]'::jsonb`,
    `ALTER TABLE ads ADD COLUMN IF NOT EXISTS status TEXT DEFAULT 'active'`,
    `ALTER TABLE ads ADD COLUMN IF NOT EXISTS is_sponsored BOOLEAN DEFAULT FALSE`,
    `ALTER TABLE ads ADD COLUMN IF NOT EXISTS sponsored_until TIMESTAMPTZ`,
    `ALTER TABLE ads ADD COLUMN IF NOT EXISTS views INTEGER DEFAULT 0`,
    `ALTER TABLE ads ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW()`,
    `ALTER TABLE ads ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT NOW()`,

    // Saved Ads
    `CREATE TABLE IF NOT EXISTS saved_ads (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      ad_id INTEGER REFERENCES ads(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE(user_id, ad_id)
    )`,

    // Conversations
    `CREATE TABLE IF NOT EXISTS conversations (
      id SERIAL PRIMARY KEY,
      ad_id INTEGER,
      buyer_id INTEGER,
      seller_id INTEGER,
      last_message TEXT,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    )`,
    `ALTER TABLE conversations ADD COLUMN IF NOT EXISTS ad_id INTEGER`,
    `ALTER TABLE conversations ADD COLUMN IF NOT EXISTS buyer_id INTEGER`,
    `ALTER TABLE conversations ADD COLUMN IF NOT EXISTS seller_id INTEGER`,
    `ALTER TABLE conversations ADD COLUMN IF NOT EXISTS last_message TEXT`,
    `ALTER TABLE conversations ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT NOW()`,
    `ALTER TABLE conversations ALTER COLUMN advertisement_id DROP NOT NULL`,
    `UPDATE conversations SET ad_id = advertisement_id WHERE ad_id IS NULL`,

    // Messages
    `CREATE TABLE IF NOT EXISTS messages (
      id SERIAL PRIMARY KEY,
      conversation_id INTEGER,
      sender_id INTEGER,
      content TEXT,
      body TEXT,
      is_read BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )`,
    `ALTER TABLE messages ADD COLUMN IF NOT EXISTS conversation_id INTEGER`,
    `ALTER TABLE messages ADD COLUMN IF NOT EXISTS sender_id INTEGER`,
    `ALTER TABLE messages ADD COLUMN IF NOT EXISTS content TEXT`,
    `ALTER TABLE messages ADD COLUMN IF NOT EXISTS body TEXT`,
    `ALTER TABLE messages ADD COLUMN IF NOT EXISTS is_read BOOLEAN DEFAULT FALSE`,
    `ALTER TABLE messages ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW()`,
    `ALTER TABLE messages ALTER COLUMN body DROP NOT NULL`,
    `ALTER TABLE messages ALTER COLUMN content DROP NOT NULL`,
    `UPDATE messages SET content = body WHERE content IS NULL AND body IS NOT NULL`,
    `UPDATE messages SET body = content WHERE body IS NULL AND content IS NOT NULL`,

    // Reports
    `CREATE TABLE IF NOT EXISTS reports (
      id SERIAL PRIMARY KEY,
      ad_id INTEGER,
      reporter_id INTEGER,
      reason TEXT NOT NULL,
      status TEXT DEFAULT 'pending',
      created_at TIMESTAMPTZ DEFAULT NOW()
    )`,
    `ALTER TABLE reports ADD COLUMN IF NOT EXISTS ad_id INTEGER`,
    `ALTER TABLE reports ADD COLUMN IF NOT EXISTS reporter_id INTEGER`,
    `ALTER TABLE reports ADD COLUMN IF NOT EXISTS reason TEXT`,
    `ALTER TABLE reports ADD COLUMN IF NOT EXISTS status TEXT DEFAULT 'pending'`,
    `ALTER TABLE reports ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW()`,
    `ALTER TABLE reports ALTER COLUMN advertisement_id DROP NOT NULL`,
    `ALTER TABLE reports ALTER COLUMN reported_by DROP NOT NULL`,
    `UPDATE reports SET ad_id = advertisement_id WHERE ad_id IS NULL`,

    // Notifications
    `CREATE TABLE IF NOT EXISTS notifications (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      message TEXT,
      body TEXT,
      type TEXT DEFAULT 'system',
      reference_id TEXT,
      is_read BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )`,
    `ALTER TABLE notifications ADD COLUMN IF NOT EXISTS message TEXT`,
    `ALTER TABLE notifications ADD COLUMN IF NOT EXISTS body TEXT`,
    `ALTER TABLE notifications ADD COLUMN IF NOT EXISTS type TEXT DEFAULT 'system'`,
    `ALTER TABLE notifications ADD COLUMN IF NOT EXISTS reference_id TEXT`,
    `ALTER TABLE notifications ADD COLUMN IF NOT EXISTS is_read BOOLEAN DEFAULT FALSE`,
    `ALTER TABLE notifications ALTER COLUMN body DROP NOT NULL`,
    `ALTER TABLE notifications ALTER COLUMN message DROP NOT NULL`,
    `UPDATE notifications SET message = body WHERE message IS NULL AND body IS NOT NULL`,
    `UPDATE notifications SET body = message WHERE body IS NULL AND message IS NOT NULL`,

    // Wallet Transactions
    `CREATE TABLE IF NOT EXISTS wallet_transactions (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      ad_id INTEGER REFERENCES ads(id) ON DELETE SET NULL,
      amount NUMERIC(12,2) NOT NULL,
      method TEXT DEFAULT 'telebirr',
      reference_code TEXT,
      status TEXT DEFAULT 'pending',
      created_at TIMESTAMPTZ DEFAULT NOW()
    )`
  ];

  for (const sql of statements) {
    try {
      await pool.query(sql);
    } catch (_) {
      // Skip legacy column operations that do not apply to this database
    }
  }
  console.log('PostgreSQL tables and columns verified individually.');
}

// ==========================================
// HELPERS: PHONE, IMAGES, NOTIFICATIONS, DELETE
// ==========================================
function normalizeEthPhone(raw) {
  if (!raw) return null;
  let p = String(raw).replace(/[\s\-()]/g, '');
  if (p.startsWith('+251')) p = '0' + p.slice(4);
  else if (p.startsWith('251') && p.length === 12) p = '0' + p.slice(3);
  else if (/^[97]\d{8}$/.test(p)) p = '0' + p;
  return p || null;
}

function normalizeImages(images, imageUrl, image) {
  if (Array.isArray(images)) return images.filter(Boolean);
  if (typeof images === 'string' && images.trim()) {
    try {
      const parsed = JSON.parse(images);
      if (Array.isArray(parsed)) return parsed.filter(Boolean);
    } catch (_) {
      return [images.trim()];
    }
  }
  const single = imageUrl || image;
  if (typeof single === 'string' && single.trim()) {
    return [single.trim()];
  }
  return [];
}

async function dispatchNotification({ userIds = null, title, message, type = 'system', referenceId = '' }) {
  let targetRows = [];
  if (Array.isArray(userIds) && userIds.length > 0) {
    const res = await pool.query(
      `INSERT INTO notifications (user_id, title, message, body, type, reference_id)
       SELECT u.id, $2, $3, $3, $4, $5 FROM users u WHERE u.id = ANY($1::int[])
       RETURNING user_id`,
      [userIds, title, message, type, String(referenceId)]
    );
    targetRows = res.rows;
  } else {
    const res = await pool.query(
      `INSERT INTO notifications (user_id, title, message, body, type, reference_id)
       SELECT id, $1, $2, $2, $3, $4 FROM users WHERE COALESCE(is_banned, FALSE) = FALSE
       RETURNING user_id`,
      [title, message, type, String(referenceId)]
    );
    targetRows = res.rows;
  }

  let pushedCount = 0;
  if (fcmEnabled && admin && targetRows.length > 0) {
    const ids = targetRows.map(r => r.user_id);
    const tokenRes = await pool.query(
      `SELECT DISTINCT fcm_token FROM users WHERE id = ANY($1::int[]) AND fcm_token IS NOT NULL AND fcm_token <> ''`,
      [ids]
    );
    const tokens = tokenRes.rows.map(r => r.fcm_token);
    for (let i = 0; i < tokens.length; i += 500) {
      const batch = tokens.slice(i, i + 500);
      const fcmRes = await admin.messaging().sendEachForMulticast({
        tokens: batch,
        notification: { title, body: message },
        data: { type: String(type), reference_id: String(referenceId) },
        android: {
          priority: 'high',
          notification: { channelId: 'liyu_gebeya_chat_popup', sound: 'default' }
        }
      });
      pushedCount += fcmRes.successCount;
    }
  }
  return { stored: targetRows.length, pushed: pushedCount };
}

async function deleteAdCascade(adId) {
  const numericId = Number(adId);
  const cleanupSteps = [
    { sql: `DELETE FROM messages WHERE conversation_id IN (SELECT id FROM conversations WHERE ad_id = $1)`, params: [numericId] },
    { sql: `DELETE FROM conversations WHERE ad_id = $1`, params: [numericId] },
    { sql: `DELETE FROM reports WHERE ad_id = $1`, params: [numericId] },
    { sql: `DELETE FROM saved_ads WHERE ad_id = $1`, params: [numericId] },
    { sql: `UPDATE wallet_transactions SET ad_id = NULL WHERE ad_id = $1`, params: [numericId] }
  ];

  for (const step of cleanupSteps) {
    try {
      await pool.query(step.sql, step.params);
    } catch (err) {
      console.warn(`Cascade cleanup note (${step.sql.split(' ')[2]}):`, err.message);
    }
  }

  const res = await pool.query(`DELETE FROM ads WHERE id = $1 RETURNING id, user_id, title`, [numericId]);
  return res.rows[0] || null;
}

// ==========================================
// MIDDLEWARES
// ==========================================
function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Access token required' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid or expired token' });
    req.user = user;
    next();
  });
}

function optionalAuth(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return next();
  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (!err) req.user = user;
    next();
  });
}

function requireAdmin(req, res, next) {
  const secret = req.headers['x-admin-secret'];
  if (!secret || secret !== ADMIN_SECRET) {
    return res.status(401).json({ error: 'Unauthorized admin request' });
  }
  next();
}

// ==========================================
// HEALTH CHECK
// ==========================================
app.get(['/', '/health', '/api/health'], (req, res) => {
  res.json({
    status: 'ok',
    service: 'liyu-gebeya-backend',
    version: 'v6.12-seller-name-fixed',
    fcm_enabled: fcmEnabled
  });
});

// ==========================================
// AUTHENTICATION (GOOGLE, EMAIL & PASSWORDLESS PHONE)
// ==========================================
app.post(['/auth/register', '/api/auth/register'], async (req, res) => {
  try {
    const { name, email, phone, password } = req.body;
    const normPhone = normalizeEthPhone(phone);
    if (!name || (!email && !normPhone)) {
      return res.status(400).json({ error: 'Name and email or phone are required' });
    }
    const hash = password ? await bcrypt.hash(password, 10) : null;
    const result = await pool.query(
      `INSERT INTO users (name, email, phone, password_hash)
       VALUES ($1, $2, $3, $4)
       RETURNING id, name, email, phone, avatar_url, wallet_balance`,
      [name.trim(), email ? email.trim().toLowerCase() : null, normPhone, hash]
    );
    const user = result.rows[0];
    const token = jwt.sign({ id: user.id, email: user.email, phone: user.phone }, JWT_SECRET, { expiresIn: '30d' });
    res.status(201).json({ token, user });
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ error: 'Account already exists' });
    res.status(500).json({ error: err.message });
  }
});

app.post(['/auth/phone', '/api/auth/phone', '/auth/phone-login', '/api/auth/phone-login'], async (req, res) => {
  try {
    const { phone, identifier, name } = req.body;
    const normPhone = normalizeEthPhone(phone || identifier);
    if (!normPhone) return res.status(400).json({ error: 'Valid phone number required' });

    let result = await pool.query(`SELECT * FROM users WHERE phone = $1 LIMIT 1`, [normPhone]);
    let user = result.rows[0];

    if (!user) {
      const displayName = (name && name.trim()) ? name.trim() : `User ${normPhone.slice(-4)}`;
      const insert = await pool.query(
        `INSERT INTO users (name, phone) VALUES ($1, $2) RETURNING *`,
        [displayName, normPhone]
      );
      user = insert.rows[0];
    } else if (user.is_banned) {
      return res.status(403).json({ error: 'Account suspended' });
    }

    const token = jwt.sign({ id: user.id, email: user.email, phone: user.phone }, JWT_SECRET, { expiresIn: '30d' });
    res.json({
      token,
      user: { id: user.id, name: user.name, email: user.email, phone: user.phone, avatar_url: user.avatar_url, wallet_balance: user.wallet_balance }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post(['/auth/login', '/api/auth/login'], async (req, res) => {
  try {
    const { identifier, email, phone, password, name } = req.body;
    const rawId = (identifier || email || phone || '').trim();
    if (!rawId) return res.status(400).json({ error: 'Email or phone required' });

    const isPhoneInput = !rawId.includes('@') && /^\+?\d{9,15}$/.test(rawId.replace(/[\s\-()]/g, ''));
    if (!password && isPhoneInput) {
      const normPhone = normalizeEthPhone(rawId);
      let result = await pool.query(`SELECT * FROM users WHERE phone = $1 LIMIT 1`, [normPhone]);
      let user = result.rows[0];
      if (!user) {
        const displayName = (name && name.trim()) ? name.trim() : `User ${normPhone.slice(-4)}`;
        const insert = await pool.query(
          `INSERT INTO users (name, phone) VALUES ($1, $2) RETURNING *`,
          [displayName, normPhone]
        );
        user = insert.rows[0];
      } else if (user.is_banned) {
        return res.status(403).json({ error: 'Account suspended' });
      }
      const token = jwt.sign({ id: user.id, email: user.email, phone: user.phone }, JWT_SECRET, { expiresIn: '30d' });
      return res.json({
        token,
        user: { id: user.id, name: user.name, email: user.email, phone: user.phone, avatar_url: user.avatar_url, wallet_balance: user.wallet_balance }
      });
    }

    if (!password) return res.status(400).json({ error: 'Email/phone and password required' });

    const normPhone = normalizeEthPhone(rawId);
    const result = await pool.query(
      `SELECT * FROM users WHERE LOWER(email) = LOWER($1) OR phone = $1 OR phone = $2 LIMIT 1`,
      [rawId, normPhone]
    );
    const user = result.rows[0];
    if (!user) return res.status(404).json({ error: 'Account not found' });
    if (user.is_banned) return res.status(403).json({ error: 'Account suspended' });
    if (!user.password_hash) return res.status(400).json({ error: 'Please sign in with Google or Phone' });

    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) return res.status(401).json({ error: 'Invalid credentials' });

    const token = jwt.sign({ id: user.id, email: user.email, phone: user.phone }, JWT_SECRET, { expiresIn: '30d' });
    res.json({
      token,
      user: { id: user.id, name: user.name, email: user.email, phone: user.phone, avatar_url: user.avatar_url, wallet_balance: user.wallet_balance }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post(['/auth/google', '/api/auth/google'], async (req, res) => {
  try {
    const { email, name, google_uid, avatar_url } = req.body;
    if (!email) return res.status(400).json({ error: 'Email required' });

    let result = await pool.query(`SELECT * FROM users WHERE LOWER(email) = LOWER($1) LIMIT 1`, [email.trim()]);
    let user = result.rows[0];
    if (!user) {
      const insert = await pool.query(
        `INSERT INTO users (name, email, google_uid, avatar_url) VALUES ($1, $2, $3, $4) RETURNING *`,
        [name || email.split('@')[0], email.trim().toLowerCase(), google_uid || null, avatar_url || null]
      );
      user = insert.rows[0];
    } else if (user.is_banned) {
      return res.status(403).json({ error: 'Account suspended' });
    }

    const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '30d' });
    res.json({
      token,
      user: { id: user.id, name: user.name, email: user.email, phone: user.phone, avatar_url: user.avatar_url, wallet_balance: user.wallet_balance }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// USERS, SAVED ADS & NOTIFICATIONS
// ==========================================
app.put(['/users/profile', '/users/me', '/api/users/profile', '/api/users/me'], authenticateToken, async (req, res) => {
  try {
    const { name, phone, avatar_url } = req.body;
    const normPhone = phone ? normalizeEthPhone(phone) : null;
    const result = await pool.query(
      `UPDATE users SET name = COALESCE($1, name), phone = COALESCE($2, phone), avatar_url = COALESCE($3, avatar_url)
       WHERE id = $4 RETURNING id, name, email, phone, avatar_url, wallet_balance`,
      [name || null, normPhone, avatar_url || null, req.user.id]
    );
    res.json({ user: result.rows[0] });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post(['/users/fcm-token', '/users/me/fcm-token', '/api/users/fcm-token', '/api/users/me/fcm-token'], authenticateToken, async (req, res) => {
  try {
    const { fcm_token } = req.body;
    if (!fcm_token) return res.status(400).json({ error: 'fcm_token required' });
    await pool.query(`UPDATE users SET fcm_token = $1 WHERE id = $2`, [fcm_token, req.user.id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get(['/users/:id/ads', '/api/users/:id/ads'], optionalAuth, async (req, res) => {
  try {
    if (req.params.id === 'me' && !req.user) {
      return res.status(401).json({ error: 'Authentication required' });
    }
    const userId = req.params.id === 'me' ? req.user.id : Number(req.params.id);
    if (!Number.isInteger(userId)) {
      return res.status(400).json({ error: 'Invalid user ID' });
    }

    const result = await pool.query(
      `SELECT a.*, COALESCE(a.images, '[]'::jsonb) AS images, a.images->>0 AS image_url,
              ${SELLER_NAME_SQL} AS seller_name,
              ${SELLER_NAME_SQL} AS user_name,
              u.phone AS seller_phone, u.avatar_url AS seller_avatar
       FROM ads a LEFT JOIN users u ON a.user_id = u.id
       WHERE a.user_id = $1 AND COALESCE(a.status, 'active') <> 'deleted'
       ORDER BY a.id DESC`,
      [userId]
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get(['/users/me/notifications', '/notifications', '/api/notifications', '/api/users/me/notifications'], authenticateToken, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT *,
              COALESCE(message, body, '') AS message,
              COALESCE(body, message, '') AS body
       FROM notifications
       WHERE user_id = $1
       ORDER BY id DESC LIMIT 50`,
      [req.user.id]
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch(['/users/me/notifications/:id/read', '/notifications/:id/read', '/api/notifications/:id/read'], authenticateToken, async (req, res) => {
  try {
    await pool.query(`UPDATE notifications SET is_read = TRUE WHERE id = $1 AND user_id = $2`, [req.params.id, req.user.id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post(['/users/me/notifications/read-all', '/notifications/read-all', '/api/notifications/read-all'], authenticateToken, async (req, res) => {
  try {
    await pool.query(`UPDATE notifications SET is_read = TRUE WHERE user_id = $1`, [req.user.id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// ADVERTISEMENTS CRUD, STATUS (SOLD), REPOST & SAVED ADS
// ==========================================
app.get(['/ads', '/api/ads'], optionalAuth, async (req, res) => {
  try {
    const { category, search, user_id } = req.query;
    const conditions = [`COALESCE(a.status, 'active') = 'active'`];
    const params = [];

    if (user_id) {
      conditions.length = 0;
      params.push(user_id);
      conditions.push(`a.user_id = $${params.length}`);
    }
    if (category) {
      params.push(category);
      conditions.push(`LOWER(a.category) = LOWER($${params.length})`);
    }
    if (search) {
      params.push(`%${search}%`);
      conditions.push(`(a.title ILIKE $${params.length} OR a.description ILIKE $${params.length})`);
    }

    const whereClause = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';
    const result = await pool.query(
      `SELECT a.*, COALESCE(a.images, '[]'::jsonb) AS images, a.images->>0 AS image_url,
              ${SELLER_NAME_SQL} AS seller_name,
              ${SELLER_NAME_SQL} AS user_name,
              u.phone AS seller_phone, u.avatar_url AS seller_avatar
       FROM ads a LEFT JOIN users u ON a.user_id = u.id
       ${whereClause}
       ORDER BY COALESCE(a.is_sponsored, FALSE) DESC, a.id DESC
       LIMIT 100`,
      params
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get(['/ads/saved', '/users/me/saved-ads', '/api/ads/saved', '/api/users/me/saved-ads'], authenticateToken, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT a.*, COALESCE(a.images, '[]'::jsonb) AS images, a.images->>0 AS image_url,
              ${SELLER_NAME_SQL} AS seller_name,
              ${SELLER_NAME_SQL} AS user_name,
              u.phone AS seller_phone
       FROM saved_ads s
       JOIN ads a ON s.ad_id = a.id
       LEFT JOIN users u ON a.user_id = u.id
       WHERE s.user_id = $1
       ORDER BY s.id DESC`,
      [req.user.id]
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get(['/ads/:id', '/api/ads/:id'], optionalAuth, async (req, res) => {
  try {
    const adId = Number(req.params.id);
    if (!Number.isInteger(adId)) return res.status(400).json({ error: 'Invalid ad ID' });

    const result = await pool.query(
      `SELECT a.*, COALESCE(a.images, '[]'::jsonb) AS images, a.images->>0 AS image_url,
              ${SELLER_NAME_SQL} AS seller_name,
              ${SELLER_NAME_SQL} AS user_name,
              u.phone AS seller_phone, u.avatar_url AS seller_avatar
       FROM ads a LEFT JOIN users u ON a.user_id = u.id
       WHERE a.id = $1`,
      [adId]
    );
    if (!result.rows.length) return res.status(404).json({ error: 'Ad not found' });
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post(['/ads/:id/save', '/api/ads/:id/save'], authenticateToken, async (req, res) => {
  try {
    const existing = await pool.query(
      `SELECT id FROM saved_ads WHERE user_id = $1 AND ad_id = $2`,
      [req.user.id, req.params.id]
    );
    if (existing.rows.length) {
      await pool.query(`DELETE FROM saved_ads WHERE user_id = $1 AND ad_id = $2`, [req.user.id, req.params.id]);
      return res.json({ saved: false, ad_id: Number(req.params.id) });
    } else {
      await pool.query(`INSERT INTO saved_ads (user_id, ad_id) VALUES ($1, $2)`, [req.user.id, req.params.id]);
      return res.json({ saved: true, ad_id: Number(req.params.id) });
    }
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post(['/ads', '/api/ads'], authenticateToken, async (req, res) => {
  try {
    const { title, description, price, category, location, condition, images, image_url, image } = req.body;
    if (!title) return res.status(400).json({ error: 'Title is required' });
    const imgArray = normalizeImages(images, image_url, image);

    const result = await pool.query(
      `INSERT INTO ads (user_id, title, description, price, category, location, condition, images)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb) RETURNING *`,
      [req.user.id, title.trim(), description || '', Number(price) || 0, category || '', location || 'Addis Ababa', condition || 'Used', JSON.stringify(imgArray)]
    );
    const created = result.rows[0];
    created.image_url = imgArray[0] || null;
    res.status(201).json(created);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

const updateUserAdStatus = async (req, res) => {
  try {
    const adId = Number(req.params.id);
    if (!Number.isInteger(adId)) return res.status(400).json({ error: 'Invalid ad ID' });

    const requestedStatus = (req.body && req.body.status) ? String(req.body.status).trim().toLowerCase() : 'sold';
    const result = await pool.query(
      `UPDATE ads
       SET status = $1,
           created_at = CASE WHEN $1 = 'active' THEN NOW() ELSE created_at END,
           updated_at = NOW()
       WHERE id = $2 AND user_id = $3
       RETURNING *`,
      [requestedStatus, adId, req.user.id]
    );
    if (!result.rows.length) return res.status(404).json({ error: 'Ad not found or unauthorized' });
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
};

app.patch(['/ads/:id/status', '/api/ads/:id/status', '/ads/:id/sold', '/api/ads/:id/sold'], authenticateToken, updateUserAdStatus);
app.put(['/ads/:id/status', '/api/ads/:id/status', '/ads/:id/sold', '/api/ads/:id/sold'], authenticateToken, updateUserAdStatus);
app.post(['/ads/:id/status', '/api/ads/:id/status', '/ads/:id/sold', '/api/ads/:id/sold'], authenticateToken, updateUserAdStatus);

app.post(['/ads/:id/repost', '/api/ads/:id/repost'], authenticateToken, async (req, res) => {
  try {
    const result = await pool.query(
      `UPDATE ads SET status = 'active', created_at = NOW(), updated_at = NOW()
       WHERE id = $1 AND user_id = $2 RETURNING *`,
      [req.params.id, req.user.id]
    );
    if (!result.rows.length) return res.status(404).json({ error: 'Ad not found' });
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

const editAdHandler = async (req, res) => {
  try {
    const { title, description, price, category, location, condition, status, images, image_url, image } = req.body;
    const hasImages = images !== undefined || image_url !== undefined || image !== undefined;
    const imgArray = hasImages ? normalizeImages(images, image_url, image) : null;

    const result = await pool.query(
      `UPDATE ads SET
         title = COALESCE($1, title),
         description = COALESCE($2, description),
         price = COALESCE($3, price),
         category = COALESCE($4, category),
         location = COALESCE($5, location),
         condition = COALESCE($6, condition),
         status = COALESCE($7, status),
         images = COALESCE($8::jsonb, images),
         created_at = CASE WHEN $7 = 'active' THEN NOW() ELSE created_at END,
         updated_at = NOW()
       WHERE id = $9 AND user_id = $10 RETURNING *`,
      [
        title || null,
        description !== undefined ? description : null,
        price !== undefined ? Number(price) : null,
        category !== undefined ? category : null,
        location || null,
        condition || null,
        status || null,
        imgArray ? JSON.stringify(imgArray) : null,
        req.params.id,
        req.user.id
      ]
    );
    if (!result.rows.length) return res.status(404).json({ error: 'Ad not found' });
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
};

app.patch(['/ads/:id', '/api/ads/:id'], authenticateToken, editAdHandler);
app.put(['/ads/:id', '/api/ads/:id'], authenticateToken, editAdHandler);

app.delete(['/ads/:id', '/api/ads/:id'], authenticateToken, async (req, res) => {
  try {
    const check = await pool.query(`SELECT id FROM ads WHERE id = $1 AND user_id = $2`, [req.params.id, req.user.id]);
    if (!check.rows.length) return res.status(404).json({ error: 'Ad not found' });
    await deleteAdCascade(req.params.id);
    res.json({ success: true, id: Number(req.params.id) });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// CONVERSATIONS & MESSAGES (WITH UNREAD COUNTS)
// ==========================================
app.get(['/conversations', '/api/conversations'], authenticateToken, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT c.*,
              a.title AS ad_title, a.price AS ad_price, COALESCE(a.images, '[]'::jsonb) AS ad_images,
              b.name AS buyer_name, b.avatar_url AS buyer_avatar,
              s.name AS seller_name, s.avatar_url AS seller_avatar,
              COALESCE((
                SELECT COUNT(*)::int
                FROM messages m
                WHERE m.conversation_id = c.id
                  AND m.sender_id <> $1
                  AND COALESCE(m.is_read, FALSE) = FALSE
              ), 0) AS unread_count,
              EXISTS(
                SELECT 1
                FROM messages m
                WHERE m.conversation_id = c.id
                  AND m.sender_id <> $1
                  AND COALESCE(m.is_read, FALSE) = FALSE
              ) AS has_unread
       FROM conversations c
       LEFT JOIN ads a ON c.ad_id = a.id
       LEFT JOIN users b ON c.buyer_id = b.id
       LEFT JOIN users s ON c.seller_id = s.id
       WHERE c.buyer_id = $1 OR c.seller_id = $1
       ORDER BY c.updated_at DESC`,
      [req.user.id]
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post(['/conversations', '/api/conversations'], authenticateToken, async (req, res) => {
  try {
    const adId = Number(req.body.ad_id || req.body.advertisementId || req.body.advertisement_id);
    if (!Number.isInteger(adId) || adId <= 0) {
      return res.status(400).json({ error: 'Valid advertisementId is required' });
    }

    let sellerId = Number(req.body.seller_id || req.body.recipient_id || req.body.user_id);
    if (!Number.isInteger(sellerId) || sellerId <= 0) {
      const adRes = await pool.query(`SELECT user_id FROM ads WHERE id = $1`, [adId]);
      if (!adRes.rows.length) return res.status(404).json({ error: 'Ad not found' });
      sellerId = Number(adRes.rows[0].user_id);
    }

    if (sellerId === Number(req.user.id)) {
      return res.status(400).json({ error: 'Cannot message your own ad' });
    }

    const existing = await pool.query(
      `SELECT * FROM conversations WHERE ad_id = $1 AND buyer_id = $2 AND seller_id = $3 LIMIT 1`,
      [adId, req.user.id, sellerId]
    );

    if (existing.rows.length) {
      const updated = await pool.query(
        `UPDATE conversations SET updated_at = NOW() WHERE id = $1 RETURNING *`,
        [existing.rows[0].id]
      );
      return res.status(200).json(updated.rows[0]);
    }

    const created = await pool.query(
      `INSERT INTO conversations (ad_id, buyer_id, seller_id)
       VALUES ($1, $2, $3)
       RETURNING *`,
      [adId, req.user.id, sellerId]
    );
    res.status(201).json(created.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get(['/conversations/:id/messages', '/api/conversations/:id/messages'], authenticateToken, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT m.*,
              COALESCE(m.content, m.body, '') AS content,
              COALESCE(m.body, m.content, '') AS body,
              u.name AS sender_name
       FROM messages m LEFT JOIN users u ON m.sender_id = u.id
       WHERE m.conversation_id = $1
       ORDER BY m.id ASC`,
      [req.params.id]
    );

    await pool.query(
      `UPDATE messages SET is_read = TRUE
       WHERE conversation_id = $1 AND sender_id <> $2 AND COALESCE(is_read, FALSE) = FALSE`,
      [req.params.id, req.user.id]
    );

    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post(['/conversations/:id/read', '/api/conversations/:id/read'], authenticateToken, async (req, res) => {
  try {
    await pool.query(
      `UPDATE messages SET is_read = TRUE
       WHERE conversation_id = $1 AND sender_id <> $2`,
      [req.params.id, req.user.id]
    );
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post(['/conversations/:id/messages', '/api/conversations/:id/messages'], authenticateToken, async (req, res) => {
  try {
    const text = (req.body.content || req.body.body || req.body.message || '').trim();
    if (!text) return res.status(400).json({ error: 'Message content required' });

    const convRes = await pool.query(
      `SELECT c.*, a.title AS ad_title, u.name AS sender_name
       FROM conversations c
       LEFT JOIN ads a ON c.ad_id = a.id
       LEFT JOIN users u ON u.id = $2
       WHERE c.id = $1`,
      [req.params.id, req.user.id]
    );
    const conv = convRes.rows[0];
    if (!conv) return res.status(404).json({ error: 'Conversation not found' });

    const msgRes = await pool.query(
      `INSERT INTO messages (conversation_id, sender_id, content, body, is_read)
       VALUES ($1, $2, $3, $3, FALSE)
       RETURNING *, COALESCE(content, body) AS content`,
      [req.params.id, req.user.id, text]
    );
    await pool.query(`UPDATE conversations SET last_message = $1, updated_at = NOW() WHERE id = $2`, [text, req.params.id]);

    const recipientId = conv.buyer_id === req.user.id ? conv.seller_id : conv.buyer_id;
    await dispatchNotification({
      userIds: [recipientId],
      title: `New message from ${conv.sender_name || 'User'}`,
      message: `${conv.ad_title ? `[${conv.ad_title}] ` : ''}${text.slice(0, 100)}`,
      type: 'chat',
      referenceId: conv.id
    });

    res.status(201).json(msgRes.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// REPORTS (3+ FLAGS AUTO-QUARANTINE)
// ==========================================
app.post(['/ads/:id/report', '/api/ads/:id/report'], authenticateToken, async (req, res) => {
  try {
    const adId = Number(req.params.id);
    const reason = (req.body && req.body.reason) ? String(req.body.reason).trim() : 'Suspicious listing';

    const existing = await pool.query(
      `SELECT id FROM reports WHERE ad_id = $1 AND reporter_id = $2 LIMIT 1`,
      [adId, req.user.id]
    );

    if (existing.rows.length) {
      await pool.query(`UPDATE reports SET reason = $1 WHERE id = $2`, [reason, existing.rows[0].id]);
    } else {
      await pool.query(
        `INSERT INTO reports (ad_id, reporter_id, reason) VALUES ($1, $2, $3)`,
        [adId, req.user.id, reason]
      );
    }

    const countRes = await pool.query(
      `SELECT COUNT(DISTINCT reporter_id)::int AS total FROM reports WHERE ad_id = $1 AND COALESCE(status, 'pending') = 'pending'`,
      [adId]
    );

    if (countRes.rows[0].total >= 3) {
      const adRes = await pool.query(
        `UPDATE ads SET status = 'under_review' WHERE id = $1 RETURNING user_id, title`,
        [adId]
      );
      if (adRes.rows.length) {
        await dispatchNotification({
          userIds: [adRes.rows[0].user_id],
          title: 'Listing Under Review',
          message: `Your ad "${adRes.rows[0].title}" received multiple reports and is under review.`,
          type: 'moderation',
          referenceId: adId
        });
      }
    }

    res.json({ success: true, total_reports: countRes.rows[0].total });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// RESILIENT ADMIN CONTROL CENTER ENDPOINTS
// ==========================================
app.get(['/admin/overview', '/api/admin/overview'], requireAdmin, async (req, res) => {
  try {
    const safeQuery = async (sql) => {
      try {
        const r = await pool.query(sql);
        return r.rows;
      } catch (e) {
        console.error('Admin sub-query warning:', e.message);
        return [];
      }
    };

    const [ads, users, reports, transactions] = await Promise.all([
      safeQuery(`
        SELECT a.*, COALESCE(a.images, '[]'::jsonb) AS images,
               ${SELLER_NAME_SQL} AS seller_name, u.phone AS seller_phone
        FROM ads a
        LEFT JOIN users u ON a.user_id = u.id
        ORDER BY a.id DESC LIMIT 200
      `),
      safeQuery(`
        SELECT id, name, email, phone,
               COALESCE(wallet_balance, 0) AS wallet_balance,
               COALESCE(is_banned, FALSE) AS is_banned,
               (fcm_token IS NOT NULL AND fcm_token <> '') AS has_fcm,
               created_at
        FROM users
        ORDER BY id DESC LIMIT 200
      `),
      safeQuery(`
        SELECT r.*, a.title AS ad_title, u.name AS reporter_name
        FROM reports r
        LEFT JOIN ads a ON r.ad_id = a.id
        LEFT JOIN users u ON r.reporter_id = u.id
        ORDER BY r.id DESC LIMIT 100
      `),
      safeQuery(`SELECT * FROM wallet_transactions ORDER BY id DESC LIMIT 100`)
    ]);

    res.json({ ads, users, reports, transactions, fcm_enabled: fcmEnabled });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch(['/admin/ads/:id/status', '/api/admin/ads/:id/status'], requireAdmin, async (req, res) => {
  try {
    const { status } = req.body;
    const result = await pool.query(
      `UPDATE ads SET status = $1, updated_at = NOW() WHERE id = $2 RETURNING *`,
      [status, req.params.id]
    );
    if (!result.rows.length) return res.status(404).json({ error: 'Ad not found' });
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete(['/admin/ads/:id', '/api/admin/ads/:id'], requireAdmin, async (req, res) => {
  try {
    const deleted = await deleteAdCascade(req.params.id);
    if (deleted && deleted.user_id) {
      await dispatchNotification({
        userIds: [deleted.user_id],
        title: 'Listing Removed by Admin',
        message: `Your ad "${deleted.title}" was removed for policy compliance.`,
        type: 'moderation',
        referenceId: req.params.id
      });
    }
    res.json({ success: true, deleted_id: req.params.id });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch(['/admin/users/:id/ban', '/api/admin/users/:id/ban'], requireAdmin, async (req, res) => {
  try {
    const { is_banned } = req.body;
    const result = await pool.query(
      `UPDATE users SET is_banned = $1 WHERE id = $2 RETURNING id, name, is_banned`,
      [Boolean(is_banned), req.params.id]
    );
    res.json(result.rows[0] || { success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post(['/admin/notifications', '/api/admin/notifications'], requireAdmin, async (req, res) => {
  try {
    const { user_id, title, body, message, type = 'announcement', reference_id = '' } = req.body;
    const finalBody = body || message;
    if (!title || !finalBody) return res.status(400).json({ error: 'title and body are required' });

    const userIds = user_id ? [Number(user_id)] : null;
    const stats = await dispatchNotification({
      userIds,
      title: title.trim(),
      message: finalBody.trim(),
      type,
      referenceId: reference_id
    });

    res.json({
      success: true,
      target: userIds ? `user:${user_id}` : 'all_users',
      in_app_saved: stats.stored,
      fcm_pushed: stats.pushed,
      fcm_enabled: fcmEnabled
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// START SERVER WITH DB RETRY
// ==========================================
async function startServer() {
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Liyu Gebeya API v6.12 listening on 0.0.0.0:${PORT}`);
  });

  for (let attempt = 1; attempt <= 5; attempt++) {
    try {
      await initDb();
      return;
    } catch (err) {
      console.error(`Database init attempt ${attempt}/5 failed:`, err.message);
      await new Promise(r => setTimeout(r, 3000));
    }
  }
}

startServer();
