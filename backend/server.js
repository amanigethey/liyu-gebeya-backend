const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');
const admin = require('firebase-admin');

const app = express();
app.use(cors());
app.use(express.json({ limit: '15mb' }));

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'liyu-gebeya-secret-key-2026';
const ADMIN_SECRET = process.env.ADMIN_SECRET || 'liyu-admin-secret-2026';

// Initialize PostgreSQL Pool
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && !process.env.DATABASE_URL.includes('localhost')
    ? { rejectUnauthorized: false }
    : false
});

// Initialize Firebase Admin SDK safely
let fcmEnabled = false;
if (!admin.apps.length && process.env.FIREBASE_SERVICE_ACCOUNT) {
  try {
    const serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);
    admin.initializeApp({
      credential: admin.credential.cert(serviceAccount)
    });
    fcmEnabled = true;
    console.log('Firebase Admin FCM initialized');
  } catch (err) {
    console.error('Firebase Admin init warning (in-app notifications still active):', err.message);
  }
}

// ==========================================
// DATABASE INITIALIZATION & MIGRATIONS
// ==========================================
async function initDb() {
  const client = await pool.connect();
  try {
    await client.query(`
      CREATE TABLE IF NOT EXISTS users (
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
      );

      ALTER TABLE users ADD COLUMN IF NOT EXISTS fcm_token TEXT;
      ALTER TABLE users ADD COLUMN IF NOT EXISTS wallet_balance NUMERIC(12,2) DEFAULT 0;
      ALTER TABLE users ADD COLUMN IF NOT EXISTS is_banned BOOLEAN DEFAULT FALSE;

      CREATE TABLE IF NOT EXISTS ads (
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
      );

      CREATE TABLE IF NOT EXISTS conversations (
        id SERIAL PRIMARY KEY,
        ad_id INTEGER REFERENCES ads(id) ON DELETE CASCADE,
        buyer_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        seller_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        last_message TEXT,
        updated_at TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE(ad_id, buyer_id, seller_id)
      );

      CREATE TABLE IF NOT EXISTS messages (
        id SERIAL PRIMARY KEY,
        conversation_id INTEGER REFERENCES conversations(id) ON DELETE CASCADE,
        sender_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        content TEXT NOT NULL,
        is_read BOOLEAN DEFAULT FALSE,
        created_at TIMESTAMPTZ DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS reports (
        id SERIAL PRIMARY KEY,
        ad_id INTEGER REFERENCES ads(id) ON DELETE CASCADE,
        reporter_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        reason TEXT NOT NULL,
        status TEXT DEFAULT 'pending',
        created_at TIMESTAMPTZ DEFAULT NOW(),
        UNIQUE(ad_id, reporter_id)
      );

      CREATE TABLE IF NOT EXISTS notifications (
        id SERIAL PRIMARY KEY,
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        title TEXT NOT NULL,
        message TEXT NOT NULL,
        type TEXT DEFAULT 'system',
        reference_id TEXT,
        is_read BOOLEAN DEFAULT FALSE,
        created_at TIMESTAMPTZ DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS wallet_transactions (
        id SERIAL PRIMARY KEY,
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        ad_id INTEGER REFERENCES ads(id) ON DELETE SET NULL,
        amount NUMERIC(12,2) NOT NULL,
        method TEXT DEFAULT 'telebirr',
        reference_code TEXT,
        status TEXT DEFAULT 'pending',
        created_at TIMESTAMPTZ DEFAULT NOW()
      );
    `);
    console.log('Database tables and FCM columns verified.');
  } finally {
    client.release();
  }
}

// ==========================================
// NOTIFICATION HELPER (DB + FIREBASE FCM)
// ==========================================
async function dispatchNotification({ userIds = null, title, message, type = 'system', referenceId = '' }) {
  // 1. Insert into PostgreSQL notifications table
  let targetRows = [];
  if (Array.isArray(userIds) && userIds.length > 0) {
    const res = await pool.query(
      `INSERT INTO notifications (user_id, title, message, type, reference_id)
       SELECT u.id, $2, $3, $4, $5
       FROM users u WHERE u.id = ANY($1::int[])
       RETURNING user_id`,
      [userIds, title, message, type, String(referenceId)]
    );
    targetRows = res.rows;
  } else {
    // Broadcast to all active (non-banned) users
    const res = await pool.query(
      `INSERT INTO notifications (user_id, title, message, type, reference_id)
       SELECT id, $1, $2, $3, $4
       FROM users WHERE is_banned = FALSE
       RETURNING user_id`,
      [title, message, type, String(referenceId)]
    );
    targetRows = res.rows;
  }

  // 2. Fetch valid FCM tokens & send push notification
  let pushedCount = 0;
  if (fcmEnabled && targetRows.length > 0) {
    const ids = targetRows.map(r => r.user_id);
    const tokenRes = await pool.query(
      `SELECT DISTINCT fcm_token FROM users WHERE id = ANY($1::int[]) AND fcm_token IS NOT NULL AND fcm_token <> ''`,
      [ids]
    );
    const tokens = tokenRes.rows.map(r => r.fcm_token);

    if (tokens.length > 0) {
      // FCM multicast accepts up to 500 tokens per batch
      for (let i = 0; i < tokens.length; i += 500) {
        const batch = tokens.slice(i, i + 500);
        const fcmRes = await admin.messaging().sendEachForMulticast({
          tokens: batch,
          notification: { title, body: message },
          data: {
            type: String(type),
            reference_id: String(referenceId)
          },
          android: {
            priority: 'high',
            notification: { channelId: 'liyu_gebeya_default', sound: 'default' }
          }
        });
        pushedCount += fcmRes.successCount;
      }
    }
  }

  return { stored: targetRows.length, pushed: pushedCount };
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

function requireAdmin(req, res, next) {
  const secret = req.headers['x-admin-secret'];
  if (!secret || secret !== ADMIN_SECRET) {
    return res.status(401).json({ error: 'Unauthorized admin request' });
  }
  next();
}

// ==========================================
// HEALTH & VERSION
// ==========================================
app.get(['/', '/api/health'], (req, res) => {
  res.json({
    status: 'ok',
    service: 'liyu-gebeya-backend',
    version: 'v6.1-fcm-notifications',
    fcm_enabled: fcmEnabled
  });
});

// ==========================================
// AUTHENTICATION & USER PROFILE
// ==========================================
app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, email, phone, password } = req.body;
    if (!name || (!email && !phone) || !password) {
      return res.status(400).json({ error: 'Name, email or phone, and password are required' });
    }
    const hash = await bcrypt.hash(password, 10);
    const result = await pool.query(
      `INSERT INTO users (name, email, phone, password_hash)
       VALUES ($1, $2, $3, $4)
       RETURNING id, name, email, phone, avatar_url, wallet_balance`,
      [name.trim(), email ? email.trim().toLowerCase() : null, phone ? phone.trim() : null, hash]
    );
    const user = result.rows[0];
    const token = jwt.sign({ id: user.id, email: user.email, phone: user.phone }, JWT_SECRET, { expiresIn: '30d' });
    res.status(201).json({ token, user });
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ error: 'Account already exists' });
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { identifier, email, phone, password } = req.body;
    const loginId = (identifier || email || phone || '').trim();
    if (!loginId || !password) {
      return res.status(400).json({ error: 'Email/phone and password required' });
    }

    const result = await pool.query(
      `SELECT * FROM users WHERE LOWER(email) = LOWER($1) OR phone = $1 LIMIT 1`,
      [loginId]
    );
    const user = result.rows[0];
    if (!user) return res.status(404).json({ error: 'Account not found' });
    if (user.is_banned) return res.status(403).json({ error: 'Account suspended' });
    if (!user.password_hash) return res.status(400).json({ error: 'Please sign in with Google' });

    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) return res.status(401).json({ error: 'Invalid credentials' });

    const token = jwt.sign({ id: user.id, email: user.email, phone: user.phone }, JWT_SECRET, { expiresIn: '30d' });
    res.json({
      token,
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        phone: user.phone,
        avatar_url: user.avatar_url,
        wallet_balance: user.wallet_balance
      }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/google', async (req, res) => {
  try {
    const { email, name, google_uid, avatar_url } = req.body;
    if (!email) return res.status(400).json({ error: 'Email required' });

    let result = await pool.query(`SELECT * FROM users WHERE LOWER(email) = LOWER($1) LIMIT 1`, [email.trim()]);
    let user = result.rows[0];

    if (!user) {
      const insert = await pool.query(
        `INSERT INTO users (name, email, google_uid, avatar_url)
         VALUES ($1, $2, $3, $4)
         RETURNING *`,
        [name || email.split('@')[0], email.trim().toLowerCase(), google_uid || null, avatar_url || null]
      );
      user = insert.rows[0];
    } else if (user.is_banned) {
      return res.status(403).json({ error: 'Account suspended' });
    }

    const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: '30d' });
    res.json({
      token,
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        phone: user.phone,
        avatar_url: user.avatar_url,
        wallet_balance: user.wallet_balance
      }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/users/profile', authenticateToken, async (req, res) => {
  try {
    const { name, phone, avatar_url } = req.body;
    const result = await pool.query(
      `UPDATE users
       SET name = COALESCE($1, name),
           phone = COALESCE($2, phone),
           avatar_url = COALESCE($3, avatar_url)
       WHERE id = $4
       RETURNING id, name, email, phone, avatar_url, wallet_balance`,
      [name || null, phone || null, avatar_url || null, req.user.id]
    );
    res.json({ user: result.rows[0] });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// USER NOTIFICATIONS & FCM TOKEN ENDPOINTS
// ==========================================
app.post('/api/users/fcm-token', authenticateToken, async (req, res) => {
  try {
    const { fcm_token } = req.body;
    if (!fcm_token) return res.status(400).json({ error: 'fcm_token is required' });

    await pool.query(`UPDATE users SET fcm_token = $1 WHERE id = $2`, [fcm_token, req.user.id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/notifications', authenticateToken, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT * FROM notifications WHERE user_id = $1 ORDER BY created_at DESC LIMIT 50`,
      [req.user.id]
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.patch('/api/notifications/:id/read', authenticateToken, async (req, res) => {
  try {
    await pool.query(
      `UPDATE notifications SET is_read = TRUE WHERE id = $1 AND user_id = $2`,
      [req.params.id, req.user.id]
    );
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/notifications/read-all', authenticateToken, async (req, res) => {
  try {
    await pool.query(`UPDATE notifications SET is_read = TRUE WHERE user_id = $1`, [req.user.id]);
    res.json({ success: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// ADVERTISEMENTS CRUD
// ==========================================
app.get('/api/ads', async (req, res) => {
  try {
    const { category, search, user_id } = req.query;
    const conditions = [`a.status = 'active'`];
    const params = [];

    if (user_id) {
      conditions.length = 0; // Show all statuses for own ads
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
      `SELECT a.*, u.name AS seller_name, u.phone AS seller_phone, u.avatar_url AS seller_avatar
       FROM ads a
       JOIN users u ON a.user_id = u.id
       ${whereClause}
       ORDER BY a.is_sponsored DESC, a.created_at DESC
       LIMIT 100`,
      params
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/ads/my', authenticateToken, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT a.*, u.name AS seller_name, u.phone AS seller_phone
       FROM ads a
       JOIN users u ON a.user_id = u.id
       WHERE a.user_id = $1 AND a.status <> 'deleted'
       ORDER BY a.created_at DESC`,
      [req.user.id]
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/ads', authenticateToken, async (req, res) => {
  try {
    const { title, description, price, category, location, condition, images } = req.body;
    if (!title) return res.status(400).json({ error: 'Title is required' });

    const imgArray = Array.isArray(images) ? images : [];
    const result = await pool.query(
      `INSERT INTO ads (user_id, title, description, price, category, location, condition, images)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)
       RETURNING *`,
      [
        req.user.id,
        title.trim(),
        description || '',
        Number(price) || 0,
        category || '',
        location || 'Addis Ababa',
        condition || 'Used',
        JSON.stringify(imgArray)
      ]
    );
    res.status(201).json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/ads/:id/repost', authenticateToken, async (req, res) => {
  try {
    const result = await pool.query(
      `UPDATE ads
       SET status = 'active', created_at = NOW(), updated_at = NOW()
       WHERE id = $1 AND user_id = $2
       RETURNING *`,
      [req.params.id, req.user.id]
    );
    if (!result.rows.length) return res.status(404).json({ error: 'Ad not found' });
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/ads/:id', authenticateToken, async (req, res) => {
  try {
    const result = await pool.query(
      `DELETE FROM ads WHERE id = $1 AND user_id = $2 RETURNING id`,
      [req.params.id, req.user.id]
    );
    if (!result.rows.length) return res.status(404).json({ error: 'Ad not found' });
    res.json({ success: true, id: req.params.id });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// MESSAGING (AUTO-TRIGGERS PUSH NOTIFICATION)
// ==========================================
app.post('/api/conversations', authenticateToken, async (req, res) => {
  try {
    const { ad_id, seller_id } = req.body;
    const existing = await pool.query(
      `SELECT * FROM conversations WHERE ad_id = $1 AND buyer_id = $2 AND seller_id = $3`,
      [ad_id, req.user.id, seller_id]
    );
    if (existing.rows.length) return res.json(existing.rows[0]);

    const created = await pool.query(
      `INSERT INTO conversations (ad_id, buyer_id, seller_id) VALUES ($1, $2, $3) RETURNING *`,
      [ad_id, req.user.id, seller_id]
    );
    res.status(201).json(created.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/conversations/:id/messages', authenticateToken, async (req, res) => {
  try {
    const { content } = req.body;
    if (!content) return res.status(400).json({ error: 'Message content required' });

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
      `INSERT INTO messages (conversation_id, sender_id, content) VALUES ($1, $2, $3) RETURNING *`,
      [req.params.id, req.user.id, content.trim()]
    );

    await pool.query(
      `UPDATE conversations SET last_message = $1, updated_at = NOW() WHERE id = $2`,
      [content.trim(), req.params.id]
    );

    // Notify the other participant via DB + FCM Push
    const recipientId = conv.buyer_id === req.user.id ? conv.seller_id : conv.buyer_id;
    await dispatchNotification({
      userIds: [recipientId],
      title: `New message from ${conv.sender_name || 'Buyer'}`,
      message: `${conv.ad_title ? `[${conv.ad_title}] ` : ''}${content.trim().slice(0, 100)}`,
      type: 'chat',
      referenceId: conv.id
    });

    res.status(201).json(msgRes.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// REPORTS & 3-FLAG AUTO-QUARANTINE
// ==========================================
app.post('/api/ads/:id/report', authenticateToken, async (req, res) => {
  try {
    const { reason } = req.body;
    await pool.query(
      `INSERT INTO reports (ad_id, reporter_id, reason)
       VALUES ($1, $2, $3)
       ON CONFLICT (ad_id, reporter_id) DO UPDATE SET reason = EXCLUDED.reason`,
      [req.params.id, req.user.id, reason || 'Suspicious listing']
    );

    const countRes = await pool.query(
      `SELECT COUNT(DISTINCT reporter_id)::int AS total FROM reports WHERE ad_id = $1 AND status = 'pending'`,
      [req.params.id]
    );

    if (countRes.rows[0].total >= 3) {
      const adRes = await pool.query(
        `UPDATE ads SET status = 'under_review' WHERE id = $1 RETURNING user_id, title`,
        [req.params.id]
      );
      if (adRes.rows.length) {
        await dispatchNotification({
          userIds: [adRes.rows[0].user_id],
          title: 'Listing Under Review',
          message: `Your ad "${adRes.rows[0].title}" received multiple reports and is under review.`,
          type: 'moderation',
          referenceId: req.params.id
        });
      }
    }

    res.json({ success: true, total_reports: countRes.rows[0].total });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// ADMIN DASHBOARD & NOTIFICATION ENDPOINTS
// ==========================================
app.get('/api/admin/overview', requireAdmin, async (req, res) => {
  try {
    const [ads, users, reports, wallet] = await Promise.all([
      pool.query(`SELECT a.*, u.name AS seller_name, u.phone AS seller_phone FROM ads a JOIN users u ON a.user_id = u.id ORDER BY a.created_at DESC LIMIT 200`),
      pool.query(`SELECT id, name, email, phone, wallet_balance, is_banned, (fcm_token IS NOT NULL AND fcm_token <> '') AS has_fcm, created_at FROM users ORDER BY created_at DESC LIMIT 200`),
      pool.query(`SELECT r.*, a.title AS ad_title, u.name AS reporter_name FROM reports r LEFT JOIN ads a ON r.ad_id = a.id LEFT JOIN users u ON r.reporter_id = u.id ORDER BY r.created_at DESC LIMIT 100`),
      pool.query(`SELECT * FROM wallet_transactions ORDER BY created_at DESC LIMIT 100`)
    ]);

    res.json({
      ads: ads.rows,
      users: users.rows,
      reports: reports.rows,
      transactions: wallet.rows,
      fcm_enabled: fcmEnabled
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Send Push + In-App Notification from Admin Dashboard
app.post('/api/admin/notifications', requireAdmin, async (req, res) => {
  try {
    const { user_id, title, body, message, type = 'announcement', reference_id = '' } = req.body;
    const finalBody = body || message;
    if (!title || !finalBody) {
      return res.status(400).json({ error: 'title and body are required' });
    }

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

// Admin Cascade Delete Ad
app.delete('/api/admin/ads/:id', requireAdmin, async (req, res) => {
  try {
    const adRes = await pool.query(`SELECT user_id, title FROM ads WHERE id = $1`, [req.params.id]);
    await pool.query(`DELETE FROM ads WHERE id = $1`, [req.params.id]);

    if (adRes.rows.length) {
      await dispatchNotification({
        userIds: [adRes.rows[0].user_id],
        title: 'Listing Removed by Admin',
        message: `Your ad "${adRes.rows[0].title}" was removed for policy compliance.`,
        type: 'moderation',
        referenceId: req.params.id
      });
    }
    res.json({ success: true, deleted_id: req.params.id });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ==========================================
// START SERVER
// ==========================================
initDb()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Liyu Gebeya API v6.1 running on port ${PORT}`);
    });
  })
  .catch(err => {
    console.error('Database startup error:', err);
    process.exit(1);
  });
