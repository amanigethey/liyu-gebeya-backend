const express = require('express');
const { Pool } = require('pg');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'liyu-gebeya-secret-change-in-prod';

const uploadDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadDir)) {
  fs.mkdirSync(uploadDir, { recursive: true });
}

app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
  res.header('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept, Authorization');
  if (req.method === 'OPTIONS') return res.sendStatus(200);
  next();
});

app.use(express.json({ limit: '20mb' }));
app.use(express.urlencoded({ extended: true, limit: '20mb' }));
app.use('/uploads', express.static(uploadDir));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === 'false' ? false : (process.env.DATABASE_URL ? { rejectUnauthorized: false } : false)
});

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, storedHash) {
  if (!password || !storedHash || !String(storedHash).includes(':')) return false;
  const [salt, key] = String(storedHash).split(':');
  const derivedKey = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return key === derivedKey;
}

function signToken(payloadObj) {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const exp = Math.floor(Date.now() / 1000) + 30 * 24 * 60 * 60;
  const payload = Buffer.from(JSON.stringify({ ...payloadObj, exp })).toString('base64url');
  const signature = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${payload}`).digest('base64url');
  return `${header}.${payload}.${signature}`;
}

function verifyToken(token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) throw new Error('Malformed token');
  const [header, payload, signature] = parts;
  const expectedSig = crypto.createHmac('sha256', JWT_SECRET).update(`${header}.${payload}`).digest('base64url');
  if (signature !== expectedSig) throw new Error('Invalid signature');
  const decoded = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
  if (decoded.exp && decoded.exp < Math.floor(Date.now() / 1000)) throw new Error('Token expired');
  return decoded;
}

function normalizePhone(raw) {
  if (!raw) return null;
  let cleaned = String(raw).trim().replace(/[\s\-()]/g, '');
  if (!cleaned) return null;
  if (cleaned.startsWith('09') || cleaned.startsWith('07')) {
    cleaned = '+251' + cleaned.slice(1);
  } else if (/^[97]\d{8}$/.test(cleaned)) {
    cleaned = '+251' + cleaned;
  }
  return cleaned;
}

// Helper: resolve ad photo from any request field (URL, data URI, or raw Base64)
function resolveAdImage(req) {
  let raw =
    req.body?.image_url ||
    req.body?.imageUrl ||
    req.body?.image ||
    req.body?.photo ||
    req.body?.photoUrl ||
    req.body?.photo_url ||
    (Array.isArray(req.body?.images) && req.body.images.length > 0 ? req.body.images[0] : null) ||
    (Array.isArray(req.body?.photos) && req.body.photos.length > 0 ? req.body.photos[0] : null);

  if (!raw || typeof raw !== 'string') return null;
  raw = raw.trim();
  if (!raw) return null;

  if (raw.startsWith('http://') || raw.startsWith('https://')) {
    return raw;
  }

  try {
    let ext = 'jpg';
    let base64Data = raw;
    const match = raw.match(/^data:image\/([a-zA-Z0-9+]+);base64,(.+)$/);
    if (match) {
      ext = match[1] === 'jpeg' ? 'jpg' : match[1];
      base64Data = match[2];
    }
    const fileName = `ad_${Date.now()}_${crypto.randomBytes(4).toString('hex')}.${ext}`;
    const filePath = path.join(uploadDir, fileName);
    fs.writeFileSync(filePath, Buffer.from(base64Data, 'base64'));
    const host = req.get('host');
    const protocol = req.headers['x-forwarded-proto'] || req.protocol || 'https';
    return `${protocol}://${host}/uploads/${fileName}`;
  } catch (_e) {
    return raw.startsWith('data:image/') ? raw : `data:image/jpeg;base64,${raw}`;
  }
}

// Helper: attach both image_url and imageUrl so any Android DTO field name works
function formatAdRow(row) {
  if (!row) return row;
  const img = row.image_url || row.imageUrl || null;
  return {
    ...row,
    image_url: img,
    imageUrl: img
  };
}

async function getTableColumns(tableName) {
  const res = await pool.query(
    `SELECT column_name, is_nullable, column_default
     FROM information_schema.columns
     WHERE table_schema = 'public' AND table_name = $1`,
    [tableName]
  );
  const map = {};
  for (const row of res.rows) {
    map[row.column_name] = {
      nullable: row.is_nullable === 'YES',
      hasDefault: row.column_default !== null
    };
  }
  return map;
}

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      name VARCHAR(120) NOT NULL,
      phone VARCHAR(30) UNIQUE,
      email VARCHAR(160) UNIQUE,
      city VARCHAR(120),
      google_id VARCHAR(160),
      password_hash TEXT,
      role VARCHAR(30) DEFAULT 'user',
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  const userAlters = [
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS name VARCHAR(120)`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS phone VARCHAR(30)`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS email VARCHAR(160)`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS city VARCHAR(120)`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS google_id VARCHAR(160)`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS password_hash TEXT`,
    `ALTER TABLE users ADD COLUMN IF NOT EXISTS role VARCHAR(30) DEFAULT 'user'`,
    `ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL`,
    `ALTER TABLE users ALTER COLUMN email DROP NOT NULL`,
    `ALTER TABLE users ALTER COLUMN phone DROP NOT NULL`
  ];
  for (const sql of userAlters) {
    try { await pool.query(sql); } catch (_e) {}
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS categories (
      id SERIAL PRIMARY KEY,
      name VARCHAR(100) UNIQUE NOT NULL
    );

    CREATE TABLE IF NOT EXISTS advertisements (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      category_id INTEGER REFERENCES categories(id) ON DELETE SET NULL,
      title VARCHAR(200) NOT NULL,
      description TEXT DEFAULT '',
      price NUMERIC(14, 2) NOT NULL DEFAULT 0,
      image_url TEXT,
      location VARCHAR(120),
      status VARCHAR(30) NOT NULL DEFAULT 'active',
      created_at TIMESTAMP DEFAULT NOW(),
      updated_at TIMESTAMP DEFAULT NOW()
    );
  `);

  const adAlters = [
    `ALTER TABLE advertisements ADD COLUMN IF NOT EXISTS user_id INTEGER`,
    `ALTER TABLE advertisements ADD COLUMN IF NOT EXISTS category_id INTEGER`,
    `ALTER TABLE advertisements ADD COLUMN IF NOT EXISTS category VARCHAR(120)`,
    `ALTER TABLE advertisements ADD COLUMN IF NOT EXISTS title VARCHAR(200)`,
    `ALTER TABLE advertisements ADD COLUMN IF NOT EXISTS description TEXT DEFAULT ''`,
    `ALTER TABLE advertisements ADD COLUMN IF NOT EXISTS price NUMERIC(14, 2) DEFAULT 0`,
    `ALTER TABLE advertisements ADD COLUMN IF NOT EXISTS price_etb NUMERIC(14, 2) DEFAULT 0`,
    `ALTER TABLE advertisements ADD COLUMN IF NOT EXISTS image_url TEXT`,
    `ALTER TABLE advertisements ADD COLUMN IF NOT EXISTS location VARCHAR(120)`,
    `ALTER TABLE advertisements ADD COLUMN IF NOT EXISTS fuel_type VARCHAR(60)`,
    `ALTER TABLE advertisements ADD COLUMN IF NOT EXISTS mileage VARCHAR(60)`,
    `ALTER TABLE advertisements ADD COLUMN IF NOT EXISTS status VARCHAR(30) DEFAULT 'active'`,
    `ALTER TABLE advertisements ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP DEFAULT NOW()`,
    `ALTER TABLE advertisements ALTER COLUMN price DROP NOT NULL`,
    `ALTER TABLE advertisements ALTER COLUMN category DROP NOT NULL`
  ];
  for (const sql of adAlters) {
    try { await pool.query(sql); } catch (_e) {}
  }

  try {
    await pool.query(`
      ALTER TABLE advertisements DROP CONSTRAINT IF EXISTS advertisements_status_check;
      ALTER TABLE advertisements ADD CONSTRAINT advertisements_status_check
        CHECK (status IN ('active', 'sold', 'under_review'));
    `);
  } catch (_e) {}

  await pool.query(`
    CREATE TABLE IF NOT EXISTS ad_reports (
      id SERIAL PRIMARY KEY,
      advertisement_id INTEGER NOT NULL REFERENCES advertisements(id) ON DELETE CASCADE,
      reporter_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      reason VARCHAR(120) NOT NULL,
      details TEXT DEFAULT '',
      status VARCHAR(30) NOT NULL DEFAULT 'pending',
      created_at TIMESTAMP DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS messages (
      id SERIAL PRIMARY KEY,
      advertisement_id INTEGER REFERENCES advertisements(id) ON DELETE CASCADE,
      sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      receiver_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      content TEXT NOT NULL,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);

  const defaultCategories = [
    'Electronics', 'Vehicles', 'Real Estate', 'Phones & Tablets',
    'Home & Furniture', 'Fashion', 'Jobs & Services', 'Other'
  ];
  for (const name of defaultCategories) {
    await pool.query('INSERT INTO categories (name) VALUES ($1) ON CONFLICT (name) DO NOTHING', [name]);
  }
}

function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'] || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
  if (!token) {
    return res.status(401).json({ success: false, error: 'Authentication required' });
  }
  try {
    req.user = verifyToken(token);
    next();
  } catch (_err) {
    return res.status(401).json({ success: false, error: 'Invalid or expired token' });
  }
}

function buildAuthPayload(userRow) {
  const user = {
    id: userRow.id,
    name: userRow.name,
    phone: userRow.phone || userRow.phone_number || null,
    email: userRow.email || null,
    city: userRow.city || null,
    role: userRow.role || 'user',
    created_at: userRow.created_at
  };
  const token = signToken({ id: user.id, role: user.role });
  return {
    success: true,
    token,
    accessToken: token,
    user,
    isNewUser: false
  };
}

async function insertUserDynamic({ name, phone, email, city, googleId, passwordHash }) {
  const cols = await getTableColumns('users');
  const fields = [];
  const values = [];

  const add = (colName, val) => {
    if (cols[colName] && val !== undefined) {
      fields.push(colName);
      values.push(val);
    }
  };

  add('name', name);
  if (cols.full_name && !cols.name) add('full_name', name);
  add('phone', phone);
  if (cols.phone_number) add('phone_number', phone);
  add('email', email);
  add('city', city);
  add('google_id', googleId);
  add('password_hash', passwordHash);
  if (cols.password && !cols.password.nullable && !cols.password.hasDefault) {
    add('password', passwordHash || 'phone-auth');
  }

  const placeholders = values.map((_, i) => `$${i + 1}`).join(', ');
  const res = await pool.query(
    `INSERT INTO users (${fields.join(', ')}) VALUES (${placeholders}) RETURNING *`,
    values
  );
  return res.rows[0];
}

// Health Check
app.get(['/', '/health', '/api/health'], (_req, res) => {
  res.json({ success: true, service: 'Liyu Gebeya API', status: 'ok' });
});

// Optional direct image upload endpoint (supports raw Base64 JSON or binary stream)
app.post(['/upload', '/api/upload', '/ads/upload', '/api/ads/upload'], authenticateToken, (req, res) => {
  try {
    const url = resolveAdImage(req);
    if (!url) {
      return res.status(400).json({ success: false, error: 'No image data provided' });
    }
    res.status(201).json({ success: true, url, image_url: url, imageUrl: url });
  } catch (err) {
    console.error('Upload error:', err);
    res.status(500).json({ success: false, error: `Failed to upload image: ${err.message}` });
  }
});

// ==================== AUTH ROUTES ====================

app.post([
  '/auth/phone', '/api/auth/phone',
  '/auth/phone-login', '/api/auth/phone-login',
  '/auth/login-phone', '/api/auth/login-phone'
], async (req, res) => {
  try {
    const phone = normalizePhone(req.body?.phone || req.body?.phoneNumber || req.body?.phone_number || req.body?.identifier);
    const name = String(req.body?.name || req.body?.fullName || req.body?.full_name || '').trim();
    const city = req.body?.city || req.body?.region || req.body?.location
      ? String(req.body.city || req.body.region || req.body.location).trim()
      : null;

    if (!phone) {
      return res.status(400).json({ success: false, error: 'Phone number is required' });
    }

    const existing = await pool.query('SELECT * FROM users WHERE phone = $1 LIMIT 1', [phone]);
    if (existing.rows.length > 0) {
      let userRow = existing.rows[0];
      if (name || city) {
        const updated = await pool.query(
          `UPDATE users
           SET name = COALESCE(NULLIF($1, ''), name),
               city = COALESCE($2, city)
           WHERE id = $3
           RETURNING *`,
          [name, city, userRow.id]
        );
        userRow = updated.rows[0];
      }
      return res.json(buildAuthPayload(userRow));
    }

    if (!name) {
      return res.status(404).json({
        success: false,
        needsRegistration: true,
        isNewUser: true,
        error: 'Account not found. Please complete registration.'
      });
    }

    const newUser = await insertUserDynamic({ name, phone, city });
    const payload = buildAuthPayload(newUser);
    payload.isNewUser = true;
    return res.status(201).json(payload);
  } catch (err) {
    console.error('Phone auth error:', err);
    res.status(500).json({ success: false, error: `Phone auth failed: ${err.message}` });
  }
});

app.post([
  '/auth/google', '/api/auth/google',
  '/auth/google-login', '/api/auth/google-login'
], async (req, res) => {
  try {
    let email = req.body?.email ? String(req.body.email).trim().toLowerCase() : null;
    let name = String(req.body?.name || req.body?.fullName || req.body?.displayName || '').trim();
    let googleId = req.body?.googleId || req.body?.google_id || req.body?.uid || req.body?.sub || null;
    const idToken = req.body?.idToken || req.body?.id_token || req.body?.token || null;

    if (idToken && (!email || !googleId)) {
      try {
        const parts = String(idToken).split('.');
        if (parts.length === 3) {
          const decoded = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
          if (!email && decoded.email) email = String(decoded.email).trim().toLowerCase();
          if (!name && decoded.name) name = String(decoded.name).trim();
          if (!googleId && (decoded.sub || decoded.user_id)) googleId = String(decoded.sub || decoded.user_id);
        }
      } catch (_decodeErr) {}
    }

    if (!email && !googleId) {
      return res.status(400).json({ success: false, error: 'Google account email or ID token is required' });
    }

    const existing = await pool.query(
      'SELECT * FROM users WHERE (google_id IS NOT NULL AND google_id = $1) OR (email IS NOT NULL AND LOWER(email) = LOWER($2)) LIMIT 1',
      [googleId, email]
    );

    if (existing.rows.length > 0) {
      let userRow = existing.rows[0];
      if (googleId && !userRow.google_id) {
        const updated = await pool.query('UPDATE users SET google_id = $1 WHERE id = $2 RETURNING *', [googleId, userRow.id]);
        userRow = updated.rows[0];
      }
      return res.json(buildAuthPayload(userRow));
    }

    const displayName = name || (email ? email.split('@')[0] : 'Liyu User');
    const newUser = await insertUserDynamic({ name: displayName, email, googleId });
    const payload = buildAuthPayload(newUser);
    payload.isNewUser = true;
    return res.status(201).json(payload);
  } catch (err) {
    console.error('Google auth error:', err);
    res.status(500).json({ success: false, error: `Google sign-in failed: ${err.message}` });
  }
});

app.post(['/auth/register', '/api/auth/register', '/register', '/api/register'], async (req, res) => {
  try {
    const name = String(req.body?.name || req.body?.fullName || req.body?.full_name || '').trim();
    const phone = normalizePhone(req.body?.phone || req.body?.phoneNumber || req.body?.phone_number);
    const email = req.body?.email ? String(req.body.email).trim().toLowerCase() : null;
    const city = req.body?.city || req.body?.region || req.body?.location
      ? String(req.body.city || req.body.region || req.body.location).trim()
      : null;
    const password = req.body?.password ? String(req.body.password) : '';

    if (!name || (!phone && !email)) {
      return res.status(400).json({ success: false, error: 'Full name and phone number or email are required' });
    }

    const passwordHash = password ? hashPassword(password) : null;

    if (phone) {
      const existingPhone = await pool.query('SELECT * FROM users WHERE phone = $1 LIMIT 1', [phone]);
      if (existingPhone.rows.length > 0) {
        const updated = await pool.query(
          `UPDATE users
           SET name = $1,
               city = COALESCE($2, city),
               email = COALESCE($3, email),
               password_hash = COALESCE($4, password_hash)
           WHERE id = $5
           RETURNING *`,
          [name, city, email, passwordHash, existingPhone.rows[0].id]
        );
        return res.status(200).json(buildAuthPayload(updated.rows[0]));
      }
    }

    const newUser = await insertUserDynamic({ name, phone, email, city, passwordHash });
    const payload = buildAuthPayload(newUser);
    payload.isNewUser = true;
    res.status(201).json(payload);
  } catch (err) {
    if (err.code === '23505') {
      return res.status(409).json({ success: false, error: 'Phone or email already registered' });
    }
    console.error('Register error:', err);
    res.status(500).json({ success: false, error: `Registration failed: ${err.message}` });
  }
});

app.post(['/auth/login', '/api/auth/login', '/login', '/api/login'], async (req, res) => {
  try {
    const rawIdentifier = String(
      req.body?.identifier || req.body?.phone || req.body?.phoneNumber || req.body?.email || ''
    ).trim();
    const password = req.body?.password ? String(req.body.password) : '';

    if (!rawIdentifier) {
      return res.status(400).json({ success: false, error: 'Phone number or email is required' });
    }

    const normalizedPhone = normalizePhone(rawIdentifier);
    const result = await pool.query(
      'SELECT * FROM users WHERE phone = $1 OR phone = $2 OR LOWER(email) = LOWER($1) LIMIT 1',
      [rawIdentifier, normalizedPhone]
    );

    if (result.rows.length === 0) {
      return res.status(404).json({
        success: false,
        needsRegistration: true,
        isNewUser: true,
        error: 'Account not found'
      });
    }

    const userRow = result.rows[0];
    if (password && userRow.password_hash) {
      const valid = verifyPassword(password, userRow.password_hash);
      if (!valid) {
        return res.status(401).json({ success: false, error: 'Invalid credentials' });
      }
    }

    res.json(buildAuthPayload(userRow));
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ success: false, error: `Login failed: ${err.message}` });
  }
});

app.get(['/auth/me', '/api/auth/me', '/users/me', '/api/users/me'], authenticateToken, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT id, name, phone, email, city, role, created_at FROM users WHERE id = $1',
      [req.user.id]
    );
    if (result.rows.length === 0) {
      return res.status(404).json({ success: false, error: 'User not found' });
    }
    res.json({ success: true, user: result.rows[0] });
  } catch (err) {
    console.error('GET /auth/me error:', err);
    res.status(500).json({ success: false, error: 'Failed to load profile' });
  }
});

app.put(['/auth/profile', '/api/auth/profile', '/users/me', '/api/users/me'], authenticateToken, async (req, res) => {
  try {
    const name = String(req.body?.name || req.body?.fullName || '').trim();
    const phone = normalizePhone(req.body?.phone || req.body?.phoneNumber);
    const city = req.body?.city ? String(req.body.city).trim() : null;
    if (!name) {
      return res.status(400).json({ success: false, error: 'Name is required' });
    }
    const result = await pool.query(
      `UPDATE users
       SET name = $1, phone = COALESCE($2, phone), city = COALESCE($3, city)
       WHERE id = $4
       RETURNING id, name, phone, email, city, role`,
      [name, phone, city, req.user.id]
    );
    res.json({ success: true, user: result.rows[0] });
  } catch (err) {
    console.error('PUT /auth/profile error:', err);
    res.status(500).json({ success: false, error: 'Failed to update profile' });
  }
});

// ==================== CATEGORIES ====================

app.get(['/categories', '/api/categories'], async (_req, res) => {
  try {
    const result = await pool.query('SELECT id, name FROM categories ORDER BY id ASC');
    res.json({ success: true, categories: result.rows });
  } catch (err) {
    console.error('GET /categories error:', err);
    res.status(500).json({ success: false, error: 'Failed to load categories' });
  }
});

// ==================== ADVERTISEMENTS ====================

app.get(['/ads', '/api/ads', '/advertisements', '/api/advertisements'], async (_req, res) => {
  try {
    const result = await pool.query(`
      SELECT a.*,
             COALESCE(a.status, 'active') AS status,
             COALESCE(u.name, 'Seller') AS seller_name,
             COALESCE(u.phone, '') AS seller_phone,
             COALESCE(c.name, a.category, '') AS category_name
      FROM advertisements a
      LEFT JOIN users u ON u.id = a.user_id
      LEFT JOIN categories c ON c.id = a.category_id
      WHERE LOWER(COALESCE(NULLIF(TRIM(a.status), ''), 'active')) NOT IN ('under_review', 'deleted', 'rejected', 'hidden')
      ORDER BY a.created_at DESC
    `);
    const formatted = result.rows.map(formatAdRow);
    res.json({
      success: true,
      advertisements: formatted,
      ads: formatted
    });
  } catch (err) {
    console.error('GET /ads error:', err);
    res.status(500).json({ success: false, error: `Failed to load advertisements: ${err.message}` });
  }
});

app.get(['/ads/my', '/api/ads/my'], authenticateToken, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT a.*,
             COALESCE(a.status, 'active') AS status,
             COALESCE(u.name, 'Seller') AS seller_name,
             COALESCE(u.phone, '') AS seller_phone,
             COALESCE(c.name, a.category, '') AS category_name
      FROM advertisements a
      LEFT JOIN users u ON u.id = a.user_id
      LEFT JOIN categories c ON c.id = a.category_id
      WHERE a.user_id = $1
      ORDER BY a.created_at DESC
    `, [req.user.id]);
    const formatted = result.rows.map(formatAdRow);
    res.json({
      success: true,
      advertisements: formatted,
      ads: formatted
    });
  } catch (err) {
    console.error('GET /ads/my error:', err);
    res.status(500).json({ success: false, error: `Failed to load your advertisements: ${err.message}` });
  }
});

app.get(['/ads/:id', '/api/ads/:id'], async (req, res) => {
  try {
    const adId = Number(req.params.id);
    if (!Number.isInteger(adId) || adId <= 0) {
      return res.status(400).json({ success: false, error: 'Invalid advertisement ID' });
    }
    const result = await pool.query(`
      SELECT a.*,
             COALESCE(a.status, 'active') AS status,
             COALESCE(u.name, 'Seller') AS seller_name,
             COALESCE(u.phone, '') AS seller_phone,
             COALESCE(c.name, a.category, '') AS category_name
      FROM advertisements a
      LEFT JOIN users u ON u.id = a.user_id
      LEFT JOIN categories c ON c.id = a.category_id
      WHERE a.id = $1
    `, [adId]);
    if (result.rows.length === 0) {
      return res.status(404).json({ success: false, error: 'Advertisement not found' });
    }
    res.json({ success: true, advertisement: formatAdRow(result.rows[0]) });
  } catch (err) {
    console.error('GET /ads/:id error:', err);
    res.status(500).json({ success: false, error: 'Failed to load advertisement' });
  }
});

app.post(['/ads', '/api/ads'], authenticateToken, async (req, res) => {
  try {
    const title = String(req.body?.title || '').trim();
    const description = String(req.body?.description || '').trim();
    const price = Number(req.body?.price ?? req.body?.price_etb ?? req.body?.priceEtb ?? 0);
    const location = req.body?.location ? String(req.body.location).trim() : null;
    const fuelType = req.body?.fuelType || req.body?.fuel_type || null;
    const mileage = req.body?.mileage ? String(req.body.mileage).trim() : null;

    if (!title || Number.isNaN(price) || price < 0) {
      return res.status(400).json({ success: false, error: 'Valid title and price are required' });
    }

    let categoryId = null;
    let categoryName = typeof req.body?.category === 'string' ? req.body.category.trim() : null;
    if (req.body?.category_id || req.body?.categoryId) {
      categoryId = Number(req.body.category_id ?? req.body.categoryId);
    } else if (categoryName) {
      const catRes = await pool.query(
        'SELECT id, name FROM categories WHERE LOWER(name) = LOWER($1) LIMIT 1',
        [categoryName]
      );
      if (catRes.rows.length > 0) {
        categoryId = catRes.rows[0].id;
        categoryName = catRes.rows[0].name;
      }
    }

    const imageUrl = resolveAdImage(req);

    const userRes = await pool.query('SELECT name, phone FROM users WHERE id = $1 LIMIT 1', [req.user.id]);
    const sellerRow = userRes.rows[0] || {};

    const cols = await getTableColumns('advertisements');
    const fields = [];
    const values = [];
    const add = (colName, val) => {
      if (cols[colName] && val !== undefined) {
        fields.push(colName);
        values.push(val);
      }
    };

    add('user_id', req.user.id);
    if (cols.seller_id) add('seller_id', req.user.id);
    if (cols.seller_name) add('seller_name', sellerRow.name || 'Seller');
    if (cols.seller_phone) add('seller_phone', sellerRow.phone || '');
    add('category_id', categoryId);
    if (cols.category) add('category', categoryName || 'Other');
    add('title', title);
    add('description', description);
    add('price', price);
    if (cols.price_etb) add('price_etb', price);
    add('image_url', imageUrl);
    add('location', location);
    if (cols.fuel_type && fuelType) add('fuel_type', String(fuelType));
    if (cols.mileage && mileage) add('mileage', mileage);
    add('status', 'active');

    const placeholders = values.map((_, i) => `$${i + 1}`).join(', ');
    const inserted = await pool.query(
      `INSERT INTO advertisements (${fields.join(', ')}) VALUES (${placeholders}) RETURNING id`,
      values
    );

    const joined = await pool.query(`
      SELECT a.*,
             COALESCE(a.status, 'active') AS status,
             COALESCE(u.name, 'Seller') AS seller_name,
             COALESCE(u.phone, '') AS seller_phone,
             COALESCE(c.name, a.category, '') AS category_name
      FROM advertisements a
      LEFT JOIN users u ON u.id = a.user_id
      LEFT JOIN categories c ON c.id = a.category_id
      WHERE a.id = $1
    `, [inserted.rows[0].id]);

    res.status(201).json({ success: true, advertisement: formatAdRow(joined.rows[0]) });
  } catch (err) {
    console.error('POST /ads error:', err);
    res.status(500).json({ success: false, error: `Failed to create advertisement: ${err.message}` });
  }
});

app.put(['/ads/:id', '/api/ads/:id'], authenticateToken, async (req, res) => {
  try {
    const adId = Number(req.params.id);
    if (!Number.isInteger(adId) || adId <= 0) {
      return res.status(400).json({ success: false, error: 'Invalid advertisement ID' });
    }

    const existing = await pool.query('SELECT * FROM advertisements WHERE id = $1', [adId]);
    if (existing.rows.length === 0) {
      return res.status(404).json({ success: false, error: 'Advertisement not found' });
    }

    const ad = existing.rows[0];
    if (Number(ad.user_id) !== Number(req.user.id)) {
      return res.status(403).json({ success: false, error: 'Only the ad owner can edit this ad' });
    }

    const title = typeof req.body?.title === 'string' ? req.body.title.trim() : ad.title;
    const description = typeof req.body?.description === 'string' ? req.body.description.trim() : ad.description;
    const parsedPrice = req.body?.price !== undefined ? Number(req.body.price) : Number(ad.price);
    const updatedImageUrl = resolveAdImage(req) || ad.image_url;

    if (!title || Number.isNaN(parsedPrice) || parsedPrice < 0) {
      return res.status(400).json({ success: false, error: 'Valid title and price are required' });
    }

    let categoryId = ad.category_id;
    if (req.body?.category_id !== undefined) {
      categoryId = req.body.category_id === null ? null : Number(req.body.category_id);
    } else if (typeof req.body?.category === 'string') {
      const catName = req.body.category.trim();
      if (!catName) {
        categoryId = null;
      } else {
        const catRes = await pool.query(
          'SELECT id FROM categories WHERE LOWER(name) = LOWER($1) LIMIT 1',
          [catName]
        );
        if (catRes.rows.length > 0) categoryId = catRes.rows[0].id;
      }
    }

    await pool.query(
      `UPDATE advertisements
       SET title = $1, price = $2, description = $3, category_id = $4, image_url = $5, updated_at = NOW()
       WHERE id = $6`,
      [title, parsedPrice, description, categoryId, updatedImageUrl, adId]
    );

    const joined = await pool.query(`
      SELECT a.*,
             COALESCE(a.status, 'active') AS status,
             COALESCE(u.name, 'Seller') AS seller_name,
             COALESCE(u.phone, '') AS seller_phone,
             COALESCE(c.name, a.category, '') AS category_name
      FROM advertisements a
      LEFT JOIN users u ON u.id = a.user_id
      LEFT JOIN categories c ON c.id = a.category_id
      WHERE a.id = $1
    `, [adId]);

    res.json({ success: true, advertisement: formatAdRow(joined.rows[0]) });
  } catch (err) {
    console.error('PUT /ads/:id error:', err);
    res.status(500).json({ success: false, error: 'Failed to update advertisement' });
  }
});

app.patch(['/ads/:id/status', '/api/ads/:id/status'], authenticateToken, async (req, res) => {
  try {
    const adId = Number(req.params.id);
    if (!Number.isInteger(adId) || adId <= 0) {
      return res.status(400).json({ success: false, error: 'Invalid advertisement ID' });
    }

    const existing = await pool.query('SELECT * FROM advertisements WHERE id = $1', [adId]);
    if (existing.rows.length === 0) {
      return res.status(404).json({ success: false, error: 'Advertisement not found' });
    }

    const ad = existing.rows[0];
    if (Number(ad.user_id) !== Number(req.user.id)) {
      return res.status(403).json({ success: false, error: 'Only the ad owner can change status' });
    }

    const requested = typeof req.body?.status === 'string' ? req.body.status.trim().toLowerCase() : null;
    const nextStatus =
      requested === 'active' || requested === 'sold'
        ? requested
        : (String(ad.status || 'active').toLowerCase() === 'sold' ? 'active' : 'sold');

    const updated = await pool.query(
      `UPDATE advertisements
       SET status = $1, updated_at = NOW()
       WHERE id = $2
       RETURNING *`,
      [nextStatus, adId]
    );

    res.json({ success: true, advertisement: formatAdRow(updated.rows[0]) });
  } catch (err) {
    console.error('PATCH /ads/:id/status error:', err);
    res.status(500).json({ success: false, error: 'Failed to update advertisement status' });
  }
});

app.post(['/ads/:id/repost', '/api/ads/:id/repost'], authenticateToken, async (req, res) => {
  try {
    const adId = Number(req.params.id);
    if (!Number.isInteger(adId) || adId <= 0) {
      return res.status(400).json({ success: false, error: 'Invalid advertisement ID' });
    }

    const existing = await pool.query('SELECT * FROM advertisements WHERE id = $1', [adId]);
    if (existing.rows.length === 0) {
      return res.status(404).json({ success: false, error: 'Advertisement not found' });
    }
    if (Number(existing.rows[0].user_id) !== Number(req.user.id)) {
      return res.status(403).json({ success: false, error: 'Only the ad owner can repost this ad' });
    }

    const updated = await pool.query(
      `UPDATE advertisements
       SET status = 'active', created_at = NOW(), updated_at = NOW()
       WHERE id = $1
       RETURNING *`,
      [adId]
    );

    res.json({ success: true, advertisement: formatAdRow(updated.rows[0]) });
  } catch (err) {
    console.error('POST /ads/:id/repost error:', err);
    res.status(500).json({ success: false, error: 'Failed to repost advertisement' });
  }
});

app.delete(['/ads/:id', '/api/ads/:id'], authenticateToken, async (req, res) => {
  try {
    const adId = Number(req.params.id);
    if (!Number.isInteger(adId) || adId <= 0) {
      return res.status(400).json({ success: false, error: 'Invalid advertisement ID' });
    }

    const existing = await pool.query('SELECT id, user_id FROM advertisements WHERE id = $1', [adId]);
    if (existing.rows.length === 0) {
      return res.status(404).json({ success: false, error: 'Advertisement not found' });
    }

    const isOwner = Number(existing.rows[0].user_id) === Number(req.user.id);
    const isAdmin = req.user.role === 'admin';
    if (!isOwner && !isAdmin) {
      return res.status(403).json({ success: false, error: 'Only the ad owner can delete this ad' });
    }

    await pool.query('DELETE FROM advertisements WHERE id = $1', [adId]);
    res.json({ success: true, message: 'Advertisement deleted' });
  } catch (err) {
    console.error('DELETE /ads/:id error:', err);
    res.status(500).json({ success: false, error: 'Failed to delete advertisement' });
  }
});

app.post(['/ads/:id/report', '/api/ads/:id/report'], authenticateToken, async (req, res) => {
  try {
    const adId = Number(req.params.id);
    const reporterId = Number(req.user.id);
    const reason = String(req.body?.reason || '').trim();
    const details = typeof req.body?.details === 'string' ? req.body.details.trim() : '';

    if (!Number.isInteger(adId) || adId <= 0 || !reason) {
      return res.status(400).json({ success: false, error: 'Valid advertisement ID and reason are required' });
    }

    const adRes = await pool.query('SELECT id, user_id FROM advertisements WHERE id = $1', [adId]);
    if (adRes.rows.length === 0) {
      return res.status(404).json({ success: false, error: 'Advertisement not found' });
    }
    if (Number(adRes.rows[0].user_id) === reporterId) {
      return res.status(403).json({ success: false, error: 'You cannot report your own advertisement' });
    }

    const dupCheck = await pool.query(
      `SELECT id FROM ad_reports
       WHERE advertisement_id = $1 AND reporter_id = $2 AND status = 'pending'
       LIMIT 1`,
      [adId, reporterId]
    );
    if (dupCheck.rows.length > 0) {
      return res.status(409).json({ success: false, error: 'You already have a pending report for this ad' });
    }

    await pool.query(
      `INSERT INTO ad_reports (advertisement_id, reporter_id, reason, details, status)
       VALUES ($1, $2, $3, $4, 'pending')`,
      [adId, reporterId, reason, details]
    );

    const countRes = await pool.query(
      `SELECT COUNT(DISTINCT reporter_id)::int AS pending_count
       FROM ad_reports
       WHERE advertisement_id = $1 AND status = 'pending'`,
      [adId]
    );

    const pendingCount = countRes.rows[0]?.pending_count || 0;
    if (pendingCount >= 3) {
      await pool.query(`UPDATE advertisements SET status = 'under_review' WHERE id = $1`, [adId]);
    }

    res.status(201).json({
      success: true,
      pendingReportCount: pendingCount,
      autoHidden: pendingCount >= 3
    });
  } catch (err) {
    console.error('POST /ads/:id/report error:', err);
    res.status(500).json({ success: false, error: 'Failed to submit report' });
  }
});

// ==================== MESSAGES / CHAT ====================

app.get(['/messages', '/api/messages'], authenticateToken, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT m.*,
             s.name AS sender_name,
             r.name AS receiver_name,
             a.title AS ad_title
      FROM messages m
      LEFT JOIN users s ON s.id = m.sender_id
      LEFT JOIN users r ON r.id = m.receiver_id
      LEFT JOIN advertisements a ON a.id = m.advertisement_id
      WHERE m.sender_id = $1 OR m.receiver_id = $1
      ORDER BY m.created_at DESC
    `, [req.user.id]);
    res.json({ success: true, messages: result.rows });
  } catch (err) {
    console.error('GET /messages error:', err);
    res.status(500).json({ success: false, error: 'Failed to load messages' });
  }
});

app.post(['/messages', '/api/messages'], authenticateToken, async (req, res) => {
  try {
    const receiverId = Number(req.body?.receiver_id ?? req.body?.receiverId);
    const adId = req.body?.advertisement_id ?? req.body?.adId ?? null;
    const content = String(req.body?.content || req.body?.message || '').trim();

    if (!Number.isInteger(receiverId) || receiverId <= 0 || !content) {
      return res.status(400).json({ success: false, error: 'Receiver and message content are required' });
    }
    if (receiverId === Number(req.user.id)) {
      return res.status(400).json({ success: false, error: 'You cannot message yourself' });
    }

    const inserted = await pool.query(
      `INSERT INTO messages (advertisement_id, sender_id, receiver_id, content)
       VALUES ($1, $2, $3, $4)
       RETURNING *`,
      [adId ? Number(adId) : null, req.user.id, receiverId, content]
    );
    res.status(201).json({ success: true, message: inserted.rows[0] });
  } catch (err) {
    console.error('POST /messages error:', err);
    res.status(500).json({ success: false, error: 'Failed to send message' });
  }
});

// 404 Fallback
app.use((req, res) => {
  console.warn(`404 Not Found: ${req.method} ${req.originalUrl}`);
  res.status(404).json({ success: false, error: `Endpoint not found: ${req.method} ${req.originalUrl}` });
});

initDb()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Liyu Gebeya server running on port ${PORT}`);
    });
  })
  .catch((err) => {
    console.error('Failed to initialize database:', err);
    process.exit(1);
  });
