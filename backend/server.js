const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
require("dotenv").config();

const app = express();
const PORT = process.env.PORT || 3000;
const AUTH_SECRET =
  process.env.JWT_SECRET ||
  process.env.DATABASE_URL ||
  "liyu-gebeya-fallback-secret-change-in-env";

app.use(cors());
app.use(express.json({ limit: "1mb" }));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  connectionTimeoutMillis: 10000,
  ssl: process.env.DATABASE_URL ? { rejectUnauthorized: false } : false
});

pool.on("error", (err) => console.error("PostgreSQL error:", err.message));

function signAuthToken(userId) {
  const payload = Buffer.from(
    JSON.stringify({ sub: String(userId), exp: Date.now() + 30 * 86400 * 1000 })
  ).toString("base64url");
  const sig = crypto.createHmac("sha256", AUTH_SECRET).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

function verifyAuthToken(token) {
  if (!token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expected = crypto.createHmac("sha256", AUTH_SECRET).update(payload).digest("base64url");
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    return data.sub && Date.now() <= Number(data.exp) ? String(data.sub) : null;
  } catch {
    return null;
  }
}

function requireAuth(req, res, next) {
  const h = req.headers.authorization || "";
  const token = h.startsWith("Bearer ") ? h.slice(7).trim() : null;
  const userId = verifyAuthToken(token);
  if (!userId) return res.status(401).json({ success: false, message: "Unauthorized" });
  req.userId = userId;
  next();
}

const buckets = new Map();
function rateLimit(max, ms) {
  return (req, res, next) => {
    const key = `${req.ip}:${req.path}`;
    const now = Date.now();
    const entry = buckets.get(key);
    if (!entry || now > entry.resetAt) {
      buckets.set(key, { count: 1, resetAt: now + ms });
      return next();
    }
    if (entry.count >= max) return res.status(429).json({ success: false, message: "Too many requests" });
    entry.count += 1;
    next();
  };
}

async function createNotification(db, { userId, type, title, body, referenceId = null }) {
  await db.query(
    `INSERT INTO notifications (user_id, type, title, body, reference_id) VALUES ($1, $2, $3, $4, $5)`,
    [userId, type, title, body, referenceId]
  );
}

async function initializeDatabase() {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const schema = fs.readFileSync(path.join(__dirname, "schema.sql"), "utf8");
    await client.query(schema);

    await client.query(`
      ALTER TABLE users
        ADD COLUMN IF NOT EXISTS google_id TEXT,
        ADD COLUMN IF NOT EXISTS full_name VARCHAR(150),
        ADD COLUMN IF NOT EXISTS display_name VARCHAR(150),
        ADD COLUMN IF NOT EXISTS phone_number VARCHAR(30),
        ADD COLUMN IF NOT EXISTS email VARCHAR(255),
        ADD COLUMN IF NOT EXISTS city VARCHAR(100) DEFAULT 'Addis Ababa',
        ADD COLUMN IF NOT EXISTS profile_image TEXT,
        ADD COLUMN IF NOT EXISTS auth_provider VARCHAR(30) NOT NULL DEFAULT 'google',
        ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW(),
        ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT NOW();
    `);

    await client.query(`
      ALTER TABLE advertisements
        ADD COLUMN IF NOT EXISTS attributes JSONB DEFAULT '{}'::jsonb,
        ADD COLUMN IF NOT EXISTS is_sponsored BOOLEAN DEFAULT FALSE,
        ADD COLUMN IF NOT EXISTS sponsored_until TIMESTAMPTZ,
        ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW(),
        ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT NOW();
    `);

    await client.query(`
      DO $$
      BEGIN
        IF EXISTS (
          SELECT 1 FROM information_schema.columns
          WHERE table_schema = current_schema() AND table_name = 'users' AND column_name = 'password_hash'
        ) THEN
          ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL;
        END IF;

        IF EXISTS (
          SELECT 1 FROM information_schema.columns
          WHERE table_schema = current_schema() AND table_name = 'users' AND column_name = 'phone_number'
        ) THEN
          ALTER TABLE users ALTER COLUMN phone_number DROP NOT NULL;
        END IF;

        IF EXISTS (
          SELECT 1 FROM information_schema.columns
          WHERE table_schema = current_schema() AND table_name = 'users' AND column_name = 'display_name'
        ) THEN
          ALTER TABLE users ALTER COLUMN display_name DROP NOT NULL;
          ALTER TABLE users ALTER COLUMN display_name SET DEFAULT 'Liyu User';
        END IF;
      END $$;
    `);

    await client.query(`
      UPDATE users
      SET display_name = COALESCE(NULLIF(full_name, ''), NULLIF(phone_number, ''), SPLIT_PART(email, '@', 1), 'Liyu User')
      WHERE display_name IS NULL;
    `);

    await client.query(`
      CREATE UNIQUE INDEX IF NOT EXISTS idx_users_google_id ON users(google_id);
      CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email);
    `);

    await client.query("COMMIT");
    console.log("LIYU GEBEYA database initialized successfully.");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

app.get("/", (req, res) => res.json({ success: true, message: "Welcome to LIYU GEBEYA API" }));
app.get("/health", (req, res) => res.json({ success: true, status: "Backend is running", version: "v6-admin-board" }));

app.get("/db-health", async (req, res) => {
  try {
    const r = await pool.query("SELECT NOW() AS database_time");
    res.json({ success: true, status: "PostgreSQL connected", databaseTime: r.rows[0].database_time });
  } catch (e) {
    res.status(500).json({ success: false, status: "Database connection failed" });
  }
});

app.get("/db-counts", async (req, res) => {
  try {
    const r = await pool.query(`
      SELECT
        (SELECT COUNT(*) FROM users) AS users,
        (SELECT COUNT(*) FROM advertisements) AS advertisements,
        (SELECT COUNT(*) FROM advertisement_images) AS images,
        (SELECT COUNT(*) FROM messages) AS messages,
        (SELECT COUNT(*) FROM reports) AS reports,
        (SELECT COUNT(*) FROM notifications) AS notifications
    `);
    res.json({ success: true, counts: r.rows[0] });
  } catch (e) {
    res.status(500).json({ success: false, message: "Could not count records" });
  }
});

app.post("/auth/google", rateLimit(20, 60000), async (req, res) => {
  const body = req.body || {};
  const rawEmail = body.email || body.userEmail;
  const rawGoogleId = body.googleId || body.google_id || body.uid || body.sub || body.id;

  if (!rawEmail) {
    return res.status(400).json({
      success: false,
      message: `Email is required (received keys: ${Object.keys(body).join(", ") || "none"})`
    });
  }

  const normalizedEmail = String(rawEmail).trim().toLowerCase();
  const normalizedGoogleId = rawGoogleId ? String(rawGoogleId).trim() : `google_${normalizedEmail}`;
  const rawName = body.fullName || body.full_name || body.displayName || body.display_name || body.name;
  const cleanName =
    rawName && String(rawName).trim()
      ? String(rawName).trim()
      : normalizedEmail.split("@")[0] || "Liyu User";
  const rawPhoto = body.profileImage || body.profile_image || body.photoURL || body.photoUrl || body.avatar;
  const cleanPhoto = rawPhoto && String(rawPhoto).trim() ? String(rawPhoto).trim() : null;
  const cleanCity = body.city && String(body.city).trim() ? String(body.city).trim() : "Addis Ababa";

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const existing = await client.query(
      `SELECT id FROM users WHERE google_id = $1 OR LOWER(email) = $2 LIMIT 1`,
      [normalizedGoogleId, normalizedEmail]
    );
    let userRes;
    if (existing.rows.length > 0) {
      userRes = await client.query(
        `UPDATE users
         SET google_id = COALESCE(google_id, $1),
             email = COALESCE(email, $2),
             full_name = COALESCE($3, full_name),
             display_name = COALESCE($4, display_name, 'Liyu User'),
             profile_image = COALESCE($5, profile_image),
             updated_at = NOW()
         WHERE id = $6
         RETURNING id, google_id, full_name, display_name, phone_number, email, city, profile_image, auth_provider`,
        [normalizedGoogleId, normalizedEmail, cleanName, cleanName, cleanPhoto, existing.rows[0].id]
      );
    } else {
      userRes = await client.query(
        `INSERT INTO users (google_id, email, full_name, display_name, profile_image, city, auth_provider)
         VALUES ($1, $2, $3, $4, $5, $6, 'google')
         RETURNING id, google_id, full_name, display_name, phone_number, email, city, profile_image, auth_provider`,
        [normalizedGoogleId, normalizedEmail, cleanName, cleanName, cleanPhoto, cleanCity]
      );
    }
    const user = userRes.rows[0];
    await client.query(`INSERT INTO wallets (user_id, balance_etb) VALUES ($1, 0.00) ON CONFLICT (user_id) DO NOTHING`, [user.id]);
    await client.query("COMMIT");
    res.json({ success: true, token: signAuthToken(user.id), user });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Google auth error:", error.message);
    res.status(500).json({ success: false, message: `Authentication failed: ${error.message}` });
  } finally {
    client.release();
  }
});

app.post("/auth/phone", rateLimit(20, 60000), async (req, res) => {
  const { phoneNumber, fullName, displayName, email, city } = req.body || {};
  if (!phoneNumber || String(phoneNumber).trim().length < 7) {
    return res.status(400).json({ success: false, message: "Valid phoneNumber is required" });
  }
  const normalizedPhone = String(phoneNumber).trim();
  const rawName = fullName || displayName;
  const fallbackName = `User ${normalizedPhone.slice(-4)}`;
  const cleanName = rawName && String(rawName).trim() ? String(rawName).trim() : fallbackName;
  const cleanEmail = email && String(email).trim() ? String(email).trim().toLowerCase() : null;
  const cleanCity = city && String(city).trim() ? String(city).trim() : "Addis Ababa";

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const existing = cleanEmail
      ? await client.query(
          `SELECT id FROM users WHERE phone_number = $1 OR LOWER(email) = $2 LIMIT 1`,
          [normalizedPhone, cleanEmail]
        )
      : await client.query(
          `SELECT id FROM users WHERE phone_number = $1 LIMIT 1`,
          [normalizedPhone]
        );

    let userRes;
    if (existing.rows.length > 0) {
      userRes = await client.query(
        `UPDATE users
         SET phone_number = $1,
             full_name = COALESCE($2, full_name),
             display_name = COALESCE($3, display_name, $4),
             email = COALESCE($5, email),
             city = COALESCE($6, city),
             updated_at = NOW()
         WHERE id = $7
         RETURNING id, google_id, full_name, display_name, phone_number, email, city, profile_image, auth_provider`,
        [normalizedPhone, rawName ? cleanName : null, rawName ? cleanName : null, fallbackName, cleanEmail, cleanCity, existing.rows[0].id]
      );
    } else {
      userRes = await client.query(
        `INSERT INTO users (phone_number, full_name, display_name, email, city, auth_provider)
         VALUES ($1, $2, $3, $4, $5, 'phone')
         RETURNING id, google_id, full_name, display_name, phone_number, email, city, profile_image, auth_provider`,
        [normalizedPhone, cleanName, cleanName, cleanEmail, cleanCity]
      );
    }
    const user = userRes.rows[0];
    await client.query(`INSERT INTO wallets (user_id, balance_etb) VALUES ($1, 0.00) ON CONFLICT (user_id) DO NOTHING`, [user.id]);
    await client.query("COMMIT");
    res.json({ success: true, token: signAuthToken(user.id), user });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Phone auth error:", error.message);
    res.status(500).json({ success: false, message: `Authentication failed: ${error.message}` });
  } finally {
    client.release();
  }
});

app.get("/users/me", requireAuth, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT id, google_id, full_name, display_name, phone_number, email, city, profile_image, auth_provider, created_at FROM users WHERE id = $1`,
      [req.userId]
    );
    if (r.rows.length === 0) return res.status(404).json({ success: false, message: "User not found" });
    res.json({ success: true, user: r.rows[0] });
  } catch (e) {
    res.status(500).json({ success: false, message: "Could not fetch profile" });
  }
});

async function handleUpdateUserProfile(req, res) {
  const targetId = req.params.id ? String(req.params.id) : String(req.userId);
  if (targetId !== "me" && targetId !== String(req.userId)) {
    return res.status(403).json({ success: false, message: "Access denied" });
  }

  const body = req.body || {};
  const rawName = body.fullName || body.full_name || body.displayName || body.display_name || body.name;
  const cleanName = rawName && String(rawName).trim() ? String(rawName).trim().slice(0, 150) : null;
  const cleanCity = body.city && String(body.city).trim() ? String(body.city).trim().slice(0, 100) : null;

  if (!cleanName && !cleanCity) {
    return res.status(400).json({ success: false, message: "No profile fields provided" });
  }

  try {
    const r = await pool.query(
      `UPDATE users
       SET full_name = COALESCE($1, full_name),
           display_name = COALESCE($1, display_name),
           city = COALESCE($2, city),
           updated_at = NOW()
       WHERE id = $3
       RETURNING id, google_id, full_name, display_name, phone_number, email, city, profile_image, auth_provider`,
      [cleanName, cleanCity, req.userId]
    );
    if (r.rows.length === 0) return res.status(404).json({ success: false, message: "User not found" });
    res.json({ success: true, user: r.rows[0] });
  } catch (e) {
    console.error("Update user profile error:", e.message);
    res.status(500).json({ success: false, message: "Could not update profile" });
  }
}

app.patch("/users/me", requireAuth, handleUpdateUserProfile);
app.patch("/users/:id", requireAuth, handleUpdateUserProfile);
app.put("/users/:id", requireAuth, handleUpdateUserProfile);

app.get("/categories", async (req, res) => {
  try {
    const r = await pool.query(`SELECT id, name, icon, display_order FROM categories WHERE is_visible = TRUE ORDER BY display_order ASC, id ASC`);
    res.json({ success: true, categories: r.rows });
  } catch (e) {
    res.status(500).json({ success: false, message: "Could not load categories" });
  }
});

app.get("/ads", async (req, res) => {
  const { categoryId, q, limit = 30, offset = 0 } = req.query;
  const params = [];
  const filters = ["a.status = 'active'"];
  if (categoryId) {
    params.push(Number(categoryId));
    filters.push(`a.category_id = $${params.length}`);
  }
  if (q && String(q).trim()) {
    params.push(`%${String(q).trim()}%`);
    filters.push(`(a.title ILIKE $${params.length} OR a.description ILIKE $${params.length} OR a.location ILIKE $${params.length})`);
  }
  params.push(Math.min(Number(limit) || 30, 100));
  const limitIdx = params.length;
  params.push(Math.max(Number(offset) || 0, 0));
  const offsetIdx = params.length;

  try {
    const r = await pool.query(
      `SELECT a.id, a.user_id, a.category_id, c.name AS category_name, a.title, a.description, a.price, a.currency, a.location,
              a.attributes, a.is_sponsored, a.created_at, COALESCE(u.full_name, u.display_name) AS seller_name, u.phone_number AS seller_phone,
              COALESCE((SELECT json_agg(ai.image_url ORDER BY ai.display_order ASC) FROM advertisement_images ai WHERE ai.advertisement_id = a.id), '[]'::json) AS images
       FROM advertisements a
       LEFT JOIN categories c ON c.id = a.category_id
       LEFT JOIN users u ON u.id = a.user_id
       WHERE ${filters.join(" AND ")}
       ORDER BY a.is_sponsored DESC, a.created_at DESC
       LIMIT $${limitIdx} OFFSET $${offsetIdx}`,
      params
    );
    res.json({ success: true, advertisements: r.rows });
  } catch (e) {
    res.status(500).json({ success: false, message: "Could not load advertisements" });
  }
});

app.get(["/ads/my", "/advertisements/my"], requireAuth, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT a.id, a.user_id, a.category_id, c.name AS category_name, a.title, a.description, a.price, a.currency, a.location,
              a.attributes, a.is_sponsored, a.created_at, COALESCE(u.full_name, u.display_name) AS seller_name, u.phone_number AS seller_phone,
              COALESCE((SELECT json_agg(ai.image_url ORDER BY ai.display_order ASC) FROM advertisement_images ai WHERE ai.advertisement_id = a.id), '[]'::json) AS images
       FROM advertisements a
       LEFT JOIN categories c ON c.id = a.category_id
       LEFT JOIN users u ON u.id = a.user_id
       WHERE a.user_id = $1 AND a.status = 'active'
       ORDER BY a.created_at DESC`,
      [req.userId]
    );
    res.json({ success: true, advertisements: r.rows });
  } catch (e) {
    res.status(500).json({ success: false, message: "Could not load user advertisements" });
  }
});

app.get("/users/:id/ads", async (req, res) => {
  const userId = Number(req.params.id);
  if (!Number.isInteger(userId)) return res.status(400).json({ success: false, message: "Invalid user ID" });
  try {
    const r = await pool.query(
      `SELECT a.id, a.user_id, a.category_id, c.name AS category_name, a.title, a.description, a.price, a.currency, a.location,
              a.attributes, a.is_sponsored, a.created_at, COALESCE(u.full_name, u.display_name) AS seller_name, u.phone_number AS seller_phone,
              COALESCE((SELECT json_agg(ai.image_url ORDER BY ai.display_order ASC) FROM advertisement_images ai WHERE ai.advertisement_id = a.id), '[]'::json) AS images
       FROM advertisements a
       LEFT JOIN categories c ON c.id = a.category_id
       LEFT JOIN users u ON u.id = a.user_id
       WHERE a.user_id = $1 AND a.status = 'active'
       ORDER BY a.created_at DESC`,
      [userId]
    );
    res.json({ success: true, advertisements: r.rows });
  } catch (e) {
    res.status(500).json({ success: false, message: "Could not load user advertisements" });
  }
});

app.post("/ads", requireAuth, rateLimit(15, 60000), async (req, res) => {
  const { categoryId, title, description, price, currency = "ETB", location, attributes = {}, images = [] } = req.body || {};
  if (!title || String(title).trim().length < 2) {
    return res.status(400).json({ success: false, message: "Advertisement title is required" });
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const adRes = await client.query(
      `INSERT INTO advertisements (user_id, category_id, title, description, price, currency, location, attributes)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb) RETURNING *`,
      [
        req.userId,
        categoryId ? Number(categoryId) : null,
        String(title).trim(),
        description ? String(description).trim() : null,
        price !== undefined && price !== null ? Number(price) : null,
        String(currency || "ETB").slice(0, 10),
        location ? String(location).trim() : null,
        JSON.stringify(typeof attributes === "object" && attributes !== null ? attributes : {})
      ]
    );
    const ad = adRes.rows[0];
    const cleanImages = Array.isArray(images) ? images.filter((u) => typeof u === "string" && u.trim()).slice(0, 10) : [];
    for (let i = 0; i < cleanImages.length; i += 1) {
      await client.query(`INSERT INTO advertisement_images (advertisement_id, image_url, display_order) VALUES ($1, $2, $3)`, [ad.id, cleanImages[i].trim(), i]);
    }
    await client.query("COMMIT");
    res.status(201).json({ success: true, advertisement: { ...ad, images: cleanImages } });
  } catch (e) {
    await client.query("ROLLBACK");
    res.status(500).json({ success: false, message: "Could not post advertisement" });
  } finally {
    client.release();
  }
});

async function deleteAdCascade(client, adId) {
  await client.query(`DELETE FROM advertisement_images WHERE advertisement_id = $1`, [adId]);
  await client.query(`DELETE FROM saved_advertisements WHERE advertisement_id = $1`, [adId]);
  await client.query(`DELETE FROM reports WHERE advertisement_id = $1`, [adId]);
  await client.query(`DELETE FROM messages WHERE conversation_id IN (SELECT id FROM conversations WHERE advertisement_id = $1)`, [adId]);
  await client.query(`DELETE FROM conversations WHERE advertisement_id = $1`, [adId]);
  await client.query(`DELETE FROM advertisements WHERE id = $1`, [adId]);
}

app.delete(["/ads/:id", "/advertisements/:id"], requireAuth, async (req, res) => {
  const adId = Number(req.params.id);
  if (!Number.isInteger(adId)) return res.status(400).json({ success: false, message: "Invalid advertisement ID" });

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const adRes = await client.query(`SELECT id, user_id FROM advertisements WHERE id = $1 FOR UPDATE`, [adId]);
    if (adRes.rows.length === 0) {
      await client.query("ROLLBACK");
      return res.status(404).json({ success: false, message: "Advertisement not found" });
    }
    if (String(adRes.rows[0].user_id) !== String(req.userId)) {
      await client.query("ROLLBACK");
      return res.status(403).json({ success: false, message: "You can only delete your own advertisement" });
    }
    await deleteAdCascade(client, adId);
    await client.query("COMMIT");
    res.json({ success: true, deletedId: adId });
  } catch (e) {
    await client.query("ROLLBACK");
    res.status(500).json({ success: false, message: "Could not delete advertisement" });
  } finally {
    client.release();
  }
});

async function handleRepostAdvertisement(req, res) {
  const adId = Number(req.params.id);
  if (!Number.isInteger(adId)) return res.status(400).json({ success: false, message: "Invalid advertisement ID" });

  try {
    const adRes = await pool.query(`SELECT id, user_id FROM advertisements WHERE id = $1`, [adId]);
    if (adRes.rows.length === 0) return res.status(404).json({ success: false, message: "Advertisement not found" });
    if (String(adRes.rows[0].user_id) !== String(req.userId)) {
      return res.status(403).json({ success: false, message: "You can only repost your own advertisement" });
    }

    const updated = await pool.query(
      `UPDATE advertisements SET status = 'active', created_at = NOW(), updated_at = NOW() WHERE id = $1 RETURNING *`,
      [adId]
    );
    const imgs = await pool.query(
      `SELECT COALESCE(json_agg(image_url ORDER BY display_order ASC), '[]'::json) AS images FROM advertisement_images WHERE advertisement_id = $1`,
      [adId]
    );
    res.json({ success: true, advertisement: { ...updated.rows[0], images: imgs.rows[0]?.images || [] } });
  } catch (e) {
    res.status(500).json({ success: false, message: "Could not repost advertisement" });
  }
}

app.post(["/ads/:id/repost", "/advertisements/:id/repost"], requireAuth, handleRepostAdvertisement);
app.patch(["/ads/:id", "/advertisements/:id"], requireAuth, handleRepostAdvertisement);
app.put(["/ads/:id", "/advertisements/:id"], requireAuth, handleRepostAdvertisement);

app.post("/ads/:id/save", requireAuth, async (req, res) => {
  const adId = Number(req.params.id);
  if (!Number.isInteger(adId)) return res.status(400).json({ success: false, message: "Invalid ID" });
  try {
    const ex = await pool.query(`SELECT 1 FROM saved_advertisements WHERE user_id = $1 AND advertisement_id = $2`, [req.userId, adId]);
    if (ex.rows.length > 0) {
      await pool.query(`DELETE FROM saved_advertisements WHERE user_id = $1 AND advertisement_id = $2`, [req.userId, adId]);
      return res.json({ success: true, saved: false });
    }
    await pool.query(`INSERT INTO saved_advertisements (user_id, advertisement_id) VALUES ($1, $2)`, [req.userId, adId]);
    res.json({ success: true, saved: true });
  } catch (e) {
    res.status(500).json({ success: false, message: "Could not update saved status" });
  }
});

app.get("/users/me/saved-ads", requireAuth, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT a.id, a.title, a.description, a.price, a.currency, a.location, a.is_sponsored, a.created_at, s.created_at AS saved_at,
              COALESCE((SELECT json_agg(ai.image_url ORDER BY ai.display_order ASC) FROM advertisement_images ai WHERE ai.advertisement_id = a.id), '[]'::json) AS images
       FROM saved_advertisements s JOIN advertisements a ON a.id = s.advertisement_id
       WHERE s.user_id = $1 AND a.status = 'active' ORDER BY s.created_at DESC`,
      [req.userId]
    );
    res.json({ success: true, savedAds: r.rows });
  } catch (e) {
    res.status(500).json({ success: false, message: "Could not load saved advertisements" });
  }
});

app.post("/conversations", requireAuth, rateLimit(30, 60000), async (req, res) => {
  const adId = Number(req.body?.advertisementId);
  if (!Number.isInteger(adId)) return res.status(400).json({ success: false, message: "Valid advertisementId is required" });
  try {
    const adRes = await pool.query(`SELECT id, user_id AS seller_id FROM advertisements WHERE id = $1`, [adId]);
    if (adRes.rows.length === 0) return res.status(404).json({ success: false, message: "Advertisement not found" });
    const sellerId = String(adRes.rows[0].seller_id);
    if (sellerId === String(req.userId)) return res.status(400).json({ success: false, message: "Cannot message your own ad" });
    const convRes = await pool.query(
      `INSERT INTO conversations (advertisement_id, buyer_id, seller_id) VALUES ($1, $2, $3)
       ON CONFLICT (advertisement_id, buyer_id, seller_id) DO UPDATE SET updated_at = NOW() RETURNING *`,
      [adId, req.userId, sellerId]
    );
    res.json({ success: true, conversation: convRes.rows[0] });
  } catch (e) {
    res.status(500).json({ success: false, message: "Could not start conversation" });
  }
});

app.get("/conversations", requireAuth, async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT c.id, c.advertisement_id, a.title AS advertisement_title, c.buyer_id, COALESCE(buyer.full_name, buyer.display_name) AS buyer_name,
              c.seller_id, COALESCE(seller.full_name, seller.display_name) AS seller_name, c.updated_at,
              (SELECT body FROM messages m WHERE m.conversation_id = c.id ORDER BY m.created_at DESC LIMIT 1) AS last_message
       FROM conversations c
       JOIN advertisements a ON a.id = c.advertisement_id
       LEFT JOIN users buyer ON buyer.id = c.buyer_id
       LEFT JOIN users seller ON seller.id = c.seller_id
       WHERE c.buyer_id = $1 OR c.seller_id = $1 ORDER BY c.updated_at DESC`,
      [req.userId]
    );
    res.json({ success: true, conversations: r.rows });
  } catch (e) {
    res.status(500).json({ success: false, message: "Could not load conversations" });
  }
});

app.get("/conversations/:id/messages", requireAuth, async (req, res) => {
  const convId = Number(req.params.id);
  if (!Number.isInteger(convId)) return res.status(400).json({ success: false, message: "Invalid ID" });
  try {
    const c = await pool.query(`SELECT buyer_id, seller_id FROM conversations WHERE id = $1`, [convId]);
    if (c.rows.length === 0) return res.status(404).json({ success: false, message: "Conversation not found" });
    const { buyer_id, seller_id } = c.rows[0];
    if (String(buyer_id) !== String(req.userId) && String(seller_id) !== String(req.userId)) {
      return res.status(403).json({ success: false, message: "Access denied" });
    }
    await pool.query(`UPDATE messages SET is_read = TRUE WHERE conversation_id = $1 AND sender_id <> $2 AND is_read = FALSE`, [convId, req.userId]);
    const msgs = await pool.query(`SELECT id, conversation_id, sender_id, body, is_read, created_at FROM messages WHERE conversation_id = $1 ORDER BY created_at ASC`, [convId]);
    res.json({ success: true, messages: msgs.rows });
  } catch (e) {
    res.status(500).json({ success: false, message: "Could not load messages" });
  }
});

app.post("/conversations/:id/messages", requireAuth, rateLimit(40, 60000), async (req, res) => {
  const convId = Number(req.params.id);
  const body = req.body?.body;
  if (!Number.isInteger(convId) || !body || !String(body).trim()) {
    return res.status(400).json({ success: false, message: "Valid ID and message body required" });
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const c = await client.query(
      `SELECT c.buyer_id, c.seller_id, a.title AS ad_title FROM conversations c JOIN advertisements a ON a.id = c.advertisement_id WHERE c.id = $1`,
      [convId]
    );
    if (c.rows.length === 0) {
      await client.query("ROLLBACK");
      return res.status(404).json({ success: false, message: "Conversation not found" });
    }
    const { buyer_id, seller_id, ad_title } = c.rows[0];
    if (String(buyer_id) !== String(req.userId) && String(seller_id) !== String(req.userId)) {
      await client.query("ROLLBACK");
      return res.status(403).json({ success: false, message: "Access denied" });
    }
    const recipientId = String(buyer_id) === String(req.userId) ? seller_id : buyer_id;
    const msgRes = await client.query(
      `INSERT INTO messages (conversation_id, sender_id, body) VALUES ($1, $2, $3) RETURNING id, conversation_id, sender_id, body, is_read, created_at`,
      [convId, req.userId, String(body).trim().slice(0, 2000)]
    );
    await client.query(`UPDATE conversations SET updated_at = NOW() WHERE id = $1`, [convId]);
    await createNotification(client, {
      userId: recipientId,
      type: "new_message",
      title: `New message about "${ad_title}"`,
      body: String(body).trim().slice(0, 120),
      referenceId: convId
    });
    await client.query("COMMIT");
    res.status(201).json({ success: true, message: msgRes.rows[0] });
  } catch (e) {
    await client.query("ROLLBACK");
    res.status(500).json({ success: false, message: "Could not send message" });
  } finally {
    client.release();
  }
});

app.post("/ads/:id/report", requireAuth, rateLimit(10, 60000), async (req, res) => {
  const adId = Number(req.params.id);
  const { reason, details } = req.body || {};
  if (!Number.isInteger(adId) || !reason || !String(reason).trim()) {
    return res.status(400).json({ success: false, message: "Valid ID and reason required" });
  }
  try {
    const adCheck = await pool.query(`SELECT id FROM advertisements WHERE id = $1`, [adId]);
    if (adCheck.rows.length === 0) return res.status(404).json({ success: false, message: "Advertisement not found" });
    const r = await pool.query(
      `INSERT INTO reports (reporter_id, advertisement_id, reason, details) VALUES ($1, $2, $3, $4)
       ON CONFLICT (reporter_id, advertisement_id) DO UPDATE SET reason = EXCLUDED.reason, details = EXCLUDED.details
       RETURNING id, advertisement_id, reason, status, created_at`,
      [req.userId, adId, String(reason).trim().slice(0, 100), details ? String(details).trim().slice(0, 1000) : null]
    );
    res.status(201).json({ success: true, report: r.rows[0] });
  } catch (e) {
    res.status(500).json({ success: false, message: "Could not submit report" });
  }
});

app.post("/users/me/device-token", requireAuth, async (req, res) => {
  const fcmToken = req.body?.fcmToken;
  if (!fcmToken || !String(fcmToken).trim()) return res.status(400).json({ success: false, message: "fcmToken is required" });
  try {
    await pool.query(
      `INSERT INTO device_tokens (user_id, fcm_token, updated_at) VALUES ($1, $2, NOW()) ON CONFLICT (user_id, fcm_token) DO UPDATE SET updated_at = NOW()`,
      [req.userId, String(fcmToken).trim()]
    );
    res.json({ success: true, message: "Device token registered" });
  } catch (e) {
    res.status(500).json({ success: false, message: "Could not register device token" });
  }
});

app.get("/users/me/notifications", requireAuth, async (req, res) => {
  try {
    const r = await pool.query(`SELECT id, type, title, body, reference_id, is_read, created_at FROM notifications WHERE user_id = $1 ORDER BY created_at DESC LIMIT 50`, [req.userId]);
    res.json({ success: true, notifications: r.rows });
  } catch (e) {
    res.status(500).json({ success: false, message: "Could not load notifications" });
  }
});

app.patch("/notifications/:id/read", requireAuth, async (req, res) => {
  const notifId = Number(req.params.id);
  if (!Number.isInteger(notifId)) return res.status(400).json({ success: false, message: "Invalid ID" });
  try {
    const r = await pool.query(`UPDATE notifications SET is_read = TRUE WHERE id = $1 AND user_id = $2 RETURNING id, is_read`, [notifId, req.userId]);
    if (r.rows.length === 0) return res.status(404).json({ success: false, message: "Notification not found" });
    res.json({ success: true, notification: r.rows[0] });
  } catch (e) {
    res.status(500).json({ success: false, message: "Could not update notification" });
  }
});

app.get("/users/me/wallet", requireAuth, async (req, res) => {
  try {
    await pool.query(`INSERT INTO wallets (user_id, balance_etb) VALUES ($1, 0.00) ON CONFLICT (user_id) DO NOTHING`, [req.userId]);
    const w = await pool.query(`SELECT user_id, balance_etb, updated_at FROM wallets WHERE user_id = $1`, [req.userId]);
    const tx = await pool.query(`SELECT id, amount_etb, type, provider, reference, status, created_at FROM wallet_transactions WHERE user_id = $1 ORDER BY created_at DESC LIMIT 25`, [req.userId]);
    res.json({ success: true, wallet: w.rows[0], transactions: tx.rows });
  } catch (e) {
    res.status(500).json({ success: false, message: "Could not load wallet" });
  }
});

app.post("/ads/:id/sponsor", requireAuth, async (req, res) => {
  const adId = Number(req.params.id);
  const days = Math.min(Math.max(Number(req.body?.days) || 7, 1), 30);
  const totalFeeEtb = Number((days * 50.0).toFixed(2));
  if (!Number.isInteger(adId)) return res.status(400).json({ success: false, message: "Invalid ID" });

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const adRes = await client.query(`SELECT id, user_id, title FROM advertisements WHERE id = $1 FOR UPDATE`, [adId]);
    if (adRes.rows.length === 0) {
      await client.query("ROLLBACK");
      return res.status(404).json({ success: false, message: "Advertisement not found" });
    }
    if (String(adRes.rows[0].user_id) !== String(req.userId)) {
      await client.query("ROLLBACK");
      return res.status(403).json({ success: false, message: "You can only sponsor your own advertisement" });
    }
    await client.query(`INSERT INTO wallets (user_id, balance_etb) VALUES ($1, 0.00) ON CONFLICT (user_id) DO NOTHING`, [req.userId]);
    const wRes = await client.query(`SELECT balance_etb FROM wallets WHERE user_id = $1 FOR UPDATE`, [req.userId]);
    const bal = Number(wRes.rows[0].balance_etb);
    if (bal < totalFeeEtb) {
      await client.query("ROLLBACK");
      return res.status(402).json({ success: false, message: `Insufficient balance (${bal.toFixed(2)} ETB). Required: ${totalFeeEtb.toFixed(2)} ETB.` });
    }
    const updW = await client.query(`UPDATE wallets SET balance_etb = balance_etb - $1, updated_at = NOW() WHERE user_id = $2 RETURNING balance_etb`, [totalFeeEtb, req.userId]);
    await client.query(`INSERT INTO wallet_transactions (user_id, amount_etb, type, provider, reference, status) VALUES ($1, $2, 'sponsor_fee', 'internal', $3, 'completed')`, [req.userId, -totalFeeEtb, `SPONSOR-${adId}-${Date.now()}`]);
    const updAd = await client.query(`UPDATE advertisements SET is_sponsored = TRUE, sponsored_until = GREATEST(COALESCE(sponsored_until, NOW()), NOW()) + ($1 || ' days')::INTERVAL, updated_at = NOW() WHERE id = $2 RETURNING id, is_sponsored, sponsored_until`, [String(days), adId]);
    await createNotification(client, { userId: req.userId, type: "ad_sponsored", title: "Advertisement Promoted!", body: `"${adRes.rows[0].title}" sponsored for ${days} day(s).`, referenceId: adId });
    await client.query("COMMIT");
    res.json({ success: true, advertisement: updAd.rows[0], newBalanceEtb: Number(updW.rows[0].balance_etb) });
  } catch (e) {
    await client.query("ROLLBACK");
    res.status(500).json({ success: false, message: "Could not sponsor advertisement" });
  } finally {
    client.release();
  }
});

// ==========================================
// LIYU MARKET ADMIN BOARD
// ==========================================
function requireLiyuAdmin(req, res, next) {
  const key = req.headers["x-admin-key"] || req.query.key;
  if (!process.env.ADMIN_SECRET || key !== process.env.ADMIN_SECRET) {
    return res.status(403).json({ success: false, error: "Invalid Admin Key" });
  }
  next();
}

app.get("/admin", (req, res) => res.sendFile(path.join(__dirname, "admin.html")));

app.get("/api/admin/board", requireLiyuAdmin, async (req, res) => {
  try {
    const [countsRes, usersRes, adsRes, reportsRes] = await Promise.all([
      pool.query(`
        SELECT
          (SELECT COUNT(*)::int FROM users) AS users,
          (SELECT COUNT(*)::int FROM advertisements WHERE status = 'active') AS ads,
          (SELECT COUNT(*)::int FROM messages) AS messages,
          (SELECT COUNT(*)::int FROM reports) AS reports
      `),
      pool.query(`
        SELECT u.id, COALESCE(u.full_name, u.display_name, 'Liyu User') AS name,
               u.email, u.phone_number, u.created_at, COALESCE(w.balance_etb, 0) AS balance_etb
        FROM users u LEFT JOIN wallets w ON w.user_id = u.id ORDER BY u.id DESC LIMIT 100
      `),
      pool.query(`
        SELECT a.id, a.title, a.price, a.currency, a.user_id, a.created_at,
               COALESCE(u.full_name, u.display_name, 'User #' || a.user_id) AS seller_name
        FROM advertisements a LEFT JOIN users u ON u.id = a.user_id ORDER BY a.id DESC LIMIT 100
      `),
      pool.query(`
        SELECT r.id, r.advertisement_id, a.title AS ad_title, r.reason, r.details,
               COALESCE(u.full_name, u.display_name, 'User #' || r.reporter_id) AS reporter_name
        FROM reports r LEFT JOIN advertisements a ON a.id = r.advertisement_id LEFT JOIN users u ON u.id = r.reporter_id
        ORDER BY r.id DESC LIMIT 100
      `)
    ]);
    res.json({ success: true, stats: countsRes.rows[0], users: usersRes.rows, ads: adsRes.rows, reports: reportsRes.rows });
  } catch (err) {
    res.status(500).json({ success: false, error: err.message });
  }
});

app.delete("/api/admin/ads/:id", requireLiyuAdmin, async (req, res) => {
  const adId = Number(req.params.id);
  if (!Number.isInteger(adId)) return res.status(400).json({ success: false, error: "Invalid Ad ID" });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await deleteAdCascade(client, adId);
    await client.query("COMMIT");
    res.json({ success: true });
  } catch (err) {
    await client.query("ROLLBACK");
    res.status(500).json({ success: false, error: err.message });
  } finally {
    client.release();
  }
});

app.delete("/api/admin/users/:id", requireLiyuAdmin, async (req, res) => {
  const userId = Number(req.params.id);
  if (!Number.isInteger(userId)) return res.status(400).json({ success: false, error: "Invalid User ID" });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const userAds = await client.query(`SELECT id FROM advertisements WHERE user_id = $1`, [userId]);
    for (const row of userAds.rows) await deleteAdCascade(client, row.id);
    await client.query(`DELETE FROM saved_advertisements WHERE user_id = $1`, [userId]);
    await client.query(`DELETE FROM reports WHERE reporter_id = $1`, [userId]);
    await client.query(`DELETE FROM messages WHERE sender_id = $1 OR conversation_id IN (SELECT id FROM conversations WHERE buyer_id = $1 OR seller_id = $1)`, [userId]);
    await client.query(`DELETE FROM conversations WHERE buyer_id = $1 OR seller_id = $1`, [userId]);
    await client.query(`DELETE FROM notifications WHERE user_id = $1`, [userId]);
    await client.query(`DELETE FROM device_tokens WHERE user_id = $1`, [userId]);
    await client.query(`DELETE FROM wallet_transactions WHERE user_id = $1`, [userId]);
    await client.query(`DELETE FROM wallets WHERE user_id = $1`, [userId]);
    await client.query(`DELETE FROM users WHERE id = $1`, [userId]);
    await client.query("COMMIT");
    res.json({ success: true });
  } catch (err) {
    await client.query("ROLLBACK");
    res.status(500).json({ success: false, error: err.message });
  } finally {
    client.release();
  }
});

app.post("/api/admin/users/:id/wallet", requireLiyuAdmin, async (req, res) => {
  const userId = Number(req.params.id);
  const amount = Number(req.body?.amount);
  if (!Number.isInteger(userId) || !Number.isFinite(amount) || amount === 0) {
    return res.status(400).json({ success: false, error: "Valid user ID and amount required" });
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(`INSERT INTO wallets (user_id, balance_etb) VALUES ($1, 0.00) ON CONFLICT (user_id) DO NOTHING`, [userId]);
    await client.query(`UPDATE wallets SET balance_etb = GREATEST(0, balance_etb + $1), updated_at = NOW() WHERE user_id = $2`, [amount, userId]);
    await client.query(
      `INSERT INTO wallet_transactions (user_id, amount_etb, type, provider, reference, status) VALUES ($1, $2, 'admin_adjustment', 'admin', $3, 'completed')`,
      [userId, amount, `ADMIN-${Date.now()}`]
    );
    await client.query("COMMIT");
    res.json({ success: true });
  } catch (err) {
    await client.query("ROLLBACK");
    res.status(500).json({ success: false, error: err.message });
  } finally {
    client.release();
  }
});

async function startServer() {
  try {
    await initializeDatabase();
  } catch (error) {
    console.error("Database initialization warning:", error.message);
  }
  app.listen(PORT, "0.0.0.0", () => console.log(`LIYU GEBEYA API running on port ${PORT}`));
}

startServer();
