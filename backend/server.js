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
      DO $$ BEGIN IF EXISTS ( SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'users' AND column_name = 'password_hash' ) THEN ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL; END IF;          IF EXISTS ( SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'users' AND column_name = 'phone_number' ) THEN ALTER TABLE users ALTER COLUMN phone_number DROP NOT NULL; END IF;          IF EXISTS ( SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'users' AND column_name = 'display_name' ) THEN ALTER TABLE users ALTER COLUMN display_name DROP NOT NULL; ALTER TABLE users ALTER COLUMN display_name SET DEFAULT 'Liyu User'; END IF; END $$;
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
      message: `Email is required (received keys: ${Object.keys(body).join(", ") \vert{}\vert{} "none"})` }); }  const normalizedEmail = String(rawEmail).trim().toLowerCase(); const normalizedGoogleId = rawGoogleId ? String(rawGoogleId).trim() : `google_${normalizedEmail}`;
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
    res.status(500).json({ success: false, message: `Authentication failed: ${error.message}` }); } finally { client.release(); } });  app.post("/auth/phone", rateLimit(20, 60000), async (req, res) => { const { phoneNumber, fullName, displayName, email, city } = req.body \vert{}\vert{} {}; if (!phoneNumber \vert{}\vert{} String(phoneNumber).trim().length < 7) { return res.status(400).json({ success: false, message: "Valid phoneNumber is required" }); } const normalizedPhone = String(phoneNumber).trim(); const rawName = fullName \vert{}\vert{} displayName; const fallbackName = `User ${normalizedPhone.slice(-4)}`;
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
       WHERE id = $3 RETURNING id, google_id, full_name, display_name, phone_number, email, city, profile_image, auth_provider`, [cleanName, cleanCity, req.userId] ); if (r.rows.length === 0) return res.status(404).json({ success: false, message: "User not found" }); res.json({ success: true, user: r.rows[0] }); } catch (e) { console.error("Update user profile error:", e.message); res.status(500).json({ success: false, message: "Could not update profile" }); } }  app.patch("/users/me", requireAuth, handleUpdateUserProfile); app.patch("/users/:id", requireAuth, handleUpdateUserProfile); app.put("/users/:id", requireAuth, handleUpdateUserProfile);  app.get("/categories", async (req, res) => { try { const r = await pool.query(`SELECT id, name, icon, display_order FROM categories WHERE is_visible = TRUE ORDER BY display_order ASC, id ASC`); res.json({ success: true, categories: r.rows }); } catch (e) { res.status(500).json({ success: false, message: "Could not load categories" }); } });  app.get("/ads", async (req, res) => { const { categoryId, q, limit = 30, offset = 0 } = req.query; const params = []; const filters = ["a.status = 'active'"]; if (categoryId) { params.push(Number(categoryId)); filters.push(`a.category_id = $${params.length}`);
  }
  if (q && String(q).trim()) {
    params.push(`%${String(q).trim()}\%`); filters.push(`(a.title ILIKE $${params.length} OR a.description ILIKE $${params.length} OR a.location ILIKE$${params.length})`);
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
       LIMIT $${limitIdx} OFFSET$${offsetIdx}`,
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
    console.error("Delete advertisement error:", e.message);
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
    if (adRes.rows.length === 0) {
      return res.status(404).json({ success: false, message: "Advertisement not found" });
    }
    if (String(adRes.rows[0].user_id) !== String(req.userId)) {
      return res.status(403).json({ success: false, message: "You can only repost your own advertisement" });
    }

    const updated = await pool.query(
      `UPDATE advertisements
       SET status = 'active',
           created_at = NOW(),
           updated_at = NOW()
       WHERE id = $1
       RETURNING *`,
      [adId]
    );

    const imgs = await pool.query(
      `SELECT COALESCE
