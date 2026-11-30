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
  ssl: process.env.DATABASE_URL
    ? { rejectUnauthorized: false }
    : false
});

pool.on("error", (err) => {
  console.error("PostgreSQL error:", err.message);
});

// ---------------------------------------------------------------------------
// Security Helpers: Signed Auth Tokens & In-Memory Rate Limiter
// ---------------------------------------------------------------------------
function signAuthToken(userId) {
  const payload = Buffer.from(
    JSON.stringify({
      sub: String(userId),
      exp: Date.now() + 30 * 24 * 60 * 60 * 1000 // 30 days
    })
  ).toString("base64url");

  const sig = crypto
    .createHmac("sha256", AUTH_SECRET)
    .update(payload)
    .digest("base64url");

  return `${payload}.${sig}`;
}

function verifyAuthToken(token) {
  if (!token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;

  const [payload, sig] = parts;
  const expectedSig = crypto
    .createHmac("sha256", AUTH_SECRET)
    .update(payload)
    .digest("base64url");

  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (
    sigBuf.length !== expBuf.length ||
    !crypto.timingSafeEqual(sigBuf, expBuf)
  ) {
    return null;
  }

  try {
    const decoded = JSON.parse(
      Buffer.from(payload, "base64url").toString("utf8")
    );
    if (!decoded.sub || Date.now() > Number(decoded.exp)) {
      return null;
    }
    return String(decoded.sub);
  } catch {
    return null;
  }
}

function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ")
    ? header.slice(7).trim()
    : null;

  const userId = verifyAuthToken(token);
  if (!userId) {
    return res.status(401).json({
      success: false,
      message: "Unauthorized: valid Bearer token required"
    });
  }

  req.userId = userId;
  next();
}

const rateBuckets = new Map();
function rateLimit(maxRequests, windowMs) {
  return (req, res, next) => {
    const key = `${req.ip}:${req.path}`;
    const now = Date.now();
    const entry = rateBuckets.get(key);

    if (!entry || now > entry.resetAt) {
      rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
      return next();
    }

    if (entry.count >= maxRequests) {
      return res.status(429).json({
        success: false,
        message: "Too many requests. Please try again shortly."
      });
    }

    entry.count += 1;
    next();
  };
}

// Helper: Create an in-app notification safely
async function createNotification(
  db,
  { userId, type, title, body, referenceId = null }
) {
  await db.query(
    `INSERT INTO notifications (user_id, type, title, body, reference_id)
     VALUES ($1, $2, $3, $4, $5)`,
    [userId, type, title, body, referenceId]
  );
}

// ---------------------------------------------------------------------------
// Database Initialization
// ---------------------------------------------------------------------------
async function initializeDatabase() {
  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const schemaPath = path.join(__dirname, "schema.sql");
    const schema = fs.readFileSync(schemaPath, "utf8");
    await client.query(schema);

    await client.query(`
      ALTER TABLE users
        ADD COLUMN IF NOT EXISTS google_id TEXT,
        ADD COLUMN IF NOT EXISTS full_name VARCHAR(150),
        ADD COLUMN IF NOT EXISTS phone_number VARCHAR(30),
        ADD COLUMN IF NOT EXISTS email VARCHAR(255),
        ADD COLUMN IF NOT EXISTS city VARCHAR(100) DEFAULT 'Addis Ababa',
        ADD COLUMN IF NOT EXISTS auth_provider VARCHAR(30) NOT NULL DEFAULT 'google';
    `);

    await client.query(`
      ALTER TABLE advertisements
        ADD COLUMN IF NOT EXISTS attributes JSONB DEFAULT '{}'::jsonb,
        ADD COLUMN IF NOT EXISTS is_sponsored BOOLEAN DEFAULT FALSE,
        ADD COLUMN IF NOT EXISTS sponsored_until TIMESTAMPTZ;
    `);

    await client.query(`
      DO $$
      BEGIN
        IF EXISTS (
          SELECT 1
          FROM information_schema.columns
          WHERE table_schema = current_schema()
            AND table_name = 'users'
            AND column_name = 'password_hash'
        ) THEN
          ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL;
        END IF;
      END $$;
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

// ---------------------------------------------------------------------------
// Health & Diagnostic Endpoints
// ---------------------------------------------------------------------------
app.get("/", (req, res) => {
  res.json({ success: true, message: "Welcome to LIYU GEBEYA API" });
});

app.get("/health", (req, res) => {
  res.json({ success: true, status: "Backend is running" });
});

app.get("/db-health", async (req, res) => {
  try {
    const result = await pool.query("SELECT NOW() AS database_time");
    res.json({
      success: true,
      status: "PostgreSQL connected",
      databaseTime: result.rows[0].database_time
    });
  } catch (error) {
    console.error("Database health error:", error.message);
    res.status(500).json({
      success: false,
      status: "Database connection failed"
    });
  }
});

app.get("/db-counts", async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        (SELECT COUNT(*) FROM users) AS users,
        (SELECT COUNT(*) FROM advertisements) AS advertisements,
        (SELECT COUNT(*) FROM advertisement_images) AS images,
        (SELECT COUNT(*) FROM messages) AS messages,
        (SELECT COUNT(*) FROM reports) AS reports,
        (SELECT COUNT(*) FROM notifications) AS notifications
    `);
    res.json({
      success: true,
      counts: {
        users: Number(result.rows[0].users),
        advertisements: Number(result.rows[0].advertisements),
        images: Number(result.rows[0].images),
        messages: Number(result.rows[0].messages),
        reports: Number(result.rows[0].reports),
        notifications: Number(result.rows[0].notifications)
      }
    });
  } catch (error) {
    console.error("Database count error:", error.message);
    res.status(500).json({
      success: false,
      message: "Could not count database records"
    });
  }
});

// ---------------------------------------------------------------------------
// Authentication (Google & Phone-Only Sign-In)
// ---------------------------------------------------------------------------
app.post("/auth/google", rateLimit(20, 60_000), async (req, res) => {
  const { googleId, email, fullName, profileImage, city } = req.body || {};
  if (!googleId || !email) {
    return res.status(400).json({
      success: false,
      message: "googleId and email are required"
    });
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    const userRes = await client.query(
      `INSERT INTO users (google_id, email, full_name, profile_image, city, auth_provider)
       VALUES ($1, $2, $3, $4, COALESCE($5, 'Addis Ababa'), 'google')
       ON CONFLICT (google_id) DO UPDATE SET
         email = EXCLUDED.email,
         full_name = COALESCE(EXCLUDED.full_name, users.full_name),
         profile_image = COALESCE(EXCLUDED.profile_image, users.profile_image),
         updated_at = NOW()
       RETURNING id, google_id, full_name, phone_number, email, city, profile_image, auth_provider`,
      [
        String(googleId).trim(),
        String(email).trim().toLowerCase(),
        fullName ? String(fullName).trim() : null,
        profileImage ? String(profileImage).trim() : null,
        city ? String(city).trim() : null
      ]
    );

    const user = userRes.rows[0];
    await client.query(
      `INSERT INTO wallets (user_id, balance_etb) VALUES ($1, 0.00)
       ON CONFLICT (user_id) DO NOTHING`,
      [user.id]
    );

    await client.query("COMMIT");
    res.json({
      success: true,
      token: signAuthToken(user.id),
      user
    });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Google auth error:", error.message);
    res.status(500).json({ success: false, message: "Authentication failed" });
  } finally {
    client.release();
  }
});

app.post("/auth/phone", rateLimit(20, 60_000), async (req, res) => {
  const { phoneNumber, fullName, city } = req.body || {};
  if (!phoneNumber || String(phoneNumber).trim().length < 7) {
    return res.status(400).json({
      success: false,
      message: "Valid phoneNumber is required"
    });
  }

  const normalizedPhone = String(phoneNumber).trim();
  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    const userRes = await client.query(
      `INSERT INTO users (phone_number, full_name, city, auth_provider)
       VALUES ($1, $2, COALESCE($3, 'Addis Ababa'), 'phone')
       ON CONFLICT (phone_number) DO UPDATE SET
         full_name = COALESCE(EXCLUDED.full_name, users.full_name),
         city = COALESCE(EXCLUDED.city, users.city),
         updated_at = NOW()
       RETURNING id, google_id, full_name, phone_number, email, city, profile_image, auth_provider`,
      [
        normalizedPhone,
        fullName ? String(fullName).trim() : null,
        city ? String(city).trim() : null
      ]
    );

    const user = userRes.rows[0];
    await client.query(
      `INSERT INTO wallets (user_id, balance_etb) VALUES ($1, 0.00)
       ON CONFLICT (user_id) DO NOTHING`,
      [user.id]
    );

    await client.query("COMMIT");
    res.json({
      success: true,
      token: signAuthToken(user.id),
      user
    });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Phone auth error:", error.message);
    res.status(500).json({ success: false, message: "Authentication failed" });
  } finally {
    client.release();
  }
});

app.get("/users/me", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, google_id, full_name, phone_number, email, city, profile_image, auth_provider, created_at
       FROM users WHERE id = $1`,
      [req.userId]
    );
    if (result.rows.length === 0) {
      return res.status(404).json({ success: false, message: "User not found" });
    }
    res.json({ success: true, user: result.rows[0] });
  } catch (error) {
    console.error("Get user error:", error.message);
    res.status(500).json({ success: false, message: "Could not fetch profile" });
  }
});

// ---------------------------------------------------------------------------
// Categories & Advertisements
// ---------------------------------------------------------------------------
app.get("/categories", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, name, icon, display_order
       FROM categories
       WHERE is_visible = TRUE
       ORDER BY display_order ASC, id ASC`
    );
    res.json({ success: true, categories: result.rows });
  } catch (error) {
    console.error("Categories error:", error.message);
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
    filters.push(
      `(a.title ILIKE $${params.length} OR a.description ILIKE $${params.length} OR a.location ILIKE $${params.length})`
    );
  }

  params.push(Math.min(Number(limit) || 30, 100));
  const limitIdx = params.length;
  params.push(Math.max(Number(offset) || 0, 0));
  const offsetIdx = params.length;

  try {
    const result = await pool.query(
      `SELECT
         a.id, a.user_id, a.category_id, c.name AS category_name,
         a.title, a.description, a.price, a.currency, a.location,
         a.attributes, a.is_sponsored, a.created_at,
         u.full_name AS seller_name, u.phone_number AS seller_phone,
         COALESCE(
           (SELECT json_agg(ai.image_url ORDER BY ai.display_order ASC)
            FROM advertisement_images ai WHERE ai.advertisement_id = a.id),
           '[]'::json
         ) AS images
       FROM advertisements a
       LEFT JOIN categories c ON c.id = a.category_id
       LEFT JOIN users u ON u.id = a.user_id
       WHERE ${filters.join(" AND ")}
       ORDER BY a.is_sponsored DESC, a.created_at DESC
       LIMIT $${limitIdx} OFFSET $${offsetIdx}`,
      params
    );
    res.json({ success: true, advertisements: result.rows });
  } catch (error) {
    console.error("Fetch ads error:", error.message);
    res.status(500).json({ success: false, message: "Could not load advertisements" });
  }
});

app.post("/ads", requireAuth, rateLimit(15, 60_000), async (req, res) => {
  const {
    categoryId,
    title,
    description,
    price,
    currency = "ETB",
    location,
    attributes = {},
    images = []
  } = req.body || {};

  if (!title || String(title).trim().length < 2) {
    return res.status(400).json({
      success: false,
      message: "Advertisement title is required"
    });
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    const adRes = await client.query(
      `INSERT INTO advertisements
         (user_id, category_id, title, description, price, currency, location, attributes)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)
       RETURNING *`,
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
    const cleanImages = Array.isArray(images)
      ? images.filter((u) => typeof u === "string" && u.trim()).slice(0, 10)
      : [];

    for (let i = 0; i < cleanImages.length; i += 1) {
      await client.query(
        `INSERT INTO advertisement_images (advertisement_id, image_url, display_order)
         VALUES ($1, $2, $3)`,
        [ad.id, cleanImages[i].trim(), i]
      );
    }

    await client.query("COMMIT");
    res.status(201).json({
      success: true,
      advertisement: { ...ad, images: cleanImages }
    });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Create ad error:", error.message);
    res.status(500).json({ success: false, message: "Could not post advertisement" });
  } finally {
    client.release();
  }
});

// ---------------------------------------------------------------------------
// Saved Advertisements (Bookmarks)
// ---------------------------------------------------------------------------
app.post("/ads/:id/save", requireAuth, async (req, res) => {
  const adId = Number(req.params.id);
  if (!Number.isInteger(adId)) {
    return res.status(400).json({ success: false, message: "Invalid advertisement ID" });
  }

  try {
    const existing = await pool.query(
      `SELECT 1 FROM saved_advertisements WHERE user_id = $1 AND advertisement_id = $2`,
      [req.userId, adId]
    );

    if (existing.rows.length > 0) {
      await pool.query(
        `DELETE FROM saved_advertisements WHERE user_id = $1 AND advertisement_id = $2`,
        [req.userId, adId]
      );
      return res.json({ success: true, saved: false });
    }

    await pool.query(
      `INSERT INTO saved_advertisements (user_id, advertisement_id) VALUES ($1, $2)`,
      [req.userId, adId]
    );
    res.json({ success: true, saved: true });
  } catch (error) {
    console.error("Toggle save ad error:", error.message);
    res.status(500).json({ success: false, message: "Could not update saved status" });
  }
});

app.get("/users/me/saved-ads", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT
         a.id, a.title, a.description, a.price, a.currency, a.location,
         a.is_sponsored, a.created_at, s.created_at AS saved_at,
         COALESCE(
           (SELECT json_agg(ai.image_url ORDER BY ai.display_order ASC)
            FROM advertisement_images ai WHERE ai.advertisement_id = a.id),
           '[]'::json
         ) AS images
       FROM saved_advertisements s
       JOIN advertisements a ON a.id = s.advertisement_id
       WHERE s.user_id = $1 AND a.status = 'active'
       ORDER BY s.created_at DESC`,
      [req.userId]
    );
    res.json({ success: true, savedAds: result.rows });
  } catch (error) {
    console.error("List saved ads error:", error.message);
    res.status(500).json({ success: false, message: "Could not load saved advertisements" });
  }
});

// ---------------------------------------------------------------------------
// Seller Messaging
// ---------------------------------------------------------------------------
app.post("/conversations", requireAuth, rateLimit(30, 60_000), async (req, res) => {
  const { advertisementId } = req.body || {};
  const adId = Number(advertisementId);
  if (!Number.isInteger(adId)) {
    return res.status(400).json({ success: false, message: "Valid advertisementId is required" });
  }

  try {
    const adRes = await pool.query(
      `SELECT id, user_id AS seller_id, title FROM advertisements WHERE id = $1`,
      [adId]
    );
    if (adRes.rows.length === 0) {
      return res.status(404).json({ success: false, message: "Advertisement not found" });
    }

    const sellerId = String(adRes.rows[0].seller_id);
    if (sellerId === String(req.userId)) {
      return res.status(400).json({
        success: false,
        message: "You cannot start a buyer conversation on your own advertisement"
      });
    }

    const convRes = await pool.query(
      `INSERT INTO conversations (advertisement_id, buyer_id, seller_id)
       VALUES ($1, $2, $3)
       ON CONFLICT (advertisement_id, buyer_id, seller_id)
       DO UPDATE SET updated_at = NOW()
       RETURNING *`,
      [adId, req.userId, sellerId]
    );

    res.json({ success: true, conversation: convRes.rows[0] });
  } catch (error) {
    console.error("Create conversation error:", error.message);
    res.status(500).json({ success: false, message: "Could not start conversation" });
  }
});

app.get("/conversations", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT
         c.id, c.advertisement_id, a.title AS advertisement_title,
         c.buyer_id, buyer.full_name AS buyer_name,
         c.seller_id, seller.full_name AS seller_name,
         c.updated_at,
         (SELECT body FROM messages m WHERE m.conversation_id = c.id ORDER BY m.created_at DESC LIMIT 1) AS last_message
       FROM conversations c
       JOIN advertisements a ON a.id = c.advertisement_id
       LEFT JOIN users buyer ON buyer.id = c.buyer_id
       LEFT JOIN users seller ON seller.id = c.seller_id
       WHERE c.buyer_id = $1 OR c.seller_id = $1
       ORDER BY c.updated_at DESC`,
      [req.userId]
    );
    res.json({ success: true, conversations: result.rows });
  } catch (error) {
    console.error("List conversations error:", error.message);
    res.status(500).json({ success: false, message: "Could not load conversations" });
  }
});

app.get("/conversations/:id/messages", requireAuth, async (req, res) => {
  const convId = Number(req.params.id);
  if (!Number.isInteger(convId)) {
    return res.status(400).json({ success: false, message: "Invalid conversation ID" });
  }

  try {
    const convRes = await pool.query(
      `SELECT buyer_id, seller_id FROM conversations WHERE id = $1`,
      [convId]
    );
    if (convRes.rows.length === 0) {
      return res.status(404).json({ success: false, message: "Conversation not found" });
    }

    const { buyer_id, seller_id } = convRes.rows[0];
    if (String(buyer_id) !== String(req.userId) && String(seller_id) !== String(req.userId)) {
      return res.status(403).json({ success: false, message: "Access denied" });
    }

    await pool.query(
      `UPDATE messages SET is_read = TRUE
       WHERE conversation_id = $1 AND sender_id <> $2 AND is_read = FALSE`,
      [convId, req.userId]
    );

    const msgs = await pool.query(
      `SELECT id, conversation_id, sender_id, body, is_read, created_at
       FROM messages
       WHERE conversation_id = $1
       ORDER BY created_at ASC`,
      [convId]
    );

    res.json({ success: true, messages: msgs.rows });
  } catch (error) {
    console.error("Get messages error:", error.message);
    res.status(500).json({ success: false, message: "Could not load messages" });
  }
});

app.post("/conversations/:id/messages", requireAuth, rateLimit(40, 60_000), async (req, res) => {
  const convId = Number(req.params.id);
  const { body } = req.body || {};
  if (!Number.isInteger(convId) || !body || !String(body).trim()) {
    return res.status(400).json({
      success: false,
      message: "Valid conversation ID and non-empty message body are required"
    });
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    const convRes = await client.query(
      `SELECT c.buyer_id, c.seller_id, a.title AS ad_title
       FROM conversations c
       JOIN advertisements a ON a.id = c.advertisement_id
       WHERE c.id = $1`,
      [convId]
    );
    if (convRes.rows.length === 0) {
      await client.query("ROLLBACK");
      return res.status(404).json({ success: false, message: "Conversation not found" });
    }

    const { buyer_id, seller_id, ad_title } = convRes.rows[0];
    if (String(buyer_id) !== String(req.userId) && String(seller_id) !== String(req.userId)) {
      await client.query("ROLLBACK");
      return res.status(403).json({ success: false, message: "Access denied" });
    }

    const recipientId =
      String(buyer_id) === String(req.userId) ? seller_id : buyer_id;

    const msgRes = await client.query(
      `INSERT INTO messages (conversation_id, sender_id, body)
       VALUES ($1, $2, $3)
       RETURNING id, conversation_id, sender_id, body, is_read, created_at`,
      [convId, req.userId, String(body).trim().slice(0, 2000)]
    );

    await client.query(
      `UPDATE conversations SET updated_at = NOW() WHERE id = $1`,
      [convId]
    );

    await createNotification(client, {
      userId: recipientId,
      type: "new_message",
      title: `New message about "${ad_title}"`,
      body: String(body).trim().slice(0, 120),
      referenceId: convId
    });

    await client.query("COMMIT");
    res.status(201).json({ success: true, message: msgRes.rows[0] });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Send message error:", error.message);
    res.status(500).json({ success: false, message: "Could not send message" });
  } finally {
    client.release();
  }
});

// ---------------------------------------------------------------------------
// Advertisement Reporting
// ---------------------------------------------------------------------------
app.post("/ads/:id/report", requireAuth, rateLimit(10, 60_000), async (req, res) => {
  const adId = Number(req.params.id);
  const { reason, details } = req.body || {};

  if (!Number.isInteger(adId) || !reason || !String(reason).trim()) {
    return res.status(400).json({
      success: false,
      message: "Valid advertisement ID and report reason are required"
    });
  }

  try {
    const adCheck = await pool.query(
      `SELECT id FROM advertisements WHERE id = $1`,
      [adId]
    );
    if (adCheck.rows.length === 0) {
      return res.status(404).json({ success: false, message: "Advertisement not found" });
    }

    const reportRes = await pool.query(
      `INSERT INTO reports (reporter_id, advertisement_id, reason, details)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (reporter_id, advertisement_id)
       DO UPDATE SET reason = EXCLUDED.reason, details = EXCLUDED.details
       RETURNING id, advertisement_id, reason, status, created_at`,
      [
        req.userId,
        adId,
        String(reason).trim().slice(0, 100),
        details ? String(details).trim().slice(0, 1000) : null
      ]
    );

    res.status(201).json({ success: true, report: reportRes.rows[0] });
  } catch (error) {
    console.error("Report ad error:", error.message);
    res.status(500).json({ success: false, message: "Could not submit report" });
  }
});

// ---------------------------------------------------------------------------
// Notifications & Push Token Registration
// ---------------------------------------------------------------------------
app.post("/users/me/device-token", requireAuth, async (req, res) => {
  const { fcmToken } = req.body || {};
  if (!fcmToken || !String(fcmToken).trim()) {
    return res.status(400).json({ success: false, message: "fcmToken is required" });
  }

  try {
    await pool.query(
      `INSERT INTO device_tokens (user_id, fcm_token, updated_at)
       VALUES ($1, $2, NOW())
       ON CONFLICT (user_id, fcm_token) DO UPDATE SET updated_at = NOW()`,
      [req.userId, String(fcmToken).trim()]
    );
    res.json({ success: true, message: "Device token registered" });
  } catch (error) {
    console.error("Device token error:", error.message);
    res.status(500).json({ success: false, message: "Could not register device token" });
  }
});

app.get("/users/me/notifications", requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, type, title, body, reference_id, is_read, created_at
       FROM notifications
       WHERE user_id = $1
       ORDER BY created_at DESC
       LIMIT 50`,
      [req.userId]
    );
    res.json({ success: true, notifications: result.rows });
  } catch (error) {
    console.error("List notifications error:", error.message);
    res.status(500).json({ success: false, message: "Could not load notifications" });
  }
});

app.patch("/notifications/:id/read", requireAuth, async (req, res) => {
  const notifId = Number(req.params.id);
  if (!Number.isInteger(notifId)) {
    return res.status(400).json({ success: false, message: "Invalid notification ID" });
  }

  try {
    const result = await pool.query(
      `UPDATE notifications SET is_read = TRUE
       WHERE id = $1 AND user_id = $2
       RETURNING id, is_read`,
      [notifId, req.userId]
    );
    if (result.rows.length === 0) {
      return res.status(404).json({ success: false, message: "Notification not found" });
    }
    res.json({ success: true, notification: result.rows[0] });
  } catch (error) {
    console.error("Mark notification read error:", error.message);
    res.status(500).json({ success: false, message: "Could not update notification" });
  }
});

// ---------------------------------------------------------------------------
// Wallet & Advertisement Sponsorship (ETB)
// ---------------------------------------------------------------------------
app.get("/users/me/wallet", requireAuth, async (req, res) => {
  try {
    await pool.query(
      `INSERT INTO wallets (user_id, balance_etb) VALUES ($1, 0.00)
       ON CONFLICT (user_id) DO NOTHING`,
      [req.userId]
    );

    const walletRes = await pool.query(
      `SELECT user_id, balance_etb, updated_at FROM wallets WHERE user_id = $1`,
      [req.userId]
    );
    const txRes = await pool.query(
      `SELECT id, amount_etb, type, provider, reference, status, created_at
       FROM wallet_transactions
       WHERE user_id = $1
       ORDER BY created_at DESC
       LIMIT 25`,
      [req.userId]
    );

    res.json({
      success: true,
      wallet: walletRes.rows[0],
      transactions: txRes.rows
    });
  } catch (error) {
    console.error("Get wallet error:", error.message);
    res.status(500).json({ success: false, message: "Could not load wallet" });
  }
});

// Promote / Sponsor an Advertisement using Wallet Balance (ETB)
app.post("/ads/:id/sponsor", requireAuth, async (req, res) => {
  const adId = Number(req.params.id);
  const days = Math.min(Math.max(Number(req.body?.days) || 7, 1), 30);
  const dailyRateEtb = 50.0; // 50 ETB per day
  const totalFeeEtb = Number((days * dailyRateEtb).toFixed(2));

  if (!Number.isInteger(adId)) {
    return res.status(400).json({ success: false, message: "Invalid advertisement ID" });
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    const adRes = await client.query(
      `SELECT id, user_id, title FROM advertisements WHERE id = $1 FOR UPDATE`,
      [adId]
    );
    if (adRes.rows.length === 0) {
      await client.query("ROLLBACK");
      return res.status(404).json({ success: false, message: "Advertisement not found" });
    }
    if (String(adRes.rows[0].user_id) !== String(req.userId)) {
      await client.query("ROLLBACK");
      return res.status(403).json({ success: false, message: "You can only sponsor your own advertisement" });
    }

    await client.query(
      `INSERT INTO wallets (user_id, balance_etb) VALUES ($1, 0.00)
       ON CONFLICT (user_id) DO NOTHING`,
      [req.userId]
    );

    const walletRes = await client.query(
      `SELECT balance_etb FROM wallets WHERE user_id = $1 FOR UPDATE`,
      [req.userId]
    );
    const currentBalance = Number(walletRes.rows[0].balance_etb);

    if (currentBalance < totalFeeEtb) {
      await client.query("ROLLBACK");
      return res.status(402).json({
        success: false,
        message: `Insufficient wallet balance (${currentBalance.toFixed(2)} ETB). Required: ${totalFeeEtb.toFixed(2)} ETB.`,
        requiredEtb: totalFeeEtb,
        currentBalanceEtb: currentBalance
      });
    }

    const updatedWallet = await client.query(
      `UPDATE wallets
       SET balance_etb = balance_etb - $1, updated_at = NOW()
       WHERE user_id = $2
       RETURNING balance_etb`,
      [totalFeeEtb, req.userId]
    );

    const txRef = `SPONSOR-${adId}-${Date.now()}`;
    await client.query(
      `INSERT INTO wallet_transactions (user_id, amount_etb, type, provider, reference, status)
       VALUES ($1, $2, 'sponsor_fee', 'internal', $3, 'completed')`,
      [req.userId, -totalFeeEtb, txRef]
    );

    const updatedAd = await client.query(
      `UPDATE advertisements
       SET is_sponsored = TRUE,
           sponsored_until = GREATEST(COALESCE(sponsored_until, NOW()), NOW()) + ($1 || ' days')::INTERVAL,
           updated_at = NOW()
       WHERE id = $2
       RETURNING id, is_sponsored, sponsored_until`,
      [String(days), adId]
    );

    await createNotification(client, {
      userId: req.userId,
      type: "ad_sponsored",
      title: "Advertisement Promoted!",
      body: `"${adRes.rows[0].title}" is now sponsored for ${days} day(s) (${totalFeeEtb.toFixed(2)} ETB).`,
      referenceId: adId
    });

    await client.query("COMMIT");
    res.json({
      success: true,
      advertisement: updatedAd.rows[0],
      newBalanceEtb: Number(updatedWallet.rows[0].balance_etb)
    });
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Sponsor ad error:", error.message);
    res.status(500).json({ success: false, message: "Could not sponsor advertisement" });
  } finally {
    client.release();
  }
});

// ---------------------------------------------------------------------------
// Start Server
// ---------------------------------------------------------------------------
async function startServer() {
  try {
    await initializeDatabase();

    app.listen(PORT, "0.0.0.0", () => {
      console.log(`LIYU GEBEYA API running on port ${PORT}`);
    });
  } catch (error) {
    console.error("Database or server startup failed:", error.message);
    process.exit(1);
  }
}

startServer();
