const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");
const fs = require("fs");
const path = require("path");
require("dotenv").config();

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json());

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

// Initialize database safely before starting the API.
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
        ADD COLUMN IF NOT EXISTS email VARCHAR(255),
        ADD COLUMN IF NOT EXISTS city VARCHAR(100)
          DEFAULT 'Addis Ababa',
        ADD COLUMN IF NOT EXISTS auth_provider VARCHAR(30)
          NOT NULL DEFAULT 'google';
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
          ALTER TABLE users
          ALTER COLUMN password_hash DROP NOT NULL;
        END IF;
      END $$;
    `);

    await client.query(`
      CREATE UNIQUE INDEX IF NOT EXISTS idx_users_google_id
      ON users(google_id);

      CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email
      ON users(email);
    `);

    await client.query("COMMIT");

    console.log(
      "LIYU GEBEYA database initialized successfully."
    );
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

// Welcome endpoint
app.get("/", (req, res) => {
  res.json({
    success: true,
    message: "Welcome to LIYU GEBEYA API"
  });
});

// Backend health
app.get("/health", (req, res) => {
  res.json({
    success: true,
    status: "Backend is running"
  });
});

// Database health
app.get("/db-health", async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT NOW() AS database_time"
    );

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

// Temporary diagnostic endpoint to inspect existing table columns
app.get("/db-inspect", async (req, res) => {
  try {
    const tables = await pool.query(`
      SELECT table_name, column_name, data_type
      FROM information_schema.columns
      WHERE table_schema = current_schema()
      ORDER BY table_name, ordinal_position
    `);

    res.json({
      success: true,
      columns: tables.rows
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      message: error.message
    });
  }
});

// Database record counts
app.get("/db-counts", async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        (SELECT COUNT(*) FROM users) AS users,
        (SELECT COUNT(*) FROM advertisements) AS advertisements,
        (SELECT COUNT(*) FROM advertisement_images) AS images
    `);

    res.json({
      success: true,
      counts: {
        users: Number(result.rows[0].users),
        advertisements: Number(result.rows[0].advertisements),
        images: Number(result.rows[0].images)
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

// Start server and log any initialization warning without crashing
async function startServer() {
  try {
    await initializeDatabase();
  } catch (error) {
    console.error(
      "Database initialization warning:",
      error.message
    );
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(
      `LIYU GEBEYA API running on port ${PORT}`
    );
  });
}

startServer();
