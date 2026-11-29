
const { Pool } = require("pg");
const fs = require("fs");
const path = require("path");
require("dotenv").config();

async function initializeDatabase() {
  if (!process.env.DATABASE_URL) {
    throw new Error("DATABASE_URL is not configured");
  }

  const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    connectionTimeoutMillis: 10000,
    ssl: { rejectUnauthorized: false }
  });

  let client;

  try {
    client = await pool.connect();
    await client.query("BEGIN");

    const schemaPath = path.join(__dirname, "schema.sql");
    const schema = fs.readFileSync(schemaPath, "utf8");

    await client.query(schema);

    // Safely update an existing users table.
    await client.query(`
      ALTER TABLE users
        ADD COLUMN IF NOT EXISTS google_id TEXT,
        ADD COLUMN IF NOT EXISTS email VARCHAR(255),
        ADD COLUMN IF NOT EXISTS city VARCHAR(100) DEFAULT 'Addis Ababa',
        ADD COLUMN IF NOT EXISTS auth_provider VARCHAR(30)
          NOT NULL DEFAULT 'google';
    `);

    // Allow registration without a password.
    await client.query(`
      DO $$
      BEGIN
        IF EXISTS (
          SELECT 1
          FROM information_schema.columns
          WHERE table_name = 'users'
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

    console.log("LIYU GEBEYA database initialized successfully.");
  } catch (error) {
    if (client) await client.query("ROLLBACK");
    console.error("Database initialization failed:", error.message);
    throw error;
  } finally {
    if (client) client.release();
    await pool.end();
  }
}

initializeDatabase().catch((error) => {
  console.error("Initialization stopped:", error.message);
  process.exit(1);
});
