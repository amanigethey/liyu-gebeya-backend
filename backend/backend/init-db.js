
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

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    // Remove old empty database tables.
    await client.query(`
      DROP TABLE IF EXISTS
        listing_images,
        listings,
        saved_advertisements,
        seller_profiles,
        advertisement_images,
        advertisements,
        users,
        categories
      CASCADE;
    `);

    // Read the current database schema.
    const schemaPath = path.join(__dirname, "schema.sql");
    const schema = fs.readFileSync(schemaPath, "utf8");

    // Create all tables using the new schema.
    await client.query(schema);

    await client.query("COMMIT");

    console.log(
      "LIYU GEBEYA database initialized successfully."
    );

  } catch (error) {
    await client.query("ROLLBACK");

    console.error(
      "Database initialization failed:",
      error.message
    );

    throw error;

  } finally {
    client.release();
    await pool.end();
  }
}

initializeDatabase().catch((error) => {
  console.error("Initialization stopped:", error.message);
  process.exit(1);
});
