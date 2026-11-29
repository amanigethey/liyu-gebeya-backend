
const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");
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

// Welcome endpoint
app.get("/", (req, res) => {
  res.json({
    success: true,
    message: "Welcome to LIYU GEBEYA API"
  });
});

// Backend health check
app.get("/health", (req, res) => {
  res.json({
    success: true,
    status: "Backend is running"
  });
});

// Database health check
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

// Start server
async function startServer() {
  try {
    await pool.query("SELECT 1");

    app.listen(PORT, "0.0.0.0", () => {
      console.log(
        `LIYU GEBEYA API running on port ${PORT}`
      );
    });
  } catch (error) {
    console.error(
      "Server startup failed:",
      error.message
    );

    process.exit(1);
  }
}

startServer();
