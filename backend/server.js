app.post("/auth/google", rateLimit(20, 60000), async (req, res) => {
  const { googleId, email, fullName, displayName, profileImage, city } = req.body || {};
  if (!googleId || !email) {
    return res.status(400).json({ success: false, message: "googleId and email are required" });
  }
  const normalizedEmail = String(email).trim().toLowerCase();
  const normalizedGoogleId = String(googleId).trim();
  const rawName = fullName || displayName;
  const cleanName =
    rawName && String(rawName).trim()
      ? String(rawName).trim()
      : normalizedEmail.split("@")[0] || "Liyu User";
  const cleanPhoto = profileImage && String(profileImage).trim() ? String(profileImage).trim() : null;
  const cleanCity = city && String(city).trim() ? String(city).trim() : "Addis Ababa";

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const existing = await client.query(
      `SELECT id FROM users WHERE google_id = $1::text OR LOWER(email) = $2::text LIMIT 1`,
      [normalizedGoogleId, normalizedEmail]
    );
    let userRes;
    if (existing.rows.length > 0) {
      userRes = await client.query(
        `UPDATE users
         SET google_id = COALESCE(google_id, $1::text),
             email = COALESCE(email, $2::text),
             full_name = COALESCE($3::text, full_name),
             display_name = COALESCE($4::text, display_name, 'Liyu User'),
             profile_image = COALESCE($5::text, profile_image),
             updated_at = NOW()
         WHERE id = $6
         RETURNING id, google_id, full_name, display_name, phone_number, email, city, profile_image, auth_provider`,
        [normalizedGoogleId, normalizedEmail, cleanName, cleanName, cleanPhoto, existing.rows[0].id]
      );
    } else {
      userRes = await client.query(
        `INSERT INTO users (google_id, email, full_name, display_name, profile_image, city, auth_provider)
         VALUES ($1::text, $2::text, $3::text, $4::text, $5::text, $6::text, 'google')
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
    const existing = await client.query(
      `SELECT id FROM users WHERE phone_number = $1::text OR ($2::text IS NOT NULL AND LOWER(email) = $3::text) LIMIT 1`,
      [normalizedPhone, cleanEmail, cleanEmail]
    );
    let userRes;
    if (existing.rows.length > 0) {
      userRes = await client.query(
        `UPDATE users
         SET phone_number = COALESCE($1::text, phone_number),
             full_name = COALESCE($2::text, full_name),
             display_name = COALESCE($3::text, display_name, $4::text),
             email = COALESCE($5::text, email),
             city = COALESCE($6::text, city),
             updated_at = NOW()
         WHERE id = $7
         RETURNING id, google_id, full_name, display_name, phone_number, email, city, profile_image, auth_provider`,
        [normalizedPhone, rawName ? cleanName : null, rawName ? cleanName : null, fallbackName, cleanEmail, cleanCity, existing.rows[0].id]
      );
    } else {
      userRes = await client.query(
        `INSERT INTO users (phone_number, full_name, display_name, email, city, auth_provider)
         VALUES ($1::text, $2::text, $3::text, $4::text, $5::text, 'phone')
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
