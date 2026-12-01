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
