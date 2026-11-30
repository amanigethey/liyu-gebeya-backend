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

app.post("/ads/:id/sponsor", requireAuth, async (req, res) => {
  const adId = Number(req.params.id);
  const days = Math.min(Math.max(Number(req.body?.days) || 7, 1), 30);
  const dailyRateEtb = 50.0;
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
