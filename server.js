const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");
const crypto = require("crypto");

const app = express();

app.use(cors());
app.use(express.json({ limit: "1mb" }));

const PORT = process.env.PORT || 10000;

const DATABASE_URL = process.env.DATABASE_URL;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "Bhavy0122@";
const AD_DIRECT_LINK = process.env.AD_DIRECT_LINK || "";
// Database reset is intentionally disabled in production code.
// Never drop user balances, points, sessions, or withdrawals on a Render restart.
const RESET_DATABASE_ON_START = false;
if (String(process.env.RESET_DATABASE_ON_START || "false").toLowerCase() === "true") {
  console.warn("RESET_DATABASE_ON_START=true was ignored to protect existing application data.");
}

if (!DATABASE_URL) {
  console.error("DATABASE_URL environment variable is missing.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: {
    rejectUnauthorized: false
  }
});


const WEEKLY_PRIZE_POOL = 2250000000;
const MIN_WITHDRAWAL = 75000000;
const ADS_TO_QUALIFY = 400;
const AD_MIN_SECONDS = 15;

const RANK_REWARDS = {
  1: 1000000000,
  2: 750000000,
  3: 500000000
};

function randomId(length = 10) {
  return crypto
    .randomBytes(Math.ceil(length / 2))
    .toString("hex")
    .slice(0, length)
    .toUpperCase();
}

function createUserId() {
  return "BD" + randomId(24);
}

function createToken() {
  return crypto.randomBytes(32).toString("hex");
}

function normalizeEmail(value) {
  return String(value || "").trim().toLowerCase();
}

function makePasswordHash(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(String(password), salt, 64).toString("hex");
  return `scrypt:${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  try {
    const [scheme, salt, hash] = String(stored || "").split(":");
    if (scheme !== "scrypt" || !salt || !hash) return false;
    const actual = crypto.scryptSync(String(password), salt, 64);
    const expected = Buffer.from(hash, "hex");
    return expected.length === actual.length && crypto.timingSafeEqual(actual, expected);
  } catch (_) {
    return false;
  }
}

function publicUser(row) {
  return {
    user_id: row.user_id,
    email: row.email || null,
    display_name: row.display_name || null,
    balance: row.balance,
    weekly_points: row.weekly_points,
    weekly_ads: row.weekly_ads,
    total_ads: row.total_ads,
    qualified: row.qualified,
    created_at: row.created_at
  };
}

function normalizeAddress(address) {
  return String(address || "").trim();
}

function isValidBep20Address(address) {
  return /^0x[a-fA-F0-9]{40}$/.test(address);
}

function getWeekStart() {
  const now = new Date();

  const day = now.getUTCDay();
  const diff = day === 0 ? -6 : 1 - day;

  const monday = new Date(
    Date.UTC(
      now.getUTCFullYear(),
      now.getUTCMonth(),
      now.getUTCDate() + diff
    )
  );

  return monday.toISOString().slice(0, 10);
}

function getNextMondayUTC() {
  const now = new Date();

  const day = now.getUTCDay();
  const daysUntilMonday = day === 0 ? 1 : 8 - day;

  const nextMonday = new Date(
    Date.UTC(
      now.getUTCFullYear(),
      now.getUTCMonth(),
      now.getUTCDate() + daysUntilMonday
    )
  );

  return nextMonday.toISOString();
}

async function query(text, params = []) {
  return pool.query(text, params);
}

async function initializeDatabase() {
  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    // Existing tables and records are preserved on every startup.
    // Weekly contest resets must use the protected /api/admin/reset-week endpoint.

    await client.query(`
      CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        user_id VARCHAR(32) UNIQUE NOT NULL,
        email VARCHAR(254) UNIQUE,
        password_hash TEXT,
        display_name VARCHAR(40),
        balance BIGINT NOT NULL DEFAULT 0,
        weekly_points INTEGER NOT NULL DEFAULT 0,
        weekly_ads INTEGER NOT NULL DEFAULT 0,
        total_ads INTEGER NOT NULL DEFAULT 0,
        qualified BOOLEAN NOT NULL DEFAULT FALSE,
        created_at TIMESTAMP DEFAULT NOW(),
        updated_at TIMESTAMP DEFAULT NOW()
      );
    `);

    await client.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS email VARCHAR(254)`);
    await client.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS password_hash TEXT`);
    await client.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS display_name VARCHAR(40)`);
    await client.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS device_key_hash CHAR(64)`);
    await client.query(`CREATE UNIQUE INDEX IF NOT EXISTS users_device_key_hash_unique_idx ON users (device_key_hash) WHERE device_key_hash IS NOT NULL`);
    await client.query(`CREATE UNIQUE INDEX IF NOT EXISTS users_email_unique_idx ON users (LOWER(email)) WHERE email IS NOT NULL`);

    await client.query(`
      CREATE TABLE IF NOT EXISTS withdrawals (
        id SERIAL PRIMARY KEY,
        user_id VARCHAR(32) NOT NULL,
        address VARCHAR(42) NOT NULL,
        amount BIGINT NOT NULL,
        status VARCHAR(20) NOT NULL DEFAULT 'pending',
        admin_note TEXT DEFAULT '',
        created_at TIMESTAMP DEFAULT NOW(),
        updated_at TIMESTAMP DEFAULT NOW()
      );
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS ad_sessions (
        id SERIAL PRIMARY KEY,
        session_token VARCHAR(100) UNIQUE NOT NULL,
        user_id VARCHAR(32) NOT NULL,
        started_at TIMESTAMP NOT NULL,
        claimed BOOLEAN NOT NULL DEFAULT FALSE,
        created_at TIMESTAMP DEFAULT NOW()
      );
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS user_sessions (
        token VARCHAR(100) PRIMARY KEY,
        user_id VARCHAR(32) NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
        created_at TIMESTAMP NOT NULL DEFAULT NOW()
      );
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS admin_sessions (
        token VARCHAR(100) PRIMARY KEY,
        created_at TIMESTAMP NOT NULL DEFAULT NOW()
      );
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS app_settings (
        id INTEGER PRIMARY KEY,
        countdown_text VARCHAR(100) NOT NULL DEFAULT '7 day left',
        week_start DATE NOT NULL,
        updated_at TIMESTAMP DEFAULT NOW()
      );
    `);

    const weekStart = getWeekStart();

    await client.query(`
      INSERT INTO app_settings (id, countdown_text, week_start)
      VALUES (1, '7 day left', $1)
      ON CONFLICT (id)
      DO NOTHING;
    `, [weekStart]);

    await client.query("COMMIT");

    console.log("Database initialized successfully.");
  } catch (error) {
    await client.query("ROLLBACK");
    console.error("Database initialization error:", error);
    throw error;
  } finally {
    client.release();
  }
}

async function requireUser(req, res, next) {
  try {
    const auth = req.headers.authorization || "";
    if (!auth.startsWith("Bearer ")) {
      return res.status(401).json({ success: false, message: "Unauthorized" });
    }
    const token = auth.slice(7).trim();
    const result = await query(
      `SELECT user_id FROM user_sessions WHERE token = $1`,
      [token]
    );
    if (!result.rows.length) {
      return res.status(401).json({ success: false, message: "Session expired" });
    }
    req.userId = result.rows[0].user_id;
    next();
  } catch (error) {
    console.error("User authentication error:", error);
    res.status(500).json({ success: false, message: "Authentication service unavailable" });
  }
}

async function requireAdmin(req, res, next) {
  try {
    const auth = req.headers.authorization || "";
    if (!auth.startsWith("Bearer ")) {
      return res.status(401).json({ success: false, message: "Admin login required" });
    }
    const token = auth.slice(7).trim();
    const result = await query(
      `SELECT token FROM admin_sessions WHERE token = $1`,
      [token]
    );
    if (!result.rows.length) {
      return res.status(401).json({ success: false, message: "Invalid admin session" });
    }
    next();
  } catch (error) {
    console.error("Admin authentication error:", error);
    res.status(500).json({ success: false, message: "Authentication service unavailable" });
  }
}

app.get("/", (req, res) => {
  res.json({
    status: "Active",
    app: "BABYDOGE Weekly Contest Backend",
    version: "1.2.0-anonymous-safe"
  });
});

app.get("/api/health", async (req, res) => {
  try {
    await query("SELECT 1");
    res.json({
      success: true,
      status: "healthy",
      app: "BABYDOGE Weekly Contest Backend",
      version: "1.2.0-anonymous-safe",
      database: "connected",
      userCreateRoute: "POST /api/user/guest",
      accountSystem: "anonymous device-key recovery",
      userSignupRoute: "POST /api/user/signup",
      userLoginRoute: "POST /api/user/login",
      userMeRoute: "GET /api/user/me",
      adMinimumSeconds: AD_MIN_SECONDS
    });
  } catch (error) {
    console.error("Health check failed:", error);
    res.status(503).json({
      success: false,
      status: "unhealthy",
      database: "unavailable"
    });
  }
});

app.get("/api/config", async (req, res) => {
  try {
    const settings = await query(`
      SELECT countdown_text
      FROM app_settings
      WHERE id = 1
    `);

    res.json({
      success: true,
      adDirectLink: AD_DIRECT_LINK,
      adMinimumSeconds: AD_MIN_SECONDS,
      minWithdrawal: MIN_WITHDRAWAL,
      qualifyAds: ADS_TO_QUALIFY,
      prizePool: WEEKLY_PRIZE_POOL,
      countdownText:
        settings.rows[0]?.countdown_text || "7 day left"
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      message: "Failed to load configuration"
    });
  }
});

/* =========================
   USER
========================= */

app.post("/api/user/signup", async (req, res) => {
  const email = normalizeEmail(req.body.email);
  const password = String(req.body.password || "");
  const displayName = String(req.body.displayName || "").trim().slice(0, 40);

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ success: false, message: "Enter a valid email address." });
  }
  if (password.length < 8 || password.length > 128) {
    return res.status(400).json({ success: false, message: "Password must be 8 to 128 characters." });
  }
  if (!displayName) {
    return res.status(400).json({ success: false, message: "Enter your display name." });
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const existing = await client.query("SELECT user_id FROM users WHERE LOWER(email) = $1 FOR UPDATE", [email]);
    if (existing.rows.length) {
      await client.query("ROLLBACK");
      return res.status(409).json({ success: false, message: "An account with this email already exists. Please log in." });
    }

    let newUserId;
    for (let attempt = 0; attempt < 8; attempt++) {
      newUserId = createUserId();
      const collision = await client.query("SELECT 1 FROM users WHERE user_id = $1", [newUserId]);
      if (!collision.rows.length) break;
      newUserId = null;
    }
    if (!newUserId) throw new Error("Could not generate a unique user ID. Please retry.");

    const created = await client.query(`
      INSERT INTO users (user_id, email, password_hash, display_name, balance, weekly_points, weekly_ads, total_ads, qualified)
      VALUES ($1, $2, $3, $4, 0, 0, 0, 0, false)
      RETURNING user_id, email, display_name, balance, weekly_points, weekly_ads, total_ads, qualified, created_at
    `, [newUserId, email, makePasswordHash(password), displayName]);
    const token = createToken();
    await client.query("INSERT INTO user_sessions (token, user_id) VALUES ($1, $2)", [token, newUserId]);
    await client.query("COMMIT");
    return res.json({ success: true, user: publicUser(created.rows[0]), token });
  } catch (error) {
    await client.query("ROLLBACK");
    if (error.code === "23505") return res.status(409).json({ success: false, message: "This email is already registered. Please log in." });
    console.error("Signup error:", error);
    return res.status(500).json({ success: false, message: "Could not create account. Please try again." });
  } finally {
    client.release();
  }
});

app.post("/api/user/login", async (req, res) => {
  try {
    const email = normalizeEmail(req.body.email);
    const password = String(req.body.password || "");
    const result = await query(`
      SELECT user_id, email, password_hash, display_name, balance, weekly_points, weekly_ads, total_ads, qualified, created_at
      FROM users WHERE LOWER(email) = $1 LIMIT 1
    `, [email]);
    if (!result.rows.length || !verifyPassword(password, result.rows[0].password_hash)) {
      return res.status(401).json({ success: false, message: "Incorrect email or password." });
    }
    const user = result.rows[0];
    const token = createToken();
    await query("INSERT INTO user_sessions (token, user_id) VALUES ($1, $2)", [token, user.user_id]);
    return res.json({ success: true, user: publicUser(user), token });
  } catch (error) {
    console.error("Login error:", error);
    return res.status(500).json({ success: false, message: "Login service is temporarily unavailable." });
  }
});

app.post("/api/user/secure-account", requireUser, async (req, res) => {
  const email = normalizeEmail(req.body.email);
  const password = String(req.body.password || "");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ success: false, message: "Enter a valid email address." });
  if (password.length < 8 || password.length > 128) return res.status(400).json({ success: false, message: "Password must be 8 to 128 characters." });
  try {
    const result = await query(`UPDATE users SET email = $1, password_hash = $2, updated_at = NOW() WHERE user_id = $3 AND (email IS NULL OR email = $1) RETURNING user_id, email`, [email, makePasswordHash(password), req.userId]);
    if (!result.rows.length) return res.status(409).json({ success: false, message: "This email is already linked to another account." });
    return res.json({ success: true, message: "Account recovery is now protected by your email and password." });
  } catch (error) {
    if (error.code === "23505") return res.status(409).json({ success: false, message: "This email is already linked to another account." });
    console.error("Secure account error:", error);
    return res.status(500).json({ success: false, message: "Could not secure account." });
  }
});

// Anonymous account system: a random private device key silently restores the same
// account on the same installation. The public User ID is never used as a password.
app.post("/api/user/guest", async (req, res) => {
  const deviceKey = String(req.body.deviceKey || "").trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(deviceKey)) {
    return res.status(400).json({ success: false, message: "Invalid device credential." });
  }

  const deviceKeyHash = crypto.createHash("sha256").update(deviceKey).digest("hex");
  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    // First choice: restore by the private device credential.
    let found = await client.query(
      `SELECT user_id, email, display_name, balance, weekly_points, weekly_ads, total_ads, qualified, created_at
       FROM users WHERE device_key_hash = $1 FOR UPDATE`,
      [deviceKeyHash]
    );

    // Migration path: if the old bearer session is still valid, bind this device
    // credential to that existing account instead of creating a duplicate.
    if (!found.rows.length) {
      const auth = req.headers.authorization || "";
      const oldToken = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
      if (oldToken) {
        const oldSession = await client.query(
          `SELECT user_id FROM user_sessions WHERE token = $1`, [oldToken]
        );
        if (oldSession.rows.length) {
          const existingUser = await client.query(
            `SELECT user_id, email, display_name, balance, weekly_points, weekly_ads, total_ads, qualified, created_at, device_key_hash
             FROM users WHERE user_id = $1 FOR UPDATE`, [oldSession.rows[0].user_id]
          );
          if (existingUser.rows.length && !existingUser.rows[0].device_key_hash) {
            const bound = await client.query(
              `UPDATE users SET device_key_hash = $1, updated_at = NOW() WHERE user_id = $2 AND device_key_hash IS NULL
               RETURNING user_id, email, display_name, balance, weekly_points, weekly_ads, total_ads, qualified, created_at`,
              [deviceKeyHash, oldSession.rows[0].user_id]
            );
            if (bound.rows.length) found = bound;
          }
        }
      }
    }

    let user;
    if (found.rows.length) {
      user = found.rows[0];
    } else {
      // Create a new account only when this private device credential is unknown.
      let newUserId = null;
      for (let attempt = 0; attempt < 12; attempt++) {
        const candidate = createUserId();
        const collision = await client.query(`SELECT 1 FROM users WHERE user_id = $1`, [candidate]);
        if (!collision.rows.length) { newUserId = candidate; break; }
      }
      if (!newUserId) throw new Error("Could not generate a unique User ID.");
      const created = await client.query(`
        INSERT INTO users (user_id, device_key_hash, balance, weekly_points, weekly_ads, total_ads, qualified)
        VALUES ($1, $2, 0, 0, 0, 0, false)
        RETURNING user_id, email, display_name, balance, weekly_points, weekly_ads, total_ads, qualified, created_at
      `, [newUserId, deviceKeyHash]);
      user = created.rows[0];
    }

    const token = createToken();
    await client.query(`INSERT INTO user_sessions (token, user_id) VALUES ($1, $2)`, [token, user.user_id]);
    await client.query("COMMIT");
    return res.json({ success: true, user: publicUser(user), token, restored: Boolean(found.rows.length) });
  } catch (error) {
    await client.query("ROLLBACK");
    if (error.code === "23505") {
      // A simultaneous request may have created/bound the same device credential.
      try {
        const retry = await query(
          `SELECT user_id, email, display_name, balance, weekly_points, weekly_ads, total_ads, qualified, created_at
           FROM users WHERE device_key_hash = $1`, [deviceKeyHash]
        );
        if (retry.rows.length) {
          const token = createToken();
          await query(`INSERT INTO user_sessions (token, user_id) VALUES ($1, $2)`, [token, retry.rows[0].user_id]);
          return res.json({ success: true, user: publicUser(retry.rows[0]), token, restored: true });
        }
      } catch (retryError) { console.error("Guest recovery retry failed:", retryError); }
    }
    console.error("Guest account initialization error:", error);
    return res.status(500).json({ success: false, message: "Could not safely initialize your account. Please retry." });
  } finally {
    client.release();
  }
});

// Older frontend builds should move to /api/user/guest. Keep this route explicit
// so stale clients receive a clear response rather than a misleading missing route.
app.post("/api/user/create", (req, res) => {
  return res.status(410).json({ success: false, message: "Please refresh the app to use secure automatic account recovery." });
});

app.get("/api/user/me", requireUser, async (req, res) => {
  try {
    const result = await query(
      `SELECT user_id, email, display_name, balance, weekly_points, weekly_ads, total_ads, qualified, created_at FROM users WHERE user_id = $1`,
      [req.userId]
    );

    if (!result.rows.length) {
      return res.status(404).json({
        success: false,
        message: "User not found"
      });
    }

    res.json({
      success: true,
      user: result.rows[0]
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      message: "Failed to load user"
    });
  }
});

/* =========================
   ADS
========================= */

app.post("/api/ad/start", requireUser, async (req, res) => {
  try {
    if (!AD_DIRECT_LINK) {
      return res.status(500).json({
        success: false,
        message: "Ad direct link is not configured."
      });
    }

    const sessionToken = createToken();

    await query(`
      INSERT INTO ad_sessions (
        session_token,
        user_id,
        started_at,
        claimed
      )
      VALUES ($1, $2, NOW(), false)
    `, [
      sessionToken,
      req.userId
    ]);

    res.json({
      success: true,
      sessionToken,
      adUrl: AD_DIRECT_LINK,
      minimumSeconds: AD_MIN_SECONDS
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      message: "Could not start advertisement"
    });
  }
});

app.post("/api/ad/claim", requireUser, async (req, res) => {
  const client = await pool.connect();

  try {
    const { sessionToken } = req.body;

    if (!sessionToken) {
      return res.status(400).json({
        success: false,
        message: "Ad session missing"
      });
    }

    await client.query("BEGIN");

    const sessionResult = await client.query(`
      SELECT *,
        EXTRACT(EPOCH FROM (NOW() - started_at)) AS elapsed_seconds
      FROM ad_sessions
      WHERE session_token = $1
        AND user_id = $2
      FOR UPDATE
    `, [
      sessionToken,
      req.userId
    ]);

    if (!sessionResult.rows.length) {
      await client.query("ROLLBACK");

      return res.status(400).json({
        success: false,
        message: "Invalid ad session"
      });
    }

    const session = sessionResult.rows[0];

    if (session.claimed) {
      await client.query("ROLLBACK");

      return res.status(400).json({
        success: false,
        message: "This ad has already been claimed"
      });
    }

    const elapsedSeconds = Number(session.elapsed_seconds || 0);

    if (elapsedSeconds < AD_MIN_SECONDS) {
      await client.query("ROLLBACK");

      return res.json({
        success: true,
        rewarded: false,
        elapsedSeconds: Math.floor(elapsedSeconds),
        message: "Watch ads for minimum 15 seconds."
      });
    }

    const updated = await client.query(`
      UPDATE users
      SET
        weekly_points = weekly_points + 1,
        weekly_ads = weekly_ads + 1,
        total_ads = total_ads + 1,
        qualified = CASE
          WHEN weekly_ads + 1 >= $2 THEN TRUE
          ELSE qualified
        END,
        updated_at = NOW()
      WHERE user_id = $1
      RETURNING *
    `, [
      req.userId,
      ADS_TO_QUALIFY
    ]);

    if (!updated.rows.length) {
      await client.query("ROLLBACK");
      return res.status(404).json({
        success: false,
        rewarded: false,
        message: "User account no longer exists. No reward was added."
      });
    }

    await client.query(`
      UPDATE ad_sessions
      SET claimed = true
      WHERE session_token = $1
    `, [sessionToken]);

    await client.query("COMMIT");

    res.json({
      success: true,
      rewarded: true,
      reward: 1,
      user: updated.rows[0],
      message: "+1 point added"
    });
  } catch (error) {
    await client.query("ROLLBACK");

    console.error(error);

    res.status(500).json({
      success: false,
      message: "Failed to claim ad reward"
    });
  } finally {
    client.release();
  }
});

/* =========================
   LEADERBOARD
========================= */

app.get("/api/leaderboard", requireUser, async (req, res) => {
  try {
    const users = await query(`
      SELECT
        user_id,
        weekly_points,
        weekly_ads,
        qualified
      FROM users
      ORDER BY weekly_points DESC, created_at ASC
    `);

    const leaderboard = users.rows.map((user, index) => {
      const rank = index + 1;

      let reward = 0;

      if (rank <= 3) {
        reward = RANK_REWARDS[rank];
      }

      return {
        rank,
        user_id: user.user_id,
        weekly_points: Number(user.weekly_points),
        weekly_ads: Number(user.weekly_ads),
        qualified: user.qualified,
        reward
      };
    });

    const settings = await query(`
      SELECT countdown_text
      FROM app_settings
      WHERE id = 1
    `);

    res.json({
      success: true,
      prizePool: WEEKLY_PRIZE_POOL,
      countdownText:
        settings.rows[0]?.countdown_text || "7 day left",
      leaderboard
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      message: "Failed to load leaderboard"
    });
  }
});

/* =========================
   WITHDRAW
========================= */

app.post("/api/withdraw", requireUser, async (req, res) => {
  const client = await pool.connect();

  try {
    const address = normalizeAddress(req.body.address);
    const amount = Number(req.body.amount);

    if (!isValidBep20Address(address)) {
      return res.status(400).json({
        success: false,
        message: "Enter a valid BEP-20 address."
      });
    }

    if (!Number.isSafeInteger(amount)) {
      return res.status(400).json({
        success: false,
        message: "Invalid withdrawal amount."
      });
    }

    if (amount < MIN_WITHDRAWAL) {
      return res.status(400).json({
        success: false,
        message: `Minimum withdrawal is ${MIN_WITHDRAWAL.toLocaleString()} BABYDOGE.`
      });
    }

    await client.query("BEGIN");

    const userResult = await client.query(`
      SELECT *
      FROM users
      WHERE user_id = $1
      FOR UPDATE
    `, [req.userId]);

    if (!userResult.rows.length) {
      await client.query("ROLLBACK");

      return res.status(404).json({
        success: false,
        message: "User not found."
      });
    }

    const user = userResult.rows[0];

    if (Number(user.balance) < amount) {
      await client.query("ROLLBACK");

      return res.status(400).json({
        success: false,
        message: "Insufficient BABYDOGE balance."
      });
    }

    await client.query(`
      UPDATE users
      SET
        balance = balance - $1,
        updated_at = NOW()
      WHERE user_id = $2
    `, [
      amount,
      req.userId
    ]);

    const withdrawal = await client.query(`
      INSERT INTO withdrawals (
        user_id,
        address,
        amount,
        status
      )
      VALUES ($1, $2, $3, 'pending')
      RETURNING *
    `, [
      req.userId,
      address,
      amount
    ]);

    await client.query("COMMIT");

    res.json({
      success: true,
      withdrawal: withdrawal.rows[0]
    });
  } catch (error) {
    await client.query("ROLLBACK");

    console.error(error);

    res.status(500).json({
      success: false,
      message: "Withdrawal failed."
    });
  } finally {
    client.release();
  }
});

app.get("/api/withdrawals", requireUser, async (req, res) => {
  try {
    const result = await query(`
      SELECT *
      FROM withdrawals
      WHERE user_id = $1
      ORDER BY created_at DESC
    `, [req.userId]);

    res.json({
      success: true,
      withdrawals: result.rows
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      message: "Failed to load withdrawals."
    });
  }
});

/* =========================
   ADMIN LOGIN
========================= */

app.post("/api/admin/login", async (req, res) => {
  try {
    const password = String(req.body.password || "");

    if (password !== ADMIN_PASSWORD) {
      return res.status(401).json({
        success: false,
        message: "Wrong password."
      });
    }

    const token = createToken();

    await query(`INSERT INTO admin_sessions (token) VALUES ($1)`, [token]);

    res.json({
      success: true,
      token
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      message: "Admin login failed."
    });
  }
});

/* =========================
   ADMIN STATS
========================= */

app.get("/api/admin/stats", requireAdmin, async (req, res) => {
  try {
    const users = await query(`
      SELECT
        COUNT(*) AS total_users,
        COALESCE(SUM(weekly_ads), 0) AS weekly_ads,
        COALESCE(SUM(total_ads), 0) AS total_ads,
        COALESCE(SUM(balance), 0) AS total_balance,
        COALESCE(SUM(weekly_points), 0) AS total_points,
        COALESCE(SUM(CASE WHEN qualified THEN 1 ELSE 0 END), 0) AS qualified_users
      FROM users
    `);

    const withdrawals = await query(`
      SELECT
        COUNT(*) AS total_withdrawals,
        COALESCE(SUM(amount), 0) AS total_withdrawal_amount
      FROM withdrawals
    `);

    const pending = await query(`
      SELECT COUNT(*) AS pending
      FROM withdrawals
      WHERE status = 'pending'
    `);

    const settings = await query(`
      SELECT *
      FROM app_settings
      WHERE id = 1
    `);

    res.json({
      success: true,
      users: users.rows[0],
      withdrawals: withdrawals.rows[0],
      pendingWithdrawals: pending.rows[0].pending,
      settings: settings.rows[0]
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      message: "Failed to load admin stats."
    });
  }
});

/* =========================
   ADMIN USERS
========================= */

app.get("/api/admin/users", requireAdmin, async (req, res) => {
  try {
    const result = await query(`
      SELECT *
      FROM users
      ORDER BY weekly_points DESC, created_at ASC
    `);

    res.json({
      success: true,
      users: result.rows
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      message: "Failed to load users."
    });
  }
});

/* =========================
   ADMIN ADD BALANCE
========================= */

app.post("/api/admin/add-balance", requireAdmin, async (req, res) => {
  try {
    const userId = String(req.body.userId || "").trim();
    const amount = Number(req.body.amount);

    if (!userId) {
      return res.status(400).json({
        success: false,
        message: "User ID required."
      });
    }

    if (!Number.isSafeInteger(amount) || amount <= 0) {
      return res.status(400).json({
        success: false,
        message: "Invalid amount."
      });
    }

    const result = await query(`
      UPDATE users
      SET
        balance = balance + $1,
        updated_at = NOW()
      WHERE user_id = $2
      RETURNING *
    `, [
      amount,
      userId
    ]);

    if (!result.rows.length) {
      return res.status(404).json({
        success: false,
        message: "User not found."
      });
    }

    res.json({
      success: true,
      user: result.rows[0]
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      message: "Could not add balance."
    });
  }
});

/* =========================
   ADMIN WITHDRAWALS
========================= */

app.get("/api/admin/withdrawals", requireAdmin, async (req, res) => {
  try {
    const result = await query(`
      SELECT *
      FROM withdrawals
      ORDER BY created_at DESC
    `);

    res.json({
      success: true,
      withdrawals: result.rows
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      message: "Failed to load withdrawal requests."
    });
  }
});

app.post(
  "/api/admin/withdrawal/status",
  requireAdmin,
  async (req, res) => {
    try {
      const id = Number(req.body.id);
      const status = String(req.body.status || "").toLowerCase();
      const adminNote = String(req.body.adminNote || "");

      const allowed = [
        "pending",
        "completed",
        "rejected"
      ];

      if (!Number.isInteger(id) || !allowed.includes(status)) {
        return res.status(400).json({
          success: false,
          message: "Invalid request."
        });
      }

      const result = await query(`
        UPDATE withdrawals
        SET
          status = $1,
          admin_note = $2,
          updated_at = NOW()
        WHERE id = $3
        RETURNING *
      `, [
        status,
        adminNote,
        id
      ]);

      if (!result.rows.length) {
        return res.status(404).json({
          success: false,
          message: "Withdrawal not found."
        });
      }

      res.json({
        success: true,
        withdrawal: result.rows[0]
      });
    } catch (error) {
      console.error(error);

      res.status(500).json({
        success: false,
        message: "Could not update withdrawal."
      });
    }
  }
);

/* =========================
   ADMIN COUNTDOWN
========================= */

app.post("/api/admin/countdown", requireAdmin, async (req, res) => {
  try {
    const countdownText = String(
      req.body.countdownText || ""
    ).trim();

    if (!countdownText) {
      return res.status(400).json({
        success: false,
        message: "Countdown text required."
      });
    }

    const result = await query(`
      UPDATE app_settings
      SET
        countdown_text = $1,
        updated_at = NOW()
      WHERE id = 1
      RETURNING *
    `, [
      countdownText
    ]);

    res.json({
      success: true,
      settings: result.rows[0]
    });
  } catch (error) {
    console.error(error);

    res.status(500).json({
      success: false,
      message: "Could not update countdown."
    });
  }
});

/* =========================
   ADMIN RESET WEEK
========================= */

app.post("/api/admin/reset-week", requireAdmin, async (req, res) => {
  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    await client.query(`
      UPDATE users
      SET
        weekly_points = 0,
        weekly_ads = 0,
        qualified = false,
        updated_at = NOW()
    `);

    await client.query(`
      UPDATE app_settings
      SET
        week_start = $1,
        countdown_text = '7 day left',
        updated_at = NOW()
      WHERE id = 1
    `, [
      getWeekStart()
    ]);

    await client.query("COMMIT");

    res.json({
      success: true,
      message: "Weekly contest has been reset."
    });
  } catch (error) {
    await client.query("ROLLBACK");

    console.error(error);

    res.status(500).json({
      success: false,
      message: "Failed to reset weekly contest."
    });
  } finally {
    client.release();
  }
});

/* =========================
   ADMIN DELETE USER
========================= */

app.post("/api/admin/delete-user", requireAdmin, async (req, res) => {
  const client = await pool.connect();

  try {
    const userId = String(req.body.userId || "").trim();

    if (!userId) {
      return res.status(400).json({
        success: false,
        message: "User ID required."
      });
    }

    await client.query("BEGIN");

    await client.query(
      `DELETE FROM ad_sessions WHERE user_id = $1`,
      [userId]
    );

    await client.query(
      `DELETE FROM withdrawals WHERE user_id = $1`,
      [userId]
    );

    const result = await client.query(
      `DELETE FROM users WHERE user_id = $1 RETURNING *`,
      [userId]
    );

    if (!result.rows.length) {
      await client.query("ROLLBACK");

      return res.status(404).json({
        success: false,
        message: "User not found."
      });
    }

    await client.query("COMMIT");

    res.json({
      success: true,
      message: "User deleted successfully."
    });
  } catch (error) {
    await client.query("ROLLBACK");

    console.error(error);

    res.status(500).json({
      success: false,
      message: "Failed to delete user."
    });
  } finally {
    client.release();
  }
});

/* =========================
   START SERVER
========================= */

initializeDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log(
        `BABYDOGE Weekly Contest Backend running on port ${PORT}`
      );
    });
  })
  .catch((error) => {
    console.error(
      "Server startup failed:",
      error
    );

    process.exit(1);
  });
