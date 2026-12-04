
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const { Pool } = require("pg");
const crypto = require("crypto");

const app = express();
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors());
app.use(express.json({ limit: "30kb" }));
app.use(rateLimit({
  windowMs: 60000,
  limit: 120
}));

const PORT = process.env.PORT || 10000;
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "false"
    ? false
    : { rejectUnauthorized: false }
});

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const SESSION_SECRET = process.env.SESSION_SECRET;
const AD_DIRECT_LINK = process.env.AD_DIRECT_LINK || "https://example.com";

const MIN_WITHDRAWAL = 75000000;
const AD_MIN_MS = 15000;

const sha = v => crypto.createHash("sha256").update(v).digest("hex");
const token = () => crypto.randomBytes(32).toString("hex");
const newUserId = () => "BD" + crypto.randomBytes(4).toString("hex").toUpperCase();

const route = fn => (req,res,next) =>
  Promise.resolve(fn(req,res,next)).catch(next);

async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS app_users (
      id BIGSERIAL PRIMARY KEY,
      user_code TEXT UNIQUE NOT NULL,
      device_id TEXT UNIQUE NOT NULL,
      balance BIGINT NOT NULL DEFAULT 0,
      weekly_points INTEGER NOT NULL DEFAULT 0,
      weekly_ads INTEGER NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS app_sessions (
      token_hash TEXT PRIMARY KEY,
      user_id BIGINT REFERENCES app_users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS ad_sessions (
      id UUID PRIMARY KEY,
      user_id BIGINT REFERENCES app_users(id) ON DELETE CASCADE,
      started_at TIMESTAMPTZ DEFAULT NOW()
    );


    CREATE TABLE IF NOT EXISTS app_withdrawals (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT REFERENCES app_users(id),
      amount BIGINT NOT NULL,
      wallet_address TEXT NOT NULL,
      status TEXT DEFAULT 'pending',
      admin_note TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS users_points_idx
      ON app_users(weekly_points DESC);

    CREATE TABLE IF NOT EXISTS babydoge_app_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    INSERT INTO babydoge_app_settings(key,value)
    VALUES ('days_left','7')
    ON CONFLICT(key) DO NOTHING;
  `);
}


async function auth(req,res,next) {
  const t = (req.headers.authorization || "").replace(/^Bearer\s+/i,"");
  if (!t) return res.status(401).json({error:"Login required"});

  try {
    const r = await pool.query(`
      SELECT u.id,u.user_code,u.balance,u.weekly_points,u.weekly_ads
      FROM app_sessions s
      JOIN app_users u ON u.id=s.user_id
      WHERE s.token_hash=$1
    `,[sha(t)]);

    if (!r.rowCount) {
      return res.status(401).json({error:"Session expired"});
    }

    req.user = r.rows[0];
    next();
  } catch(e) {
    next(e);
  }
}

function adminAuth(req,res,next) {
  if (!ADMIN_PASSWORD || !SESSION_SECRET) {
    return res.status(503).json({error:"Admin environment variables missing"});
  }

  const expected = sha(ADMIN_PASSWORD + ":" + SESSION_SECRET);
  const supplied = String(req.headers["x-admin-token"] || "");

  if (supplied.length !== expected.length ||
      !crypto.timingSafeEqual(Buffer.from(supplied),Buffer.from(expected))) {
    return res.status(401).json({error:"Admin login required"});
  }

  next();
}

app.get("/",(req,res)=>{
  res.json({
    status:"Active",
    app:"BABYDOGE Weekly Contest API"
  });
});

app.post("/api/register",route(async(req,res)=>{
  const device = String(req.body.deviceId || "").trim();

  if (!/^[a-zA-Z0-9_-]{12,100}$/.test(device)) {
    return res.status(400).json({error:"Invalid device ID"});
  }

  let r = await pool.query(
    "SELECT * FROM app_users WHERE device_id=$1",[device]
  );

  let u = r.rows[0];

  if (!u) {
    r = await pool.query(
      `INSERT INTO app_users(user_code,device_id)
       VALUES($1,$2) RETURNING *`,
      [newUserId(),device]
    );
    u = r.rows[0];
  }

  const t = token();

  await pool.query(
    "INSERT INTO app_sessions(token_hash,user_id) VALUES($1,$2)",
    [sha(t),u.id]
  );

  res.json({
    token:t,
    user:{
      userId:u.user_code,
      balance:Number(u.balance),
      weeklyPoints:u.weekly_points,
      weeklyAds:u.weekly_ads
    }
  });
}));

app.get("/api/me",auth,route(async(req,res)=>{
  const w = await pool.query(
    `SELECT id,amount,wallet_address,status,admin_note,created_at
     FROM app_withdrawals
     WHERE user_id=$1
     ORDER BY created_at DESC LIMIT 50`,
    [req.user.id]
  );

  const s = await pool.query(
  "SELECT value FROM babydoge_app_settings WHERE key='days_left'"
);

  res.json({
    user:{
      userId:req.user.user_code,
      balance:Number(req.user.balance),
      weeklyPoints:req.user.weekly_points,
      weeklyAds:req.user.weekly_ads
    },
    withdrawals:w.rows,
    daysLeft:Number(s.rows[0]?.value || 7),
    minimumWithdrawal:MIN_WITHDRAWAL
  });
}));

app.post("/api/ad/start",auth,route(async(req,res)=>{
  // Use the same ad_sessions table created by initDB and used by this app.
  const id = crypto.randomUUID();
  await pool.query(
    "INSERT INTO ad_sessions(id,user_id,started_at) VALUES($1,$2,NOW())",
    [id,req.user.id]
  );
  res.json({success:true,sessionId:id,minWatchSeconds:15});
}));

app.post("/api/ad/complete",auth,route(async(req,res)=>{
  const id = String(req.body.sessionId || "");
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id)) {
    return res.status(400).json({error:"Invalid ad session. Please watch the ad again."});
  }
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const session = await client.query(`
      SELECT id, EXTRACT(EPOCH FROM (NOW()-started_at))*1000 AS elapsed
      FROM ad_sessions
      WHERE id=$1 AND user_id=$2
      FOR UPDATE
    `,[id,req.user.id]);

    if (!session.rowCount) {
      await client.query("ROLLBACK");
      return res.status(400).json({error:"Ad session expired or already used. Please watch again."});
    }
    if (Number(session.rows[0].elapsed) < AD_MIN_MS) {
      await client.query("DELETE FROM ad_sessions WHERE id=$1",[id]);
      await client.query("COMMIT");
      return res.status(400).json({error:"Watch ads for at least 15 seconds. No point added."});
    }

    await client.query(`
      UPDATE app_users
      SET weekly_points=weekly_points+1, weekly_ads=weekly_ads+1
      WHERE id=$1
    `,[req.user.id]);
    await client.query("DELETE FROM ad_sessions WHERE id=$1",[id]);
    const user = await client.query(
      "SELECT balance,weekly_points,weekly_ads FROM app_users WHERE id=$1",
      [req.user.id]
    );
    await client.query("COMMIT");
    res.json({success:true,message:"+1 point added!",user:user.rows[0]});
  } catch(e) {
    await client.query("ROLLBACK");
    throw e;
  } finally {
    client.release();
  }
}));

app.get("/api/leaderboard",auth,route(async(req,res)=>{
  const r = await pool.query(`
    SELECT user_code AS user_id,
    weekly_points AS points,
    weekly_ads AS ads,
    (weekly_ads>=400) AS qualified
    FROM app_users
    ORDER BY weekly_points DESC,weekly_ads DESC,created_at ASC
    LIMIT 100
  `);

  const prizes = [
    100000000,
    750000000,
    500000000
  ];

  res.json({
    pool:2250000000,
    leaderboard:r.rows.map((u,i)=>({
      rank:i+1,
      ...u,
      reward:prizes[i] || 0
    }))
  });
}));

app.post("/api/withdraw",auth,route(async(req,res)=>{
  const amount = Number(req.body.amount);
  const wallet = String(req.body.walletAddress || "").trim();

  if (!Number.isSafeInteger(amount) || amount<MIN_WITHDRAWAL) {
    return res.status(400).json({
      error:"Minimum withdrawal is 75,000,000 BABYDOGE"
    });
  }

  if (!/^0x[a-fA-F0-9]{40}$/.test(wallet)) {
    return res.status(400).json({error:"Invalid BEP-20 wallet address"});
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const u = await client.query(
      "SELECT balance FROM app_users WHERE id=$1 FOR UPDATE",
      [req.user.id]
    );

    if (Number(u.rows[0].balance)<amount) {
      await client.query("ROLLBACK");
      return res.status(400).json({error:"Insufficient balance"});
    }

    await client.query(
      "UPDATE app_users SET balance=balance-$1 WHERE id=$2",
      [amount,req.user.id]
    );

    const w = await client.query(`
      INSERT INTO app_withdrawals(user_id,amount,wallet_address)
      VALUES($1,$2,$3) RETURNING *
    `,[req.user.id,amount,wallet]);

    await client.query("COMMIT");

    res.json({success:true,withdrawal:w.rows[0]});

  } catch(e) {
    await client.query("ROLLBACK");
    throw e;
  } finally {
    client.release();
  }
}));

app.post("/api/admin/login",(req,res)=>{
  if (!ADMIN_PASSWORD || !SESSION_SECRET) {
    return res.status(503).json({error:"Admin configuration missing"});
  }

  const supplied = Buffer.from(String(req.body.password || ""));
  const actual = Buffer.from(ADMIN_PASSWORD);

  if (supplied.length!==actual.length ||
      !crypto.timingSafeEqual(supplied,actual)) {
    return res.status(401).json({error:"Incorrect password"});
  }

  res.json({
    success:true,
    adminToken:sha(ADMIN_PASSWORD+":"+SESSION_SECRET)
  });
});

app.get("/api/admin/stats",adminAuth,route(async(req,res)=>{
  const r = await pool.query(`
    SELECT
    (SELECT COUNT(*) FROM app_users)::int AS users,
    COALESCE((SELECT SUM(weekly_ads) FROM app_users),0)::bigint AS ads,
    COALESCE((SELECT SUM(balance) FROM app_users),0)::numeric AS balances,
    (SELECT COUNT(*) FROM app_withdrawals
      WHERE status='pending')::int AS pending
  `);

  res.json(r.rows[0]);
}));

app.get("/api/admin/users",adminAuth,route(async(req,res)=>{
  const q = String(req.query.q || "").trim();

  const r = await pool.query(`
    SELECT user_code,balance,weekly_points,weekly_ads
    FROM app_users
    WHERE ($1='' OR user_code ILIKE $2)
    ORDER BY created_at DESC LIMIT 100
  `,[q,q+"%"]);

  res.json({users:r.rows});
}));

app.post("/api/admin/add-balance",adminAuth,route(async(req,res)=>{
  const id = String(req.body.userId || "").trim();
  const amount = Number(req.body.amount);

  if (!Number.isSafeInteger(amount) || amount<=0) {
    return res.status(400).json({error:"Invalid amount"});
  }

  const r = await pool.query(`
    UPDATE app_users SET balance=balance+$1
    WHERE user_code=$2 RETURNING user_code,balance
  `,[amount,id]);

  if (!r.rowCount) return res.status(404).json({error:"User not found"});

  res.json({success:true,user:r.rows[0]});
}));

app.get("/api/admin/withdrawals",adminAuth,route(async(req,res)=>{
  const r = await pool.query(`
    SELECT w.*,u.user_code
    FROM app_withdrawals w
    JOIN app_users u ON u.id=w.user_id
    ORDER BY w.created_at DESC LIMIT 300
  `);

  res.json({withdrawals:r.rows});
}));

app.post("/api/admin/withdrawals/:id/status",adminAuth,route(async(req,res)=>{
  const status = String(req.body.status || "");
  const note = String(req.body.note || "").slice(0,300);

  if (!["pending","completed","rejected"].includes(status)) {
    return res.status(400).json({error:"Invalid status"});
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const r = await client.query(
      "SELECT * FROM app_withdrawals WHERE id=$1 FOR UPDATE",
      [req.params.id]
    );

    if (!r.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({error:"Request not found"});
    }

    const old = r.rows[0];

    if (status==="rejected" && old.status!=="rejected") {
      await client.query(
        "UPDATE app_users SET balance=balance+$1 WHERE id=$2",
        [old.amount,old.user_id]
      );
    }

    await client.query(`
      UPDATE app_withdrawals
      SET status=$1,admin_note=$2,updated_at=NOW()
      WHERE id=$3
    `,[status,note,req.params.id]);

    await client.query("COMMIT");
    res.json({success:true});

  } catch(e) {
    await client.query("ROLLBACK");
    throw e;
  } finally {
    client.release();
  }
}));

app.post("/api/admin/settings/days-left",adminAuth,route(async(req,res)=>{
  const days = Number(req.body.days);

  if (!Number.isInteger(days) || days<0 || days>7) {
    return res.status(400).json({error:"Enter 0 to 7 days"});
  }

  await pool.query(`
  INSERT INTO babydoge_app_settings(key,value)
  VALUES('days_left',$1)
  ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value
`,[String(days)]);

  res.json({success:true});
}));

app.post("/api/admin/leaderboard/reset",adminAuth,route(async(req,res)=>{
  await pool.query(`
    UPDATE app_users SET weekly_points=0,weekly_ads=0
  `);

  res.json({success:true});
}));

app.use((err,req,res,next)=>{
  console.error("API_ERROR", {
    method:req.method,
    path:req.originalUrl,
    code:err.code || "UNKNOWN",
    message:err.message,
    detail:err.detail || null
  });
  res.status(500).json({error:"Server could not process this request. Please try again."});
});

initDB().then(async()=>{
  await pool.query("SELECT 1");
  app.listen(PORT,()=>{
    console.log("BABYDOGE Weekly Contest running on "+PORT);
  });
}).catch(e=>{
  console.error("Database initialization failed:",e);
  process.exit(1);
});
