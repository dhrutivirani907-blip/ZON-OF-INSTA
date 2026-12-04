const express=require("express");
const cors=require("cors");
const helmet=require("helmet");
const rateLimit=require("express-rate-limit");
const {Pool}=require("pg");
const crypto=require("crypto");

const app=express();
const PORT=process.env.PORT||10000;
const DATABASE_URL=process.env.DATABASE_URL;
const ADMIN_PASSWORD=process.env.ADMIN_PASSWORD||"Bhavy0122@";
const SESSION_SECRET=process.env.SESSION_SECRET;
if(!DATABASE_URL)throw new Error("DATABASE_URL environment variable is required");
if(!SESSION_SECRET)throw new Error("SESSION_SECRET environment variable is required");

const pool=new Pool({connectionString:DATABASE_URL,ssl:{rejectUnauthorized:false},max:10,idleTimeoutMillis:30000,connectionTimeoutMillis:10000});
app.set("trust proxy",1);
app.use(helmet({crossOriginResourcePolicy:false}));
app.use(cors({origin:true,credentials:false,methods:["GET","POST","OPTIONS"],allowedHeaders:["Content-Type","X-Account-Token","X-Admin-Token"]}));
app.use(express.json({limit:"30kb"}));
app.use("/api/",rateLimit({windowMs:60000,limit:240,standardHeaders:true,legacyHeaders:false}));

const TAP_REWARD=200000;
const DAILY_TAP_LIMIT=100;
const AD_REWARD=200000;
const AD_MIN_MS=15000;
const CONTEST_AD_MIN_MS=15000;
const TASK_DEFAULT_REWARD=500000;
const MIN_WITHDRAW=80000000;
const WEEKLY_PRIZES={1:300000000,2:200000000,3:100000000};
for(let i=4;i<=20;i++)WEEKLY_PRIZES[i]=10000000;

function normalize(v){return String(v??"").trim().replace(/\s+/g," ")}
function validName(v){return v.length>=2&&v.length<=40&&/^[\p{L}\p{N} ._-]+$/u.test(v)}
function sign(v){return crypto.createHmac("sha256",SESSION_SECRET).update(v).digest("hex")}
function tokenFor(id){const p=`${id}.${Date.now()}`;return `${p}.${sign(p)}`}
function verifyToken(t){try{if(!t)return null;const p=String(t).split(".");if(p.length!==3)return null;const[id,issued,sig]=p;if(!/^\d+$/.test(id)||!/^\d+$/.test(issued))return null;if(Date.now()-Number(issued)>180*24*60*60*1000)return null;const exp=sign(`${id}.${issued}`);if(sig.length!==exp.length||!crypto.timingSafeEqual(Buffer.from(sig),Buffer.from(exp)))return null;return Number(id)}catch{return null}}
function accountId(req){return verifyToken(req.headers["x-account-token"])}
function requireAdmin(req,res,next){const t=String(req.headers["x-admin-token"]||"");const exp=sign("admin:"+ADMIN_PASSWORD);try{if(!t||t.length!==exp.length||!crypto.timingSafeEqual(Buffer.from(t),Buffer.from(exp)))return res.status(401).json({ok:false,error:"Admin authentication required."});next()}catch{return res.status(401).json({ok:false,error:"Admin authentication required."})}}

async function ensureDaily(id){
 await pool.query(`UPDATE job_accounts SET daily_tap_count=0,daily_tap_date=CURRENT_DATE WHERE id=$1 AND daily_tap_date IS DISTINCT FROM CURRENT_DATE`,[id]);
}
async function payload(id){
 await ensureDaily(id);
 const r=await pool.query(`SELECT id,user_code,name,coin_balance,ads_count,ad_earnings,points,daily_tap_count,verified,created_at,last_active_at
 FROM job_accounts WHERE id=$1 AND is_active=TRUE`,[id]);
 if(!r.rows[0])return null;
 const x=r.rows[0];
 return {id:Number(x.id),userId:String(x.user_code),name:x.name,coinBalance:Number(x.coin_balance||0),adsCount:Number(x.ads_count||0),adEarnings:Number(x.ad_earnings||0),points:Number(x.points||0),dailyTapCount:Number(x.daily_tap_count||0),verified:!!x.verified,createdAt:x.created_at,lastActiveAt:x.last_active_at};
}
async function requireAccount(req,res,next){
 const id=accountId(req);if(!id)return res.status(401).json({ok:false,error:"Account session expired. Please create an account again."});
 try{const a=await payload(id);if(!a)return res.status(401).json({ok:false,error:"Account not found."});req.account=a;await pool.query("UPDATE job_accounts SET last_active_at=NOW() WHERE id=$1",[id]);next()}
 catch(e){console.error(e);res.status(500).json({ok:false,error:"Server error."})}
}
async function newUserCode(){
 for(let i=0;i<20;i++){
  const code=String(Math.floor(100000000+Math.random()*900000000));
  const r=await pool.query("SELECT 1 FROM job_accounts WHERE user_code=$1",[code]);
  if(!r.rows[0])return code;
 }
 throw new Error("Could not generate user ID.");
}

async function initDb(){
 await pool.query(`CREATE TABLE IF NOT EXISTS job_accounts(
 id BIGSERIAL PRIMARY KEY,name VARCHAR(40) NOT NULL,name_key VARCHAR(40) NOT NULL,
 user_code VARCHAR(20) UNIQUE,
 coin_balance BIGINT NOT NULL DEFAULT 0,
 ads_count BIGINT NOT NULL DEFAULT 0,
 ad_earnings BIGINT NOT NULL DEFAULT 0,
 points BIGINT NOT NULL DEFAULT 0,
 daily_tap_count INTEGER NOT NULL DEFAULT 0,
 daily_tap_date DATE NOT NULL DEFAULT CURRENT_DATE,
 verified BOOLEAN NOT NULL DEFAULT TRUE,
 is_active BOOLEAN NOT NULL DEFAULT TRUE,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),last_active_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);

 for(const sql of [
  "ALTER TABLE job_accounts ADD COLUMN IF NOT EXISTS user_code VARCHAR(20)",
  "ALTER TABLE job_accounts ADD COLUMN IF NOT EXISTS coin_balance BIGINT NOT NULL DEFAULT 0",
  "ALTER TABLE job_accounts ADD COLUMN IF NOT EXISTS ads_count BIGINT NOT NULL DEFAULT 0",
  "ALTER TABLE job_accounts ADD COLUMN IF NOT EXISTS ad_earnings BIGINT NOT NULL DEFAULT 0",
  "ALTER TABLE job_accounts ADD COLUMN IF NOT EXISTS points BIGINT NOT NULL DEFAULT 0",
  "ALTER TABLE job_accounts ADD COLUMN IF NOT EXISTS daily_tap_count INTEGER NOT NULL DEFAULT 0",
  "ALTER TABLE job_accounts ADD COLUMN IF NOT EXISTS daily_tap_date DATE NOT NULL DEFAULT CURRENT_DATE",
  "ALTER TABLE job_accounts ADD COLUMN IF NOT EXISTS verified BOOLEAN NOT NULL DEFAULT TRUE",
  "ALTER TABLE job_accounts ADD COLUMN IF NOT EXISTS is_active BOOLEAN NOT NULL DEFAULT TRUE",
  "ALTER TABLE job_accounts ADD COLUMN IF NOT EXISTS last_active_at TIMESTAMPTZ NOT NULL DEFAULT NOW()",
  "ALTER TABLE job_accounts ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()"
 ]){try{await pool.query(sql)}catch(e){if(!String(e.message).includes("already exists"))throw e}}
 await pool.query("CREATE UNIQUE INDEX IF NOT EXISTS job_accounts_user_code_idx ON job_accounts(user_code) WHERE user_code IS NOT NULL");
 await pool.query("UPDATE job_accounts SET user_code=LPAD(FLOOR(RANDOM()*900000000+100000000)::text,9,'0') WHERE user_code IS NULL");

 await pool.query(`CREATE TABLE IF NOT EXISTS withdrawals(
 id BIGSERIAL PRIMARY KEY,account_id BIGINT NOT NULL REFERENCES job_accounts(id) ON DELETE CASCADE,
 address TEXT NOT NULL,amount BIGINT NOT NULL CHECK(amount>=${MIN_WITHDRAW}),
 status VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','completed','rejected')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
 await pool.query("ALTER TABLE withdrawals ADD COLUMN IF NOT EXISTS account_id BIGINT REFERENCES job_accounts(id) ON DELETE CASCADE");
 await pool.query("ALTER TABLE withdrawals ADD COLUMN IF NOT EXISTS address TEXT");
 await pool.query("ALTER TABLE withdrawals ADD COLUMN IF NOT EXISTS amount BIGINT");
 await pool.query("ALTER TABLE withdrawals ADD COLUMN IF NOT EXISTS status VARCHAR(20) DEFAULT 'pending'");
 try{await pool.query("UPDATE withdrawals SET address=COALESCE(address,binance_id) WHERE address IS NULL")}catch{}
 try{await pool.query("ALTER TABLE withdrawals ALTER COLUMN binance_id DROP NOT NULL")}catch{}
 try{await pool.query("ALTER TABLE withdrawals ALTER COLUMN address SET NOT NULL")}catch{}
 await pool.query("CREATE INDEX IF NOT EXISTS withdrawals_account_idx ON withdrawals(account_id,created_at DESC)");

 await pool.query(`CREATE TABLE IF NOT EXISTS tasks(
 id BIGSERIAL PRIMARY KEY,name VARCHAR(120) NOT NULL,link TEXT NOT NULL,reward BIGINT NOT NULL CHECK(reward>0),
 is_active BOOLEAN NOT NULL DEFAULT TRUE,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
 await pool.query(`CREATE TABLE IF NOT EXISTS task_claims(
 id BIGSERIAL PRIMARY KEY,task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
 account_id BIGINT NOT NULL REFERENCES job_accounts(id) ON DELETE CASCADE,claimed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 UNIQUE(task_id,account_id))`);
 await pool.query(`CREATE TABLE IF NOT EXISTS reward_ad_sessions(
 account_id BIGINT PRIMARY KEY REFERENCES job_accounts(id) ON DELETE CASCADE,
 ad_token VARCHAR(128) NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),started_at TIMESTAMPTZ)`);
 await pool.query(`CREATE TABLE IF NOT EXISTS contest_ad_sessions(
 account_id BIGINT PRIMARY KEY REFERENCES job_accounts(id) ON DELETE CASCADE,
 ad_token VARCHAR(128) NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),started_at TIMESTAMPTZ)`);
 await pool.query(`CREATE TABLE IF NOT EXISTS app_migrations(key VARCHAR(120) PRIMARY KEY,applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
 await pool.query(`CREATE TABLE IF NOT EXISTS contest_settings(
 id INTEGER PRIMARY KEY CHECK(id=1),days_left INTEGER NOT NULL DEFAULT 3,
 title VARCHAR(40) NOT NULL DEFAULT 'WEEKLY CONTEST',updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
 await pool.query("INSERT INTO contest_settings(id,days_left,title) VALUES(1,3,'WEEKLY CONTEST') ON CONFLICT(id) DO NOTHING");

 const mig=await pool.query("SELECT 1 FROM app_migrations WHERE key='babydoge_rewards_v1'");
 if(!mig.rows[0]){
  const client=await pool.connect();
  try{
   await client.query("BEGIN");
   await client.query("UPDATE job_accounts SET coin_balance=0,ads_count=0,ad_earnings=0,points=0,daily_tap_count=0,daily_tap_date=CURRENT_DATE,updated_at=NOW()");
   await client.query("DELETE FROM reward_ad_sessions");
   await client.query("DELETE FROM contest_ad_sessions");
   await client.query("DELETE FROM task_claims");
   await client.query("DELETE FROM withdrawals");
   await client.query("DELETE FROM app_migrations WHERE key='bonk_conversion_reset_v1'");
   await client.query("INSERT INTO app_migrations(key) VALUES('babydoge_rewards_v1')");
   await client.query("COMMIT");
   console.log("BABYDOGE Rewards migration applied: old earning/withdrawal state reset.");
  }catch(e){try{await client.query("ROLLBACK")}catch{}throw e}finally{client.release()}
 }

 const clean=await pool.query("SELECT 1 FROM app_migrations WHERE key='babydoge_rewards_v2_clean_slate'");
 if(!clean.rows[0]){
  const client=await pool.connect();
  try{
   await client.query("BEGIN");
   await client.query("DELETE FROM task_claims");
   await client.query("DELETE FROM withdrawals");
   await client.query("DELETE FROM reward_ad_sessions");
   await client.query("DELETE FROM contest_ad_sessions");
   await client.query("DELETE FROM tasks");
   await client.query("DELETE FROM job_accounts");
   await client.query("INSERT INTO app_migrations(key) VALUES('babydoge_rewards_v2_clean_slate')");
   await client.query("COMMIT");
   console.log("BABYDOGE Rewards clean-slate migration applied: previous app accounts, tasks and withdrawals removed.");
  }catch(e){try{await client.query("ROLLBACK")}catch{}throw e}finally{client.release()}
 }
}

app.get("/",(req,res)=>res.json({status:"Active",app:"BABYDOGE Rewards Backend",version:"1.1.0"}));
app.get("/api/health",async(req,res)=>{try{await pool.query("SELECT 1");res.json({ok:true,status:"healthy"})}catch{res.status(503).json({ok:false,status:"database_unavailable"})}});

app.post("/api/account",async(req,res)=>{
 const name=normalize(req.body?.name)||"BABYDOGE User";
 try{
  const code=await newUserCode();
  const r=await pool.query(`INSERT INTO job_accounts(name,name_key,user_code,verified) VALUES($1,$2,$3,TRUE) RETURNING id`,[name,name.toLowerCase(),code]);
  const id=Number(r.rows[0].id);
  res.status(201).json({ok:true,sessionToken:tokenFor(id),account:await payload(id)});
 }catch(e){console.error(e);res.status(500).json({ok:false,error:"Could not create account."})}
});
app.get("/api/account/me",requireAccount,async(req,res)=>res.json({ok:true,account:req.account}));

app.post("/api/tap",requireAccount,async(req,res)=>{
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const r=await client.query("SELECT daily_tap_count,daily_tap_date FROM job_accounts WHERE id=$1 AND is_active=TRUE FOR UPDATE",[req.account.id]);
  if(!r.rows[0]){await client.query("ROLLBACK");return res.status(404).json({ok:false,error:"Account not found."})}
  let count=Number(r.rows[0].daily_tap_count||0);
  const dayChanged=await client.query("SELECT (daily_tap_date IS DISTINCT FROM CURRENT_DATE) AS changed FROM job_accounts WHERE id=$1",[req.account.id]);
  if(dayChanged.rows[0]?.changed){count=0;await client.query("UPDATE job_accounts SET daily_tap_count=0,daily_tap_date=CURRENT_DATE WHERE id=$1",[req.account.id])}
  if(count>=DAILY_TAP_LIMIT){await client.query("ROLLBACK");return res.status(409).json({ok:false,error:"Daily tap limit of 100 reached. Try again tomorrow.",dailyLimitReached:true})}
  await client.query(`UPDATE job_accounts SET daily_tap_count=daily_tap_count+1,coin_balance=coin_balance+$1,last_active_at=NOW(),updated_at=NOW() WHERE id=$2`,[TAP_REWARD,req.account.id]);
  await client.query("COMMIT");
  res.json({ok:true,account:await payload(req.account.id)});
 }catch(e){try{await client.query("ROLLBACK")}catch{}console.error(e);res.status(500).json({ok:false,error:"Tap could not be processed."})}finally{client.release()}
});

app.post("/api/reward-ad/start",requireAccount,async(req,res)=>{
 try{
  const token=crypto.randomBytes(24).toString("hex");
  await pool.query(`INSERT INTO reward_ad_sessions(account_id,ad_token,created_at,started_at) VALUES($1,$2,NOW(),NOW())
  ON CONFLICT(account_id) DO UPDATE SET ad_token=EXCLUDED.ad_token,created_at=NOW(),started_at=NOW()`,[req.account.id,token]);
  res.json({ok:true,adToken:token,startedAt:Date.now()});
 }catch(e){console.error(e);res.status(500).json({ok:false,error:"Could not start ad."})}
});
app.post("/api/reward-ad/complete",requireAccount,async(req,res)=>{
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const s=await client.query("SELECT started_at,ad_token,(EXTRACT(EPOCH FROM (NOW()-started_at))*1000)::BIGINT AS elapsed_ms FROM reward_ad_sessions WHERE account_id=$1 AND ad_token=$2 FOR UPDATE",[req.account.id,String(req.body?.adToken||"")]);
  if(!s.rows[0]){await client.query("ROLLBACK");return res.status(400).json({ok:false,error:"Ad session expired. Open the ad again."})}
  if(Number(s.rows[0].elapsed_ms)<AD_MIN_MS){
   await client.query("DELETE FROM reward_ad_sessions WHERE account_id=$1",[req.account.id]);
   await client.query("COMMIT");
   return res.status(400).json({ok:false,error:"Watch ads minimum 15 seconds. Reward not added."});
  }
  await client.query("UPDATE job_accounts SET coin_balance=coin_balance+$1,ads_count=ads_count+1,ad_earnings=ad_earnings+$1,updated_at=NOW() WHERE id=$2",[AD_REWARD,req.account.id]);
  await client.query("DELETE FROM reward_ad_sessions WHERE account_id=$1",[req.account.id]);
  await client.query("COMMIT");
  res.json({ok:true,account:await payload(req.account.id)});
 }catch(e){try{await client.query("ROLLBACK")}catch{}console.error(e);res.status(500).json({ok:false,error:"Could not complete ad reward."})}finally{client.release()}
});

app.get("/api/contest/settings",requireAccount,async(req,res)=>{
 try{const r=await pool.query("SELECT days_left,title FROM contest_settings WHERE id=1");const x=r.rows[0]||{days_left:3,title:"WEEKLY CONTEST"};res.json({ok:true,daysLeft:Number(x.days_left||0),title:String(x.title||"WEEKLY CONTEST")});}
 catch(e){res.status(500).json({ok:false,error:"Could not load contest settings."})}
});

app.get("/api/contest/me",requireAccount,async(req,res)=>res.json({ok:true,account:await payload(req.account.id)}));
app.post("/api/contest-ad/start",requireAccount,async(req,res)=>{
 try{
  const token=crypto.randomBytes(24).toString("hex");
  await pool.query(`INSERT INTO contest_ad_sessions(account_id,ad_token,created_at,started_at) VALUES($1,$2,NOW(),NOW())
  ON CONFLICT(account_id) DO UPDATE SET ad_token=EXCLUDED.ad_token,created_at=NOW(),started_at=NOW()`,[req.account.id,token]);
  res.json({ok:true,adToken:token,startedAt:Date.now()});
 }catch(e){console.error(e);res.status(500).json({ok:false,error:"Could not start contest ad."})}
});
app.post("/api/contest-ad/complete",requireAccount,async(req,res)=>{
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const s=await client.query("SELECT started_at,ad_token,(EXTRACT(EPOCH FROM (NOW()-started_at))*1000)::BIGINT AS elapsed_ms FROM contest_ad_sessions WHERE account_id=$1 AND ad_token=$2 FOR UPDATE",[req.account.id,String(req.body?.adToken||"")]);
  if(!s.rows[0]){await client.query("ROLLBACK");return res.status(400).json({ok:false,error:"Contest ad session expired. Open the ad again."})}
  if(Number(s.rows[0].elapsed_ms)<CONTEST_AD_MIN_MS){
   await client.query("DELETE FROM contest_ad_sessions WHERE account_id=$1",[req.account.id]);
   await client.query("COMMIT");
   return res.status(400).json({ok:false,error:"Minimum 15 seconds. Point not added."});
  }
  await client.query("UPDATE job_accounts SET points=points+1,ads_count=ads_count+1,updated_at=NOW() WHERE id=$1",[req.account.id]);
  await client.query("DELETE FROM contest_ad_sessions WHERE account_id=$1",[req.account.id]);
  await client.query("COMMIT");
  res.json({ok:true,account:await payload(req.account.id)});
 }catch(e){try{await client.query("ROLLBACK")}catch{}console.error(e);res.status(500).json({ok:false,error:"Could not add contest point."})}finally{client.release()}
});
app.get("/api/contest/leaderboard",requireAccount,async(req,res)=>{
 try{
  const r=await pool.query(`SELECT user_code,points,ads_count FROM job_accounts WHERE is_active=TRUE ORDER BY points DESC,created_at ASC LIMIT 20`);
  res.json({ok:true,items:r.rows.map((x,i)=>({rank:i+1,userId:String(x.user_code),points:Number(x.points||0),adsCount:Number(x.ads_count||0),qualified:Number(x.points||0)>=400,reward:Number(WEEKLY_PRIZES[i+1]||0)}))});
 }catch(e){res.status(500).json({ok:false,error:"Could not load leaderboard."})}
});

app.get("/api/tasks",requireAccount,async(req,res)=>{
 try{
  const r=await pool.query(`SELECT t.id,t.name,t.link,t.reward,EXISTS(SELECT 1 FROM task_claims c WHERE c.task_id=t.id AND c.account_id=$1) claimed
  FROM tasks t WHERE t.is_active=TRUE ORDER BY t.created_at DESC`,[req.account.id]);
  res.json({ok:true,tasks:r.rows.map(x=>({id:Number(x.id),name:x.name,link:x.link,reward:Number(x.reward),claimed:x.claimed}))});
 }catch(e){res.status(500).json({ok:false,error:"Could not load tasks."})}
});
app.post("/api/tasks/:id/claim",requireAccount,async(req,res)=>{
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const t=await client.query("SELECT id,reward FROM tasks WHERE id=$1 AND is_active=TRUE FOR UPDATE",[Number(req.params.id)]);
  if(!t.rows[0]){await client.query("ROLLBACK");return res.status(404).json({ok:false,error:"Task not found."})}
  const c=await client.query("SELECT 1 FROM task_claims WHERE task_id=$1 AND account_id=$2",[t.rows[0].id,req.account.id]);
  if(c.rows[0]){await client.query("ROLLBACK");return res.status(409).json({ok:false,error:"Task already claimed."})}
  await client.query("INSERT INTO task_claims(task_id,account_id) VALUES($1,$2)",[t.rows[0].id,req.account.id]);
  await client.query("UPDATE job_accounts SET coin_balance=coin_balance+$1,updated_at=NOW() WHERE id=$2",[Number(t.rows[0].reward),req.account.id]);
  await client.query("COMMIT");
  res.json({ok:true,account:await payload(req.account.id)});
 }catch(e){try{await client.query("ROLLBACK")}catch{}console.error(e);res.status(500).json({ok:false,error:"Could not claim task."})}finally{client.release()}
});

app.post("/api/withdrawals",requireAccount,async(req,res)=>{
 const address=normalize(req.body?.address),amount=Number(req.body?.amount);
 if(!address||address.length<20||address.length>120)return res.status(400).json({ok:false,error:"Enter a valid BEP20 address."});
 if(!Number.isSafeInteger(amount)||amount<MIN_WITHDRAW)return res.status(400).json({ok:false,error:"Minimum withdrawal is 80,000,000 BABYDOGE."});
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const r=await client.query("UPDATE job_accounts SET coin_balance=coin_balance-$1,updated_at=NOW() WHERE id=$2 AND coin_balance >= $1 RETURNING id",[amount,req.account.id]);
  if(!r.rows[0]){await client.query("ROLLBACK");return res.status(400).json({ok:false,error:"Insufficient BABYDOGE balance."})}
  await client.query("INSERT INTO withdrawals(account_id,address,amount,status) VALUES($1,$2,$3,'pending')",[req.account.id,address,amount]);
  await client.query("COMMIT");
  res.json({ok:true,account:await payload(req.account.id)});
 }catch(e){try{await client.query("ROLLBACK")}catch{}console.error(e);res.status(500).json({ok:false,error:"Could not submit withdrawal."})}finally{client.release()}
});
app.get("/api/withdrawals",requireAccount,async(req,res)=>{
 try{const r=await pool.query("SELECT id,address,amount,status,created_at FROM withdrawals WHERE account_id=$1 ORDER BY created_at DESC",[req.account.id]);res.json({ok:true,items:r.rows.map(x=>({id:Number(x.id),address:x.address,amount:Number(x.amount),status:x.status,createdAt:x.created_at}))})}
 catch(e){res.status(500).json({ok:false,error:"Could not load withdrawals."})}
});

app.post("/api/admin/login",rateLimit({windowMs:10*60*1000,limit:20}),async(req,res)=>{
 const p=String(req.body?.password||"");const a=Buffer.from(p),b=Buffer.from(ADMIN_PASSWORD);
 if(!p||a.length!==b.length||!crypto.timingSafeEqual(a,b))return res.status(401).json({ok:false,error:"Incorrect admin password."});
 res.json({ok:true,adminToken:sign("admin:"+ADMIN_PASSWORD)});
});
app.get("/api/admin/contest/settings",requireAdmin,async(req,res)=>{
 try{const r=await pool.query("SELECT days_left,title FROM contest_settings WHERE id=1");const x=r.rows[0]||{days_left:3,title:"WEEKLY CONTEST"};res.json({ok:true,daysLeft:Number(x.days_left||0),title:String(x.title||"WEEKLY CONTEST")});}
 catch(e){res.status(500).json({ok:false,error:"Could not load contest settings."})}
});
app.post("/api/admin/contest/settings",requireAdmin,async(req,res)=>{
 const days=Number(req.body?.daysLeft),title=normalize(req.body?.title||"WEEKLY CONTEST");
 if(!Number.isInteger(days)||days<0||days>365)return res.status(400).json({ok:false,error:"Days left must be a whole number from 0 to 365."});
 if(!title||title.length>40)return res.status(400).json({ok:false,error:"Contest title must be 1 to 40 characters."});
 try{const r=await pool.query("UPDATE contest_settings SET days_left=$1,title=$2,updated_at=NOW() WHERE id=1 RETURNING days_left,title",[days,title]);const x=r.rows[0];res.json({ok:true,daysLeft:Number(x.days_left),title:String(x.title)});}
 catch(e){res.status(500).json({ok:false,error:"Could not update contest banner."})}
});
app.post("/api/admin/contest/reset",requireAdmin,async(req,res)=>{
 await pool.query("UPDATE job_accounts SET points=0,updated_at=NOW() WHERE is_active=TRUE");await pool.query("DELETE FROM contest_ad_sessions");res.json({ok:true});
});
app.post("/api/admin/contest/prize",requireAdmin,async(req,res)=>{
 const userId=normalize(req.body?.userId),amount=Number(req.body?.amount);
 if(!/^\d{9}$/.test(userId)||!Number.isSafeInteger(amount)||amount<=0)return res.status(400).json({ok:false,error:"Enter a valid 9-digit user ID and amount."});
 const r=await pool.query("UPDATE job_accounts SET coin_balance=coin_balance+$1,updated_at=NOW() WHERE user_code=$2 AND is_active=TRUE RETURNING id",[amount,userId]);
 if(!r.rows[0])return res.status(404).json({ok:false,error:"User not found."});res.json({ok:true});
});
app.get("/api/admin/withdrawals",requireAdmin,async(req,res)=>{
 const r=await pool.query(`SELECT w.id,a.user_code,w.address,w.amount,w.status,w.created_at FROM withdrawals w JOIN job_accounts a ON a.id=w.account_id ORDER BY w.created_at DESC`);
 res.json({ok:true,items:r.rows.map(x=>({id:Number(x.id),userId:String(x.user_code),address:x.address,amount:Number(x.amount),status:x.status,createdAt:x.created_at}))});
});
app.post("/api/admin/withdrawals/:id",requireAdmin,async(req,res)=>{
 const status=String(req.body?.status||"");if(!["pending","completed","rejected"].includes(status))return res.status(400).json({ok:false,error:"Invalid status."});
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const w=await client.query("SELECT account_id,amount,status FROM withdrawals WHERE id=$1 FOR UPDATE",[Number(req.params.id)]);
  if(!w.rows[0]){await client.query("ROLLBACK");return res.status(404).json({ok:false,error:"Withdrawal not found."})}
  const old=w.rows[0].status;
  if(old!==status){
   if(old!=="rejected"&&status==="rejected")await client.query("UPDATE job_accounts SET coin_balance=coin_balance+$1 WHERE id=$2",[Number(w.rows[0].amount),w.rows[0].account_id]);
   if(old==="rejected"&&status!=="rejected"){const rr=await client.query("UPDATE job_accounts SET coin_balance=coin_balance-$1 WHERE id=$2 AND coin_balance >= $1 RETURNING id",[Number(w.rows[0].amount),w.rows[0].account_id]);if(!rr.rows[0]){await client.query("ROLLBACK");return res.status(400).json({ok:false,error:"User has insufficient balance to re-open this withdrawal."})}}
  }
  await client.query("UPDATE withdrawals SET status=$1,updated_at=NOW() WHERE id=$2",[status,Number(req.params.id)]);
  await client.query("COMMIT");res.json({ok:true});
 }catch(e){try{await client.query("ROLLBACK")}catch{}res.status(500).json({ok:false,error:"Could not update withdrawal."})}finally{client.release()}
});
app.get("/api/admin/tasks",requireAdmin,async(req,res)=>{
 const r=await pool.query("SELECT id,name,link,reward,is_active,created_at FROM tasks ORDER BY created_at DESC");
 res.json({ok:true,tasks:r.rows.map(x=>({id:Number(x.id),name:x.name,link:x.link,reward:Number(x.reward),isActive:x.is_active,createdAt:x.created_at}))});
});
app.post("/api/admin/tasks",requireAdmin,async(req,res)=>{
 const name=normalize(req.body?.name),link=normalize(req.body?.link),reward=Number(req.body?.reward||TASK_DEFAULT_REWARD);
 if(!name||name.length>120||!/^https?:\/\/(t\.me|telegram\.me)\//i.test(link)||!Number.isSafeInteger(reward)||reward<=0)return res.status(400).json({ok:false,error:"Enter valid Telegram task name, link and reward."});
 const r=await pool.query("INSERT INTO tasks(name,link,reward) VALUES($1,$2,$3) RETURNING id",[name,link,reward]);res.json({ok:true,id:Number(r.rows[0].id)});
});
app.get("/api/admin/user/:userId",requireAdmin,async(req,res)=>{
 const r=await pool.query(`SELECT a.id,a.user_code,a.name,a.coin_balance,a.ads_count,a.ad_earnings,a.points,
 (SELECT COALESCE(SUM(w.amount),0) FROM withdrawals w WHERE w.account_id=a.id AND w.status<>'rejected') total_withdrawn
 FROM job_accounts a WHERE a.user_code=$1 AND a.is_active=TRUE`,[normalize(req.params.userId)]);
 if(!r.rows[0])return res.status(404).json({ok:false,error:"User not found."});
 const x=r.rows[0];res.json({ok:true,user:{id:Number(x.id),userId:String(x.user_code),name:x.name,coinBalance:Number(x.coin_balance),adsCount:Number(x.ads_count),adEarnings:Number(x.ad_earnings),points:Number(x.points),totalWithdrawn:Number(x.total_withdrawn)}});
});
app.post("/api/admin/user/:userId/reset",requireAdmin,async(req,res)=>{
 const client=await pool.connect();
 try{
  await client.query("BEGIN");
  const u=await client.query("SELECT id FROM job_accounts WHERE user_code=$1 AND is_active=TRUE FOR UPDATE",[normalize(req.params.userId)]);
  if(!u.rows[0]){await client.query("ROLLBACK");return res.status(404).json({ok:false,error:"User not found."})}
  const id=Number(u.rows[0].id);
  await client.query("UPDATE job_accounts SET coin_balance=0,ads_count=0,ad_earnings=0,points=0,daily_tap_count=0,daily_tap_date=CURRENT_DATE,updated_at=NOW() WHERE id=$1",[id]);
  await client.query("DELETE FROM withdrawals WHERE account_id=$1",[id]);
  await client.query("DELETE FROM task_claims WHERE account_id=$1",[id]);
  await client.query("DELETE FROM reward_ad_sessions WHERE account_id=$1",[id]);
  await client.query("DELETE FROM contest_ad_sessions WHERE account_id=$1",[id]);
  await client.query("COMMIT");res.json({ok:true});
 }catch(e){try{await client.query("ROLLBACK")}catch{}res.status(500).json({ok:false,error:"Could not reset account."})}finally{client.release()}
});
app.get("/api/admin/stats",requireAdmin,async(req,res)=>{
 const q=await Promise.all([
  pool.query("SELECT COUNT(*) n FROM job_accounts WHERE is_active=TRUE"),
  pool.query("SELECT COUNT(*) n FROM job_accounts WHERE is_active=TRUE AND verified=TRUE"),
  pool.query("SELECT COALESCE(SUM(ads_count),0) n FROM job_accounts WHERE is_active=TRUE"),
  pool.query("SELECT COALESCE(SUM(coin_balance),0) n FROM job_accounts WHERE is_active=TRUE"),
  pool.query("SELECT 0 n"),
  pool.query("SELECT COUNT(*) n FROM withdrawals WHERE status='pending'")
 ]);
 res.json({ok:true,totalUsers:Number(q[0].rows[0].n),verifiedUsers:Number(q[1].rows[0].n),totalAds:Number(q[2].rows[0].n),totalBalance:Number(q[3].rows[0].n),totalReferrals:0,pendingWithdrawals:Number(q[5].rows[0].n)});
});

app.use((err,req,res,next)=>{console.error(err);res.status(500).json({ok:false,error:"Unexpected server error."})});
initDb().then(()=>app.listen(PORT,()=>console.log(`BABYDOGE Rewards backend running on port ${PORT}`))).catch(e=>{console.error("Database initialization failed:",e);process.exit(1)});
