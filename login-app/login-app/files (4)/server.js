"use strict";
const path = require("path");
const crypto = require("crypto");
const express = require("express");
const helmet = require("helmet");
const cookieParser = require("cookie-parser");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool, types } = require("pg");

/* ---------- Config ---------- */
const PORT = process.env.PORT || 3000;
const PROD = process.env.NODE_ENV === "production";
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(48).toString("hex");
if (!process.env.JWT_SECRET) console.warn("WARNING: JWT_SECRET not set. Sessions will reset on restart.");
const SESSION_SECONDS = 30 * 60;
const MAX_ATTEMPTS = 5, LOCK_MS = 5 * 60 * 1000;

if (!process.env.DATABASE_URL) {
  console.error("ERROR: DATABASE_URL is not set. Add your Postgres connection string as an environment variable.");
  process.exit(1);
}

/* ---------- Database (Postgres) ---------- */
types.setTypeParser(20, v => Number(v)); // return BIGINT columns as numbers
const local = /@(localhost|127\.0\.0\.1)/.test(process.env.DATABASE_URL);
const hasSslMode = /sslmode=/.test(process.env.DATABASE_URL);
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: local || hasSslMode ? undefined : true,
  max: 5
});
pool.on("error", err => console.error("Database pool error:", err.message));

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      created_at BIGINT NOT NULL,
      failed_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until BIGINT NOT NULL DEFAULT 0
    )`);
  await pool.query("CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower ON users (lower(username))");
}
const q = {
  byName: async n => (await pool.query("SELECT * FROM users WHERE lower(username) = lower($1)", [n])).rows[0],
  byId: async id => (await pool.query("SELECT id, username, created_at FROM users WHERE id = $1", [id])).rows[0],
  insert: (u, h, t) => pool.query("INSERT INTO users (username, password_hash, created_at) VALUES ($1, $2, $3)", [u, h, t]),
  fail: (n, until, id) => pool.query("UPDATE users SET failed_attempts = $1, locked_until = $2 WHERE id = $3", [n, until, id]),
  reset: id => pool.query("UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = $1", [id]),
  all: async () => (await pool.query("SELECT id, username, created_at, locked_until FROM users ORDER BY id DESC")).rows
};

/* ---------- App ---------- */
const app = express();
app.set("trust proxy", 1);
app.use(helmet());
app.use(express.json({ limit: "10kb" }));
app.use(cookieParser());

const wrap = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, limit: 50, standardHeaders: true, legacyHeaders: false,
  message: { error: "Too many requests. Please try again later." }
});

const DUMMY_HASH = bcrypt.hashSync("dummy-password", 12); // keeps timing similar for unknown users

function setSession(res, userId) {
  const token = jwt.sign({ sub: userId }, JWT_SECRET, { expiresIn: SESSION_SECONDS });
  res.cookie("session", token, {
    httpOnly: true, secure: PROD, sameSite: "strict", maxAge: SESSION_SECONDS * 1000, path: "/"
  });
}
const requireAuth = wrap(async (req, res, next) => {
  let sub;
  try { ({ sub } = jwt.verify(req.cookies.session, JWT_SECRET)); }
  catch { return res.status(401).json({ error: "Not logged in." }); }
  const user = await q.byId(sub);
  if (!user) return res.status(401).json({ error: "Not logged in." });
  req.user = user; next();
});
function validCreds(username, password) {
  if (typeof username !== "string" || typeof password !== "string") return "Invalid input.";
  if (!/^[A-Za-z0-9_]{3,24}$/.test(username)) return "Username must be 3-24 letters, numbers or underscores.";
  if (password.length < 10 || password.length > 128) return "Password must be 10-128 characters.";
  if (!/[a-z]/.test(password) || !/[A-Z]/.test(password) || !/\d/.test(password))
    return "Password needs upper case, lower case and a number.";
  return null;
}

app.post("/api/register", authLimiter, wrap(async (req, res) => {
  const { username, password } = req.body || {};
  const problem = validCreds(username, password);
  if (problem) return res.status(400).json({ error: problem });
  if (await q.byName(username)) return res.status(409).json({ error: "That username is taken." });
  const hash = await bcrypt.hash(password, 12);
  try { await q.insert(username, hash, Date.now()); }
  catch (e) {
    if (e.code === "23505") return res.status(409).json({ error: "That username is taken." });
    throw e;
  }
  res.status(201).json({ ok: true });
}));

app.post("/api/login", authLimiter, wrap(async (req, res) => {
  const { username, password } = req.body || {};
  const bad = { error: "Incorrect username or password." };
  if (typeof username !== "string" || typeof password !== "string") return res.status(400).json(bad);
  const user = await q.byName(username);
  if (!user) { await bcrypt.compare(password, DUMMY_HASH); return res.status(401).json(bad); }
  if (user.locked_until > Date.now()) {
    const mins = Math.ceil((user.locked_until - Date.now()) / 60000);
    return res.status(429).json({ error: `Too many attempts. Try again in ${mins} minute(s).` });
  }
  if (!(await bcrypt.compare(password, user.password_hash))) {
    const failed = user.failed_attempts + 1;
    if (failed >= MAX_ATTEMPTS) await q.fail(0, Date.now() + LOCK_MS, user.id);
    else await q.fail(failed, 0, user.id);
    return res.status(401).json(bad);
  }
  await q.reset(user.id);
  setSession(res, user.id);
  res.json({ ok: true });
}));

app.post("/api/logout", (req, res) => { res.clearCookie("session", { path: "/" }); res.json({ ok: true }); });
app.get("/api/me", requireAuth, (req, res) => res.json({ username: req.user.username, createdAt: req.user.created_at }));

/* ---------- Admin: list registered users (protected by ADMIN_KEY) ---------- */
const sha = v => crypto.createHash("sha256").update(String(v)).digest();
app.post("/api/admin/users", authLimiter, wrap(async (req, res) => {
  const adminKey = process.env.ADMIN_KEY;
  if (!adminKey) return res.status(503).json({ error: "Admin view is off. Set ADMIN_KEY on the server." });
  const given = (req.body || {}).key;
  if (typeof given !== "string" || !crypto.timingSafeEqual(sha(given), sha(adminKey)))
    return res.status(401).json({ error: "Wrong admin key." });
  const users = await q.all();
  res.json({ users: users.map(u => ({ id: u.id, username: u.username, createdAt: u.created_at, locked: u.locked_until > Date.now() })) });
}));

app.use(express.static(path.join(__dirname, "public")));
app.use("/api", (req, res) => res.status(404).json({ error: "Not found." }));
app.use((err, req, res, next) => {
  console.error("Server error:", err);
  res.status(500).json({ error: "Server error. Please try again." });
});

initDb()
  .then(() => app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`)))
  .catch(err => { console.error("Could not connect to the database:", err.message); process.exit(1); });
