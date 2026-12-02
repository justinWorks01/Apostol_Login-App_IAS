"use strict";
const path = require("path");
const fs = require("fs");
const express = require("express");
const helmet = require("helmet");
const cookieParser = require("cookie-parser");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { DatabaseSync } = require("node:sqlite");

/* ---------- Config ---------- */
const PORT = process.env.PORT || 3000;
const PROD = process.env.NODE_ENV === "production";
const JWT_SECRET = process.env.JWT_SECRET || require("crypto").randomBytes(48).toString("hex");
if (!process.env.JWT_SECRET) console.warn("WARNING: JWT_SECRET not set. Sessions will reset on restart.");
const SESSION_SECONDS = 30 * 60;
const MAX_ATTEMPTS = 5, LOCK_MS = 5 * 60 * 1000;

/* ---------- Database ---------- */
const dataDir = process.env.DATA_DIR || path.join(__dirname, "data");
fs.mkdirSync(dataDir, { recursive: true });
const db = new DatabaseSync(path.join(dataDir, "app.db"));
db.exec("PRAGMA journal_mode = WAL");
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until INTEGER NOT NULL DEFAULT 0
  )
`);
// Statements are prepared on every call (avoids a "statement has been finalized" bug in older Node 22 builds)
const q = {
  byName: n => db.prepare("SELECT * FROM users WHERE username = ?").get(n),
  byId: id => db.prepare("SELECT id, username, created_at FROM users WHERE id = ?").get(id),
  insert: (u, h, t) => db.prepare("INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)").run(u, h, t),
  fail: (n, until, id) => db.prepare("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?").run(n, until, id),
  reset: id => db.prepare("UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?").run(id)
};

/* ---------- App ---------- */
const app = express();
app.set("trust proxy", 1);
app.use(helmet());
app.use(express.json({ limit: "10kb" }));
app.use(cookieParser());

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
function requireAuth(req, res, next) {
  try {
    const { sub } = jwt.verify(req.cookies.session, JWT_SECRET);
    const user = q.byId(sub);
    if (!user) throw new Error("no user");
    req.user = user; next();
  } catch { res.status(401).json({ error: "Not logged in." }); }
}
function validCreds(username, password) {
  if (typeof username !== "string" || typeof password !== "string") return "Invalid input.";
  if (!/^[A-Za-z0-9_]{3,24}$/.test(username)) return "Username must be 3-24 letters, numbers or underscores.";
  if (password.length < 10 || password.length > 128) return "Password must be 10-128 characters.";
  if (!/[a-z]/.test(password) || !/[A-Z]/.test(password) || !/\d/.test(password))
    return "Password needs upper case, lower case and a number.";
  return null;
}

app.post("/api/register", authLimiter, async (req, res) => {
  const { username, password } = req.body || {};
  const problem = validCreds(username, password);
  if (problem) return res.status(400).json({ error: problem });
  if (q.byName(username)) return res.status(409).json({ error: "That username is taken." });
  const hash = await bcrypt.hash(password, 12);
  q.insert(username, hash, Date.now());
  res.status(201).json({ ok: true });
});

app.post("/api/login", authLimiter, async (req, res) => {
  const { username, password } = req.body || {};
  const bad = { error: "Incorrect username or password." };
  if (typeof username !== "string" || typeof password !== "string") return res.status(400).json(bad);
  const user = q.byName(username);
  if (!user) { await bcrypt.compare(password, DUMMY_HASH); return res.status(401).json(bad); }
  if (user.locked_until > Date.now()) {
    const mins = Math.ceil((user.locked_until - Date.now()) / 60000);
    return res.status(429).json({ error: `Too many attempts. Try again in ${mins} minute(s).` });
  }
  if (!(await bcrypt.compare(password, user.password_hash))) {
    const failed = user.failed_attempts + 1;
    if (failed >= MAX_ATTEMPTS) q.fail(0, Date.now() + LOCK_MS, user.id);
    else q.fail(failed, 0, user.id);
    return res.status(401).json(bad);
  }
  q.reset(user.id);
  setSession(res, user.id);
  res.json({ ok: true });
});

app.post("/api/logout", (req, res) => { res.clearCookie("session", { path: "/" }); res.json({ ok: true }); });
app.get("/api/me", requireAuth, (req, res) => res.json({ username: req.user.username, createdAt: req.user.created_at }));

app.use(express.static(path.join(__dirname, "public")));
app.use((req, res) => res.status(404).json({ error: "Not found." }));

app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));
