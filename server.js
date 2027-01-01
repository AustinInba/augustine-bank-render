const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const crypto = require("node:crypto");
const path = require("node:path");
const { Pool } = require("pg");
const PgSession = require("connect-pg-simple")(session);

const app = express();
const PORT = process.env.PORT || 3000;
const isProduction = process.env.NODE_ENV === "production";

const required = ["SESSION_SECRET", "DATABASE_URL", "OTP_EMAIL", "RESEND_API_KEY"];
const missing = required.filter((key) => !process.env[key]);
if (missing.length) {
  console.error("Missing required environment variables:", missing.join(", "));
  console.error("Add these in Render → your service → Environment.");
  process.exit(1);
}
if (process.env.SESSION_SECRET.length < 32) {
  console.error("SESSION_SECRET must be at least 32 characters.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

pool.on("error", (error) => {
  console.error("Unexpected PostgreSQL pool error:", error.message);
});

app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(helmet({
  contentSecurityPolicy: false, // The supplied Google Agent Studio widget loads external scripts.
  crossOriginEmbedderPolicy: false
}));
app.use(express.json({ limit: "20kb" }));
app.use(express.urlencoded({ extended: false, limit: "20kb" }));

app.use(session({
  name: "augustine.sid",
  store: new PgSession({
    pool,
    tableName: "user_sessions",
    createTableIfMissing: true,
    pruneSessionInterval: 15 * 60
  }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: isProduction,
    sameSite: "lax",
    maxAge: 30 * 60 * 1000
  }
}));

const publicDir = path.join(__dirname, "public");
app.use("/assets", express.static(path.join(publicDir, "assets"), {
  fallthrough: false,
  maxAge: isProduction ? "1d" : 0
}));

const loginAttempts = new Map();

function safeEqual(a, b) {
  const aa = Buffer.from(String(a ?? ""));
  const bb = Buffer.from(String(b ?? ""));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}
function otpHash(code) {
  return crypto.createHmac("sha256", process.env.SESSION_SECRET).update(code).digest("hex");
}
function attemptAllowed(key) {
  const now = Date.now();
  const current = loginAttempts.get(key);
  if (!current || now - current.started > 10 * 60 * 1000) {
    loginAttempts.set(key, { started: now, count: 1 });
    return true;
  }
  if (current.count >= 8) return false;
  current.count += 1;
  return true;
}
function sendJsonError(res, status, error) {
  return res.status(status).json({ ok: false, error });
}
function regenerateSession(req) {
  return new Promise((resolve, reject) => {
    req.session.regenerate((error) => error ? reject(error) : resolve());
  });
}
function saveSession(req) {
  return new Promise((resolve, reject) => {
    req.session.save((error) => error ? reject(error) : resolve());
  });
}
function destroySession(req) {
  return new Promise((resolve) => {
    req.session.destroy(() => resolve());
  });
}

app.get("/login", (req, res) => {
  if (req.session.authenticated) return res.redirect("/");
  res.sendFile(path.join(publicDir, "login.html"));
});
app.get("/verify-otp", (req, res) => {
  if (!req.session.pendingOtp) return res.redirect("/login");
  res.sendFile(path.join(publicDir, "verify-otp.html"));
});

app.post("/api/login", async (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");
  if (!username || !password || username.length > 120 || password.length > 200) {
    return sendJsonError(res, 400, "Enter your username and password.");
  }

  const key = `${req.ip}:${username.toLowerCase()}`;
  if (!attemptAllowed(key)) return sendJsonError(res, 429, "Too many attempts. Please wait 10 minutes.");

  try {
    const result = await pool.query(
      `SELECT user_id, username, full_name, password_hash, role
         FROM users
        WHERE lower(username) = lower($1)
          AND is_active = TRUE
        LIMIT 1`,
      [username]
    );

    const user = result.rows[0];
    const bcrypt = require("bcryptjs");
    const valid = user
      ? await bcrypt.compare(password, user.password_hash)
      : await bcrypt.compare(password, "$2a$12$C6UzMDM.H6dfI/f/IKcEe.4nYV8l8m9b1b7eV2xYQyY0c7gYv9V2e");

    if (!valid || !user) {
      await new Promise((resolve) => setTimeout(resolve, 350));
      return sendJsonError(res, 401, "Username or password is incorrect.");
    }

    await regenerateSession(req);
    const code = String(crypto.randomInt(0, 1000000)).padStart(6, "0");
    req.session.pendingOtp = true;
    req.session.pendingUser = {
      userId: user.user_id,
      username: user.username,
      fullName: user.full_name,
      role: user.role || "user"
    };
    req.session.otp = {
      hash: otpHash(code),
      expiresAt: Date.now() + 5 * 60 * 1000,
      attempts: 0
    };

    try {
      const response = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${process.env.RESEND_API_KEY}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          from: process.env.RESEND_FROM || "Augustine Bank Demo <onboarding@resend.dev>",
          to: [process.env.OTP_EMAIL],
          subject: "Your Augustine Bank verification code",
          text: `A sign-in verification code was requested for ${user.full_name} (${user.username}). Your Augustine Bank verification code is ${code}. It expires in 5 minutes. If you did not request this code, you can ignore this email.`
        })
      });
      if (!response.ok) {
        const detail = await response.text();
        console.error("Resend rejected the email request:", response.status, detail);
        await destroySession(req);
        return sendJsonError(res, 502, "We could not send the verification email. Please check the email service configuration.");
      }
      await saveSession(req);
      return res.json({ ok: true, redirect: "/verify-otp" });
    } catch (error) {
      console.error("Email delivery request failed:", error.message);
      await destroySession(req);
      return sendJsonError(res, 502, "Email delivery is temporarily unavailable.");
    }
  } catch (error) {
    console.error("Login/database error:", error.message);
    return sendJsonError(res, 500, "Sign-in is temporarily unavailable. Please try again.");
  }
});

app.post("/api/verify-otp", async (req, res) => {
  if (!req.session.pendingOtp || !req.session.pendingUser || !req.session.otp) {
    return sendJsonError(res, 401, "Please sign in again.");
  }
  const record = req.session.otp;
  if (Date.now() > record.expiresAt) {
    await destroySession(req);
    return sendJsonError(res, 400, "The code has expired. Please sign in again.");
  }
  if (record.attempts >= 5) {
    await destroySession(req);
    return sendJsonError(res, 429, "Too many incorrect codes. Please sign in again.");
  }

  const code = String(req.body.code || "").replace(/\D/g, "");
  if (!/^\d{6}$/.test(code)) return sendJsonError(res, 400, "Enter the 6-digit verification code.");
  if (!safeEqual(otpHash(code), record.hash)) {
    record.attempts += 1;
    await saveSession(req);
    return sendJsonError(res, 400, "That verification code is incorrect.");
  }

  const pendingUser = req.session.pendingUser;
  try {
    await regenerateSession(req);
    req.session.authenticated = true;
    req.session.user = {
      userId: pendingUser.userId,
      username: pendingUser.username,
      fullName: pendingUser.fullName,
      role: pendingUser.role || "user"
    };
    req.session.cookie.maxAge = 30 * 60 * 1000;
    await saveSession(req);
    return res.json({ ok: true, redirect: "/" });
  } catch (error) {
    console.error("Could not establish authenticated session:", error.message);
    return sendJsonError(res, 500, "We could not complete sign-in. Please try again.");
  }
});

app.get("/api/me", (req, res) => {
  if (!req.session.authenticated || !req.session.user) {
    return sendJsonError(res, 401, "Please sign in.");
  }
  res.set("Cache-Control", "no-store");
  return res.json({
    ok: true,
    user: {
      username: req.session.user.username,
      fullName: req.session.user.fullName,
      role: req.session.user.role || "user"
    }
  });
});


async function requireAdmin(req, res, next) {
  if (!req.session.authenticated || !req.session.user) {
    return sendJsonError(res, 401, "Please sign in.");
  }
  try {
    // Always check the current database role; never trust a browser-supplied role.
    const result = await pool.query(
      "SELECT role, is_active FROM users WHERE user_id = $1 LIMIT 1",
      [req.session.user.userId]
    );
    const account = result.rows[0];
    if (!account || !account.is_active) {
      await destroySession(req);
      return sendJsonError(res, 401, "Your account is inactive. Please sign in again.");
    }
    if (account.role !== "admin") {
      return sendJsonError(res, 403, "Administrator access is required.");
    }
    next();
  } catch (error) {
    console.error("Admin permission check failed:", error.message);
    return sendJsonError(res, 500, "Could not verify administrator access.");
  }
}

app.get("/admin", requireAdmin, (_req, res) => {
  res.set("Cache-Control", "no-store");
  res.sendFile(path.join(publicDir, "admin.html"));
});

app.get("/api/admin/users", requireAdmin, async (_req, res) => {
  try {
    const result = await pool.query(
      `SELECT user_id, username, full_name, role, is_active, created_at
         FROM users ORDER BY user_id`
    );
    res.set("Cache-Control", "no-store");
    return res.json({ ok: true, users: result.rows });
  } catch (error) {
    console.error("Admin user list failed:", error.message);
    return sendJsonError(res, 500, "Could not load users.");
  }
});

app.post("/api/admin/users", requireAdmin, async (req, res) => {
  const username = String(req.body.username || "").trim();
  const fullName = String(req.body.fullName || "").trim();
  const password = String(req.body.password || "");
  if (!username || username.length > 120 || !fullName || fullName.length > 160 || password.length < 10 || password.length > 200) {
    return sendJsonError(res, 400, "Enter a username, display name, and password of at least 10 characters.");
  }
  try {
    const bcrypt = require("bcryptjs");
    const passwordHash = await bcrypt.hash(password, 12);
    await pool.query(
      `INSERT INTO users (username, password_hash, full_name, role, is_active)
       VALUES ($1, $2, $3, 'user', TRUE)`,
      [username, passwordHash, fullName]
    );
    return res.json({ ok: true, message: "User created." });
  } catch (error) {
    if (error.code === "23505") return sendJsonError(res, 409, "That username already exists.");
    console.error("Admin create user failed:", error.message);
    return sendJsonError(res, 500, "Could not create user.");
  }
});

app.post("/api/admin/users/:id/password", requireAdmin, async (req, res) => {
  const userId = Number(req.params.id);
  const password = String(req.body.password || "");
  if (!Number.isSafeInteger(userId) || userId < 1 || password.length < 10 || password.length > 200) {
    return sendJsonError(res, 400, "Enter a valid user and a password of at least 10 characters.");
  }
  try {
    const bcrypt = require("bcryptjs");
    const hash = await bcrypt.hash(password, 12);
    const result = await pool.query("UPDATE users SET password_hash = $1 WHERE user_id = $2", [hash, userId]);
    if (!result.rowCount) return sendJsonError(res, 404, "User not found.");
    return res.json({ ok: true, message: "Password updated." });
  } catch (error) {
    console.error("Admin password reset failed:", error.message);
    return sendJsonError(res, 500, "Could not update password.");
  }
});

app.post("/api/admin/users/:id/status", requireAdmin, async (req, res) => {
  const userId = Number(req.params.id);
  const isActive = req.body.isActive;
  if (!Number.isSafeInteger(userId) || userId < 1 || typeof isActive !== "boolean") {
    return sendJsonError(res, 400, "Invalid account status request.");
  }
  try {
    const target = await pool.query("SELECT role FROM users WHERE user_id = $1", [userId]);
    if (!target.rowCount) return sendJsonError(res, 404, "User not found.");
    if (target.rows[0].role === "admin") return sendJsonError(res, 400, "Admin accounts cannot be deactivated here.");
    await pool.query("UPDATE users SET is_active = $1 WHERE user_id = $2", [isActive, userId]);
    return res.json({ ok: true, message: "Account status updated." });
  } catch (error) {
    console.error("Admin status update failed:", error.message);
    return sendJsonError(res, 500, "Could not update account status.");
  }
});

app.post("/api/logout", async (req, res) => {
  await destroySession(req);
  res.clearCookie("augustine.sid", { httpOnly: true, sameSite: "lax", secure: isProduction });
  res.json({ ok: true, redirect: "/login" });
});

app.get("/", (req, res) => {
  if (!req.session.authenticated) return res.redirect("/login");
  res.set("Cache-Control", "no-store");
  res.sendFile(path.join(publicDir, "index.html"));
});
app.get("/index.html", (req, res) => {
  if (!req.session.authenticated) return res.redirect("/login");
  res.set("Cache-Control", "no-store");
  res.sendFile(path.join(publicDir, "index.html"));
});
app.get("/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ ok: true, service: "augustine-bank", database: "connected" });
  } catch (error) {
    console.error("Health check database error:", error.message);
    res.status(503).json({ ok: false, service: "augustine-bank", database: "unavailable" });
  }
});

app.use((err, _req, res, _next) => {
  console.error("Request error:", err.message);
  res.status(err.status || 500).send("Something went wrong. Please try again.");
});

app.listen(PORT, () => console.log(`Augustine Bank server listening on port ${PORT}`));
