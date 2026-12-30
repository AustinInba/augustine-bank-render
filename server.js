const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const crypto = require("node:crypto");
const path = require("node:path");

const app = express();
const PORT = process.env.PORT || 3000;
const isProduction = process.env.NODE_ENV === "production";

const required = ["SESSION_SECRET", "AUTH_USER", "AUTH_PASSWORD", "OTP_EMAIL", "RESEND_API_KEY"];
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
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: isProduction,
    sameSite: "lax",
    maxAge: 30 * 60 * 1000
  }
  // Express MemoryStore is intentionally used only for this first demo version.
  // It is not suitable for production or multi-instance deployments.
}));

const publicDir = path.join(__dirname, "public");
app.use("/assets", express.static(path.join(publicDir, "assets"), {
  fallthrough: false,
  maxAge: isProduction ? "1d" : 0
}));

const otpBySession = new Map();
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

app.get("/login", (req, res) => {
  if (req.session.authenticated) return res.redirect("/");
  res.sendFile(path.join(publicDir, "login.html"));
});
app.get("/verify-otp", (req, res) => {
  if (!req.session.pendingOtp) return res.redirect("/login");
  res.sendFile(path.join(publicDir, "verify-otp.html"));
});

app.post("/api/login", async (req, res) => {
  const username = String(req.body.username || "");
  const password = String(req.body.password || "");
  const key = `${req.ip}:${username.toLowerCase()}`;
  if (!attemptAllowed(key)) return sendJsonError(res, 429, "Too many attempts. Please wait 10 minutes.");

  const valid = safeEqual(username, process.env.AUTH_USER) &&
                safeEqual(password, process.env.AUTH_PASSWORD);
  if (!valid) {
    await new Promise((resolve) => setTimeout(resolve, 350));
    return sendJsonError(res, 401, "Username or password is incorrect.");
  }

  const code = String(crypto.randomInt(0, 1000000)).padStart(6, "0");
  const now = Date.now();
  otpBySession.set(req.sessionID, {
    hash: otpHash(code),
    expiresAt: now + 5 * 60 * 1000,
    sentAt: now,
    attempts: 0
  });
  req.session.pendingOtp = true;
  req.session.authenticated = false;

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
        text: `Your Augustine Bank verification code is ${code}. It expires in 5 minutes. If you did not request this code, you can ignore this email.`
      })
    });
    if (!response.ok) {
      const detail = await response.text();
      console.error("Resend rejected the email request:", response.status, detail);
      otpBySession.delete(req.sessionID);
      req.session.pendingOtp = false;
      return sendJsonError(res, 502, "We could not send the verification email. Please check the email service configuration.");
    }
    return res.json({ ok: true, redirect: "/verify-otp" });
  } catch (error) {
    console.error("Email delivery request failed:", error.message);
    otpBySession.delete(req.sessionID);
    req.session.pendingOtp = false;
    return sendJsonError(res, 502, "Email delivery is temporarily unavailable.");
  }
});

app.post("/api/verify-otp", (req, res) => {
  if (!req.session.pendingOtp) return sendJsonError(res, 401, "Please sign in again.");
  const record = otpBySession.get(req.sessionID);
  if (!record || Date.now() > record.expiresAt) {
    otpBySession.delete(req.sessionID);
    req.session.pendingOtp = false;
    return sendJsonError(res, 400, "The code has expired. Please sign in again.");
  }
  if (record.attempts >= 5) {
    otpBySession.delete(req.sessionID);
    req.session.pendingOtp = false;
    return sendJsonError(res, 429, "Too many incorrect codes. Please sign in again.");
  }
  const code = String(req.body.code || "").replace(/\D/g, "");
  if (!/^\d{6}$/.test(code)) return sendJsonError(res, 400, "Enter the 6-digit verification code.");
  if (!safeEqual(otpHash(code), record.hash)) {
    record.attempts += 1;
    return sendJsonError(res, 400, "That verification code is incorrect.");
  }
  otpBySession.delete(req.sessionID);
  req.session.pendingOtp = false;
  req.session.authenticated = true;
  req.session.cookie.maxAge = 30 * 60 * 1000;
  return res.json({ ok: true, redirect: "/" });
});

app.post("/api/logout", (req, res) => {
  otpBySession.delete(req.sessionID);
  req.session.destroy(() => {
    res.clearCookie("augustine.sid", { httpOnly: true, sameSite: "lax", secure: isProduction });
    res.json({ ok: true, redirect: "/login" });
  });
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
app.get("/health", (_req, res) => res.json({ ok: true, service: "augustine-bank" }));

app.use((err, _req, res, _next) => {
  console.error("Request error:", err.message);
  res.status(err.status || 500).send("Something went wrong. Please try again.");
});

app.listen(PORT, () => console.log(`Augustine Bank server listening on port ${PORT}`));
