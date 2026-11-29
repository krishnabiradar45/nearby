const crypto = require("node:crypto");
const path = require("node:path");
require("dotenv").config();
const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const nodemailer = require("nodemailer");
const helmet = require("helmet");
const { rateLimit } = require("express-rate-limit");
const db = require("./db");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
const TOKEN_COOKIE = "nearby_session";
const PUBLIC_DIR = path.join(__dirname, "..");
const MAX_BODY_BYTES = "100kb";

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error("JWT_SECRET must be set to a random secret of at least 32 characters.");
}

app.disable("x-powered-by");
if (process.env.TRUST_PROXY === "true") app.set("trust proxy", 1);
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      scriptSrcAttr: ["'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", "data:"],
      connectSrc: ["'self'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"]
    }
  }
}));
app.use(express.json({ limit: MAX_BODY_BYTES }));

const apiLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 300, standardHeaders: "draft-7", legacyHeaders: false });
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: "draft-7", legacyHeaders: false });
const otpLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 3, standardHeaders: "draft-7", legacyHeaders: false });
app.use("/api", apiLimiter);

function httpError(status, message) {
  const error = new Error(message);
  error.status = status;
  return error;
}

function text(value, field, max = 180) {
  if (typeof value !== "string") throw httpError(400, `${field} is required.`);
  const clean = value.trim();
  if (!clean || clean.length > max) throw httpError(400, `${field} must be between 1 and ${max} characters.`);
  return clean;
}

function optionalText(value, field, max = 500) {
  if (value == null || value === "") return "";
  if (typeof value !== "string" || value.trim().length > max) throw httpError(400, `${field} is invalid.`);
  return value.trim();
}

function numberInRange(value, field, min, max) {
  const number = Number(value);
  if (!Number.isFinite(number) || number < min || number > max) throw httpError(400, `${field} must be between ${min} and ${max}.`);
  return number;
}

function validEmail(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

function normalizeContact(value) {
  const contact = text(value, "Email or phone", 254);
  if (validEmail(contact)) return contact.toLowerCase();
  const digits = contact.replace(/\D/g, "");
  if (digits.length < 7 || digits.length > 15) throw httpError(400, "Enter a valid email address or phone number.");
  return `+${digits}`;
}

function makeId(prefix) {
  return `${prefix}-${crypto.randomBytes(5).toString("hex").toUpperCase()}`;
}

function ownerShop(ownerId, shopId) {
  const shop = db.prepare("SELECT * FROM shops WHERE owner_id = ? AND id = ?").get(ownerId, shopId);
  if (!shop) throw httpError(404, "No shop is linked to this account.");
  return shop;
}

function publicShop(shop) {
  return {
    id: shop.id,
    name: shop.name,
    category: shop.category,
    address: shop.address,
    mapUrl: shop.map_url,
    phone: shop.phone,
    products: db.prepare("SELECT id, category, name, price, offer, max_discount AS maxDiscount FROM products WHERE shop_id = ? ORDER BY category, name").all(shop.id)
  };
}

function issueSession(res, user) {
  const sessionId = makeId("SESSION");
  const expiresAt = Date.now() + 24 * 60 * 60 * 1000;
  db.prepare("DELETE FROM sessions WHERE expires_at < ? OR (revoked_at IS NOT NULL AND revoked_at < ?)")
    .run(Date.now(), Date.now() - 7 * 24 * 60 * 60 * 1000);
  db.prepare("INSERT INTO sessions (id, user_id, role, shop_id, expires_at) VALUES (?, ?, ?, ?, ?)")
    .run(sessionId, user.id, user.role, user.shopId || null, expiresAt);
  const token = jwt.sign({ sub: user.id, role: user.role, shopId: user.shopId, jti: sessionId }, JWT_SECRET, { expiresIn: "1d" });
  res.cookie(TOKEN_COOKIE, token, {
    httpOnly: true,
    secure: process.env.COOKIE_SECURE === "true" || process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
    maxAge: expiresAt - Date.now()
  });
}

function requestCookies(req) {
  return Object.fromEntries((req.headers.cookie || "").split(";").map(item => item.trim().split(/=(.*)/s).slice(0, 2)).filter(item => item.length === 2));
}

function requireAuth(req, _res, next) {
  const cookies = requestCookies(req);
  const token = cookies[TOKEN_COOKIE] || "";
  if (!token) return next(httpError(401, "Please sign in to continue."));
  try {
    req.auth = jwt.verify(token, JWT_SECRET);
    const activeSession = db.prepare("SELECT 1 FROM sessions WHERE id = ? AND user_id = ? AND role = ? AND expires_at > ? AND revoked_at IS NULL")
      .get(req.auth.jti, req.auth.sub, req.auth.role, Date.now());
    if (!activeSession) throw httpError(401, "Your session has expired. Please sign in again.");
    return next();
  } catch {
    return next(httpError(401, "Your session has expired. Please sign in again."));
  }
}

function requireRole(role) {
  return (req, _res, next) => {
    if (!req.auth || req.auth.role !== role) return next(httpError(403, "You do not have permission to do that."));
    next();
  };
}

function validateMapUrl(value) {
  const mapUrl = optionalText(value, "Google Maps link");
  if (!mapUrl) return "";
  let url;
  try { url = new URL(mapUrl); }
  catch { throw httpError(400, "Enter a valid Google Maps URL."); }
  if (url.protocol !== "https:" || !/(^|\.)google\.[a-z.]+$|(^|\.)maps\.app\.goo\.gl$/.test(url.hostname)) {
    throw httpError(400, "Use a Google Maps HTTPS link.");
  }
  return mapUrl;
}

function sendOtp(contact, code) {
  if (validEmail(contact)) {
    if (process.env.RESEND_API_KEY || process.env.RESEND_FROM) {
      if (!process.env.RESEND_API_KEY || !process.env.RESEND_FROM) {
        throw httpError(503, "Configure both RESEND_API_KEY and RESEND_FROM to send email verification codes.");
      }
      return fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${process.env.RESEND_API_KEY}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          from: process.env.RESEND_FROM,
          to: [contact],
          subject: "Your Nearby sign-in code",
          text: `Your Nearby verification code is ${code}. It expires in 10 minutes.`,
          html: `<p>Your Nearby verification code is <strong>${code}</strong>.</p><p>It expires in 10 minutes.</p>`
        })
      }).then(response => {
        if (!response.ok) throw new Error(`Resend returned HTTP ${response.status}.`);
      });
    }
    if (process.env.SMTP_HOST && process.env.SMTP_FROM) {
      const transport = nodemailer.createTransport({
        host: process.env.SMTP_HOST,
        port: Number(process.env.SMTP_PORT || 587),
        secure: process.env.SMTP_SECURE === "true",
        auth: process.env.SMTP_USER ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASSWORD } : undefined
      });
      return transport.sendMail({
        from: process.env.SMTP_FROM,
        to: contact,
        subject: "Your Nearby sign-in code",
        text: `Your Nearby verification code is ${code}. It expires in 10 minutes.`,
        html: `<p>Your Nearby verification code is <strong>${code}</strong>.</p><p>It expires in 10 minutes.</p>`
      });
    }
  } else if (process.env.TWILIO_ACCOUNT_SID && process.env.TWILIO_AUTH_TOKEN && process.env.TWILIO_FROM_NUMBER) {
    const body = new URLSearchParams({ To: contact, From: process.env.TWILIO_FROM_NUMBER, Body: `Your Nearby sign-in code is ${code}. It expires in 10 minutes.` });
    const credentials = Buffer.from(`${process.env.TWILIO_ACCOUNT_SID}:${process.env.TWILIO_AUTH_TOKEN}`).toString("base64");
    return fetch(`https://api.twilio.com/2010-04-01/Accounts/${process.env.TWILIO_ACCOUNT_SID}/Messages.json`, {
      method: "POST",
      headers: { Authorization: `Basic ${credentials}`, "Content-Type": "application/x-www-form-urlencoded" },
      body
    }).then(async response => {
      if (!response.ok) throw new Error(`SMS provider returned HTTP ${response.status}.`);
    });
  }

  if (process.env.NODE_ENV !== "production" && process.env.OTP_DEV_MODE === "true") {
    console.info(`[development OTP] ${contact}: ${code}`);
    return Promise.resolve();
  }
  throw httpError(503, `Sign-in codes for ${validEmail(contact) ? "email" : "phone"} are not configured. Please contact the shop administrator.`);
}

function apiRoute(handler) {
  return (req, res, next) => Promise.resolve(handler(req, res)).catch(next);
}

app.get("/", (_req, res) => res.sendFile(path.join(PUBLIC_DIR, "index.html")));
app.get("/api/health", (_req, res) => res.json({ status: "ok" }));

app.post("/api/auth/owner/register", authLimiter, apiRoute(async (req, res) => {
  const name = text(req.body.name, "Name");
  const email = text(req.body.email, "Email", 254).toLowerCase();
  const password = text(req.body.password, "Password", 200);
  if (!validEmail(email)) throw httpError(400, "Enter a valid email address.");
  if (password.length < 8) throw httpError(400, "Password must be at least 8 characters.");
  const shopInput = req.body.shop || {};
  const shop = {
    id: text(shopInput.id, "Shop ID", 40).toUpperCase().replace(/\s+/g, "-"),
    loginCode: text(shopInput.loginCode, "Shop login code", 100),
    name: text(shopInput.name, "Shop name"),
    category: text(shopInput.category, "Shop type", 80),
    address: text(shopInput.address, "Shop address", 300),
    mapUrl: validateMapUrl(shopInput.mapUrl),
    phone: optionalText(shopInput.phone, "Shop phone", 40)
  };
  if (!/^[A-Z0-9][A-Z0-9_-]{2,39}$/.test(shop.id)) throw httpError(400, "Shop ID must be 3–40 letters, numbers, hyphens or underscores.");
  if (shop.loginCode.length < 4) throw httpError(400, "Shop login code must be at least 4 characters.");
  if (db.prepare("SELECT 1 FROM shops WHERE id = ?").get(shop.id)) throw httpError(409, "That Shop ID is already taken. Choose another.");

  const existingOwner = db.prepare("SELECT id, name, email, password_hash FROM owners WHERE email = ?").get(email);
  if (existingOwner && !(await bcrypt.compare(password, existingOwner.password_hash))) {
    throw httpError(409, "An account already uses this email. Enter its password to add a shop.");
  }
  const userId = existingOwner ? existingOwner.id : makeId("OWNER");
  const ownerName = existingOwner ? existingOwner.name : name;
  const passwordHash = existingOwner ? existingOwner.password_hash : await bcrypt.hash(password, 12);
  const loginCodeHash = await bcrypt.hash(shop.loginCode, 12);
  const create = db.transaction(() => {
    if (!existingOwner) db.prepare("INSERT INTO owners (id, name, email, password_hash) VALUES (?, ?, ?, ?)").run(userId, ownerName, email, passwordHash);
    db.prepare("INSERT INTO shops (id, owner_id, login_code_hash, name, category, address, map_url, phone) VALUES (?, ?, ?, ?, ?, ?, ?, ?)").run(shop.id, userId, loginCodeHash, shop.name, shop.category, shop.address, shop.mapUrl, shop.phone);
  });
  try { create(); }
  catch (error) {
    if (error.code === "SQLITE_CONSTRAINT_UNIQUE") throw httpError(409, "An account already uses this email.");
    throw error;
  }
  const result = { id: userId, name: ownerName, email, shopId: shop.id };
  issueSession(res, { id: userId, role: "owner", shopId: shop.id });
  res.status(201).json({ user: result });
}));

app.post("/api/auth/owner/login", authLimiter, apiRoute(async (req, res) => {
  const email = text(req.body.email, "Email", 254).toLowerCase();
  const shopId = text(req.body.shopId, "Shop ID", 40).toUpperCase();
  const loginCode = text(req.body.loginCode, "Shop login code", 100);
  const owner = db.prepare("SELECT id, name, email FROM owners WHERE email = ?").get(email);
  const shop = owner && db.prepare("SELECT * FROM shops WHERE owner_id = ? AND id = ?").get(owner.id, shopId);
  if (!owner || !shop || !(await bcrypt.compare(loginCode, shop.login_code_hash))) throw httpError(401, "Email, Shop ID or Shop Login Code is incorrect.");
  issueSession(res, { id: owner.id, role: "owner", shopId: shop.id });
  res.json({ user: { id: owner.id, name: owner.name, email: owner.email, shopId: shop.id } });
}));

app.post("/api/auth/worker/login", authLimiter, apiRoute(async (req, res) => {
  const workerId = text(req.body.workerId, "Worker ID", 80).toUpperCase();
  const password = text(req.body.password, "Password", 200);
  const worker = db.prepare("SELECT worker_id, shop_id, name, role, password_hash FROM workers WHERE worker_id = ?").get(workerId);
  if (!worker || !(await bcrypt.compare(password, worker.password_hash))) throw httpError(401, "Worker ID or password is incorrect.");
  issueSession(res, { id: worker.worker_id, role: "worker", shopId: worker.shop_id });
  res.json({ user: { workerId: worker.worker_id, name: worker.name, role: worker.role, shopId: worker.shop_id } });
}));

app.post("/api/auth/customer/email-login", authLimiter, apiRoute(async (req, res) => {
  const email = text(req.body.email, "Email", 254).toLowerCase();
  if (!validEmail(email)) throw httpError(400, "Enter a valid email address.");
  const guestId = makeId("GUEST");
  issueSession(res, { id: guestId, role: "customer" });
  res.json({ user: { id: guestId, contact: email, emailVerified: false } });
}));

app.post("/api/auth/customer/request-otp", otpLimiter, apiRoute(async (req, res) => {
  const contact = normalizeContact(req.body.contact);
  const recent = db.prepare("SELECT COUNT(*) AS count FROM otp_codes WHERE contact = ? AND created_at >= datetime('now', '-15 minutes')").get(contact);
  if (recent.count >= 3) throw httpError(429, "Too many codes requested. Please try again later.");
  const code = String(crypto.randomInt(100000, 1000000));
  const codeHash = crypto.createHmac("sha256", JWT_SECRET).update(`${contact}:${code}`).digest("hex");
  db.prepare("INSERT INTO otp_codes (id, contact, code_hash, expires_at) VALUES (?, ?, ?, ?)").run(makeId("OTP"), contact, codeHash, Date.now() + 10 * 60 * 1000);
  try { await sendOtp(contact, code); }
  catch (error) {
    db.prepare("UPDATE otp_codes SET consumed = 1 WHERE contact = ? AND consumed = 0").run(contact);
    if (error.status) throw error;
    console.error("Could not send customer sign-in code:", error.message);
    throw httpError(502, "Could not send the verification code. Check the email/SMS provider settings and try again.");
  }
  res.json({ message: "If the contact is valid, a sign-in code has been sent." });
}));

app.post("/api/auth/customer/verify-otp", authLimiter, apiRoute(async (req, res) => {
  const contact = normalizeContact(req.body.contact);
  const code = text(req.body.code, "Verification code", 10);
  const otp = db.prepare("SELECT * FROM otp_codes WHERE contact = ? AND consumed = 0 ORDER BY created_at DESC LIMIT 1").get(contact);
  if (!otp || otp.expires_at < Date.now() || otp.attempts >= 5) throw httpError(401, "That code is invalid or has expired. Request a new one.");
  const candidate = crypto.createHmac("sha256", JWT_SECRET).update(`${contact}:${code}`).digest("hex");
  if (candidate.length !== otp.code_hash.length || !crypto.timingSafeEqual(Buffer.from(candidate), Buffer.from(otp.code_hash))) {
    db.prepare("UPDATE otp_codes SET attempts = attempts + 1 WHERE id = ?").run(otp.id);
    throw httpError(401, "That code is incorrect. Please check and try again.");
  }
  db.prepare("UPDATE otp_codes SET consumed = 1 WHERE id = ?").run(otp.id);
  let customer = db.prepare("SELECT id, contact FROM customers WHERE contact = ?").get(contact);
  if (!customer) {
    const id = makeId("CUSTOMER");
    db.prepare("INSERT INTO customers (id, contact) VALUES (?, ?)").run(id, contact);
    customer = { id, contact };
  }
  issueSession(res, { id: customer.id, role: "customer" });
  res.json({ user: { id: customer.id, contact: customer.contact } });
}));

app.post("/api/auth/logout", (req, res) => {
  const token = requestCookies(req)[TOKEN_COOKIE];
  if (token) {
    try {
      const session = jwt.verify(token, JWT_SECRET);
      if (session.jti) db.prepare("UPDATE sessions SET revoked_at = ? WHERE id = ?").run(Date.now(), session.jti);
    } catch {
      // Sign-out remains safe to call when the cookie has expired or is malformed.
    }
  }
  res.clearCookie(TOKEN_COOKIE, { httpOnly: true, secure: process.env.COOKIE_SECURE === "true" || process.env.NODE_ENV === "production", sameSite: "lax", path: "/" });
  res.status(204).end();
});

app.get("/api/auth/me", requireAuth, (req, res) => res.json({ user: { id: req.auth.sub, role: req.auth.role, shopId: req.auth.shopId } }));

app.get("/api/shops", (req, res) => {
  const q = typeof req.query.q === "string" ? req.query.q.trim().slice(0, 100).toLowerCase() : "";
  const type = typeof req.query.type === "string" ? req.query.type.trim().slice(0, 80) : "";
  const category = typeof req.query.category === "string" ? req.query.category.trim().slice(0, 80) : "";
  const shops = db.prepare("SELECT * FROM shops ORDER BY name").all()
    .map(publicShop)
    .filter(shop => (!type || shop.category === type) &&
      (!category || shop.products.some(product => product.category === category)) &&
      (!q || shop.name.toLowerCase().includes(q) || shop.category.toLowerCase().includes(q) ||
        shop.address.toLowerCase().includes(q) || shop.products.some(product =>
          product.name.toLowerCase().includes(q) || product.category.toLowerCase().includes(q))));
  res.json({ shops });
});

app.get("/api/shops/:shopId", (req, res) => {
  const shop = db.prepare("SELECT * FROM shops WHERE id = ?").get(req.params.shopId);
  if (!shop) throw httpError(404, "Shop not found.");
  res.json({ shop: publicShop(shop) });
});

app.get("/api/owner/dashboard", requireAuth, requireRole("owner"), (req, res) => {
  const shop = ownerShop(req.auth.sub, req.auth.shopId);
  const workers = db.prepare("SELECT worker_id AS workerId, name, phone, role FROM workers WHERE shop_id = ? ORDER BY name").all(shop.id);
  const sales = db.prepare("SELECT s.id, s.worker_id AS workerId, w.name AS workerName, s.product_name AS productName, s.quantity, s.discount, s.final_price AS finalPrice, s.created_at AS createdAt FROM sales s JOIN workers w ON w.worker_id = s.worker_id WHERE s.shop_id = ? ORDER BY s.created_at DESC LIMIT 100").all(shop.id);
  res.json({ shop: publicShop(shop), workers, sales });
});

app.post("/api/owner/products", requireAuth, requireRole("owner"), (req, res) => {
  const shop = ownerShop(req.auth.sub, req.auth.shopId);
  const category = text(req.body.category, "Main item / category", 80);
  const name = text(req.body.name, "Product / brand", 120);
  const price = numberInRange(req.body.price, "Price", 0.01, 100000000);
  const offer = numberInRange(req.body.offer == null ? 0 : req.body.offer, "Offer", 0, 100);
  const maxDiscount = numberInRange(req.body.maxDiscount == null ? 0 : req.body.maxDiscount, "Maximum worker discount", 0, 100);
  const id = makeId("PRODUCT");
  db.prepare("INSERT INTO products (id, shop_id, category, name, price, offer, max_discount) VALUES (?, ?, ?, ?, ?, ?, ?)").run(id, shop.id, category, name, price, offer, maxDiscount);
  res.status(201).json({ product: { id, category, name, price, offer, maxDiscount } });
});

app.post("/api/owner/workers", requireAuth, requireRole("owner"), apiRoute(async (req, res) => {
  const shop = ownerShop(req.auth.sub, req.auth.shopId);
  const name = text(req.body.name, "Worker name");
  const workerId = text(req.body.workerId, "Worker ID", 80).toUpperCase().replace(/\s+/g, "-");
  const phone = optionalText(req.body.phone, "Worker phone", 40);
  const role = optionalText(req.body.role, "Worker role", 100) || "Staff";
  const password = text(req.body.password, "Temporary password", 200);
  if (!/^[A-Z0-9][A-Z0-9_-]{2,79}$/.test(workerId)) throw httpError(400, "Worker ID must be 3–80 letters, numbers, hyphens or underscores.");
  if (password.length < 8) throw httpError(400, "Worker password must be at least 8 characters.");
  if (db.prepare("SELECT 1 FROM workers WHERE worker_id = ?").get(workerId)) throw httpError(409, "That Worker ID is already taken.");
  const passwordHash = await bcrypt.hash(password, 12);
  db.prepare("INSERT INTO workers (worker_id, shop_id, name, phone, role, password_hash) VALUES (?, ?, ?, ?, ?, ?)").run(workerId, shop.id, name, phone, role, passwordHash);
  res.status(201).json({ worker: { workerId, name } });
}));

app.put("/api/owner/products/:productId", requireAuth, requireRole("owner"), (req, res) => {
  const shop = ownerShop(req.auth.sub, req.auth.shopId);
  const name = text(req.body.name, "Product name", 120);
  const price = numberInRange(req.body.price, "Price", 0.01, 100000000);
  const offer = numberInRange(req.body.offer, "Offer", 0, 100);
  const maxDiscount = numberInRange(req.body.maxDiscount, "Maximum worker discount", 0, 100);
  const result = db.prepare("UPDATE products SET name = ?, price = ?, offer = ?, max_discount = ? WHERE id = ? AND shop_id = ?")
    .run(name, price, offer, maxDiscount, req.params.productId, shop.id);
  if (!result.changes) throw httpError(404, "Product not found in this shop.");
  res.json({ updated: true });
});

app.delete("/api/owner/products/:productId", requireAuth, requireRole("owner"), (req, res) => {
  const shop = ownerShop(req.auth.sub, req.auth.shopId);
  const exists = db.prepare("SELECT 1 FROM products WHERE id = ? AND shop_id = ?").get(req.params.productId, shop.id);
  if (!exists) throw httpError(404, "Product not found in this shop.");
  if (db.prepare("SELECT 1 FROM sales WHERE product_id = ? LIMIT 1").get(req.params.productId)) throw httpError(409, "This product has recorded sales and cannot be removed.");
  db.prepare("DELETE FROM products WHERE id = ? AND shop_id = ?").run(req.params.productId, shop.id);
  res.status(204).end();
});

app.delete("/api/owner/workers/:workerId", requireAuth, requireRole("owner"), (req, res) => {
  const shop = ownerShop(req.auth.sub, req.auth.shopId);
  const exists = db.prepare("SELECT 1 FROM workers WHERE worker_id = ? AND shop_id = ?").get(req.params.workerId, shop.id);
  if (!exists) throw httpError(404, "Worker not found in this shop.");
  if (db.prepare("SELECT 1 FROM sales WHERE worker_id = ? LIMIT 1").get(req.params.workerId)) throw httpError(409, "This worker has recorded sales and cannot be removed.");
  db.prepare("DELETE FROM workers WHERE worker_id = ? AND shop_id = ?").run(req.params.workerId, shop.id);
  res.status(204).end();
});

app.put("/api/owner/shop", requireAuth, requireRole("owner"), apiRoute(async (req, res) => {
  const shop = ownerShop(req.auth.sub, req.auth.shopId);
  const name = text(req.body.name, "Shop name");
  const category = text(req.body.category, "Shop type", 80);
  const address = text(req.body.address, "Shop address", 300);
  const mapUrl = validateMapUrl(req.body.mapUrl);
  const phone = optionalText(req.body.phone, "Shop phone", 40);
  const loginCode = optionalText(req.body.loginCode, "Shop login code", 100);
  if (loginCode && loginCode.length < 4) throw httpError(400, "Shop login code must be at least 4 characters.");
  const loginCodeHash = loginCode ? await bcrypt.hash(loginCode, 12) : shop.login_code_hash;
  db.prepare("UPDATE shops SET name = ?, category = ?, address = ?, map_url = ?, phone = ?, login_code_hash = ? WHERE id = ? AND owner_id = ?")
    .run(name, category, address, mapUrl, phone, loginCodeHash, shop.id, req.auth.sub);
  res.json({ updated: true });
}));

app.get("/api/worker/dashboard", requireAuth, requireRole("worker"), (req, res) => {
  const shop = db.prepare("SELECT * FROM shops WHERE id = ?").get(req.auth.shopId);
  if (!shop) throw httpError(404, "Shop not found.");
  const worker = db.prepare("SELECT worker_id AS workerId, name, role FROM workers WHERE worker_id = ? AND shop_id = ?").get(req.auth.sub, shop.id);
  if (!worker) throw httpError(401, "Worker account not found.");
  const sales = db.prepare("SELECT id, product_name AS productName, quantity, discount, final_price AS finalPrice, created_at AS createdAt FROM sales WHERE shop_id = ? AND worker_id = ? ORDER BY created_at DESC LIMIT 100").all(shop.id, worker.workerId);
  res.json({ shop: publicShop(shop), worker, sales });
});

app.post("/api/worker/sales", requireAuth, requireRole("worker"), (req, res) => {
  const shop = db.prepare("SELECT * FROM shops WHERE id = ?").get(req.auth.shopId);
  if (!shop) throw httpError(404, "Shop not found.");
  const worker = db.prepare("SELECT 1 FROM workers WHERE worker_id = ? AND shop_id = ?").get(req.auth.sub, shop.id);
  if (!worker) throw httpError(401, "Worker account not found.");
  const productId = text(req.body.productId, "Product", 100);
  const quantity = numberInRange(req.body.quantity, "Quantity", 1, 100000);
  if (!Number.isInteger(quantity)) throw httpError(400, "Quantity must be a whole number.");
  const discount = numberInRange(req.body.discount, "Extra discount", 0, 100);
  const product = db.prepare("SELECT * FROM products WHERE id = ? AND shop_id = ?").get(productId, shop.id);
  if (!product) throw httpError(404, "Product not found in this shop.");
  if (discount > product.max_discount) throw httpError(400, `Extra discount cannot exceed ${product.max_discount}%.`);
  const finalPrice = Math.round(product.price * (1 - product.offer / 100) * (1 - discount / 100) * 100) / 100;
  const saleId = makeId("SALE");
  db.prepare("INSERT INTO sales (id, shop_id, worker_id, product_id, product_name, quantity, discount, final_price) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
    .run(saleId, shop.id, req.auth.sub, product.id, product.name, quantity, discount, finalPrice);
  res.status(201).json({ sale: { id: saleId, productName: product.name, quantity, discount, finalPrice } });
});

app.use("/api", (_req, _res, next) => next(httpError(404, "API route not found.")));
app.use((err, _req, res, _next) => {
  const status = err.status || 500;
  if (status >= 500) console.error("Request failed:", err);
  res.status(status).json({ error: status >= 500 ? "An unexpected server error occurred." : err.message });
});

if (require.main === module) {
  app.listen(PORT, () => console.info(`Nearby API listening on port ${PORT} (${process.env.NODE_ENV || "development"}).`));
}

module.exports = app;
