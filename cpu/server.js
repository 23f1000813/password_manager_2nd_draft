const http = require("http");
const crypto = require("crypto");
require("dotenv").config();
const { MongoClient } = require("mongodb");
const nodemailer = require("nodemailer");

const PORT = Number(process.env.PORT || 8080);
const MONGODB_URI = process.env.MONGODB_URI;
const DB_NAME = process.env.DB_NAME || "password_manager";
const PUBLIC_BASE_URL = String(process.env.PUBLIC_BASE_URL || `http://localhost:${PORT}`).replace(/\/+$/, "");
const SSO_RETURN_CODE = String(process.env.SSO_RETURN_CODE || "false").toLowerCase() === "true";
const SSO_DELIVERY_MODE = String(process.env.SSO_DELIVERY_MODE || "response").trim().toLowerCase();

const SMTP_HOST = process.env.SMTP_HOST;
const SMTP_PORT = Number(process.env.SMTP_PORT || 587);
const SMTP_SECURE = String(process.env.SMTP_SECURE || "false").toLowerCase() === "true";
const SMTP_USER = process.env.SMTP_USER;
const SMTP_PASS = process.env.SMTP_PASS;
const EMAIL_FROM = process.env.EMAIL_FROM;

const mailer = SMTP_HOST && EMAIL_FROM ? nodemailer.createTransport({
  host: SMTP_HOST,
  port: SMTP_PORT,
  secure: SMTP_SECURE,
  auth: SMTP_USER && SMTP_PASS ? { user: SMTP_USER, pass: SMTP_PASS } : undefined
}) : null;

async function sendEmail(to, subject, text) {
  if (!mailer) {
    const e = new Error("EMAIL_NOT_CONFIGURED");
    e.status = 500;
    throw e;
  }
  await mailer.sendMail({ from: EMAIL_FROM, to, subject, text });
}

if (!MONGODB_URI) {
  throw new Error("Missing MONGODB_URI env var");
}

function json(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type,Authorization"
  });
  res.end(body);
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let data = "";
    req.setEncoding("utf8");
    req.on("data", (chunk) => {
      data += chunk;
      if (data.length > 1_000_000) {
        reject(new Error("Payload too large"));
        req.destroy();
      }
    });
    req.on("end", () => {
      if (!data) return resolve({});
      try {
        resolve(JSON.parse(data));
      } catch (e) {
        reject(new Error("Invalid JSON"));
      }
    });
    req.on("error", reject);
  });
}

function getAuthToken(req) {
  const auth = req.headers.authorization;
  if (!auth) return null;
  const m = /^Bearer\s+(.+)$/i.exec(auth);
  if (!m) return null;
  return m[1].trim();
}

function sha256Hex(input) {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

function randomHex(bytes) {
  return crypto.randomBytes(bytes).toString("hex");
}

function sanitizeIdentifier(s) {
  if (typeof s !== "string") return "";
  return s.trim().toLowerCase().slice(0, 254);
}

function sanitizeUrlOrigin(s) {
  if (typeof s !== "string") return "";
  try {
    const u = new URL(s);
    return u.origin;
  } catch {
    return "";
  }
}

function sanitizeUserField(s) {
  if (typeof s !== "string") return "";
  return s.trim().slice(0, 128);
}

function requireHex(s, maxLen) {
  if (typeof s !== "string") return false;
  if (s.length < 16 || s.length > maxLen) return false;
  return /^[0-9a-f]+$/i.test(s);
}

function sanitizeSsoCode(s) {
  if (typeof s !== "string") return "";
  return s.trim().toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 32);
}

function randomSsoCode() {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let out = "";
  for (let i = 0; i < 8; i++) {
    out += alphabet[crypto.randomInt(0, alphabet.length)];
  }
  return out;
}

function sanitizeEmail(s) {
  if (typeof s !== "string") return "";
  const v = s.trim().toLowerCase().slice(0, 254);
  if (!v) return "";
  if (!/^\S+@\S+\.\S+$/.test(v)) return "";
  return v;
}

async function main() {
  const client = new MongoClient(MONGODB_URI);
  await client.connect();

  const db = client.db(DB_NAME);
  const users = db.collection("users");
  const sessions = db.collection("sessions");
  const vault = db.collection("vault_entries");
  const recovery = db.collection("recovery");
  const ssoCodes = db.collection("sso_codes");

  await users.createIndex({ username: 1 }, { unique: true, sparse: true });
  await users.createIndex({ email: 1 }, { unique: true, sparse: true });
  await users.createIndex({ user_id: 1 }, { unique: true });
  await sessions.createIndex({ token_hash: 1 }, { unique: true });
  await sessions.createIndex({ user_id: 1 });
  await sessions.createIndex({ expires_at: 1 }, { expireAfterSeconds: 0 });
  await vault.createIndex({ user_id: 1, url_origin: 1 });
  await recovery.createIndex({ identifier: 1 }, { unique: true });

  await ssoCodes.createIndex({ code_hash: 1 }, { unique: true });
  await ssoCodes.createIndex({ expires_at: 1 }, { expireAfterSeconds: 0 });

  async function resolveSession(req) {
    const token = getAuthToken(req);
    if (!token) return null;
    const token_hash = sha256Hex(token);
    const sess = await sessions.findOne({ token_hash });
    if (!sess) return null;
    const exp = sess.expires_at ? new Date(sess.expires_at) : null;
    if (exp && !Number.isNaN(exp.getTime()) && exp.getTime() <= Date.now()) {
      await sessions.deleteOne({ token_hash });
      return null;
    }
    return sess;
  }

  const server = http.createServer(async (req, res) => {
    try {
      if (req.method === "OPTIONS") {
        res.writeHead(204, {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type,Authorization",
          "Access-Control-Max-Age": "86400"
        });
        res.end();
        return;
      }

      const url = new URL(req.url, `http://${req.headers.host}`);

      if (req.method === "GET" && url.pathname === "/health") {
        json(res, 200, { ok: true });
        return;
      }

      if (req.method === "GET" && url.pathname === "/v1/email/verify") {
        const token = String(url.searchParams.get("token") || "").trim();
        if (!token) {
          res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
          res.end("Missing token");
          return;
        }

        const token_hash = sha256Hex(token);
        const user = await users.findOne({ email_verification_token_hash: token_hash });
        if (!user) {
          res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
          res.end("Invalid token");
          return;
        }

        if (user.email_verified) {
          res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
          res.end("Email already verified");
          return;
        }

        const exp = user.email_verification_expires_at ? new Date(user.email_verification_expires_at) : null;
        if (!exp || Number.isNaN(exp.getTime()) || exp.getTime() < Date.now()) {
          res.writeHead(401, { "Content-Type": "text/plain; charset=utf-8" });
          res.end("Verification token expired");
          return;
        }

        await users.updateOne(
          { user_id: user.user_id },
          {
            $set: { email_verified: true, email_verified_at: new Date() },
            $unset: { email_verification_token_hash: "", email_verification_expires_at: "" }
          }
        );

        res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
        res.end("Email verified. You can return to the app.");
        return;
      }

      if (req.method === "POST" && url.pathname === "/v1/auth/register") {
        const body = await readJson(req);

        const username = sanitizeIdentifier(body.username);
        const email = sanitizeEmail(body.email);
        const identifier = username || email;

        if (!identifier) {
          json(res, 400, { ok: false, error: "USERNAME_OR_EMAIL_REQUIRED" });
          return;
        }

        const password_salt = String(body.password_salt || "");
        const password_hash = String(body.password_hash || "");
        const recovery_question = sanitizeUserField(body.recovery_question);
        const recovery_answer_salt = String(body.recovery_answer_salt || "");
        const recovery_answer_hash = String(body.recovery_answer_hash || "");

        if (!requireHex(password_salt, 128) || !requireHex(password_hash, 128)) {
          json(res, 400, { ok: false, error: "INVALID_PASSWORD_HASH" });
          return;
        }

        if (!recovery_question) {
          json(res, 400, { ok: false, error: "RECOVERY_QUESTION_REQUIRED" });
          return;
        }

        if (!requireHex(recovery_answer_salt, 128) || !requireHex(recovery_answer_hash, 128)) {
          json(res, 400, { ok: false, error: "INVALID_RECOVERY_ANSWER_HASH" });
          return;
        }

        const user_id = `uid_${randomHex(16)}`;

        const verify_token = email ? randomHex(32) : null;
        const verify_token_hash = verify_token ? sha256Hex(verify_token) : null;
        const verify_expires_at = verify_token ? new Date(Date.now() + 24 * 60 * 60 * 1000) : null;

        const doc = {
          user_id,
          username: username || null,
          email: email || null,
          email_verified: email ? false : null,
          email_verified_at: null,
          email_verification_token_hash: verify_token_hash,
          email_verification_expires_at: verify_expires_at,
          password_salt,
          password_hash,
          recovery_question,
          recovery_answer_salt,
          recovery_answer_hash,
          login_timestamp: null,
          created_at: new Date()
        };

        try {
          await users.insertOne(doc);
        } catch (e) {
          if (String(e.code) === "11000") {
            json(res, 409, { ok: false, error: "USER_EXISTS" });
            return;
          }
          throw e;
        }

        if (email && verify_token) {
          const link = `${PUBLIC_BASE_URL}/v1/email/verify?token=${encodeURIComponent(verify_token)}`;
          try {
            await sendEmail(
              email,
              "Verify your email",
              `Verify your email by opening this link: ${link}`
            );
          } catch (e) {
            json(res, 500, { ok: false, error: "EMAIL_NOT_CONFIGURED" });
            return;
          }
        }

        json(res, 201, { ok: true, user_id, email_verification_required: Boolean(email) });
        return;
      }

      if (req.method === "POST" && url.pathname === "/v1/auth/salt") {
        const body = await readJson(req);
        const identifier = sanitizeIdentifier(body.identifier);

        if (!identifier) {
          json(res, 400, { ok: false, error: "IDENTIFIER_REQUIRED" });
          return;
        }

        const user = await users.findOne({ $or: [{ username: identifier }, { email: identifier }] });
        if (!user) {
          json(res, 404, { ok: false, error: "USER_NOT_FOUND" });
          return;
        }

        json(res, 200, { ok: true, password_salt: user.password_salt });
        return;
      }

      if (req.method === "POST" && url.pathname === "/v1/auth/login") {
        const body = await readJson(req);
        const identifier = sanitizeIdentifier(body.identifier);
        const password_hash = String(body.password_hash || "");

        if (!identifier) {
          json(res, 400, { ok: false, error: "IDENTIFIER_REQUIRED" });
          return;
        }

        if (!requireHex(password_hash, 128)) {
          json(res, 400, { ok: false, error: "INVALID_PASSWORD_HASH" });
          return;
        }

        const user = await users.findOne({ $or: [{ username: identifier }, { email: identifier }] });
        if (!user) {
          json(res, 404, { ok: false, error: "USER_NOT_FOUND" });
          return;
        }

        if (user.password_hash !== password_hash) {
          json(res, 401, { ok: false, error: "INVALID_CREDENTIALS" });
          return;
        }

        const token = randomHex(32);
        const token_hash = sha256Hex(token);
        const ua = String(req.headers["user-agent"] || "").slice(0, 512);

        const expires_at = new Date(Date.now() + 6 * 60 * 60 * 1000);

        await sessions.insertOne({
          token_hash,
          user_id: user.user_id,
          user_agent: ua,
          created_at: new Date(),
          expires_at
        });

        await users.updateOne({ user_id: user.user_id }, { $set: { login_timestamp: new Date() } });

        json(res, 200, { ok: true, token, user_id: user.user_id });
        return;
      }

      if (req.method === "POST" && url.pathname === "/v1/auth/logout") {
        const sess = await resolveSession(req);
        if (!sess) {
          json(res, 401, { ok: false, error: "UNAUTHORIZED" });
          return;
        }
        await sessions.deleteOne({ token_hash: sess.token_hash });
        json(res, 200, { ok: true });
        return;
      }

      if (req.method === "POST" && url.pathname === "/v1/sso/issue") {
        const sess = await resolveSession(req);
        if (!sess) {
          json(res, 401, { ok: false, error: "UNAUTHORIZED" });
          return;
        }

        const user = await users.findOne({ user_id: sess.user_id });
        if (!user) {
          json(res, 404, { ok: false, error: "USER_NOT_FOUND" });
          return;
        }

        const expiresInSec = 300;
        const expires_at = new Date(Date.now() + expiresInSec * 1000);
        let code = "";

        for (let attempt = 0; attempt < 5; attempt++) {
          code = randomSsoCode();
          const code_hash = sha256Hex(code);
          try {
            await ssoCodes.insertOne({
              code_hash,
              user_id: sess.user_id,
              created_at: new Date(),
              expires_at,
              used_at: null
            });
            break;
          } catch (e) {
            if (String(e.code) !== "11000") throw e;
            code = "";
          }
        }

        if (!code) {
          json(res, 500, { ok: false, error: "SSO_CODE_GENERATION_FAILED" });
          return;
        }

        if (SSO_DELIVERY_MODE === "email") {
          if (!user.email) {
            json(res, 400, { ok: false, error: "EMAIL_REQUIRED" });
            return;
          }
          if (!user.email_verified) {
            json(res, 403, { ok: false, error: "EMAIL_NOT_VERIFIED" });
            return;
          }
          try {
            await sendEmail(
              user.email,
              "Your SSO code",
              `Your SSO code is: ${code} (expires in ${expiresInSec} seconds)`
            );
          } catch (e) {
            json(res, 500, { ok: false, error: "EMAIL_NOT_CONFIGURED" });
            return;
          }
          json(res, 200, { ok: true, expires_in: expiresInSec, delivered: "email", code: SSO_RETURN_CODE ? code : undefined });
          return;
        }

        json(res, 200, { ok: true, expires_in: expiresInSec, delivered: "response", code });
        return;
      }

      if (req.method === "POST" && url.pathname === "/v1/sso/exchange") {
        const body = await readJson(req);
        const code = sanitizeSsoCode(body.code);
        if (!code) {
          json(res, 400, { ok: false, error: "SSO_CODE_REQUIRED" });
          return;
        }

        const now = new Date();
        const code_hash = sha256Hex(code);

        const upd = await ssoCodes.findOneAndUpdate(
          { code_hash, used_at: null, expires_at: { $gt: now } },
          { $set: { used_at: now } },
          { returnDocument: "after" }
        );

        const doc = upd && upd.value ? upd.value : null;
        if (!doc) {
          const any = await ssoCodes.findOne({ code_hash });
          if (!any) {
            json(res, 404, { ok: false, error: "SSO_CODE_NOT_FOUND" });
            return;
          }
          if (any.used_at) {
            json(res, 409, { ok: false, error: "SSO_CODE_ALREADY_USED" });
            return;
          }
          json(res, 401, { ok: false, error: "SSO_CODE_EXPIRED" });
          return;
        }

        const token = randomHex(32);
        const token_hash = sha256Hex(token);
        const ua = String(req.headers["user-agent"] || "").slice(0, 512);

        const expires_at = new Date(Date.now() + 6 * 60 * 60 * 1000);

        await sessions.insertOne({
          token_hash,
          user_id: doc.user_id,
          user_agent: ua,
          created_at: new Date(),
          expires_at
        });

        json(res, 200, { ok: true, token, user_id: doc.user_id });
        return;
      }

      if (req.method === "POST" && url.pathname === "/v1/recovery/start") {
        const body = await readJson(req);
        const identifier = sanitizeIdentifier(body.identifier);
        const email = sanitizeEmail(body.email);

        if (!identifier) {
          json(res, 400, { ok: false, error: "IDENTIFIER_REQUIRED" });
          return;
        }

        if (!email) {
          json(res, 400, { ok: false, error: "EMAIL_REQUIRED" });
          return;
        }

        const user = await users.findOne({ $or: [{ username: identifier }, { email: identifier }] });
        if (!user) {
          json(res, 404, { ok: false, error: "USER_NOT_FOUND" });
          return;
        }

        if (!user.email) {
          json(res, 400, { ok: false, error: "EMAIL_NOT_SET" });
          return;
        }

        if (sanitizeEmail(user.email) !== email) {
          json(res, 403, { ok: false, error: "EMAIL_MISMATCH" });
          return;
        }

        const rec = {
          identifier,
          email,
          recovery_question: user.recovery_question,
          recovery_answer_salt: user.recovery_answer_salt,
          updated_at: new Date()
        };
        await recovery.updateOne({ identifier }, { $set: rec }, { upsert: true });

        json(res, 200, {
          ok: true,
          recovery_question: user.recovery_question,
          recovery_answer_salt: user.recovery_answer_salt
        });
        return;
      }

      if (req.method === "POST" && url.pathname === "/v1/recovery/verify") {
        const body = await readJson(req);
        const identifier = sanitizeIdentifier(body.identifier);
        const email = sanitizeEmail(body.email);
        const recovery_answer_hash = String(body.recovery_answer_hash || "");

        if (!identifier) {
          json(res, 400, { ok: false, error: "IDENTIFIER_REQUIRED" });
          return;
        }

        if (!email) {
          json(res, 400, { ok: false, error: "EMAIL_REQUIRED" });
          return;
        }

        if (!requireHex(recovery_answer_hash, 128)) {
          json(res, 400, { ok: false, error: "INVALID_RECOVERY_ANSWER_HASH" });
          return;
        }

        const user = await users.findOne({ $or: [{ username: identifier }, { email: identifier }] });
        if (!user) {
          json(res, 404, { ok: false, error: "USER_NOT_FOUND" });
          return;
        }

        if (!user.email) {
          json(res, 400, { ok: false, error: "EMAIL_NOT_SET" });
          return;
        }

        if (sanitizeEmail(user.email) !== email) {
          json(res, 403, { ok: false, error: "EMAIL_MISMATCH" });
          return;
        }

        if (user.recovery_answer_hash !== recovery_answer_hash) {
          json(res, 401, { ok: false, error: "INVALID_RECOVERY_ANSWER" });
          return;
        }

        const reset_token = randomHex(32);
        const reset_token_hash = sha256Hex(reset_token);
        await recovery.updateOne(
          { identifier },
          { $set: { reset_token_hash, reset_created_at: new Date(), email } },
          { upsert: true }
        );

        json(res, 200, { ok: true, reset_token });
        return;
      }

      if (req.method === "POST" && url.pathname === "/v1/recovery/reset") {
        const body = await readJson(req);
        const reset_token = String(body.reset_token || "");
        const new_password_salt = String(body.new_password_salt || "");
        const new_password_hash = String(body.new_password_hash || "");

        if (!requireHex(reset_token, 128)) {
          json(res, 400, { ok: false, error: "INVALID_RESET_TOKEN" });
          return;
        }

        if (!requireHex(new_password_salt, 128) || !requireHex(new_password_hash, 128)) {
          json(res, 400, { ok: false, error: "INVALID_PASSWORD_HASH" });
          return;
        }

        const reset_token_hash = sha256Hex(reset_token);
        const rec = await recovery.findOne({ reset_token_hash });
        if (!rec) {
          json(res, 401, { ok: false, error: "INVALID_RESET_TOKEN" });
          return;
        }

        const user = await users.findOne({ $or: [{ username: rec.identifier }, { email: rec.identifier }] });
        if (!user) {
          json(res, 404, { ok: false, error: "USER_NOT_FOUND" });
          return;
        }

        if (!user.email || !rec.email || sanitizeEmail(user.email) !== sanitizeEmail(rec.email)) {
          json(res, 403, { ok: false, error: "EMAIL_MISMATCH" });
          return;
        }

        await users.updateOne(
          { user_id: user.user_id },
          { $set: { password_salt: new_password_salt, password_hash: new_password_hash } }
        );

        await recovery.updateOne({ reset_token_hash }, { $unset: { reset_token_hash: "", reset_created_at: "" } });

        json(res, 200, { ok: true });
        return;
      }

      if (req.method === "POST" && url.pathname === "/v1/vault/save") {
        const sess = await resolveSession(req);
        if (!sess) {
          json(res, 401, { ok: false, error: "UNAUTHORIZED" });
          return;
        }

        const body = await readJson(req);
        const url_origin = sanitizeUrlOrigin(body.url_origin);
        const entry_username = sanitizeUserField(body.username);
        const password_salt = String(body.password_salt || "");
        const password_hash = String(body.password_hash || "");
        const enc_payload_iv_b64 = String(body.enc_payload_iv_b64 || "");
        const enc_payload_ct_b64 = String(body.enc_payload_ct_b64 || "");
        const timestamp_hash = String(body.timestamp_hash || "");

        if (!url_origin) {
          json(res, 400, { ok: false, error: "INVALID_URL" });
          return;
        }

        if (!entry_username) {
          json(res, 400, { ok: false, error: "USERNAME_REQUIRED" });
          return;
        }

        const hasPlain = Boolean(password_salt || password_hash);
        const hasEnc = Boolean(enc_payload_iv_b64 && enc_payload_ct_b64);

        if (!hasPlain && !hasEnc) {
          json(res, 400, { ok: false, error: "INVALID_PASSWORD_HASH" });
          return;
        }

        if (!hasEnc) {
          if (!requireHex(password_salt, 128) || !requireHex(password_hash, 128)) {
            json(res, 400, { ok: false, error: "INVALID_PASSWORD_HASH" });
            return;
          }
        }

        if (timestamp_hash && !requireHex(timestamp_hash, 128)) {
          json(res, 400, { ok: false, error: "INVALID_TIMESTAMP_HASH" });
          return;
        }

        const ua = String(req.headers["user-agent"] || "").slice(0, 512);

        await vault.updateOne(
          { user_id: sess.user_id, url_origin },
          {
            $set: {
              user_id: sess.user_id,
              url_origin,
              username: entry_username,
              password_salt: hasEnc ? null : password_salt,
              password_hash: hasEnc ? null : password_hash,
              enc_payload_iv_b64: hasEnc ? enc_payload_iv_b64 : null,
              enc_payload_ct_b64: hasEnc ? enc_payload_ct_b64 : null,
              timestamp_hash: timestamp_hash || null,
              user_agent: ua,
              updated_at: new Date()
            },
            $setOnInsert: { created_at: new Date() }
          },
          { upsert: true }
        );

        json(res, 200, { ok: true });
        return;
      }

      if (req.method === "GET" && url.pathname === "/v1/vault/list") {
        const sess = await resolveSession(req);
        if (!sess) {
          json(res, 401, { ok: false, error: "UNAUTHORIZED" });
          return;
        }

        const items = await vault
          .find({ user_id: sess.user_id })
          .project({ _id: 0, url_origin: 1, username: 1, enc_payload_iv_b64: 1, enc_payload_ct_b64: 1, timestamp_hash: 1, created_at: 1, updated_at: 1 })
          .sort({ updated_at: -1 })
          .limit(100)
          .toArray();

        json(res, 200, { ok: true, items });
        return;
      }

      json(res, 404, { ok: false, error: "NOT_FOUND" });
    } catch (err) {
      console.error("[CPU]", err && err.stack ? err.stack : err);
      json(res, 500, { ok: false, error: "INTERNAL_ERROR" });
    }
  });

  server.listen(PORT, "0.0.0.0", () => {
    console.log(`[CPU] Listening on :${PORT}`);
  });
}

main().catch((err) => {
  console.error("[CPU] Fatal", err && err.stack ? err.stack : err);
  process.exitCode = 1;
});
