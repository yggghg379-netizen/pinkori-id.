const crypto = require("node:crypto");
const { promisify } = require("node:util");
const { redis, randomToken, json, methodNotAllowed } = require("../lib/server");

const scrypt = promisify(crypto.scrypt);
const ALLOWED_ORIGINS = [
  "https://pinkori.vercel.app",
  "https://pinkori-mobile-client.vercel.app",
  "https://log-in-quick-sign-in.vercel.app",
  process.env.PINKORI_WEB_CLIENT_ORIGIN,
  process.env.PINKORI_MOBILE_CLIENT_ORIGIN
].filter(Boolean);

function cors(req, res) {
  const origin = req.headers.origin;
  if (!origin || !ALLOWED_ORIGINS.includes(origin)) return false;
  res.setHeader("Access-Control-Allow-Origin", origin);
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  return true;
}

function validUsername(value) {
  return typeof value === "string" && /^[A-Za-z]{1,24}$/.test(value);
}

function safeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || !/^[a-f0-9]{128}$/i.test(a) || !/^[a-f0-9]{128}$/i.test(b)) return false;
  return crypto.timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

async function hashCode(code, salt) {
  return (await scrypt(code, salt, 64, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 })).toString("hex");
}

module.exports = async function handler(req, res) {
  if (!cors(req, res)) return json(res, 403, { error: "Origin is not allowed." });
  if (req.method === "OPTIONS") { res.statusCode = 204; return res.end(); }
  if (req.method !== "POST") return methodNotAllowed(res, ["POST", "OPTIONS"]);

  const body = req.body && typeof req.body === "object" ? req.body : {};
  const action = String(body.action || "");
  const username = typeof body.username === "string" ? body.username.trim() : "";
  const code = typeof body.code === "string" ? body.code : "";

  try {
    if (action === "register" || action === "login") {
      if (!validUsername(username)) return json(res, 400, { error: "Username must contain 1 to 24 English letters." });
      if (!/^\d{6}$/.test(code)) return json(res, 400, { error: "Enter exactly 6 digits." });
    }

    const normalized = username.toLowerCase();
    const accountKey = `pinkori:quick-sign-in:account:${normalized}`;

    if (action === "register") {
      const salt = crypto.randomBytes(16).toString("hex");
      const codeHash = await hashCode(code, salt);
      const record = {
        username,
        salt,
        codeHash,
        createdAt: new Date().toISOString(),
        version: 1
      };
      const result = await redis(["SET", accountKey, JSON.stringify(record), "NX"]);
      if (result !== "OK") return json(res, 409, { error: "This username is already registered." });
      return json(res, 201, { registered: true, username });
    }

    if (action === "login") {
      const ip = String(req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "unknown").split(",")[0].trim();
      const attemptKey = `pinkori:quick-sign-in:attempts:${crypto.createHash("sha256").update(ip + ":" + normalized).digest("hex")}`;
      const attempts = Number(await redis(["INCR", attemptKey]));
      if (attempts === 1) await redis(["EXPIRE", attemptKey, 900]);
      if (attempts > 10) return json(res, 429, { error: "Too many attempts. Try again in 15 minutes." });

      const raw = await redis(["GET", accountKey]);
      if (!raw) return json(res, 401, { error: "Incorrect username or 6-digit code." });
      const account = JSON.parse(raw);
      const candidate = await hashCode(code, account.salt);
      if (!safeEqualHex(candidate, account.codeHash)) return json(res, 401, { error: "Incorrect username or 6-digit code." });

      const handoffToken = randomToken(32);
      await redis(["SET", `pinkori:quick-sign-in:handoff:${crypto.createHash("sha256").update(handoffToken).digest("hex")}`, JSON.stringify({ username: account.username }), "EX", 180]);
      return json(res, 200, { authenticated: true, username: account.username, handoffToken });
    }

    if (action === "redeem") {
      const token = typeof body.handoffToken === "string" ? body.handoffToken : "";
      if (!/^[A-Za-z0-9_-]{30,100}$/.test(token)) return json(res, 400, { error: "Invalid sign-in handoff." });
      const handoffKey = `pinkori:quick-sign-in:handoff:${crypto.createHash("sha256").update(token).digest("hex")}`;
      const raw = await redis(["GETDEL", handoffKey]);
      if (!raw) return json(res, 401, { error: "This sign-in link has expired or was already used." });
      const handoff = JSON.parse(raw);
      return json(res, 200, { authenticated: true, username: handoff.username });
    }

    return json(res, 400, { error: "Unsupported action." });
  } catch (error) {
    console.error("PINKORI Quick Sign-in API error:", error);
    return json(res, 500, { error: "Quick Sign-in is temporarily unavailable. Please try again later." });
  }
};
