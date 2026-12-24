const crypto = require("node:crypto");
const { promisify } = require("node:util");
const { redis, randomToken, sha256, json, methodNotAllowed } = require("../lib/server");

const scrypt = promisify(crypto.scrypt);
const ALLOWED_ORIGINS = [
  "https://pinkori.vercel.app",
  "https://pinkori-mobile-client.vercel.app",
  "https://quick-sign-in.vercel.app",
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
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  return true;
}

function safeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || !/^[a-f0-9]{128}$/i.test(a) || !/^[a-f0-9]{128}$/i.test(b)) return false;
  return crypto.timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}

async function hashCode(code, salt) {
  return (await scrypt(code, salt, 64, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 })).toString("hex");
}

async function getSession(req) {
  const header = String(req.headers.authorization || "");
  const token = header.startsWith("Bearer ") ? header.slice(7).trim() : "";
  if (!/^[A-Za-z0-9_-]{30,100}$/.test(token)) return null;
  const raw = await redis(["GET", `pinkori:api-session:${sha256(token)}`]);
  if (!raw) return null;
  const session = JSON.parse(raw);
  const discordId = String(session.discordId || "");
  if (!/^\d{15,22}$/.test(discordId)) return null;
  return { ...session, discordId };
}

async function checkBan(discordId) {
  const key = `pinkori:moderation:ban:${discordId}`;
  const raw = await redis(["GET", key]);
  if (!raw) return null;
  const ban = JSON.parse(raw);
  if (!ban.expiresAt || Date.parse(ban.expiresAt) > Date.now()) return ban;
  await redis(["DEL", key]);
  return null;
}

async function createApiSession(discordId, account) {
  const accessToken = randomToken(32);
  await redis([
    "SET",
    `pinkori:api-session:${sha256(accessToken)}`,
    JSON.stringify({ accountId: account.id, discordId, createdAt: new Date().toISOString() }),
    "EX",
    60 * 60 * 24 * 30
  ]);
  return accessToken;
}

module.exports = async function handler(req, res) {
  if (!cors(req, res)) return json(res, 403, { error: "Origin is not allowed." });
  if (req.method === "OPTIONS") { res.statusCode = 204; return res.end(); }
  if (req.method !== "POST") return methodNotAllowed(res, ["POST", "OPTIONS"]);

  const body = req.body && typeof req.body === "object" ? req.body : {};
  const action = String(body.action || "");

  try {
    if (action === "create") {
      const session = await getSession(req);
      if (!session) return json(res, 401, { error: "Sign in to PINKORI with your linked Discord account before creating Quick Sign-in." });
      const ban = await checkBan(session.discordId);
      if (ban) return json(res, 403, { error: "This PINKORI account is banned.", code: "ACCOUNT_BANNED" });

      const accountRaw = await redis(["GET", `pinkori:account:discord:${session.discordId}`]);
      if (!accountRaw) return json(res, 404, { error: "The linked Discord account could not be found." });
      const account = JSON.parse(accountRaw);
      const quickKey = `pinkori:quick-sign-in:account:${session.discordId}`;
      const code = String(crypto.randomInt(100000, 1000000));
      const salt = crypto.randomBytes(16).toString("hex");
      const codeHash = await hashCode(code, salt);
      const record = {
        discordId: session.discordId,
        salt,
        codeHash,
        createdAt: new Date().toISOString(),
        version: 2
      };
      const saved = await redis(["SET", quickKey, JSON.stringify(record), "NX"]);
      if (saved !== "OK") return json(res, 409, { error: "Quick Sign-in is already set up for this Discord account. The existing code cannot be displayed again." });
      return json(res, 201, {
        created: true,
        username: session.discordId,
        code,
        account: {
          provider: "discord",
          discordId: session.discordId,
          username: account.username,
          discordUsername: account.discordUsername,
          avatar: account.avatar
        }
      });
    }

    if (action === "login") {
      const discordId = typeof body.username === "string" ? body.username.trim() : "";
      const code = typeof body.code === "string" ? body.code : "";
      if (!/^\d{15,22}$/.test(discordId)) return json(res, 400, { error: "Enter your Discord ID." });
      if (!/^\d{6}$/.test(code)) return json(res, 400, { error: "Enter exactly 6 digits." });

      const ip = String(req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "unknown").split(",")[0].trim();
      const attemptKey = `pinkori:quick-sign-in:attempts:${crypto.createHash("sha256").update(ip + ":" + discordId).digest("hex")}`;
      const attempts = Number(await redis(["INCR", attemptKey]));
      if (attempts === 1) await redis(["EXPIRE", attemptKey, 900]);
      if (attempts > 10) return json(res, 429, { error: "Too many attempts. Try again in 15 minutes." });

      const deleted = await redis(["GET", `pinkori:account:deleted:${discordId}`]);
      if (deleted) return json(res, 403, { error: "This PINKORI account was deleted.", code: "ACCOUNT_DELETED" });
      const quickKey = `pinkori:quick-sign-in:account:${discordId}`;
      const raw = await redis(["GET", quickKey]);
      if (!raw) return json(res, 401, { error: "Incorrect Discord ID or 6-digit code." });
      const quickAccount = JSON.parse(raw);
      const candidate = await hashCode(code, quickAccount.salt);
      if (!safeEqualHex(candidate, quickAccount.codeHash)) return json(res, 401, { error: "Incorrect Discord ID or 6-digit code." });

      const ban = await checkBan(discordId);
      if (ban) return json(res, 403, { error: "This PINKORI account is banned.", code: "ACCOUNT_BANNED" });
      const accountRaw = await redis(["GET", `pinkori:account:discord:${discordId}`]);
      if (!accountRaw) return json(res, 404, { error: "The linked PINKORI account could not be found." });
      const account = JSON.parse(accountRaw);
      const accessToken = await createApiSession(discordId, account);
      const handoffToken = randomToken(32);
      const handoff = {
        discordId,
        accessToken,
        account: {
          id: account.id,
          provider: "discord",
          discordId,
          username: account.username,
          discordUsername: account.discordUsername,
          avatar: account.avatar
        }
      };
      await redis(["SET", `pinkori:quick-sign-in:handoff:${sha256(handoffToken)}`, JSON.stringify(handoff), "EX", 180]);
      return json(res, 200, { authenticated: true, username: discordId, handoffToken });
    }

    if (action === "redeem") {
      const token = typeof body.handoffToken === "string" ? body.handoffToken : "";
      if (!/^[A-Za-z0-9_-]{30,100}$/.test(token)) return json(res, 400, { error: "Invalid sign-in handoff." });
      const handoffKey = `pinkori:quick-sign-in:handoff:${sha256(token)}`;
      const raw = await redis(["GETDEL", handoffKey]);
      if (!raw) return json(res, 401, { error: "This sign-in link has expired or was already used." });
      const handoff = JSON.parse(raw);
      const deleted = await redis(["GET", `pinkori:account:deleted:${String(handoff.discordId || "")}`]);
      if (deleted) return json(res, 403, { error: "This PINKORI account was deleted.", code: "ACCOUNT_DELETED" });
      const ban = await checkBan(String(handoff.discordId || ""));
      if (ban) return json(res, 403, { error: "This PINKORI account is banned.", code: "ACCOUNT_BANNED" });
      return json(res, 200, {
        authenticated: true,
        username: handoff.discordId,
        accessToken: handoff.accessToken,
        account: handoff.account
      });
    }

    return json(res, 400, { error: "Unsupported action." });
  } catch (error) {
    console.error("PINKORI Quick Sign-in API error:", error);
    return json(res, 500, { error: "Quick Sign-in is temporarily unavailable. Please try again later." });
  }
};
