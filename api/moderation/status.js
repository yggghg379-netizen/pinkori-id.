const { redis, sha256, json, methodNotAllowed } = require("../../lib/server");

const ALLOWED_ORIGINS = [
  "https://pinkori.vercel.app",
  process.env.PINKORI_WEB_CLIENT_ORIGIN,
  "https://pinkori-mobile-client.vercel.app",
  process.env.PINKORI_STUDIO_ORIGIN,
  "https://pinkoristudio.vercel.app",
  "https://pinkoristudio-mobile.vercel.app",
  process.env.PINKORI_WEB_STUDIO_ORIGIN,
  "https://studio.vercel.app"
].filter(Boolean);

function isAllowedOrigin(value) {
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== "https:" || parsed.origin !== value) return false;
    return ALLOWED_ORIGINS.includes(parsed.origin) ||
      parsed.hostname === "pinkoristudio.vercel.app" ||
      parsed.hostname === "studio.vercel.app";
  } catch (_) {
    return false;
  }
}

module.exports = async function handler(req, res) {
  const origin = req.headers.origin;
  if (!origin || !isAllowedOrigin(origin)) return json(res, 403, { error: "Origin is not allowed." });
  res.setHeader("Access-Control-Allow-Origin", origin);
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", "GET, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type, X-PINKORI-Discord-ID, X-PINKORI-Username");
  if (req.method === "OPTIONS") { res.statusCode = 204; return res.end(); }
  if (req.method !== "GET") return methodNotAllowed(res, ["GET", "OPTIONS"]);

  const authorization = String(req.headers.authorization || "");
  const token = authorization.startsWith("Bearer ") ? authorization.slice(7).trim() : "";
  const headerDiscordId = String(req.headers["x-pinkori-discord-id"] || "").trim();
  const headerUsername = String(req.headers["x-pinkori-username"] || "").trim().toLowerCase();

  try {
    let sessionRaw = null;
    let session = null;
    if (token && token.length >= 30 && token.length <= 200) {
      sessionRaw = await redis(["GET", `pinkori:api-session:${sha256(token)}`]);
      session = sessionRaw ? JSON.parse(sessionRaw) : null;
    }

    const discordId = String(session?.discordId || headerDiscordId || "");
    if (/^\d{15,22}$/.test(discordId)) {
      const deletionMarker = await redis(["GET", `pinkori:account:deleted:${discordId}`]);
      const accountRaw = await redis(["GET", `pinkori:account:discord:${discordId}`]);
      if (deletionMarker || !accountRaw) return json(res, 401, { error: "This PINKORI account was deleted.", code: "ACCOUNT_DELETED" });
    }

    if (/^[a-z]{1,24}$/.test(headerUsername)) {
      const usernameMarker = await redis(["GET", `pinkori:account:deleted-username:${headerUsername}`]);
      if (usernameMarker) return json(res, 401, { error: "This PINKORI account was deleted.", code: "ACCOUNT_DELETED" });
    }

    if (!token || token.length < 30 || token.length > 200) {
      return json(res, 401, { error: "Authentication required." });
    }
    if (!sessionRaw || !session || !/^\d{15,22}$/.test(discordId) || String(session.discordId) !== discordId) {
      return json(res, 401, { error: "Session expired. Sign in again." });
    }

    const key = `pinkori:moderation:ban:${discordId}`;
    const raw = await redis(["GET", key]);
    if (!raw) return json(res, 200, { banned: false, discordId });
    const ban = JSON.parse(raw);
    if (ban.expiresAt && Date.parse(ban.expiresAt) <= Date.now()) {
      await redis(["DEL", key]);
      return json(res, 200, { banned: false, discordId });
    }
    return json(res, 200, { banned: true, discordId, ban: {
      discordId,
      reason: ban.reason || "No reason provided.",
      offensiveItem: ban.offensiveItem || "",
      moderatorNote: ban.moderatorNote || "",
      supportUrl: ban.supportUrl || "",
      duration: ban.duration || "permanent",
      username: ban.username || "",
      createdAt: ban.createdAt || null,
      expiresAt: ban.expiresAt || null
    }});
  } catch (error) {
    console.error("Moderation status error:", error);
    return json(res, 500, { error: "Could not verify account status." });
  }
};
