const { redis, randomToken, sha256, readCookie, json, methodNotAllowed } = require("../../lib/server");

function isAllowedLocalOrigin(value) {
  try {
    const url = new URL(value);
    return url.protocol === "http:" &&
      (url.hostname === "localhost" || url.hostname === "127.0.0.1") &&
      !url.username && !url.password;
  } catch (_) {
    return false;
  }
}

module.exports = async function handler(req, res) {
  // Public OAuth-start endpoint: clients must be able to inspect 403/404 before navigating away.
  const origin = req.headers.origin;
  const localOrigin = origin && isAllowedLocalOrigin(origin) ? origin : "";
  const allowedOrigins = ["https://pinkori.vercel.app", "https://pinkori-mobile-client.vercel.app", process.env.PINKORI_STUDIO_ORIGIN || "https://pinkoristudio.vercel.app", process.env.PINKORI_WEB_STUDIO_ORIGIN || "https://pinkoristudio.vercel.app"];
  if (origin && (allowedOrigins.includes(origin) || localOrigin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
  } else if (origin) {
    return json(res, 403, { error: "Origin is not allowed." });
  }
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Accept, Content-Type, Authorization");
  res.setHeader("Cache-Control", "no-store");
  if (req.method === "OPTIONS") return res.status(204).end();
  if (!["GET", "POST"].includes(req.method)) return methodNotAllowed(res, ["GET", "POST", "OPTIONS"]);

  const clientId = process.env.DISCORD_CLIENT_ID;
  const redirectUri = process.env.DISCORD_REDIRECT_URI || "https://pinkori-id.vercel.app/api/discord/callback";

  if (!clientId) {
    return json(res, 503, { error: "Discord OAuth2 is not configured yet. Set DISCORD_CLIENT_ID and DISCORD_CLIENT_SECRET in Vercel." });
  }

  const isEmailLink = req.method === "POST";
  const body = req.body && typeof req.body === "object" ? req.body : {};
  const client = isEmailLink ? String(body.client || "") :
    (typeof req.query.client === "string" ? req.query.client : "web");
  if (isEmailLink && body.purpose !== "email-link") {
    return json(res, 400, { error: "Unsupported Discord authorization purpose." });
  }
  if (!["web", "mobile", "studio", "web-studio"].includes(client)) {
    return json(res, 400, { error: "Invalid client. Expected web, mobile, studio, or web-studio." });
  }

  const clientOrigins = {
    web: "https://pinkori.vercel.app",
    mobile: "https://pinkori-mobile-client.vercel.app",
    studio: process.env.PINKORI_STUDIO_ORIGIN || "https://pinkoristudio.vercel.app",
    "web-studio": process.env.PINKORI_WEB_STUDIO_ORIGIN || "https://pinkoristudio.vercel.app"
  };
  const clientOrigin = localOrigin || clientOrigins[client];
  if (!clientOrigin) {
    const envName = client === "web-studio" ? "PINKORI_WEB_STUDIO_ORIGIN" :
      client === "studio" ? "PINKORI_STUDIO_ORIGIN" :
      client === "mobile" ? "PINKORI_MOBILE_CLIENT_ORIGIN" : "PINKORI_WEB_CLIENT_ORIGIN";
    return json(res, 503, { error: `Set ${envName} in the PINKORI ID Vercel project.` });
  }

  try {
    let linkedDiscordId = "";
    if (isEmailLink) {
      const authorization = String(req.headers.authorization || "");
      const token = authorization.startsWith("Bearer ") ? authorization.slice(7).trim() : String(body.token || "").trim();
      if (!/^[A-Za-z0-9_-]{30,100}$/.test(token)) return json(res, 401, { error: "A valid PINKORI session is required." });
      const sessionRaw = await redis(["GET", `pinkori:api-session:${sha256(token)}`]);
      if (!sessionRaw) return json(res, 401, { error: "Your PINKORI session has expired. Sign in again." });
      const session = JSON.parse(sessionRaw);
      linkedDiscordId = String(session.discordId || "");
      if (!/^\d{15,22}$/.test(linkedDiscordId)) return json(res, 401, { error: "This session is not linked to Discord." });
      const banRaw = await redis(["GET", `pinkori:moderation:ban:${linkedDiscordId}`]);
      if (banRaw) {
        const ban = JSON.parse(banRaw);
        if (!ban.expiresAt || Date.parse(ban.expiresAt) > Date.now()) {
          return json(res, 403, { error: "This PINKORI account is banned.", code: "ACCOUNT_BANNED" });
        }
        await redis(["DEL", `pinkori:moderation:ban:${linkedDiscordId}`]);
      }
    }

    // Studio can reuse an existing PINKORI ID session without asking for Discord authorization again.
    if (client === "studio" || client === "web-studio") {
      const sessionId = readCookie(req, "__Host-pinkori_session");
      if (sessionId) {
        const sessionData = await redis(["GET", `pinkori:session:${sha256(sessionId)}`]);
        if (sessionData) {
          const session = JSON.parse(sessionData);
          const deleted = await redis(["GET", `pinkori:account:deleted:${session.discordId}`]);
          if (deleted) return json(res, 403, { error: "This PINKORI account was permanently deleted.", code: "ACCOUNT_DELETED" });
          const banKey = `pinkori:moderation:ban:${session.discordId}`;
          const banRaw = await redis(["GET", banKey]);
          if (banRaw) {
            let ban = {};
            try { ban = JSON.parse(banRaw); } catch (_) {}
            if (!ban.expiresAt || Date.parse(ban.expiresAt) > Date.now()) {
              return json(res, 403, { error: "This PINKORI account is banned.", code: "ACCOUNT_BANNED" });
            }
            await redis(["DEL", banKey]);
          }
          const accountData = await redis(["GET", `pinkori:account:discord:${session.discordId}`]);
          if (accountData) {
            const handoffCode = randomToken(32);
            await redis([
              "SET",
              `pinkori:handoff:${sha256(handoffCode)}`,
              JSON.stringify({ accountId: session.accountId, discordId: session.discordId, createdAt: new Date().toISOString() }),
              "EX",
              120
            ]);
            res.statusCode = 302;
            res.setHeader("Cache-Control", "no-store");
            res.setHeader("Referrer-Policy", "no-referrer");
            res.setHeader("Location", `${clientOrigin.replace(/\/$/, "")}${client === "mobile" ? "/PINKORI-%20mobile-Client-Full-Updated-v14.html" : client === "studio" ? "/mobile-client.html" : ""}?discord_code=${encodeURIComponent(handoffCode)}`);
            return res.end();
          }
        }
      }
    }

    const state = randomToken(32);
    await redis(["SET", `pinkori:oauth:state:${state}`, JSON.stringify({ client, returnOrigin: localOrigin || undefined, purpose: isEmailLink ? "email-link" : "login", discordId: linkedDiscordId || undefined, createdAt: Date.now() }), "EX", 600]);

    const params = new URLSearchParams({
      client_id: clientId,
      response_type: "code",
      redirect_uri: redirectUri,
      scope: isEmailLink ? "identify email" : "identify",
      state
    });

    const authorizeUrl = `https://discord.com/oauth2/authorize?${params.toString()}`;
    // Email linking is initiated with fetch(), so always return JSON for POST.
    // Returning a redirect here makes browsers follow Discord across origins and fail CORS.
    if (isEmailLink && String(req.headers.accept || "").includes("text/html")) {
      res.statusCode = 303;
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("Referrer-Policy", "no-referrer");
      res.setHeader("Location", authorizeUrl);
      return res.end();
    }
    if (isEmailLink || req.query.format === "json") {
      return json(res, 200, { authorizeUrl });
    }

    res.statusCode = 302;
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Location", authorizeUrl);
    res.end();
  } catch (error) {
    console.error("Discord authorize error:", error);
    return json(res, 500, { error: "Could not start Discord authorization." });
  }
};
