const { redis, sha256, json, methodNotAllowed } = require("../../lib/server");

const ALLOWED_ORIGINS = [
  "https://pinkori.vercel.app",
  "https://pinkori-mobile-client.vercel.app",
  "https://pinkoristudio.vercel.app",
  "https://pinkoristudio-mobile.vercel.app",
  process.env.PINKORI_STUDIO_ORIGIN,
  process.env.PINKORI_WEB_STUDIO_ORIGIN,
  "https://studio.vercel.app"
].filter(Boolean);

module.exports = async function handler(req, res) {
  const origin = req.headers.origin;
  if (!origin || !ALLOWED_ORIGINS.includes(origin)) return json(res, 403, { error: "Origin is not allowed." });
  res.setHeader("Access-Control-Allow-Origin", origin);
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  if (req.method === "OPTIONS") { res.statusCode = 204; return res.end(); }
  if (req.method !== "POST") return methodNotAllowed(res, ["POST", "OPTIONS"]);

  const authorization = String(req.headers.authorization || "");
  const accessToken = authorization.startsWith("Bearer ") ? authorization.slice(7).trim() : "";
  if (!/^[A-Za-z0-9_-]{30,100}$/.test(accessToken)) return json(res, 401, { error: "A valid PINKORI session is required." });

  try {
    const sessionRaw = await redis(["GET", `pinkori:api-session:${sha256(accessToken)}`]);
    if (!sessionRaw) return json(res, 401, { error: "Your PINKORI session has expired." });
    const session = JSON.parse(sessionRaw);
    const discordId = String(session.discordId || "");
    if (!/^\\d{15,22}$/.test(discordId)) return json(res, 401, { error: "Invalid Discord session." });
    const deleted = await redis(["GET", `pinkori:account:deleted:${discordId}`]);
    if (deleted) return json(res, 403, { error: "This PINKORI account was deleted.", code: "ACCOUNT_DELETED" });

    const accountKey = `pinkori:account:discord:${discordId}`;
    const accountRaw = await redis(["GET", accountKey]);
    if (!accountRaw) return json(res, 404, { error: "PINKORI account not found." });
    const account = JSON.parse(accountRaw);
    const refreshRaw = await redis(["GET", `pinkori:discord:refresh:${discordId}`]);
    if (!refreshRaw) return json(res, 409, { error: "Profile sync is not enabled for this account yet. Sign in with Discord again." });
    const saved = JSON.parse(refreshRaw);
    const clientId = process.env.DISCORD_CLIENT_ID;
    const clientSecret = process.env.DISCORD_CLIENT_SECRET;
    const redirectUri = process.env.DISCORD_REDIRECT_URI || "https://pinkori-id.vercel.app/api/discord/callback";
    if (!clientId || !clientSecret) return json(res, 503, { error: "Discord OAuth credentials are not configured." });

    const tokenResponse = await fetch("https://discord.com/api/oauth2/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: clientId,
        client_secret: clientSecret,
        grant_type: "refresh_token",
        refresh_token: saved.refreshToken,
      })
    });
    const tokenData = await tokenResponse.json();
    if (!tokenResponse.ok || !tokenData.access_token) {
      console.error("Discord profile token refresh failed:", tokenData.error || tokenResponse.status);
      return json(res, 502, { error: "Discord authorization expired. Sign in with Discord again." });
    }

    const userResponse = await fetch("https://discord.com/api/users/@me", {
      headers: { Authorization: `Bearer ${tokenData.access_token}` }
    });
    const user = await userResponse.json();
    if (!userResponse.ok || String(user.id) !== discordId) return json(res, 502, { error: "Discord profile could not be refreshed." });

    const now = new Date().toISOString();
    account.discordId = discordId;
    account.username = user.global_name || user.username;
    account.discordUsername = user.username;
    account.avatar = user.avatar || null;
    account.country = account.country || "Unavailable";
    account.updatedAt = now;
    await redis(["SET", accountKey, JSON.stringify(account)]);
    if (tokenData.refresh_token) {
      await redis(["SET", `pinkori:discord:refresh:${discordId}`, JSON.stringify({ refreshToken: tokenData.refresh_token, updatedAt: now }), "EX", 60 * 60 * 24 * 365]);
    }
    return json(res, 200, { authenticated: true, account: {
      id: account.id, provider: "discord", discordId,
      username: account.username, discordUsername: account.discordUsername,
      avatar: account.avatar, country: account.country, updatedAt: now
    }});
  } catch (error) {
    console.error("Discord profile refresh error:", error);
    return json(res, 500, { error: "Could not refresh the Discord profile." });
  }
};
