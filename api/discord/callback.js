const {
  redis,
  randomToken,
  sha256,
  setCookie,
  json,
  methodNotAllowed
} = require("../../lib/server");

const SESSION_COOKIE = "__Host-pinkori_session";
const SESSION_TTL = 60 * 60 * 24 * 30;

function page(res, status, title, message) {
  res.statusCode = status;
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.end(`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title><body style="margin:0;background:#101014;color:#f5f5f7;font:16px Arial,sans-serif;display:grid;min-height:100vh;place-items:center"><main style="max-width:440px;padding:32px;text-align:center"><h1>${title}</h1><p>${message}</p><p>You can close this page and return to PINKORI.</p></main></body></html>`);
}

module.exports = async function handler(req, res) {
  if (req.method !== "GET") return methodNotAllowed(res, ["GET"]);

  const { code, state, error } = req.query || {};
  if (error) return page(res, 400, "Discord authorization cancelled", "Discord did not authorize this sign-in.");
  if (typeof code !== "string" || typeof state !== "string") {
    return page(res, 400, "Authorization failed", "The callback is missing its authorization code or state.");
  }

  const clientId = process.env.DISCORD_CLIENT_ID;
  const clientSecret = process.env.DISCORD_CLIENT_SECRET;
  const redirectUri = process.env.DISCORD_REDIRECT_URI || "https://pinkori-id.vercel.app/api/discord/callback";

  if (!clientId || !clientSecret) {
    return page(res, 503, "PINKORI ID is not configured", "Discord OAuth2 credentials have not been added to the server.");
  }

  try {
    const stateKey = `pinkori:oauth:state:${state}`;
    const savedState = await redis(["GETDEL", stateKey]);
    if (!savedState) return page(res, 400, "Authorization expired", "The sign-in request expired or was already used. Start again from PINKORI.");
    const oauthState = JSON.parse(savedState);

    const tokenResponse = await fetch("https://discord.com/api/oauth2/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: clientId,
        client_secret: clientSecret,
        grant_type: "authorization_code",
        code,
        redirect_uri: redirectUri
      })
    });

    const tokenData = await tokenResponse.json();
    if (!tokenResponse.ok || !tokenData.access_token) {
      console.error("Discord token exchange failed:", tokenData.error || tokenResponse.status);
      return page(res, 502, "Discord sign-in failed", "Discord could not complete the authorization. Please try again.");
    }

    const userResponse = await fetch("https://discord.com/api/users/@me", {
      headers: { Authorization: `Bearer ${tokenData.access_token}` }
    });
    const discordUser = await userResponse.json();

    if (!userResponse.ok || !discordUser.id) {
      return page(res, 502, "Discord sign-in failed", "PINKORI could not retrieve your Discord profile.");
    }

    const deletionMarker = await redis(["GET", `pinkori:account:deleted:${discordUser.id}`]);
    if (deletionMarker) {
      return page(res, 403, "PINKORI account deleted", "This PINKORI account was permanently deleted. Contact PINKORI support if you believe this was a mistake.");
    }

    if (oauthState.purpose === "email-link") {
      if (!oauthState.discordId || String(oauthState.discordId) !== String(discordUser.id)) {
        return page(res, 403, "Discord account mismatch", "Sign in with the same Discord account that is connected to your PINKORI account.");
      }
      if (typeof discordUser.email !== "string" || !discordUser.email || discordUser.verified !== true) {
        return page(res, 400, "Email not available", "Discord did not provide a verified email address. Check your Discord email settings and try again.");
      }
      const profileKey = `pinkori:profile:${discordUser.id}`;
      const profileRaw = await redis(["GET", profileKey]);
      const profile = profileRaw ? JSON.parse(profileRaw) : {};
      profile.email = discordUser.email;
      profile.emailVerified = true;
      profile.emailSource = "discord";
      profile.emailUpdatedAt = new Date().toISOString();
      profile.updatedAt = profile.emailUpdatedAt;
      await redis(["SET", profileKey, JSON.stringify(profile)]);

      const clientOrigins = { web: "https://pinkori.vercel.app", mobile: "https://pinkori-mobile-client.vercel.app" };
      const clientOrigin = oauthState.returnOrigin || clientOrigins[oauthState.client];
      if (!clientOrigin) return page(res, 400, "Invalid client", "The PINKORI client could not be identified.");
      const target = `${clientOrigin.replace(/\/$/, "")}${oauthState.client === "mobile" ? "/PINKORI-%20mobile-Client-Full-Updated-v14.html" : ""}`;
      res.statusCode = 302;
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("Referrer-Policy", "no-referrer");
      res.setHeader("Location", target);
      return res.end();
    }

    const accountKey = `pinkori:account:discord:${discordUser.id}`;
    const existing = await redis(["GET", accountKey]);
    const now = new Date().toISOString();
    const account = existing ? JSON.parse(existing) : {
      id: `pid_${discordUser.id}`,
      provider: "discord",
      discordId: discordUser.id,
      createdAt: now
    };

    account.username = discordUser.global_name || discordUser.username;
    account.discordUsername = discordUser.username;
    account.avatar = discordUser.avatar || null;
    account.updatedAt = now;

    await redis(["SET", accountKey, JSON.stringify({ ...account, country: account.country || "Unavailable" })]);
    if (tokenData.refresh_token) {
      await redis(["SET", `pinkori:discord:refresh:${discordUser.id}`, JSON.stringify({ refreshToken: tokenData.refresh_token, updatedAt: now }), "EX", 60 * 60 * 24 * 365]);
    }

    const sessionId = randomToken(32);
    await redis([
      "SET",
      `pinkori:session:${sha256(sessionId)}`,
      JSON.stringify({ accountId: account.id, discordId: discordUser.id, createdAt: now }),
      "EX",
      SESSION_TTL
    ]);

    setCookie(res, SESSION_COOKIE, sessionId, SESSION_TTL);

    const clientOrigins = {
      web: "https://pinkori.vercel.app",
      mobile: "https://pinkori-mobile-client.vercel.app",
      studio: process.env.PINKORI_STUDIO_ORIGIN || "https://pinkoristudio.vercel.app",
      "web-studio": process.env.PINKORI_WEB_STUDIO_ORIGIN || "https://pinkoristudio.vercel.app"
    };
    if (["web", "mobile", "studio", "web-studio"].includes(oauthState.client)) {
      const clientOrigin = oauthState.returnOrigin || clientOrigins[oauthState.client];
      if (!clientOrigin) {
        const envName = oauthState.client === "web-studio" ? "PINKORI_WEB_STUDIO_ORIGIN" :
          oauthState.client === "studio" ? "PINKORI_STUDIO_ORIGIN" :
          oauthState.client === "mobile" ? "PINKORI_MOBILE_CLIENT_ORIGIN" : "PINKORI_WEB_CLIENT_ORIGIN";
        return page(res, 503, "PINKORI Client is not configured", `Set ${envName} in the PINKORI ID Vercel project, then try again.`);
      }
      const handoffCode = randomToken(32);
      await redis([
        "SET",
        `pinkori:handoff:${sha256(handoffCode)}`,
        JSON.stringify({ accountId: account.id, discordId: discordUser.id, createdAt: now }),
        "EX",
        120
      ]);
      res.statusCode = 302;
      res.setHeader("Cache-Control", "no-store");
      res.setHeader("Referrer-Policy", "no-referrer");
      res.setHeader("Location", `${(clientOrigin.endsWith("/") ? clientOrigin.slice(0, -1) : clientOrigin)}${oauthState.client === "mobile" ? "/PINKORI-%20mobile-Client-Full-Updated-v14.html" : oauthState.client === "studio" ? "/mobile-client.html" : ""}?discord_code=${encodeURIComponent(handoffCode)}`);
      return res.end();
    }

    return page(res, 200, "PINKORI ID connected", "Your Discord account has been authenticated and your PINKORI ID account is ready.");
  } catch (err) {
    console.error("Discord callback error:", err);
    return page(res, 500, "PINKORI ID error", "An internal error occurred. Please try again later.");
  }
};
