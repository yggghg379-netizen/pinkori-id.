const { redis, randomToken, sha256, readCookie, json, methodNotAllowed } = require("../../lib/server");

module.exports = async function handler(req, res) {
  // Public OAuth-start endpoint: clients must be able to inspect 403/404 before navigating away.
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Accept");
  res.setHeader("Cache-Control", "no-store");
  if (req.method === "OPTIONS") return res.status(204).end();
  if (req.method !== "GET") return methodNotAllowed(res, ["GET"]);

  const clientId = process.env.DISCORD_CLIENT_ID;
  const redirectUri = process.env.DISCORD_REDIRECT_URI || "https://pinkori-id.vercel.app/api/discord/callback";

  if (!clientId) {
    return json(res, 503, { error: "Discord OAuth2 is not configured yet. Set DISCORD_CLIENT_ID and DISCORD_CLIENT_SECRET in Vercel." });
  }

  const client = typeof req.query.client === "string" ? req.query.client : "web";
  if (!["web", "mobile", "studio"].includes(client)) {
    return json(res, 400, { error: "Invalid client. Expected web, mobile, or studio." });
  }

  const clientOrigins = {
    web: "https://pinkori.vercel.app",
    mobile: "https://pinkori-mobile-client.vercel.app",
    studio: process.env.PINKORI_STUDIO_ORIGIN || "https://pinkoristudio.vercel.app"
  };
  const clientOrigin = clientOrigins[client];
  if (!clientOrigin) {
    const envName = client === "studio" ? "PINKORI_STUDIO_ORIGIN" :
      client === "mobile" ? "PINKORI_MOBILE_CLIENT_ORIGIN" : "PINKORI_WEB_CLIENT_ORIGIN";
    return json(res, 503, { error: `Set ${envName} in the PINKORI ID Vercel project.` });
  }

  try {
    // Studio can reuse an existing PINKORI ID session without asking for Discord authorization again.
    if (client === "studio") {
      const sessionId = readCookie(req, "__Host-pinkori_session");
      if (sessionId) {
        const sessionData = await redis(["GET", `pinkori:session:${sha256(sessionId)}`]);
        if (sessionData) {
          const session = JSON.parse(sessionData);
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
            res.setHeader("Location", `${clientOrigin.replace(/\/$/, "")}${client === "mobile" ? "/PINKORI-%20mobile-Client-Full-Updated-v14.html" : ""}?discord_code=${encodeURIComponent(handoffCode)}`);
            return res.end();
          }
        }
      }
    }

    const state = randomToken(32);
    await redis(["SET", `pinkori:oauth:state:${state}`, JSON.stringify({ client, createdAt: Date.now() }), "EX", 600]);

    const params = new URLSearchParams({
      client_id: clientId,
      response_type: "code",
      redirect_uri: redirectUri,
      scope: "identify",
      state
    });

    const authorizeUrl = `https://discord.com/oauth2/authorize?${params.toString()}`;
    if (req.query.format === "json") {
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
