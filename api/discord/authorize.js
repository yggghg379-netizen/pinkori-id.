const { redis, randomToken, json, methodNotAllowed } = require("../../lib/server");

module.exports = async function handler(req, res) {
  if (req.method !== "GET") return methodNotAllowed(res, ["GET"]);

  const clientId = process.env.DISCORD_CLIENT_ID;
  const redirectUri = process.env.DISCORD_REDIRECT_URI || "https://pinkori-id.vercel.app/api/discord/callback";

  if (!clientId) {
    return json(res, 503, { error: "Discord OAuth2 is not configured yet. Set DISCORD_CLIENT_ID and DISCORD_CLIENT_SECRET in Vercel." });
  }

  const client = typeof req.query.client === "string" ? req.query.client : "web";
  if (!["web", "mobile"].includes(client)) {
    return json(res, 400, { error: "Invalid client. Expected web or mobile." });
  }

  try {
    const state = randomToken(32);
    await redis(["SET", `pinkori:oauth:state:${state}`, JSON.stringify({ client, createdAt: Date.now() }), "EX", 600]);

    const params = new URLSearchParams({
      client_id: clientId,
      response_type: "code",
      redirect_uri: redirectUri,
      scope: "identify",
      state
    });

    res.statusCode = 302;
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Location", `https://discord.com/oauth2/authorize?${params.toString()}`);
    res.end();
  } catch (error) {
    console.error("Discord authorize error:", error);
    return json(res, 500, { error: "Could not start Discord authorization." });
  }
};
