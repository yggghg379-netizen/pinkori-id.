const { redis, randomToken, sha256, json, methodNotAllowed } = require("../../lib/server");

module.exports = async function handler(req, res) {
  const allowedOrigins = [
    "https://pinkori.vercel.app",
    process.env.PINKORI_WEB_CLIENT_ORIGIN,
    "https://pinkori-mobile-client.vercel.app",
    process.env.PINKORI_STUDIO_ORIGIN,
    "https://pinkoristudio.vercel.app"
  ].filter(Boolean);
  const origin = req.headers.origin;

  if (!origin || !allowedOrigins.includes(origin)) {
    return json(res, 403, { error: "Origin is not allowed." });
  }

  res.setHeader("Access-Control-Allow-Origin", origin);
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") {
    res.statusCode = 204;
    return res.end();
  }
  if (req.method !== "POST") return methodNotAllowed(res, ["POST", "OPTIONS"]);

  const code = req.body && typeof req.body.code === "string" ? req.body.code : "";
  if (!/^[A-Za-z0-9_-]{30,100}$/.test(code)) {
    return json(res, 400, { error: "A valid one-time code is required." });
  }

  try {
    const handoff = await redis(["GETDEL", `pinkori:handoff:${sha256(code)}`]);
    if (!handoff) return json(res, 400, { error: "This sign-in code has expired or was already used." });

    const data = JSON.parse(handoff);
    const accountData = await redis(["GET", `pinkori:account:discord:${data.discordId}`]);
    if (!accountData) return json(res, 404, { error: "The linked PINKORI ID account could not be found." });

    const account = JSON.parse(accountData);
    const accessToken = randomToken(32);
    await redis([
      "SET",
      `pinkori:api-session:${sha256(accessToken)}`,
      JSON.stringify({ accountId: account.id, discordId: account.discordId, createdAt: new Date().toISOString() }),
      "EX",
      60 * 60 * 24 * 30
    ]);
    return json(res, 200, {
      accessToken,
      authenticated: true,
      account: {
        id: account.id,
        provider: "discord",
        discordId: account.discordId,
        username: account.username,
        discordUsername: account.discordUsername,
        avatar: account.avatar
      }
    });
  } catch (error) {
    console.error("Discord handoff redeem error:", error);
    return json(res, 500, { error: "Could not complete the Discord sign-in." });
  }
};
