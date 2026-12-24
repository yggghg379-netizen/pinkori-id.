const { redis, sha256, readCookie, clearCookie, json, methodNotAllowed } = require("../../lib/server");

const SESSION_COOKIE = "__Host-pinkori_session";

module.exports = async function handler(req, res) {
  if (req.method !== "GET") return methodNotAllowed(res, ["GET"]);

  const sessionId = readCookie(req, SESSION_COOKIE);
  if (!sessionId) return json(res, 200, { authenticated: false });

  try {
    const session = await redis(["GET", `pinkori:session:${sha256(sessionId)}`]);
    if (!session) return json(res, 200, { authenticated: false });

    const data = JSON.parse(session);
    const deleted = await redis(["GET", `pinkori:account:deleted:${data.discordId}`]);
    const accountData = await redis(["GET", `pinkori:account:discord:${data.discordId}`]);
    if (deleted || !accountData) { clearCookie(res, SESSION_COOKIE); return json(res, 200, { authenticated: false, code: "ACCOUNT_DELETED" }); }

    const account = JSON.parse(accountData);
    return json(res, 200, {
      authenticated: true,
      account: {
        id: account.id,
        provider: "discord",
        username: account.username,
        discordUsername: account.discordUsername,
        avatar: account.avatar
      }
    });
  } catch (error) {
    console.error("Session lookup error:", error);
    return json(res, 500, { error: "Could not read the PINKORI ID session." });
  }
};
