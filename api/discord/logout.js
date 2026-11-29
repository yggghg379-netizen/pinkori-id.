const { redis, sha256, readCookie, clearCookie, json, methodNotAllowed } = require("../../lib/server");

const SESSION_COOKIE = "__Host-pinkori_session";

module.exports = async function handler(req, res) {
  if (req.method !== "POST") return methodNotAllowed(res, ["POST"]);

  const sessionId = readCookie(req, SESSION_COOKIE);
  try {
    if (sessionId) {
      await redis(["DEL", `pinkori:session:${sha256(sessionId)}`]);
    }
    clearCookie(res, SESSION_COOKIE);
    return json(res, 200, { success: true });
  } catch (error) {
    console.error("Logout error:", error);
    return json(res, 500, { error: "Could not end the PINKORI ID session." });
  }
};
