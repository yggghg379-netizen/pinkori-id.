const { db } = require("./_lib/db");
const { cors, json, hash, bearer } = require("./_lib/http");

module.exports = async (req, res) => {
  if (cors(req, res)) return;
  if (req.method !== "GET") return json(res, 405, { error: "METHOD_NOT_ALLOWED" });
  try {
    const token = bearer(req);
    if (!token || token.length > 200) return json(res, 401, { error: "UNAUTHORIZED" });
    const result = await db().query(
      "SELECT u.id, u.username FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>NOW()",
      [hash(token)]
    );
    if (!result.rows[0]) return json(res, 401, { error: "SESSION_INVALID" });
    return json(res, 200, { ok: true, userId: result.rows[0].id, username: result.rows[0].username, authMethod: "account" });
  } catch (e) {
    if (e.message === "DATABASE_NOT_CONFIGURED") return json(res, 503, { error: "AUTH_STORAGE_NOT_CONFIGURED" });
    console.error("PINKORI ID session failed", e.code || e.message);
    return json(res, 500, { error: "INTERNAL_ERROR" });
  }
};