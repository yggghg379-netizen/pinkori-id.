const { db } = require("./_lib/db");
const { cors, json, hash, bearer } = require("./_lib/http");

module.exports = async (req, res) => {
  if (cors(req, res)) return;
  if (req.method !== "POST") return json(res, 405, { error: "METHOD_NOT_ALLOWED" });
  try {
    const token = bearer(req);
    if (token) await db().query("DELETE FROM sessions WHERE token_hash=$1", [hash(token)]);
    return json(res, 200, { ok: true });
  } catch (e) {
    if (e.message === "DATABASE_NOT_CONFIGURED") return json(res, 503, { error: "AUTH_STORAGE_NOT_CONFIGURED" });
    console.error("PINKORI ID logout failed", e.code || e.message);
    return json(res, 500, { error: "INTERNAL_ERROR" });
  }
};