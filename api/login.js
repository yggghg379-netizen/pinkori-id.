const bcrypt = require("bcryptjs");
const { db } = require("./_lib/db");
const { cors, json, hash, randomToken, validUsername } = require("./_lib/http");

module.exports = async (req, res) => {
  if (cors(req, res)) return;
  if (req.method !== "POST") return json(res, 405, { error: "METHOD_NOT_ALLOWED" });
  try {
    const { username, password } = req.body || {};
    if (!validUsername(username) || typeof password !== "string" || password.length > 128)
      return json(res, 400, { error: "INVALID_CREDENTIALS" });
    const result = await db().query(
      "SELECT id, username, password_hash FROM users WHERE username_normalized=$1",
      [username.toLowerCase()]
    );
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash)))
      return json(res, 401, { error: "INVALID_CREDENTIALS" });

    const token = randomToken();
    await db().query(
      "INSERT INTO sessions (user_id, token_hash, expires_at) VALUES ($1,$2,NOW() + INTERVAL '30 days')",
      [user.id, hash(token)]
    );
    return json(res, 200, { ok: true, username: user.username, sessionToken: token, expiresIn: 2592000 });
  } catch (e) {
    if (e.message === "DATABASE_NOT_CONFIGURED") return json(res, 503, { error: "AUTH_STORAGE_NOT_CONFIGURED" });
    console.error("PINKORI ID login failed", e.code || e.message);
    return json(res, 500, { error: "INTERNAL_ERROR" });
  }
};