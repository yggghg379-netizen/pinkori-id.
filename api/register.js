const bcrypt = require("bcryptjs");
const { db } = require("./_lib/db");
const { cors, json, hash, randomToken, validUsername } = require("./_lib/http");

module.exports = async (req, res) => {
  if (cors(req, res)) return;
  if (req.method !== "POST") return json(res, 405, { error: "METHOD_NOT_ALLOWED" });
  try {
    const { username, password, dateOfBirth, gender } = req.body || {};
    if (!validUsername(username)) return json(res, 400, { error: "INVALID_USERNAME" });
    if (typeof password !== "string" || password.length < 8 || password.length > 128 ||
        !/[0-9]/.test(password) || !/[^A-Za-z0-9]/.test(password))
      return json(res, 400, { error: "INVALID_PASSWORD" });
    if (typeof dateOfBirth !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(dateOfBirth))
      return json(res, 400, { error: "INVALID_DATE_OF_BIRTH" });
    if (typeof gender !== "string" || !gender.trim() || gender.length > 32)
      return json(res, 400, { error: "INVALID_GENDER" });

    const dob = new Date(dateOfBirth + "T00:00:00Z");
    const now = new Date();
    if (Number.isNaN(dob.getTime()) || dob.toISOString().slice(0,10) !== dateOfBirth ||
        dob > now || dob < new Date("1900-01-01"))
      return json(res, 400, { error: "INVALID_DATE_OF_BIRTH" });

    const passwordHash = await bcrypt.hash(password, 12);
    const client = await db().connect();
    try {
      await client.query("BEGIN");
      const created = await client.query(
        "INSERT INTO users (username, username_normalized, password_hash, date_of_birth, gender) VALUES ($1,$2,$3,$4,$5) RETURNING id, username",
        [username, username.toLowerCase(), passwordHash, dateOfBirth, gender.trim()]
      );
      const token = randomToken();
      await client.query(
        "INSERT INTO sessions (user_id, token_hash, expires_at) VALUES ($1,$2,NOW() + INTERVAL '30 days')",
        [created.rows[0].id, hash(token)]
      );
      await client.query("COMMIT");
      return json(res, 201, { ok: true, username: created.rows[0].username, sessionToken: token, expiresIn: 2592000 });
    } catch (e) {
      await client.query("ROLLBACK");
      if (e.code === "23505") return json(res, 409, { error: "USERNAME_TAKEN" });
      throw e;
    } finally { client.release(); }
  } catch (e) {
    if (e.message === "DATABASE_NOT_CONFIGURED") return json(res, 503, { error: "AUTH_STORAGE_NOT_CONFIGURED" });
    console.error("PINKORI ID register failed", e.code || e.message);
    return json(res, 500, { error: "INTERNAL_ERROR" });
  }
};