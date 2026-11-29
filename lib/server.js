const crypto = require("node:crypto");

const REDIS_URL = process.env.PINKORI_KV_REST_API_URL;
const REDIS_TOKEN = process.env.PINKORI_KV_REST_API_TOKEN;

async function redis(command) {
  if (!REDIS_URL || !REDIS_TOKEN) {
    throw new Error("PINKORI Redis environment variables are not configured.");
  }

  const response = await fetch(REDIS_URL, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${REDIS_TOKEN}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify(command)
  });

  const payload = await response.json();
  if (!response.ok || payload.error) {
    throw new Error(payload.error || `Redis request failed with status ${response.status}.`);
  }
  return payload.result;
}

function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString("base64url");
}

function sha256(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function setCookie(res, name, value, maxAge) {
  const cookie = `${name}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
  res.setHeader("Set-Cookie", cookie);
}

function clearCookie(res, name) {
  setCookie(res, name, "", 0);
}

function readCookie(req, name) {
  const header = req.headers.cookie || "";
  const entry = header.split(";").map(part => part.trim()).find(part => part.startsWith(`${name}=`));
  return entry ? decodeURIComponent(entry.slice(name.length + 1)) : null;
}

function json(res, status, body) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.end(JSON.stringify(body));
}

function methodNotAllowed(res, allowed) {
  res.setHeader("Allow", allowed.join(", "));
  json(res, 405, { error: "Method not allowed." });
}

module.exports = {
  redis,
  randomToken,
  sha256,
  setCookie,
  clearCookie,
  readCookie,
  json,
  methodNotAllowed
};
