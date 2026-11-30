const { redis, randomToken, sha256, json, methodNotAllowed } = require("../../lib/server");

const SESSION_TTL = 60 * 60 * 24 * 30;
const allowedOrigins = () => [
  process.env.PINKORI_WEB_CLIENT_ORIGIN,
  "https://pinkori-mobile-client.vercel.app",
  process.env.PINKORI_STUDIO_ORIGIN
].filter(Boolean);

async function getAccount(discordId) {
  const raw = await redis(["GET", `pinkori:account:discord:${discordId}`]);
  return raw ? JSON.parse(raw) : null;
}

function publicAccount(account) {
  return {
    id: account.id,
    discordId: account.discordId,
    username: account.username,
    discordUsername: account.discordUsername,
    avatar: account.avatar || null
  };
}

module.exports = async function handler(req, res) {
  const origin = req.headers.origin;
  if (!origin || !allowedOrigins().includes(origin)) return json(res, 403, { error: "Origin is not allowed." });
  res.setHeader("Access-Control-Allow-Origin", origin);
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  if (req.method === "OPTIONS") { res.statusCode = 204; return res.end(); }
  if (req.method !== "POST") return methodNotAllowed(res, ["POST", "OPTIONS"]);

  const authorization = req.headers.authorization || "";
  const token = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
  if (!/^[A-Za-z0-9_-]{30,100}$/.test(token)) return json(res, 401, { error: "Sign in with Discord to use Friends." });

  try {
    const sessionRaw = await redis(["GET", `pinkori:api-session:${sha256(token)}`]);
    if (!sessionRaw) return json(res, 401, { error: "Your PINKORI session expired. Sign in again." });
    const session = JSON.parse(sessionRaw);
    const me = await getAccount(String(session.discordId || ""));
    if (!me) return json(res, 401, { error: "Your PINKORI account could not be found." });

    const body = req.body && typeof req.body === "object" ? req.body : {};
    const action = String(body.action || "");

    if (action === "search") {
      const targetId = String(body.discordId || "").trim();
      if (!/^\d{17,20}$/.test(targetId)) return json(res, 400, { error: "Enter a valid Discord ID." });
      if (targetId === String(me.discordId)) return json(res, 200, { account: null, reason: "self" });
      const target = await getAccount(targetId);
      return json(res, 200, { account: target ? publicAccount(target) : null });
    }

    if (action === "send") {
      const targetId = String(body.discordId || "").trim();
      if (!/^\d{17,20}$/.test(targetId)) return json(res, 400, { error: "Enter a valid Discord ID." });
      if (targetId === String(me.discordId)) return json(res, 400, { error: "You cannot add yourself." });
      const target = await getAccount(targetId);
      if (!target) return json(res, 404, { error: "No PINKORI account was found for this Discord ID." });
      const mine = String(me.discordId), theirs = String(target.discordId);
      const alreadyFriends = await redis(["SISMEMBER", `pinkori:friends:${mine}`, theirs]);
      if (Number(alreadyFriends) === 1) return json(res, 409, { error: "You are already friends." });
      const existing = await redis(["GET", `pinkori:friendrequest:${theirs}:${mine}`]);
      if (existing) return json(res, 409, { error: "Friend request already sent." });
      const reverse = await redis(["GET", `pinkori:friendrequest:${mine}:${theirs}`]);
      if (reverse) return json(res, 409, { error: "This user has already sent you a friend request. Check notifications." });
      const request = { from: mine, to: theirs, createdAt: new Date().toISOString() };
      await redis(["SET", `pinkori:friendrequest:${theirs}:${mine}`, JSON.stringify(request), "EX", SESSION_TTL]);
      await redis(["SADD", `pinkori:friendrequests:in:${theirs}`, mine]);
      return json(res, 200, { sent: true });
    }

    if (action === "list") {
      const myId = String(me.discordId);
      const friendIds = await redis(["SMEMBERS", `pinkori:friends:${myId}`]) || [];
      const incomingIds = await redis(["SMEMBERS", `pinkori:friendrequests:in:${myId}`]) || [];
      const friends = [], requests = [];
      for (const id of friendIds) {
        const account = await getAccount(String(id));
        if (account) friends.push(publicAccount(account));
      }
      for (const id of incomingIds) {
        const requestRaw = await redis(["GET", `pinkori:friendrequest:${myId}:${id}`]);
        if (!requestRaw) { await redis(["SREM", `pinkori:friendrequests:in:${myId}`, String(id)]); continue; }
        const account = await getAccount(String(id));
        if (account) requests.push({ ...publicAccount(account), createdAt: JSON.parse(requestRaw).createdAt });
      }
      return json(res, 200, { friends, requests });
    }

    if (action === "respond") {
      const fromId = String(body.discordId || "").trim();
      const decision = String(body.decision || "");
      if (!/^\d{17,20}$/.test(fromId) || !["accept", "decline"].includes(decision)) return json(res, 400, { error: "Invalid friend request response." });
      const myId = String(me.discordId);
      const requestKey = `pinkori:friendrequest:${myId}:${fromId}`;
      const requestRaw = await redis(["GET", requestKey]);
      if (!requestRaw) return json(res, 404, { error: "This friend request is no longer available." });
      await redis(["DEL", requestKey]);
      await redis(["SREM", `pinkori:friendrequests:in:${myId}`, fromId]);
      if (decision === "accept") {
        await redis(["SADD", `pinkori:friends:${myId}`, fromId]);
        await redis(["SADD", `pinkori:friends:${fromId}`, myId]);
      }
      return json(res, 200, { accepted: decision === "accept" });
    }

    return json(res, 400, { error: "Unknown Friends action." });
  } catch (error) {
    console.error("PINKORI Friends API error:", error);
    return json(res, 500, { error: "Could not complete the Friends request." });
  }
};
