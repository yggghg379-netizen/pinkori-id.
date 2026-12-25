const { redis, randomToken, sha256, json, methodNotAllowed } = require("../../lib/server");

function isAllowedLocalOrigin(value) {
  try {
    const url = new URL(value);
    return url.protocol === "http:" &&
      (url.hostname === "localhost" || url.hostname === "127.0.0.1") &&
      !url.username && !url.password;
  } catch (_) {
    return false;
  }
}

module.exports = async function handler(req, res) {
  const allowedOrigins = [
    "https://pinkori.vercel.app",
    process.env.PINKORI_WEB_CLIENT_ORIGIN,
    "https://pinkori-mobile-client.vercel.app",
    process.env.PINKORI_STUDIO_ORIGIN,
    "https://pinkoristudio.vercel.app",
    "https://pinkoristudio-mobile.vercel.app",
    process.env.PINKORI_WEB_STUDIO_ORIGIN,
    "https://studio.vercel.app"
  ].filter(Boolean);
  const origin = req.headers.origin;

  if (!origin || (!allowedOrigins.includes(origin) && !isAllowedLocalOrigin(origin))) {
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

  const codeHash = sha256(code);
  const handoffKey = `pinkori:handoff:${codeHash}`;
  // Keep a short-lived result so a lost HTTP response or browser retry
  // does not permanently consume an otherwise successful Discord sign-in.
  const resultKey = `pinkori:handoff-result:${codeHash}`;

  try {
    const cachedResult = await redis(["GET", resultKey]);
    if (cachedResult) {
      const cached = JSON.parse(cachedResult);
      const cachedDiscordId = String(cached.account?.discordId || "");
      const cachedDeleted = cachedDiscordId ? await redis(["GET", `pinkori:account:deleted:${cachedDiscordId}`]) : null;
      if (cachedDeleted) return json(res, 403, { error: "This PINKORI account was permanently deleted.", code: "ACCOUNT_DELETED" });
      const cachedBanRaw = cachedDiscordId ? await redis(["GET", `pinkori:moderation:ban:${cachedDiscordId}`]) : null;
      if (cachedBanRaw) {
        const cachedBan = JSON.parse(cachedBanRaw);
        if (!cachedBan.expiresAt || Date.parse(cachedBan.expiresAt) > Date.now()) {
          return json(res, 403, { error: "This PINKORI account is banned.", code: "ACCOUNT_BANNED", ban: {
            discordId: cachedDiscordId,
            reason: cachedBan.reason || "No reason provided.", createdAt: cachedBan.createdAt || null, expiresAt: cachedBan.expiresAt || null
          }});
        }
        await redis(["DEL", `pinkori:moderation:ban:${cachedDiscordId}`]);
      }
      return json(res, 200, cached);
    }

    const handoff = await redis(["GETDEL", handoffKey]);
    if (!handoff) {
      // A parallel request may have completed the exchange just before this one.
      const completedResult = await redis(["GET", resultKey]);
      if (completedResult) {
        const completed = JSON.parse(completedResult);
        const completedDiscordId = String(completed.account?.discordId || "");
        const completedDeleted = completedDiscordId ? await redis(["GET", `pinkori:account:deleted:${completedDiscordId}`]) : null;
        if (completedDeleted) return json(res, 403, { error: "This PINKORI account was permanently deleted.", code: "ACCOUNT_DELETED" });
        const completedBanRaw = completedDiscordId ? await redis(["GET", `pinkori:moderation:ban:${completedDiscordId}`]) : null;
        if (completedBanRaw) {
          const completedBan = JSON.parse(completedBanRaw);
          if (!completedBan.expiresAt || Date.parse(completedBan.expiresAt) > Date.now()) {
            return json(res, 403, { error: "This PINKORI account is banned.", code: "ACCOUNT_BANNED", ban: {
              discordId: completedDiscordId,
              reason: completedBan.reason || "No reason provided.", createdAt: completedBan.createdAt || null, expiresAt: completedBan.expiresAt || null
            }});
          }
          await redis(["DEL", `pinkori:moderation:ban:${completedDiscordId}`]);
        }
        return json(res, 200, completed);
      }
      return json(res, 400, { error: "This sign-in code has expired or was already used. Start Discord sign-in again." });
    }

    const data = JSON.parse(handoff);
    const deletedMarker = await redis(["GET", `pinkori:account:deleted:${data.discordId}`]);
    if (deletedMarker) return json(res, 403, { error: "This PINKORI account was permanently deleted.", code: "ACCOUNT_DELETED" });
    const accountData = await redis(["GET", `pinkori:account:discord:${data.discordId}`]);
    if (!accountData) return json(res, 404, { error: "The linked PINKORI ID account could not be found." });

    const account = JSON.parse(accountData);
    const banKey = `pinkori:moderation:ban:${data.discordId}`;
    const banData = await redis(["GET", banKey]);
    if (banData) {
      const ban = JSON.parse(banData);
      if (!ban.expiresAt || Date.parse(ban.expiresAt) > Date.now()) {
        return json(res, 403, { error: "This PINKORI account is banned.", code: "ACCOUNT_BANNED", ban: {
          discordId: String(data.discordId),
          reason: ban.reason || "No reason provided.",
          createdAt: ban.createdAt || null,
          expiresAt: ban.expiresAt || null
        }});
      }
      await redis(["DEL", banKey]);
    }
    const accessToken = randomToken(32);
    await redis([
      "SET",
      `pinkori:api-session:${sha256(accessToken)}`,
      JSON.stringify({ accountId: account.id, discordId: account.discordId, createdAt: new Date().toISOString() }),
      "EX",
      60 * 60 * 24 * 30
    ]);

    const result = {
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
    };

    // Save the response before deleting the handoff. Retries can safely receive
    // the same session for five minutes if the first response was interrupted.
    await redis(["SET", resultKey, JSON.stringify(result), "EX", 300]);
    await redis(["DEL", handoffKey]);

    return json(res, 200, result);
  } catch (error) {
    console.error("Discord handoff redeem error:", error);
    return json(res, 500, { error: "Could not complete the Discord sign-in. Please retry." });
  }
};
