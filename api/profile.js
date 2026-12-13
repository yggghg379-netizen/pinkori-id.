const { redis, sha256, json, methodNotAllowed } = require("../lib/server");

const ALLOWED_ORIGINS = [
  "https://pinkori.vercel.app",
  process.env.PINKORI_WEB_CLIENT_ORIGIN,
  "https://pinkori-mobile-client.vercel.app"
].filter(Boolean);

function cors(req, res) {
  const origin = req.headers.origin;
  if (!origin || !ALLOWED_ORIGINS.includes(origin)) return false;
  res.setHeader("Access-Control-Allow-Origin", origin);
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  return true;
}

function validDate(value) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const date = new Date(value + "T00:00:00.000Z");
  return !Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === value &&
    date.getTime() <= Date.now();
}

module.exports = async function handler(req, res) {
  if (!cors(req, res)) return json(res, 403, { error: "Origin is not allowed." });
  if (req.method === "OPTIONS") { res.statusCode = 204; return res.end(); }
  if (!["GET", "POST"].includes(req.method)) return methodNotAllowed(res, ["GET", "POST", "OPTIONS"]);

  const header = String(req.headers.authorization || "");
  const token = header.startsWith("Bearer ") ? header.slice(7).trim() : "";
  if (!/^[A-Za-z0-9_-]{30,100}$/.test(token)) return json(res, 401, { error: "A valid PINKORI session is required." });

  try {
    const sessionRaw = await redis(["GET", `pinkori:api-session:${sha256(token)}`]);
    if (!sessionRaw) return json(res, 401, { error: "Your PINKORI session has expired. Sign in again." });
    const session = JSON.parse(sessionRaw);
    const discordId = String(session.discordId || "");
    if (!/^\d{15,22}$/.test(discordId)) return json(res, 401, { error: "This session is not linked to a Discord account." });

    const banKey = `pinkori:moderation:ban:${discordId}`;
    const banRaw = await redis(["GET", banKey]);
    if (banRaw) {
      const ban = JSON.parse(banRaw);
      if (!ban.expiresAt || Date.parse(ban.expiresAt) > Date.now()) {
        return json(res, 403, { error: "This PINKORI account is banned.", code: "ACCOUNT_BANNED" });
      }
      await redis(["DEL", banKey]);
    }

    const profileKey = `pinkori:profile:${discordId}`;
    if (req.method === "GET") {
      const raw = await redis(["GET", profileKey]);
      const profile = raw ? JSON.parse(raw) : {};
      return json(res, 200, {
        profile: {
          email: typeof profile.email === "string" ? profile.email : "",
          birthday: typeof profile.birthday === "string" ? profile.birthday : "",
          emailVerified: profile.emailVerified === true,
          ageVerified: profile.ageVerified === true,
          estimatedAge: Number.isInteger(profile.estimatedAge) ? profile.estimatedAge : null,
          birthdayYear: Number.isInteger(profile.birthdayYear) ? profile.birthdayYear : null
        }
      });
    }

    const body = req.body && typeof req.body === "object" ? req.body : {};
    const field = String(body.field || "");

    if (field === "ageVerification") {
      const estimatedAge = Number(body.estimatedAge);
      const birthdayYear = Number(body.birthdayYear);
      const expectedYear = new Date().getFullYear() - estimatedAge;
      if (!Number.isInteger(estimatedAge) || estimatedAge < 8 || estimatedAge > 120 ||
          !Number.isInteger(birthdayYear) || birthdayYear !== expectedYear) {
        return json(res, 400, { error: "Invalid camera age verification result." });
      }
      const raw = await redis(["GET", profileKey]);
      const profile = raw ? JSON.parse(raw) : {};
      profile.estimatedAge = estimatedAge;
      profile.birthdayYear = birthdayYear;
      profile.ageVerified = true;
      profile.updatedAt = new Date().toISOString();
      await redis(["SET", profileKey, JSON.stringify(profile)]);
      return json(res, 200, {
        saved: true,
        profile: {
          email: profile.email || "",
          birthday: profile.birthday || "",
          emailVerified: profile.emailVerified === true,
          ageVerified: true,
          estimatedAge: profile.estimatedAge,
          birthdayYear: profile.birthdayYear
        }
      });
    }
    const value = typeof body.value === "string" ? body.value.trim() : "";
    if (field === "ageVerified") {
      if (value !== "true") return json(res, 400, { error: "Age verification status can only be set after verification." });
    } else if (field !== "birthday") {
      return json(res, 400, { error: "Email can only be connected through verified Discord authorization. Unsupported profile field." });
    }
    if (!value || value.length > 254) return json(res, 400, { error: "Enter a valid value." });
    if (field === "birthday" && !validDate(value)) return json(res, 400, { error: "Enter a valid birthday that is not in the future." });

    const raw = await redis(["GET", profileKey]);
    const profile = raw ? JSON.parse(raw) : {};
    profile[field] = field === "ageVerified" ? true : value;
    if (field === "birthday") profile.ageVerified = false;
    profile.updatedAt = new Date().toISOString();
    await redis(["SET", profileKey, JSON.stringify(profile)]);
    return json(res, 200, {
      saved: true,
      profile: {
        email: profile.email || "",
        birthday: profile.birthday || "",
        emailVerified: profile.emailVerified === true,
        ageVerified: profile.ageVerified === true
      }
    });
  } catch (error) {
    console.error("PINKORI profile API error:", error);
    return json(res, 500, { error: "Could not load or save your account information." });
  }
};
