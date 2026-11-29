# PINKORI ID

Official PINKORI ID authentication and account management service.

## Discord OAuth2 backend

The repository contains Vercel Node.js serverless endpoints for Discord sign-in. Discord access tokens are used only on the server to retrieve the user's Discord identity and are not stored.

### Required Vercel environment variables

Set these for **Production** and **Preview**:

- `DISCORD_CLIENT_ID`: Discord application's Client ID.
- `DISCORD_CLIENT_SECRET`: Discord application's Client Secret. Keep it server-side.
- `DISCORD_REDIRECT_URI`: `https://pinkori-id.vercel.app/api/discord/callback`
- `PINKORI_KV_REST_API_URL`: Upstash Redis REST URL.
- `PINKORI_KV_REST_API_TOKEN`: Upstash Redis write token.

Do not expose the Redis token or Discord Client Secret in browser code, HTML, or public repositories.

### Discord Developer Portal

Add this exact OAuth2 Redirect URL to the Discord application:

`https://pinkori-id.vercel.app/api/discord/callback`

The backend requests only the `identify` scope.

### Endpoints

- `GET /api/discord/authorize?client=web` starts web sign-in.
- `GET /api/discord/authorize?client=mobile` starts mobile sign-in.
- `GET /api/discord/callback` handles Discord's authorization response.
- `GET /api/discord/session` returns the current PINKORI ID session.
- `POST /api/discord/logout` ends the current session.

OAuth state values expire after 10 minutes and are single-use. Sessions are stored in Redis and use an HttpOnly, Secure, SameSite=Lax cookie.

### Current integration boundary

The OAuth backend creates and reads PINKORI ID accounts independently of the clients' existing localStorage-based Create Account / Log In flows. It does not modify those flows. The browser clients still need a secure session handoff/integration step before they can display Discord-authenticated status across their separate origins. Studio is not part of this implementation.
