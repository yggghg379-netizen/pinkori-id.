# PINKORI ID

Central account service for PINKORI Web Client, Mobile Client and Studio.

## API

- `POST /api/register` — create an account.
- `POST /api/login` — sign in.
- `GET /api/session` — validate a bearer session token.
- `POST /api/logout` — revoke the current session.

Passwords are hashed with bcrypt (cost 12). Session tokens are random, returned once, and only SHA-256 hashes are stored in PostgreSQL. Passwords and date of birth are never returned by the API.

## Required configuration

Set these variables in the Vercel project before enabling account registration:

- `DATABASE_URL` — PostgreSQL connection string.
- `APP_ORIGINS` — comma-separated exact origins allowed to call the API, such as the deployed PINKORI Studio, Web Client and Mobile Client origins.

Run `schema.sql` once against the database.

Without `DATABASE_URL`, the API deliberately returns `503 AUTH_STORAGE_NOT_CONFIGURED`; it does not pretend to create accounts.

## Current implementation status

The first API layer is committed. The account pages and the Web/Mobile/Studio integrations still need to be connected to these endpoints before unified sign-in is active. The database and environment variables are not configured by this repository commit.

Do not put database credentials or secrets in client-side code or GitHub files.