# nestjs-lab

NestJS 11 (Fastify) API with user registration, email confirmation, cookie-based JWT authentication and RBAC.
Persistence is PostgreSQL via TypeORM; mail goes through SMTP (Mailpit locally).

## Prerequisites

- Node.js (current LTS) and npm
- Docker (for PostgreSQL and Mailpit)

## Setup

```bash
npm install
docker compose up -d          # PostgreSQL + Mailpit (SMTP on 1025, web UI on http://localhost:8025)
```

Create `.env` in the project root (it is git-ignored) — see [Configuration](#configuration). Then apply migrations and start the app:

```bash
npm run migration:run
npm run start:dev
```

The app validates its configuration on startup and **exits with an error** if anything required is missing or invalid.

## Configuration

### Required

| Variable                                                                              | Notes                                           |
| ------------------------------------------------------------------------------------- | ----------------------------------------------- |
| `PORT`                                                                                | HTTP port                                       |
| `NODE_ENV`                                                                            | `development` or `production`                   |
| `COOKIE_SECRET`                                                                       | Secret for `@fastify/cookie`                    |
| `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB` | Database connection                             |
| `VERIFICATION_HMAC_SECRET`                                                            | ≥ 32 chars; hashes registration codes and links |
| `JWT_ACCESS_SECRET`                                                                   | ≥ 32 bytes; signs access tokens                 |
| `JWT_REFRESH_SECRET`                                                                  | ≥ 32 bytes; signs refresh tokens                |
| `LOGIN_CHALLENGE_HMAC_KEY`                                                            | ≥ 32 bytes; hashes login codes and links        |
| `JWT_ISSUER`, `JWT_AUDIENCE`                                                          | Checked on both issuing and verifying tokens    |

The four secrets must all be **different** random values. Placeholder or low-entropy values (e.g. `changeme…`, `aaaa…`) are rejected. Generate one per key:

```bash
node -e "console.log(require('crypto').randomBytes(48).toString('base64url'))"
```

### Optional

| Variable                                                              | Default                                      | Notes                                                                                        |
| --------------------------------------------------------------------- | -------------------------------------------- | -------------------------------------------------------------------------------------------- |
| `REGISTRATION_CONFIRMATION_REQUIRED`                                  | `true`                                       | Email confirmation for new registrations                                                     |
| `REGISTRATION_CONFIRMATION_METHOD`                                    | `otp`                                        | `otp` or `magic_link`                                                                        |
| `REGISTRATION_RATE_LIMIT`                                             | `5`                                          | Requests per IP for register and resend                                                      |
| `REGISTRATION_RATE_TTL_MS`                                            | `60000`                                      | Window for the limit above                                                                   |
| `LOGIN_EMAIL_CONFIRMATION_ENABLED`                                    | `false`                                      | Email challenge after a correct password                                                     |
| `LOGIN_EMAIL_CONFIRMATION_METHOD`                                     | `otp`                                        | `otp` or `magic_link`; applies to new logins only                                            |
| `LOGIN_CONFIRM_PAGE_URL`                                              | `http://localhost:4200/login/confirm`        | Frontend page for login magic links (token goes in the `#` fragment)                         |
| `AUTH_COOKIE_SAME_SITE`                                               | `strict`                                     | `none` for cross-site frontends (cookies stay `Secure`)                                      |
| `AUTH_TRUSTED_ORIGINS`                                                | empty                                        | Comma-separated origins allowed to POST cross-origin (must also send `X-CSRF-Protection: 1`) |
| `APP_PUBLIC_URL`                                                      | `http://localhost:3007`                      | The API's own origin, treated as same-origin                                                 |
| `MAIL_FROM`, `SMTP_HOST`, `SMTP_PORT`                                 | `noreply@example.local`, `localhost`, `1025` | Mail delivery                                                                                |
| `THROTTLE_GLOBAL_TTL`, `THROTTLE_GLOBAL_LIMIT`                        | `10000`, `10`                                | Default rate limit                                                                           |
| `HEALTH_CHECK_ENABLED`                                                | `false`                                      | Enables `GET /health`                                                                        |
| `POSTGRES_SYNCHRONIZE`, `POSTGRES_LOGGING`, `POSTGRES_MIGRATIONS_RUN` | `false`                                      | TypeORM switches                                                                             |

## API

### Registration

| Endpoint                      | Body                                 | Success                                           |
| ----------------------------- | ------------------------------------ | ------------------------------------------------- |
| `POST /auth/register`         | `{ email, password }`                | `201` active user, or `202` confirmation required |
| `POST /auth/register/confirm` | `{ attemptId, code }` or `{ token }` | `200` user activated                              |
| `POST /auth/register/resend`  | `{ email }`                          | `202` new code or link sent                       |

Passwords: 8–128 characters, at least one letter (any alphabet) and one digit; leading and trailing spaces are kept.

### Login and session

| Endpoint                   | Body                                 | Success                                           |
| -------------------------- | ------------------------------------ | ------------------------------------------------- |
| `POST /auth/login`         | `{ email, password }`                | `204` + session cookies, or `202` email challenge |
| `POST /auth/login/confirm` | `{ attemptId, code }` or `{ token }` | `204` + session cookies                           |
| `POST /auth/login/resend`  | `{ attemptId }`                      | `202` new code or link sent                       |
| `POST /auth/refresh`       | — (reads the `refresh_token` cookie) | `204` + new session cookies                       |
| `POST /auth/logout`        | —                                    | `204`, both cookies cleared                       |
| `GET /auth/me`             | — (reads the `access_token` cookie)  | `200 { id, email, roles }`                        |

Tokens are never returned in response bodies. They are set as `HttpOnly; Secure; SameSite` cookies:

- `access_token`: valid 15 minutes, path `/`
- `refresh_token`: valid 30 days, path `/auth/refresh`

### Errors

Every error body has the shape `{ code, message }`. Rate-limit responses also include a `Retry-After` header.

| Status | Meaning                                                                           |
| ------ | --------------------------------------------------------------------------------- |
| `400`  | Invalid payload, or an invalid, expired or used code or link                      |
| `401`  | `invalid_credentials` (login) or `invalid_session` (refresh and protected routes) |
| `403`  | `csrf_rejected` (untrusted origin) or `forbidden` (missing role)                  |
| `409`  | Email already registered                                                          |
| `429`  | Rate limit, resend cooldown (60 s) or OTP attempts exhausted                      |
| `503`  | Database, mail or token signing unavailable                                       |

Rate limits:

- `POST /auth/login` and `POST /auth/refresh`: 30 requests per minute per IP.
- Login also blocks an email + IP pair after 5 failed checks in 15 minutes.

### User profiles

| Endpoint                     | Permission                                    | Success                                                                                   |
| ---------------------------- | --------------------------------------------- | ----------------------------------------------------------------------------------------- |
| `GET /users/{userId}`       | `users@read`, plus `users@read_any` if foreign | `200 { id, email, displayName, photoUrl, status, createdAt, updatedAt }`                  |
| `GET /users/{userId}/photo` | `users@read`, plus `users@read_any` if foreign | `200` WebP bytes (`Content-Type: image/webp`, `Cache-Control: private, max-age=300`) |

`userId` must be 1–128 characters of `[A-Za-z0-9_-]` (`400` before authentication). Permissions are checked before the target is looked up, so `403` never reveals whether a user exists.

Rate limits per caller: 120 requests/minute for their own profile and photo, 60 requests/minute for other users (`429` with `Retry-After`). **The limiter is in-memory and per process**: with several instances each one keeps its own budget, so the effective limit grows with the instance count. Replace the `USER_READ_LIMITER_PORT` adapter with a shared store before scaling out.

Photo storage is S3-compatible in production (`PHOTO_STORAGE_DRIVER=s3`); `fs` is for single-instance development only and is rejected when `NODE_ENV=production`. See `.env.example` for the `PUBLIC_API_BASE_URL`, `PHOTO_STORAGE_*` and `PHOTO_MAX_BYTES` settings.

### Health

- `GET /health`: liveness; returns an empty result unless `HEALTH_CHECK_ENABLED=true`.
- `GET /health/ready`: readiness; fails if the auth keys are invalid, the database is unreachable or photo storage is unreachable.

## Testing

### Automated

```bash
npm test               # unit tests (src/**/*.spec.ts)
npm run test:cov       # unit tests + coverage; fails below 80% statements/branches/functions/lines
npm run test:e2e       # HTTP integration tests (test/**/*.e2e-spec.ts)
npm run test:e2e:cov   # integration tests + coverage report (coverage/e2e)
npm run lint
npm run build
```

The integration tests start the real `AuthModule` on Fastify. They do **not** need Postgres, SMTP or a `.env`; instead they use:

- an in-memory database (`src/modules/auth/testing/in-memory-data-source.ts`)
- a fake mailer
- fixed test keys (`src/modules/auth/testing/auth-config.fixture.ts`)

| Suite                                   | Covers                                                                              |
| --------------------------------------- | ----------------------------------------------------------------------------------- |
| `test/auth/registration.e2e-spec.ts`    | Registration, confirmation, resend, `409`, password rules, rate limit, mail failure |
| `test/auth/login.e2e-spec.ts`           | Direct login, cookie attributes, neutral `401`, CSRF, rate limits, `503`            |
| `test/auth/login-challenge.e2e-spec.ts` | OTP and magic-link login, 5th attempt, expiry, resend, cooldown                     |
| `test/auth/session.e2e-spec.ts`         | Refresh rotation, logout, `/auth/me`, JWT validation, user statuses, RBAC           |
| `test/auth/startup.e2e-spec.ts`         | App refuses to start with missing, short, shared or placeholder keys                |

### Manual (Postman or any HTTP client)

Authentication uses cookies, not an `Authorization` header. Postman saves the cookies from the login response and sends them on later requests to the same host. Postman doesn't send an `Origin` header, so the CSRF check lets its requests through.

1. **Register:** `POST http://localhost:<PORT>/auth/register`, raw JSON body:

   ```json
   { "email": "me@example.com", "password": "Passw0rd123" }
   ```

   If the response is `202`, open Mailpit (http://localhost:8025), copy the code, then send:

   `POST /auth/register/confirm`

   ```json
   { "attemptId": "<from the 202 response>", "code": "<6 digits>" }
   ```

2. **Log in:** `POST /auth/login` with the same body.
   - `204` means success: the response **Cookies** tab shows `access_token` and `refresh_token`.
   - `202` means login email confirmation is on: confirm with `POST /auth/login/confirm` using the code from Mailpit.
3. **Check authorization:** `GET /auth/me` should return `200 { id, email, roles: ["user"] }`.
4. **Check the negative cases:**

   | Action                                                         | Expected               |
   | -------------------------------------------------------------- | ---------------------- |
   | Delete or edit the `access_token` cookie, then call `/auth/me` | `401 invalid_session`  |
   | `POST /auth/refresh`                                           | `204` with new cookies |
   | `POST /auth/logout`, then `/auth/me`                           | `204`, then `401`      |
   | Any POST with header `Origin: https://evil.example`            | `403 csrf_rejected`    |
   | 6 logins with a wrong password                                 | five `401`, then `429` |

**If `/auth/me` returns `401` right after a successful login:** the cookies are `Secure`, and Postman may not send them over plain `http://`. Copy the value from the login response's **Cookies** tab and add it as a header yourself:

- for `/auth/me`: `Cookie: access_token=<value>`
- for `/auth/refresh`: `Cookie: refresh_token=<value>`

## Known limitations

- The "5 failed logins per email + IP" counter is kept in memory, so it is not shared across multiple app instances.
