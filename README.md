# Secure Authentication Starter

A FastAPI + MongoDB authentication starter with a responsive HTML/CSS/JavaScript interface.

## Features

- Email registration with six-digit OTP verification.
- Password hashing with bcrypt via Passlib.
- JWT access and refresh tokens with explicit token-type checks.
- Refresh-token rotation and revocable sessions.
- Refresh-token digests stored in MongoDB rather than raw tokens.
- Refresh tokens are issued only as HttpOnly cookies; browser refresh/logout requests require a double-submit CSRF token.
- Shared Redis-backed fixed-window rate limiting across workers and instances.
- One-time, expiring password-reset links carried in URL fragments, not query strings, with session revocation.
- Generic registration and OTP responses reduce account enumeration; duplicate signups cannot overwrite pending accounts.
- Atomic MongoDB OTP-attempt updates and Redis resend cooldowns reduce concurrent brute-force and email-abuse races.
- Admin user responses use an explicit safe-field allowlist; API responses are non-cacheable and browser pages use nonce-based CSP/security headers.
- User IP addresses are not retained in refresh-session documents.
- Password change revokes existing sessions.
- Login, registration, OTP and resend rate limits.
- Protected profile and admin-only user-list endpoints.
- Pydantic request validation and consistent API errors.
- Configurable CORS and an opt-in in-memory database for local development.

## Architecture

```text
Browser (login.html / register.html)
  | JSON requests + Authorization: Bearer <access token>
  v
FastAPI (main.py)
  |-- validation and rate limiting
  |-- bcrypt password verification
  |-- JWT access/refresh token creation and validation
  |-- OTP generation, hashing and email delivery
  v
MongoDB Atlas
  |-- users: password hash, verification state, profile
  |-- sessions: user ID, refresh-token digest, expiry
```

## Requirements

- Python 3.10+
- MongoDB Atlas or a local MongoDB instance
- Redis 5+ (required for shared authentication rate limiting)
- Gmail App Password if you want real OTP and password-reset email delivery

## Local setup

1. Clone the repository and enter the project directory.
2. Create and activate a virtual environment.
3. Install dependencies:

   ```bash
   python -m venv .venv
   # Windows PowerShell
   .venv\\Scripts\\Activate.ps1
   # macOS/Linux
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

4. Copy `.env.example` to `.env` and fill in your own values.
5. Start Redis locally (or configure a managed Redis URL) and set `REDIS_URL` in `.env`.
6. Start the server:

   ```bash
   uvicorn main:app --reload
   ```

7. Open http://127.0.0.1:8000. API documentation is at http://127.0.0.1:8000/docs.

The API expects MongoDB to be available by default. For isolated local experiments only, set `ALLOW_MOCK_DB=true`; the in-memory database loses all data when the process stops and must never be used in production.

## Environment variables

| Variable | Purpose |
|---|---|
| `MONGO_URI` | MongoDB connection string |
| `MONGO_TLS` | Require TLS for MongoDB connections (true in production; false for local MongoDB only) |
| `JWT_SECRET` | Long, random signing secret; keep private |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Access-token lifetime (default 15 minutes) |
| `REFRESH_TOKEN_EXPIRE_DAYS` | Refresh-session lifetime (default 7) |
| `OTP_EXPIRE_MINUTES` | OTP lifetime (default 10) |
| `GMAIL_ADDRESS` | Sender Gmail address |
| `GMAIL_APP_PASSWORD` | Gmail App Password (not your normal account password) |
| `ALLOWED_ORIGINS` | Comma-separated trusted browser origins |
| `ALLOW_MOCK_DB` | Explicitly enable disposable in-memory DB for local testing only |
| `REDIS_URL` | Required Redis connection URL for shared rate limits |
| `RATE_LIMIT_MAX` / `RATE_LIMIT_WINDOW_SECONDS` | Redis-backed request limit (default 10 per 60 seconds) |
| `COOKIE_SECURE` | Set `true` in HTTPS production; `false` only for local HTTP development |
| `COOKIE_SAMESITE` | Refresh/CSRF cookie SameSite policy (default `strict`) |
| `FRONTEND_BASE_URL` | Public base URL used in password-reset emails |
| `PASSWORD_RESET_EXPIRE_MINUTES` | One-time reset-link lifetime (default 30 minutes) |

Never commit your real `.env`, database credentials, signing keys or email app password.

## API overview

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/register` | Create an unverified account and send OTP |
| POST | `/api/verify-otp` | Verify email |
| POST | `/api/resend-otp` | Send a replacement OTP |
| POST | `/api/login` | Authenticate and issue tokens |
| POST | `/api/refresh` | Rotate HttpOnly refresh cookie and issue a new access token |
| POST | `/api/logout` | Revoke refresh session and clear auth cookies |
| POST | `/api/password/forgot` | Request a password-reset email (generic response prevents account enumeration) |
| POST | `/api/password/reset` | Consume a one-time reset token and update password |
| GET | `/api/me` | Get the current user's profile |
| PUT | `/api/me/password` | Change password and revoke sessions |
| GET | `/api/admin/users` | Admin-only paginated user list |
| GET | `/health` | Database health check |

## Security notes

- Passwords are stored as bcrypt hashes; password reset links are random, one-time, hashed at rest, and expire after a configurable period.
- OTPs use cryptographically secure generation and keyed digests.
- Refresh tokens are stored as SHA-256 digests in MongoDB and are never returned to browser JavaScript. They are sent only in an HttpOnly, Secure-in-production, SameSite cookie scoped to `/api`.
- The readable CSRF cookie is scoped to the site root; refresh and logout require its matching `X-CSRF-Token` header and an allowed request origin. Keep the frontend and API on the same site.
- Access tokens are short-lived and held in page memory by the bundled browser UI, not Web Storage.
- Redis is mandatory at startup. Rate limits use an atomic Redis script and fail closed with HTTP 503 if Redis is unavailable; no per-process fallback is used.
- Set `COOKIE_SECURE=true` and deploy behind HTTPS in production. The example uses true; set it to false only for local HTTP development.
- Set `MONGO_TLS=true` for production MongoDB connections; the local example explicitly disables TLS only for localhost.
- Browser HTML pages use a per-response CSP nonce for inline scripts; avoid adding inline event handlers or weakening `script-src`.
- Admin responses serialize only explicitly approved profile fields. OTP digests, password hashes, token versions and internal account flags are not returned.
- Registration and OTP endpoints use generic responses, pending account details cannot be overwritten by re-registration, and OTP attempt counters are updated conditionally.
- Password-reset and email-verification values are kept in URL fragments and removed from browser history after page load. API responses are marked `no-store` and referrer headers are disabled.
- Configure `ALLOWED_ORIGINS` narrowly. Use HTTPS, least-privilege MongoDB credentials, network restrictions, and a managed secrets store.
- Password reset requests always return the same message whether or not the email exists.
- Login currently supports email addresses. Admin provisioning must be explicit and audited; never trust client-supplied admin status.
- Previously committed secrets may remain in Git history. Rotate them immediately; deleting `.env` does not revoke old credentials or erase historical commits. A history rewrite is still required after rotation, including coordination with forks and all collaborators.

## Tests

Install the project dependencies and run (CI includes MongoDB-mocked API integration tests and a fake Redis limiter):

```bash
pytest -q
```

## Production checklist

- [ ] Use a strong, unique `JWT_SECRET` from a secrets manager.
- [ ] Use MongoDB with authentication, least-privilege credentials and network restrictions.
- [ ] Set trusted `ALLOWED_ORIGINS` and deploy behind HTTPS.
- [ ] Configure email delivery and monitor failures.
- [x] Replace in-memory rate limiting with shared Redis-backed limits.
- [x] Use HttpOnly refresh cookies and CSRF protection for browser sessions.
- [x] Add integration tests for registration, OTP, login, refresh, logout and password reset.
- [ ] Configure an explicit, audited admin provisioning process.
- [ ] Rotate every credential that was ever committed, then rewrite Git history to remove the old blobs.
- [ ] Enable branch protection / required reviews on `main`.
- [ ] Review live MongoDB, Gmail and deployment logs for suspicious use of previously exposed credentials.
