# Secure Authentication Starter

A FastAPI + MongoDB authentication starter with a responsive HTML/CSS/JavaScript interface.

## Features

- Email registration with six-digit OTP verification.
- Password hashing with bcrypt via Passlib.
- JWT access and refresh tokens with explicit token-type checks.
- Refresh-token rotation and revocable sessions.
- Refresh-token digests stored in MongoDB rather than raw tokens.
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
- Gmail App Password if you want real OTP email delivery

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
5. Start the server:

   ```bash
   uvicorn main:app --reload
   ```

6. Open http://127.0.0.1:8000. API documentation is at http://127.0.0.1:8000/docs.

The API expects MongoDB to be available by default. For isolated local experiments only, set `ALLOW_MOCK_DB=true`; the in-memory database loses all data when the process stops and must never be used in production.

## Environment variables

| Variable | Purpose |
|---|---|
| `MONGO_URI` | MongoDB connection string |
| `JWT_SECRET` | Long, random signing secret; keep private |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Access-token lifetime (default 15 minutes) |
| `REFRESH_TOKEN_EXPIRE_DAYS` | Refresh-session lifetime (default 7) |
| `OTP_EXPIRE_MINUTES` | OTP lifetime (default 10) |
| `GMAIL_ADDRESS` | Sender Gmail address |
| `GMAIL_APP_PASSWORD` | Gmail App Password (not your normal account password) |
| `ALLOWED_ORIGINS` | Comma-separated trusted browser origins |
| `ALLOW_MOCK_DB` | Explicitly enable disposable in-memory DB for local testing only |

Never commit your real `.env`, database credentials, signing keys or email app password.

## API overview

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/register` | Create an unverified account and send OTP |
| POST | `/api/verify-otp` | Verify email |
| POST | `/api/resend-otp` | Send a replacement OTP |
| POST | `/api/login` | Authenticate and issue tokens |
| POST | `/api/refresh` | Issue a new access token |
| POST | `/api/logout` | Revoke refresh session |
| GET | `/api/me` | Get the current user's profile |
| PUT | `/api/me/password` | Change password and revoke sessions |
| GET | `/api/admin/users` | Admin-only paginated user list |
| GET | `/health` | Database health check |

## Security notes

- Passwords are never stored in plaintext; bcrypt hashes are stored instead.
- OTPs are generated with a cryptographically secure random generator and stored as keyed digests.
- Refresh tokens are stored as SHA-256 digests and can be revoked.
- Access and refresh JWTs have distinct `type` claims; protected routes require access tokens.
- Configure `ALLOWED_ORIGINS` narrowly for your deployment.
- Use HTTPS in production. The current browser implementation stores access and refresh tokens in `sessionStorage`; this is more exposed to XSS than an HttpOnly refresh cookie, so move refresh-token handling to an HttpOnly, Secure, SameSite cookie before production.
- The current browser UI keeps bearer tokens in session storage. This limits persistence after the browser session but does not protect tokens from JavaScript running through an XSS vulnerability. For a production deployment, prefer an HttpOnly, Secure, SameSite refresh cookie and a short-lived access token kept in memory.
- Login currently supports email addresses; username registration and password-reset flows are not implemented yet.
- Access tokens include a token-version claim, allowing password changes to invalidate already-issued access tokens as well as refresh sessions.
- The in-process rate limiter is per worker and resets on restart. Use a shared store such as Redis for multi-worker or multi-instance deployments.
- Review the admin bootstrap process before production; do not make a user an admin based only on client input.

## Tests

Install the project dependencies and run:

```bash
pytest -q
```

## Production checklist

- [ ] Use a strong, unique `JWT_SECRET` from a secrets manager.
- [ ] Use MongoDB with authentication, least-privilege credentials and network restrictions.
- [ ] Set trusted `ALLOWED_ORIGINS` and deploy behind HTTPS.
- [ ] Configure email delivery and monitor failures.
- [ ] Replace in-memory rate limiting with a shared rate limiter.
- [ ] Use HttpOnly refresh cookies and CSRF protection for browser sessions.
- [ ] Add integration tests for registration, OTP, login, refresh, logout and password changes.
- [ ] Configure an explicit, audited admin provisioning process.
