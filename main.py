"""
FastAPI backend for Login / Register UI
MongoDB Atlas · JWT Auth · bcrypt hashing · rate limiting · input validation
"""

from fastapi import FastAPI, HTTPException, Depends, Request, Response, BackgroundTasks, status, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.responses import JSONResponse, FileResponse, HTMLResponse
from pathlib import Path

from pydantic import BaseModel, EmailStr, field_validator
from pymongo import MongoClient, ASCENDING
from pymongo.errors import DuplicateKeyError, ConnectionFailure

from passlib.context import CryptContext
import jwt
from jwt import InvalidTokenError
from datetime import datetime, timedelta, timezone

import os
import re
import time
import secrets
import hashlib
import hmac
import smtplib
import logging
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Optional
from html import escape as html_escape
from redis import Redis
from redis.exceptions import RedisError

from dotenv import load_dotenv
load_dotenv()


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
)
logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────
# Config  (move secrets to .env in production)
# ─────────────────────────────────────────────
MONGO_URI = os.getenv("MONGO_URI")
if not MONGO_URI:
    raise RuntimeError(
        "MONGO_URI environment variable is not set. Add it to your .env file."
    )
DB_NAME        = "userdata"
USERS_COL      = "users"
SESSIONS_COL   = "sessions"

SECRET_KEY     = os.getenv("JWT_SECRET")
if not SECRET_KEY:
    raise RuntimeError(
        "JWT_SECRET environment variable is not set. Add it to your .env file."
    )
if len(SECRET_KEY.encode("utf-8")) < 32:
    raise RuntimeError("JWT_SECRET must contain at least 32 bytes. Generate a new random secret.")
ALGORITHM      = "HS256"
ACCESS_EXPIRE  = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", 15))    # 15 minutes
REFRESH_EXPIRE = int(os.getenv("REFRESH_TOKEN_EXPIRE_DAYS",   7))     # 7 days

REDIS_URL = os.getenv("REDIS_URL")
if not REDIS_URL:
    raise RuntimeError("REDIS_URL is required. Configure a shared Redis instance for rate limiting.")
RATE_LIMIT_MAX = int(os.getenv("RATE_LIMIT_MAX", "10"))
RATE_LIMIT_WINDOW = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))
REFRESH_COOKIE_NAME = "refresh_token"
CSRF_COOKIE_NAME = "csrf_token"
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "true").lower() == "true"
COOKIE_SAMESITE = os.getenv("COOKIE_SAMESITE", "strict").lower()
if COOKIE_SAMESITE not in {"strict", "lax", "none"}:
    raise RuntimeError("COOKIE_SAMESITE must be strict, lax, or none.")
if COOKIE_SAMESITE == "none" and not COOKIE_SECURE:
    raise RuntimeError("SameSite=None cookies require COOKIE_SECURE=true.")
FRONTEND_BASE_URL = os.getenv("FRONTEND_BASE_URL", "http://localhost:8000").rstrip("/")
if not FRONTEND_BASE_URL.startswith(("https://", "http://localhost", "http://127.0.0.1")):
    raise RuntimeError("FRONTEND_BASE_URL must use HTTPS outside local development.")
PASSWORD_RESET_EXPIRE_MINUTES = int(os.getenv("PASSWORD_RESET_EXPIRE_MINUTES", "30"))

# ─────────────────────────────────────────────
# Gmail SMTP (App Password) + OTP config
# ─────────────────────────────────────────────
GMAIL_ADDRESS       = os.getenv("GMAIL_ADDRESS")          # e.g. yourname@gmail.com
GMAIL_APP_PASSWORD  = os.getenv("GMAIL_APP_PASSWORD")     # 16-char App Password (no spaces)
SMTP_HOST           = "smtp.gmail.com"
SMTP_PORT           = 465                                     # SSL

OTP_LENGTH          = 6
OTP_EXPIRE_MINUTES   = int(os.getenv("OTP_EXPIRE_MINUTES", 10))
OTP_MAX_ATTEMPTS    = 5     # wrong-code attempts before the OTP is invalidated
OTP_RESEND_COOLDOWN = 45    # seconds between resend requests


def generate_otp() -> str:
    return f"{secrets.randbelow(10 ** OTP_LENGTH):0{OTP_LENGTH}d}"

def hash_otp(otp: str) -> str:
    # A keyed digest prevents database-only attackers from cheaply guessing a 6-digit OTP.
    return hmac.new(SECRET_KEY.encode('utf-8'), otp.encode('utf-8'), hashlib.sha256).hexdigest()

def send_otp_email(to_email: str, fullname: str, otp: str):
    if not GMAIL_ADDRESS or not GMAIL_APP_PASSWORD:
        logger.warning("GMAIL_ADDRESS / GMAIL_APP_PASSWORD not configured — skipping email dispatch")
        return

    msg = MIMEMultipart("alternative")
    msg["Subject"] = "Your verification code"
    msg["From"]    = GMAIL_ADDRESS
    msg["To"]      = to_email

    text_body = (
        f"Hi {fullname},\n\n"
        f"Your verification code is: {otp}\n"
        f"This code expires in {OTP_EXPIRE_MINUTES} minutes.\n\n"
        f"If you didn't request this, you can safely ignore this email."
    )
    html_body = f"""\
<div style="font-family:Arial,sans-serif;max-width:420px;margin:0 auto;">
  <h2 style="margin-bottom:0;">Verify your email</h2>
  <p>Hi {fullname},</p>
  <p>Your verification code is:</p>
  <div style="font-size:32px;font-weight:700;letter-spacing:6px;
              background:#f2f2f2;padding:16px 0;text-align:center;
              border-radius:10px;">{otp}</div>
  <p style="color:#666;font-size:13px;">
    This code expires in {OTP_EXPIRE_MINUTES} minutes. If you didn't request this,
    you can safely ignore this email.
  </p>
</div>
"""
    msg.attach(MIMEText(text_body, "plain"))
    msg.attach(MIMEText(html_body, "html"))

    try:
        with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=10) as server:
            server.login(GMAIL_ADDRESS, GMAIL_APP_PASSWORD)
            server.sendmail(GMAIL_ADDRESS, to_email, msg.as_string())
        logger.info("OTP email dispatched")
    except Exception as exc:
        logger.error("OTP email delivery failed (%s)", type(exc).__name__)
        if getattr(app.state, "db_is_mock", False):
            logger.warning("SMTP failed, but mock database fallback is active — ignoring SMTP error.")
        else:
            raise HTTPException(
                status_code=502,
                detail="Failed to send verification email. Please try again later."
            )


def send_password_reset_email(to_email: str, fullname: str, reset_token: str) -> None:
    if not GMAIL_ADDRESS or not GMAIL_APP_PASSWORD:
        logger.warning("Password reset email is not configured")
        return
    reset_url = f"{FRONTEND_BASE_URL}/login.html#reset_token={reset_token}"
    safe_name = html_escape(fullname)
    msg = MIMEMultipart("alternative")
    msg["Subject"] = "Reset your password"
    msg["From"] = GMAIL_ADDRESS
    msg["To"] = to_email
    msg.attach(MIMEText(
        f"Hi {fullname},\n\nUse this link within {PASSWORD_RESET_EXPIRE_MINUTES} minutes to reset your password:\n{reset_url}\n\nIf you did not request this, ignore this email.",
        "plain",
    ))
    msg.attach(MIMEText(
        f'<p>Hi {safe_name},</p><p><a href="{reset_url}">Reset your password</a></p><p>This link expires in {PASSWORD_RESET_EXPIRE_MINUTES} minutes. If you did not request this, ignore this email.</p>',
        "html",
    ))
    with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=10) as server:
        server.login(GMAIL_ADDRESS, GMAIL_APP_PASSWORD)
        server.sendmail(GMAIL_ADDRESS, to_email, msg.as_string())


def deliver_otp_email(to_email: str, fullname: str, otp: str) -> None:
    try:
        send_otp_email(to_email, fullname, otp)
    except Exception as exc:
        logger.warning("OTP email delivery failed (%s)", type(exc).__name__)


def deliver_password_reset_email(to_email: str, fullname: str, reset_token: str) -> None:
    try:
        send_password_reset_email(to_email, fullname, reset_token)
    except Exception as exc:
        logger.warning("Password reset email delivery failed (%s)", type(exc).__name__)


# ─────────────────────────────────────────────
# App & CORS
# ─────────────────────────────────────────────
app = FastAPI(
    title="Auth API",
    description="Register / Login / Token refresh for the glass-card UI",
    version="1.0.0",
)

ALLOWED_ORIGINS = [origin.strip().rstrip("/") for origin in os.getenv("ALLOWED_ORIGINS", "http://localhost:8000,http://127.0.0.1:8000").split(",") if origin.strip()]

@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    request.state.csp_nonce = secrets.token_urlsafe(18)
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    nonce = getattr(request.state, "csp_nonce", "")
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; "
        "form-action 'self'; script-src 'self' 'nonce-" + nonce + "'; script-src-attr 'none'; "
        "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data:; "
        "connect-src 'self'; upgrade-insecure-requests"
    )
    if request.url.scheme == "https" or COOKIE_SECURE:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
    return response

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-CSRF-Token"],
)


# ─────────────────────────────────────────────
# Database Mocking for offline / local-only fallback
# ─────────────────────────────────────────────
class MockCursor:
    def __init__(self, data):
        self.data = list(data)

    def sort(self, key, direction=1):
        self.data.sort(key=lambda x: x.get(key, datetime.min), reverse=(direction == -1))
        return self

    def skip(self, n):
        self.data = self.data[n:]
        return self

    def limit(self, n):
        self.data = self.data[:n]
        return self

    def __iter__(self):
        return iter(self.data)

class MockCollection:
    def __init__(self, name):
        self.name = name
        self.documents = {}

    def create_index(self, *args, **kwargs):
        pass

    def find_one(self, filter, projection=None):
        for doc in self.documents.values():
            match = True
            for k, v in filter.items():
                if k == "_id":
                    if doc.get("_id") != v:
                        match = False
                        break
                elif k == "email":
                    if doc.get("email") != v:
                        match = False
                        break
                elif k == "username":
                    if doc.get("username") != v:
                        match = False
                        break
                elif k == "token":
                    if doc.get("token") != v:
                        match = False
                        break
                else:
                    if doc.get(k) != v:
                        match = False
                        break
            if match:
                res = doc.copy()
                if projection:
                    for pk, pv in projection.items():
                        if pv == 0 and pk in res:
                            del res[pk]
                return res
        return None

    def insert_one(self, document):
        if self.name == "users":
            email = document.get("email")
            if email:
                for doc in self.documents.values():
                    if doc.get("email") == email:
                        from pymongo.errors import DuplicateKeyError
                        raise DuplicateKeyError("Duplicate email")
        
        doc_id = document.get("_id")
        if not doc_id:
            from bson import ObjectId
            doc_id = str(ObjectId())
            document["_id"] = doc_id
        self.documents[doc_id] = document.copy()
        return type('InsertOneResult', (object,), {'inserted_id': doc_id})()

    def update_one(self, filter, update):
        doc = self.find_one(filter)
        if not doc:
            return type('UpdateResult', (object,), {'matched_count': 0, 'modified_count': 0})()
        
        doc_id = doc["_id"]
        actual_doc = self.documents[doc_id]
        
        if "$set" in update:
            for k, v in update["$set"].items():
                if "." in k:
                    parts = k.split(".")
                    temp = actual_doc
                    for part in parts[:-1]:
                        if part not in temp:
                            temp[part] = {}
                        temp = temp[part]
                    temp[parts[-1]] = v
                else:
                    actual_doc[k] = v
        
        if "$unset" in update:
            for k in update["$unset"]:
                if "." in k:
                    parts = k.split(".")
                    temp = actual_doc
                    for part in parts[:-1]:
                        temp = temp.get(part, {})
                        if not isinstance(temp, dict):
                            break
                    else:
                        temp.pop(parts[-1], None)
                else:
                    actual_doc.pop(k, None)

        if "$inc" in update:
            for k, v in update["$inc"].items():
                if "." in k:
                    parts = k.split(".")
                    temp = actual_doc
                    for part in parts[:-1]:
                        if part not in temp:
                            temp[part] = {}
                        temp = temp[part]
                    temp[parts[-1]] = temp.get(parts[-1], 0) + v
                else:
                    actual_doc[k] = actual_doc.get(k, 0) + v
                    
        return type('UpdateResult', (object,), {'matched_count': 1, 'modified_count': 1})()

    def delete_one(self, filter):
        doc = self.find_one(filter)
        if doc:
            del self.documents[doc["_id"]]
            return type('DeleteResult', (object,), {'deleted_count': 1})()
        return type('DeleteResult', (object,), {'deleted_count': 0})()

    def find_one_and_delete(self, filter):
        doc = self.find_one(filter)
        if not doc:
            return None
        self.documents.pop(doc["_id"], None)
        return doc

    def delete_many(self, filter):
        to_delete = []
        for doc in self.documents.values():
            match = True
            for k, v in filter.items():
                if doc.get(k) != v:
                    match = False
                    break
            if match:
                to_delete.append(doc["_id"])
        for doc_id in to_delete:
            del self.documents[doc_id]
        return type('DeleteResult', (object,), {'deleted_count': len(to_delete)})()

    def count_documents(self, filter):
        count = 0
        for doc in self.documents.values():
            match = True
            for k, v in filter.items():
                if doc.get(k) != v:
                    match = False
                    break
            if match:                count += 1
        return count

    def find(self, filter, projection=None):
        matched = []
        for doc in self.documents.values():
            match = True
            for k, v in filter.items():
                if doc.get(k) != v:
                    match = False
                    break
            if match:
                res = doc.copy()
                if projection:
                    for pk, pv in projection.items():
                        if pv == 0 and pk in res:
                            del res[pk]
                matched.append(res)
        return MockCursor(matched)

class MockDatabase:
    def __init__(self):
        self.collections = {}
        self.client = type('MockClient', (object,), {
            'admin': type('MockAdmin', (object,), {
                'command': lambda self, cmd: {"ok": 1.0}
            })()
        })()

    def __getitem__(self, name):
        if name not in self.collections:
            self.collections[name] = MockCollection(name)
        return self.collections[name]


# ─────────────────────────────────────────────
# Database
# ─────────────────────────────────────────────
def get_db():
    return app.state.db


def render_html_page(filename: str, request: Request) -> HTMLResponse:
    nonce = request.state.csp_nonce
    html = Path(filename).read_text(encoding="utf-8")
    # Nonce only executable inline scripts; same-origin external scripts use 'self'.
    html = re.sub(
        r"<script(?![^>]*\bsrc=)([^>]*)>",
        lambda match: f'<script nonce="{nonce}"{match.group(1)}>',
        html,
        flags=re.IGNORECASE,
    )
    return HTMLResponse(content=html)


@app.on_event("startup")
def startup():
    # Rate limiting is shared across workers and instances. Do not silently fall back.
    redis_client = Redis.from_url(REDIS_URL, decode_responses=True, socket_connect_timeout=3, socket_timeout=3)
    try:
        redis_client.ping()
    except RedisError as exc:
        raise RuntimeError("Redis is required for authentication rate limiting. Check REDIS_URL.") from exc
    app.state.redis = redis_client

    try:
        client = MongoClient(
            MONGO_URI,
            serverSelectionTimeoutMS=2000,
            tls=os.getenv("MONGO_TLS", "true").lower() == "true",
            tlsAllowInvalidCertificates=False,
        )
        client.admin.command("ping")          # verify connection
        db = client[DB_NAME]

        # Ensure indexes
        db[USERS_COL].create_index([("email", ASCENDING)], unique=True)
        db[USERS_COL].create_index([("username", ASCENDING)], unique=True, sparse=True)
        db[SESSIONS_COL].create_index([("user_id", ASCENDING)])
        db[SESSIONS_COL].create_index([("token_hash", ASCENDING)], unique=True, sparse=True)
        db[SESSIONS_COL].create_index(
            [("expires_at", ASCENDING)], expireAfterSeconds=0
        )
        db["password_resets"].create_index([("token_hash", ASCENDING)], unique=True)
        db["password_resets"].create_index([("expires_at", ASCENDING)], expireAfterSeconds=0)

        app.state.db = db
        app.state.db_is_mock = False
        logger.info("Connected to MongoDB Atlas  db=%s", DB_NAME)
    except Exception as exc:
        if os.getenv("ALLOW_MOCK_DB", "false").lower() != "true":
            logger.error("MongoDB connection failed (%s); refusing to start without persistent storage", type(exc).__name__)
            raise RuntimeError("MongoDB is unavailable. Configure MONGO_URI or explicitly set ALLOW_MOCK_DB=true for local-only development.") from exc
        logger.warning("MongoDB connection failed (%s); using explicitly enabled in-memory development database", type(exc).__name__)
        app.state.db = MockDatabase()
        app.state.db_is_mock = True


# ─────────────────────────────────────────────
# Security helpers
# ─────────────────────────────────────────────
pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")
bearer  = HTTPBearer(auto_error=False)

PASSWORD_PATTERN = re.compile(
    r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,72}$"
)

def hash_password(plain: str) -> str:
    return pwd_ctx.hash(plain)

def verify_password(plain: str, hashed: str) -> bool:
    return pwd_ctx.verify(plain, hashed)

def create_token(data: dict, expires_delta: timedelta) -> str:
    payload = data.copy()
    payload["exp"] = datetime.now(timezone.utc) + expires_delta
    payload["iat"] = datetime.now(timezone.utc)
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

def decode_token(token: str) -> dict:
    return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])


def hash_token(token: str) -> str:
    """Store only a one-way digest of refresh tokens in the database."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

def rate_check(key: str):
    """Enforce a shared fixed-window limit with Redis; fail closed if Redis is unavailable."""
    redis_client = getattr(app.state, "redis", None)
    if redis_client is None:
        raise HTTPException(status_code=503, detail="Rate limiting service is unavailable")
    # Hash identifiers so email addresses/IPs are not stored in Redis key names.
    redis_key = "auth-rate:" + hashlib.sha256(key.encode("utf-8")).hexdigest()
    script = """
    local count = redis.call('INCR', KEYS[1])
    if count == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
    return count
    """
    try:
        count = int(redis_client.eval(script, 1, redis_key, RATE_LIMIT_WINDOW))
    except RedisError:
        logger.error("Redis rate limiter unavailable")
        raise HTTPException(status_code=503, detail="Rate limiting service is temporarily unavailable")
    if count > RATE_LIMIT_MAX:
        raise HTTPException(status_code=429, detail="Too many requests. Please wait and try again.")

def redis_set_once(key: str, ttl_seconds: int) -> bool:
    """Atomically acquire a short-lived Redis cooldown without exposing identifiers."""
    redis_client = getattr(app.state, "redis", None)
    if redis_client is None:
        raise HTTPException(status_code=503, detail="Rate limiting service is unavailable")
    redis_key = "auth-once:" + hashlib.sha256(key.encode("utf-8")).hexdigest()
    try:
        return bool(redis_client.set(redis_key, "1", nx=True, ex=ttl_seconds))
    except RedisError:
        logger.error("Redis cooldown service unavailable")
        raise HTTPException(status_code=503, detail="Rate limiting service is temporarily unavailable")


def set_refresh_cookie(response: Response, refresh_token: str) -> str:
    csrf_token = secrets.token_urlsafe(32)
    response.set_cookie(
        key=REFRESH_COOKIE_NAME, value=refresh_token,
        max_age=REFRESH_EXPIRE * 24 * 60 * 60, httponly=True,
        secure=COOKIE_SECURE, samesite=COOKIE_SAMESITE, path="/api",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME, value=csrf_token,
        max_age=REFRESH_EXPIRE * 24 * 60 * 60, httponly=False,
        secure=COOKIE_SECURE, samesite=COOKIE_SAMESITE, path="/",
    )
    return csrf_token


def clear_auth_cookies(response: Response) -> None:
    response.delete_cookie(REFRESH_COOKIE_NAME, path="/api", secure=COOKIE_SECURE, httponly=True, samesite=COOKIE_SAMESITE)
    response.delete_cookie(CSRF_COOKIE_NAME, path="/", secure=COOKIE_SECURE, httponly=False, samesite=COOKIE_SAMESITE)


def validate_csrf(request: Request) -> None:
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME, "")
    header_token = request.headers.get("X-CSRF-Token", "")
    if not cookie_token or not header_token or not hmac.compare_digest(cookie_token, header_token):
        raise HTTPException(status_code=403, detail="CSRF validation failed")
    origin = request.headers.get("Origin")
    if origin and origin.rstrip("/") not in ALLOWED_ORIGINS:
        raise HTTPException(status_code=403, detail="Untrusted request origin")


def validate_request_origin(request: Request) -> None:
    origin = request.headers.get("Origin")
    if origin and origin.rstrip("/") not in ALLOWED_ORIGINS:
        raise HTTPException(status_code=403, detail="Untrusted request origin")

async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer),
    db=Depends(get_db),
):
    if not credentials:
        raise HTTPException(status_code=401, detail="Not authenticated")
    try:
        payload = decode_token(credentials.credentials)
        user_id: str = payload.get("sub")
        if payload.get("type") != "access" or not user_id:
            raise HTTPException(status_code=401, detail="Invalid access token")
    except InvalidTokenError:
        raise HTTPException(status_code=401, detail="Token invalid or expired")

    user = db[USERS_COL].find_one({"_id": user_id}, {"password_hash": 0})
    if not user or not user.get("is_active", True):
        raise HTTPException(status_code=401, detail="User not found or inactive")
    if payload.get("ver", 0) != user.get("token_version", 0):
        raise HTTPException(status_code=401, detail="Session has been revoked")
    return user


# ─────────────────────────────────────────────
# Pydantic models
# ─────────────────────────────────────────────
class RegisterRequest(BaseModel):
    fullname: str
    email: EmailStr
    password: str

    @field_validator("fullname")
    @classmethod
    def fullname_check(cls, v: str) -> str:
        v = v.strip()
        if len(v) < 2:
            raise ValueError("Full name must be at least 2 characters")
        if len(v) > 80:
            raise ValueError("Full name must be under 80 characters")
        if not re.match(r"^[A-Za-z\u00C0-\u024F .'\-]+$", v):
            raise ValueError("Full name contains invalid characters")
        return v

    @field_validator("password")
    @classmethod
    def password_strength(cls, v: str) -> str:
        if len(v.encode("utf-8")) > 72 or not PASSWORD_PATTERN.match(v):
            raise ValueError(
                "Password must be 8-72 characters and include "
                "uppercase, lowercase, a digit, and a special character"
            )
        return v


class LoginRequest(BaseModel):
    identifier: str          # email address
    password: str

    @field_validator("identifier")
    @classmethod
    def identifier_check(cls, v: str) -> str:
        v = v.strip()
        if len(v) < 3 or len(v) > 254:
            raise ValueError("Identifier length out of range")
        return v


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirm(BaseModel):
    token: str
    new_password: str

    @field_validator("new_password")
    @classmethod
    def reset_password_strength(cls, v: str) -> str:
        if len(v.encode("utf-8")) > 72 or not PASSWORD_PATTERN.match(v):
            raise ValueError("Password must be 8-72 characters and include uppercase, lowercase, a digit, and a special character")
        return v


class VerifyOtpRequest(BaseModel):
    email: EmailStr
    otp: str

    @field_validator("otp")
    @classmethod
    def otp_check(cls, v: str) -> str:
        v = v.strip()
        if not re.match(r"^\d{6}$", v):
            raise ValueError("Code must be exactly 6 digits")
        return v

class ResendOtpRequest(BaseModel):
    email: EmailStr

class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str

    @field_validator("new_password")
    @classmethod
    def new_pass_strength(cls, v: str) -> str:
        if len(v.encode("utf-8")) > 72 or not PASSWORD_PATTERN.match(v):
            raise ValueError(
                "New password must be 8-72 characters and include "
                "uppercase, lowercase, a digit, and a special character"
            )
        return v


# ─────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────

@app.get("/", tags=["frontend"])
def root(request: Request):
    return render_html_page("login.html", request)

@app.get("/login.html", tags=["frontend"])
def login_page(request: Request):
    return render_html_page("login.html", request)

@app.get("/register.html", tags=["frontend"])
def register_page(request: Request):
    return render_html_page("register.html", request)

@app.get("/app.js", tags=["frontend"])
def get_js():
    return FileResponse("app.js")

@app.get("/style.css", tags=["frontend"])
def get_css():
    return FileResponse("style.css")



@app.get("/health", tags=["health"])
def health(db=Depends(get_db)):
    try:
        db.client.admin.command("ping")
        return {"status": "ok", "database": "connected"}
    except Exception:
        raise HTTPException(status_code=503, detail="Database unreachable")


# ── Register ──────────────────────────────────
@app.post("/api/register", status_code=202, tags=["auth"])
def register(payload: RegisterRequest, request: Request, background_tasks: BackgroundTasks, db=Depends(get_db)):
    client_ip = request.client.host
    rate_check(f"register:{client_ip}")

    email = payload.email.lower().strip()
    rate_check(f"register-email:{email}")
    existing = db[USERS_COL].find_one({"email": email})

    # Never let a second registration overwrite a pending account's password,
    # name, or verification code. All account states receive the same response.
    if not existing:
        from bson import ObjectId

        now = datetime.now(timezone.utc)
        otp = generate_otp()
        user_id = str(ObjectId())
        user_doc = {
            "_id": user_id,
            "fullname": payload.fullname.strip(),
            "email": email,
            "password_hash": hash_password(payload.password),
            "is_active": True,
            "is_verified": False,
            "is_admin": False,
            "token_version": 0,
            "otp": {
                "otp_hash": hash_otp(otp),
                "expires_at": now + timedelta(minutes=OTP_EXPIRE_MINUTES),
                "attempts": 0,
                "last_sent_at": now,
            },
            "created_at": now,
            "updated_at": now,
            "last_login": None,
            "login_count": 0,
        }
        try:
            db[USERS_COL].insert_one(user_doc)
            redis_set_once(f"otp-resend:{email}", OTP_RESEND_COOLDOWN)
            background_tasks.add_task(deliver_otp_email, email, payload.fullname.strip(), otp)
        except DuplicateKeyError:
            # A concurrent registration won the unique-email race. Do not reveal it.
            pass

    logger.info("Registration request processed")
    return {
        "message": "If this address can be registered, verification instructions will be sent."
    }


@app.post("/api/verify-otp", tags=["auth"])
def verify_otp(payload: VerifyOtpRequest, request: Request, db=Depends(get_db)):
    rate_check(f"verify-otp:{request.client.host}")
    email = payload.email.lower().strip()
    rate_check(f"verify-email:{email}")
    user = db[USERS_COL].find_one({"email": email})
    now = datetime.now(timezone.utc)

    # Identical response for unknown, already-verified, expired, locked, and wrong codes.
    invalid = HTTPException(status_code=400, detail="Invalid or expired verification code.")
    if not user or user.get("is_verified"):
        raise invalid
    otp_doc = user.get("otp") or {}
    expires_at = otp_doc.get("expires_at")
    if not expires_at:
        raise invalid
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= now or otp_doc.get("attempts", 0) >= OTP_MAX_ATTEMPTS:
        raise invalid

    supplied_hash = hash_otp(payload.otp)
    if not hmac.compare_digest(supplied_hash, otp_doc.get("otp_hash", "")):
        # MongoDB's conditional increment makes the attempt ceiling safe under concurrency.
        db[USERS_COL].update_one(
            {
                "_id": user["_id"],
                "is_verified": False,
                "otp.otp_hash": otp_doc.get("otp_hash"),
                "otp.expires_at": {"$gt": now},
                "otp.attempts": {"$lt": OTP_MAX_ATTEMPTS},
            },
            {"$inc": {"otp.attempts": 1}},
        )
        raise invalid

    verified = db[USERS_COL].update_one(
        {
            "_id": user["_id"],
            "is_verified": False,
            "otp.otp_hash": supplied_hash,
            "otp.expires_at": {"$gt": now},
            "otp.attempts": {"$lt": OTP_MAX_ATTEMPTS},
        },
        {
            "$set": {"is_verified": True, "updated_at": now},
            "$unset": {"otp": ""},
        },
    )
    if verified.modified_count != 1:
        raise invalid

    logger.info("Email verification completed")
    return {"message": "Email verified successfully. You can now sign in."}


@app.post("/api/resend-otp", tags=["auth"])
def resend_otp(payload: ResendOtpRequest, request: Request, background_tasks: BackgroundTasks, db=Depends(get_db)):
    email = payload.email.lower().strip()
    rate_check(f"resend-otp:{request.client.host}")
    rate_check(f"resend-email:{email}")

    # Acquire cooldown atomically, even for unknown addresses, to reduce enumeration timing.
    cooldown_acquired = redis_set_once(f"otp-resend:{email}", OTP_RESEND_COOLDOWN)
    user = db[USERS_COL].find_one({"email": email})
    if cooldown_acquired and user and not user.get("is_verified") and user.get("is_active", True):
        otp = generate_otp()
        now = datetime.now(timezone.utc)
        changed = db[USERS_COL].update_one(
            {"_id": user["_id"], "is_verified": False},
            {"$set": {"otp": {
                "otp_hash": hash_otp(otp),
                "expires_at": now + timedelta(minutes=OTP_EXPIRE_MINUTES),
                "attempts": 0,
                "last_sent_at": now,
            }}},
        )
        if changed.modified_count == 1:
            background_tasks.add_task(deliver_otp_email, email, user.get("fullname", "there"), otp)

    return {"message": "If a pending registration exists, a verification code will be sent when available."}


@app.post("/api/login", tags=["auth"])
def login(payload: LoginRequest, request: Request, response: Response, db=Depends(get_db)):
    validate_request_origin(request)
    client_ip = request.client.host
    rate_check(f"login:{client_ip}")
    identifier = payload.identifier.strip()
    rate_check(f"login-identifier:{identifier.lower()}")
    query = {"email": identifier.lower()} if "@" in identifier else {"username": identifier}
    user = db[USERS_COL].find_one(query)
    auth_err = HTTPException(status_code=401, detail="Invalid credentials")
    if not user:
        raise auth_err
    if not user.get("is_active", True):
        raise HTTPException(status_code=403, detail="Account is disabled")
    if not verify_password(payload.password, user["password_hash"]):
        raise auth_err
    if not user.get("is_verified", False):
        raise HTTPException(status_code=403, detail="Please verify your email before signing in")

    user_id = str(user["_id"])
    access_token = create_token(
        {"sub": user_id, "type": "access", "ver": user.get("token_version", 0)},
        timedelta(minutes=ACCESS_EXPIRE),
    )
    refresh_token = create_token(
        {"sub": user_id, "type": "refresh", "ver": user.get("token_version", 0)},
        timedelta(days=REFRESH_EXPIRE),
    )
    now = datetime.now(timezone.utc)
    db[SESSIONS_COL].insert_one({
        "user_id": user_id, "token_hash": hash_token(refresh_token),
        "created_at": now, "expires_at": now + timedelta(days=REFRESH_EXPIRE),
    })
    db[USERS_COL].update_one(
        {"_id": user_id},
        {"$set": {"last_login": now}, "$inc": {"login_count": 1}},
    )
    set_refresh_cookie(response, refresh_token)
    logger.info("Login succeeded")
    return {
        "access_token": access_token,
        "token_type": "bearer",
        "expires_in": ACCESS_EXPIRE * 60,
        "user": {"id": user_id, "fullname": user["fullname"], "email": user["email"]},
    }


@app.post("/api/refresh", tags=["auth"])
def refresh_access_token(request: Request, response: Response, db=Depends(get_db)):
    validate_csrf(request)
    refresh_token = request.cookies.get(REFRESH_COOKIE_NAME)
    if not refresh_token:
        raise HTTPException(status_code=401, detail="Refresh session is missing")
    try:
        data = decode_token(refresh_token)
        if data.get("type") != "refresh":
            raise ValueError("Wrong token type")
        user_id = data["sub"]
    except (InvalidTokenError, ValueError, KeyError):
        clear_auth_cookies(response)
        raise HTTPException(status_code=401, detail="Invalid or expired refresh session")

    token_digest = hash_token(refresh_token)
    session = db[SESSIONS_COL].find_one({"token_hash": token_digest})
    if not session or session.get("user_id") != user_id:
        clear_auth_cookies(response)
        raise HTTPException(status_code=401, detail="Session not found or revoked")
    user = db[USERS_COL].find_one({"_id": user_id})
    if not user or not user.get("is_active", True) or data.get("ver", 0) != user.get("token_version", 0):
        db[SESSIONS_COL].delete_one({"token_hash": token_digest})
        clear_auth_cookies(response)
        raise HTTPException(status_code=401, detail="Session is no longer valid")

    consumed = db[SESSIONS_COL].delete_one({"token_hash": token_digest})
    if consumed.deleted_count != 1:
        clear_auth_cookies(response)
        raise HTTPException(status_code=401, detail="Refresh session has already been used")
    new_access = create_token(
        {"sub": user_id, "type": "access", "ver": user.get("token_version", 0)},
        timedelta(minutes=ACCESS_EXPIRE),
    )
    new_refresh = create_token(
        {"sub": user_id, "type": "refresh", "ver": user.get("token_version", 0)},
        timedelta(days=REFRESH_EXPIRE),
    )
    now = datetime.now(timezone.utc)
    db[SESSIONS_COL].insert_one({
        "user_id": user_id, "token_hash": hash_token(new_refresh),
        "created_at": now, "expires_at": now + timedelta(days=REFRESH_EXPIRE),
    })
    set_refresh_cookie(response, new_refresh)
    return {"access_token": new_access, "token_type": "bearer", "expires_in": ACCESS_EXPIRE * 60}


@app.post("/api/logout", tags=["auth"])
def logout(request: Request, response: Response, current_user=Depends(get_current_user), db=Depends(get_db)):
    validate_csrf(request)
    refresh_token = request.cookies.get(REFRESH_COOKIE_NAME)
    if refresh_token:
        db[SESSIONS_COL].delete_one({
            "token_hash": hash_token(refresh_token),
            "user_id": str(current_user["_id"]),
        })
    clear_auth_cookies(response)
    logger.info("User logged out")
    return {"message": "Logged out successfully"}


@app.post("/api/password/forgot", tags=["auth"])
def request_password_reset(payload: PasswordResetRequest, request: Request, background_tasks: BackgroundTasks, db=Depends(get_db)):
    client_ip = request.client.host
    email = payload.email.lower().strip()
    rate_check(f"password-reset-ip:{client_ip}")
    rate_check(f"password-reset-email:{email}")
    user = db[USERS_COL].find_one({"email": email, "is_verified": True, "is_active": True})
    # Always return the same response to avoid account enumeration.
    if user:
        reset_token = secrets.token_urlsafe(32)
        now = datetime.now(timezone.utc)
        db["password_resets"].insert_one({
            "user_id": str(user["_id"]),
            "token_hash": hash_token(reset_token),
            "created_at": now,
            "expires_at": now + timedelta(minutes=PASSWORD_RESET_EXPIRE_MINUTES),
        })
        background_tasks.add_task(
            deliver_password_reset_email, email, user.get("fullname", "there"), reset_token
        )
    return {"message": "If an account exists for that email, a password reset link will be sent."}


@app.post("/api/password/reset", tags=["auth"])
def confirm_password_reset(payload: PasswordResetConfirm, request: Request, response: Response, db=Depends(get_db)):
    rate_check(f"password-reset-confirm:{request.client.host}")
    if len(payload.token) < 32 or len(payload.token) > 256:
        raise HTTPException(status_code=400, detail="Invalid or expired reset link")
    reset_doc = db["password_resets"].find_one_and_delete({
        "token_hash": hash_token(payload.token),
        "expires_at": {"$gt": datetime.now(timezone.utc)},
    })
    if not reset_doc:
        raise HTTPException(status_code=400, detail="Invalid or expired reset link")
    user_id = reset_doc["user_id"]
    updated = db[USERS_COL].update_one(
        {"_id": user_id, "is_active": True},
        {"$set": {"password_hash": hash_password(payload.new_password), "updated_at": datetime.now(timezone.utc)},
         "$inc": {"token_version": 1}},
    )
    if updated.modified_count != 1:
        raise HTTPException(status_code=400, detail="Invalid or expired reset link")
    db[SESSIONS_COL].delete_many({"user_id": user_id})
    db["password_resets"].delete_many({"user_id": user_id})
    clear_auth_cookies(response)
    return {"message": "Password reset successfully. Please sign in again."}


# ── Get current user profile ──────────────────
@app.get("/api/me", tags=["user"])
def get_me(current_user=Depends(get_current_user)):
    return {
        "id":          str(current_user["_id"]),
        "fullname":    current_user["fullname"],
        "email":       current_user["email"],
        "created_at":  current_user.get("created_at"),
        "last_login":  current_user.get("last_login"),
        "login_count": current_user.get("login_count", 0),
    }


# ── Change password ───────────────────────────
@app.put("/api/me/password", tags=["user"])
def change_password(
    payload: ChangePasswordRequest,
    current_user=Depends(get_current_user),
    db=Depends(get_db),
):
    full_user = db[USERS_COL].find_one({"_id": current_user["_id"]})
    if not verify_password(payload.current_password, full_user["password_hash"]):
        raise HTTPException(status_code=400, detail="Current password is incorrect")

    db[USERS_COL].update_one(
        {"_id": current_user["_id"]},
        {"$set": {
            "password_hash": hash_password(payload.new_password),
            "updated_at":    datetime.now(timezone.utc),
        },
         "$inc": {"token_version": 1}},
    )
    # Revoke all sessions and invalidate already-issued access tokens
    db[SESSIONS_COL].delete_many({"user_id": str(current_user["_id"])})
    logger.info("Password changed")
    return {"message": "Password updated. Please log in again."}


# ── Admin: list users ─────────────────────────
@app.get("/api/admin/users", tags=["admin"])
def list_users(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=20, ge=1, le=100),
    current_user=Depends(get_current_user),
    db=Depends(get_db),
):
    if not current_user.get("is_admin", False):
        raise HTTPException(status_code=403, detail="Admin privileges required")

    # Explicit response allowlist: never serialize MongoDB user documents directly.
    cursor = (
        db[USERS_COL]
        .find({}, {
            "_id": 1, "fullname": 1, "email": 1, "is_active": 1,
            "is_verified": 1, "created_at": 1, "last_login": 1, "login_count": 1,
        })
        .sort("created_at", -1)
        .skip(skip)
        .limit(limit)
    )
    safe_users = []
    for user in cursor:
        safe_users.append({
            "id": str(user["_id"]),
            "fullname": user.get("fullname"),
            "email": user.get("email"),
            "is_active": user.get("is_active", True),
            "is_verified": user.get("is_verified", False),
            "created_at": user.get("created_at"),
            "last_login": user.get("last_login"),
            "login_count": user.get("login_count", 0),
        })
    total = db[USERS_COL].count_documents({})
    return {"total": total, "users": safe_users}


# ─────────────────────────────────────────────
# Global exception handler
# ─────────────────────────────────────────────
@app.exception_handler(Exception)
async def generic_exception_handler(request: Request, exc: Exception):
    # Avoid logging request data, credentials, connection strings, or reset tokens.
    logger.error("Unhandled exception (%s)", type(exc).__name__)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error"},
    )


# ─────────────────────────────────────────────
# Dev entry-point
# ─────────────────────────────────────────────
if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)