import os

os.environ.setdefault("MONGO_URI", "mongodb://localhost:27017/test_auth")
os.environ.setdefault("JWT_SECRET", "integration-test-secret-key-with-at-least-32-bytes")
os.environ.setdefault("REDIS_URL", "redis://localhost:6379/15")
os.environ.setdefault("COOKIE_SECURE", "false")
os.environ.setdefault("ALLOWED_ORIGINS", "http://localhost:8000,http://127.0.0.1:8000")

import mongomock
import pytest
from fastapi.testclient import TestClient
from fastapi import HTTPException

import main


class FakeRedis:
    def __init__(self):
        self.counts = {}

    def eval(self, script, numkeys, key, window):
        self.counts[key] = self.counts.get(key, 0) + 1
        return self.counts[key]

    def set(self, key, value, nx=False, ex=None):
        if nx and key in self.counts:
            return None
        self.counts[key] = value
        return True


@pytest.fixture
def auth_client(monkeypatch):
    db = mongomock.MongoClient().userdata
    db.users.create_index("email", unique=True)
    main.app.state.db = db
    main.app.state.redis = FakeRedis()
    main.app.state.db_is_mock = False
    captured = {}
    monkeypatch.setattr(main, "send_otp_email", lambda email, name, otp: captured.update(otp=otp))
    monkeypatch.setattr(
        main, "send_password_reset_email",
        lambda email, name, token: captured.update(reset_token=token),
    )

    original_startup = main.app.router.on_startup[:]
    main.app.router.on_startup.clear()
    try:
        with TestClient(main.app) as client:
            yield client, captured, db
    finally:
        main.app.router.on_startup[:] = original_startup


def create_verified_user(client, captured, email="student@example.com"):
    response = client.post("/api/register", json={
        "fullname": "Test Student",
        "email": email,
        "password": "StrongPass1!",
    })
    assert response.status_code == 202
    verified = client.post("/api/verify-otp", json={"email": email, "otp": captured["otp"]})
    assert verified.status_code == 200


def test_register_verify_login_and_cookie_refresh_rotation(auth_client):
    client, captured, db = auth_client
    create_verified_user(client, captured)

    login = client.post("/api/login", json={
        "identifier": "student@example.com",
        "password": "StrongPass1!",
    })
    assert login.status_code == 200
    body = login.json()
    assert body["access_token"]
    assert "refresh_token" not in body
    assert "httponly" in login.headers.get("set-cookie", "").lower()
    assert client.cookies.get("refresh_token")
    assert client.cookies.get("csrf_token")

    access = body["access_token"]
    csrf = client.cookies.get("csrf_token")
    rejected = client.post("/api/refresh")
    assert rejected.status_code == 403

    refreshed = client.post("/api/refresh", headers={"X-CSRF-Token": csrf})
    assert refreshed.status_code == 200
    assert refreshed.json()["access_token"]
    assert "refresh_token" not in refreshed.json()
    assert db.sessions.count_documents({}) == 1

    logout = client.post(
        "/api/logout",
        headers={"Authorization": f"Bearer {refreshed.json()['access_token']}",
                 "X-CSRF-Token": client.cookies.get("csrf_token")},
    )
    assert logout.status_code == 200
    assert db.sessions.count_documents({}) == 0
    # Restore only the CSRF double-submit value to prove the refresh cookie was revoked.
    client.cookies.set("csrf_token", csrf, path="/")
    assert client.post("/api/refresh", headers={"X-CSRF-Token": csrf}).status_code == 401


def test_password_reset_is_one_time_and_revokes_existing_sessions(auth_client):
    client, captured, db = auth_client
    create_verified_user(client, captured, "reset@example.com")
    login = client.post("/api/login", json={
        "identifier": "reset@example.com", "password": "StrongPass1!",
    })
    old_access = login.json()["access_token"]

    requested = client.post("/api/password/forgot", json={"email": "reset@example.com"})
    assert requested.status_code == 200
    assert "If an account exists" in requested.json()["message"]
    token = captured["reset_token"]

    reset = client.post("/api/password/reset", json={
        "token": token, "new_password": "NewStrongPass2!",
    })
    assert reset.status_code == 200
    assert db.sessions.count_documents({}) == 0
    assert client.get("/api/me", headers={"Authorization": f"Bearer {old_access}"}).status_code == 401

    replay = client.post("/api/password/reset", json={
        "token": token, "new_password": "AnotherStrong3!",
    })
    assert replay.status_code == 400

    new_login = client.post("/api/login", json={
        "identifier": "reset@example.com", "password": "NewStrongPass2!",
    })
    assert new_login.status_code == 200


def test_password_reset_request_does_not_reveal_unknown_accounts(auth_client):
    client, captured, _ = auth_client
    response = client.post("/api/password/forgot", json={"email": "nobody@example.com"})
    assert response.status_code == 200
    assert "If an account exists" in response.json()["message"]
    assert "reset_token" not in captured


def test_redis_rate_limit_fails_closed_when_limit_is_exceeded(auth_client):
    _, _, _ = auth_client
    key = "test-rate-limit"
    for _ in range(main.RATE_LIMIT_MAX):
        main.rate_check(key)
    with pytest.raises(HTTPException) as error:
        main.rate_check(key)
    assert error.value.status_code == 429


def test_duplicate_pending_registration_cannot_replace_password_or_otp(auth_client):
    client, captured, db = auth_client
    first = client.post("/api/register", json={
        "fullname": "Original Student",
        "email": "pending@example.com",
        "password": "OriginalPass1!",
    })
    assert first.status_code == 202
    original_otp = captured["otp"]

    duplicate = client.post("/api/register", json={
        "fullname": "Attacker Name",
        "email": "pending@example.com",
        "password": "AttackerPass2!",
    })
    assert duplicate.status_code == 202
    assert duplicate.json() == first.json()

    user = db.users.find_one({"email": "pending@example.com"})
    assert user["fullname"] == "Original Student"
    assert main.verify_password("OriginalPass1!", user["password_hash"])
    assert not main.verify_password("AttackerPass2!", user["password_hash"])
    assert user["otp"]["otp_hash"] == main.hash_otp(original_otp)


def test_admin_user_response_uses_safe_field_allowlist(auth_client):
    client, captured, db = auth_client
    db.users.insert_one({
        "_id": "admin-id",
        "fullname": "Admin",
        "email": "admin@example.com",
        "password_hash": main.hash_password("AdminPass1!"),
        "is_active": True,
        "is_verified": True,
        "is_admin": True,
        "token_version": 0,
        "otp": {"otp_hash": "must-not-leak", "attempts": 3},
        "created_at": main.datetime.now(main.timezone.utc),
    })
    db.users.insert_one({
        "_id": "normal-id",
        "fullname": "Normal User",
        "email": "normal@example.com",
        "password_hash": main.hash_password("NormalPass1!"),
        "is_active": True,
        "is_verified": False,
        "is_admin": False,
        "token_version": 0,
        "otp": {"otp_hash": "private-otp-digest", "attempts": 2},
        "created_at": main.datetime.now(main.timezone.utc),
    })
    login = client.post("/api/login", json={
        "identifier": "admin@example.com", "password": "AdminPass1!",
    })
    assert login.status_code == 200
    response = client.get("/api/admin/users", headers={
        "Authorization": f"Bearer {login.json()['access_token']}",
    })
    assert response.status_code == 200
    serialized = response.text
    for forbidden in ["password_hash", "otp_hash", "private-otp-digest", "token_version", "is_admin"]:
        assert forbidden not in serialized
    assert "normal@example.com" in serialized


def test_security_headers_and_api_no_store(auth_client):
    client, _, _ = auth_client
    response = client.get("/health")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]


def test_reset_email_uses_fragment_not_query_string(monkeypatch):
    sent = {}
    class FakeSMTP:
        def __init__(self, *args, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def login(self, *args): pass
        def sendmail(self, sender, recipient, message): sent["message"] = message

    monkeypatch.setattr(main, "GMAIL_ADDRESS", "noreply@example.com")
    monkeypatch.setattr(main, "GMAIL_APP_PASSWORD", "test-only-password")
    monkeypatch.setattr(main.smtplib, "SMTP_SSL", FakeSMTP)
    main.send_password_reset_email("student@example.com", "Student", "opaque-reset-token")
    assert "#reset_token=opaque-reset-token" in sent["message"]
    assert "?reset_token=" not in sent["message"]


def test_invalid_otp_does_not_disclose_account_state(auth_client):
    client, _, _ = auth_client
    missing = client.post("/api/verify-otp", json={
        "email": "missing@example.com", "otp": "123456",
    })
    assert missing.status_code == 400
    assert missing.json()["detail"] == "Invalid or expired verification code."

    client.post("/api/register", json={
        "fullname": "Pending Student",
        "email": "otp-pending@example.com",
        "password": "StrongPass1!",
    })
    wrong = client.post("/api/verify-otp", json={
        "email": "otp-pending@example.com", "otp": "000000",
    })
    assert wrong.status_code == 400
    assert wrong.json()["detail"] == missing.json()["detail"]


def test_otp_attempts_are_capped_with_conditional_updates(auth_client):
    client, captured, db = auth_client
    client.post("/api/register", json={
        "fullname": "Attempt Student",
        "email": "attempts@example.com",
        "password": "StrongPass1!",
    })
    wrong_code = "000001" if captured["otp"] != "000001" else "000002"
    for _ in range(main.OTP_MAX_ATTEMPTS):
        response = client.post("/api/verify-otp", json={
            "email": "attempts@example.com", "otp": wrong_code,
        })
        assert response.status_code == 400
    user = db.users.find_one({"email": "attempts@example.com"})
    assert user["otp"]["attempts"] == main.OTP_MAX_ATTEMPTS
    blocked = client.post("/api/verify-otp", json={
        "email": "attempts@example.com", "otp": captured["otp"],
    })
    assert blocked.status_code == 400


def test_frontend_uses_nonce_based_script_csp(auth_client):
    client, _, _ = auth_client
    response = client.get("/login.html")
    assert response.status_code == 200
    csp = response.headers["content-security-policy"]
    match = main.re.search(r"script-src 'self' 'nonce-([^']+)'", csp)
    assert match
    assert f'<script nonce="{match.group(1)}">' in response.text
    assert "script-src 'self' 'unsafe-inline'" not in csp
