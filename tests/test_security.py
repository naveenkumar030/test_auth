import os

os.environ.setdefault("MONGO_URI", "mongodb://localhost:27017/test_auth")
os.environ.setdefault("JWT_SECRET", "unit-test-secret-key-that-is-long-enough-123456")
os.environ.setdefault("REDIS_URL", "redis://localhost:6379/15")
os.environ.setdefault("COOKIE_SECURE", "false")

from datetime import timedelta
from main import create_token, decode_token, generate_otp, hash_otp, hash_token


def test_generated_otp_is_six_digits():
    otp = generate_otp()
    assert len(otp) == 6
    assert otp.isdigit()


def test_otp_digest_is_deterministic_and_not_plaintext():
    digest = hash_otp("123456")
    assert digest == hash_otp("123456")
    assert digest != "123456"
    assert len(digest) == 64


def test_refresh_and_access_tokens_have_distinct_types():
    access = create_token({"sub": "user-1", "type": "access"}, timedelta(minutes=5))
    refresh = create_token({"sub": "user-1", "type": "refresh"}, timedelta(days=1))
    assert decode_token(access)["type"] == "access"
    assert decode_token(refresh)["type"] == "refresh"


def test_refresh_token_digest_is_stable_and_one_way():
    token = "sample-refresh-token"
    assert hash_token(token) == hash_token(token)
    assert hash_token(token) != token
    assert len(hash_token(token)) == 64
