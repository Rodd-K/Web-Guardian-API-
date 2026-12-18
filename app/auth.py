"""Module 8: API keys, so other people's systems can use webGuardian.

THE IDEA
    Every caller gets its OWN key. A request that carries a valid key is allowed; a request
    without one is refused. The key tells the server three things:
      WHO     - which customer this is (their scans, their ownership proofs and their audit log are
                separate from everybody else's: "tenant isolation")
      WHAT    - which features the key may use ("scopes": scan, history, active)
      HOW MUCH- the rate limit is counted per key, so one noisy customer cannot block the others

HOW KEYS ARE KEPT SAFE
    * A key is 256 random bits: "wg_" + 43 URL-safe characters. It cannot be guessed.
    * The database stores only a SHA-256 HASH of the key. If the database leaks, the keys do not.
      (A fast hash is fine here because the key is random, unlike a human's password. Passwords
      need slow hashes such as bcrypt; random 256-bit secrets do not.)
    * The full key is shown ONCE, when it is created. Lose it and you make a new one.
    * A key can be revoked at any moment; it stops working immediately.

AUTH IS OFF BY DEFAULT so that learning on your own laptop stays simple. Turn it on with
WEBGUARDIAN_AUTH=1 before letting anyone else reach the server.
"""

import hashlib
import hmac
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone

from fastapi import Depends, HTTPException, Request, Security
from fastapi.security import APIKeyHeader

from app import ratelimit
from app.config import get_settings
from app.storage import db

KEY_PREFIX = "wg_"
SCOPES = ("scan", "history", "active")
SCOPE_HELP = {
    "scan": "Run passive scans (Modules 1-4)",
    "history": "Read, compare, export and delete saved scans; dashboard (Modules 5-6)",
    "active": "Ownership verification and active testing, plus the audit log (Module 7)",
}
FAILED_AUTH_PER_MINUTE = 10

api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False,
                              description="Your webGuardian API key (or send 'Authorization: Bearer <key>').")


@dataclass(frozen=True)
class Principal:
    """Who is calling. 'owner' is what separates one customer's data from another's."""

    owner: str
    name: str
    scopes: frozenset
    is_local: bool = False


LOCAL = Principal(owner="local", name="local", scopes=frozenset(SCOPES), is_local=True)


def generate_key() -> str:
    return KEY_PREFIX + secrets.token_urlsafe(32)


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_key(settings, name: str, scopes: list[str]) -> dict:
    """Create a key. The returned dict holds the ONLY copy of the plain key."""
    key = generate_key()
    key_id = db.create_key(settings, name, key[:10], hash_key(key), scopes, now_iso())
    return {"id": key_id, "name": name, "prefix": key[:10], "scopes": scopes, "created_at": now_iso(), "key": key}


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _reject(request: Request, message: str):
    """401 for a missing or wrong key. Repeated failures from one address are slowed down."""
    wait = ratelimit.limiter.check(_client_ip(request) + ":authfail", FAILED_AUTH_PER_MINUTE)
    if wait > 0:
        raise HTTPException(status_code=429, detail="Too many failed attempts. Please wait a minute.",
                            headers={"Retry-After": str(int(wait) + 1)})
    raise HTTPException(status_code=401, detail=message, headers={"WWW-Authenticate": "ApiKey"})


def authenticate(request: Request, header_key: str | None = Security(api_key_header)) -> Principal:
    """Work out who is calling. With auth off, everybody is the single local user."""
    settings = get_settings()
    if not settings.auth_required:
        return LOCAL
    key = header_key
    if not key:
        authorization = request.headers.get("authorization", "")
        if authorization.lower().startswith("bearer "):
            key = authorization[7:].strip()
    if not key:
        _reject(request, "An API key is required. Send it in the X-API-Key header.")
    try:
        record = db.find_key(settings, hash_key(key))
    except (sqlite3.Error, OSError):
        raise HTTPException(status_code=503, detail="The key database is not available.")
    if record is None or record["revoked_at"]:
        _reject(request, "Invalid or revoked API key.")
    try:
        db.touch_key(settings, record["id"], now_iso())
    except (sqlite3.Error, OSError):
        pass   # "last used" is a nicety; never fail a request over it
    return Principal(owner=f"key:{record['id']}", name=record["name"], scopes=frozenset(record["scopes"]))


def guard(scope: str, strict: bool = False):
    """One dependency that does everything before a route runs:
    1. who is calling? (401)   2. may this key use this feature? (403)   3. is it going too fast? (429)

    strict=True uses the much lower limit meant for active scans.
    """
    def dependency(request: Request, principal: Principal = Depends(authenticate)) -> Principal:
        if scope not in principal.scopes:
            raise HTTPException(status_code=403, detail=f"This API key does not have the '{scope}' permission.")
        # Count the limit per key when keys are on; per IP address otherwise (the Module 1-7 behaviour).
        request.state.client_key = None if principal.is_local else principal.owner
        (ratelimit.rate_limit_active if strict else ratelimit.rate_limit)(request)
        return principal
    return dependency


def require_admin(request: Request) -> None:
    """Key-management endpoints need the administrator key from WEBGUARDIAN_ADMIN_KEY."""
    expected = get_settings().admin_key
    if not expected:
        raise HTTPException(status_code=404, detail="Key management over HTTP is switched off. "
                            "Set WEBGUARDIAN_ADMIN_KEY, or use: python -m app.keys")
    supplied = request.headers.get("x-admin-key", "")
    if not hmac.compare_digest(supplied.encode(), expected.encode()):   # constant time: leaks nothing about the secret
        _reject(request, "Wrong or missing administrator key (X-Admin-Key).")
