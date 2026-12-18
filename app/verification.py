"""Module 7: proving you control a website BEFORE any active test runs.

WHY
    Passive scanning only reads what a site already shows every visitor. Active
    testing sends extra requests that the owner did not ask for, so we need proof
    that the person asking is the owner (or someone the owner gave access to).

HOW (the same idea certificate authorities use for "http-01" validation)
    1. We hand you a random secret token.
    2. You put the token in a text file on the website itself:
           https://your-site/.well-known/webguardian-verify.txt
       Only someone who can change the site's files can do that.
    3. We fetch that file. If the token is inside, the site is "verified" for a limited time
       (default 24 hours). After that you must prove it again.

Verification is per ORIGIN: host AND port ("example.com:443"). Owning one port of a shared
machine does not prove you own the others.
"""

import hmac
import secrets
import time
from datetime import datetime, timedelta, timezone

from app.config import Settings
from app.scanner.network import ScanConnectionError, request_once, resolve_safe, split_url
from app.storage import db

WELL_KNOWN_PATH = "/.well-known/webguardian-verify.txt"


class NotVerified(Exception):
    """Active testing was requested for a website whose ownership has not been proven."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def origin_of(url: str) -> tuple[str, str, int, str]:
    """(scheme, host, port, key) where key looks like 'example.com:443'."""
    scheme, host, port, _ = split_url(url)
    return scheme, host, port, f"{host}:{port}"


def create_challenge(settings: Settings, url: str, owner: str = "local") -> dict:
    scheme, host, port, origin = origin_of(url)
    existing = db.get_verification(settings, origin, owner)
    # Keep the same token while the person is still setting up, so the file they placed stays valid.
    if existing and not existing["verified_at"]:
        token = existing["token"]
    else:
        token = "webguardian-verify-" + secrets.token_urlsafe(24)
        db.save_challenge(settings, origin, token, _now().isoformat(), owner)
    default_port = {"http": 80, "https": 443}[scheme]
    file_url = f"{scheme}://{host}{'' if port == default_port else f':{port}'}{WELL_KNOWN_PATH}"
    return {
        "origin": origin,
        "token": token,
        "file_url": file_url,
        "file_path": WELL_KNOWN_PATH.lstrip("/"),
        "file_contents": token,
        "verified": is_verified(settings, origin, owner),
        "valid_hours": settings.verify_ttl_hours,
        "steps": [
            f"Create a plain text file named webguardian-verify.txt inside a folder called .well-known at the top of your site.",
            f"The file must contain exactly this one line: {token}",
            f"Check that opening {file_url} in a browser shows that line, with no redirect.",
            "Press 'Check my file'. Verification then lasts " + f"{settings.verify_ttl_hours:g} hours.",
        ],
    }


def is_verified(settings: Settings, origin: str, owner: str = "local") -> bool:
    record = db.get_verification(settings, origin, owner)
    if not record or not record["verified_at"] or not record["expires_at"]:
        return False
    return datetime.fromisoformat(record["expires_at"]) > _now()


def check_verification(settings: Settings, url: str, owner: str = "local") -> dict:
    """Fetch the verification file and compare. May raise TargetRefused (the API turns that into HTTP 422)."""
    scheme, host, port, origin = origin_of(url)
    record = db.get_verification(settings, origin, owner)
    if not record:
        return {"origin": origin, "verified": False, "expires_at": None,
                "message": "No challenge exists for this website yet. Ask for a token first."}

    addresses = resolve_safe(host, port, settings)          # same SSRF defence as every other connection
    deadline = time.monotonic() + settings.total_timeout
    try:
        hop, body = request_once(scheme, host, port, "GET", WELL_KNOWN_PATH, addresses, settings, deadline, max_body=2048)
    except ScanConnectionError as error:
        return {"origin": origin, "verified": False, "expires_at": None, "message": f"Could not fetch the file: {error}"}

    if hop.status != 200:
        extra = " Redirects are not followed: the file must be served directly by this website." if 300 <= hop.status < 400 else ""
        return {"origin": origin, "verified": False, "expires_at": None,
                "message": f"The file answered HTTP {hop.status}, not 200.{extra}"}

    lines = [line.strip() for line in body.decode("utf-8", "replace").splitlines()]
    # compare_digest takes the same time however many characters match, so it leaks nothing about the token
    if not any(hmac.compare_digest(line.encode(), record["token"].encode()) for line in lines if line):
        return {"origin": origin, "verified": False, "expires_at": None,
                "message": "The file was found, but the token inside does not match. Copy it exactly."}

    now = _now()
    expires = now + timedelta(hours=settings.verify_ttl_hours)
    db.mark_verified(settings, origin, now.isoformat(), expires.isoformat(), owner)
    return {"origin": origin, "verified": True, "expires_at": expires.isoformat(),
            "message": "Ownership verified. Active testing is unlocked for this website."}


def require_verified(settings: Settings, url: str, owner: str = "local") -> str:
    """Return the origin key if this site is verified; otherwise raise NotVerified."""
    origin = origin_of(url)[3]
    if not is_verified(settings, origin, owner):
        raise NotVerified(
            f"{origin} has not been verified. Active testing only runs against websites whose ownership is proven: "
            "request a token with POST /api/v1/verify/challenge, publish it, then POST /api/v1/verify/check.")
    return origin
