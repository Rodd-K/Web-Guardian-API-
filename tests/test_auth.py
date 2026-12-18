"""Module 8: API keys, scopes, tenant isolation, per-key limits and administration."""

import sqlite3

import pytest
from fastapi.testclient import TestClient

from app import auth
from app.config import get_settings
from app.main import app
from app.ratelimit import limiter
from app.storage import db

client = TestClient(app)
ADMIN = "test-admin-secret-1234"


@pytest.fixture
def secured(monkeypatch):
    monkeypatch.setenv("WEBGUARDIAN_AUTH", "1")
    monkeypatch.setenv("WEBGUARDIAN_ADMIN_KEY", ADMIN)
    return get_settings()


def make_key(name="Acme", scopes=("scan", "history", "active")):
    return auth.new_key(get_settings(), name, list(scopes))


def hdr(key):
    return {"X-API-Key": key["key"]}


def fake_report(host="example.com", scan_id_hint=0):
    return {"host": host, "url": f"https://{host}/", "scanned_at": "2026-12-01T10:00:00+00:00", "duration_ms": 5,
            "overall_score": 80, "overall_grade": "B", "lab_mode": False, "checks": ["headers"], "summary": {"high": 1},
            "headers": {"findings": [{"id": "headers.csp", "module": "headers", "severity": "high", "title": "No CSP"}]}}


# ------------------------------------------------------------------ switched off = old behaviour
def test_auth_is_off_by_default():
    assert client.get("/api/v1/history").status_code == 200
    assert client.get("/api/v1/config").json()["auth_required"] is False


# ------------------------------------------------------------------ who may come in
def test_public_endpoints_stay_open(secured):
    assert client.get("/health").status_code == 200
    assert client.get("/").status_code == 200
    assert client.get("/api/v1/config").json()["auth_required"] is True
    assert client.get("/ui/").status_code == 200


@pytest.mark.parametrize("method,path", [("get", "/api/v1/history"), ("get", "/api/v1/dashboard"), ("get", "/api/v1/audit"),
                                          ("post", "/api/v1/scan"), ("post", "/api/v1/validate"), ("post", "/api/v1/active-scan"),
                                          ("get", "/api/v1/history/1"), ("delete", "/api/v1/history/1")])
def test_missing_key_is_401(secured, method, path):
    r = getattr(client, method)(path, **({"json": {}} if method == "post" else {}))
    assert r.status_code == 401
    assert r.headers["www-authenticate"] == "ApiKey"


def test_wrong_and_revoked_keys_are_401(secured):
    assert client.get("/api/v1/history", headers={"X-API-Key": "wg_not-a-real-key"}).status_code == 401
    key = make_key()
    assert client.get("/api/v1/history", headers=hdr(key)).status_code == 200
    db.revoke_key(get_settings(), key["id"], auth.now_iso())
    assert client.get("/api/v1/history", headers=hdr(key)).status_code == 401


def test_bearer_header_works(secured):
    key = make_key()
    assert client.get("/api/v1/history", headers={"Authorization": "Bearer " + key["key"]}).status_code == 200


def test_scopes_are_enforced(secured):
    key = make_key("reader", scopes=("history",))
    assert client.get("/api/v1/history", headers=hdr(key)).status_code == 200
    r = client.get("/api/v1/audit", headers=hdr(key))
    assert r.status_code == 403 and "'active'" in r.json()["detail"]
    r = client.post("/api/v1/scan", json={"url": "https://example.com", "confirm_authorized": True}, headers=hdr(key))
    assert r.status_code == 403


def test_failed_attempts_are_slowed_down(secured):
    codes = [client.get("/api/v1/history", headers={"X-API-Key": "wg_bad"}).status_code for _ in range(12)]
    assert codes[:10] == [401] * 10 and 429 in codes[10:]


# ------------------------------------------------------------------ keys are stored safely
def test_only_a_hash_is_stored(secured, tmp_path):
    key = make_key()
    assert key["key"].startswith("wg_") and len(key["key"]) > 40
    raw = open(get_settings().db_path, "rb").read()
    assert key["key"].encode() not in raw
    assert auth.hash_key(key["key"]).encode() in raw


def test_keys_are_unique():
    assert len({auth.generate_key() for _ in range(50)}) == 50


# ------------------------------------------------------------------ customers cannot see each other
def test_tenant_isolation_of_history(secured):
    a, b = make_key("A"), make_key("B")
    sid = db.save_scan(get_settings(), fake_report(), f"key:{a['id']}")
    sid2 = db.save_scan(get_settings(), fake_report(), f"key:{a['id']}")
    assert client.get(f"/api/v1/history/{sid}/export?format=json", headers=hdr(a)).status_code == 200
    # B sees nothing of A's
    assert client.get("/api/v1/history", headers=hdr(b)).json()["total"] == 0
    assert client.get("/api/v1/history", headers=hdr(a)).json()["total"] == 2
    for path in (f"/api/v1/history/{sid}", f"/api/v1/history/{sid}/export?format=json", f"/api/v1/history/compare?a={sid}&b={sid2}"):
        assert client.get(path, headers=hdr(b)).status_code == 404, path
    assert client.delete(f"/api/v1/history/{sid}", headers=hdr(b)).status_code == 404
    assert client.get("/api/v1/history/trend?host=example.com", headers=hdr(b)).json() == []
    assert client.get("/api/v1/dashboard", headers=hdr(b)).json()["total_scans"] == 0
    assert client.get("/api/v1/dashboard", headers=hdr(a)).json()["total_scans"] == 2
    assert client.get("/api/v1/history", headers=hdr(a)).json()["total"] == 2   # still there after B's delete attempt


def test_ownership_proof_is_not_shared(secured):
    a, b = make_key("A"), make_key("B")
    s = get_settings()
    db.save_challenge(s, "example.com:443", "tok", "2026-12-01T00:00:00+00:00", f"key:{a['id']}")
    db.mark_verified(s, "example.com:443", "2026-12-01T00:00:00+00:00", "2099-01-01T00:00:00+00:00", f"key:{a['id']}")
    body = {"url": "https://example.com", "confirm_authorized": True}
    r = client.post("/api/v1/active-scan", json=body, headers=hdr(b))
    assert r.status_code == 403 and "not been verified" in r.json()["detail"]


def test_audit_log_is_per_key(secured):
    a, b = make_key("A"), make_key("B")
    body = {"url": "https://example.com", "confirm_authorized": True}
    client.post("/api/v1/verify/challenge", json=body, headers=hdr(a))
    mine = client.get("/api/v1/audit", headers=hdr(a)).json()
    assert [row["action"] for row in mine] == ["challenge"] and mine[0]["client"].startswith("A (")
    assert client.get("/api/v1/audit", headers=hdr(b)).json() == []


def test_history_limit_is_per_owner(secured, monkeypatch):
    monkeypatch.setenv("WEBGUARDIAN_HISTORY_MAX", "2")
    s = get_settings()
    for _ in range(3):
        db.save_scan(s, fake_report(), "key:1")
    db.save_scan(s, fake_report(), "key:2")
    assert db.list_scans(s, owner="key:1")[0] == 2 and db.list_scans(s, owner="key:2")[0] == 1


# ------------------------------------------------------------------ fair use
def test_rate_limit_is_per_key(secured, monkeypatch):
    monkeypatch.setenv("WEBGUARDIAN_RATE_LIMIT", "2")
    limiter.reset()
    a, b = make_key("A"), make_key("B")
    assert [client.get("/api/v1/history", headers=hdr(a)).status_code for _ in range(3)] == [200, 200, 429]
    assert client.get("/api/v1/history", headers=hdr(b)).status_code == 200        # B is unaffected by A


# ------------------------------------------------------------------ administration
def test_admin_disabled_without_env(monkeypatch):
    monkeypatch.delenv("WEBGUARDIAN_ADMIN_KEY", raising=False)
    assert client.post("/api/v1/admin/keys", json={"name": "x"}).status_code == 404


def test_admin_needs_the_admin_key(secured):
    assert client.post("/api/v1/admin/keys", json={"name": "x"}).status_code == 401
    assert client.post("/api/v1/admin/keys", json={"name": "x"}, headers={"X-Admin-Key": "wrong"}).status_code == 401
    # a normal customer key is not an admin key
    assert client.get("/api/v1/admin/keys", headers=hdr(make_key())).status_code == 401


def test_admin_can_create_list_and_revoke(secured):
    h = {"X-Admin-Key": ADMIN}
    r = client.post("/api/v1/admin/keys", json={"name": "Customer 1", "scopes": ["scan", "history"]}, headers=h)
    assert r.status_code == 201
    made = r.json()
    assert made["key"].startswith("wg_") and made["scopes"] == ["scan", "history"]
    # the new key really works
    assert client.get("/api/v1/history", headers={"X-API-Key": made["key"]}).status_code == 200
    # the listing never shows the secret or the hash
    listing = client.get("/api/v1/admin/keys", headers=h)
    assert made["key"] not in listing.text and "key_hash" not in listing.text and listing.json()[0]["prefix"] == made["prefix"]
    # revoke
    assert client.delete(f"/api/v1/admin/keys/{made['id']}", headers=h).status_code == 204
    assert client.get("/api/v1/history", headers={"X-API-Key": made["key"]}).status_code == 401
    assert client.delete(f"/api/v1/admin/keys/{made['id']}", headers=h).status_code == 404


def test_admin_validation(secured):
    h = {"X-Admin-Key": ADMIN}
    assert client.post("/api/v1/admin/keys", json={"name": "x", "scopes": ["root"]}, headers=h).status_code == 422
    assert client.post("/api/v1/admin/keys", json={"name": "", "scopes": ["scan"]}, headers=h).status_code == 422


# ------------------------------------------------------------------ command line + old databases
def test_cli_create_list_revoke(capsys, secured):
    from app import keys
    assert keys.main(["create", "CLI customer", "--scopes", "scan,history"]) == 0
    out = capsys.readouterr().out
    key = next(w for w in out.split() if w.startswith("wg_"))
    assert client.get("/api/v1/history", headers={"X-API-Key": key}).status_code == 200
    assert keys.main(["list"]) == 0 and "CLI customer" in capsys.readouterr().out and key not in capsys.readouterr().out
    assert keys.main(["create", "bad", "--scopes", "root"]) == 2
    assert keys.main(["revoke", "1"]) == 0
    assert client.get("/api/v1/history", headers={"X-API-Key": key}).status_code == 401


def test_old_database_is_upgraded(tmp_path, monkeypatch):
    """A database made by Modules 5-7 (no owner columns) must keep working, its scans belonging to 'local'."""
    path = tmp_path / "old.db"
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT NOT NULL, url TEXT NOT NULL, scanned_at TEXT NOT NULL,
            duration_ms INTEGER NOT NULL, overall_score INTEGER, overall_grade TEXT NOT NULL, lab_mode INTEGER NOT NULL,
            checks TEXT NOT NULL, summary TEXT NOT NULL, report TEXT NOT NULL);
        INSERT INTO scans (host,url,scanned_at,duration_ms,overall_score,overall_grade,lab_mode,checks,summary,report)
            VALUES ('old.example','https://old.example/','2026-01-01T00:00:00+00:00',1,70,'C',0,'["headers"]','{}','{"host":"old.example"}');
        CREATE TABLE verifications (origin TEXT PRIMARY KEY, token TEXT NOT NULL, created_at TEXT NOT NULL, verified_at TEXT, expires_at TEXT);
        CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, client TEXT NOT NULL, action TEXT NOT NULL,
            origin TEXT NOT NULL, detail TEXT NOT NULL);
    """)
    conn.commit(); conn.close()
    monkeypatch.setenv("WEBGUARDIAN_DB", str(path))
    total, items = db.list_scans(get_settings())
    assert total == 1 and items[0]["host"] == "old.example"
    assert db.list_scans(get_settings(), owner="key:9")[0] == 0
    db.save_challenge(get_settings(), "x.example:443", "t", "2026-12-01T00:00:00+00:00")
    assert db.get_verification(get_settings(), "x.example:443")["token"] == "t"
