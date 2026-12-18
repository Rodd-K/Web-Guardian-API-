"""Module 7: ownership verification and controlled active testing."""

import pytest
from fastapi.testclient import TestClient

from app.config import get_settings
from app.main import app
from app.scanner import active_check as ac
from app.scanner.network import request_once, resolve_safe
from app.storage import db

client = TestClient(app)


# ------------------------------------------------------------------ pure judges
def probe(path):
    return next(p for p in ac.FILE_PROBES if p.path == path)


def test_env_file_detected_only_with_real_signature():
    assert ac.judge_file(probe("/.env"), 200, b"DB_PASSWORD=x\n").severity == "critical"
    assert ac.judge_file(probe("/.env"), 200, b"<html>Welcome</html>") is None      # soft-404 page
    assert ac.judge_file(probe("/.env"), 404, b"DB_PASSWORD=x") is None


def test_finding_never_contains_file_contents():
    finding = ac.judge_file(probe("/.env"), 200, b"DB_PASSWORD=supersecret\n")
    assert "supersecret" not in finding.model_dump_json()


@pytest.mark.parametrize("path,body", [("/.git/HEAD", b"ref: refs/heads/main"), ("/backup.zip", b"PK\x03\x04abc"),
                                       ("/phpinfo.php", b"PHP Version 8"), ("/server-status", b"Apache Server Status")])
def test_signatures(path, body):
    assert ac.judge_file(probe(path), 200, body) is not None


def test_listing_and_traces_and_banner():
    assert ac.judge_listing("/", 200, b"<title>Index of /uploads</title>")
    assert not ac.judge_listing("/", 200, b"<html>hello</html>")
    ids = {f.id for f in ac.judge_error_page(404, b"Traceback (most recent call last): Apache/2.2.15")}
    assert ids == {"active.error_trace", "active.error_banner"}
    assert ac.judge_error_page(404, b"Not found") == []


def test_options_trace_cors():
    assert ac.judge_options(204, "GET, PUT, DELETE")[0].id == "active.methods"
    assert ac.judge_options(204, "GET, HEAD") == []
    assert ac.judge_trace(200, b"TRACE / HTTP/1.1") is not None
    assert ac.judge_trace(405, b"") is None
    reflected = {"access-control-allow-origin": ac.PROBE_ORIGIN, "access-control-allow-credentials": "true"}
    assert ac.judge_cors(ac.PROBE_ORIGIN, reflected).severity == "high"
    assert ac.judge_cors(ac.PROBE_ORIGIN, {"access-control-allow-origin": "*"}) is None


# ------------------------------------------------------------------ request safety
def test_request_once_refuses_dangerous_methods_and_header_injection(lab_mode):
    settings = get_settings()
    addrs = resolve_safe("localhost", lab_mode.ports["strong"], settings)
    import time
    for method in ("POST", "PUT", "DELETE", "PATCH"):
        with pytest.raises(Exception):
            request_once("https", "localhost", lab_mode.ports["strong"], method, "/", addrs, settings, time.monotonic() + 5)
    with pytest.raises(Exception):
        request_once("https", "localhost", lab_mode.ports["strong"], "GET", "/", addrs, settings, time.monotonic() + 5,
                     extra_headers={"Origin": "x\r\nX-Evil: 1"})
    # a path with line breaks is percent-encoded, so it can never start a new header line
    hop, _ = request_once("https", "localhost", lab_mode.ports["strong"], "GET", "/a\r\nX: y", addrs, settings, time.monotonic() + 5)
    assert hop.status == 404


# ------------------------------------------------------------------ API flow
@pytest.fixture
def lab_active(lab_mode, monkeypatch):
    monkeypatch.setenv("WEBGUARDIAN_ACTIVE_DELAY", "0")
    monkeypatch.setenv("WEBGUARDIAN_ACTIVE_RATE_LIMIT", "1000")
    (lab_mode.webroot / ".well-known").mkdir(parents=True, exist_ok=True)
    f = lab_mode.webroot / ".well-known" / "webguardian-verify.txt"
    if f.exists():
        f.unlink()
    yield lab_mode
    if f.exists():
        f.unlink()


def body(lab, which, **extra):
    return {"url": f"https://localhost:{lab.ports[which]}/", "confirm_authorized": True, **extra}


def verify(lab, which):
    token = client.post("/api/v1/verify/challenge", json=body(lab, which)).json()["token"]
    (lab.webroot / ".well-known" / "webguardian-verify.txt").write_text(token + "\n")
    return client.post("/api/v1/verify/check", json=body(lab, which))


def test_active_scan_refused_without_verification(lab_active):
    r = client.post("/api/v1/active-scan", json=body(lab_active, "weak"))
    assert r.status_code == 403
    assert "verified" in r.json()["detail"]


def test_confirm_authorized_required(lab_active):
    r = client.post("/api/v1/verify/challenge", json={"url": f"https://localhost:{lab_active.ports['weak']}/"})
    assert r.status_code == 422


def test_wrong_token_does_not_verify(lab_active):
    client.post("/api/v1/verify/challenge", json=body(lab_active, "weak"))
    (lab_active.webroot / ".well-known" / "webguardian-verify.txt").write_text("webguardian-verify-WRONG\n")
    r = client.post("/api/v1/verify/check", json=body(lab_active, "weak"))
    assert r.json()["verified"] is False
    assert client.post("/api/v1/active-scan", json=body(lab_active, "weak")).status_code == 403


def test_missing_file_does_not_verify(lab_active):
    client.post("/api/v1/verify/challenge", json=body(lab_active, "weak"))
    assert client.post("/api/v1/verify/check", json=body(lab_active, "weak")).json()["verified"] is False


def test_check_without_challenge(lab_active):
    assert client.post("/api/v1/verify/check", json=body(lab_active, "strong")).json()["verified"] is False


def test_challenge_token_is_stable_until_verified(lab_active):
    a = client.post("/api/v1/verify/challenge", json=body(lab_active, "weak")).json()
    b = client.post("/api/v1/verify/challenge", json=body(lab_active, "weak")).json()
    assert a["token"] == b["token"] and a["token"].startswith("webguardian-verify-")
    assert a["file_url"].endswith("/.well-known/webguardian-verify.txt")


def test_weak_site_findings_and_no_secrets(lab_active):
    assert verify(lab_active, "weak").json()["verified"] is True
    r = client.post("/api/v1/active-scan", json=body(lab_active, "weak"))
    assert r.status_code == 200
    data = r.json()
    ids = {f["id"] for f in data["active"]["findings"]}
    assert {"active.git_exposed", "active.env_exposed", "active.phpinfo", "active.dir_listing", "active.error_trace",
            "active.methods", "active.trace", "active.cors_reflect", "active.cors_null"} <= ids
    text = r.text
    assert "not-a-real-password" not in text and "fake-key-for-the-lab" not in text
    assert data["overall_grade"] in ("D", "F")
    methods = {q["method"] for q in data["active"]["requests"]}
    assert methods <= {"GET", "HEAD", "OPTIONS", "TRACE"}
    assert data["active"]["requests_made"] == len(data["active"]["requests"]) <= 40
    assert data["checks"] == ["active"] and data["scan_id"]


def test_strong_site_is_clean(lab_active):
    assert verify(lab_active, "strong").json()["verified"] is True
    data = client.post("/api/v1/active-scan", json=body(lab_active, "strong")).json()
    bad = [f["id"] for f in data["active"]["findings"] if f["severity"] not in ("pass", "info")]
    assert bad == []
    assert data["overall_grade"] == "A"


def test_request_cap(lab_active, monkeypatch):
    monkeypatch.setenv("WEBGUARDIAN_ACTIVE_MAX_REQUESTS", "5")
    verify(lab_active, "weak")
    data = client.post("/api/v1/active-scan", json=body(lab_active, "weak")).json()
    assert data["active"]["requests_made"] == 5
    assert "limit" in data["active"]["stopped_early"]


def test_verification_is_per_origin(lab_active):
    verify(lab_active, "weak")
    assert client.post("/api/v1/active-scan", json=body(lab_active, "strong")).status_code == 403


def test_expired_verification_is_refused(lab_active):
    verify(lab_active, "weak")
    s = get_settings()
    origin = f"localhost:{lab_active.ports['weak']}"
    db.mark_verified(s, origin, "2020-01-01T00:00:00+00:00", "2020-01-02T00:00:00+00:00")
    assert client.post("/api/v1/active-scan", json=body(lab_active, "weak")).status_code == 403


def test_private_target_refused_outside_lab_mode(monkeypatch):
    monkeypatch.delenv("WEBGUARDIAN_LAB_MODE", raising=False)
    r = client.post("/api/v1/verify/challenge", json={"url": "http://127.0.0.1/", "confirm_authorized": True})
    assert r.status_code == 422


def test_rate_limit_active(lab_active, monkeypatch):
    monkeypatch.setenv("WEBGUARDIAN_ACTIVE_RATE_LIMIT", "2")
    codes = [client.post("/api/v1/active-scan", json=body(lab_active, "weak")).status_code for _ in range(3)]
    assert codes == [403, 403, 429]


def test_audit_log_records_actions(lab_active):
    verify(lab_active, "weak")
    client.post("/api/v1/active-scan", json=body(lab_active, "weak"))
    client.post("/api/v1/active-scan", json=body(lab_active, "strong"))
    actions = [a["action"] for a in client.get("/api/v1/audit").json()]
    for needed in ("challenge", "verify_ok", "active_start", "active_done", "active_refused"):
        assert needed in actions


def test_active_findings_in_history_and_exports(lab_active):
    verify(lab_active, "weak")
    scan_id = client.post("/api/v1/active-scan", json=body(lab_active, "weak")).json()["scan_id"]
    assert client.get(f"/api/v1/history/{scan_id}").json()["active"]["findings"]
    csv = client.get(f"/api/v1/history/{scan_id}/export?format=csv").text
    assert "active.git_exposed" in csv
    html = client.get(f"/api/v1/history/{scan_id}/export?format=html").text
    assert "An .env settings file is publicly readable" in html


def test_abort_after_repeated_429(lab_active):
    """A fake server that always says 'slow down' must stop the scan after 3 answers."""
    from app.config import get_settings as gs
    from app.scanner.models import ActiveReport

    calls = {"n": 0}
    real = ac.request_once

    def fake(*a, **k):
        calls["n"] += 1
        hop, data = real(*a, **k)
        hop.status = 429
        return hop, data

    ac.request_once = fake
    try:
        report = ac.run_active(f"https://localhost:{lab_active.ports['weak']}/", gs(), sleep=lambda s: None)
    finally:
        ac.request_once = real
    assert calls["n"] == 3 and "slow down" in report.stopped_early
