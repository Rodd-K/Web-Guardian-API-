"""End-to-end tests: real HTTP requests against the local practice servers."""

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.ratelimit import limiter

client = TestClient(app)


def scan(url, **extra):
    return client.post("/api/v1/scan", json={"url": url, "confirm_authorized": True, **extra})


def test_scan_requires_permission_confirmation():
    r = client.post("/api/v1/scan", json={"url": "https://example.com"})
    assert r.status_code == 422
    r = client.post("/api/v1/scan", json={"url": "https://example.com", "confirm_authorized": False})
    assert r.status_code == 422


def test_localhost_refused_without_lab_mode():
    r = scan("https://localhost:8443/")
    assert r.status_code == 422


def test_config_endpoint(lab_mode):
    data = client.get("/api/v1/config").json()
    assert data["lab_mode"] is True and len(data["lab_targets"]) == 3
    assert set(data["modules"]) == {"tls", "headers", "cookies"}


def test_config_without_lab_mode(monkeypatch):
    monkeypatch.delenv("WEBGUARDIAN_LAB_MODE", raising=False)
    data = client.get("/api/v1/config").json()
    assert data["lab_mode"] is False and data["lab_targets"] == []


def test_weak_site_scores_badly(lab_mode):
    body = scan(f"https://localhost:{lab_mode.ports['weak']}/").json()
    assert body["overall_grade"] == "F"
    found = {f["id"] for m in ("tls", "headers", "cookies", "disclosure") for f in body[m]["findings"]}
    assert {"tls.expired", "headers.hsts", "headers.csp", "cookies.secure", "cookies.httponly",
            "disclosure.server", "disclosure.x_powered_by"} <= found


def test_strong_site_scores_well(lab_mode):
    body = scan(f"https://localhost:{lab_mode.ports['strong']}/").json()
    assert body["overall_grade"] == "A" and body["overall_score"] == 100
    assert body["tls"]["error"] is None
    assert body["summary"]["critical"] == body["summary"]["high"] == 0


def test_http_redirect_is_followed(lab_mode):
    body = scan(f"http://localhost:{lab_mode.ports['plain']}/").json()
    assert [h["status"] for h in body["redirect_chain"]] == [301, 200]
    assert "tls.redirect" in {f["id"] for f in body["tls"]["findings"]}


def test_single_module_endpoints(lab_mode):
    url = f"https://localhost:{lab_mode.ports['weak']}/"
    for name in ("tls", "headers", "cookies"):
        r = client.post(f"/api/v1/scan/{name}", json={"url": url, "confirm_authorized": True})
        assert r.status_code == 200
        assert r.json()["checks"] == [name]
    only = client.post("/api/v1/scan/headers", json={"url": url, "confirm_authorized": True}).json()
    assert only["tls"] is None and only["cookies"] is None


def test_cookie_values_are_never_returned(lab_mode):
    text = scan(f"https://localhost:{lab_mode.ports['weak']}/").text
    assert "abc123def456" not in text
    text = scan(f"https://localhost:{lab_mode.ports['strong']}/").text
    assert "s3cr3t-lab-value" not in text


def test_unreachable_target_is_reported_not_crashed(lab_mode):
    r = scan("https://localhost:1/")  # nothing listens on port 1
    assert r.status_code == 200
    assert r.json()["overall_grade"] == "N/A"


def test_rate_limit(monkeypatch):
    monkeypatch.setenv("WEBGUARDIAN_RATE_LIMIT", "2")
    limiter.reset()
    codes = [client.post("/api/v1/scan", json={"url": "https://example.com"}).status_code for _ in range(4)]
    assert codes[:2] == [422, 422] and codes[2:] == [429, 429]
    r = client.post("/api/v1/scan", json={"url": "https://example.com"})
    assert r.headers["retry-after"]
