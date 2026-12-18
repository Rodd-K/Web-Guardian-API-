"""Module 5/6 through the real API, using real scans of the local practice servers."""

import pytest
from fastapi.testclient import TestClient

from app.config import get_settings
from app.main import app
from app.storage import db

client = TestClient(app)


def scan(lab, which="weak", **extra):
    url = f"https://localhost:{lab.ports[which]}/"
    return client.post("/api/v1/scan", json={"url": url, "confirm_authorized": True, **extra})


def test_scan_is_saved_and_listed(lab_mode):
    body = scan(lab_mode).json()
    assert isinstance(body["scan_id"], int)
    listing = client.get("/api/v1/history").json()
    assert listing["total"] == 1 and listing["items"][0]["id"] == body["scan_id"]
    assert listing["items"][0]["overall_grade"] == "F"
    assert "tls" not in listing["items"][0]     # list rows are light summaries


def test_save_false_stores_nothing(lab_mode):
    body = scan(lab_mode, save=False).json()
    assert body["scan_id"] is None
    assert client.get("/api/v1/history").json()["total"] == 0


def test_saved_report_matches_the_original(lab_mode):
    original = scan(lab_mode).json()
    stored = client.get(f"/api/v1/history/{original['scan_id']}").json()
    assert stored["overall_grade"] == original["overall_grade"] and stored["overall_score"] == original["overall_score"]
    assert stored["summary"] == original["summary"]


def test_unknown_ids_give_404(lab_mode):
    for path in ("/api/v1/history/999", "/api/v1/history/999/export"):
        assert client.get(path).status_code == 404
    assert client.delete("/api/v1/history/999").status_code == 404
    assert client.get("/api/v1/history/abc").status_code == 422


def test_exports(lab_mode):
    sid = scan(lab_mode).json()["scan_id"]
    j = client.get(f"/api/v1/history/{sid}/export?format=json")
    assert j.headers["content-type"].startswith("application/json") and "attachment" in j.headers["content-disposition"]
    assert j.json()["host"] == "localhost"
    c = client.get(f"/api/v1/history/{sid}/export?format=csv")
    assert c.headers["content-type"].startswith("text/csv") and c.text.startswith("scan_id,host")
    assert f"webguardian-localhost-{sid}.csv" in c.headers["content-disposition"]
    h = client.get(f"/api/v1/history/{sid}/export")          # html is the default
    assert h.headers["content-type"].startswith("text/html") and "default-src 'none'" in h.headers["content-security-policy"]
    assert h.headers["x-content-type-options"] == "nosniff" and "tls.expired" not in h.text and "expired" in h.text.lower()
    inline = client.get(f"/api/v1/history/{sid}/export?download=false")
    assert "content-disposition" not in inline.headers
    assert client.get(f"/api/v1/history/{sid}/export?format=pdf").status_code == 422


def test_cookie_secrets_never_reach_storage_or_exports(lab_mode):
    sid = scan(lab_mode).json()["scan_id"]
    for fmt in ("json", "csv", "html"):
        assert "abc123def456" not in client.get(f"/api/v1/history/{sid}/export?format={fmt}").text
    with db.connect(get_settings()) as conn:
        assert "abc123def456" not in conn.execute("SELECT report FROM scans").fetchone()[0]


def test_delete(lab_mode):
    sid = scan(lab_mode).json()["scan_id"]
    assert client.delete(f"/api/v1/history/{sid}").status_code == 204
    assert client.get(f"/api/v1/history/{sid}").status_code == 404
    assert client.get("/api/v1/history").json()["total"] == 0


def test_compare_weak_then_strong_shows_improvement(lab_mode):
    weak = scan(lab_mode, "weak").json()["scan_id"]
    strong = scan(lab_mode, "strong").json()["scan_id"]
    r = client.get(f"/api/v1/history/compare?a={weak}&b={strong}").json()
    assert r["score_change"] == 100 and r["a"]["id"] == weak and r["b"]["id"] == strong
    kinds = {c["id"]: c["change"] for c in r["changes"]}
    assert kinds["tls.expired"] == "fixed" and kinds["headers.hsts"] == "fixed"
    # the order of a and b in the URL does not matter: the older scan is always "a"
    swapped = client.get(f"/api/v1/history/compare?a={strong}&b={weak}").json()
    assert swapped["a"]["id"] == weak and swapped["score_change"] == 100


def test_compare_rules(lab_mode):
    one = scan(lab_mode).json()["scan_id"]
    other = db.save_scan(get_settings(), {"url": "https://other.example/", "host": "other.example", "scanned_at": "t", "duration_ms": 1,
                                          "checks": [], "overall_grade": "N/A", "summary": {}})
    assert client.get(f"/api/v1/history/compare?a={one}&b={one}").status_code == 422
    assert client.get(f"/api/v1/history/compare?a={one}&b={other}").status_code == 422     # different websites
    assert client.get(f"/api/v1/history/compare?a={one}&b=9999").status_code == 404
    assert client.get("/api/v1/history/compare?a=0&b=1").status_code == 422


def test_trend_and_dashboard(lab_mode):
    scan(lab_mode, "weak"); scan(lab_mode, "strong"); scan(lab_mode, "strong")
    trend = client.get("/api/v1/history/trend?host=LOCALHOST").json()          # host matching ignores case
    assert [p["score"] for p in trend] == [0, 100, 100]
    d = client.get("/api/v1/dashboard").json()
    assert d["total_scans"] == 3 and d["total_hosts"] == 1 and d["average_score"] == 67
    assert d["grades"]["A"] == 2 and d["grades"]["F"] == 1
    assert d["hosts"][0]["host"] == "localhost" and d["hosts"][0]["change"] == 0
    assert d["top_findings"] and d["top_findings"][0]["scans"] >= 1 and all(t["severity"] != "pass" for t in d["top_findings"])
    assert len(d["recent"]) == 3 and d["recent"][0]["id"] == 3


def test_filters_and_limits_are_validated(lab_mode):
    scan(lab_mode)
    for bad in ("host=a b", "host=x'%3B--", "limit=0", "limit=101", "offset=-1"):
        assert client.get(f"/api/v1/history?{bad}").status_code == 422, bad
    assert client.get("/api/v1/history?host=nobody.example").json()["total"] == 0
    assert client.get("/api/v1/history/trend").status_code == 422


def test_empty_database_is_fine():
    assert client.get("/api/v1/dashboard").json()["total_scans"] == 0
    assert client.get("/api/v1/history").json() == {"total": 0, "items": []}


def test_broken_database_does_not_hide_the_scan(lab_mode, monkeypatch, tmp_path):
    monkeypatch.setenv("WEBGUARDIAN_DB", str(tmp_path))          # a folder, not a file: opening it fails
    body = scan(lab_mode).json()
    assert body["scan_id"] is None and body["overall_grade"] == "F"
    assert any("could not be saved" in n for n in body["notes"])
    assert client.get("/api/v1/history").status_code == 503
