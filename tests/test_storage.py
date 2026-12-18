"""Module 5: database, comparison logic, dashboard numbers and exports. No network needed."""

import sqlite3

import pytest

from app.config import get_settings
from app.reports import filename, safe_cell, to_csv, to_html
from app.storage import analytics, db


def fake_report(host="example.com", score=80, grade="B", findings=(), when="2026-12-01T10:00:00+00:00", headers_rows=None):
    """A small report shaped like the real one."""
    return {
        "url": f"https://{host}/", "host": host, "scanned_at": when, "duration_ms": 12, "lab_mode": False,
        "checks": ["tls", "headers"], "redirect_chain": [{"url": f"https://{host}/", "status": 200, "location": None}],
        "tls": {"error": None, "available": False, "findings": [
            {"id": fid, "module": fid.split(".")[0], "severity": sev, "title": title, "detail": "d", "fix": "fix it", "evidence": ev}
            for fid, sev, title, ev in findings]},
        "headers": {"error": None, "rows": headers_rows or [], "findings": []},
        "overall_score": score, "overall_grade": grade, "summary": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "pass": 0},
        "notes": [],
    }


def settings():
    return get_settings()   # conftest points WEBGUARDIAN_DB at a fresh temp file


# ---------------------------------------------------------------- database
def test_save_and_read_back():
    sid = db.save_scan(settings(), fake_report(findings=[("tls.expired", "critical", "Expired", None)]))
    report = db.get_scan(settings(), sid)
    assert report["scan_id"] == sid and report["host"] == "example.com"
    assert db.get_scan(settings(), sid + 99) is None


def test_list_newest_first_filter_and_paging():
    for host in ("a.example", "b.example", "a.example"):
        db.save_scan(settings(), fake_report(host=host))
    total, items = db.list_scans(settings())
    assert total == 3 and [i["id"] for i in items] == [3, 2, 1]
    total, items = db.list_scans(settings(), host="a.example")
    assert total == 2 and {i["host"] for i in items} == {"a.example"}
    _, page = db.list_scans(settings(), limit=1, offset=1)
    assert [i["id"] for i in page] == [2]
    assert "report" not in items[0]   # summaries never carry the big report


def test_sql_injection_is_just_text():
    db.save_scan(settings(), fake_report())
    total, items = db.list_scans(settings(), host="x' OR '1'='1")
    assert total == 0 and items == []
    total, _ = db.list_scans(settings(), host="'; DROP TABLE scans; --")
    assert total == 0
    assert db.list_scans(settings())[0] == 1          # the table is still there


def test_delete_also_removes_findings():
    sid = db.save_scan(settings(), fake_report(findings=[("tls.expired", "critical", "Expired", None)]))
    assert db.delete_scan(settings(), sid) is True and db.delete_scan(settings(), sid) is False
    with db.connect(settings()) as conn:
        assert conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 0


def test_oldest_scans_are_pruned(monkeypatch):
    monkeypatch.setenv("WEBGUARDIAN_HISTORY_MAX", "3")
    for _ in range(5):
        db.save_scan(settings(), fake_report())
    _, items = db.list_scans(settings())
    assert [i["id"] for i in items] == [5, 4, 3]


def test_trend_is_oldest_first():
    for score in (40, 60, 90):
        db.save_scan(settings(), fake_report(score=score))
    assert [p["score"] for p in db.trend(settings(), "example.com")] == [40, 60, 90]


# ---------------------------------------------------------------- comparing
def meta(i, score, checks=("tls", "headers", "cookies")):
    return {"id": i, "host": "x", "scanned_at": "t", "overall_score": score, "overall_grade": "B", "checks": list(checks)}


def f(sev, title="T"):
    return {"severity": sev, "title": title}


def test_compare_classifies_every_kind_of_change():
    older = {"tls.fixed": f("high"), "tls.better": f("high"), "tls.worse": f("low"), "tls.same": f("medium"),
             "tls.gone": f("medium"), "tls.passsame": f("pass")}
    newer = {"tls.fixed": f("pass"), "tls.better": f("low"), "tls.worse": f("high"), "tls.same": f("medium"),
             "tls.new": f("medium"), "tls.newpass": f("pass"), "tls.passsame": f("pass")}
    result = analytics.compare_scans(meta(1, 50), meta(2, 70), older, newer)
    kinds = {c["id"]: c["change"] for c in result["changes"]}
    # "tls.gone" vanished from a scan that DID run TLS, so it counts as fixed
    assert kinds == {"tls.fixed": "fixed", "tls.better": "better", "tls.worse": "worse", "tls.new": "new", "tls.gone": "fixed"}
    assert result["unchanged"] == 3 and result["score_change"] == 20
    assert result["changes"][0]["change"] == "worse"       # worst news is listed first


def test_a_fixed_change_is_named_after_the_problem_not_the_passing_check():
    result = analytics.compare_scans(meta(1, 50), meta(2, 90),
                                     {"cookies.httponly": f("high", "Cookies readable by JavaScript (2)")},
                                     {"cookies.httponly": f("pass", "Every cookie has the HttpOnly flag")})
    assert result["changes"][0]["title"] == "Cookies readable by JavaScript (2)"


def test_a_missing_problem_is_only_fixed_if_the_module_really_ran():
    older = {"tls.expired": f("critical"), "headers.hsts": f("medium")}
    # newer scan skipped TLS entirely, and its headers module crashed
    newer = {"headers.error": f("info")}
    kinds = {c["id"]: c["change"] for c in analytics.compare_scans(meta(1, 50), meta(2, 90, ["headers"]), older, newer)["changes"]}
    assert kinds == {"tls.expired": "not_checked", "headers.hsts": "not_checked"}


def test_new_problem_in_a_module_the_older_scan_skipped():
    result = analytics.compare_scans(meta(1, 90, ["tls"]), meta(2, 70), {}, {"headers.csp": f("medium")})
    assert result["changes"][0]["change"] == "newly_checked"


def test_failed_modules_are_recorded_so_comparisons_stay_honest():
    report = fake_report()
    report["headers"] = {"error": "Could not connect", "findings": []}
    sid = db.save_scan(settings(), report)
    assert "headers.error" in db.finding_severities(settings(), sid)


def test_compare_score_change_unknown_when_not_graded():
    assert analytics.compare_scans(meta(1, None), meta(2, 70), {}, {})["score_change"] is None


# ---------------------------------------------------------------- dashboard
def test_dashboard_numbers():
    rows = []
    for i, (host, score, grade) in enumerate([("a", 40, "F"), ("a", 90, "A"), ("b", None, "N/A"), ("b", 70, "C")], start=1):
        rows.append({"id": i, "host": host, "url": "u", "scanned_at": f"t{i}", "duration_ms": 1, "overall_score": score,
                     "overall_grade": grade, "lab_mode": False, "checks": [], "summary": {}})
    result = analytics.build_dashboard({"scans": rows, "top_findings": []})
    assert result["total_scans"] == 4 and result["total_hosts"] == 2
    assert result["average_score"] == 67            # (40 + 90 + 70) / 3: the ungraded scan is not counted
    assert result["grades"] == {"A": 1, "B": 0, "C": 1, "D": 0, "F": 1, "N/A": 1}
    by_host = {h["host"]: h for h in result["hosts"]}
    assert by_host["a"]["change"] == 50 and by_host["a"]["latest_grade"] == "A"
    assert by_host["b"]["change"] is None            # the only earlier scan had no score
    assert result["recent"][0]["id"] == 4


def test_empty_dashboard():
    result = analytics.build_dashboard({"scans": [], "top_findings": []})
    assert result["total_scans"] == 0 and result["average_score"] is None and result["hosts"] == []


# ---------------------------------------------------------------- exports
EVIL = "<script>alert(1)</script>"


def test_html_report_escapes_everything_from_the_server():
    report = fake_report(findings=[("headers.x", "medium", EVIL, EVIL)],
                         headers_rows=[{"name": EVIL, "present": True, "value": EVIL, "status": "fail", "purpose": "p"}])
    report["notes"] = [EVIL]
    page = to_html(report)
    assert "<script" not in page.lower()
    assert "&lt;script&gt;" in page


def test_csv_neutralises_spreadsheet_formulas():
    assert safe_cell("=HYPERLINK(\"http://evil\")") == "'=HYPERLINK(\"http://evil\")"
    assert safe_cell("+1") == "'+1" and safe_cell("-1") == "'-1" and safe_cell("@x") == "'@x"
    assert safe_cell("normal") == "normal" and safe_cell(None) == ""
    text = to_csv(fake_report(findings=[("headers.x", "medium", "=cmd|' /C calc'!A0", "@SUM(1)")]))
    assert "'=cmd" in text and "'@SUM" in text
    first_field = text.splitlines()[1].split(",")[6]
    assert not first_field.startswith("=")


def test_csv_lists_worst_findings_first():
    text = to_csv(fake_report(findings=[("tls.a", "low", "L", None), ("tls.b", "critical", "C", None), ("tls.c", "pass", "P", None)]))
    severities = [line.split(",")[4] for line in text.strip().splitlines()[1:]]
    assert severities == ["critical", "low", "pass"]


def test_download_filename_is_safe():
    assert filename({"host": "ex ample/../x", "scan_id": 7}, "csv") == "webguardian-ex_ample_.._x-7.csv"
