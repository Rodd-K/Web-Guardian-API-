"""Pure-function tests: facts in, findings out. No network needed."""

from datetime import datetime, timedelta, timezone

from app.scanner.cookie_check import analyze_cookies, analyze_disclosure, parse_set_cookie
from app.scanner.header_check import analyze_headers
from app.scanner.models import Finding, grade_for, score_findings
from app.scanner.tls_check import hostname_matches


def ids(findings, severity=None):
    return {f.id for f in findings if severity is None or f.severity == severity}


def test_scoring_and_grades():
    f = lambda s: Finding(id="x", module="m", severity=s, title="t", detail="d")
    assert score_findings([]) == 100
    assert score_findings([f("critical")]) == 60
    assert score_findings([f("high"), f("medium"), f("low"), f("info"), f("pass")]) == 66
    assert score_findings([f("critical")] * 5) == 0
    assert [grade_for(s) for s in (100, 90, 89, 80, 65, 50, 49)] == ["A", "A", "B", "B", "C", "D", "F"]


def test_hostname_matching():
    assert hostname_matches("example.com", ["example.com"], [])
    assert hostname_matches("www.example.com", ["*.example.com"], [])
    assert not hostname_matches("a.b.example.com", ["*.example.com"], [])  # wildcard = one label
    assert not hostname_matches("example.com", ["*.example.com"], [])
    assert hostname_matches("127.0.0.1", [], ["127.0.0.1"])
    assert not hostname_matches("evil.com", ["example.com"], [])


def test_headers_all_missing():
    _, findings = analyze_headers([], over_https=True)
    assert {"headers.hsts", "headers.csp", "headers.framing"} <= ids(findings, "medium")
    assert "headers.nosniff" in ids(findings, "low")


def test_headers_good():
    good = [
        ("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
        ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("Permissions-Policy", "camera=()"),
        ("Cross-Origin-Opener-Policy", "same-origin"),
    ]
    _, findings = analyze_headers(good, over_https=True)
    assert not ids(findings, "medium") and not ids(findings, "high") and not ids(findings, "low")


def test_weak_values_are_flagged():
    bad = [("Strict-Transport-Security", "max-age=10"), ("Content-Security-Policy", "default-src *; script-src 'unsafe-inline'"),
           ("X-Content-Type-Options", "yes"), ("Referrer-Policy", "unsafe-url"),
           ("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true")]
    _, findings = analyze_headers(bad, over_https=True)
    assert {"headers.hsts", "headers.csp", "headers.nosniff", "headers.referrer", "headers.cors"} <= ids(findings)
    assert not {"headers.hsts", "headers.csp"} & ids(findings, "pass")


def test_parse_cookie_never_keeps_value():
    parsed = parse_set_cookie("sid=supersecret; Path=/; Secure; HttpOnly; SameSite=Lax")
    assert "supersecret" not in str(parsed)
    assert parsed["name"] == "sid"


def test_cookie_findings():
    rows, findings = analyze_cookies([("sid=abc; Path=/", "https"), ("theme=dark", "https")])
    assert {"cookies.secure", "cookies.httponly", "cookies.samesite"} <= ids(findings, "high") | ids(findings, "medium")
    good_rows, good = analyze_cookies([("__Host-s=abc; Path=/; Secure; HttpOnly; SameSite=Strict", "https")])
    assert not ids(good, "high") and not ids(good, "medium")
    assert "abc" not in repr(good_rows) + repr(good)


def test_cookie_over_http_and_none_cookie_list():
    _, findings = analyze_cookies([("a=1; Secure; HttpOnly; SameSite=Lax", "http")])
    assert "cookies.http" in ids(findings)
    rows, findings = analyze_cookies([])
    assert rows == []


def test_disclosure():
    _, findings = analyze_disclosure([("Server", "Apache/2.2.15 (CentOS)"), ("X-Powered-By", "PHP/5.3.3"),
                                      ("X-Backend", "10.0.0.5")], ["PHPSESSID"])
    assert {"disclosure.server", "disclosure.x_powered_by"} <= ids(findings)
    _, clean = analyze_disclosure([("Server", "webserver")], [])
    assert not ids(clean, "medium")
