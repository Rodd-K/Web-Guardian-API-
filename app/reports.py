"""Module 5: downloadable reports (JSON, CSV and a standalone HTML page).

THE DANGER HERE: a scanned server decides some of the text in a report (header
values, cookie names). A hostile server could send "<script>..." or "=HYPERLINK(...)".
So:

    HTML  every piece of text goes through html.escape(), and the download is
          served with a Content-Security-Policy that forbids scripts.
    CSV   Excel and Sheets treat a cell that starts with = + - or @ as a FORMULA
          ("CSV injection"). We put an apostrophe in front of such cells.
"""

import csv
import io
import json
import re
from html import escape

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "pass"]
FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")


def safe_cell(value) -> str:
    """Make a value safe to put in a CSV cell."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(FORMULA_STARTS) else text


def filename(report: dict, extension: str) -> str:
    host = re.sub(r"[^a-z0-9.-]", "_", str(report.get("host", "site")).lower())
    return f"webguardian-{host}-{report.get('scan_id', 'scan')}.{extension}"


def all_findings(report: dict) -> list[dict]:
    found = []
    for key in ("tls", "headers", "cookies", "disclosure", "active"):
        module = report.get(key)
        if module and not module.get("error"):
            found += module.get("findings", [])
    return sorted(found, key=lambda f: SEVERITY_ORDER.index(f["severity"]))


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2)


def to_csv(report: dict) -> str:
    """One row per finding, worst first."""
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["scan_id", "host", "scanned_at", "module", "severity", "check", "title", "detail", "fix", "evidence"])
    for f in all_findings(report):
        row = [report.get("scan_id"), report["host"], report["scanned_at"], f["module"], f["severity"], f["id"],
               f["title"], f["detail"], f.get("fix"), f.get("evidence")]
        writer.writerow([safe_cell(v) for v in row])
    return out.getvalue()


# ---- HTML ---------------------------------------------------------------------------------
CSS = """
body{font-family:system-ui,Segoe UI,Arial,sans-serif;max-width:900px;margin:24px auto;padding:0 16px;color:#1f2430;line-height:1.5}
h1{margin-bottom:0} h2{margin-top:28px;border-bottom:2px solid #dde2ec;padding-bottom:4px}
.meta{color:#5b6475;margin-top:2px}
.hero{display:flex;gap:18px;align-items:center;margin:18px 0}
.grade{width:84px;height:84px;border-radius:50%;border:6px solid;display:grid;place-items:center;font-size:2.6rem;font-weight:800}
.g-A,.g-B{color:#137333;background:#e1f4e6}.g-C,.g-D{color:#b06000;background:#fdf0d5}.g-F{color:#c5221f;background:#fde7e6}.g-N{color:#5b6475;background:#f5f7fb}
table{border-collapse:collapse;width:100%;font-size:.9rem;margin:8px 0}th,td{border:1px solid #dde2ec;padding:6px 8px;text-align:left;vertical-align:top}th{background:#f5f7fb}
.sev{font-weight:700}.sev-critical,.sev-high{color:#c5221f}.sev-medium{color:#b06000}.sev-low{color:#0b57d0}.sev-info{color:#5b6475}.sev-pass{color:#137333}
code{font-family:ui-monospace,Consolas,monospace;font-size:.85em;word-break:break-all}
footer{margin-top:30px;color:#5b6475;font-size:.85rem}
@media print{body{margin:0}}
"""


def _e(value) -> str:
    return escape("" if value is None else str(value), quote=True)


def _table(headers: list[str], rows: list[list]) -> str:
    head = "".join(f"<th>{_e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def to_html(report: dict) -> str:
    """A self-contained page (no scripts, no external files) that prints well."""
    grade = report.get("overall_grade", "N/A")
    gclass = "g-N" if grade == "N/A" else f"g-{grade}"
    score = report.get("overall_score")
    parts = [
        f"<h1>webGuardian security report</h1>",
        f"<p class='meta'>{_e(report['url'])} &middot; scanned {_e(report['scanned_at'][:19].replace('T', ' '))} UTC"
        f" &middot; scan #{_e(report.get('scan_id', '-'))}</p>",
        f"<div class='hero'><div class='grade {gclass}'>{_e(grade)}</div><div><strong>{_e(score) if score is not None else 'Not graded'}"
        f"{' out of 100' if score is not None else ''}</strong><br>" +
        " &middot; ".join(f"{_e(report['summary'].get(s, 0))} {s}" for s in SEVERITY_ORDER) + "</div></div>",
    ]
    if report.get("notes"):
        parts.append("<ul>" + "".join(f"<li>{_e(n)}</li>" for n in report["notes"]) + "</ul>")
    if report.get("redirect_chain"):
        parts.append("<p><strong>Path followed:</strong> " + " &rarr; ".join(
            f"<code>{_e(h['status'])} {_e(h['url'])}</code>" for h in report["redirect_chain"]) + "</p>")

    findings = all_findings(report)
    problems = [f for f in findings if f["severity"] != "pass"]
    parts.append("<h2>Findings</h2>")
    if problems:
        parts.append(_table(["Severity", "Module", "Problem", "How to fix"], [
            [f"<span class='sev sev-{_e(f['severity'])}'>{_e(f['severity']).capitalize()}</span>", _e(f["module"]),
             f"<strong>{_e(f['title'])}</strong><br>{_e(f['detail'])}" + (f"<br><code>{_e(f['evidence'])}</code>" if f.get("evidence") else ""),
             _e(f.get("fix") or "")] for f in problems]))
    else:
        parts.append("<p>No problems found by the modules that ran.</p>")
    passed = [f for f in findings if f["severity"] == "pass"]
    if passed:
        parts.append(f"<p>{len(passed)} checks passed: " + ", ".join(_e(f["title"]) for f in passed) + ".</p>")

    tls = report.get("tls")
    if tls and not tls.get("error") and tls.get("available"):
        cert = tls.get("certificate") or {}
        rows = [["Protocol", tls.get("protocol")], ["Cipher", tls.get("cipher")], ["Trusted", tls.get("trusted")],
                ["Issued to", cert.get("subject")], ["Issued by", cert.get("issuer")],
                ["Valid", f"{(cert.get('not_before') or '')[:10]} to {(cert.get('not_after') or '')[:10]} ({cert.get('days_remaining')} days left)"],
                ["Key", f"{cert.get('key_type')} {cert.get('key_bits') or ''}"], ["Names", ", ".join(cert.get("san") or [])]]
        parts.append("<h2>Module 2: SSL/TLS</h2>" + _table(["Item", "Value"], [[_e(k), _e(v)] for k, v in rows]))
    hdr = report.get("headers")
    if hdr and not hdr.get("error"):
        parts.append("<h2>Module 3: Security headers</h2>" + _table(["Header", "Result", "Value"], [
            [f"<code>{_e(r['name'])}</code>", _e(r["status"]), f"<code>{_e(r['value'])}</code>" if r.get("present") else "not sent"] for r in hdr["rows"]]))
    ck = report.get("cookies")
    if ck and not ck.get("error") and ck.get("cookies"):
        parts.append("<h2>Module 4: Cookies</h2>" + _table(["Cookie", "Secure", "HttpOnly", "SameSite"], [
            [f"<code>{_e(c['name'])}</code>", _e(c["secure"]), _e(c["http_only"]), _e(c["same_site"] or "not set")] for c in ck["cookies"]]))
    parts.append("<footer>Passive checks only. A good grade means well configured, not secure. Only scan sites you own or have written permission to test.</footer>")
    return ("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
            f"<title>webGuardian report - {_e(report['host'])}</title><style>{CSS}</style></head><body>" + "".join(parts) + "</body></html>")
