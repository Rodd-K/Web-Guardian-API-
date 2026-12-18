"""Runs the selected modules against one URL and builds the final report.

Order of work:
    1. Fetch the page ONCE (following redirects safely). Modules 3 and 4 both
       read that single response, so the target receives as few requests as possible.
    2. Run the TLS module against the server we ended up on.
    3. Combine all findings into one score and grade.
"""

import time
from datetime import datetime, timezone

from app.config import Settings
from app.scanner import cookie_check, header_check, tls_check
from app.scanner.models import (
    SEVERITY_ORDER,
    CookiesReport,
    DisclosureReport,
    Finding,
    HeadersReport,
    RedirectHop,
    ScanResponse,
    grade_for,
    score_findings,
)
from app.scanner.network import FetchResult, fetch_with_redirects, split_url

ALL_CHECKS = ["tls", "headers", "cookies"]
NEEDS_PAGE = {"headers", "cookies"}


def run_scan(url: str, checks: list[str], settings: Settings) -> ScanResponse:
    """Scan url with the chosen checks. Raises TargetRefused for unsafe targets."""
    started = time.perf_counter()
    scheme, host, port, _ = split_url(url)
    checks = [c for c in ALL_CHECKS if c in checks]  # keep a fixed, safe order
    response = ScanResponse(url=url, host=host, scanned_at=datetime.now(timezone.utc).isoformat(),
                            duration_ms=0, lab_mode=settings.lab_mode, checks=checks)

    # ---- 1. fetch the page once (also tells us where redirects lead)
    fetch = FetchResult()
    if NEEDS_PAGE & set(checks) or "tls" in checks and scheme == "http":
        fetch = fetch_with_redirects(url, settings)  # may raise TargetRefused: the API turns it into HTTP 422
        response.redirect_chain = [RedirectHop(url=hop.url, status=hop.status, location=hop.header("location")) for hop in fetch.hops]
        response.notes += fetch.notes
    final = fetch.final

    # ---- 2. Module 2: TLS, on the server we ended up on
    if "tls" in checks:
        tls_host, tls_port = host, 443
        if final is not None and final.scheme == "https":
            tls_host, tls_port = final.host, final.port
        elif scheme == "https":
            tls_host, tls_port = host, port
        response.tls = tls_check.check_tls(tls_host, tls_port, settings)
        if response.tls.error is None:
            response.tls.findings += _redirect_findings(scheme, fetch)
            response.tls.finish()

    # ---- 3. Modules 3 and 4: read the response we already have
    if NEEDS_PAGE & set(checks):
        _page_modules(response, fetch, checks)

    _summarise(response)
    response.duration_ms = int((time.perf_counter() - started) * 1000)
    return response


def run_active_scan(url: str, settings: Settings, sleep=time.sleep) -> ScanResponse:
    """Module 7. The CALLER must already have checked ownership (verification.require_verified)."""
    from app.scanner import active_check

    started = time.perf_counter()
    _, host, _, _ = split_url(url)
    response = ScanResponse(url=url, host=host, scanned_at=datetime.now(timezone.utc).isoformat(),
                            duration_ms=0, lab_mode=settings.lab_mode, checks=["active"])
    response.active = active_check.run_active(url, settings, sleep)   # may raise TargetRefused
    _summarise(response)
    response.duration_ms = int((time.perf_counter() - started) * 1000)
    return response


def _page_modules(response: ScanResponse, fetch: FetchResult, checks: list[str]) -> None:
    final = fetch.final
    if final is None:
        message = fetch.error or "The page could not be fetched."
        response.notes.append(message)
        if "headers" in checks:
            response.headers = HeadersReport(error=message)
        if "cookies" in checks:
            response.cookies = CookiesReport(error=message)
            response.disclosure = DisclosureReport(error=message)
        return

    if "headers" in checks:
        rows, findings = header_check.analyze_headers(final.headers, over_https=final.scheme == "https")
        response.headers = HeadersReport(final_url=final.url, status_code=final.status,
                                         over_https=final.scheme == "https", rows=rows, findings=findings).finish()

    if "cookies" in checks:
        # Cookies can be set on ANY hop of a redirect chain, so look at all of them.
        raw = [(value, hop.scheme) for hop in fetch.hops for value in hop.header_all("set-cookie")]
        cookies, cookie_findings = cookie_check.analyze_cookies(raw)
        response.cookies = CookiesReport(cookies=cookies, findings=cookie_findings).finish()

        items, leak_findings = cookie_check.analyze_disclosure(final.headers, [c.name for c in cookies])
        response.disclosure = DisclosureReport(items=items, findings=leak_findings).finish()


def _redirect_findings(start_scheme: str, fetch: FetchResult) -> list[Finding]:
    """Does plain HTTP lead to HTTPS, and does anything fall back to HTTP?"""
    findings: list[Finding] = []
    hops = fetch.hops
    if not hops:
        return findings

    def make(fid, severity, title, detail, fix=None):
        return Finding(id=f"tls.{fid}", module="tls", severity=severity, title=title, detail=detail, fix=fix)

    if start_scheme == "http":
        if any(h.scheme == "https" for h in hops):
            findings.append(make("redirect", "pass", "HTTP is redirected to HTTPS", "Visitors who type http:// end up on the secure site."))
        else:
            findings.append(make("redirect", "high", "HTTP is not redirected to HTTPS",
                                 "Visitors who use the plain http:// address stay unencrypted.",
                                 "Send a 301 redirect from every http:// page to its https:// version."))
    for before, after in zip(hops, hops[1:]):
        if before.scheme == "https" and after.scheme == "http":
            findings.append(make("downgrade", "high", "The site redirects from HTTPS back to HTTP",
                                 f"{before.url} sends visitors to the unencrypted {after.url}.", "Redirect only to https:// addresses."))
            break
    return findings


def _summarise(response: ScanResponse) -> None:
    modules = [response.tls, response.headers, response.cookies, response.disclosure, response.active]
    findings: list[Finding] = []
    completed = False
    for module in modules:
        if module is not None and module.error is None:
            findings += module.findings
            # "Could not connect" is not an assessment, so it must not earn a grade.
            only_unreachable = all(f.id == "tls.available" and f.severity != "pass" for f in module.findings)
            if not only_unreachable:
                completed = True
    response.summary = {severity: sum(1 for f in findings if f.severity == severity) for severity in SEVERITY_ORDER}
    if completed:
        response.overall_score = score_findings(findings)
        response.overall_grade = grade_for(response.overall_score)
