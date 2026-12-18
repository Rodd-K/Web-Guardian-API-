from pathlib import Path

import sqlite3
from typing import Literal

from datetime import datetime, timezone

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.staticfiles import StaticFiles

from app import __version__
from app.config import get_settings
from app import auth, verification
from app.auth import Principal, guard, require_admin
from app import reports
from app.scanner import service
from app.scanner.models import ScanResponse
from app.scanner.network import TargetRefused
from app.storage import analytics, db
from app.schemas import (
    CompareResponse,
    ActiveScanRequest,
    AuditItem,
    ChallengeResponse,
    KeyCreateRequest,
    KeyCreated,
    KeyInfo,
    ConfigResponse,
    DashboardResponse,
    HealthResponse,
    HistoryList,
    InfoResponse,
    ScanRequest,
    TrendPoint,
    ValidationResponse,
    VerifyCheckResponse,
    VerifyRequest,
    WebsiteRequest,
)

app = FastAPI(
    title="webGuardian API",
    description=(
        "A modular website security assessment API. "
        "Module 1 validates URLs. Module 2 checks SSL/TLS, Module 3 security headers, "
        "Module 4 cookies and information disclosure. Module 5 keeps a SQLite scan history with "
        "exports and comparisons; Module 6 is the dashboard at /ui/. Module 7 is controlled active testing, only for websites "
        "whose ownership you prove first. Passive scans send one GET per hop; all scans need confirm_authorized=true. "
        "A simple browser page that uses this API is at /ui/."
    ),
    version=__version__,
)


@app.get("/", response_model=InfoResponse, tags=["General"])
def home():
    """Basic information about the running application."""
    return {
        "application": "webGuardian",
        "message": "Website Security Assessment API is running",
        "version": __version__,
        "stage": "module_8_api_keys",
    }


@app.get("/health", response_model=HealthResponse, tags=["General"])
def health_check():
    """Report whether the API process is responding."""
    return {"status": "healthy", "service": "webGuardian"}


@app.post("/api/v1/validate", response_model=ValidationResponse, tags=["Validation"])
def validate_website(request: WebsiteRequest, principal: Principal = Depends(guard("scan"))):
    """Check a URL against the safety rules. No network request is made.

    Invalid URLs are rejected with HTTP 422 before this function runs.
    """
    return {
        "success": True,
        "website": request.url,
        "message": "URL passed initial validation.",
        "scan_started": False,
    }


LAB_TARGETS = [
    {"name": "Weak practice site", "url": "https://localhost:8443/", "expect": "low grade"},
    {"name": "Strong practice site", "url": "https://localhost:8444/", "expect": "high grade"},
    {"name": "HTTP to HTTPS redirect", "url": "http://localhost:8080/", "expect": "follows redirect"},
]


@app.get("/api/v1/config", response_model=ConfigResponse, tags=["General"])
def config():
    """Tell the UI what this server allows (for example whether lab mode is on)."""
    settings = get_settings()
    return {
        "version": __version__,
        "lab_mode": settings.lab_mode,
        "rate_limit_per_minute": settings.rate_limit_per_minute,
        "modules": {"tls": "Module 2: SSL/TLS", "headers": "Module 3: Security headers", "cookies": "Module 4: Cookies and disclosure"},
        "lab_targets": LAB_TARGETS if settings.lab_mode else [],
        "auth_required": settings.auth_required,
        "active": {
            "name": "Module 7: Active testing",
            "rate_limit_per_minute": settings.active_rate_limit_per_minute,
            "max_requests": settings.active_max_requests,
            "delay_seconds": settings.active_delay,
            "verify_valid_hours": settings.verify_ttl_hours,
            "verify_path": verification.WELL_KNOWN_PATH,
        },
    }


def _scan(request: ScanRequest, checks: list[str], principal: Principal) -> ScanResponse:
    settings = get_settings()
    try:
        report = service.run_scan(request.url, checks, settings)
    except TargetRefused as error:
        raise HTTPException(status_code=422, detail=str(error))
    if request.save:
        try:
            report.scan_id = db.save_scan(settings, report.model_dump(), principal.owner)
        except (sqlite3.Error, OSError):
            # A broken database must never hide a finished scan from the user.
            report.notes.append("The scan could not be saved to the history.")
    return report


@app.post("/api/v1/scan", response_model=ScanResponse, tags=["Scanner"])
def scan_website(request: ScanRequest, principal: Principal = Depends(guard("scan"))):
    """Run the chosen modules (default: all three) and return one combined report."""
    return _scan(request, request.checks, principal)


@app.post("/api/v1/scan/tls", response_model=ScanResponse, tags=["Scanner"])
def scan_tls(request: ScanRequest, principal: Principal = Depends(guard("scan"))):
    """Module 2 only: certificate, protocol versions and cipher."""
    return _scan(request, ["tls"], principal)


@app.post("/api/v1/scan/headers", response_model=ScanResponse, tags=["Scanner"])
def scan_headers(request: ScanRequest, principal: Principal = Depends(guard("scan"))):
    """Module 3 only: security headers."""
    return _scan(request, ["headers"], principal)


@app.post("/api/v1/scan/cookies", response_model=ScanResponse, tags=["Scanner"])
def scan_cookies(request: ScanRequest, principal: Principal = Depends(guard("scan"))):
    """Module 4 only: cookie flags and information disclosure."""
    return _scan(request, ["cookies"], principal)



# ---------------------------------------------------------------------------
# MODULE 7: ownership verification + controlled active testing
# ---------------------------------------------------------------------------
def _client(request: Request, principal: Principal) -> str:
    ip = request.client.host if request.client else "unknown"
    return ip if principal.is_local else f"{principal.name} ({ip})"


def _audit(settings, http: Request, principal: Principal, action: str, origin: str, detail: str = "") -> None:
    """Best effort: a broken log must not hide the result, but it is attempted for every action."""
    try:
        db.add_audit(settings, _client(http, principal), action, origin, detail, datetime.now(timezone.utc).isoformat(), principal.owner)
    except (sqlite3.Error, OSError):
        pass


@app.post("/api/v1/verify/challenge", response_model=ChallengeResponse, tags=["Active testing"])
def verify_challenge(body: VerifyRequest, http: Request, principal: Principal = Depends(guard("active"))):
    """Step 1: get a secret token and the file you must publish on your website to prove ownership."""
    settings = get_settings()
    try:
        result = verification.create_challenge(settings, body.url, principal.owner)
    except (sqlite3.Error, OSError):
        raise _db_unavailable(None)
    _audit(settings, http, principal, "challenge", result["origin"])
    return result


@app.post("/api/v1/verify/check", response_model=VerifyCheckResponse, tags=["Active testing"])
def verify_check(body: VerifyRequest, http: Request, principal: Principal = Depends(guard("active"))):
    """Step 2: we fetch the file and compare the token."""
    settings = get_settings()
    try:
        result = verification.check_verification(settings, body.url, principal.owner)
    except TargetRefused as error:
        raise HTTPException(status_code=422, detail=str(error))
    except (sqlite3.Error, OSError):
        raise _db_unavailable(None)
    _audit(settings, http, principal, "verify_ok" if result["verified"] else "verify_failed", result["origin"], result["message"])
    return result


@app.post("/api/v1/active-scan", response_model=ScanResponse, tags=["Active testing"])
def active_scan(body: ActiveScanRequest, http: Request, principal: Principal = Depends(guard("active", strict=True))):
    """Module 7: run the fixed, non-destructive active checks. Refused (403) unless ownership is verified."""
    settings = get_settings()
    try:
        origin = verification.require_verified(settings, body.url, principal.owner)
    except verification.NotVerified as error:
        _audit(settings, http, principal, "active_refused", verification.origin_of(body.url)[3], "not verified")
        raise HTTPException(status_code=403, detail=str(error))
    except (sqlite3.Error, OSError):
        raise _db_unavailable(None)
    _audit(settings, http, principal, "active_start", origin)
    try:
        report = service.run_active_scan(body.url, settings)
    except TargetRefused as error:
        raise HTTPException(status_code=422, detail=str(error))
    _audit(settings, http, principal, "active_done", origin,
           f"{report.active.requests_made} requests" + (f"; {report.active.stopped_early}" if report.active.stopped_early else ""))
    if body.save:
        try:
            report.scan_id = db.save_scan(settings, report.model_dump(), principal.owner)
        except (sqlite3.Error, OSError):
            report.notes.append("The scan could not be saved to the history.")
    return report


@app.get("/api/v1/audit", response_model=list[AuditItem], tags=["Active testing"])
def audit_log(limit: int = Query(50, ge=1, le=200), principal: Principal = Depends(guard("active"))):
    """The audit log: who asked for a token, verified, or ran an active scan, and when. Each key sees only its own."""
    try:
        return db.list_audit(get_settings(), limit, principal.owner)
    except (sqlite3.Error, OSError):
        raise _db_unavailable(None)


# ---------------------------------------------------------------------------
# MODULE 8: API keys (administrator endpoints). Needs WEBGUARDIAN_ADMIN_KEY, sent as X-Admin-Key.
# ---------------------------------------------------------------------------
@app.post("/api/v1/admin/keys", response_model=KeyCreated, status_code=201, tags=["API keys"], dependencies=[Depends(require_admin)])
def create_api_key(body: KeyCreateRequest, http: Request):
    """Make a key for a customer. The plain key is in this response ONLY, so copy it now."""
    settings = get_settings()
    try:
        made = auth.new_key(settings, body.name.strip(), list(dict.fromkeys(body.scopes)))
    except (sqlite3.Error, OSError) as error:
        raise _db_unavailable(error)
    _audit(settings, http, auth.LOCAL, "key_created", "-", f"key #{made['id']} '{made['name']}' scopes={','.join(made['scopes'])}")
    return made


@app.get("/api/v1/admin/keys", response_model=list[KeyInfo], tags=["API keys"], dependencies=[Depends(require_admin)])
def list_api_keys():
    """All keys with their scopes and last use. Never the secrets."""
    try:
        return db.list_keys(get_settings())
    except (sqlite3.Error, OSError) as error:
        raise _db_unavailable(error)


@app.delete("/api/v1/admin/keys/{key_id}", status_code=204, tags=["API keys"], dependencies=[Depends(require_admin)])
def revoke_api_key(key_id: int, http: Request):
    """Stop a key working immediately."""
    settings = get_settings()
    try:
        done = db.revoke_key(settings, key_id, auth.now_iso())
    except (sqlite3.Error, OSError) as error:
        raise _db_unavailable(error)
    if not done:
        raise HTTPException(status_code=404, detail="No active key with that id.")
    _audit(settings, http, auth.LOCAL, "key_revoked", "-", f"key #{key_id}")
    return Response(status_code=204)


# ---------------------------------------------------------------------------
# MODULE 5: scan history, exports, comparison.   MODULE 6: dashboard numbers.
# ---------------------------------------------------------------------------
HOST_PATTERN = r"^[A-Za-z0-9.-]{1,253}$"


def _db_unavailable(error: Exception):
    return HTTPException(status_code=503, detail="The scan history database is not available.")


@app.get("/api/v1/history", response_model=HistoryList, tags=["History"])
def list_history(host: str | None = Query(None, pattern=HOST_PATTERN, description="Only scans of this website."),
                 principal: Principal = Depends(guard("history")),
                 limit: int = Query(25, ge=1, le=100), offset: int = Query(0, ge=0)):
    """Saved scans, newest first (without the full reports)."""
    try:
        total, items = db.list_scans(get_settings(), host.lower() if host else None, limit, offset, principal.owner)
    except (sqlite3.Error, OSError) as error:
        raise _db_unavailable(error)
    return {"total": total, "items": items}


@app.get("/api/v1/history/trend", response_model=list[TrendPoint], tags=["History"])
def history_trend(host: str = Query(..., pattern=HOST_PATTERN), limit: int = Query(50, ge=1, le=200), principal: Principal = Depends(guard("history"))):
    """Score of every saved scan of one website, oldest to newest (for a line chart)."""
    try:
        return db.trend(get_settings(), host.lower(), limit, principal.owner)
    except (sqlite3.Error, OSError) as error:
        raise _db_unavailable(error)


@app.get("/api/v1/history/compare", response_model=CompareResponse, tags=["History"])
def compare_history(a: int = Query(..., ge=1), b: int = Query(..., ge=1), principal: Principal = Depends(guard("history"))):
    """What got better or worse between two scans of the SAME website."""
    if a == b:
        raise HTTPException(status_code=422, detail="Pick two different scans to compare.")
    settings = get_settings()
    try:
        rows = {i: next(iter(db.list_scans_by_ids(settings, [i], principal.owner)), None) for i in (a, b)}
        if rows[a] is None or rows[b] is None:
            raise HTTPException(status_code=404, detail="One of those scans does not exist.")
        older, newer = sorted((rows[a], rows[b]), key=lambda r: r["id"])
        if older["host"] != newer["host"]:
            raise HTTPException(status_code=422, detail="Both scans must be of the same website.")
        return analytics.compare_scans(older, newer, db.finding_severities(settings, older["id"]), db.finding_severities(settings, newer["id"]))
    except (sqlite3.Error, OSError) as error:
        raise _db_unavailable(error)


@app.get("/api/v1/history/{scan_id}", response_model=ScanResponse, tags=["History"])
def get_history_item(scan_id: int, principal: Principal = Depends(guard("history"))):
    """One saved report, exactly as it was when scanned."""
    try:
        report = db.get_scan(get_settings(), scan_id, principal.owner)
    except (sqlite3.Error, OSError) as error:
        raise _db_unavailable(error)
    if report is None:
        raise HTTPException(status_code=404, detail="No scan with that id.")
    return report


@app.get("/api/v1/history/{scan_id}/export", tags=["History"])
def export_history_item(scan_id: int, format: Literal["json", "csv", "html"] = "html", download: bool = True,
                        principal: Principal = Depends(guard("history"))):
    """Download a saved report as JSON, CSV (one row per finding) or a standalone HTML page."""
    try:
        report = db.get_scan(get_settings(), scan_id, principal.owner)
    except (sqlite3.Error, OSError) as error:
        raise _db_unavailable(error)
    if report is None:
        raise HTTPException(status_code=404, detail="No scan with that id.")
    body, media = {"json": (reports.to_json, "application/json"), "csv": (reports.to_csv, "text/csv; charset=utf-8"),
                   "html": (reports.to_html, "text/html; charset=utf-8")}[format]
    headers = {"X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"}
    if download:
        headers["Content-Disposition"] = f'attachment; filename="{reports.filename(report, format)}"'
    return Response(content=body(report), media_type=media, headers=headers)


@app.delete("/api/v1/history/{scan_id}", status_code=204, tags=["History"])
def delete_history_item(scan_id: int, principal: Principal = Depends(guard("history"))):
    """Remove one saved scan."""
    try:
        deleted = db.delete_scan(get_settings(), scan_id, principal.owner)
    except (sqlite3.Error, OSError) as error:
        raise _db_unavailable(error)
    if not deleted:
        raise HTTPException(status_code=404, detail="No scan with that id.")
    return Response(status_code=204)


@app.get("/api/v1/dashboard", response_model=DashboardResponse, tags=["History"])
def dashboard(principal: Principal = Depends(guard("history"))):
    """Totals, grade counts, one row per website and the most common problems."""
    try:
        return analytics.build_dashboard(db.dashboard_data(get_settings(), principal.owner))
    except (sqlite3.Error, OSError) as error:
        raise _db_unavailable(error)


# ---------------------------------------------------------------------------
# The FRONTEND: a plain web page (HTML + CSS + JavaScript) that talks to the
# API above. FastAPI just hands the files in app/static/ to the browser.
#
#   Open  http://127.0.0.1:8000/ui/  while the server is running.
#
# This line goes LAST so it can never hide the API routes defined above.
# html=True makes /ui/ show index.html automatically.
# ---------------------------------------------------------------------------
STATIC_DIR = Path(__file__).resolve().parent / "static"
app.mount("/ui", StaticFiles(directory=STATIC_DIR, html=True), name="ui")
