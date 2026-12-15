from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles

from app import __version__
from app.config import get_settings
from app.ratelimit import rate_limit
from app.scanner import service
from app.scanner.models import ScanResponse
from app.scanner.network import TargetRefused
from app.schemas import (
    ConfigResponse,
    HealthResponse,
    InfoResponse,
    ScanRequest,
    ValidationResponse,
    WebsiteRequest,
)

app = FastAPI(
    title="webGuardian API",
    description=(
        "A modular website security assessment API. "
        "Module 1 validates URLs. Module 2 checks SSL/TLS, Module 3 security headers, "
        "Module 4 cookies and information disclosure. Scans are passive (one GET per hop) "
        "and need confirm_authorized=true. "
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
        "stage": "module_4_tls_headers_cookies",
    }


@app.get("/health", response_model=HealthResponse, tags=["General"])
def health_check():
    """Report whether the API process is responding."""
    return {"status": "healthy", "service": "webGuardian"}


@app.post("/api/v1/validate", response_model=ValidationResponse, tags=["Validation"])
def validate_website(request: WebsiteRequest):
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
    }


def _scan(url: str, checks: list[str]) -> ScanResponse:
    try:
        return service.run_scan(url, checks, get_settings())
    except TargetRefused as error:
        raise HTTPException(status_code=422, detail=str(error))


@app.post("/api/v1/scan", response_model=ScanResponse, tags=["Scanner"], dependencies=[Depends(rate_limit)])
def scan_website(request: ScanRequest):
    """Run the chosen modules (default: all three) and return one combined report."""
    return _scan(request.url, request.checks)


@app.post("/api/v1/scan/tls", response_model=ScanResponse, tags=["Scanner"], dependencies=[Depends(rate_limit)])
def scan_tls(request: ScanRequest):
    """Module 2 only: certificate, protocol versions and cipher."""
    return _scan(request.url, ["tls"])


@app.post("/api/v1/scan/headers", response_model=ScanResponse, tags=["Scanner"], dependencies=[Depends(rate_limit)])
def scan_headers(request: ScanRequest):
    """Module 3 only: security headers."""
    return _scan(request.url, ["headers"])


@app.post("/api/v1/scan/cookies", response_model=ScanResponse, tags=["Scanner"], dependencies=[Depends(rate_limit)])
def scan_cookies(request: ScanRequest):
    """Module 4 only: cookie flags and information disclosure."""
    return _scan(request.url, ["cookies"])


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
