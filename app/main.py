from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app import __version__
from app.schemas import (
    HealthResponse,
    InfoResponse,
    ValidationResponse,
    WebsiteRequest,
)

app = FastAPI(
    title="webGuardian API",
    description=(
        "A modular website security assessment API. "
        "Module 1 validates target URLs only; it does not connect to or scan them. "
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
        "stage": "module_1_url_validation",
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
