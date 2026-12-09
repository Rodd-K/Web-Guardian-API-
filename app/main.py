from fastapi import FastAPI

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
        "Module 1 validates target URLs only; it does not connect to or scan them."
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
