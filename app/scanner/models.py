"""Report shapes and scoring rules shared by all scanner modules.

Every module returns a list of FINDINGS. A finding says what was seen, why it
matters, and how to fix it. The score is simply 100 minus a penalty per finding,
so students can see exactly how a grade was earned.
"""

from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low", "info", "pass"]

# Worst first. The UI sorts findings in this order.
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "pass"]

# Points taken off 100 for each finding of that severity.
PENALTY = {"critical": 40, "high": 20, "medium": 10, "low": 4, "info": 0, "pass": 0}


class Finding(BaseModel):
    id: str = Field(description="Stable name of the check, for example 'tls.expired'.")
    module: str = Field(description="tls, headers, cookies or disclosure.")
    severity: Severity
    title: str = Field(description="One short line.")
    detail: str = Field(description="What was seen and why it matters.")
    fix: str | None = Field(default=None, description="How to fix it.")
    evidence: str | None = Field(default=None, description="The exact value that was seen, if any.")


def score_findings(findings: list[Finding]) -> int:
    """100 minus the penalty of every finding, never below 0."""
    return max(0, 100 - sum(PENALTY[f.severity] for f in findings))


def grade_for(score: int | None) -> str:
    if score is None:
        return "N/A"
    for limit, letter in ((90, "A"), (80, "B"), (65, "C"), (50, "D")):
        if score >= limit:
            return letter
    return "F"


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: SEVERITY_ORDER.index(f.severity))


class ModuleReport(BaseModel):
    """Fields every module report has."""

    findings: list[Finding] = []
    score: int | None = None
    grade: str = "N/A"
    error: str | None = Field(default=None, description="Set when the module could not run.")

    def finish(self) -> "ModuleReport":
        """Sort the findings and work out the score and grade."""
        self.findings = sort_findings(self.findings)
        if self.error is None:
            self.score = score_findings(self.findings)
            self.grade = grade_for(self.score)
        return self


# ---------------------------------------------------------------- Module 2: TLS
class CertInfo(BaseModel):
    subject: str
    issuer: str
    not_before: str
    not_after: str
    days_remaining: int
    san: list[str]
    hostname_match: bool
    key_type: str
    key_bits: int | None
    signature_hash: str
    self_signed: bool


class TlsReport(ModuleReport):
    host: str
    port: int
    available: bool = False
    protocol: str | None = None
    cipher: str | None = None
    cipher_bits: int | None = None
    supports_tls13: bool | None = None
    legacy_protocols_accepted: list[str] = []
    legacy_test: str = Field(
        default="skipped",
        description="rejected (good), accepted (bad), not_testable (this computer cannot try) or skipped.",
    )
    trusted: bool | None = None
    trust_error: str | None = None
    certificate: CertInfo | None = None


# ------------------------------------------------------------ Module 3: headers
class HeaderRow(BaseModel):
    name: str
    present: bool
    value: str | None = None
    status: Literal["pass", "warn", "fail", "info"]
    purpose: str = Field(description="What this header protects against, in plain English.")


class HeadersReport(ModuleReport):
    final_url: str | None = None
    status_code: int | None = None
    over_https: bool | None = None
    rows: list[HeaderRow] = []


# ------------------------------------------------------------- Module 4: cookies
class CookieRow(BaseModel):
    name: str
    value_length: int = Field(description="The value itself is never returned, only its length.")
    secure: bool
    http_only: bool
    same_site: str | None
    domain: str | None
    path: str | None
    persistent: bool
    lifetime_days: float | None
    set_over: Literal["https", "http"]
    session_like: bool
    issues: list[str] = []


class CookiesReport(ModuleReport):
    cookies: list[CookieRow] = []


class DisclosureRow(BaseModel):
    header: str
    value: str
    status: Literal["fail", "warn", "info"]
    note: str


class DisclosureReport(ModuleReport):
    items: list[DisclosureRow] = []


# ------------------------------------------------------------------ whole scan
# ---------------------------------------------------------------- Module 7: active testing
class RequestRecord(BaseModel):
    """One request webGuardian sent to the target. The full list is shown so nothing is hidden."""

    method: str
    path: str
    status: int | None = None
    note: str | None = None


class ActiveReport(ModuleReport):
    origin: str = ""
    requests_made: int = 0
    requests: list[RequestRecord] = []
    stopped_early: str | None = Field(default=None, description="Why the run ended before all checks were done, if it did.")


class RedirectHop(BaseModel):
    url: str
    status: int
    location: str | None = None


class ScanResponse(BaseModel):
    scan_id: int | None = Field(None, description="Id in the scan history (Module 5), or null if the scan was not saved.")
    url: str
    host: str
    scanned_at: str
    duration_ms: int
    lab_mode: bool
    checks: list[str]
    redirect_chain: list[RedirectHop] = []
    tls: TlsReport | None = None
    headers: HeadersReport | None = None
    cookies: CookiesReport | None = None
    disclosure: DisclosureReport | None = None
    active: ActiveReport | None = None
    overall_score: int | None = None
    overall_grade: str = "N/A"
    summary: dict[str, int] = Field(default_factory=dict, description="Number of findings per severity.")
    notes: list[str] = Field(default_factory=list, description="Things the scan could not do, in plain words.")
