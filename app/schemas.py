"""Request and response models (they also drive the Swagger documentation)."""

from typing import Literal

from pydantic import BaseModel, Field, field_validator

from app.config import get_settings
from app.security.url_validator import MAX_URL_LENGTH, validate_target_url


class WebsiteRequest(BaseModel):
    url: str = Field(
        ...,
        max_length=MAX_URL_LENGTH,
        description="Public website to assess. Only http/https on ports 80/443.",
        examples=["https://example.com"],
    )

    @field_validator("url")
    @classmethod
    def check_url(cls, value: str) -> str:
        return validate_target_url(value, lab_mode=get_settings().lab_mode)


class ScanRequest(WebsiteRequest):
    """What a scan needs: the URL, which modules to run, and a permission promise."""

    checks: list[Literal["tls", "headers", "cookies"]] = Field(
        default_factory=lambda: ["tls", "headers", "cookies"],
        min_length=1,
        description="Modules to run: tls (Module 2), headers (Module 3), cookies (Module 4).",
    )
    save: bool = Field(True, description="Store the report in the scan history (Module 5).")
    confirm_authorized: bool = Field(
        False, validate_default=True, description="Must be true: you own this site or have written permission to test it."
    )

    @field_validator("confirm_authorized")
    @classmethod
    def check_permission(cls, value: bool) -> bool:
        if not value:
            raise ValueError("You must confirm you own this site or have written permission to test it.")
        return value


class ConfigResponse(BaseModel):
    version: str
    lab_mode: bool
    rate_limit_per_minute: int
    modules: dict[str, str]
    lab_targets: list[dict[str, str]]
    active: dict[str, object] = {}
    auth_required: bool = False


class ValidationResponse(BaseModel):
    success: bool
    website: str
    message: str
    scan_started: bool


class InfoResponse(BaseModel):
    application: str
    message: str
    version: str
    stage: str


class HealthResponse(BaseModel):
    status: str
    service: str


# ---- Module 5 / 6: history and dashboard ------------------------------------------------------
class HistoryItem(BaseModel):
    id: int
    host: str
    url: str
    scanned_at: str
    duration_ms: int
    overall_score: int | None
    overall_grade: str
    lab_mode: bool
    checks: list[str]
    summary: dict[str, int]


class HistoryList(BaseModel):
    total: int
    items: list[HistoryItem]


class TrendPoint(BaseModel):
    id: int
    scanned_at: str
    score: int | None
    grade: str


class ScanBrief(BaseModel):
    id: int
    host: str
    scanned_at: str
    score: int | None
    grade: str


class Change(BaseModel):
    id: str
    title: str
    before: str | None
    after: str | None
    change: Literal["new", "worse", "better", "fixed", "not_checked", "newly_checked"]


class CompareResponse(BaseModel):
    a: ScanBrief
    b: ScanBrief
    score_change: int | None
    changes: list[Change]
    unchanged: int


class HostRow(BaseModel):
    host: str
    scans: int
    latest_id: int
    latest_grade: str
    latest_score: int | None
    last_scanned: str
    change: int | None


class TopFinding(BaseModel):
    id: str
    title: str
    module: str
    severity: str
    scans: int


class DashboardResponse(BaseModel):
    total_scans: int
    total_hosts: int
    average_score: int | None
    grades: dict[str, int]
    hosts: list[HostRow]
    top_findings: list[TopFinding]
    recent: list[HistoryItem]


# ---------------------------------------------------------------- Module 7: active testing
class VerifyRequest(WebsiteRequest):
    confirm_authorized: bool = Field(
        False, validate_default=True, description="Must be true: you own this site or have written permission to test it."
    )

    @field_validator("confirm_authorized")
    @classmethod
    def check_permission(cls, value: bool) -> bool:
        if not value:
            raise ValueError("You must confirm you own this site or have written permission to test it.")
        return value


class ActiveScanRequest(VerifyRequest):
    save: bool = Field(True, description="Store the report in the scan history.")


class ChallengeResponse(BaseModel):
    origin: str
    token: str
    file_url: str
    file_path: str
    file_contents: str
    verified: bool
    valid_hours: float
    steps: list[str]


class VerifyCheckResponse(BaseModel):
    origin: str
    verified: bool
    expires_at: str | None = None
    message: str


class AuditItem(BaseModel):
    id: int
    at: str
    client: str
    action: str
    origin: str
    detail: str


# ---------------------------------------------------------------- Module 8: API keys
class KeyCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=60, description="Who or what the key is for, e.g. 'Acme SOC'.")
    scopes: list[Literal["scan", "history", "active"]] = Field(
        default_factory=lambda: ["scan", "history"], min_length=1,
        description="scan = passive scans; history = saved scans and dashboard; active = ownership proof + active testing.")


class KeyInfo(BaseModel):
    id: int
    name: str
    prefix: str = Field(description="The first characters of the key, so you can recognise it. Not enough to use it.")
    scopes: list[str]
    created_at: str
    revoked_at: str | None = None
    last_used_at: str | None = None


class KeyCreated(KeyInfo):
    key: str = Field(description="The full key. Shown ONCE; only its hash is stored.")
