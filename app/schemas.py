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
