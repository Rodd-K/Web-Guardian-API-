"""Request and response models (they also drive the Swagger documentation)."""

from pydantic import BaseModel, Field, field_validator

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
        return validate_target_url(value)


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
