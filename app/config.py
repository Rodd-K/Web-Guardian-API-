"""Settings for webGuardian, read from environment variables.

Environment variables let you change behaviour WITHOUT editing code. They are
read every time get_settings() is called, so tests can change them freely.

    WEBGUARDIAN_LAB_MODE      1 = allow scanning practice servers on THIS computer
    WEBGUARDIAN_LAB_CA        path of the practice servers' certificate authority file
    WEBGUARDIAN_RATE_LIMIT    maximum scans per minute per client (default 20)
    WEBGUARDIAN_CONNECT_TIMEOUT / WEBGUARDIAN_READ_TIMEOUT / WEBGUARDIAN_TOTAL_TIMEOUT
                              seconds to wait when connecting / reading / overall

LAB MODE is OFF by default and is meant only for classrooms. It relaxes the
safety rules for loopback addresses (localhost, 127.x.x.x, ::1) and nothing else.
"""

import os
from dataclasses import dataclass


def _env_bool(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _env_number(name: str, default: float) -> float:
    """Read a positive number from the environment, or use the default."""
    try:
        value = float(os.environ.get(name, ""))
    except ValueError:
        return default
    return value if value > 0 else default


@dataclass(frozen=True)
class Settings:
    lab_mode: bool
    lab_ca_file: str | None
    rate_limit_per_minute: int
    connect_timeout: float
    read_timeout: float
    total_timeout: float
    max_redirects: int = 5


def get_settings() -> Settings:
    return Settings(
        lab_mode=_env_bool("WEBGUARDIAN_LAB_MODE"),
        lab_ca_file=os.environ.get("WEBGUARDIAN_LAB_CA") or None,
        rate_limit_per_minute=int(_env_number("WEBGUARDIAN_RATE_LIMIT", 20)),
        connect_timeout=_env_number("WEBGUARDIAN_CONNECT_TIMEOUT", 5),
        read_timeout=_env_number("WEBGUARDIAN_READ_TIMEOUT", 8),
        total_timeout=_env_number("WEBGUARDIAN_TOTAL_TIMEOUT", 25),
    )
