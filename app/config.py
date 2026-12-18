"""Settings for webGuardian, read from environment variables.

Environment variables let you change behaviour WITHOUT editing code. They are
read every time get_settings() is called, so tests can change them freely.

    WEBGUARDIAN_LAB_MODE      1 = allow scanning practice servers on THIS computer
    WEBGUARDIAN_LAB_CA        path of the practice servers' certificate authority file
    WEBGUARDIAN_RATE_LIMIT    maximum scans per minute per client (default 20)
    WEBGUARDIAN_CONNECT_TIMEOUT / WEBGUARDIAN_READ_TIMEOUT / WEBGUARDIAN_TOTAL_TIMEOUT
                              seconds to wait when connecting / reading / overall
    WEBGUARDIAN_DB            path of the SQLite file that stores scan history (default data/webguardian.db)
    WEBGUARDIAN_HISTORY_MAX   how many scans to keep; the oldest are deleted first (default 500)

  Module 7 (active testing) limits:
    WEBGUARDIAN_ACTIVE_DELAY        seconds to wait between requests to the target (default 0.25)
    WEBGUARDIAN_ACTIVE_MAX_REQUESTS hard cap on requests per active scan (default 40)
    WEBGUARDIAN_ACTIVE_RATE_LIMIT   active scans per minute per client (default 3)
    WEBGUARDIAN_VERIFY_TTL_HOURS    how long a proven ownership stays valid (default 24)

LAB MODE is OFF by default and is meant only for classrooms. It relaxes the
safety rules for loopback addresses (localhost, 127.x.x.x, ::1) and nothing else.
"""

import os
from dataclasses import dataclass
from pathlib import Path


def _env_bool(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _env_number(name: str, default: float) -> float:
    """Read a positive number from the environment, or use the default."""
    try:
        value = float(os.environ.get(name, ""))
    except ValueError:
        return default
    return value if value > 0 else default


def _env_nonneg(name: str, default: float) -> float:
    """Like _env_number, but 0 is allowed (tests use a delay of 0)."""
    try:
        value = float(os.environ.get(name, ""))
    except ValueError:
        return default
    return value if value >= 0 else default


@dataclass(frozen=True)
class Settings:
    lab_mode: bool
    lab_ca_file: str | None
    rate_limit_per_minute: int
    connect_timeout: float
    read_timeout: float
    total_timeout: float
    max_redirects: int = 5
    db_path: str = ""
    history_max: int = 500
    active_delay: float = 0.25
    active_max_requests: int = 40
    active_rate_limit_per_minute: int = 3
    auth_required: bool = False
    admin_key: str = ""
    verify_ttl_hours: float = 24


# The default database lives in <project>/data/ (git ignores that folder).
DEFAULT_DB = str(Path(__file__).resolve().parent.parent / "data" / "webguardian.db")


def get_settings() -> Settings:
    return Settings(
        db_path=os.environ.get("WEBGUARDIAN_DB") or DEFAULT_DB,
        history_max=int(_env_number("WEBGUARDIAN_HISTORY_MAX", 500)),
        active_delay=_env_nonneg("WEBGUARDIAN_ACTIVE_DELAY", 0.25),
        active_max_requests=int(_env_number("WEBGUARDIAN_ACTIVE_MAX_REQUESTS", 40)),
        active_rate_limit_per_minute=int(_env_number("WEBGUARDIAN_ACTIVE_RATE_LIMIT", 3)),
        verify_ttl_hours=_env_number("WEBGUARDIAN_VERIFY_TTL_HOURS", 24),
        auth_required=_env_bool("WEBGUARDIAN_AUTH"),
        admin_key=os.environ.get("WEBGUARDIAN_ADMIN_KEY", "").strip(),
        lab_mode=_env_bool("WEBGUARDIAN_LAB_MODE"),
        lab_ca_file=os.environ.get("WEBGUARDIAN_LAB_CA") or None,
        rate_limit_per_minute=int(_env_number("WEBGUARDIAN_RATE_LIMIT", 20)),
        connect_timeout=_env_number("WEBGUARDIAN_CONNECT_TIMEOUT", 5),
        read_timeout=_env_number("WEBGUARDIAN_READ_TIMEOUT", 8),
        total_timeout=_env_number("WEBGUARDIAN_TOTAL_TIMEOUT", 25),
    )
