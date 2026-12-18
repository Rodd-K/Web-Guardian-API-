"""Module 5: the scan history database (SQLite).

SQLite keeps a whole database in ONE ordinary file, so there is nothing to
install or run. Python includes the driver (the sqlite3 module).

Two tables:

    scans      one row per scan: who, when, score, grade, and the full report
               stored as JSON text (so an old report can be shown exactly as it was)
    findings   one row per finding of each scan. Duplicating them here lets SQL
               answer questions like "which problem appears most often?" quickly

SAFETY HABIT used on every query below: values are passed as `?` placeholders,
NEVER pasted into the SQL text with f-strings. That makes SQL injection
impossible. (Module 5 of the course lab "81_sql_injection_safe_vs_unsafe.py"
shows what happens otherwise.)

PRIVACY: the stored report is the same report the API returns. It contains
header values and cookie NAMES/flags, but never cookie values.
"""

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from app.config import Settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    host          TEXT    NOT NULL,
    url           TEXT    NOT NULL,
    scanned_at    TEXT    NOT NULL,
    duration_ms   INTEGER NOT NULL,
    overall_score INTEGER,
    overall_grade TEXT    NOT NULL,
    lab_mode      INTEGER NOT NULL,
    checks        TEXT    NOT NULL,
    summary       TEXT    NOT NULL,
    report        TEXT    NOT NULL,
    owner         TEXT    NOT NULL DEFAULT 'local'
);
CREATE INDEX IF NOT EXISTS idx_scans_host ON scans (host, scanned_at);

CREATE TABLE IF NOT EXISTS findings (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id    INTEGER NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    finding_id TEXT    NOT NULL,
    module     TEXT    NOT NULL,
    severity   TEXT    NOT NULL,
    title      TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings (scan_id);

CREATE TABLE IF NOT EXISTS verifications (
    origin      TEXT NOT NULL,
    owner       TEXT NOT NULL DEFAULT 'local',
    token       TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    verified_at TEXT,
    expires_at  TEXT,
    PRIMARY KEY (origin, owner)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    at      TEXT NOT NULL,
    client  TEXT NOT NULL,
    action  TEXT NOT NULL,
    origin  TEXT NOT NULL,
    detail  TEXT NOT NULL,
    owner   TEXT NOT NULL DEFAULT 'local'
);

-- Module 8: API keys. Only a HASH of each key is stored, never the key itself.
CREATE TABLE IF NOT EXISTS api_keys (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL,
    prefix       TEXT NOT NULL,
    key_hash     TEXT NOT NULL UNIQUE,
    scopes       TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    revoked_at   TEXT,
    last_used_at TEXT
);
"""

# Older databases (Modules 5-7) lack the owner columns. This adds them without losing data.
def _migrate(conn) -> None:
    def columns(table):
        return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}   # table names are our own fixed text
    if "owner" not in columns("scans"):
        conn.execute("ALTER TABLE scans ADD COLUMN owner TEXT NOT NULL DEFAULT 'local'")
    if "owner" not in columns("audit_log"):
        conn.execute("ALTER TABLE audit_log ADD COLUMN owner TEXT NOT NULL DEFAULT 'local'")
    if "owner" not in columns("verifications"):
        # Proofs only last hours, so it is safe to drop them; people simply verify again.
        conn.execute("DROP TABLE verifications")
        conn.executescript(SCHEMA)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_owner ON scans (owner, id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_owner ON audit_log (owner, id)")

SUMMARY_COLUMNS = "id, host, url, scanned_at, duration_ms, overall_score, overall_grade, lab_mode, checks, summary"


@contextmanager
def connect(settings: Settings):
    """Open the database (creating the file and tables if needed), then close it."""
    path = Path(settings.db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row            # rows behave like dictionaries
    conn.execute("PRAGMA foreign_keys = ON")  # makes ON DELETE CASCADE work
    try:
        conn.executescript(SCHEMA)
        _migrate(conn)
        with conn:                            # commits on success, rolls back on error
            yield conn
    finally:
        conn.close()


def _summary_row(row: sqlite3.Row) -> dict:
    """A scans row without the big report column, as a plain dictionary."""
    return {
        "id": row["id"], "host": row["host"], "url": row["url"], "scanned_at": row["scanned_at"],
        "duration_ms": row["duration_ms"], "overall_score": row["overall_score"], "overall_grade": row["overall_grade"],
        "lab_mode": bool(row["lab_mode"]), "checks": json.loads(row["checks"]), "summary": json.loads(row["summary"]),
    }


def _all_findings(report: dict) -> list[dict]:
    """Every finding, plus one "<module>.error" marker for each module that could not finish.

    The marker lets a later comparison tell "this problem was fixed" apart from
    "this module did not run, so we know nothing".
    """
    found = []
    for key in ("tls", "headers", "cookies", "disclosure", "active"):
        module = report.get(key)
        if not module:
            continue
        if module.get("error"):
            found.append({"id": f"{key}.error", "module": key, "severity": "info", "title": "This module could not finish"})
        else:
            found += module.get("findings", [])
    return found


def save_scan(settings: Settings, report: dict, owner: str = "local") -> int:
    """Store one finished scan (the report as a dictionary) for this owner. Returns its new id."""
    with connect(settings) as conn:
        cursor = conn.execute(
            "INSERT INTO scans (host, url, scanned_at, duration_ms, overall_score, overall_grade, lab_mode, checks, summary, report, owner) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (report["host"], report["url"], report["scanned_at"], report["duration_ms"], report.get("overall_score"),
             report.get("overall_grade", "N/A"), int(report.get("lab_mode", False)), json.dumps(report["checks"]),
             json.dumps(report.get("summary", {})), json.dumps(report), owner),
        )
        scan_id = cursor.lastrowid
        conn.executemany(
            "INSERT INTO findings (scan_id, finding_id, module, severity, title) VALUES (?, ?, ?, ?, ?)",
            [(scan_id, f["id"], f["module"], f["severity"], f["title"]) for f in _all_findings(report)],
        )
        # Keep the database from growing forever: each owner keeps only their newest scans.
        conn.execute(
            "DELETE FROM scans WHERE owner = ? AND id NOT IN (SELECT id FROM scans WHERE owner = ? ORDER BY id DESC LIMIT ?)",
            (owner, owner, settings.history_max),
        )
    return scan_id


def list_scans(settings: Settings, host: str | None = None, limit: int = 25, offset: int = 0, owner: str = "local") -> tuple[int, list[dict]]:
    """Newest first. Returns (total matching, one page of summaries). Only this owner's scans."""
    where, args = ("WHERE owner = ? AND host = ?", [owner, host]) if host else ("WHERE owner = ?", [owner])
    with connect(settings) as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM scans {where}", args).fetchone()[0]  # `where` is our own fixed text, never user input
        rows = conn.execute(
            f"SELECT {SUMMARY_COLUMNS} FROM scans {where} ORDER BY id DESC LIMIT ? OFFSET ?", [*args, limit, offset]
        ).fetchall()
    return total, [_summary_row(r) for r in rows]


def list_scans_by_ids(settings: Settings, ids: list[int], owner: str = "local") -> list[dict]:
    """Summaries for specific scan ids (missing ids are simply absent)."""
    marks = ",".join("?" * len(ids))   # "?,?" - one placeholder per id; the VALUES still go in separately
    with connect(settings) as conn:
        rows = conn.execute(f"SELECT {SUMMARY_COLUMNS} FROM scans WHERE owner = ? AND id IN ({marks})", [owner, *ids]).fetchall()
    return [_summary_row(r) for r in rows]


def get_scan(settings: Settings, scan_id: int, owner: str = "local") -> dict | None:
    """The full stored report, with its id added. None if there is no such scan."""
    with connect(settings) as conn:
        row = conn.execute("SELECT id, report FROM scans WHERE id = ? AND owner = ?", (scan_id, owner)).fetchone()
    if row is None:
        return None
    report = json.loads(row["report"])
    report["scan_id"] = row["id"]
    return report


def delete_scan(settings: Settings, scan_id: int, owner: str = "local") -> bool:
    with connect(settings) as conn:
        return conn.execute("DELETE FROM scans WHERE id = ? AND owner = ?", (scan_id, owner)).rowcount > 0


def trend(settings: Settings, host: str, limit: int = 50, owner: str = "local") -> list[dict]:
    """Oldest to newest scores for one host (for a line chart)."""
    with connect(settings) as conn:
        rows = conn.execute(
            "SELECT id, scanned_at, overall_score, overall_grade FROM ("
            "  SELECT id, scanned_at, overall_score, overall_grade FROM scans WHERE owner = ? AND host = ? ORDER BY id DESC LIMIT ?"
            ") ORDER BY id ASC", (owner, host, limit)).fetchall()
    return [{"id": r["id"], "scanned_at": r["scanned_at"], "score": r["overall_score"], "grade": r["overall_grade"]} for r in rows]


def finding_severities(settings: Settings, scan_id: int) -> dict[str, dict]:
    """{finding_id: {severity, title}} for one scan (used to compare two scans)."""
    with connect(settings) as conn:
        rows = conn.execute("SELECT finding_id, severity, title FROM findings WHERE scan_id = ?", (scan_id,)).fetchall()
    return {r["finding_id"]: {"severity": r["severity"], "title": r["title"]} for r in rows}


def dashboard_data(settings: Settings, owner: str = "local") -> dict:
    """Raw material for the dashboard; analytics.py turns it into the final numbers."""
    with connect(settings) as conn:
        scans = conn.execute(f"SELECT {SUMMARY_COLUMNS} FROM scans WHERE owner = ? ORDER BY id ASC", (owner,)).fetchall()
        top = conn.execute(
            "SELECT f.finding_id AS finding_id, MIN(f.title) AS title, MAX(f.module) AS module, f.severity AS severity, COUNT(DISTINCT f.scan_id) AS scans "
            "FROM findings f JOIN scans s ON s.id = f.scan_id WHERE s.owner = ? AND f.severity NOT IN ('pass') "
            "GROUP BY f.finding_id, f.severity ORDER BY scans DESC, f.finding_id LIMIT 8", (owner,)
        ).fetchall()
    return {"scans": [_summary_row(r) for r in scans],
            "top_findings": [{"id": r["finding_id"], "title": r["title"], "module": r["module"], "severity": r["severity"], "scans": r["scans"]} for r in top]}


# ---------------------------------------------------------------- Module 7: ownership + audit log
# Ownership proofs belong to ONE owner (one API key). Another key can not reuse your proof.
def get_verification(settings: Settings, origin: str, owner: str = "local") -> dict | None:
    with connect(settings) as conn:
        row = conn.execute("SELECT origin, token, created_at, verified_at, expires_at FROM verifications WHERE origin = ? AND owner = ?",
                           (origin, owner)).fetchone()
    return dict(row) if row else None


def save_challenge(settings: Settings, origin: str, token: str, now: str, owner: str = "local") -> None:
    """Remember a token for this origin and owner. A new token also cancels any earlier proof."""
    with connect(settings) as conn:
        conn.execute(
            "INSERT INTO verifications (origin, owner, token, created_at, verified_at, expires_at) VALUES (?, ?, ?, ?, NULL, NULL) "
            "ON CONFLICT(origin, owner) DO UPDATE SET token = excluded.token, created_at = excluded.created_at, verified_at = NULL, expires_at = NULL",
            (origin, owner, token, now))


def mark_verified(settings: Settings, origin: str, verified_at: str, expires_at: str, owner: str = "local") -> None:
    with connect(settings) as conn:
        conn.execute("UPDATE verifications SET verified_at = ?, expires_at = ? WHERE origin = ? AND owner = ?", (verified_at, expires_at, origin, owner))


def add_audit(settings: Settings, client: str, action: str, origin: str, detail: str, now: str, owner: str = "local") -> None:
    """Append one line to the audit log. Nothing in the program ever edits or deletes these rows."""
    with connect(settings) as conn:
        conn.execute("INSERT INTO audit_log (at, client, action, origin, detail, owner) VALUES (?, ?, ?, ?, ?, ?)",
                     (now, client, action, origin, detail[:500], owner))


def list_audit(settings: Settings, limit: int = 50, owner: str | None = "local") -> list[dict]:
    """owner=None returns everyone's rows (administrators only)."""
    where, args = ("", []) if owner is None else ("WHERE owner = ?", [owner])
    with connect(settings) as conn:
        rows = conn.execute(f"SELECT id, at, client, action, origin, detail FROM audit_log {where} ORDER BY id DESC LIMIT ?", [*args, limit]).fetchall()
    return [dict(r) for r in rows]


# ---------------------------------------------------------------- Module 8: API keys
def create_key(settings: Settings, name: str, prefix: str, key_hash: str, scopes: list[str], now: str) -> int:
    with connect(settings) as conn:
        return conn.execute("INSERT INTO api_keys (name, prefix, key_hash, scopes, created_at) VALUES (?, ?, ?, ?, ?)",
                            (name, prefix, key_hash, json.dumps(scopes), now)).lastrowid


def _key_row(row: sqlite3.Row) -> dict:
    return {"id": row["id"], "name": row["name"], "prefix": row["prefix"], "scopes": json.loads(row["scopes"]),
            "created_at": row["created_at"], "revoked_at": row["revoked_at"], "last_used_at": row["last_used_at"]}


def find_key(settings: Settings, key_hash: str) -> dict | None:
    """Look a key up by the hash of what the caller sent. Returns None if unknown."""
    with connect(settings) as conn:
        row = conn.execute("SELECT * FROM api_keys WHERE key_hash = ?", (key_hash,)).fetchone()
    return _key_row(row) if row else None


def list_keys(settings: Settings) -> list[dict]:
    with connect(settings) as conn:
        return [_key_row(r) for r in conn.execute("SELECT * FROM api_keys ORDER BY id").fetchall()]


def revoke_key(settings: Settings, key_id: int, now: str) -> bool:
    """Revoking keeps the row (for the record) but the key stops working at once."""
    with connect(settings) as conn:
        return conn.execute("UPDATE api_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL", (now, key_id)).rowcount > 0


def touch_key(settings: Settings, key_id: int, now: str) -> None:
    with connect(settings) as conn:
        conn.execute("UPDATE api_keys SET last_used_at = ? WHERE id = ?", (now, key_id))
