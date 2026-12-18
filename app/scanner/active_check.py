"""Module 7: controlled ACTIVE testing.

"Active" means webGuardian sends a few requests the site owner did not necessarily expect,
for example asking for /.env. It is still deliberately gentle. The rules that make it
"controlled":

  * Only runs on websites whose ownership was proven (see verification.py).
  * Only these HTTP methods: GET, HEAD, OPTIONS and TRACE. Never POST, PUT, DELETE.
  * Every path comes from the fixed lists below. Users cannot add their own paths.
  * No attack payloads: no SQL, no scripts, no passwords being guessed. We only ASK whether
    something that should be private is publicly readable.
  * At most `active_max_requests` requests, with a pause between them. If the server says
    "slow down" (HTTP 429/503) three times in a row, we stop.
  * Redirects are never followed, so we can never be pushed onto another website.
  * Contents are never kept. When /.env answers, we only record THAT it answered,
    never what it contains.
  * Every request is listed in the report.

As in Modules 2-4, the code is split in two: `judge_*` functions decide what a response MEANS
(pure functions, easy to test); `run_active` makes the requests.
"""

import re
import secrets
import time
from dataclasses import dataclass

from app.config import Settings
from app.scanner.models import ActiveReport, Finding, RequestRecord
from app.scanner.network import ScanConnectionError, request_once, resolve_safe, split_url

TOTAL_TIME_LIMIT = 90  # seconds for the whole active scan


# ------------------------------------------------------------------ fixed lists
@dataclass(frozen=True)
class FileProbe:
    path: str
    finding_id: str
    severity: str
    title: str
    why: str
    fix: str


# Each entry is only reported when the BEGINNING of the answer looks like the real thing
# (see SIGNATURES). A friendly "page not found" page with HTTP 200 therefore causes no false alarm.
FILE_PROBES = [
    FileProbe("/.git/HEAD", "active.git_exposed", "critical", "The Git repository is publicly readable",
              "Anyone can download your source code, and often passwords inside its history.",
              "Block /.git/ in the web server, or deploy only built files (never the whole repository folder)."),
    FileProbe("/.git/config", "active.git_exposed", "critical", "The Git repository is publicly readable",
              "Anyone can download your source code, and often passwords inside its history.",
              "Block /.git/ in the web server, or deploy only built files (never the whole repository folder)."),
    FileProbe("/.env", "active.env_exposed", "critical", "An .env settings file is publicly readable",
              ".env files hold database passwords and API keys.",
              "Move it outside the web root, block dotfiles in the web server, and change every secret it contained."),
    FileProbe("/wp-config.php.bak", "active.config_backup", "critical", "A configuration backup is publicly readable",
              "Backup copies of configuration files are served as plain text and contain passwords.",
              "Delete backup files from the web root and change the passwords they contained."),
    FileProbe("/backup.sql", "active.backup_exposed", "high", "A database backup is publicly downloadable",
              "A database dump contains customer data and password hashes.",
              "Remove it from the web root and keep backups somewhere that is not served."),
    FileProbe("/backup.zip", "active.backup_exposed", "high", "A backup archive is publicly downloadable",
              "Archives of the site usually contain source code and configuration.",
              "Remove it from the web root and keep backups somewhere that is not served."),
    FileProbe("/phpinfo.php", "active.phpinfo", "high", "phpinfo() is publicly visible",
              "It reveals the PHP version, server paths and settings an attacker can use.",
              "Delete the phpinfo file from production."),
    FileProbe("/actuator/env", "active.actuator_env", "high", "Spring Boot actuator /env is public",
              "It can expose configuration values and secrets.",
              "Do not expose actuator endpoints publicly: require authentication or bind them to an internal port."),
    FileProbe("/server-status", "active.server_status", "medium", "Apache server-status is public",
              "It shows visitors' addresses, requested URLs and server load.",
              "Allow /server-status only from localhost."),
    FileProbe("/.DS_Store", "active.ds_store", "low", "A macOS .DS_Store file is public",
              "It lists file names from a developer's folder, including ones you did not mean to publish.",
              "Delete .DS_Store files before deploying."),
]
SECURITY_TXT = "/.well-known/security.txt"
LISTING_DIRS = ["/", "/uploads/", "/images/", "/static/", "/assets/", "/files/", "/backup/"]

# What the first bytes of a real file look like. Matched on a small slice that we do not store.
SIGNATURES = {
    "/.git/HEAD": lambda b: b.lstrip().startswith(b"ref:"),
    "/.git/config": lambda b: b"[core]" in b[:200],
    "/.env": lambda b: re.search(rb"^[A-Za-z][A-Za-z0-9_]*\s*=", b, re.M) is not None and b"<html" not in b[:200].lower(),
    "/wp-config.php.bak": lambda b: b"DB_PASSWORD" in b or b"DB_NAME" in b,
    "/backup.sql": lambda b: b"CREATE TABLE" in b or b"INSERT INTO" in b or b"-- MySQL dump" in b,
    "/backup.zip": lambda b: b.startswith(b"PK\x03\x04"),
    "/phpinfo.php": lambda b: b"phpinfo()" in b or b"PHP Version" in b,
    "/actuator/env": lambda b: b'"propertySources"' in b or b'"activeProfiles"' in b,
    "/server-status": lambda b: b"Apache Server Status" in b,
    "/.DS_Store": lambda b: b.startswith(b"\x00\x00\x00\x01Bud1"),
}

LISTING_MARKERS = [b"<title>Index of /", b"Directory listing for", b"<h1>Index of", b"Directory Listing For"]
ERROR_TRACE_MARKERS = {
    b"Traceback (most recent call last)": "a Python stack trace",
    b"Whitelabel Error Page": "a Spring Boot error page",
    b"at java.lang.": "a Java stack trace",
    b"Stack trace:": "a PHP stack trace",
    b"System.NullReferenceException": "a .NET exception",
    b"Warning: include(": "a PHP warning with a file path",
    b"Fatal error:": "a PHP fatal error",
}
BANNER = re.compile(rb"(Apache|nginx|Microsoft-IIS|lighttpd)/(\d+(?:\.\d+)*)")
WRITE_METHODS = ("PUT", "DELETE", "PATCH")
PROBE_ORIGIN = "https://webguardian-probe.invalid"


def _f(fid, severity, title, detail, fix=None, evidence=None) -> Finding:
    return Finding(id=fid, module="active", severity=severity, title=title, detail=detail, fix=fix, evidence=evidence)


# ------------------------------------------------------------------ judges (pure)
def judge_file(probe: FileProbe, status: int, body: bytes) -> Finding | None:
    """A sensitive file counts as exposed only if it answered 200 AND its start looks like the real thing."""
    if status != 200 or not SIGNATURES[probe.path](body):
        return None
    return _f(probe.finding_id, probe.severity, probe.title, probe.why, probe.fix,
              evidence=f"HTTP 200 at {probe.path} (contents deliberately not stored)")


def judge_listing(path: str, status: int, body: bytes) -> bool:
    return status == 200 and any(marker in body for marker in LISTING_MARKERS)


def judge_error_page(status: int, body: bytes) -> list[Finding]:
    """What does the site say when asked for a page that does not exist?"""
    found = []
    for marker, label in ERROR_TRACE_MARKERS.items():
        if marker in body:
            found.append(_f("active.error_trace", "medium", "Error pages reveal internal details",
                            f"A request for a page that does not exist produced {label}. "
                            "Stack traces show file paths, library versions and sometimes code.",
                            "Turn off debug mode in production and show a plain custom error page.", evidence=label))
            break
    banner = BANNER.search(body)
    if banner:
        found.append(_f("active.error_banner", "low", "The default error page names the server version",
                        "Default error pages often print the server software and version.",
                        "Hide the server signature (Apache: ServerSignature Off; nginx: server_tokens off).",
                        evidence=banner.group(0).decode()))
    return found


def judge_options(status: int, allow: str | None) -> list[Finding]:
    advertised = {m.strip().upper() for m in (allow or "").split(",") if m.strip()}
    risky = sorted(advertised & set(WRITE_METHODS))
    if risky:
        return [_f("active.methods", "medium", "Methods that change data are advertised",
                   f"The server says it accepts {', '.join(risky)}. This is not proof they work without a login, "
                   "but they should only be enabled where needed and always require authentication.",
                   "Allow only the methods each URL needs (usually GET, HEAD, POST).", evidence=f"Allow: {allow}")]
    return []


def judge_trace(status: int, body: bytes) -> Finding | None:
    """TRACE should be off. If it answers 200 and echoes our request, it is on."""
    if status == 200 and body.lstrip().startswith(b"TRACE "):
        return _f("active.trace", "medium", "The HTTP TRACE method is enabled",
                  "TRACE echoes requests back. Combined with other flaws it can expose cookies to scripts (cross-site tracing).",
                  "Disable TRACE (Apache: TraceEnable off; nginx does not support it by default).", evidence="TRACE answered 200 and echoed the request")
    return None


def judge_cors(sent_origin: str, headers: dict[str, str]) -> Finding | None:
    """Does the site trust ANY origin we invent? Dangerous when combined with credentials."""
    allowed = headers.get("access-control-allow-origin")
    credentials = headers.get("access-control-allow-credentials", "").lower() == "true"
    if allowed != sent_origin:
        return None
    which = "an origin the scanner made up" if sent_origin != "null" else 'the "null" origin (sandboxed pages and local files)'
    return _f("active.cors_reflect" if sent_origin != "null" else "active.cors_null",
              "high" if credentials else "medium",
              "CORS trusts any website" if sent_origin != "null" else "CORS trusts the null origin",
              f"The server allowed {which} to read its responses" + (", including with login cookies. Any malicious website could read a logged-in visitor's data." if credentials else "."),
              "Allow only a fixed list of your own origins, and never combine a reflected origin with credentials.",
              evidence=f"Origin: {sent_origin}  ->  Access-Control-Allow-Origin: {allowed}" + ("; Allow-Credentials: true" if credentials else ""))


# ------------------------------------------------------------------ the runner
class _Stop(Exception):
    pass


class _Probe:
    """Sends requests politely and keeps the list of everything it sent."""

    def __init__(self, scheme, host, port, addresses, settings: Settings, report: ActiveReport, sleep):
        self.scheme, self.host, self.port, self.addresses = scheme, host, port, addresses
        self.settings, self.report, self.sleep = settings, report, sleep
        self.deadline = time.monotonic() + TOTAL_TIME_LIMIT
        self.slow_down = 0
        self.errors = 0

    def send(self, method: str, path: str, headers: dict | None = None, max_body: int = 2048):
        if self.report.requests_made >= self.settings.active_max_requests:
            self.report.stopped_early = f"Reached the limit of {self.settings.active_max_requests} requests."
            raise _Stop
        if time.monotonic() > self.deadline:
            self.report.stopped_early = "The overall time limit was reached."
            raise _Stop
        if self.report.requests_made:
            self.sleep(self.settings.active_delay)        # be polite: never hammer the server

        self.report.requests_made += 1
        record = RequestRecord(method=method, path=path)
        self.report.requests.append(record)
        try:
            hop, body = request_once(self.scheme, self.host, self.port, method, path, self.addresses, self.settings,
                                     min(self.deadline, time.monotonic() + self.settings.total_timeout), headers, max_body)
        except ScanConnectionError as error:
            record.note = str(error)
            self.errors += 1
            if self.errors >= 3:
                self.report.stopped_early = "Stopped: the server stopped answering."
                raise _Stop
            return None
        self.errors = 0
        record.status = hop.status
        if hop.status in (429, 503):
            self.slow_down += 1
            if self.slow_down >= 3:
                self.report.stopped_early = "Stopped: the server asked us to slow down (HTTP 429/503 three times)."
                raise _Stop
        else:
            self.slow_down = 0
        return hop, body


def run_active(url: str, settings: Settings, sleep=time.sleep) -> ActiveReport:
    """Run every active check against an ALREADY VERIFIED target. May raise TargetRefused."""
    scheme, host, port, _ = split_url(url)
    report = ActiveReport(origin=f"{host}:{port}")
    addresses = resolve_safe(host, port, settings)       # refuses private addresses, exactly like the passive scanner
    probe = _Probe(scheme, host, port, addresses, settings, report, sleep)
    findings: list[Finding] = []
    clear: list[str] = []

    try:
        # 1. A page that surely does not exist: shows what error pages give away.
        first = probe.send("GET", f"/webguardian-{secrets.token_hex(4)}")
        if first is None and report.requests_made == 1:
            report.error = report.requests[0].note or "The website could not be reached."
            return report
        if first:
            errors = judge_error_page(*(first[0].status, first[1]))
            findings += errors
            if not errors:
                clear.append("error pages")

        # 2. Sensitive files.
        exposed_ids: set[str] = set()
        for fp in FILE_PROBES:
            got = probe.send("GET", fp.path, max_body=1024)
            if got and (finding := judge_file(fp, got[0].status, got[1])):
                if finding.id not in exposed_ids:      # /.git/HEAD and /.git/config are one problem
                    findings.append(finding)
                    exposed_ids.add(finding.id)
        if not exposed_ids:
            clear.append(f"{len(FILE_PROBES)} sensitive files")

        sec = probe.send("GET", SECURITY_TXT, max_body=512)
        if sec and sec[0].status == 200 and b"Contact:" in sec[1]:
            findings.append(_f("active.security_txt", "pass", "A security.txt file is published",
                               "Researchers know how to report problems to you (/.well-known/security.txt)."))
        else:
            findings.append(_f("active.security_txt", "info", "No security.txt file",
                               "A security.txt file tells researchers who to contact about a vulnerability.",
                               "Publish /.well-known/security.txt with at least a Contact: line (see securitytxt.org)."))

        # 3. Directory listings.
        listed = []
        for path in LISTING_DIRS:
            got = probe.send("GET", path, max_body=4096)
            if got and judge_listing(path, got[0].status, got[1]):
                listed.append(path)
        if listed:
            findings.append(_f("active.dir_listing", "medium", "Directory listing is switched on",
                               "Visitors can browse the folder contents: " + ", ".join(listed) + ".",
                               "Disable directory indexes (Apache: Options -Indexes; nginx: autoindex off).", evidence=", ".join(listed)))
        else:
            clear.append("directory listings")

        # 4. Which HTTP methods does the server say it accepts? (We ASK with OPTIONS; we never send PUT/DELETE.)
        opt = probe.send("OPTIONS", "/")
        if opt:
            method_findings = judge_options(opt[0].status, opt[0].header("allow"))
            findings += method_findings
            if not method_findings:
                clear.append("HTTP methods")
        trace = probe.send("TRACE", "/")
        trace_finding = judge_trace(trace[0].status, trace[1]) if trace else None
        if trace_finding:
            findings.append(trace_finding)
        else:
            clear.append("TRACE")

        # 5. Does CORS trust origins we make up? (two harmless GETs with an Origin header)
        cors_found = False
        for sent in (PROBE_ORIGIN, "null"):
            got = probe.send("GET", "/", {"Origin": sent}, max_body=0)
            if got:
                headers = {k.lower(): v for k, v in got[0].headers}
                if finding := judge_cors(sent, headers):
                    findings.append(finding)
                    cors_found = True
        if not cors_found:
            clear.append("CORS")
    except _Stop:
        pass

    if clear:
        findings.append(_f("active.clear", "pass", "Nothing wrong found in: " + ", ".join(clear),
                           "These active checks found no problem."))
    report.findings = findings
    return report.finish()
