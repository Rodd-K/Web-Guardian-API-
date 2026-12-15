"""Module 4: cookies and information disclosure.

COOKIES are small pieces of text a website asks the browser to store, most often
the "session cookie" that keeps you logged in. Whoever steals that cookie can
act as you, so a cookie carries FLAGS that restrict how it may be used:

    Secure     only send it over HTTPS (never over plain HTTP)
    HttpOnly   JavaScript may not read it (an injected script cannot steal it)
    SameSite   do not send it with requests started by other sites (limits CSRF)

INFORMATION DISCLOSURE means a server accidentally tells visitors what software
and version it runs, such as "Server: Apache/2.2.15". Attackers use that to look
up known weaknesses for exactly that version.

Both analyzers are pure functions. The cookie VALUE is never kept or returned:
only its name, its flags and the length of the value.
"""

import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from app.scanner.models import CookieRow, DisclosureRow, Finding

COOKIES = "cookies"
DISCLOSURE = "disclosure"

# Names that suggest a login/session cookie. CSRF tokens are left out on purpose:
# they are often meant to be readable by the page's own JavaScript.
_SESSION_NAME = re.compile(r"(sess|sid\b|auth|token|jwt|login|remember|jsessionid|phpsessid|connect\.sid)", re.I)
_VERSION = re.compile(r"\d+(\.\d+)+|/\d")
_PRIVATE_IP = re.compile(r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")
LONG_LIVED_DAYS = 365

TECH_COOKIES = {
    "phpsessid": "PHP", "jsessionid": "Java", "asp.net_sessionid": "ASP.NET",
    "connect.sid": "Node.js (Express)", "laravel_session": "Laravel", "csrftoken": "Django",
}


# ===================================================================== parsing
def parse_set_cookie(raw: str, now: datetime | None = None) -> dict | None:
    """Split one Set-Cookie header into its name, value length and attributes."""
    now = now or datetime.now(timezone.utc)
    parts = [p.strip() for p in raw.split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name, _, value = parts[0].partition("=")
    name = name.strip()
    if not name:
        return None

    attrs: dict[str, str | None] = {}
    for part in parts[1:]:
        key, _, val = part.partition("=")
        attrs[key.strip().lower()] = val.strip() if _ else None

    lifetime_days: float | None = None
    if "max-age" in attrs and attrs["max-age"] and re.fullmatch(r"-?\d+", attrs["max-age"]):
        lifetime_days = int(attrs["max-age"]) / 86400
    elif attrs.get("expires"):
        try:
            expires = parsedate_to_datetime(attrs["expires"])
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            lifetime_days = (expires - now).total_seconds() / 86400
        except (TypeError, ValueError):
            lifetime_days = None

    return {
        "name": name,
        "value_length": len(value.strip()),
        "secure": "secure" in attrs,
        "http_only": "httponly" in attrs,
        "same_site": (attrs.get("samesite") or "").capitalize() or None,
        "domain": attrs.get("domain") or None,
        "path": attrs.get("path") or None,
        "persistent": "max-age" in attrs or "expires" in attrs,
        "lifetime_days": None if lifetime_days is None else round(lifetime_days, 1),
    }


# ============================================================== cookie analysis
def analyze_cookies(set_cookies: list[tuple[str, str]], now: datetime | None = None) -> tuple[list[CookieRow], list[Finding]]:
    """set_cookies is a list of (raw Set-Cookie header, 'https' or 'http').

    The second item says whether the cookie arrived over an encrypted connection.
    """
    rows: list[CookieRow] = []
    for raw, scheme in set_cookies:
        parsed = parse_set_cookie(raw, now)
        if parsed is None:
            continue
        rows.append(CookieRow(**parsed, set_over=scheme, session_like=bool(_SESSION_NAME.search(parsed["name"]))))

    if not rows:
        return rows, [_finding(COOKIES, "none", "info", "No cookies were set",
                               "The page did not set any cookies, so there is nothing to check here. Try a page that sets one (for example a login page).")]

    for row in rows:
        row.issues = _cookie_issues(row)

    findings: list[Finding] = []
    findings += _group(rows, "secure", lambda c: not c.secure and c.set_over == "https",
                       lambda c: "high" if c.session_like else "medium", "Cookies without the Secure flag",
                       "These cookies may also be sent over unencrypted HTTP, where anyone on the network can read them.",
                       "Add the Secure attribute: Set-Cookie: name=value; Secure", "Every cookie has the Secure flag")
    findings += _group(rows, "httponly", lambda c: not c.http_only,
                       lambda c: "high" if c.session_like else "medium", "Cookies readable by JavaScript (no HttpOnly)",
                       "If an attacker injects a script into the page (XSS), the script can read these cookies and steal the login session.",
                       "Add the HttpOnly attribute: Set-Cookie: name=value; HttpOnly", "Every cookie has the HttpOnly flag")
    findings += _group(rows, "samesite", lambda c: c.same_site is None,
                       lambda c: "medium" if c.session_like else "low", "Cookies without a SameSite setting",
                       "Without SameSite the cookie can ride along on requests started by other websites, which makes cross-site request forgery (CSRF) easier.",
                       "Add SameSite=Lax (or Strict): Set-Cookie: name=value; SameSite=Lax", "Every cookie has a SameSite setting")
    findings += _group(rows, "samesite_none", lambda c: c.same_site == "None" and not c.secure,
                       lambda c: "high", "SameSite=None without Secure",
                       "Browsers reject this combination, so the cookie will not work, and it shows the flags were not understood.",
                       "SameSite=None must always be combined with Secure.", None)
    findings += _group(rows, "prefix", lambda c: _prefix_broken(c),
                       lambda c: "high", "Cookie prefix rules are broken",
                       "A name starting with __Host- or __Secure- promises extra protection. __Host- needs Secure, Path=/ and no Domain; __Secure- needs Secure. Browsers reject cookies that break the promise.",
                       "Follow the prefix rules or remove the prefix.", None)
    findings += _group(rows, "http", lambda c: c.set_over == "http",
                       lambda c: "high" if c.session_like else "medium", "Cookies set over unencrypted HTTP",
                       "These cookies travelled in clear text when they were set, so anyone on the network could copy them.",
                       "Redirect HTTP to HTTPS before any cookie is set.", None)
    findings += _group(rows, "long_lived", lambda c: c.session_like and (c.lifetime_days or 0) > LONG_LIVED_DAYS,
                       lambda c: "low", "Login cookies that last more than a year",
                       "The longer a login cookie lives, the longer a stolen one stays useful.",
                       "Use shorter lifetimes (days or weeks) and let users sign in again.", None)
    return rows, findings


def _prefix_broken(c: CookieRow) -> bool:
    if c.name.startswith("__Host-"):
        return not (c.secure and c.path == "/" and c.domain is None)
    if c.name.startswith("__Secure-"):
        return not c.secure
    return False


def _cookie_issues(c: CookieRow) -> list[str]:
    issues = []
    if not c.secure and c.set_over == "https":
        issues.append("Missing Secure")
    if not c.http_only:
        issues.append("Missing HttpOnly")
    if c.same_site is None:
        issues.append("Missing SameSite")
    if c.same_site == "None" and not c.secure:
        issues.append("SameSite=None needs Secure")
    if _prefix_broken(c):
        issues.append("Prefix rules broken")
    if c.set_over == "http":
        issues.append("Set over HTTP")
    return issues


def _group(rows, key, is_bad, severity_of, title, detail, fix, pass_title) -> list[Finding]:
    """One finding per kind of problem, naming every cookie it affects."""
    bad = [c for c in rows if is_bad(c)]
    if not bad:
        if pass_title:
            return [_finding(COOKIES, key, "pass", pass_title, "All cookies checked are fine for this flag.")]
        return []
    rank = ["low", "medium", "high"]
    worst = max((severity_of(c) for c in bad), key=rank.index)
    names = ", ".join(c.name for c in bad)
    return [_finding(COOKIES, key, worst, f"{title} ({len(bad)})", detail, fix, names)]


def _finding(module, fid, severity, title, detail, fix=None, evidence=None) -> Finding:
    return Finding(id=f"{module}.{fid}", module=module, severity=severity, title=title,
                   detail=detail, fix=fix, evidence=evidence)


# ======================================================== information disclosure
def analyze_disclosure(headers: list[tuple[str, str]], cookie_names: list[str] | None = None) -> tuple[list[DisclosureRow], list[Finding]]:
    """Look for headers and cookie names that reveal how the site is built."""
    lowered = {}
    for name, value in headers:
        lowered.setdefault(name.lower(), value)

    items: list[DisclosureRow] = []
    findings: list[Finding] = []

    def add(header, value, status, severity, title, note, fix):
        items.append(DisclosureRow(header=header, value=value, status=status, note=note))
        findings.append(_finding(DISCLOSURE, header.lower().replace(" ", "_").replace("-", "_"), severity, title, note, fix, f"{header}: {value}"))

    server = lowered.get("server")
    if server:
        if _VERSION.search(server):
            add("Server", server, "fail", "medium", "The Server header reveals a software version",
                "Attackers search for known weaknesses of this exact version.", "Hide the version, for example 'ServerTokens Prod' (Apache) or 'server_tokens off;' (nginx).")
        else:
            add("Server", server, "info", "info", "The Server header names the software",
                "No version is shown, which is better, but the product is still announced.", "Consider removing the header or using a generic value.")

    powered = lowered.get("x-powered-by")
    if powered:
        versioned = bool(_VERSION.search(powered))
        add("X-Powered-By", powered, "fail" if versioned else "warn", "medium" if versioned else "low",
            "X-Powered-By reveals the technology" + (" and its version" if versioned else ""),
            "This header has no purpose for visitors and only helps attackers choose their tools.", "Remove the header (for PHP: expose_php = Off).")

    for header in ("x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        if header in lowered:
            add(header, lowered[header], "warn", "low", f"{header} reveals the technology used",
                "Version and framework details help attackers.", "Remove this header.")

    for name, value in headers:
        if _PRIVATE_IP.search(value):
            add(name, value, "fail", "medium", f"The header '{name}' contains an internal IP address",
                "Internal addresses show how the private network is laid out and help an attacker plan.", "Remove or rewrite the header at the edge server.")
            break  # one example is enough

    for cookie in cookie_names or []:
        tech = TECH_COOKIES.get(cookie.lower())
        if tech:
            add("Set-Cookie (name)", cookie, "info", "info", f"The cookie name reveals the technology ({tech})",
                "Default session cookie names announce the framework.", "Rename the session cookie to something neutral.")

    if not findings:
        findings.append(_finding(DISCLOSURE, "none", "pass", "No software details are announced",
                                 "No version numbers, technology banners or internal addresses were found in the headers."))
    return items, findings
