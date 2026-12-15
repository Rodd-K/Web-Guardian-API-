"""Module 3: HTTP security headers.

Every web response starts with HEADERS: short "Name: value" lines. Some of them
are instructions to the visitor's BROWSER that switch on protections:

    Strict-Transport-Security   "only ever talk to me over HTTPS"
    Content-Security-Policy     "only run scripts from these places" (limits XSS)
    X-Frame-Options             "do not show me inside another site's frame" (clickjacking)
    X-Content-Type-Options      "do not guess file types"
    Referrer-Policy             "do not leak the full address you came from"
    Permissions-Policy          "this page may not use camera, microphone, location..."
    Cross-Origin-Opener-Policy  "keep my window isolated from other sites"

If a header is missing the browser falls back to less strict behaviour. This
module reads the headers of the page and judges each one. analyze_headers() is a
pure function (no network), so it is easy to test.
"""

import re

from app.scanner.models import Finding, HeaderRow

MODULE = "headers"
HSTS_MIN_SECONDS = 15_552_000  # 180 days
SAFE_REFERRER_POLICIES = {
    "no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin",
    "origin", "origin-when-cross-origin",
}
LEAKY_REFERRER_POLICIES = {"unsafe-url", "no-referrer-when-downgrade"}
MAX_SHOWN = 300  # long values (like a big CSP) are cut for display


def normalize(headers: list[tuple[str, str]]) -> dict[str, str]:
    """Lower-case the names. A header sent twice is joined with ', '."""
    merged: dict[str, str] = {}
    for name, value in headers:
        key = name.lower()
        merged[key] = f"{merged[key]}, {value}" if key in merged else value
    return merged


def analyze_headers(headers: list[tuple[str, str]], over_https: bool) -> tuple[list[HeaderRow], list[Finding]]:
    """Judge the response headers. Returns (table rows, findings)."""
    h = normalize(headers)
    checks = [_hsts(h, over_https), _csp(h), _framing(h), _nosniff(h), _referrer(h), _permissions(h), _coop(h), _cors(h)]
    return [row for row, _ in checks], [finding for _, finding in checks]


# ---------------------------------------------------------------- one check each
def _make(name, purpose, value, status, severity, fid, title, detail, fix=None):
    shown = None if value is None else (value if len(value) <= MAX_SHOWN else value[:MAX_SHOWN] + "...")
    row = HeaderRow(name=name, present=value is not None, value=shown, status=status, purpose=purpose)
    finding = Finding(id=f"headers.{fid}", module=MODULE, severity=severity, title=title,
                      detail=detail, fix=fix, evidence=shown)
    return row, finding


def _hsts(h, over_https):
    name, purpose = "Strict-Transport-Security", "Tells browsers to use HTTPS only, so nobody can force a downgrade to HTTP."
    value = h.get("strict-transport-security")
    if not over_https:
        return _make(name, purpose, value, "info", "info", "hsts",
                     "HSTS cannot apply: the page was served over HTTP",
                     "Browsers ignore this header on plain HTTP. First move the site to HTTPS, then add HSTS.")
    if value is None:
        return _make(name, purpose, None, "fail", "medium", "hsts", "HSTS header is missing",
                     "Without it, a visitor on a hostile network can be tricked into using plain HTTP on their first visit.",
                     'Add the header:  Strict-Transport-Security: max-age=31536000; includeSubDomains')
    match = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.I)
    seconds = int(match.group(1)) if match else 0
    if seconds == 0:
        return _make(name, purpose, value, "fail", "medium", "hsts", "HSTS is switched off or has no max-age",
                     "max-age=0 (or no max-age) tells browsers to forget the rule.", "Use  max-age=31536000  (one year).")
    if seconds < HSTS_MIN_SECONDS:
        return _make(name, purpose, value, "warn", "low", "hsts", "HSTS lifetime is short",
                     f"max-age is {seconds // 86400} days. Browsers forget the rule after that long without a visit.",
                     "Raise max-age to at least 15552000 (180 days), ideally 31536000.")
    return _make(name, purpose, value, "pass", "pass", "hsts", "HSTS is enabled",
                 f"Browsers will use HTTPS only for {seconds // 86400} days.")


def _csp(h):
    name = "Content-Security-Policy"
    purpose = "Lists where scripts, images and frames may load from. The strongest defence against cross-site scripting (XSS)."
    value = h.get("content-security-policy")
    if value is None:
        if "content-security-policy-report-only" in h:
            return _make(name, purpose, h["content-security-policy-report-only"], "warn", "low", "csp",
                         "CSP is only in report-only mode",
                         "Report-only mode records violations but blocks nothing.", "Once the reports are clean, send it as Content-Security-Policy.")
        return _make(name, purpose, None, "fail", "medium", "csp", "Content-Security-Policy is missing",
                     "If an attacker manages to inject a script into a page, nothing stops the browser from running it.",
                     "Start with:  Content-Security-Policy: default-src 'self'  and loosen only what the site really needs.")
    weak = []
    directives = {part.strip().split(" ")[0].lower(): part.strip().lower() for part in value.split(";") if part.strip()}
    script_policy = directives.get("script-src") or directives.get("default-src") or ""
    if "'unsafe-inline'" in script_policy:
        weak.append("'unsafe-inline' lets injected inline scripts run")
    if "'unsafe-eval'" in script_policy:
        weak.append("'unsafe-eval' allows eval()")
    if re.search(r"(^|\s)\*(\s|$)", script_policy) or re.search(r"(^|\s)(https?:|data:)(\s|$)", script_policy):
        weak.append("scripts may load from almost anywhere")
    if "default-src" not in directives and "script-src" not in directives:
        weak.append("no default-src or script-src rule")
    if weak:
        return _make(name, purpose, value, "warn", "low", "csp", "CSP is present but weak",
                     "Problems: " + "; ".join(weak) + ".", "Remove unsafe sources; use nonces or hashes for the scripts you need.")
    return _make(name, purpose, value, "pass", "pass", "csp", "Content-Security-Policy is set", "A restrictive policy is in place.")


def _framing(h):
    name = "X-Frame-Options"
    purpose = "Stops other websites from showing this page inside a hidden frame to trick users into clicking (clickjacking)."
    value = h.get("x-frame-options")
    csp = h.get("content-security-policy", "").lower()
    if "frame-ancestors" in csp:
        return _make(name, purpose, value, "pass", "pass", "framing", "Framing is controlled by CSP frame-ancestors",
                     "The modern way to prevent clickjacking is already in use.")
    if value and value.strip().upper() in {"DENY", "SAMEORIGIN"}:
        return _make(name, purpose, value, "pass", "pass", "framing", "X-Frame-Options is set", f"Value {value.strip().upper()} blocks framing by other sites.")
    if value:
        return _make(name, purpose, value, "warn", "low", "framing", "X-Frame-Options value is not effective",
                     "Only DENY and SAMEORIGIN are reliable. ALLOW-FROM is obsolete and ignored by browsers.",
                     "Use  X-Frame-Options: DENY  or CSP  frame-ancestors 'none'.")
    return _make(name, purpose, None, "fail", "medium", "framing", "The page can be framed by any site (clickjacking)",
                 "Neither X-Frame-Options nor CSP frame-ancestors is set.",
                 "Add  X-Frame-Options: DENY  (or  Content-Security-Policy: frame-ancestors 'none').")


def _nosniff(h):
    name, purpose = "X-Content-Type-Options", "Stops browsers from guessing file types, which can turn an uploaded file into running code."
    value = h.get("x-content-type-options")
    if value and value.strip().lower() == "nosniff":
        return _make(name, purpose, value, "pass", "pass", "nosniff", "X-Content-Type-Options is set", "Browsers will trust the declared file type.")
    return _make(name, purpose, value, "fail", "low", "nosniff", "X-Content-Type-Options: nosniff is missing",
                 "Browsers may guess a file's type and run something that was meant to be plain data.", "Add  X-Content-Type-Options: nosniff")


def _referrer(h):
    name, purpose = "Referrer-Policy", "Controls how much of the previous address is shared with the next site when a visitor clicks a link."
    value = h.get("referrer-policy")
    if value is None:
        return _make(name, purpose, None, "fail", "low", "referrer", "Referrer-Policy is missing",
                     "Full page addresses (which can contain tokens or private information) may be sent to other sites.",
                     "Add  Referrer-Policy: strict-origin-when-cross-origin")
    tokens = [t.strip().lower() for t in value.split(",")]
    if tokens[-1] in LEAKY_REFERRER_POLICIES:
        return _make(name, purpose, value, "warn", "low", "referrer", "Referrer-Policy leaks too much",
                     f"'{tokens[-1]}' still sends full addresses in some cases.", "Use strict-origin-when-cross-origin or no-referrer.")
    return _make(name, purpose, value, "pass", "pass", "referrer", "Referrer-Policy is set", "Links do not leak full addresses.")


def _permissions(h):
    name, purpose = "Permissions-Policy", "Switches off browser features the site does not need (camera, microphone, location) so injected code cannot use them."
    value = h.get("permissions-policy")
    if value is None:
        return _make(name, purpose, None, "fail", "low", "permissions", "Permissions-Policy is missing",
                     "Any script on the page may ask for powerful features such as the camera or location.",
                     "Add for example:  Permissions-Policy: camera=(), microphone=(), geolocation=()")
    return _make(name, purpose, value, "pass", "pass", "permissions", "Permissions-Policy is set", "Unneeded browser features are restricted.")


def _coop(h):
    name, purpose = "Cross-Origin-Opener-Policy", "Keeps this page's window separate from windows of other sites, blocking some side-channel attacks."
    value = h.get("cross-origin-opener-policy")
    if value is None:
        return _make(name, purpose, None, "info", "info", "coop", "Cross-Origin-Opener-Policy is not set",
                     "This is an extra hardening header, not essential for most sites.", "Consider  Cross-Origin-Opener-Policy: same-origin")
    return _make(name, purpose, value, "pass", "pass", "coop", "Cross-Origin-Opener-Policy is set", "The window is isolated from other sites.")


def _cors(h):
    name = "Access-Control-Allow-Origin"
    purpose = "Says which OTHER websites may read this site's responses from the browser (CORS)."
    value = h.get("access-control-allow-origin")
    credentials = h.get("access-control-allow-credentials", "").strip().lower() == "true"
    if value is None:
        return _make(name, purpose, None, "pass", "pass", "cors", "No cross-origin access is granted", "Other websites cannot read responses from this site.")
    if value.strip() == "*" and credentials:
        return _make(name, purpose, value, "fail", "medium", "cors", "CORS allows every site together with credentials",
                     "'*' combined with Allow-Credentials: true is a dangerous misconfiguration (browsers refuse it, but it shows the rules were not thought through).",
                     "List the exact origins you trust instead of '*'.")
    if value.strip().lower() == "null":
        return _make(name, purpose, value, "fail", "medium", "cors", "CORS trusts the 'null' origin",
                     "Attackers can produce a 'null' origin from sandboxed pages.", "Remove 'null' from the allowed origins.")
    if value.strip() == "*":
        return _make(name, purpose, value, "info", "info", "cors", "Any website can read this response",
                     "That is fine for a public API or public content, but not for anything private.")
    return _make(name, purpose, value, "pass", "pass", "cors", "CORS is limited to a specific origin", f"Only {value} may read responses.")
