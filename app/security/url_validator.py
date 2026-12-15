"""Validation of target URLs before webGuardian ever connects to them.

This is an input-validation layer only. It is NOT a complete SSRF defence:
a hostname that looks public can still resolve to a private address, so the
scanner modules must re-check the resolved IP immediately before connecting.
"""

import ipaddress
import re
from urllib.parse import urlsplit

ALLOWED_SCHEMES = frozenset({"http", "https"})
ALLOWED_PORTS = frozenset({80, 443})
BLOCKED_HOST_NAMES = ("localhost", "local", "internal")
MAX_URL_LENGTH = 2048
MAX_HOSTNAME_LENGTH = 253

# One DNS label: letters, digits and inner hyphens, 1-63 characters.
_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
# A real top-level domain is alphabetic (com, ke) or punycode (xn--p1ai).
# Requiring this also blocks tricks such as 0x7f.0.0.1 or 127.0.0.1.1.
_TLD_RE = re.compile(r"[a-z]{2,63}|xn--[a-z0-9-]{1,59}")


def validate_target_url(url: str, lab_mode: bool = False) -> str:
    """Return the cleaned URL if it is an acceptable scan target.

    Raises ValueError with a human-readable message otherwise.

    lab_mode is for classrooms only (see app/config.py). When it is True, URLs
    that point at THIS computer (localhost, 127.x.x.x, ::1) are accepted on any
    port so students can scan the practice servers. Every other address,
    including private networks such as 192.168.x.x, is judged by the normal rules.
    """
    url = _clean(url)
    parsed, hostname, port = _split(url)

    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise ValueError("Only HTTP and HTTPS URLs are allowed.")
    if not hostname:
        raise ValueError("The URL must contain a hostname.")
    if "@" in parsed.netloc:
        raise ValueError("URLs containing credentials are not allowed.")
    if parsed.fragment or url.endswith("#"):
        raise ValueError("URL fragments are not allowed.")

    hostname = hostname.lower().rstrip(".")
    if lab_mode and _is_loopback_host(hostname):
        return url  # practice target on this computer: any port is fine

    if port is not None and port not in ALLOWED_PORTS:
        raise ValueError("Only ports 80 and 443 are allowed.")

    _check_blocked_name(hostname)

    address = _parse_ip(hostname)
    if address is not None:
        _check_ip(address)
    else:
        _check_domain(hostname)

    return url


def _clean(url: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise ValueError("A website URL is required.")
    url = url.strip()
    if len(url) > MAX_URL_LENGTH:
        raise ValueError(f"URL is too long (maximum {MAX_URL_LENGTH} characters).")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise ValueError("URL cannot contain whitespace or control characters.")
    if "\\" in url:
        raise ValueError("URL cannot contain backslashes.")
    return url


def _split(url: str):
    try:
        parsed = urlsplit(url)
        return parsed, parsed.hostname, parsed.port
    except ValueError as exc:
        raise ValueError("Invalid URL format or port.") from exc


def _check_blocked_name(hostname: str) -> None:
    for name in BLOCKED_HOST_NAMES:
        if hostname == name or hostname.endswith("." + name):
            raise ValueError("Local and internal hostnames are not allowed.")


def _is_loopback_host(hostname: str) -> bool:
    """True for localhost and loopback IP addresses (127.x.x.x, ::1)."""
    if hostname == "localhost":
        return True
    address = _parse_ip(hostname)
    return address is not None and address.is_loopback


def _parse_ip(hostname: str):
    try:
        return ipaddress.ip_address(hostname)
    except ValueError:
        return None


def _check_ip(address) -> None:
    # Unwrap ::ffff:a.b.c.d so IPv4-mapped IPv6 is judged as the IPv4 address.
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if not address.is_global:
        raise ValueError("Private or non-public IP addresses are blocked.")


def _check_domain(hostname: str) -> None:
    try:
        ascii_host = hostname.encode("idna").decode("ascii")  # supports IDNs
    except UnicodeError as exc:
        raise ValueError("Invalid domain name.") from exc

    if len(ascii_host) > MAX_HOSTNAME_LENGTH:
        raise ValueError("Domain name is too long.")
    if "." not in ascii_host:
        raise ValueError("A fully qualified public domain is required.")

    labels = ascii_host.split(".")
    if not all(_LABEL_RE.fullmatch(label) for label in labels):
        raise ValueError("Invalid domain name.")
    if not _TLD_RE.fullmatch(labels[-1]):
        raise ValueError("Invalid or numeric top-level domain.")
