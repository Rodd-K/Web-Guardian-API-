"""Safe networking: the only place webGuardian opens connections to other computers.

THE PROBLEM (SSRF, "server-side request forgery")
    A scanner that connects to whatever address a user types can be tricked into
    connecting to the scanner's OWN network: an office router, a cloud
    metadata service (169.254.169.254), a database on 10.0.0.5, and so on.

THE DEFENCE USED HERE, in four layers
    1. Module 1 already rejected obviously bad URLs (validate_target_url).
    2. resolve_safe() looks up the REAL IP addresses of the host and refuses the
       target if ANY of them is private, loopback, link-local or otherwise not public.
    3. We connect to the IP address we just checked (connect_pinned), never to
       the name again. A second DNS lookup could return a different answer
       ("DNS rebinding"), so we do not do one.
    4. Redirects are followed by hand. Every hop is validated and resolved again
       before we connect to it, and the number of hops is limited.

We also limit time (timeouts), size (response headers are capped, the body is
never downloaded) and we only send ONE ordinary GET request per hop: this is a
passive assessment, not an attack.
"""

import ipaddress
import re
import socket
import ssl
import time
from dataclasses import dataclass, field
from urllib.parse import quote, urljoin, urlsplit

from app.config import Settings
from app.security.url_validator import validate_target_url

USER_AGENT = "webGuardian/0.4 (educational security assessment; passive checks only)"
MAX_HEADER_BYTES = 64 * 1024
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
DEFAULT_PORTS = {"http": 80, "https": 443}
_STATUS_LINE = re.compile(rb"^HTTP/\d(?:\.\d)? (\d{3})(?: (.*))?$")


class TargetRefused(Exception):
    """The target is not allowed (for example it resolves to a private address)."""


class ScanConnectionError(Exception):
    """The target is allowed but we could not talk to it (down, refused, timed out)."""


# --------------------------------------------------------------------- addresses
def is_address_allowed(address: str, settings: Settings) -> bool:
    """True only for public internet addresses (and loopback in lab mode)."""
    ip = ipaddress.ip_address(address.split("%")[0])  # drop an IPv6 scope id such as %eth0
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped  # ::ffff:10.0.0.1 is really 10.0.0.1
    if ip.is_global:
        return True
    return settings.lab_mode and ip.is_loopback


def to_ascii_host(host: str) -> str:
    """Internationalised names (IDN) are converted to their ASCII form."""
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScanConnectionError(f"Invalid host name: {host}") from exc


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def resolve_safe(host: str, port: int, settings: Settings) -> list[str]:
    """Look up the host and return its addresses, all verified to be allowed.

    If even ONE address is not allowed the whole target is refused. This stops
    a trick where a name has one public and one private address.
    """
    ascii_host = to_ascii_host(host)
    try:
        infos = socket.getaddrinfo(ascii_host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScanConnectionError(f"Could not find '{host}' (DNS lookup failed).") from exc

    addresses: list[str] = []
    for info in infos:
        address = info[4][0]
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise ScanConnectionError(f"Could not find '{host}' (DNS returned no addresses).")

    for address in addresses:
        if not is_address_allowed(address, settings):
            raise TargetRefused(
                f"'{host}' points to a non-public address ({address}). "
                "webGuardian refuses to connect to private or internal addresses."
            )
    addresses.sort(key=lambda a: ":" in a)  # try IPv4 first, it is the most reliable
    return addresses


def connect_pinned(addresses: list[str], port: int, settings: Settings) -> socket.socket:
    """Open a TCP connection to an ALREADY CHECKED address. Never to a name."""
    last_error: Exception | None = None
    for address in addresses:
        try:
            return socket.create_connection((address, port), timeout=settings.connect_timeout)
        except OSError as exc:
            last_error = exc
    raise ScanConnectionError(f"Could not connect to port {port}: {describe_os_error(last_error)}")


def describe_os_error(exc: Exception | None) -> str:
    """Turn low-level errors into sentences a student can read."""
    if isinstance(exc, TimeoutError | socket.timeout):
        return "the connection timed out"
    if isinstance(exc, ConnectionRefusedError):
        return "connection refused (nothing is listening on that port)"
    if isinstance(exc, ConnectionResetError):
        return "the connection was reset by the server"
    return str(exc) if exc else "unknown error"


# --------------------------------------------------------------------------- TLS
def client_context(min_version=None, max_version=None, legacy: bool = False) -> ssl.SSLContext:
    """A TLS client that does NOT verify certificates.

    Why no verification here? Because the job of a scanner is to LOOK at servers
    with bad certificates too (expired, self-signed, wrong name). Trust is
    judged separately and reported (see tls_check.py). We send no secrets, only
    an ordinary GET request.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if legacy:
        ctx.set_ciphers("ALL:@SECLEVEL=0")  # allow old, weak ciphers so we can detect them
    if min_version is not None:
        ctx.minimum_version = min_version
    if max_version is not None:
        ctx.maximum_version = max_version
    return ctx


def sni_name(host: str) -> str | None:
    """The name sent to the server so it can choose the right certificate (SNI)."""
    return None if is_ip_literal(host) else to_ascii_host(host)


# -------------------------------------------------------------------------- HTTP
@dataclass
class Hop:
    """One HTTP response we received."""

    url: str
    scheme: str
    host: str
    port: int
    status: int
    reason: str
    headers: list[tuple[str, str]] = field(default_factory=list)

    def header(self, name: str) -> str | None:
        values = self.header_all(name)
        return values[0] if values else None

    def header_all(self, name: str) -> list[str]:
        """All values of a header. Set-Cookie can legitimately appear many times."""
        return [value for key, value in self.headers if key.lower() == name.lower()]


@dataclass
class FetchResult:
    hops: list[Hop] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # redirects we refused to follow, etc.
    error: str | None = None

    @property
    def final(self) -> Hop | None:
        return self.hops[-1] if self.hops else None


def split_url(url: str) -> tuple[str, str, int, str]:
    """Return (scheme, host, port, path-with-query) from an already validated URL."""
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower().rstrip(".")
    port = parts.port or DEFAULT_PORTS[scheme]
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    # Percent-encode anything unusual so the request line can never contain
    # spaces or line breaks (that would allow "header injection").
    path = quote(path, safe="/?&=%:@!$'()*+,;~-._[]")
    return scheme, host, port, path


def fetch_once(url: str, addresses: list[str], settings: Settings, deadline: float) -> Hop:
    """Send one GET request and read ONLY the response headers."""
    scheme, host, port, path = split_url(url)
    sock = connect_pinned(addresses, port, settings)
    try:
        if scheme == "https":
            try:
                sock = client_context().wrap_socket(sock, server_hostname=sni_name(host))
            except (ssl.SSLError, OSError) as exc:
                raise ScanConnectionError(f"TLS handshake failed: {describe_ssl_error(exc)}") from exc

        host_header = f"[{host}]" if ":" in host else host
        if port != DEFAULT_PORTS[scheme]:
            host_header += f":{port}"
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            "Accept: */*\r\n"
            "Accept-Encoding: identity\r\n"
            "Connection: close\r\n\r\n"
        )
        try:
            sock.sendall(request.encode("ascii"))
            head = _read_head(sock, settings, deadline)
        except OSError as exc:
            raise ScanConnectionError(f"Problem talking to the server: {describe_os_error(exc)}") from exc
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return _parse_head(head, url, scheme, host, port)


def describe_ssl_error(exc: Exception) -> str:
    reason = getattr(exc, "reason", None)
    return f"{reason}" if reason else describe_os_error(exc)


def _read_head(sock: socket.socket, settings: Settings, deadline: float) -> bytes:
    """Read until the blank line that ends the headers. Capped in size and time."""
    buffer = b""
    while b"\r\n\r\n" not in buffer:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ScanConnectionError("The server was too slow to answer.")
        sock.settimeout(min(settings.read_timeout, remaining))
        chunk = sock.recv(4096)
        if not chunk:
            break
        buffer += chunk
        if len(buffer) > MAX_HEADER_BYTES:
            raise ScanConnectionError("The response headers were unreasonably large.")
    return buffer.split(b"\r\n\r\n", 1)[0]


def _parse_head(head: bytes, url: str, scheme: str, host: str, port: int) -> Hop:
    lines = head.split(b"\r\n")
    match = _STATUS_LINE.match(lines[0])
    if not match:
        raise ScanConnectionError("The server did not answer with a valid HTTP response.")
    status = int(match.group(1))
    reason = (match.group(2) or b"").decode("latin-1")

    headers: list[tuple[str, str]] = []
    for raw in lines[1:]:
        if raw[:1] in (b" ", b"\t") and headers:  # an old-style continuation line
            name, value = headers[-1]
            headers[-1] = (name, value + " " + raw.decode("latin-1").strip())
        elif b":" in raw:
            name, _, value = raw.partition(b":")
            headers.append((name.decode("latin-1").strip(), value.decode("latin-1").strip()))
    return Hop(url, scheme, host, port, status, reason, headers)


def fetch_with_redirects(url: str, settings: Settings) -> FetchResult:
    """GET the URL and follow redirects BY HAND, checking every hop.

    The first URL was validated by the API. TargetRefused is raised if it
    resolves to a non-public address. For later hops a refusal is only noted,
    and the scan continues with what was collected so far.
    """
    result = FetchResult()
    deadline = time.monotonic() + settings.total_timeout
    seen: set[str] = set()
    current = url

    for hop_number in range(settings.max_redirects + 1):
        if current in seen:
            result.notes.append("Redirect loop detected; stopped following.")
            break
        seen.add(current)

        if hop_number > 0:  # the first URL is already validated
            try:
                validate_target_url(current, lab_mode=settings.lab_mode)
            except ValueError as exc:
                result.notes.append(f"Did not follow a redirect to {_shorten(current)}: {exc}")
                break

        scheme, host, port, _ = split_url(current)
        try:
            addresses = resolve_safe(host, port, settings)
        except TargetRefused as exc:
            if hop_number == 0:
                raise
            result.notes.append(f"Did not follow a redirect to {_shorten(current)}: {exc}")
            break
        except ScanConnectionError as exc:
            result.error = str(exc)
            break

        try:
            hop = fetch_once(current, addresses, settings, deadline)
        except ScanConnectionError as exc:
            result.error = str(exc)
            break
        result.hops.append(hop)

        location = hop.header("location")
        if hop.status in REDIRECT_STATUSES and location:
            current = urljoin(current, location)  # turns "/login" into a full URL
            continue
        break
    else:
        result.notes.append(f"Stopped after {settings.max_redirects} redirects.")
    return result


def _shorten(url: str, limit: int = 80) -> str:
    return url if len(url) <= limit else url[: limit - 3] + "..."


# ------------------------------------------------------------- Module 7: probes
ACTIVE_USER_AGENT = "webGuardian-active/0.7 (authorized security assessment)"


def request_once(scheme: str, host: str, port: int, method: str, path: str, addresses: list[str], settings: Settings,
                 deadline: float, extra_headers: dict[str, str] | None = None, max_body: int = 2048) -> tuple[Hop, bytes]:
    """Send ONE request with the given method and read the headers plus at most `max_body` bytes.

    Used only by Module 7 and by ownership verification. Everything that goes into the request comes from
    our own fixed lists, never from the user, and we still refuse CR/LF characters ("header injection").
    """
    if method not in ("GET", "HEAD", "OPTIONS", "TRACE"):
        raise ValueError("Only harmless methods are allowed.")
    path = quote(path, safe="/?&=%:@!$'()*+,;~-._[]")
    for text in [path, *(extra_headers or {}).keys(), *(extra_headers or {}).values()]:
        if "\r" in text or "\n" in text:
            raise ValueError("Line breaks are not allowed in a request.")

    sock = connect_pinned(addresses, port, settings)
    try:
        if scheme == "https":
            try:
                sock = client_context().wrap_socket(sock, server_hostname=sni_name(host))
            except (ssl.SSLError, OSError) as exc:
                raise ScanConnectionError(f"TLS handshake failed: {describe_ssl_error(exc)}") from exc

        host_header = f"[{host}]" if ":" in host else host
        if port != DEFAULT_PORTS[scheme]:
            host_header += f":{port}"
        lines = [f"{method} {path} HTTP/1.1", f"Host: {host_header}", f"User-Agent: {ACTIVE_USER_AGENT}", "Accept: */*",
                 "Accept-Encoding: identity", "Connection: close", *(f"{k}: {v}" for k, v in (extra_headers or {}).items())]
        try:
            sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
            head, body = _read_response(sock, settings, deadline, 0 if method in ("HEAD", "OPTIONS") else max_body)
        except OSError as exc:
            raise ScanConnectionError(f"Problem talking to the server: {describe_os_error(exc)}") from exc
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return _parse_head(head, f"{scheme}://{host_header}{path}", scheme, host, port), body


def _read_response(sock: socket.socket, settings: Settings, deadline: float, max_body: int) -> tuple[bytes, bytes]:
    """Headers (as _read_head) plus up to max_body bytes of the body. A slow body just ends the read."""
    buffer = b""
    while b"\r\n\r\n" not in buffer:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ScanConnectionError("The server was too slow to answer.")
        sock.settimeout(min(settings.read_timeout, remaining))
        chunk = sock.recv(4096)
        if not chunk:
            break
        buffer += chunk
        if len(buffer) > MAX_HEADER_BYTES:
            raise ScanConnectionError("The response headers were unreasonably large.")
    head, _, body = buffer.partition(b"\r\n\r\n")
    while len(body) < max_body:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock.settimeout(min(settings.read_timeout, remaining))
        try:
            chunk = sock.recv(4096)
        except OSError:
            break
        if not chunk:
            break
        body += chunk
    return head, body[:max_body]
