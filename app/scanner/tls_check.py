"""Module 2: SSL/TLS inspection.

TLS is the technology behind the padlock in the browser. It does two jobs:
    1. ENCRYPTS the traffic so nobody on the way can read it.
    2. PROVES who the server is, using a CERTIFICATE signed by a trusted authority.

This module works in two clearly separated steps, which also makes it easy to test:
    step 1  COLLECT   check_tls()    connects and gathers facts  (needs a network)
    step 2  JUDGE     analyze_tls()  turns the facts into findings (pure function)
"""

import ipaddress
import ssl
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from app.config import Settings
from app.scanner.models import CertInfo, Finding, TlsReport
from app.scanner.network import (
    ScanConnectionError,
    TargetRefused,
    client_context,
    connect_pinned,
    is_ip_literal,
    resolve_safe,
    sni_name,
)

MODULE = "tls"
LEGACY_VERSIONS = [("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)]
WEAK_CIPHER_WORDS = ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "MD5", "ANON")
EXPIRY_WARNING_DAYS = 30
EXPIRY_URGENT_DAYS = 7
MIN_RSA_BITS = 2048
WEAK_SIGNATURES = {"md5", "sha1"}


# =========================================================== certificate parsing
def parse_certificate(der: bytes, host: str, now: datetime | None = None) -> CertInfo:
    """Read the interesting fields from a certificate (given as DER bytes)."""
    now = now or datetime.now(timezone.utc)
    cert = x509.load_der_x509_certificate(der)

    not_before = _utc(cert, "not_valid_before")
    not_after = _utc(cert, "not_valid_after")
    san_dns, san_ips = _subject_alt_names(cert)

    key = cert.public_key()
    key_bits: int | None = None
    if isinstance(key, rsa.RSAPublicKey):
        key_type, key_bits = "RSA", key.key_size
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key_type, key_bits = f"EC ({key.curve.name})", key.key_size
    elif isinstance(key, ed25519.Ed25519PublicKey):
        key_type, key_bits = "Ed25519", 256
    elif isinstance(key, ed448.Ed448PublicKey):
        key_type, key_bits = "Ed448", 456
    elif isinstance(key, dsa.DSAPublicKey):
        key_type, key_bits = "DSA", key.key_size
    else:
        key_type = type(key).__name__

    try:
        signature_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "built-in"
    except Exception:  # unusual signature algorithms
        signature_hash = "unknown"

    return CertInfo(
        subject=cert.subject.rfc4514_string() or "(empty)",
        issuer=cert.issuer.rfc4514_string() or "(empty)",
        not_before=not_before.isoformat(),
        not_after=not_after.isoformat(),
        days_remaining=int((not_after - now).total_seconds() // 86400),
        san=[*san_dns, *san_ips],
        hostname_match=hostname_matches(host, san_dns, san_ips, _common_name(cert)),
        key_type=key_type,
        key_bits=key_bits,
        signature_hash=signature_hash,
        self_signed=cert.subject == cert.issuer,
    )


def _utc(cert: x509.Certificate, attribute: str) -> datetime:
    """Return a timezone-aware date (works with old and new 'cryptography' versions)."""
    aware = getattr(cert, attribute + "_utc", None)
    if aware is not None:
        return aware
    return getattr(cert, attribute).replace(tzinfo=timezone.utc)


def _subject_alt_names(cert: x509.Certificate) -> tuple[list[str], list[str]]:
    try:
        extension = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
    except x509.ExtensionNotFound:
        return [], []
    dns = [n.lower() for n in extension.get_values_for_type(x509.DNSName)]
    ips = [str(ip) for ip in extension.get_values_for_type(x509.IPAddress)]
    return dns, ips


def _common_name(cert: x509.Certificate) -> str | None:
    values = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(values[0].value).lower() if values else None


def hostname_matches(host: str, san_dns: list[str], san_ips: list[str], common_name: str | None = None) -> bool:
    """Is the certificate valid for this host name?

    Modern browsers only trust the Subject Alternative Names (SAN) list. The old
    Common Name is used only when there is no SAN at all.
    """
    host = host.lower().rstrip(".")
    if is_ip_literal(host):
        wanted = ipaddress.ip_address(host)
        return any(ipaddress.ip_address(ip) == wanted for ip in san_ips)

    patterns = san_dns if (san_dns or san_ips) else ([common_name] if common_name else [])
    return any(_name_matches(pattern, host) for pattern in patterns)


def _name_matches(pattern: str, host: str) -> bool:
    if pattern == host:
        return True
    # A wildcard covers exactly ONE label at the start: *.example.com matches
    # www.example.com but not example.com and not a.b.example.com.
    if pattern.startswith("*."):
        return host.count(".") == pattern.count(".") and host.split(".", 1)[1] == pattern[2:]
    return False


# ============================================================ collecting the facts
def check_tls(host: str, port: int, settings: Settings, now: datetime | None = None) -> TlsReport:
    """Connect to host:port and report on its TLS setup."""
    report = TlsReport(host=host, port=port)
    try:
        addresses = resolve_safe(host, port, settings)
    except (TargetRefused, ScanConnectionError) as exc:
        report.error = str(exc)
        return report.finish()  # type: ignore[return-value]

    # --- 1. a normal modern handshake: this gives us the certificate and the cipher
    try:
        tls, report.protocol = _handshake(addresses, port, host, client_context(), settings)
    except (ssl.SSLError, OSError, ScanConnectionError) as first_error:
        # Maybe the server is so old that it only speaks legacy TLS. Try that.
        try:
            tls, report.protocol = _handshake(addresses, port, host, client_context(legacy=True, min_version=ssl.TLSVersion.TLSv1), settings)
        except (ssl.SSLError, OSError, ScanConnectionError, ValueError):
            report.available = False
            report.trust_error = _explain_failure(first_error)
            report.findings = analyze_tls(report)
            return report.finish()  # type: ignore[return-value]

    try:
        report.available = True
        cipher = tls.cipher()
        if cipher:
            report.cipher, _, report.cipher_bits = cipher
        der = tls.getpeercert(binary_form=True)
    finally:
        tls.close()

    if der:
        report.certificate = parse_certificate(der, host, now)

    # --- 2. does the server support TLS 1.3, and does it still accept ancient versions?
    report.supports_tls13 = _supports_version(addresses, port, host, ssl.TLSVersion.TLSv1_3, settings)
    outcomes = {name: _probe_legacy(addresses, port, host, version, settings) for name, version in LEGACY_VERSIONS}
    report.legacy_protocols_accepted = [name for name, outcome in outcomes.items() if outcome == "accepted"]
    if report.legacy_protocols_accepted:
        report.legacy_test = "accepted"
    elif all(outcome == "not_testable" for outcome in outcomes.values()):
        report.legacy_test = "not_testable"
    else:
        report.legacy_test = "rejected"

    # --- 3. would a browser TRUST this certificate? (a separate, verified handshake)
    report.trusted, report.trust_error = _verify_trust(addresses, port, host, settings)

    report.findings = analyze_tls(report)
    return report.finish()  # type: ignore[return-value]


def _handshake(addresses, port, host, context, settings):
    sock = connect_pinned(addresses, port, settings)
    try:
        tls = context.wrap_socket(sock, server_hostname=sni_name(host))
    except BaseException:
        sock.close()
        raise
    return tls, tls.version()


def _supports_version(addresses, port, host, version, settings) -> bool:
    try:
        context = client_context(min_version=version, max_version=version)
        tls, _ = _handshake(addresses, port, host, context, settings)
        tls.close()
        return True
    except (ssl.SSLError, OSError, ScanConnectionError, ValueError):
        return False


def _probe_legacy(addresses, port, host, version, settings) -> str:
    """Try to connect using ONLY an old protocol version.

    Returns "accepted" (bad), "rejected" (good) or "not_testable" when this
    computer's own TLS library refuses to speak that old version at all.
    """
    try:
        context = client_context(min_version=version, max_version=version, legacy=True)
    except (ValueError, ssl.SSLError):
        return "not_testable"
    try:
        tls, _ = _handshake(addresses, port, host, context, settings)
        tls.close()
        return "accepted"
    except ssl.SSLError as exc:
        if getattr(exc, "reason", "") in {"NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE"}:
            return "not_testable"
        return "rejected"
    except (OSError, ScanConnectionError):
        return "rejected"


_TRUST_MESSAGES = (
    ("expired", "The certificate has expired."),
    ("self-signed", "The certificate is self-signed: no trusted authority vouches for it."),
    ("self signed", "The certificate is self-signed: no trusted authority vouches for it."),
    ("unable to get local issuer", "The issuing authority is not trusted, or the server did not send its intermediate certificate."),
    ("hostname mismatch", "The certificate was issued for a different name."),
    ("ip address mismatch", "The certificate was issued for a different address."),
)


def _verify_trust(addresses, port, host, settings) -> tuple[bool | None, str | None]:
    """Repeat the handshake WITH verification, the way a browser does."""
    context = ssl.create_default_context()
    if settings.lab_mode and settings.lab_ca_file:
        context.load_verify_locations(cafile=settings.lab_ca_file)  # trust the practice CA
    sock = None
    try:
        sock = connect_pinned(addresses, port, settings)
        tls = context.wrap_socket(sock, server_hostname=host)
        tls.close()
        return True, None
    except ssl.SSLCertVerificationError as exc:
        message = (exc.verify_message or str(exc)).lower()
        for needle, friendly in _TRUST_MESSAGES:
            if needle in message:
                return False, friendly
        return False, f"Certificate verification failed: {exc.verify_message or exc}"
    except (ssl.SSLError, OSError, ScanConnectionError) as exc:
        if sock is not None:
            sock.close()
        return None, f"Trust could not be checked: {exc}"


def _explain_failure(exc: Exception) -> str:
    text = str(exc)
    return text if text else exc.__class__.__name__


# ================================================================= judging the facts
def analyze_tls(r: TlsReport) -> list[Finding]:
    """Turn collected facts into findings. Pure function: easy to unit-test."""
    f: list[Finding] = []

    def add(fid, severity, title, detail, fix=None, evidence=None):
        f.append(Finding(id=f"tls.{fid}", module=MODULE, severity=severity, title=title,
                         detail=detail, fix=fix, evidence=evidence))

    # ---- is HTTPS even there?
    if not r.available:
        add("available", "high", "HTTPS is not available",
            "The server did not complete a secure (TLS) connection. Everything sent to this site "
            "can be read or changed by anyone on the network path, including passwords.",
            "Install a TLS certificate and enable HTTPS on port 443. Free certificates are available from Let's Encrypt.",
            r.trust_error)
        return f
    add("available", "pass", "HTTPS is available", f"A secure connection was made on port {r.port}.")

    cert = r.certificate
    if cert is not None:
        # ---- validity period
        if cert.days_remaining < 0:
            add("expired", "critical", "The certificate has expired",
                f"It expired {-cert.days_remaining} day(s) ago. Browsers show a full-page warning and many users will leave.",
                "Renew the certificate now and set up automatic renewal.", cert.not_after)
        elif cert.days_remaining <= EXPIRY_URGENT_DAYS:
            add("expiring", "high", "The certificate expires very soon",
                f"Only {cert.days_remaining} day(s) are left.", "Renew it immediately and automate renewal.", cert.not_after)
        elif cert.days_remaining <= EXPIRY_WARNING_DAYS:
            add("expiring", "medium", "The certificate expires soon",
                f"{cert.days_remaining} days are left.", "Renew it, and set up automatic renewal so this never becomes urgent.", cert.not_after)
        else:
            add("validity", "pass", "The certificate is within its validity period", f"{cert.days_remaining} days remain.")

        # ---- is it for this site?
        if cert.hostname_match:
            add("hostname", "pass", "The certificate matches the site name", "The name appears in the certificate's list of allowed names.")
        else:
            add("hostname", "high", "The certificate is for a different name",
                f"'{r.host}' is not in the certificate's names. Browsers will warn visitors. Names in the certificate: {', '.join(cert.san) or 'none'}.",
                "Get a certificate that includes this exact name, or a matching wildcard.", ", ".join(cert.san))

        # ---- key and signature strength
        if cert.key_type == "RSA" and (cert.key_bits or 0) < MIN_RSA_BITS:
            add("key", "high", "The RSA key is too short",
                f"{cert.key_bits}-bit RSA keys can be broken with enough computing power. At least 2048 bits is required.",
                "Generate a new key (RSA 2048 or 3072, or an EC P-256 key) and get a new certificate.", f"{cert.key_bits} bits")
        else:
            add("key", "pass", "The key size is acceptable", f"{cert.key_type}, {cert.key_bits} bits.")

        if cert.signature_hash in WEAK_SIGNATURES:
            add("signature", "high", "The certificate is signed with a weak hash",
                f"{cert.signature_hash.upper()} is broken: attackers can forge certificates that use it.",
                "Re-issue the certificate with SHA-256 or stronger.", cert.signature_hash)
        else:
            add("signature", "pass", "The certificate signature is strong", f"Signed with {cert.signature_hash}.")

    # ---- would a browser trust it?
    if r.trusted is True:
        add("trust", "pass", "A browser would trust this certificate", "It chains to a trusted certificate authority.")
    elif r.trusted is False:
        add("trust", "high", "A browser would NOT trust this certificate",
            f"{r.trust_error} Visitors see a security warning, and attackers can impersonate the site without anyone noticing.",
            "Use a certificate from a trusted authority (Let's Encrypt is free) and make sure the server sends the full chain.",
            r.trust_error)

    # ---- protocol versions
    if r.legacy_protocols_accepted:
        add("protocol_legacy", "high", "Old, insecure TLS versions are accepted",
            f"The server still accepts {', '.join(r.legacy_protocols_accepted)}. These versions have known weaknesses and were retired in 2020.",
            "Disable TLS 1.0 and 1.1 in the server settings. Allow only TLS 1.2 and TLS 1.3.", ", ".join(r.legacy_protocols_accepted))
    elif r.legacy_test == "rejected":
        add("protocol_legacy", "pass", "Old TLS versions are refused", "TLS 1.0 and 1.1 are not accepted.")
    elif r.legacy_test == "not_testable":
        add("protocol_legacy", "info", "Old TLS versions could not be tested",
            "This computer's TLS library refuses to try TLS 1.0 and 1.1, so we cannot say whether the server accepts them.")

    if r.supports_tls13:
        add("tls13", "pass", "TLS 1.3 is supported", "The newest and fastest version of TLS is enabled.")
    elif r.supports_tls13 is False:
        add("tls13", "low", "TLS 1.3 is not supported",
            "TLS 1.2 is still acceptable, but TLS 1.3 is faster and removes several old weaknesses.",
            "Enable TLS 1.3 in the web server or load balancer.")

    # ---- the cipher actually negotiated
    if r.cipher:
        if any(word in r.cipher.upper() for word in WEAK_CIPHER_WORDS):
            add("cipher", "high", "A weak cipher was negotiated",
                f"{r.cipher} is considered unsafe.", "Remove weak ciphers; keep modern AEAD suites such as AES-GCM and ChaCha20.", r.cipher)
        else:
            add("cipher", "pass", "A strong cipher was negotiated", f"{r.cipher} ({r.cipher_bits} bits).")
        forward_secret = r.protocol == "TLSv1.3" or r.cipher.upper().startswith(("ECDHE", "DHE"))
        if not forward_secret:
            add("forward_secrecy", "low", "Forward secrecy was not used",
                "Without it, recorded traffic could be decrypted later if the server's key is ever stolen.",
                "Prefer ECDHE cipher suites.", r.cipher)
    return f
