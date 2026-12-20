"""Makes the throw-away certificates used by the practice servers.

Nothing here is secret or valuable: the keys exist only so you can practise
scanning. Never use these certificates for a real website.
"""

import datetime as dt
import ipaddress
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

# Where the lab keeps its files. Normally next to this code; the packaged program sets
# WEBGUARDIAN_LAB_DIR to a writable folder, because an installed program folder is often read-only.
LAB_HOME = Path(os.environ.get("WEBGUARDIAN_LAB_DIR") or Path(__file__).resolve().parent)
CERT_DIR = LAB_HOME / "certs"


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "webGuardian Lab"),
                      x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _write(path: Path, key, cert) -> None:
    path.with_suffix(".key").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    path.with_suffix(".pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _san() -> x509.SubjectAlternativeName:
    return x509.SubjectAlternativeName([
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        x509.IPAddress(ipaddress.ip_address("::1")),
    ])


def make_certs(directory: Path = CERT_DIR) -> dict[str, Path]:
    """Create lab-ca, weak and strong certificates. Returns their .pem paths."""
    directory.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc)

    # --- the lab CA (trusting this file makes the strong site "trusted")
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_cert = (
        x509.CertificateBuilder().subject_name(_name("webGuardian Lab CA")).issuer_name(_name("webGuardian Lab CA"))
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    _write(directory / "lab-ca", ca_key, ca_cert)

    # --- strong: modern EC key, signed by the lab CA, 90 days
    key = ec.generate_private_key(ec.SECP256R1())
    strong = (
        x509.CertificateBuilder().subject_name(_name("localhost")).issuer_name(ca_cert.subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=90))
        .add_extension(_san(), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    _write(directory / "strong", key, strong)

    # --- weak: self-signed, RSA-2048, already EXPIRED
    wkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    weak = (
        x509.CertificateBuilder().subject_name(_name("localhost")).issuer_name(_name("localhost"))
        .public_key(wkey.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=400)).not_valid_after(now - dt.timedelta(days=35))
        .add_extension(_san(), critical=False)
        .sign(wkey, hashes.SHA256())
    )
    _write(directory / "weak", wkey, weak)
    return {name: directory / f"{name}.pem" for name in ("lab-ca", "strong", "weak")}
