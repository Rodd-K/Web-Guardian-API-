"""Three tiny practice web servers for testing the scanner safely.

    weak   https://localhost:8443  old software banner, no security headers, careless cookies, expired certificate
    strong https://localhost:8444  every recommended header, hardened cookie, valid (lab CA) certificate
    plain  http://localhost:8080   just redirects to the strong site

Run:   python -m lab.practice_server
They listen on 127.0.0.1 only, so nobody else on your network can reach them.
"""

import http.server
import ssl
import threading
from pathlib import Path

from lab.certs import CERT_DIR, make_certs

WEAK_HEADERS = [
    ("Server", "Apache/2.2.15 (CentOS)"),
    ("X-Powered-By", "PHP/5.3.3"),
    ("Access-Control-Allow-Origin", "*"),
    ("Access-Control-Allow-Credentials", "true"),
    ("Set-Cookie", "PHPSESSID=abc123def456; Path=/"),
    ("Set-Cookie", "theme=dark; Path=/"),
]
STRONG_HEADERS = [
    ("Server", "webserver"),
    ("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload"),
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'"),
    ("X-Frame-Options", "DENY"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Set-Cookie", "__Host-session=s3cr3t-lab-value; Path=/; Secure; HttpOnly; SameSite=Strict"),
]


def _handler(extra, redirect_to=None):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def send_response(self, code, message=None):
            self.send_response_only(code, message)  # skip the automatic Server/Date headers

        def log_message(self, *args):
            pass

        def do_GET(self):
            if redirect_to:
                self.send_response(301)
                self.send_header("Location", redirect_to)
                body = b""
            else:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                body = b"<html><body><h1>webGuardian practice site</h1></body></html>"
            for key, value in extra:
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        do_HEAD = do_GET

    return Handler


class LabServers:
    def __init__(self, servers):
        self._servers = servers
        self.ports = {name: srv.server_address[1] for name, srv in servers.items()}
        self.ca_file = str(CERT_DIR / "lab-ca.pem")

    def stop(self):
        for srv in self._servers.values():
            srv.shutdown()
            srv.server_close()


class QuietServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass  # scanners abort handshakes on purpose; that is not an error worth printing


def _tls_server(port, handler, cert: Path):
    srv = QuietServer(("127.0.0.1", port), handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(cert.with_suffix(".key")))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv


def start_lab(weak_port=8443, strong_port=8444, plain_port=8080) -> LabServers:
    """Start all three servers in background threads. Use port 0 for any free port."""
    certs = make_certs()
    strong = _tls_server(strong_port, _handler(STRONG_HEADERS), certs["strong"])
    weak = _tls_server(weak_port, _handler(WEAK_HEADERS), certs["weak"])
    plain = QuietServer(
        ("127.0.0.1", plain_port),
        _handler([], redirect_to=f"https://localhost:{strong.server_address[1]}/"))
    servers = {"weak": weak, "strong": strong, "plain": plain}
    for srv in servers.values():
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    return LabServers(servers)


if __name__ == "__main__":
    lab = start_lab()
    print("Practice servers running (Ctrl+C to stop):")
    for name, port in lab.ports.items():
        print(f"  {name:6} port {port}")
    print(f"Trust file for the strong site: {lab.ca_file}")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        lab.stop()
