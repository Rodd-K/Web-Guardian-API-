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


DEFAULT_WEBROOT = Path(__file__).parent / "webroot"
VERIFY_PATH = "/.well-known/webguardian-verify.txt"

# Everything below is FAKE, made up for practice. No real secrets are involved.
FAKE_FILES = {
    "/.git/HEAD": b"ref: refs/heads/main\n",
    "/.env": b"APP_ENV=practice\nDB_PASSWORD=not-a-real-password\nAPI_KEY=fake-key-for-the-lab\n",
    "/phpinfo.php": b"<html><title>phpinfo()</title><body>PHP Version 5.3.3 (fake lab page)</body></html>",
}
LISTING = b"<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1><ul><li>cat.png</li></ul></body></html>"
TRACEBACK_404 = (b"<html><body><pre>Traceback (most recent call last):\n"
                 b'  File "/srv/app/views.py", line 42, in page\nKeyError: fake lab error</pre></body></html>')
NOT_FOUND = b"<html><body><h1>Not found</h1></body></html>"


def _handler(extra, redirect_to=None, profile="strong", webroot=None):
    """profile: 'weak' (leaks things on purpose), 'strong' (well configured) or 'plain' (just redirects)."""
    weak = profile == "weak"

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def send_response(self, code, message=None):
            self.send_response_only(code, message)  # skip the automatic Server/Date headers

        def log_message(self, *args):
            pass

        def _reply(self, status, body=b"", ctype="text/html; charset=utf-8", headers=(), send_body=True):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            for key, value in headers:
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if send_body:
                self.wfile.write(body)

        def _extra(self):
            """The profile's standard headers; the weak site also reflects any Origin it is sent."""
            origin = self.headers.get("Origin")
            if weak and origin:
                headers = [(k, v) for k, v in extra if k != "Access-Control-Allow-Origin"]
                return headers + [("Access-Control-Allow-Origin", origin)]
            return list(extra)

        def do_GET(self):
            if redirect_to:
                self.send_response(301)
                self.send_header("Location", redirect_to)
                for key, value in extra:
                    self.send_header(key, value)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return
            path = self.path.split("?")[0]
            send_body = self.command != "HEAD"
            # the ownership-verification file is whatever the student put in the webroot
            if path == VERIFY_PATH and webroot is not None:
                file = Path(webroot) / ".well-known" / "webguardian-verify.txt"
                if file.is_file():
                    return self._reply(200, file.read_bytes(), "text/plain", send_body=send_body)
                return self._reply(404, NOT_FOUND, send_body=send_body)
            if weak and path in FAKE_FILES:
                return self._reply(200, FAKE_FILES[path], "text/plain", send_body=send_body)
            if weak and path == "/uploads/":
                return self._reply(200, LISTING, send_body=send_body)
            if not weak and path == "/.well-known/security.txt":
                return self._reply(200, b"Contact: mailto:security@example.invalid\n", "text/plain", send_body=send_body)
            if path == "/":
                return self._reply(200, b"<html><body><h1>webGuardian practice site</h1></body></html>",
                                   headers=self._extra(), send_body=send_body)
            return self._reply(404, TRACEBACK_404 if weak else NOT_FOUND, headers=[], send_body=send_body)

        do_HEAD = do_GET

        def do_OPTIONS(self):
            allow = "GET, HEAD, OPTIONS, PUT, DELETE, TRACE" if weak else "GET, HEAD, OPTIONS"
            self._reply(204, b"", headers=[("Allow", allow)])

        def do_TRACE(self):
            if weak:       # a careless server echoes the request back
                echo = f"TRACE {self.path} HTTP/1.1\r\n".encode()
                self._reply(200, echo, "message/http")
            else:
                self._reply(405, b"", headers=[("Allow", "GET, HEAD, OPTIONS")])

    return Handler


class LabServers:
    def __init__(self, servers, webroot=None):
        self._servers = servers
        self.webroot = Path(webroot) if webroot else DEFAULT_WEBROOT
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


def _tls_server(port, handler, cert: Path):  # noqa: D401
    srv = QuietServer(("127.0.0.1", port), handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(cert.with_suffix(".key")))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv


def start_lab(weak_port=8443, strong_port=8444, plain_port=8080, webroot=None) -> LabServers:
    """Start all three servers in background threads. Use port 0 for any free port.

    webroot: a folder whose .well-known/webguardian-verify.txt is served by the weak and strong sites
    (this is where you publish your ownership token in Module 7). Default: lab/webroot.
    """
    certs = make_certs()
    webroot = Path(webroot) if webroot else DEFAULT_WEBROOT
    (webroot / ".well-known").mkdir(parents=True, exist_ok=True)
    strong = _tls_server(strong_port, _handler(STRONG_HEADERS, profile="strong", webroot=webroot), certs["strong"])
    weak = _tls_server(weak_port, _handler(WEAK_HEADERS, profile="weak", webroot=webroot), certs["weak"])
    plain = QuietServer(
        ("127.0.0.1", plain_port),
        _handler([], profile="plain", redirect_to=f"https://localhost:{strong.server_address[1]}/"))
    servers = {"weak": weak, "strong": strong, "plain": plain}
    for srv in servers.values():
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    return LabServers(servers, webroot)


if __name__ == "__main__":
    lab = start_lab()
    print("Practice servers running (Ctrl+C to stop):")
    for name, port in lab.ports.items():
        print(f"  {name:6} port {port}")
    print(f"Ownership file goes in: {DEFAULT_WEBROOT / '.well-known' / 'webguardian-verify.txt'}")
    print(f"Trust file for the strong site: {lab.ca_file}")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        lab.stop()
