"""The program's front door: what runs when you start webGuardian as an installed program.

During development you start the API with  `python -m uvicorn app.main:app`.  A packaged program
(built with PyInstaller, see BUILD.md) has no Python and no command line to type that into, so this
file does the same job in a friendly way:

    webGuardian                       start the server, open the browser
    webGuardian --port 9000           choose a port (if it is busy we try the next ones)
    webGuardian --lab                 also start the safe practice websites (try it without risk)
    webGuardian --auth                require API keys (needed when other people connect)
    webGuardian keys create "Acme"    manage API keys from the command line
    webGuardian --version

Three things a packaged program must get right that a script does not:
  1. WHERE DATA LIVES. A program's own folder is often read-only (Program Files) or temporary.
     Scan history and keys go in the user's data folder instead, so they survive updates.
  2. SAFE DEFAULTS. It listens only on this computer (127.0.0.1). Listening on the network
     requires API keys; it refuses to start open to the network without them.
  3. FRIENDLY FAILURES. A busy port or a bad option gives a plain message, not a traceback.
"""

import argparse
import os
import socket
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

from app import __version__

APP_NAME = "webGuardian"
LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def default_data_dir() -> Path:
    """The per-user folder where history, keys and lab files are kept."""
    if sys.platform.startswith("win"):
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / APP_NAME
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / APP_NAME
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / APP_NAME.lower()


def find_free_port(host: str, preferred: int, tries: int = 20) -> int:
    """Use the preferred port if it is free, otherwise the next free one. Raises OSError if none."""
    for port in range(preferred, preferred + tries):
        with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM) as probe:
            try:
                probe.bind((host, port))
                return port
            except OSError:
                continue
    raise OSError(f"No free port found between {preferred} and {preferred + tries - 1}.")


def prepare_environment(data_dir: Path, auth: bool = False, lab: bool = False) -> None:
    """Point the program at its data folder BEFORE the server starts. Explicit settings always win."""
    data_dir.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("WEBGUARDIAN_DB", str(data_dir / "webguardian.db"))
    if auth:
        os.environ["WEBGUARDIAN_AUTH"] = "1"
    if lab:
        lab_dir = data_dir / "lab"
        lab_dir.mkdir(exist_ok=True)
        os.environ["WEBGUARDIAN_LAB_DIR"] = str(lab_dir)
        os.environ["WEBGUARDIAN_LAB_MODE"] = "1"
        os.environ["WEBGUARDIAN_LAB_CA"] = str(lab_dir / "certs" / "lab-ca.pem")


def _auth_on() -> bool:
    return os.environ.get("WEBGUARDIAN_AUTH", "").strip().lower() in ("1", "true", "yes", "on")


def check_exposure(host: str) -> str | None:
    """Refuse to serve the network without API keys. Returns an error message, or None if fine."""
    if host in LOOPBACK or _auth_on():
        return None
    return (f"Refusing to listen on {host} without API keys: anyone on the network could run scans.\n"
            "Add --auth (and create keys with 'webGuardian keys create NAME'), or keep the default "
            "address 127.0.0.1 which only this computer can reach.")


def _open_browser_when_ready(url: str, health: str) -> None:
    """Wait until the server answers, then open the user's browser (runs in a background thread)."""
    for _ in range(100):
        try:
            with urllib.request.urlopen(health, timeout=0.5):
                break
        except OSError:
            time.sleep(0.1)
    try:
        webbrowser.open(url)
    except Exception:
        pass   # no browser available (a server without a screen): the URL is printed anyway


def _serve(args) -> int:
    problem = check_exposure(args.host) if not args.auth else None
    if problem:
        print("Error: " + problem, file=sys.stderr)
        return 2
    data_dir = Path(args.data_dir).expanduser() if args.data_dir else default_data_dir()
    prepare_environment(data_dir, auth=args.auth, lab=args.lab)
    try:
        port = find_free_port(args.host, args.port)
    except OSError as error:
        print(f"Error: {error} Try --port with another number.", file=sys.stderr)
        return 2

    import uvicorn
    from app.main import app

    shown = "localhost" if args.host in ("127.0.0.1", "0.0.0.0", "::") else args.host
    url = f"http://{shown}:{port}/ui/"
    print(f"\n{APP_NAME} {__version__}")
    print(f"  Open:       {url}")
    print(f"  Data folder: {data_dir}")
    print(f"  API keys:   {'REQUIRED (see: webGuardian keys create NAME)' if _auth_on() else 'off (this computer only)'}")
    if port != args.port:
        print(f"  Note: port {args.port} was busy, using {port}.")
    if args.lab:
        from lab.practice_server import start_lab
        lab = start_lab()
        print("  Practice sites: https://localhost:8443/ (weak)  https://localhost:8444/ (strong)  http://localhost:8080/ (redirect)")
        print(f"  Ownership file folder: {lab.webroot / '.well-known'}")
    print("  Keep this window open. Press Ctrl+C to stop.\n")

    if not args.no_browser:
        threading.Thread(target=_open_browser_when_ready, args=(url, f"http://{shown}:{port}/health"), daemon=True).start()
    try:
        uvicorn.run(app, host=args.host, port=port, log_level="warning", access_log=False)
    except KeyboardInterrupt:
        pass
    print(f"{APP_NAME} stopped.")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=APP_NAME, description="Website security assessment tool and API.")
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    parser.add_argument("--host", default="127.0.0.1", help="address to listen on (default 127.0.0.1: this computer only)")
    parser.add_argument("--port", type=int, default=8000, help="port to listen on (default 8000)")
    parser.add_argument("--data-dir", help="where history and keys are kept (default: your user data folder)")
    parser.add_argument("--no-browser", action="store_true", help="do not open the browser automatically")
    parser.add_argument("--auth", action="store_true", help="require API keys")
    parser.add_argument("--lab", action="store_true", help="also start the safe practice websites")
    sub = parser.add_subparsers(dest="command")
    keys = sub.add_parser("keys", help="manage API keys", add_help=True)
    keys.add_argument("rest", nargs=argparse.REMAINDER, help="create NAME [--scopes a,b] | list | revoke ID")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command == "keys":
        data_dir = Path(args.data_dir).expanduser() if args.data_dir else default_data_dir()
        prepare_environment(data_dir)
        from app import keys
        return keys.main(args.rest)
    return _serve(args)


if __name__ == "__main__":
    raise SystemExit(main())
