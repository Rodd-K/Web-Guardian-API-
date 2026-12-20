"""Start the BUILT program for real and check that it works. Usage: python tools/smoke_test.py path/to/webGuardian[.exe]

This is the test that matters for a packaged program: unit tests prove the code is right,
this proves the PACKAGE is right (files bundled, imports found, data folder writable).
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def get(url, headers=None):
    request = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(request, timeout=10) as r:
        return r.status, r.read()


def post(url, payload):
    request = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=60) as r:
        return r.status, json.loads(r.read())


def main(exe: str) -> int:
    data = tempfile.mkdtemp(prefix="wg-smoke-")
    port = free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("WEBGUARDIAN_")}
    failures = []

    def check(name, ok, extra=""):
        print(("PASS  " if ok else "FAIL  ") + name + (f"  ({extra})" if extra else ""))
        if not ok:
            failures.append(name)

    out = subprocess.run([exe, "--version"], capture_output=True, text=True, env=env, timeout=60)
    check("--version prints the version", "webGuardian" in out.stdout, out.stdout.strip())

    out = subprocess.run([exe, "--host", "0.0.0.0", "--no-browser"], capture_output=True, text=True, env=env, timeout=60)
    check("refuses to open the network without API keys", out.returncode == 2 and "Refusing" in out.stderr)

    out = subprocess.run([exe, "--data-dir", data, "keys", "create", "Smoke", "--scopes", "scan,history"], capture_output=True, text=True, env=env, timeout=60)
    check("keys create works from the program", "wg_" in out.stdout, out.stderr.strip()[-120:])
    check("database made in the data folder", os.path.exists(os.path.join(data, "webguardian.db")))

    proc = subprocess.Popen([exe, "--data-dir", data, "--port", str(port), "--no-browser", "--lab"], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(150):
            try:
                if get(base + "/health")[0] == 200:
                    break
            except OSError:
                time.sleep(0.2)
        else:
            check("server starts", False, "no answer after 30 s")
            return 1
        check("server starts", True)
        status, body = get(base + "/ui/")
        check("browser UI is bundled and served", status == 200 and b"webGuardian" in body)
        for js in ("scan.js", "dashboard.js", "active.js", "auth.js"):
            check(f"/ui/{js} is bundled", get(f"{base}/ui/{js}")[0] == 200)
        config = json.loads(get(base + "/api/v1/config")[1])
        check("config reports lab mode (--lab)", config["lab_mode"] is True, config["version"])
        time.sleep(1)
        status, report = post(base + "/api/v1/scan", {"url": "https://localhost:8443/", "confirm_authorized": True})
        check("a real scan of the weak practice site runs", status == 200 and report["overall_grade"] in ("D", "F"), report.get("overall_grade"))
        check("the scan was saved to history", json.loads(get(base + "/api/v1/history")[1])["total"] == 1)
        status, html = get(f"{base}/api/v1/history/{report['scan_id']}/export?format=html")
        check("HTML export works", status == 200 and b"<html" in html.lower())
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
    # --- second run: API keys required ---
    port2 = free_port()
    key = next((w for w in out.stdout.split() if w.startswith("wg_")), "")
    proc2 = subprocess.Popen([exe, "--data-dir", data, "--port", str(port2), "--no-browser", "--auth"], env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    base2 = f"http://127.0.0.1:{port2}"
    try:
        for _ in range(150):
            try:
                get(base2 + "/health")
                break
            except OSError:
                time.sleep(0.2)
        try:
            get(base2 + "/api/v1/history")
            check("--auth: no key is refused", False)
        except urllib.error.HTTPError as error:
            check("--auth: no key is refused (401)", error.code == 401)
        check("--auth: the key made earlier works", get(base2 + "/api/v1/history", {"X-API-Key": key})[0] == 200)
        try:
            get(base2 + "/api/v1/audit", {"X-API-Key": key})
            check("--auth: scope is enforced", False)
        except urllib.error.HTTPError as error:
            check("--auth: scope is enforced (403)", error.code == 403)
    finally:
        proc2.terminate()
        try:
            proc2.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc2.kill()
    print("\n" + ("ALL CHECKS PASSED" if not failures else f"{len(failures)} FAILED: {failures}"))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1]))
