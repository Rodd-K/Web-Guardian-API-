# webGuardian — Website Security Assessment API

**Current release:** Modules 1–4 — URL validation, SSL/TLS checks, security headers, cookies and information disclosure  
**Difficulty:** Intermediate · **Language:** Python 3.10+ · **Framework:** FastAPI  
**Works on:** Windows, Ubuntu/Linux, macOS

webGuardian is a learning project for building a modular website security assessment platform that will inspect a site's security configuration, report findings and suggest fixes.

> **What it does now:** Module 1 validates URLs. Modules 2–4 add a **passive scanner**: it makes ordinary page requests (one per redirect) and reports on the site's SSL/TLS certificate, security headers and cookies, with a score, a grade and how-to-fix advice. It never logs in, submits forms or attacks. **Only scan sites you own or have written permission to test.**

## Contents

0. [**NEW: Modules 2–4, the scanner**](#modules-24-the-scanner)
1. [What Module 1 does](#1-what-module-1-does)
2. [Project structure](#2-project-structure)
3. [Setup](#3-setup)
4. [Run the server](#4-run-the-server)
5. [Try the API](#5-try-the-api)
6. [Run the tests](#6-run-the-tests)
7. [How it is built](#7-how-it-is-built)
8. [Security limitations](#8-security-limitations)
9. [Practice tasks](#9-practice-tasks)
10. [Roadmap](#10-roadmap)
11. [Troubleshooting](#11-troubleshooting)

## Modules 2–4: the scanner

### What it checks

| Module | Looks at | Example findings |
|---|---|---|
| **2 · SSL/TLS** | The padlock: certificate expiry, trusted issuer, name match, key size, protocol (TLS 1.3, old 1.0/1.1), cipher, HTTP→HTTPS redirect | "Certificate has expired", "Not trusted (self-signed)" |
| **3 · Security headers** | HSTS, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, CORS | "Clickjacking possible", "CORS allows every site with credentials" |
| **4 · Cookies & disclosure** | Secure / HttpOnly / SameSite flags, `__Host-` prefixes, lifetimes; `Server` / `X-Powered-By` banners, internal IPs, tech-revealing cookie names | "Session cookie readable by JavaScript", "PHP/5.3.3 revealed" |

Every finding has a severity (critical, high, medium, low, info, pass). Score = 100 minus penalties (critical 40, high 20, medium 10, low 4). Grade: A ≥ 90, B ≥ 80, C ≥ 65, D ≥ 50, otherwise F. If the site could not be reached, the grade is **N/A**, not a made-up number.

### Endpoints

| Method and path | Purpose |
|---|---|
| `POST /api/v1/scan` | Run any combination of modules. Body: `{"url": "...", "checks": ["tls","headers","cookies"], "confirm_authorized": true}` |
| `POST /api/v1/scan/tls` · `/headers` · `/cookies` | One module only |
| `GET /api/v1/config` | Lets the page know if lab mode is on |

`confirm_authorized` **must** be `true`, otherwise the API answers HTTP 422. Each client may run 20 scans per minute (HTTP 429 after that; change with `WEBGUARDIAN_RATE_LIMIT`).

### Use it in the browser

Open `http://127.0.0.1:8000/ui/`. The **Security scan** tab is the default; the old URL checker is the second tab. Tick the permission box, press **Run scan**, and read the grade, certificate card, header table, cookie table and the findings list (click a finding for the fix). **Download full report** saves the JSON.

### Practise safely: lab mode

The sandbox rules of Module 1 forbid `localhost` and private addresses, so you cannot scan your own computer by default. **Lab mode** relaxes that for loopback only (`localhost`, `127.0.0.x`, `::1`); every other private address stays blocked. It is **off by default**.

Included practice servers (all listen on 127.0.0.1 only):

| Server | Address | What it is |
|---|---|---|
| Weak | `https://localhost:8443/` | Expired self-signed certificate, no security headers, careless cookies, `Apache/2.2.15` and `PHP/5.3.3` banners → grade **F** |
| Strong | `https://localhost:8444/` | Valid certificate, every header, hardened `__Host-` cookie → grade **A** |
| Redirect | `http://localhost:8080/` | Redirects to the strong site |

**Terminal 1: start the practice servers** (from the `webGuardian` folder, venv active):

```bash
python -m lab.practice_server
```

**Terminal 2: start the API in lab mode.**

Ubuntu / macOS:

```bash
export WEBGUARDIAN_LAB_MODE=1
export WEBGUARDIAN_LAB_CA=lab/certs/lab-ca.pem
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Windows PowerShell:

```powershell
$env:WEBGUARDIAN_LAB_MODE = "1"
$env:WEBGUARDIAN_LAB_CA = "lab\certs\lab-ca.pem"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Windows Command Prompt: use `set WEBGUARDIAN_LAB_MODE=1` and `set WEBGUARDIAN_LAB_CA=lab\certs\lab-ca.pem`.

Reload `/ui/`: **Practice targets** buttons appear. `WEBGUARDIAN_LAB_CA` makes the scanner trust the lab certificate authority so the strong site counts as trusted. (The first practice-server start creates the certificates in `lab/certs/`.)

> Install the extra dependency first: `pip install -r requirements.txt` (adds `cryptography`).

### How the scanner stays safe

A scanner makes real network connections, so it is a classic **SSRF** target (tricking a server into contacting things it should not). Defences, in order:

1. The Module 1 URL validator runs first.
2. **Every** IP address the name resolves to must be public. If even one is private, the scan is refused.
3. The connection goes to the **already checked IP**, never to the name again (blocks "DNS rebinding").
4. Redirects are followed by hand, at most 5, and each new address is validated and resolved again. A redirect to `169.254.169.254`, `file://` or a private host is not followed, only reported.
5. Timeouts, a 64 KB limit on headers, and the page body is never downloaded.
6. Cookie **values are never stored or returned** — only names, flags and lengths.
7. A permission confirmation and a rate limit discourage misuse.
8. The page shows scanned text with `textContent`, never `innerHTML`, so a hostile server cannot inject script into your browser.

### Honest limits

- It is **passive**: it reports configuration, it does not test for vulnerabilities such as SQL injection.
- Old TLS 1.0/1.1 detection depends on your computer's OpenSSL; the report says "could not be tested here" when it cannot know.
- A good grade means "well configured", not "secure".
- The rate limiter is in memory (resets on restart; a real service would use a shared store).

### Where the code lives

```text
app/scanner/network.py      safe connections, redirects (the SSRF defences)
app/scanner/tls_check.py    Module 2      app/scanner/header_check.py   Module 3
app/scanner/cookie_check.py Module 4      app/scanner/service.py        runs modules, builds the report
app/scanner/models.py       findings, scoring, report shapes
app/ratelimit.py  app/config.py           lab/  practice servers and certificates
app/static/scan.js          the scanner page
```

Each module is split into "collect facts" (network) and "judge facts" (a pure function, easy to unit-test).

### Scanner practice tasks

1. Scan the weak site, fix one thing in `lab/practice_server.py` (for example add `X-Content-Type-Options: nosniff`), restart it and watch the grade rise.
2. Add a new header rule to `header_check.py` (for example `Cross-Origin-Resource-Policy`) with a unit test.
3. Make the `Server` banner finding a *medium* instead of *info* when a version number is shown, and update the test.
4. Add a cookie lifetime rule: flag session cookies that last longer than 30 days.

## 1. What Module 1 does

- Serves a FastAPI app with an info endpoint, a health check and a URL validation endpoint.
- Accepts only `http` and `https` URLs on ports 80 and 443.
- Rejects: embedded credentials, fragments, unsupported schemes, malformed or numeric-looking domains, `localhost`/`.local`/`.internal` names, and private, loopback or other non-public IP addresses (IPv4 and IPv6).
- Generates interactive Swagger documentation automatically.
- Includes a simple **browser page** (`/ui/`) that shows how a web page, the API and the rules work together.
- Ships with 100+ automated tests.

## 2. Project structure

```text
webGuardian/
├── app/
│   ├── __init__.py              # package marker + version number
│   ├── main.py                  # FastAPI app and endpoints
│   ├── schemas.py               # request/response models
│   ├── static/                  # the FRONTEND (what the browser shows)
│   │   ├── index.html           #   the page skeleton: text, boxes, buttons
│   │   ├── style.css            #   the look: colours and layout
│   │   ├── app.js               #   Module 1 tab: calls the validator, shows answers
│   │   └── scan.js              #   Scanner tab: runs scans, draws the report
│   ├── config.py ratelimit.py   # settings (lab mode) and scan rate limit
│   ├── scanner/                 # Modules 2-4: network, tls_check, header_check, cookie_check, service, models
│   └── security/
│       ├── __init__.py
│       └── url_validator.py     # URL safety rules
├── lab/                         # practice servers + throw-away certificates
├── tests/
│   ├── test_url_validator.py    # validator unit tests
│   ├── test_api.py              # endpoint tests
│   ├── test_frontend.py         # browser page tests
│   ├── test_scanner_analyzers.py  # judging facts (no network)
│   ├── test_scanner_safety.py   # SSRF defences
│   └── test_scan_api.py         # real scans of the practice servers
├── .gitattributes               # consistent line endings (Windows + Linux)
├── .gitignore
├── pytest.ini                   # lets `pytest` find the app package
├── requirements.txt             # packages needed to run
├── requirements-dev.txt         # run + test packages
└── README.md
```

## 3. Setup

You need **Python 3.10 or newer** (3.11+ recommended) and internet access to install packages. Run every command from inside the `webGuardian` folder (the one containing `app/`).

### Windows (Command Prompt or PowerShell)

```cmd
python --version
python -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements-dev.txt
```

- In **PowerShell**, activate with `.\.venv\Scripts\Activate.ps1` instead.
- If PowerShell blocks activation, allow it for this window only, then retry:
  `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`
- If `python` is not found, try `py` instead (for example `py -m venv .venv`), or reinstall Python from python.org and tick **Add python.exe to PATH**.

### Ubuntu / Debian Linux

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip   # one-time; venv is a separate package on Ubuntu
python3 --version
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements-dev.txt
```

Always install inside the virtual environment. Recent Ubuntu versions refuse system-wide `pip install` (error: `externally-managed-environment`).

### macOS

Same as Ubuntu, but skip the `apt` lines and use `python3` from python.org or Homebrew.

> After setup, your prompt should start with `(.venv)`. Activate the environment again (`activate` / `source .venv/bin/activate`) every time you open a new terminal.

## 4. Run the server

The same command works on every operating system:

```bash
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

| What | URL |
|---|---|
| **Browser page (start here)** | http://127.0.0.1:8000/ui/ |
| API info | http://127.0.0.1:8000/ |
| Health check | http://127.0.0.1:8000/health |
| Swagger UI | http://127.0.0.1:8000/docs |
| ReDoc | http://127.0.0.1:8000/redoc |

Keep the terminal open while using the API. Press `Ctrl+C` to stop. `--reload` restarts the server automatically whenever you save a file.

### The browser page (`/ui/`)

Open <http://127.0.0.1:8000/ui/> for a friendlier way to try the API than Swagger. The page has four parts:

1. **The 4-step journey** at the top lights up as you press *Check*: you type, the browser sends, the API decides, the page shows.
2. **Try it**: type a URL, or click an example. Green examples are accepted, red ones are rejected, and each red one teaches one rule.
3. **Behind the scenes**: the real request the page sent and the real response the API returned (including the HTTP status code).
4. **The rules** table and a **history** of your checks.

**Frontend and backend, in one sentence each:** the *frontend* (the three files in `app/static/`) is what you see and click; the *backend* (`app/main.py` and the validator) holds the rules. The page never judges a URL itself, it only asks the API and shows the answer.

How the three frontend files cooperate:

| File | Job | Think of it as |
|---|---|---|
| `index.html` | What is on the page | the skeleton |
| `style.css` | How it looks | the clothes |
| `app.js` | What happens on a click | the brain |

Reading order for students: `index.html` (2 min), then `app.js` from top to bottom. It is split into 10 numbered parts and every line that matters is commented. Part 5, `sendToApi`, is the core: one `fetch` call that sends JSON to the API.

If the page shows **API offline**, the server is not running. Start it with the command above.

## 5. Try the API

### Option A — Swagger UI (easiest)

1. Open http://127.0.0.1:8000/docs
2. Expand `POST /api/v1/validate` → **Try it out**.
3. Send:

```json
{ "url": "https://example.com" }
```

Expected response (HTTP 200):

```json
{
  "success": true,
  "website": "https://example.com",
  "message": "URL passed initial validation.",
  "scan_started": false
}
```

Now try a prohibited target, `{ "url": "http://127.0.0.1" }`. Expected response (HTTP 422):

```json
{
  "detail": [
    {
      "type": "value_error",
      "loc": ["body", "url"],
      "msg": "Value error, Private or non-public IP addresses are blocked.",
      "input": "http://127.0.0.1"
    }
  ]
}
```

### Option B — command line

**Linux / macOS (bash):**

```bash
curl -X POST http://127.0.0.1:8000/api/v1/validate \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com"}'
```

**Windows PowerShell** (plain `curl` is an alias for something else there, so use this):

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/v1/validate `
  -ContentType "application/json" `
  -Body '{"url": "https://example.com"}'
```

## 6. Run the tests

With the virtual environment active (use a second terminal if the server is running):

```bash
pytest -v
```

Expected ending:

```text
102 passed
```

`python -m pytest -v` works too. The suite covers accepted URLs, rejected URLs (including disguised IP tricks such as `http://0x7f.0.0.1`), every endpoint, and the browser page. One test sends every example button on the page to the real API, so the examples students see are always correct.

## 7. How it is built

1. **API layer** — `app/main.py` defines the routes: `GET /`, `GET /health`, `GET /api/v1/config`, `POST /api/v1/validate` and the four `POST /api/v1/scan…` routes.
2. **Models** — `app/schemas.py` describes the JSON shapes with Pydantic. The request model calls the URL validator, so a bad URL is rejected with HTTP 422 before the endpoint code runs.
3. **Security logic** — `app/security/url_validator.py` holds the rules, separate from the API so it is reusable and easy to test. Checks run in order: input cleaning (length, whitespace, control characters) → URL structure (scheme, credentials, fragment, port) → blocked host names → IP-address check *or* domain-name check.
4. **Tests** — pytest verifies the validator directly and the API through FastAPI's `TestClient`.

## 8. Security limitations

This is an educational first module, not a production scanner.

- Passing validation does **not** prove a website is safe.
- Module 1 makes no outbound network requests. The scanner (Modules 2–4) does, so it has its own defences (see the scanner section).
- A normal-looking domain can still resolve to a private IP. DNS resolution and destination-address checks must be done immediately before any future connection.
- Redirects, DNS rebinding, proxies and other server-side request forgery (SSRF) risks must be handled in the scanner before network access is enabled.
- The server binds to `127.0.0.1`, so only your own computer can reach it. Do not expose this development server to the internet.

Only assess websites you own or have explicit written permission to test.

## 9. Practice tasks

1. Add three more rejected URLs to `tests/test_url_validator.py` and confirm they fail the way you expect.
2. Make `POST /api/v1/validate` also return the hostname it extracted.
3. Add a `GET /api/v1/rules` endpoint listing the validation rules in plain English.
4. Add a rule that blocks a list of domains you choose, with a test for it.

**Frontend tasks**

5. In `style.css`, change `--accent` to a colour you like and refresh the page.
6. In `index.html`, add a new example button (copy an existing one and change `data-url`). Set `data-expect` to what you think the API will answer, then run `pytest` to check your prediction.
7. In `app.js`, add a message to the `LESSONS` list for a rule of your own.
8. After task 2 above (return the hostname), show the hostname in the answer box.

## 10. Roadmap

| Module | Planned functionality |
|---|---|
| **1 — Complete** | API foundation and URL validation |
| **2 — Complete** | HTTPS and SSL/TLS certificate inspection |
| **3 — Complete** | HTTP security-header assessment |
| **4 — Complete** | Cookie security and information-disclosure checks |
| 5 | SQLite scan history and downloadable reports (a basic score, grade and JSON download already exist) |
| 6 | Browser-based dashboard (a simple first page already exists at `/ui/`) |
| 7 | Controlled active testing against authorized targets |
| 8 | Integration, test coverage and final documentation |

## 11. Troubleshooting

| Problem | Fix |
|---|---|
| `uvicorn` / `pytest` is not recognized | Activate the virtual environment, or use `python -m uvicorn ...` / `python -m pytest`. |
| `No module named app` | You are in the wrong folder. `cd` into `webGuardian` (the folder that contains `app/`). |
| `No module named fastapi` | The virtual environment is not active, or packages are not installed: `pip install -r requirements-dev.txt`. |
| `python3 -m venv` fails on Ubuntu | `sudo apt install python3-venv`. |
| `externally-managed-environment` (Ubuntu) | You are installing outside a virtual environment. Create and activate `.venv` first. |
| PowerShell says scripts are disabled | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`, then activate again. |
| Port 8000 already in use | Use another port, e.g. `--port 8001`, and open that port in the browser. |
| Browser cannot reach the server | Check the server terminal is still running and the URL uses `127.0.0.1` with the same port. |

---

**webGuardian — Learn. Assess. Secure.**
