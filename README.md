# webGuardian — Website Security Assessment API

**Current release:** Modules 1–7 plus the first part of Module 8 — URL validation, SSL/TLS, security headers, cookies, SQLite scan history with exports, a browser dashboard, controlled active testing, and **API keys so other people's systems can use it**  
**Difficulty:** Intermediate · **Language:** Python 3.10+ · **Framework:** FastAPI  
**Works on:** Windows, Ubuntu/Linux, macOS

webGuardian is a learning project for building a modular website security assessment platform that will inspect a site's security configuration, report findings and suggest fixes.

> **What it does now:** Module 1 validates URLs. Modules 2–4 add a **passive scanner**: it makes ordinary page requests (one per redirect) and reports on the site's SSL/TLS certificate, security headers and cookies, with a score, a grade and how-to-fix advice. It never logs in, submits forms or attacks. **Modules 5–6 remember every scan in a SQLite database and show the history, charts, comparisons and downloads in the browser.** **Module 7 adds controlled active testing, which only runs on a site whose ownership you prove first.** **Only scan sites you own or have written permission to test.**

## Contents

0. [**Module 8: API keys (letting others integrate)**](#module-8-api-keys-letting-others-integrate)
0. [Module 7: controlled active testing](#module-7-controlled-active-testing)
0. [Modules 5–6: history and dashboard](#modules-56-history-and-dashboard)
0. [Modules 2–4, the scanner](#modules-24-the-scanner)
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

## Run it as a program (Windows and Linux)

You can package webGuardian into a folder customers run by double-clicking, with no Python installed. See
**[BUILD.md](BUILD.md)** for how to build it on Windows and Linux (or let GitHub build both), what was tested,
and an honest checklist before selling it (licensing, code signing, terms of use). Quick version:

```
python -m app.launcher            # the same start-up the packaged program uses
python -m app.launcher --lab      # with the safe practice websites
bash build_linux.sh               # Linux program      (build_windows.bat on Windows)
```

---

## Module 8: API keys (letting others integrate)

Until now webGuardian trusted whoever could reach it. That is fine on your laptop and unsafe anywhere else. Module 8 adds **API keys**, so a company can call webGuardian from *its own* security tools without ever seeing another company's data.

### What a key does

| Question | Answer |
|---|---|
| **Who?** | Each key is one customer. Their saved scans, ownership proofs and audit log are private to that key. |
| **What?** | Each key has *scopes*: `scan` (passive scans), `history` (saved scans, compare, export, dashboard), `active` (ownership proof, active testing, audit log). Missing scope gives HTTP 403. |
| **How much?** | The rate limits are counted **per key**, so one busy customer cannot block the others. |
| **How safe?** | The key is 256 random bits. Only its SHA-256 **hash** is stored, so a leaked database does not leak keys. It is shown **once**. A key can be revoked instantly. Repeated wrong keys from one address are slowed down (429). |

### Turn it on (it is OFF by default)

```
# Ubuntu / macOS                              # Windows PowerShell
export WEBGUARDIAN_AUTH=1                     $env:WEBGUARDIAN_AUTH = "1"
export WEBGUARDIAN_ADMIN_KEY="a-long-secret"  $env:WEBGUARDIAN_ADMIN_KEY = "a-long-secret"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### Make keys for customers

Command line (needs only file access to the server):
```
python -m app.keys create "Acme SOC" --scopes scan,history,active
python -m app.keys list
python -m app.keys revoke 1
```
Or over HTTP with the administrator key (`X-Admin-Key`):
```
curl -X POST http://127.0.0.1:8000/api/v1/admin/keys -H "X-Admin-Key: a-long-secret" \
     -H "Content-Type: application/json" -d '{"name":"Acme SOC","scopes":["scan","history"]}'
```
`GET /api/v1/admin/keys` lists keys (never secrets). `DELETE /api/v1/admin/keys/{id}` revokes one. Give the customer the key **once**, over a safe channel.

### How a customer uses it

```
curl -X POST http://your-server/api/v1/scan -H "X-API-Key: wg_..." -H "Content-Type: application/json" \
     -d '{"url":"https://their-own-site.com","confirm_authorized":true}'
```
`Authorization: Bearer wg_...` works too. In Python: `requests.post(url, headers={"X-API-Key": key}, json=...)`. Swagger (`/docs`) has an **Authorize** button for the key. In the browser UI a key box appears at the top when auth is on.

| Status | Meaning |
|---|---|
| 401 | Missing, wrong or revoked key |
| 403 | The key lacks the scope this endpoint needs, or the site is not verified (Module 7) |
| 404 | That scan does not exist **for your key** (other customers' scans look the same) |
| 429 | Slow down (per-key limit, or too many wrong keys) |

### Before you put it on the internet
1. Use **HTTPS** (a reverse proxy such as Caddy or nginx). A key sent over plain HTTP can be read on the way.
2. Keep `WEBGUARDIAN_ADMIN_KEY` secret and long. Never turn on `WEBGUARDIAN_LAB_MODE` in production.
3. Back up `data/webguardian.db` (it holds the keys' hashes and every customer's history).
4. SQLite and the in-memory rate limiter suit **one server process**. For many customers move to PostgreSQL and a shared limiter (for example Redis).
5. Each customer must still have permission to scan the sites they submit. Active scans enforce this technically; passive scans rely on the `confirm_authorized` promise and your terms of use.

Older databases are upgraded automatically; their scans belong to the owner `local`.

### Practice tasks for Module 8
1. Create two keys, scan with one, then try to read that scan with the other. Which status code do you get, and why 404 and not 403?
2. Create a key with only `history`. Which endpoints refuse it?
3. Revoke a key while it is in use. How fast does it stop working?
4. Add a per-key limit stored in the `api_keys` table (a `rate_limit` column) instead of the global one.

---

## Module 7: controlled active testing

Modules 2–6 are **passive**: they read what a site already shows every visitor. Module 7 is **active**: it sends a few extra requests the owner did not ask for ("is `/.env` readable?"). That is only acceptable on a website you control, so webGuardian makes you **prove ownership first**.

### The three steps

1. **Get a token** &mdash; `POST /api/v1/verify/challenge` returns a long random secret.
2. **Publish it** on your site in a plain text file at `/.well-known/webguardian-verify.txt`, then call `POST /api/v1/verify/check`. webGuardian fetches the file (no redirects) and compares the token. Verification is per `host:port` and lasts 24 hours.
3. **Run the scan** &mdash; `POST /api/v1/active-scan`. Without step 2 it answers **HTTP 403**.

All three need `"confirm_authorized": true`. In the browser use the **Active testing** tab. `GET /api/v1/audit` lists every token request, verification and scan.

### What it checks (a fixed list, no user-supplied paths)

| Check | Examples |
|---|---|
| Exposed files | `/.git/HEAD`, `/.env`, `/backup.zip`, `/backup.sql`, `/phpinfo.php`, `/server-status`, `/actuator/env`, `/.DS_Store` |
| Directory listing | `/`, `/uploads/`, `/images/`, `/static/`, `/backup/` ... |
| Error pages | stack traces, server version banners |
| HTTP methods | `OPTIONS` Allow list (PUT/DELETE/PATCH), `TRACE` enabled |
| CORS | does the site trust an invented origin, or `null`? |
| security.txt | is there a place to report problems? |

A file counts as exposed only when its first bytes look like the real thing (so a friendly "page not found" with status 200 is not a false alarm). Findings say **that** the file answered, never **what it contains**.

### How it stays non-destructive

- Methods allowed: `GET`, `HEAD`, `OPTIONS`, `TRACE`. Never `POST`, `PUT` or `DELETE`.
- No attack payloads, no password guessing, no redirects followed, same SSRF protections as the passive scanner.
- At most 40 requests, 0.25 s between them, stop after three `429/503` answers, 3 active scans per minute per client.
- Every request is listed in the report, and every action is written to the audit log.

Settings (environment variables): `WEBGUARDIAN_ACTIVE_DELAY`, `WEBGUARDIAN_ACTIVE_MAX_REQUESTS`, `WEBGUARDIAN_ACTIVE_RATE_LIMIT`, `WEBGUARDIAN_VERIFY_TTL_HOURS`.

### Practise safely (lab mode)

The practice sites now leak things **on purpose** (all fake): the weak site has a fake `.git`, `.env`, a directory listing, stack traces, PUT/DELETE/TRACE and a CORS mistake; the strong site is clean.

```
# Terminal 1 (Ubuntu: export ... ; Windows PowerShell: $env:NAME="1")
export WEBGUARDIAN_LAB_MODE=1
python -m lab.practice_server          # prints where the ownership file goes

# Terminal 2
export WEBGUARDIAN_LAB_MODE=1
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/ui/`, choose the **Active testing** tab, press **Weak practice site**, **Get my token**, then save the token as `lab/webroot/.well-known/webguardian-verify.txt` (the folder already exists). Press **Check my file**, then **Run active scan**. Delete the file and try the scan on the strong site to see the 403.

### Ethics
Never run Module 7 against a site you do not control, even "just to look". Verification proves you control the site; it does not make testing a third party's server legal. The **active** tag in the dashboard history reminds you that an active-only grade is not comparable with a passive grade.

### Practice tasks for Module 7
1. Add `/.htpasswd` to `FILE_PROBES` with its signature and a test.
2. Make the weak lab site pass the directory-listing check and re-scan; use Compare to see "fixed".
3. Change the verification lifetime to 1 minute and watch the scan become 403.

---

## Modules 5–6: history and dashboard

### Module 5: remembering scans (SQLite)

Until now every scan vanished when you closed the page. Now each scan is **saved automatically** in a SQLite database (one ordinary file, `data/webguardian.db`, created on first use). Restart the server and the history is still there.

| Endpoint | Purpose |
|---|---|
| `GET /api/v1/history?host=&limit=&offset=` | Saved scans, newest first (light summaries) |
| `GET /api/v1/history/{id}` | One saved report, exactly as it was |
| `GET /api/v1/history/{id}/export?format=html\|csv\|json` | Download a report (HTML is a printable standalone page) |
| `DELETE /api/v1/history/{id}` | Remove a scan |
| `GET /api/v1/history/compare?a=&b=` | What got better or worse between two scans of the same site |
| `GET /api/v1/history/trend?host=` | Score of each scan of one site, oldest first |
| `GET /api/v1/dashboard` | Totals, grade counts, one row per site, most common problems |

A scan request accepts `"save": false` to skip saving. Every scan response now has a `scan_id` (or `null`).

Settings (environment variables): `WEBGUARDIAN_DB` (database file path) and `WEBGUARDIAN_HISTORY_MAX` (how many scans to keep; the oldest are deleted first, default 500).

**Comparing scans.** Each change is labelled *fixed*, *better*, *worse*, *new*, *newly checked* or *not checked this time*. A problem that simply disappears counts as *fixed* **only if** the newer scan really ran that module and it finished; otherwise it is *not checked*. This is why failed modules are recorded in the database.

**How the code is organised**

```text
app/storage/db.py          every SQL statement (parameterised: values are never pasted into SQL)
app/storage/analytics.py   compare two scans, build the dashboard numbers (pure functions)
app/reports.py             JSON / CSV / HTML exports
```

**Two safety lessons built in**

1. **SQL injection** is impossible because every query uses `?` placeholders. A test tries `x' OR '1'='1` and `'; DROP TABLE scans; --` as a website name and proves they are just text.
2. **Reports contain text chosen by the scanned server** (header values, cookie names). In the HTML report everything goes through `html.escape()` and the file is served with a Content-Security-Policy that forbids scripts. In the CSV, cells beginning with `=`, `+`, `-` or `@` get an apostrophe in front so Excel and Sheets cannot run them as formulas ("CSV injection"). Cookie **values** are never stored at all.

If the database cannot be opened, the scan still completes and says "could not be saved to the history"; the history endpoints answer HTTP 503.

### Module 6: the dashboard

Open `http://127.0.0.1:8000/ui/` and click the **Dashboard** tab:

- **Stat tiles** – scans saved, websites, average score, latest grade.
- **Grades so far** – a bar for each grade A to F and N/A.
- **Score over time** – a line chart (drawn as SVG) for the website you pick; hover a dot for details.
- **Your websites** – latest grade and whether the score went up or down since the previous scan.
- **Most common problems** – the issues that appear in the most scans: fix these first.
- **Scan history** – view a saved report, download it as HTML/CSV/JSON, delete it, or tick two scans and press **Compare**.

The page is `app/static/dashboard.js`. It only *draws* numbers the API already worked out, and it reuses the report drawing code from `scan.js` when you press **View**.

### Practice tasks for Modules 5–6

1. Scan the weak and strong practice sites, then compare them. Which fixes give the most points?
2. Add `X-Content-Type-Options: nosniff` to the weak practice server, restart it, scan again and compare with the earlier scan.
3. Add a `GET /api/v1/history/stats` endpoint that returns the number of scans per day (write the SQL in `db.py` with `GROUP BY substr(scanned_at, 1, 10)`).
4. Add a "Worst grade" tile to the dashboard.
5. Open `data/webguardian.db` with the `sqlite3` command or *DB Browser for SQLite* and run `SELECT host, overall_grade FROM scans;`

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

Open `http://127.0.0.1:8000/ui/`. The page opens on the **Dashboard**; the tabs, left to right, are **Dashboard, URL checker, Security scan, Active testing**. Open **Security scan**. Tick the permission box, press **Run scan**, and read the grade, certificate card, header table, cookie table and the findings list (click a finding for the fix). **Download full report** saves the JSON.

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
- Ships with about 200 automated tests.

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
│   │   ├── theme.js             #   Auto / Light / Dark switch (remembered in the browser)
│   │   ├── logo-icon.png favicon.png logo.png  # branding
│   │   ├── app.js               #   URL checker tab: calls the validator, shows answers
│   │   ├── scan.js              #   Security scan tab: runs scans, draws the report
│   │   └── dashboard.js         #   Dashboard tab: history, charts, compare, export
│   ├── config.py ratelimit.py   # settings (lab mode, database) and scan rate limit
│   ├── reports.py               # Module 5: JSON/CSV/HTML exports
│   ├── storage/                 # Module 5: db.py (SQLite) and analytics.py (compare, dashboard)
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
│   ├── test_scan_api.py         # real scans of the practice servers
│   ├── test_storage.py          # database, compare logic, export safety
│   └── test_history_api.py      # history / export / compare / dashboard endpoints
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
199 passed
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
- Module 1 makes no outbound network requests. The scanner (Modules 2–4) does, so it has its own defences (see the scanner section). The history database (Module 5) has no login, so keep the server on 127.0.0.1: anyone who can reach it can read and delete saved scans.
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
| **5 — Complete** | SQLite scan history, JSON/CSV/HTML reports, scan comparison |
| **6 — Complete** | Browser dashboard: totals, grade chart, score-over-time, compare, export |
| **7 — Complete** | Controlled active testing: ownership proof, fixed non-destructive checks, audit log |
| **8 — Started** | API keys, scopes, per-customer data and limits (done); built-in scheduler, webhooks, Docker, final docs (to do) |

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


## Look and feel

The page uses the webGuardian logo colours (navy-black and electric blue). The **Auto / Light / Dark** buttons in the header choose the theme: **Auto** follows the computer's own light or dark setting (and changes with it), **Light** and **Dark** force a theme and are remembered in that browser only. The colours live in the `:root` block at the top of `app/static/style.css`; change them there. The logo files are in `app/static/`, and `packaging/webguardian.ico` is the program's Windows icon.
