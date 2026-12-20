# Building and selling webGuardian as a program

webGuardian can be packaged as a **normal program**: the customer extracts a folder, double-clicks
`webGuardian` (or `webGuardian.exe`), and the browser opens. No Python, no `pip`, no command line.

## 1. What you get

| | |
|---|---|
| Linux | `webGuardian-<version>-linux-x86_64.tar.gz` (about 30 MB) |
| Windows | `webGuardian-<version>-windows-x86_64.zip` (about the same) |
| Inside | the program, the browser UI, `README_FIRST.txt` for customers, `THIRD_PARTY_NOTICES.txt` |
| Where customers' data lives | their user folder (`%LOCALAPPDATA%\webGuardian` or `~/.local/share/webguardian`), so updating the program never erases their history |

The program only listens on `127.0.0.1` (the customer's own computer) unless started with `--auth`
(API keys). It **refuses** to listen on the network without keys. Commands:

```
webGuardian                     start and open the browser
webGuardian --lab               also start the safe practice sites (a good demo for a buyer)
webGuardian --port 9000         another port (a busy port is skipped automatically)
webGuardian --auth --host 0.0.0.0   serve other computers (API keys required, put HTTPS in front)
webGuardian keys create "Acme" --scopes scan,history,active
webGuardian keys list | revoke ID
```

## 2. How to build

**PyInstaller can only build for the system it runs on.** Linux builds Linux, Windows builds Windows.

### Easiest: GitHub builds both for you
1. Put the project on GitHub (the `.gitignore` already keeps keys, databases and build folders out).
2. Push a version tag: `git tag v0.8.0 && git push --tags` (or press **Run workflow** in the Actions tab).
3. `.github/workflows/build.yml` builds on Ubuntu 22.04 and on Windows. Each job runs the 199 unit tests,
   builds the program, **starts the built program and checks it** (`tools/smoke_test.py`), and uploads
   the archive as a downloadable artifact.

Linux is deliberately built on the *oldest* Ubuntu GitHub offers: a Linux program needs the system
libraries of the machine that built it, so building on an old system makes it run on more systems.

### By hand
```
Linux:    bash build_linux.sh          (needs python3 and python3-venv)
Windows:  build_windows.bat            (needs Python 3.10+ from python.org, "Add to PATH" ticked)
```
Both end in the `release/` folder. `python tools/build_release.py --skip-tests` skips the unit tests.

## 3. What was and was not tested (read this)

| | Status |
|---|---|
| Unit tests (199) | Pass |
| Linux program built and started | **Tested** on Ubuntu 24.04: UI served, real scan of a practice site, history saved, HTML export, API keys (401/403), `keys` command, data folder (17 checks) |
| Windows program | **Not built or run by me** (I only had Linux). The code is portable and the Windows build script and workflow are written, but expect to fix small things on the first Windows build. The smoke test in the workflow will tell you. |
| Tested against real internet sites | **No.** Only the local practice sites. |
| Linux build in this download | Built on Ubuntu 24.04, so it needs a system as new as that (glibc 2.39). For wider compatibility use the one the GitHub workflow builds. |

## 4. Before you sell it: honest checklist

1. **It is not copy-protected.** PyInstaller packs Python code that a determined person can unpack and read.
   Nothing in this version checks a licence, so a buyer could copy the program to others. Your protection is
   a contract (see 3 below), not the software. If protection matters, options are: sell a **hosted service**
   (customers use your server with API keys, and never receive the code; the Module 8 key system already fits this),
   add a **licence-file check** (signed licence with customer name and expiry; deters casual sharing, can still be bypassed),
   or compile with a tool like Nuitka (harder to read, not impossible). Say the word and I can build the licence-file system.
2. **Windows will warn about an unsigned program.** SmartScreen shows "Windows protected your PC", and antivirus
   programs are quick to flag a new, unsigned *security tool*. A **code-signing certificate** (a paid, yearly purchase from a certificate
   authority) fixes most of this over time. Test the `.exe` against Windows Defender before you sell.
3. **Get terms of use.** Customers will point a scanner at websites. You need a licence agreement (EULA) that says they may only scan
   what they own or have permission to test, limits your liability, and says how you treat their data. I am not a lawyer:
   have one review it. Selling security tooling can also carry rules in your country.
4. **Open-source licences allow selling, with notices.** FastAPI, Starlette, Pydantic, uvicorn and cryptography are MIT/BSD/Apache;
   PyInstaller's licence explicitly allows programs it builds to be sold under any licence. The licence texts must ship with the
   program: `THIRD_PARTY_NOTICES.txt` does that automatically. Regenerate it on each build (the build does).
5. **Be clear about what it is.** It grades configuration (certificate, headers, cookies) and finds a few exposed files. It does not test an
   application's logic. Say so in your sales text. Overselling a security product is a legal and reputational risk.
6. **Plan support and updates.** Version numbers come from `app/__init__.py`. Customers keep their data when they replace the folder.
   Decide how you hand out updates and how long you support each version.
7. **Choose a price model that matches the risk**: one-off licence, yearly licence with updates, per-site, or a monthly hosted plan.

## 5. Files added for packaging

| File | Purpose |
|---|---|
| `webguardian.py` | Entry point the program starts from |
| `app/launcher.py` | Data folder, port choice, opening the browser, `keys` command, refusing an unprotected network |
| `webguardian.spec` | PyInstaller recipe |
| `tools/build_release.py` | One command: test, build, notices, smoke test, archive (Windows and Linux) |
| `tools/smoke_test.py` | Starts the *built* program and checks it really works |
| `tools/gen_notices.py` | Writes `THIRD_PARTY_NOTICES.txt` |
| `packaging/README_FIRST.txt` | The customer-facing quick start (copied into the program folder) |
| `build_linux.sh`, `build_windows.bat` | Create a build environment and call the above |
| `.github/workflows/build.yml` | Builds both systems on GitHub |
