webGuardian {VERSION}
=====================

A website security assessment tool. It checks a website's SSL/TLS certificate, security headers and
cookies, keeps a history of scans with a dashboard, and (after you prove you own a site) can run a few
gentle active checks.

>> ONLY SCAN WEBSITES YOU OWN OR HAVE WRITTEN PERMISSION TO TEST. <<


START
-----
 1. Unzip / extract this folder anywhere.
 2. Run {EXE}  (double-click it, or start it from a terminal).
 3. A window opens (keep it open) and your browser opens webGuardian.
    If it does not, open the address shown in the window, normally http://localhost:8000/ui/

To stop: press Ctrl+C in the window, or close it.

Your scan history is kept in your user data folder, NOT in this folder, so you can replace this folder
with a newer version and keep your history:
    Windows:  %LOCALAPPDATA%\webGuardian
    Linux:    ~/.local/share/webguardian


TRY IT SAFELY
-------------
    {EXE} --lab
starts three practice websites (one badly configured, one well configured) so you can try every
feature without touching anybody else's site. Open the "Security scan" tab and use the practice buttons.


LETTING OTHER PEOPLE OR PROGRAMS USE IT
---------------------------------------
By default it only listens on this computer. To let others connect it needs API keys:
    {EXE} keys create "Customer name" --scopes scan,history,active
    {EXE} --auth --host 0.0.0.0
Each customer's scans, ownership proofs and logs are kept separate. Always put it behind HTTPS (a reverse
proxy such as Caddy or nginx) before exposing it beyond a trusted network. Keys are shown once; only a
hash is stored.

    {EXE} --help      all options
    {EXE} keys list   {EXE} keys revoke ID


IF SOMETHING GOES WRONG
-----------------------
 * "Port 8000 was busy": it automatically picks the next free port and tells you.
 * Windows shows "Windows protected your PC" (SmartScreen) or an antivirus warns: the program is a new,
   unsigned security tool. Choose "More info" then "Run anyway" if you got it from a source you trust.
 * Linux "permission denied": run  chmod +x webGuardian  once.
 * Scans of internal / private network addresses are refused on purpose (a safety rule).

Third-party licences are listed in THIRD_PARTY_NOTICES.txt.
