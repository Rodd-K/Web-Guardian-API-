/* ==========================================================================
   webGuardian SCANNER page - the BRAIN for Modules 2, 3 and 4 (JavaScript).

   Same idea as app.js: the page asks the API, the API does the real work in
   Python, and this file only shows the answer. Read the numbered parts in order:

     1. Find the things on the page
     2. Small helpers (h() builds page elements safely)
     3. Explanations for the API's error messages
     4. Ask the API to scan             -> POST /api/v1/scan     <-- the key part
     5. Draw the report (grade, redirects, TLS, headers, cookies, findings)
     6. Behind the scenes + download
     7. History
     8. Connect buttons / start-up

   SECURITY HABIT (same as app.js): text goes onto the page with .textContent,
   NEVER .innerHTML. A scanned server controls the headers and cookie names we
   display - a hostile server could send "<script>..." as a header value. With
   textContent it is shown as harmless words instead of running.
   ========================================================================== */

"use strict";


/* --------------------------------------------------------------------------
   1. FIND THE THINGS ON THE PAGE
   -------------------------------------------------------------------------- */
const scanForm    = document.getElementById("scan-form");
const scanUrl     = document.getElementById("scan-url");
const scanBtn     = document.getElementById("scan-btn");
const scanConfirm = document.getElementById("scan-confirm");
const scanStatus  = document.getElementById("scan-status");
const scanOutput  = document.getElementById("scan-output");
const scanHistEl  = document.getElementById("scan-history");
const labBox      = document.getElementById("lab-box");
const labButtons  = document.getElementById("lab-buttons");

const SCAN_PATH = "/api/v1/scan";
const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info", "pass"];
const SEVERITY_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info", pass: "Passed" };


/* --------------------------------------------------------------------------
   2. SMALL HELPERS
   h("div", {class: "box"}, "text", otherElement)  ->  <div class="box">text ...</div>
   Strings become text (safe). Elements are added as they are. null is skipped.
   -------------------------------------------------------------------------- */
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === "class") el.className = value;
    else el.setAttribute(key, value === true ? "" : value);
  }
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}

function pill(text, kind) {
  return h("span", { class: "sev sev-" + kind }, text);
}

function sectionCard(title, subtitle, ...body) {
  return h("section", { class: "card report-card" },
    h("h2", null, title),
    subtitle ? h("p", { class: "hint" }, subtitle) : null,
    body);
}

function formatDate(iso) {
  return iso ? iso.slice(0, 10) : "-";
}


/* --------------------------------------------------------------------------
   3. EXPLANATIONS FOR ERRORS
   The API explains problems in plain English. These add the "why".
   -------------------------------------------------------------------------- */
const SCAN_LESSONS = {
  "You must confirm you own this site or have written permission to test it.":
    "Scanning other people's servers without permission can be illegal. Tick the box only when it is true.",
  "Private or non-public IP addresses are blocked.":
    "The scanner refuses to touch private networks - otherwise a stranger could use it to probe YOUR network (SSRF). " +
    "To practise on your own computer, start the server in lab mode (see the README).",
  "Local and internal hostnames are not allowed.":
    "localhost means 'this machine'. Use lab mode and the practice servers to scan your own computer safely.",
  "Only ports 80 and 443 are allowed.":
    "Public sites use ports 80 and 443. Other ports are only allowed for the lab practice servers.",
};

// An error body can look like { detail: "text" } or { detail: [ { msg: "..." } ] }.
function scanReason(data) {
  if (data && typeof data.detail === "string") return data.detail;
  if (data && Array.isArray(data.detail) && data.detail.length > 0) {
    return String(data.detail[0].msg).replace(/^Value error,\s*/, "");
  }
  return "The API refused this scan.";
}


/* --------------------------------------------------------------------------
   4. ASK THE API TO SCAN      <-- THE MOST IMPORTANT FUNCTION
   POST /api/v1/scan with:  { url, checks: [...], confirm_authorized: true }
   -------------------------------------------------------------------------- */
function selectedChecks() {
  return Array.from(document.querySelectorAll('input[name="check"]:checked')).map(box => box.value);
}

async function runScan(url) {
  const checks = selectedChecks();
  if (!url.trim()) return showScanProblem("Type a website address first.", "");
  if (checks.length === 0) return showScanProblem("Pick at least one thing to check.", "");
  if (!scanConfirm.checked) {
    return showScanProblem("Please confirm you own the site or have written permission.", SCAN_LESSONS[
      "You must confirm you own this site or have written permission to test it."]);
  }

  const payload = { url: url.trim(), checks: checks, confirm_authorized: true };

  scanBtn.disabled = true;
  scanOutput.replaceChildren();
  const stop = startTimer();
  try {
    const response = await fetch(SCAN_PATH, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await response.json();
    stop();
    if (response.ok) {
      renderReport(data, payload, response.status);
      addScanHistory(data, payload);
      document.dispatchEvent(new CustomEvent("webguardian:scan-saved"));   // dashboard.js listens for this
    } else {
      const reason = scanReason(data);
      showScanProblem(
        response.status === 429 ? "Slow down a little" : "Scan not started",
        reason, SCAN_LESSONS[reason], { payload: payload, status: response.status, data: data });
    }
  } catch (err) {
    stop();
    showScanProblem("Could not reach the API",
      "Is the server running? Start it from the webGuardian folder with: " +
      "python -m uvicorn app.main:app --host 127.0.0.1 --port 8000");
  }
  scanBtn.disabled = false;
}

// Scans take a few seconds, so show a live stopwatch while we wait.
function startTimer() {
  const began = performance.now();
  scanStatus.hidden = false;
  scanStatus.className = "scan-status working";
  const tick = () => {
    const seconds = ((performance.now() - began) / 1000).toFixed(1);
    scanStatus.textContent = "Scanning... " + seconds + " s  (the server is connecting and reading the response)";
  };
  tick();
  const id = setInterval(tick, 200);
  return function stop() { clearInterval(id); scanStatus.hidden = true; };
}

function showScanProblem(title, reason, lesson, raw) {
  scanOutput.replaceChildren(
    h("section", { class: "card result result-bad" },
      h("p", { class: "verdict" }, title),
      reason ? h("p", { class: "why" }, reason) : null,
      lesson ? h("p", { class: "lesson" }, "Why: " + lesson) : null),
    raw ? behindTheScenes(raw.payload, raw.status, raw.data) : null);
  scanBtn.disabled = false;
}


/* --------------------------------------------------------------------------
   5. DRAW THE REPORT
   renderReport() builds the whole result from the JSON the API returned.
   -------------------------------------------------------------------------- */
function renderReport(data, payload, status) {
  const findings = collectFindings(data);
  scanOutput.replaceChildren(
    heroCard(data),
    data.tls ? tlsCard(data.tls) : null,
    data.headers ? headersCard(data.headers) : null,
    data.cookies ? cookiesCard(data.cookies, data.disclosure) : null,
    data.active ? activeCard(data.active) : null,
    findingsCard(findings),
    behindTheScenes(payload, status, data));
  scanOutput.firstChild.scrollIntoView({ behavior: reduceMotionScan() ? "auto" : "smooth", block: "start" });
}

function reduceMotionScan() {
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

function collectFindings(data) {
  const all = [];
  for (const key of ["tls", "headers", "cookies", "disclosure", "active"]) {
    if (data[key] && !data[key].error) all.push(...data[key].findings);
  }
  return all.sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
}

/* ----- the big grade at the top ----- */
function heroCard(data) {
  const grade = data.overall_grade;
  const chips = SEVERITY_ORDER.map(sev =>
    h("span", { class: "chip chip-" + sev + (data.summary[sev] === 0 ? " zero" : "") },
      h("strong", null, data.summary[sev]), " " + SEVERITY_LABEL[sev]));

  const verdict = grade === "N/A"
    ? "Nothing could be graded. See the notes below."
    : data.overall_score + " out of 100";

  return h("section", { class: "card hero" },
    h("div", { class: "grade grade-" + (grade === "N/A" ? "na" : grade) , "aria-label": "Grade " + grade }, grade),
    h("div", { class: "hero-text" },
      h("h2", null, data.host),
      h("p", { class: "score" }, verdict),
      h("p", { class: "hint" }, "Scanned " + data.scanned_at.slice(0, 19).replace("T", " ") + " UTC in " + data.duration_ms + " ms" +
         (data.lab_mode ? "  -  lab mode" : "")),
      h("div", { class: "chips" }, chips),
      data.scan_id ? h("p", { class: "saved" }, "Saved as scan #" + data.scan_id + "   ", exportLinks(data.scan_id)) : null,
      data.notes.length ? h("ul", { class: "notes" }, data.notes.map(n => h("li", null, n))) : null,
      redirectStrip(data.redirect_chain)));
}

/* ----- download links for a SAVED scan (Module 5 builds these files on the server) ----- */
function exportLinks(scanId) {
  const base = "/api/v1/history/" + scanId + "/export?format=";
  return h("span", { class: "export-links" },
    "Download: ",
    ["html", "csv", "json"].map(fmt => h("a", { href: base + fmt, download: "" }, fmt.toUpperCase())));
}

/* ----- "http://a -> 301 -> https://a -> 200" strip ----- */
function redirectStrip(chain) {
  if (!chain || chain.length === 0) return null;
  const parts = [];
  chain.forEach((hop, index) => {
    if (index > 0) parts.push(h("span", { class: "arrow", "aria-hidden": "true" }, "→"));
    parts.push(h("span", { class: "hop" },
      h("span", { class: "code-status" }, hop.status), " ", h("span", { class: "hop-url" }, hop.url)));
  });
  return h("div", { class: "redirects" }, h("strong", null, "Path followed: "), parts);
}

/* ----- Module 7 card: what the active scan asked, and what came back (used by scan.js and active.js) ----- */
function activeCard(active) {
  if (active.error) return errorCard("Module 7 · Active testing", active.error);
  const rows = active.requests.map(q => h("tr", null,
    h("td", null, q.method), h("td", { class: "value" }, q.path),
    h("td", null, q.status === null ? "-" : q.status), h("td", null, q.note || "")));
  return sectionCard("Module 7 · Active testing",
    "Every request webGuardian sent to " + active.origin + ". Nothing is hidden, and file contents are never kept.",
    h("div", { class: "module-head" }, h("span", { class: "module-name" }, active.requests_made + " requests"),
      h("span", { class: "mini-grade grade-" + active.grade }, active.grade)),
    active.stopped_early ? h("p", { class: "empty-note" }, "Ended early: " + active.stopped_early) : null,
    h("details", { class: "passed" }, h("summary", null, "Show the requests"),
      h("div", { class: "scroll" }, h("table", { class: "grid" },
        h("caption", { class: "sr-only" }, "Requests sent"),
        h("thead", null, h("tr", null, ["Method", "Path", "Status", "Note"].map(t => h("th", null, t)))),
        h("tbody", null, rows)))));
}

/* ----- Module 2 card ----- */
function moduleHeader(name, report) {
  return h("div", { class: "module-head" },
    h("span", { class: "module-name" }, name),
    report.error ? pill("not completed", "high") : h("span", { class: "mini-grade grade-" + report.grade }, report.grade));
}

function tlsCard(tls) {
  if (tls.error) return errorCard("Module 2 · SSL/TLS", tls.error);
  const cert = tls.certificate;
  const body = [];

  if (!tls.available) {
    body.push(h("p", { class: "why" }, "No working HTTPS was found on this server, so there is no certificate to read."));
  } else {
    // Facts as small "label / value" tiles.
    const tiles = [
      tile("Trusted", tls.trusted === true ? "Yes" : tls.trusted === false ? "No" : "Unknown",
           tls.trusted === true ? "pass" : tls.trusted === false ? "high" : "info", tls.trust_error),
      tile("Name matches", cert ? (cert.hostname_match ? "Yes" : "No") : "-", cert && !cert.hostname_match ? "high" : "pass"),
      tile("Protocol", tls.protocol || "-", tls.supports_tls13 ? "pass" : "medium"),
      tile("Cipher", tls.cipher ? tls.cipher + (tls.cipher_bits ? " (" + tls.cipher_bits + " bit)" : "") : "-", "info"),
      tile("Old TLS 1.0/1.1", legacyText(tls), tls.legacy_protocols_accepted.length ? "high" : "info"),
    ];
    if (cert) {
      tiles.push(tile("Key", cert.key_type + (cert.key_bits ? " " + cert.key_bits + " bit" : ""), "info"));
      tiles.push(tile("Signature", cert.signature_hash || "-", "info"));
    }
    body.push(h("div", { class: "tiles" }, tiles));

    if (cert) body.push(certificateBlock(cert));
  }
  return sectionCard("Module 2 · SSL/TLS", "The padlock: encryption and the certificate that proves who the server is.",
    moduleHeader("", tls), body);
}

function legacyText(tls) {
  if (tls.legacy_protocols_accepted.length) return "Accepted: " + tls.legacy_protocols_accepted.join(", ");
  if (tls.legacy_test === "not_testable") return "Could not be tested here";
  return "Refused (good)";
}

function tile(label, value, kind, hint) {
  return h("div", { class: "tile tile-" + kind, title: hint || null },
    h("small", null, label), h("strong", null, value));
}

function certificateBlock(cert) {
  // A bar showing how much of the certificate's life is left.
  const total = Math.max(1, (Date.parse(cert.not_after) - Date.parse(cert.not_before)) / 86400000);
  const left = cert.days_remaining;
  const percent = Math.max(0, Math.min(100, (left / total) * 100));
  const kind = left < 0 ? "bad" : left < 14 ? "bad" : left < 30 ? "warn" : "ok";
  const label = left < 0 ? "Expired " + Math.abs(left) + " days ago" : left + " days left";

  return h("div", { class: "cert" },
    h("h3", null, "Certificate"),
    h("div", { class: "life" },
      h("div", { class: "life-label" }, h("span", null, formatDate(cert.not_before)), h("strong", null, label), h("span", null, formatDate(cert.not_after))),
      h("div", { class: "bar", role: "img", "aria-label": label },
        h("div", { class: "bar-fill bar-" + kind, style: "width:" + percent.toFixed(0) + "%" }))),
    h("dl", { class: "facts" },
      h("dt", null, "Issued to"), h("dd", null, cert.subject),
      h("dt", null, "Issued by"), h("dd", null, cert.issuer + (cert.self_signed ? "  (self-signed)" : "")),
      h("dt", null, "Valid for"),
      h("dd", { class: "chips-inline" }, cert.san.length ? cert.san.map(name => h("span", { class: "san" }, name)) : "-")));
}

/* ----- Module 3 card ----- */
function headersCard(report) {
  if (report.error) return errorCard("Module 3 · Security headers", report.error);
  const rows = report.rows.map(row =>
    h("tr", null,
      h("td", null, h("code", null, row.name)),
      h("td", null, pill(row.present ? STATUS_WORD[row.status] || row.status : (row.status === "pass" ? "Not set (fine)" : "Missing"), row.status)),
      h("td", { class: "value" }, row.present ? h("code", null, row.value) : h("span", { class: "muted" }, "not sent")),
      h("td", { class: "purpose" }, row.purpose)));
  return sectionCard("Module 3 · Security headers",
    "Instructions the server gives the visitor's browser. A missing header means the browser uses weaker defaults.",
    moduleHeader("", report),
    h("p", { class: "hint" }, "Read from " + report.final_url + " (HTTP " + report.status_code + ")"),
    h("div", { class: "scroll" }, h("table", { class: "grid" },
      h("thead", null, h("tr", null, h("th", null, "Header"), h("th", null, "Result"), h("th", null, "Value"), h("th", null, "What it does"))),
      h("tbody", null, rows))));
}

const STATUS_WORD = { pass: "Good", info: "Note", low: "Weak", medium: "Weak", high: "Bad", critical: "Bad", missing: "Missing" };

/* ----- Module 4 card ----- */
function cookiesCard(report, disclosure) {
  if (report.error) return errorCard("Module 4 · Cookies & disclosure", report.error);
  const yes = (value) => value ? pill("yes", "pass") : pill("no", "high");

  let cookieTable;
  if (report.cookies.length === 0) {
    cookieTable = h("p", { class: "empty-note" }, "This page set no cookies. That is fine - nothing to protect here.");
  } else {
    const rows = report.cookies.map(c => h("tr", null,
      h("td", null, h("code", null, c.name), c.session_like ? h("small", { class: "muted block" }, "looks like a login/session cookie") : null),
      h("td", null, yes(c.secure)),
      h("td", null, yes(c.http_only)),
      h("td", null, c.same_site ? pill(c.same_site, c.same_site.toLowerCase() === "none" ? "medium" : "pass") : pill("not set", "medium")),
      h("td", null, c.persistent ? (c.lifetime_days !== null ? c.lifetime_days + " days" : "persistent") : "session"),
      h("td", { class: "muted" }, c.value_length + " chars")));
    cookieTable = h("div", { class: "scroll" }, h("table", { class: "grid" },
      h("thead", null, h("tr", null, h("th", null, "Cookie"), h("th", null, "Secure"), h("th", null, "HttpOnly"), h("th", null, "SameSite"), h("th", null, "Lifetime"), h("th", null, "Value"))),
      h("tbody", null, rows)));
  }

  const leaks = disclosure && !disclosure.error && disclosure.items.length
    ? h("div", { class: "disclosure" },
        h("h3", null, "Information the server gives away"),
        h("div", { class: "scroll" }, h("table", { class: "grid" },
          h("thead", null, h("tr", null, h("th", null, "Header"), h("th", null, "Result"), h("th", null, "Value"), h("th", null, "Why it matters"))),
          h("tbody", null, disclosure.items.map(item => h("tr", null,
            h("td", null, h("code", null, item.header)),
            h("td", null, pill(STATUS_WORD[item.status] || item.status, item.status)),
            h("td", { class: "value" }, h("code", null, item.value)),
            h("td", { class: "purpose" }, item.note)))))))
    : h("p", { class: "empty-note" }, "No software names, versions or internal addresses were revealed.");

  return sectionCard("Module 4 · Cookies & disclosure",
    "Cookies remember who you are, so a stolen session cookie is a stolen login. The scanner shows each cookie's protections - never its secret value.",
    moduleHeader("", report), cookieTable, leaks);
}

function errorCard(title, message) {
  return sectionCard(title, null, h("div", { class: "result result-warn" },
    h("p", { class: "verdict" }, "This module could not finish"), h("p", { class: "why" }, message)));
}

/* ----- the combined list of problems, worst first ----- */
function findingsCard(findings) {
  const problems = findings.filter(f => f.severity !== "pass");
  const passed = findings.filter(f => f.severity === "pass");

  const list = problems.length === 0
    ? h("p", { class: "empty-note" }, "No problems found by the modules you ran.")
    : h("ul", { class: "findings" }, problems.map(findingItem));

  return sectionCard("Findings", "Everything that needs attention, most serious first. Click one to see how to fix it.",
    list,
    passed.length
      ? h("details", { class: "passed" },
          h("summary", null, passed.length + " checks passed"),
          h("ul", { class: "findings" }, passed.map(findingItem)))
      : null);
}

function findingItem(f) {
  return h("li", { class: "finding finding-" + f.severity },
    h("details", null,
      h("summary", null, pill(SEVERITY_LABEL[f.severity], f.severity), " ", h("span", { class: "ftitle" }, f.title),
        h("span", { class: "fmodule" }, f.module)),
      h("p", null, f.detail),
      f.evidence ? h("p", null, h("small", null, "Seen: "), h("code", null, f.evidence)) : null,
      f.fix ? h("p", { class: "fix" }, h("strong", null, "How to fix: "), f.fix) : null));
}


/* --------------------------------------------------------------------------
   6. BEHIND THE SCENES + DOWNLOAD
   -------------------------------------------------------------------------- */
function clip(text, limit) {
  return text.length > limit ? text.slice(0, limit) + "\n... (" + (text.length - limit) + " more characters hidden)" : text;
}

function behindTheScenes(payload, status, data) {
  const json = JSON.stringify(data, null, 2);
  const download = h("button", { type: "button", class: "secondary" }, "Download full report (JSON)");
  download.addEventListener("click", function () {
    const blob = new Blob([json], { type: "application/json" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = "webguardian-report.json";
    link.click();
    URL.revokeObjectURL(link.href);
  });

  return h("section", { class: "card" },
    h("h2", null, "Behind the scenes"),
    h("p", { class: "hint" }, payload
      ? "The real conversation between this page and the API."
      : "This report was read back from the scan history database (GET /api/v1/history/" + data.scan_id + ")."),
    payload ? h("h3", null, "The request ", h("span", { class: "tag" }, "page → API")) : null,
    payload ? h("pre", { class: "code" }, "POST " + SCAN_PATH + "\nContent-Type: application/json\n\n" + JSON.stringify(payload, null, 2)) : null,
    h("h3", null, "The response ", h("span", { class: "tag" }, "API → page")),
    h("pre", { class: "code" }, clip("HTTP " + status + "\n\n" + json, 3000)),
    status === 200 ? download : null);
}


/* --------------------------------------------------------------------------
   7. HISTORY   (this page's memory only; refresh = cleared)
   -------------------------------------------------------------------------- */
const scanHistory = [];

function addScanHistory(data, payload) {
  scanHistory.unshift({ data: data, payload: payload });
  if (scanHistory.length > 8) scanHistory.pop();

  scanHistEl.replaceChildren();
  for (const item of scanHistory) {
    const grade = item.data.overall_grade;
    const button = h("button", { type: "button", class: "history-btn" },
      h("span", { class: "mini-grade grade-" + (grade === "N/A" ? "na" : grade) }, grade),
      h("span", { class: "url" }, item.data.url));
    button.addEventListener("click", function () {
      renderReport(item.data, item.payload, 200);
    });
    scanHistEl.appendChild(h("li", null, button));
  }
}


/* --------------------------------------------------------------------------
   8. CONNECT EVERYTHING + START-UP
   -------------------------------------------------------------------------- */
scanForm.addEventListener("submit", function (event) {
  event.preventDefault();
  runScan(scanUrl.value);
});

// Ask the server whether lab mode is on. If yes, show the practice-target buttons.
async function loadConfig() {
  try {
    const response = await fetch("/api/v1/config");
    const config = await response.json();
    if (config.lab_mode && config.lab_targets.length) {
      labBox.hidden = false;
      for (const target of config.lab_targets) {
        const button = h("button", { type: "button", class: "ex ok", "data-url": target.url },
          target.name, h("small", { class: "block" }, target.url + "  →  " + target.expect));
        button.addEventListener("click", function () {
          scanUrl.value = target.url;
          scanUrl.focus();   // the person still ticks the permission box themselves
        });
        labButtons.appendChild(button);
      }
    }
  } catch (err) {
    // No config -> no practice buttons. The rest of the page still works.
  }
}

loadConfig();
