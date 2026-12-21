/* ==========================================================================
   webGuardian ACTIVE TESTING tab - the BRAIN for the Active testing tab (JavaScript).

   The page asks the API; the API does the real work. Three steps:
     1. POST /api/v1/verify/challenge  -> get a secret token to publish on your site
     2. POST /api/v1/verify/check      -> the server fetches your file and compares
     3. POST /api/v1/active-scan       -> only works after step 2 succeeded (else HTTP 403)

   Same safety habit as the other files: text goes on the page with textContent
   (through h() from scan.js), never innerHTML.
   ========================================================================== */

"use strict";

const actUrl       = document.getElementById("act-url");
const actConfirm   = document.getElementById("act-confirm");
const actLab       = document.getElementById("act-lab");
const actTokenBtn  = document.getElementById("act-token-btn");
const actTokenBox  = document.getElementById("act-token-box");
const actVerifyBtn = document.getElementById("act-verify-btn");
const actRunBtn    = document.getElementById("act-run-btn");
const actMessage   = document.getElementById("act-message");
const actStatus    = document.getElementById("act-status");
const actOutput    = document.getElementById("act-output");
const actAudit     = document.getElementById("act-audit");
const actAuditBtn  = document.getElementById("act-audit-refresh");

let actVerifiedFor = "";   // the address (as typed) that passed verification in this page


function actBody() {
  return { url: actUrl.value.trim(), confirm_authorized: true };
}

function actReady() {
  if (!actUrl.value.trim()) { actSay("Type a website address first.", true); return false; }
  if (!actConfirm.checked) { actSay("Please confirm you own the site or have written permission.", true); return false; }
  return true;
}

function actSay(text, bad) {
  actMessage.hidden = !text;
  actMessage.textContent = text || "";
  actMessage.className = "empty-note" + (bad ? " bad" : "");
}

function actReason(data) {
  const detail = data && data.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail) && detail.length) return String(detail[0].msg || "").replace("Value error, ", "");
  return "The API refused this request.";
}

async function actPost(path, body) {
  const response = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  let data = {};
  try { data = await response.json(); } catch (e) { /* no body */ }
  return { ok: response.ok, status: response.status, data: data };
}

function actUpdateButtons() {
  const typed = actUrl.value.trim();
  actVerifyBtn.disabled = !actTokenBox.dataset.ready;
  actRunBtn.disabled = !(actVerifiedFor && actVerifiedFor === typed);
}


/* ---- Step 1: get the token ---- */
async function actGetToken() {
  if (!actReady()) return;
  actTokenBtn.disabled = true;
  actSay("");
  try {
    const r = await actPost("/api/v1/verify/challenge", actBody());
    if (!r.ok) return actSay(actReason(r.data), true);
    const c = r.data;
    actTokenBox.className = "token-box";
    actTokenBox.hidden = false;
    actTokenBox.dataset.ready = "1";
    actTokenBox.replaceChildren(
      h("p", null, h("strong", null, "Website: "), c.origin),
      h("p", null, "Your token:"),
      h("code", { class: "token" }, c.token),
      h("p", null, "Do this on your website:"),
      h("ol", null, c.steps.map(step => h("li", null, step))),
      h("p", { class: "hint" }, "File address we will fetch: ", h("code", null, c.file_url)));
    actVerifiedFor = "";
    if (c.verified) { actVerifiedFor = actUrl.value.trim(); actSay("This website is already verified. You can run the active scan."); }
  } catch (e) {
    actSay("Could not reach the API. Is the server running?", true);
  } finally {
    actTokenBtn.disabled = false;
    actUpdateButtons();
    actLoadAudit();
  }
}


/* ---- Step 2a: verify ---- */
async function actVerify() {
  if (!actReady()) return;
  actVerifyBtn.disabled = true;
  try {
    const r = await actPost("/api/v1/verify/check", actBody());
    if (!r.ok) return actSay(actReason(r.data), true);
    actVerifiedFor = r.data.verified ? actUrl.value.trim() : "";
    actSay(r.data.message + (r.data.verified && r.data.expires_at ? " (until " + r.data.expires_at.slice(0, 16).replace("T", " ") + " UTC)" : ""), !r.data.verified);
  } catch (e) {
    actSay("Could not reach the API. Is the server running?", true);
  } finally {
    actUpdateButtons();
    actLoadAudit();
  }
}


/* ---- Step 2b: run the active scan ---- */
async function actRun() {
  if (!actReady()) return;
  actRunBtn.disabled = true;
  actOutput.replaceChildren();
  actStatus.hidden = false;
  actStatus.className = "scan-status working";
  actStatus.textContent = "Running active checks... (about 25 gentle requests, with a short pause between them)";
  try {
    const r = await actPost("/api/v1/active-scan", Object.assign(actBody(), { save: true }));
    if (!r.ok) {
      actSay(actReason(r.data), true);
    } else {
      actSay("");
      actOutput.replaceChildren(heroCard(r.data), activeCard(r.data.active), findingsCard(collectFindings(r.data)));
      document.dispatchEvent(new CustomEvent("webguardian:scan-saved"));
    }
  } catch (e) {
    actSay("Could not reach the API. Is the server running?", true);
  } finally {
    actStatus.hidden = true;
    actUpdateButtons();
    actLoadAudit();
  }
}


/* ---- Audit log table ---- */
async function actLoadAudit() {
  try {
    const response = await fetch("/api/v1/audit?limit=30");
    if (!response.ok) return;
    const rows = await response.json();
    if (rows.length === 0) { actAudit.replaceChildren(h("p", { class: "empty-note" }, "Nothing logged yet.")); return; }
    actAudit.replaceChildren(h("table", { class: "grid" },
      h("caption", { class: "sr-only" }, "Audit log"),
      h("thead", null, h("tr", null, ["When (UTC)", "Action", "Website", "Detail"].map(t => h("th", null, t)))),
      h("tbody", null, rows.map(a => h("tr", null,
        h("td", null, a.at.slice(0, 19).replace("T", " ")), h("td", null, a.action),
        h("td", { class: "value" }, a.origin), h("td", null, a.detail))))));
  } catch (e) { /* the log is a nicety; ignore */ }
}


/* ---- Start-up ---- */
actTokenBtn.addEventListener("click", actGetToken);
actVerifyBtn.addEventListener("click", actVerify);
actRunBtn.addEventListener("click", actRun);
actAuditBtn.addEventListener("click", actLoadAudit);
actUrl.addEventListener("input", actUpdateButtons);
document.addEventListener("webguardian:tab", event => { if (event.detail === "panel-active") actLoadAudit(); });

// In lab mode, offer one-click practice targets.
(async function actLabButtons() {
  try {
    const config = await (await fetch("/api/v1/config")).json();
    if (!config.lab_mode) return;
    actLab.hidden = false;
    actLab.append(h("span", { class: "hint" }, "Practice sites: "));
    for (const t of config.lab_targets.filter(x => x.url.startsWith("https"))) {
      actLab.append(h("button", { type: "button", class: "secondary small" }, t.name));
      actLab.lastChild.addEventListener("click", () => { actUrl.value = t.url; actConfirm.checked = true; actVerifiedFor = ""; actUpdateButtons(); });
    }
  } catch (e) { /* not essential */ }
})();
actUpdateButtons();
