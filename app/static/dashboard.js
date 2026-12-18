/* ==========================================================================
   webGuardian DASHBOARD - the BRAIN for Modules 5 and 6 (JavaScript).

   Module 5 (Python, on the server) saves every scan in a SQLite database.
   Module 6 (this file) reads that history back through the API and DRAWS it.
   The page does no maths about security: the API sends finished numbers and
   this file only turns them into boxes, bars and a line chart.

     1. Find the things on the page
     2. Helpers (SVG for the chart, dates, labels)
     3. Load everything from the API
     4. Draw: stat tiles, grade bars, trend chart, websites, top problems
     5. Draw: history table (view / export / delete / pick two to compare)
     6. Compare two scans
     7. Start-up and events

   Reuses h(), pill(), exportLinks() and renderReport() from scan.js.
   SECURITY HABIT (same as the other files): text goes in with textContent,
   never innerHTML, because scanned servers control some of the words we show.
   ========================================================================== */

"use strict";


/* --------------------------------------------------------------------------
   1. FIND THE THINGS ON THE PAGE
   -------------------------------------------------------------------------- */
const dashPanel   = document.getElementById("panel-dashboard");
const dashMessage = document.getElementById("dash-message");
const dashStats   = document.getElementById("dash-stats");
const dashGrades  = document.getElementById("dash-grades");
const dashTrend   = document.getElementById("dash-trend");
const dashHosts   = document.getElementById("dash-hosts");
const dashTop     = document.getElementById("dash-top");
const dashHistory = document.getElementById("dash-history");
const trendSelect = document.getElementById("trend-host");
const histSelect  = document.getElementById("hist-host");
const histMore    = document.getElementById("hist-more");
const compareBtn  = document.getElementById("compare-btn");
const compareCard = document.getElementById("compare-card");
const dashCompare = document.getElementById("dash-compare");
const dashRefresh = document.getElementById("dash-refresh");

// The little bits of state this page remembers (refresh the browser = reset).
const dash = { stale: true, histLimit: 10, picked: [], data: null };


/* --------------------------------------------------------------------------
   2. HELPERS
   -------------------------------------------------------------------------- */
const SVG_NS = "http://www.w3.org/2000/svg";

// Like h() in scan.js, but for SVG shapes (they need createElementNS).
function svgEl(tag, attrs, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs || {})) el.setAttribute(key, value);
  for (const child of children) el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  return el;
}

function gradeClass(grade) {
  return "grade-" + (grade === "N/A" ? "na" : grade);
}

function gradeBadge(grade) {
  return h("span", { class: "mini-grade " + gradeClass(grade), "aria-label": "Grade " + grade }, grade);
}

// "2026-12-11T12:55:12+00:00" -> the viewer's own local date and time
function localTime(iso) {
  const date = new Date(iso);
  return isNaN(date) ? iso : date.toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
}

function changeText(change) {
  if (change === null || change === undefined) return h("span", { class: "muted" }, "-");
  if (change === 0) return h("span", { class: "muted" }, "no change");
  const up = change > 0;
  // An arrow AND words, so the meaning never depends on colour alone.
  return h("span", { class: up ? "delta-up" : "delta-down" }, (up ? "▲ up " : "▼ down ") + Math.abs(change));
}

async function getJson(path) {
  const response = await fetch(path);
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : "The API answered HTTP " + response.status);
  return data;
}

function showDashMessage(text) {
  dashMessage.hidden = !text;
  dashMessage.textContent = text || "";
}


/* --------------------------------------------------------------------------
   3. LOAD EVERYTHING FROM THE API
   GET /api/v1/dashboard  -> totals, grade counts, websites, top problems
   GET /api/v1/history    -> the table of saved scans
   GET /api/v1/history/trend?host=...  -> the points of the line chart
   -------------------------------------------------------------------------- */
async function loadDashboard() {
  dash.stale = false;
  try {
    dash.data = await getJson("/api/v1/dashboard");
  } catch (err) {
    showDashMessage("Could not load the dashboard: " + err.message);
    return;
  }
  const data = dash.data;
  showDashMessage(data.total_scans === 0 ? "No scans saved yet. Run one on the Security scan tab and it will appear here." : "");

  drawStats(data);
  drawGrades(data.grades, data.total_scans);
  fillHostSelects(data.hosts);
  drawHosts(data.hosts);
  drawTop(data.top_findings, data.total_scans);
  await Promise.all([loadTrend(), loadHistory()]);
}

// Keep the two drop-downs in step with the websites we know, keeping the user's choice if it still exists.
function fillHostSelects(hosts) {
  const names = hosts.map(host => host.host);
  fillSelect(trendSelect, names, false);
  fillSelect(histSelect, names, true);
}

function fillSelect(select, names, withAll) {
  const before = select.value;
  select.replaceChildren();
  if (withAll) select.append(h("option", { value: "" }, "All websites"));
  names.forEach(name => select.append(h("option", { value: name }, name)));
  if (before && (names.includes(before) || (withAll && before === ""))) select.value = before;
  select.disabled = names.length === 0;
}


/* --------------------------------------------------------------------------
   4. DRAW THE SUMMARY
   -------------------------------------------------------------------------- */
function drawStats(data) {
  const latest = data.recent.length ? data.recent[0] : null;
  const tiles = [
    ["Scans saved", data.total_scans, ""],
    ["Websites", data.total_hosts, ""],
    ["Average score", data.average_score === null ? "-" : data.average_score, data.average_score === null ? "" : "out of 100"],
    ["Latest grade", latest ? latest.overall_grade : "-", latest ? latest.host : ""],
  ];
  dashStats.replaceChildren(...tiles.map(([label, value, note]) =>
    h("div", { class: "stat" }, h("small", null, label), h("strong", null, value), note ? h("span", null, note) : null)));
}

// A horizontal bar per grade. The bar's width is its share of the BIGGEST count.
function drawGrades(grades, total) {
  const biggest = Math.max(1, ...Object.values(grades));
  const rows = Object.entries(grades).map(([grade, count]) =>
    h("div", { class: "grade-row" },
      gradeBadge(grade),
      h("div", { class: "grade-track", role: "img", "aria-label": count + " of " + total + " scans graded " + grade },
        h("div", { class: "grade-fill fill-" + (grade === "N/A" ? "na" : grade), style: "width:" + Math.round((count / biggest) * 100) + "%" })),
      h("span", { class: "grade-count" }, count)));
  dashGrades.replaceChildren(...rows);
}

/* ----- the line chart: score of one website over time (an SVG picture) ----- */
async function loadTrend() {
  const host = trendSelect.value;
  if (!host) { dashTrend.replaceChildren(h("p", { class: "empty-note" }, "Scan a website to see its score over time.")); return; }
  try {
    drawTrend(await getJson("/api/v1/history/trend?host=" + encodeURIComponent(host)), host);
  } catch (err) {
    dashTrend.replaceChildren(h("p", { class: "empty-note" }, "Could not load the trend: " + err.message));
  }
}

function drawTrend(points, host) {
  const width = 600, height = 230, left = 38, right = 14, top = 12, bottom = 30;
  const plotW = width - left - right, plotH = height - top - bottom;
  const x = i => left + (points.length === 1 ? plotW / 2 : (i / (points.length - 1)) * plotW);
  const y = score => top + ((100 - score) / 100) * plotH;

  const chart = svgEl("svg", { viewBox: "0 0 " + width + " " + height, class: "trend", role: "img",
    "aria-label": "Score of " + host + " over " + points.length + " scans" });

  // The green strip is the "A" zone (90 and above); gridlines at 0, 50 and 100.
  chart.append(svgEl("rect", { x: left, y: y(100), width: plotW, height: y(90) - y(100), class: "band-a" }));
  for (const mark of [0, 50, 100]) {
    chart.append(svgEl("line", { x1: left, x2: left + plotW, y1: y(mark), y2: y(mark), class: "gridline" }));
    chart.append(svgEl("text", { x: left - 6, y: y(mark) + 4, "text-anchor": "end", class: "axis-text" }, mark));
  }

  // The line joins the scans that have a score (an ungraded scan leaves a gap).
  let run = [];
  const flush = () => { if (run.length > 1) chart.append(svgEl("polyline", { points: run.join(" "), class: "trend-line" })); run = []; };
  points.forEach((p, i) => { if (p.score === null) flush(); else run.push(x(i).toFixed(1) + "," + y(p.score).toFixed(1)); });
  flush();

  points.forEach((p, i) => {
    if (p.score === null) return;
    // <title> is the tooltip browsers show on hover.
    chart.append(svgEl("circle", { cx: x(i), cy: y(p.score), r: 4.5, class: "trend-dot dot-" + (p.grade === "N/A" ? "na" : p.grade) },
      svgEl("title", {}, "Scan #" + p.id + ": " + p.score + " (grade " + p.grade + ")  " + localTime(p.scanned_at))));
  });
  chart.append(svgEl("text", { x: left, y: height - 8, class: "axis-text" }, "#" + points[0].id + "  " + localTime(points[0].scanned_at)));
  if (points.length > 1) {
    chart.append(svgEl("text", { x: left + plotW, y: height - 8, "text-anchor": "end", class: "axis-text" },
      "#" + points[points.length - 1].id + "  " + localTime(points[points.length - 1].scanned_at)));
  }

  const note = points.length === 1 ? "Only one scan so far. Scan this website again to see a line." : points.length + " scans, oldest on the left.";
  dashTrend.replaceChildren(chart, h("p", { class: "hint" }, note));
}

/* ----- one row per website ----- */
function drawHosts(hosts) {
  if (hosts.length === 0) { dashHosts.replaceChildren(h("p", { class: "empty-note" }, "No websites yet.")); return; }
  const rows = hosts.map(host => h("tr", null,
    h("td", null, h("strong", null, host.host)),
    h("td", null, host.scans),
    h("td", null, gradeBadge(host.latest_grade), " ", host.latest_score === null ? "" : host.latest_score + " / 100"),
    h("td", null, changeText(host.change)),
    h("td", { class: "muted" }, localTime(host.last_scanned)),
    h("td", null, h("div", { class: "actions" },
      actionButton("Trend", () => { trendSelect.value = host.host; loadTrend(); trendSelect.scrollIntoView({ block: "center" }); }),
      actionButton("Latest report", () => viewReport(host.latest_id))))));
  dashHosts.replaceChildren(h("table", { class: "grid" },
    h("caption", { class: "sr-only" }, "Websites and their latest grade"),
    h("thead", null, h("tr", null, ["Website", "Scans", "Latest", "Change", "Last scanned", ""].map(t => h("th", { scope: "col" }, t)))),
    h("tbody", null, rows)));
}

function actionButton(label, onClick) {
  const button = h("button", { type: "button", class: "secondary small" }, label);
  button.addEventListener("click", onClick);
  return button;
}

/* ----- the problems that appear in the most scans ----- */
function drawTop(items, total) {
  if (items.length === 0) { dashTop.replaceChildren(h("p", { class: "empty-note" }, "No problems recorded. Either nothing is wrong or nothing has been scanned yet.")); return; }
  dashTop.replaceChildren(h("ul", { class: "toplist" }, items.map(item =>
    h("li", null,
      pill(SEVERITY_LABEL[item.severity], item.severity),
      h("span", { class: "top-title" }, item.title, h("small", { class: "muted block" }, item.module)),
      h("div", { class: "top-bar", role: "img", "aria-label": "in " + item.scans + " of " + total + " scans" },
        h("div", { class: "top-fill", style: "width:" + Math.round((item.scans / Math.max(1, total)) * 100) + "%" })),
      h("span", { class: "top-count" }, item.scans + " / " + total)))));
}


/* --------------------------------------------------------------------------
   5. THE HISTORY TABLE
   -------------------------------------------------------------------------- */
async function loadHistory() {
  const host = histSelect.value;
  const query = "?limit=" + dash.histLimit + (host ? "&host=" + encodeURIComponent(host) : "");
  let list;
  try {
    list = await getJson("/api/v1/history" + query);
  } catch (err) {
    dashHistory.replaceChildren(h("p", { class: "empty-note" }, "Could not load the history: " + err.message));
    return;
  }
  dash.picked = dash.picked.filter(id => list.items.some(item => item.id === id));   // forget scans that are gone
  histMore.hidden = list.items.length >= list.total;
  drawHistory(list);
  updateCompareButton();
}

function drawHistory(list) {
  if (list.items.length === 0) { dashHistory.replaceChildren(h("p", { class: "empty-note" }, "No scans to show.")); return; }
  const rows = list.items.map(item => {
    const box = h("input", { type: "checkbox", "aria-label": "Select scan " + item.id + " to compare" });
    box.checked = dash.picked.includes(item.id);
    box.addEventListener("change", () => pick(item.id, box.checked));
    return h("tr", null,
      h("td", null, box),
      h("td", null, "#" + item.id),
      h("td", { class: "value" }, item.url,
        // an active-only grade is not comparable with a passive grade, so label it
        item.checks && item.checks.includes("active") ? h("span", { class: "sev sev-info" }, "active") : null),
      h("td", { class: "muted" }, localTime(item.scanned_at)),
      h("td", null, gradeBadge(item.overall_grade), " ", item.overall_score === null ? "" : item.overall_score),
      h("td", null, item.summary.critical || item.summary.high
        ? h("span", { class: "sev sev-high" }, (item.summary.critical || 0) + (item.summary.high || 0) + " serious")
        : h("span", { class: "muted" }, "none serious")),
      h("td", null, h("div", { class: "actions" },
        actionButton("View", () => viewReport(item.id)),
        exportLinks(item.id),
        actionButton("Delete", () => deleteScan(item.id)))));
  });
  dashHistory.replaceChildren(h("table", { class: "grid" },
    h("caption", { class: "sr-only" }, "Saved scans, newest first (" + list.items.length + " of " + list.total + " shown)"),
    h("thead", null, h("tr", null, ["", "Scan", "Address", "When", "Grade", "Problems", "Actions"].map(t => h("th", { scope: "col" }, t)))),
    h("tbody", null, rows)));
}

// At most two scans can be ticked; ticking a third drops the oldest tick.
function pick(id, on) {
  dash.picked = dash.picked.filter(existing => existing !== id);
  if (on) dash.picked.push(id);
  if (dash.picked.length > 2) dash.picked.shift();
  dashHistory.querySelectorAll("tbody tr").forEach(row => {
    const scanId = Number(row.children[1].textContent.slice(1));
    row.querySelector("input").checked = dash.picked.includes(scanId);
  });
  updateCompareButton();
}

function updateCompareButton() {
  compareBtn.disabled = dash.picked.length !== 2;
}

// Open a saved report in the Security scan tab, drawn by the same code that draws a fresh scan.
async function viewReport(id) {
  try {
    const report = await getJson("/api/v1/history/" + id);
    document.getElementById("tab-scan").click();
    renderReport(report, null, 200);
  } catch (err) {
    showDashMessage("Could not open scan #" + id + ": " + err.message);
  }
}

async function deleteScan(id) {
  if (!window.confirm("Delete scan #" + id + "? This cannot be undone.")) return;
  try {
    const response = await fetch("/api/v1/history/" + id, { method: "DELETE" });
    if (!response.ok && response.status !== 404) throw new Error("HTTP " + response.status);
  } catch (err) {
    showDashMessage("Could not delete scan #" + id + ": " + err.message);
    return;
  }
  compareCard.hidden = true;
  loadDashboard();
}


/* --------------------------------------------------------------------------
   6. COMPARE TWO SCANS      GET /api/v1/history/compare?a=..&b=..
   -------------------------------------------------------------------------- */
const CHANGE_WORDS = {
  worse: ["Got worse", "high"], new: ["New problem", "high"], newly_checked: ["Newly checked", "medium"],
  better: ["Improved", "low"], fixed: ["Fixed", "pass"], not_checked: ["Not checked this time", "info"],
};

async function runCompare() {
  const [a, b] = dash.picked;
  try {
    drawCompare(await getJson("/api/v1/history/compare?a=" + a + "&b=" + b));
  } catch (err) {
    dashCompare.replaceChildren(h("div", { class: "result result-bad" }, h("p", { class: "verdict" }, "Cannot compare these scans"), h("p", { class: "why" }, err.message)));
  }
  compareCard.hidden = false;
  compareCard.scrollIntoView({ block: "start" });
}

function drawCompare(result) {
  const delta = result.score_change;
  const headline = delta === null ? "Score change unknown (one scan was not graded)"
    : delta === 0 ? "Score unchanged" : delta > 0 ? "Score went UP by " + delta : "Score went DOWN by " + Math.abs(delta);

  const rows = result.changes.map(change => {
    const [word, sev] = CHANGE_WORDS[change.change];
    return h("tr", null,
      h("td", null, pill(word, sev)),
      h("td", null, h("strong", null, change.title), h("small", { class: "muted block" }, change.id)),
      h("td", null, change.before ? pill(SEVERITY_LABEL[change.before], change.before) : h("span", { class: "muted" }, "-")),
      h("td", null, change.after ? pill(SEVERITY_LABEL[change.after], change.after) : h("span", { class: "muted" }, "-")));
  });

  dashCompare.replaceChildren(
    h("div", { class: "compare-head" },
      h("div", { class: "compare-side" }, h("small", null, "Older  #" + result.a.id), gradeBadge(result.a.grade), h("span", null, result.a.score === null ? "-" : result.a.score)),
      h("span", { class: "arrow", "aria-hidden": "true" }, "→"),
      h("div", { class: "compare-side" }, h("small", null, "Newer  #" + result.b.id), gradeBadge(result.b.grade), h("span", null, result.b.score === null ? "-" : result.b.score)),
      h("p", { class: "score" }, headline)),
    rows.length
      ? h("div", { class: "scroll" }, h("table", { class: "grid" },
          h("thead", null, h("tr", null, ["What changed", "Check", "Before", "After"].map(t => h("th", { scope: "col" }, t)))),
          h("tbody", null, rows)))
      : h("p", { class: "empty-note" }, "Nothing changed between these two scans."),
    h("p", { class: "hint" }, result.unchanged + " other checks are the same in both scans."));
}


/* --------------------------------------------------------------------------
   7. START-UP AND EVENTS
   -------------------------------------------------------------------------- */
compareBtn.addEventListener("click", runCompare);
dashRefresh.addEventListener("click", loadDashboard);
trendSelect.addEventListener("change", loadTrend);
histSelect.addEventListener("change", () => { dash.histLimit = 10; loadHistory(); });
histMore.addEventListener("click", () => { dash.histLimit += 10; loadHistory(); });

// Load when the Dashboard tab is opened (and only if something changed since last time).
document.addEventListener("webguardian:tab", event => { if (event.detail === "panel-dashboard" && dash.stale) loadDashboard(); });
// A new scan was just saved: mark the dashboard out of date (and refresh now if it is on screen).
document.addEventListener("webguardian:scan-saved", () => { dash.stale = true; if (!dashPanel.hidden) loadDashboard(); });
