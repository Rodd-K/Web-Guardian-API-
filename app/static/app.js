/* ==========================================================================
   webGuardian URL checker - the BRAIN of the page (JavaScript).

   JavaScript runs inside the visitor's BROWSER. It reacts to clicks and talks
   to the API. This file is split into numbered parts - read them in order:

     1. Find the things on the page
     2. Plain-English explanations for each API error
     3. Is the API running?          -> GET  /health
     4. The 4-step journey display
     5. Ask the API to check a URL   -> POST /api/v1/validate   <-- the key part
     6. Show the answer on the page
     7. Show the raw request/response ("behind the scenes")
     8. Keep a history list
     9. Connect buttons to the code above
    10. Start-up

   SECURITY HABIT used everywhere below: we put text on the page with
   `.textContent`, never `.innerHTML`. textContent treats the text as plain
   words, so a URL such as <script>alert(1)</script> is shown, not run.
   ========================================================================== */

"use strict";   // asks JavaScript to be stricter, so typing mistakes become errors


/* --------------------------------------------------------------------------
   1. FIND THE THINGS ON THE PAGE
   document.getElementById("x") returns the HTML element that has id="x".
   We do this once at the top and keep the results in short-named variables.
   -------------------------------------------------------------------------- */
const form       = document.getElementById("check-form");
const urlInput   = document.getElementById("url");
const checkBtn   = document.getElementById("check-btn");
const resultBox  = document.getElementById("result");
const reqBox     = document.getElementById("req-box");
const resBox     = document.getElementById("res-box");
const statusPill = document.getElementById("api-status");
const historyEl  = document.getElementById("history");
const steps      = document.querySelectorAll("#journey li");   // the 4 journey boxes
const examples   = document.getElementById("examples");

// The address of the validation endpoint. It starts with "/" so the browser
// sends it to the SAME server that served this page (no http://... needed).
const VALIDATE_PATH = "/api/v1/validate";


/* --------------------------------------------------------------------------
   2. PLAIN-ENGLISH EXPLANATIONS
   The API answers with a short technical message. This table adds a
   beginner-friendly "why does this rule exist?" for each message.
   The messages must match url_validator.py word for word.
   -------------------------------------------------------------------------- */
const LESSONS = {
  "Only HTTP and HTTPS URLs are allowed.":
    "A web scanner should only speak web. Schemes such as ftp:// or file:// can reach files or other services.",
  "Private or non-public IP addresses are blocked.":
    "Addresses like 127.0.0.1 or 192.168.x.x point at your own computer or private network. " +
    "A scanner must never be tricked into probing those (this attack is called SSRF).",
  "Local and internal hostnames are not allowed.":
    "Names like localhost or something.internal mean 'this machine' or 'the private network', not a public website.",
  "URLs containing credentials are not allowed.":
    "A username and password inside an address can leak into logs and history. Secrets never belong in a URL.",
  "Only ports 80 and 443 are allowed.":
    "Ports are numbered doors on a computer. Web sites normally use 80 (http) and 443 (https). Other doors often lead to internal services.",
  "URL fragments are not allowed.":
    "The part after # is only for the browser (it jumps to a spot on the page). It is never sent to a server, so it has no place in a target.",
  "Invalid or numeric top-level domain.":
    "The ending of a real domain is letters (.com, .ke). Tricks like 0x7f.0.0.1 disguise an IP address as a name.",
  "A fully qualified public domain is required.":
    "A public website needs a full name with a dot, like example.com.",
  "Invalid domain name.":
    "Domain names use letters, digits and hyphens only, in pieces separated by dots.",
  "A website URL is required.":
    "The box was empty. The API refuses to guess what you meant.",
  "The URL must contain a hostname.":
    "After http:// there must be a website name, such as example.com.",
  "URL cannot contain whitespace or control characters.":
    "Spaces and hidden characters are a common way to smuggle in a different address.",
  "Invalid URL format or port.":
    "The address could not be read. Check the shape: https://name.com and, if you add a port, only a number after a colon.",
  "Domain name is too long.":
    "A domain name can be at most 253 characters. Longer names are almost always an attack or a mistake.",
  "URL cannot contain backslashes.":
    "Web addresses use forward slashes (/). Backslashes are treated differently by different software, which can be abused.",
};


/* --------------------------------------------------------------------------
   3. IS THE API RUNNING?   (a second, simpler example of calling the API)
   GET /health answers {"status": "healthy"} when the server is up.
   -------------------------------------------------------------------------- */
async function checkApiHealth() {
  try {
    // fetch(...) sends a request. "await" means: wait here until the answer arrives.
    const response = await fetch("/health");
    const data = await response.json();               // turn the JSON text into an object
    if (response.ok && data.status === "healthy") {
      setPill("online", "API online");
      return true;
    }
  } catch (err) {
    // fetch throws an error when the server cannot be reached at all.
  }
  setPill("offline", "API offline");
  return false;
}

function setPill(kind, text) {
  statusPill.className = "pill pill-" + kind;         // picks the colour in style.css
  statusPill.textContent = text;
}


/* --------------------------------------------------------------------------
   4. THE 4-STEP JOURNEY DISPLAY
   Colours the boxes at the top so students can SEE the order of events.
   state is one of:  "active" (happening now), "done", "failed", or "" (reset)
   -------------------------------------------------------------------------- */
function setStep(number, state) {
  const box = steps[number - 1];                      // lists start counting at 0
  box.classList.remove("active", "done", "failed");
  if (state) box.classList.add(state);
}

function resetSteps() {
  [1, 2, 3, 4].forEach(n => setStep(n, ""));
}

// Wait a moment so the colour change is visible. Skipped if the user asked
// their computer to reduce motion.
const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
function pause(ms) {
  return new Promise(resolve => setTimeout(resolve, reduceMotion ? 0 : ms));
}


/* --------------------------------------------------------------------------
   5. ASK THE API TO CHECK A URL      <-- THE MOST IMPORTANT FUNCTION
   Sends  POST /api/v1/validate  with a small piece of JSON:  {"url": "..."}
   Returns an object describing what came back.
   -------------------------------------------------------------------------- */
async function sendToApi(url) {
  // JSON is text that both JavaScript and Python understand.
  const payload = { url: url };

  // Show the request on the page BEFORE sending, so students see what leaves.
  showRequest(payload);

  const response = await fetch(VALIDATE_PATH, {
    method: "POST",                                    // POST = "here is some data for you"
    headers: { "Content-Type": "application/json" },   // tells the API the body is JSON
    body: JSON.stringify(payload),                     // object -> JSON text
  });

  // The API always answers with JSON, even for errors.
  const data = await response.json();
  return { status: response.status, ok: response.ok, data: data };
}


/* --------------------------------------------------------------------------
   6. SHOW THE ANSWER ON THE PAGE
   The API uses HTTP status codes to say what happened:
       200 = accepted        422 = "I understood, but the data is not allowed"
   -------------------------------------------------------------------------- */
function showResult(kind, verdict, lines) {
  resultBox.className = "result result-" + kind;       // ok / bad / warn -> colour
  resultBox.replaceChildren();                         // empty the box first

  const heading = document.createElement("p");
  heading.className = "verdict";
  heading.textContent = verdict;
  resultBox.appendChild(heading);

  // lines is a list of [cssClass, text] pairs, each becomes one paragraph.
  for (const [cssClass, text] of lines) {
    const p = document.createElement("p");
    if (cssClass) p.className = cssClass;
    p.textContent = text;
    resultBox.appendChild(p);
  }
}

// Pull the human-readable reason out of the API's 422 error body.
// A 422 body looks like:
//   { "detail": [ { "loc": ["body","url"], "msg": "Value error, Only HTTP ...", "type": "value_error" } ] }
function reasonFrom(data) {
  if (data && Array.isArray(data.detail) && data.detail.length > 0) {
    // Pydantic starts our own messages with "Value error, " - remove it.
    return String(data.detail[0].msg).replace(/^Value error,\s*/, "");
  }
  return "The API rejected this URL.";
}


/* --------------------------------------------------------------------------
   7. SHOW THE RAW REQUEST AND RESPONSE ("behind the scenes")
   JSON.stringify(obj, null, 2) turns an object back into text, with 2-space
   indentation so it is easy to read.
   -------------------------------------------------------------------------- */
function showRequest(payload) {
  reqBox.textContent =
    "POST " + VALIDATE_PATH + "\n" +
    "Content-Type: application/json\n\n" +
    JSON.stringify(payload, null, 2);
  resBox.textContent = "Waiting for the API...";
}

const STATUS_WORDS = { 200: "OK - accepted", 422: "Unprocessable - rejected by a rule" };

function showResponse(status, data) {
  const words = STATUS_WORDS[status] || "";
  resBox.textContent = "HTTP " + status + (words ? "  (" + words + ")" : "") + "\n\n" +
                       JSON.stringify(data, null, 2);
}


/* --------------------------------------------------------------------------
   8. KEEP A HISTORY LIST   (only in this page's memory; refresh = cleared)
   -------------------------------------------------------------------------- */
const history = [];

function addHistory(url, accepted) {
  history.unshift({ url: url, accepted: accepted });   // unshift = add at the START (newest first)
  if (history.length > 10) history.pop();              // keep only the last 10

  historyEl.replaceChildren();
  for (const item of history) {
    const li = document.createElement("li");

    const badge = document.createElement("span");
    badge.className = "badge " + (item.accepted ? "ok" : "bad");
    badge.textContent = item.accepted ? "ACCEPTED" : "REJECTED";

    const url = document.createElement("span");
    url.className = "url";
    url.textContent = item.url;                        // textContent = safe, never runs as code

    li.append(badge, url);
    historyEl.appendChild(li);
  }
}


/* --------------------------------------------------------------------------
   9. CONNECT EVERYTHING: what happens when the user presses "Check"
   This is the whole story of one click, in order.
   -------------------------------------------------------------------------- */
async function runCheck(url) {
  checkBtn.disabled = true;                            // stop double-clicks while waiting
  resetSteps();

  // STEP 1 - the user typed a URL.
  setStep(1, "done");
  await pause(250);

  // STEP 2 - the browser sends the request.
  setStep(2, "active");
  let answer;
  try {
    answer = await sendToApi(url);
  } catch (err) {
    // The request never got an answer: the server is probably not running.
    setStep(2, "failed");
    setPill("offline", "API offline");
    reqBox.textContent += "\n\n(no answer)";
    resBox.textContent = "No response. The browser could not reach the API.";
    showResult("warn", "Could not reach the API", [
      ["", "Is the server running? In your terminal, from the webGuardian folder, start it with:"],
      ["lesson", "python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000"],
    ]);
    checkBtn.disabled = false;
    return;
  }
  setStep(2, "done");
  setPill("online", "API online");

  // STEP 3 - the API has decided (its answer is here).
  setStep(3, "active");
  showResponse(answer.status, answer.data);
  await pause(300);
  setStep(3, "done");

  // STEP 4 - show the answer in plain words.
  setStep(4, "active");
  if (answer.status === 200) {
    showResult("ok", "Accepted", [
      ["why", "This URL passed every rule."],
      ["lesson", "Nothing was scanned and no website was contacted. The URL checker only checks that the address is a safe target."],
    ]);
    addHistory(url, true);
  } else if (answer.status === 422) {
    const reason = reasonFrom(answer.data);
    const lines = [["why", "Rule broken: " + reason]];
    if (LESSONS[reason]) lines.push(["lesson", "Why: " + LESSONS[reason]]);
    showResult("bad", "Rejected", lines);
    addHistory(url, false);
  } else {
    // Any other status code is unexpected for this endpoint.
    showResult("warn", "Unexpected answer (HTTP " + answer.status + ")", [
      ["lesson", "Look at the response box on the right and at the terminal where the server is running."],
    ]);
  }
  await pause(200);
  setStep(4, "done");
  checkBtn.disabled = false;
}

// When the form is submitted (Check button OR pressing Enter in the box):
form.addEventListener("submit", function (event) {
  event.preventDefault();          // stop the browser reloading the page (its default behaviour)
  runCheck(urlInput.value);        // send exactly what was typed. The API trims and judges it.
});

// Example buttons: one listener on the parent catches clicks on any button inside it.
examples.addEventListener("click", function (event) {
  const button = event.target.closest("button[data-url]");
  if (!button) return;
  urlInput.value = button.dataset.url;     // data-url="..." in the HTML
  runCheck(button.dataset.url);
});


/* --------------------------------------------------------------------------
   10. START-UP
   -------------------------------------------------------------------------- */
checkApiHealth();                           // fill in the API status badge
urlInput.focus();                           // put the cursor in the box
