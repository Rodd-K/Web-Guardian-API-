/* ==========================================================================
   webGuardian API KEY helper (Module 8) - loaded FIRST, before the other scripts.

   When the server runs with WEBGUARDIAN_AUTH=1, every API call needs an API key.
   This tiny file does three jobs so the other scripts do not have to change:
     1. Remember the key you type (in this browser tab only: sessionStorage).
     2. Add the header  X-API-Key: <key>  to every fetch() call to /api/.
     3. Make the download links (HTML / CSV / JSON) work. A plain link cannot carry a
        header, so we fetch the file ourselves and hand it to the browser.

   The key is never written into the page text; the input is type="password".
   ========================================================================== */

"use strict";

(function () {
  const STORE = "webguardian-api-key";
  const box = document.getElementById("key-box");
  const input = document.getElementById("api-key");
  const saveBtn = document.getElementById("api-key-save");
  const note = document.getElementById("api-key-note");

  function getKey() {
    try { return sessionStorage.getItem(STORE) || ""; } catch (e) { return ""; }
  }
  function setKey(value) {
    try { if (value) sessionStorage.setItem(STORE, value); else sessionStorage.removeItem(STORE); } catch (e) { /* private window: key lasts until reload */ }
  }

  // 2. add the header to our own API calls
  const realFetch = window.fetch.bind(window);
  window.fetch = function (resource, options) {
    const url = typeof resource === "string" ? resource : resource.url;
    const key = getKey();
    if (key && url.startsWith("/api/")) {
      options = Object.assign({}, options);
      options.headers = Object.assign({}, options.headers, { "X-API-Key": key });
    }
    return realFetch(resource, options).then(function (response) {
      if (response.status === 401 && url.startsWith("/api/") && !url.startsWith("/api/v1/config")) showBox("The server needs a valid API key.");
      return response;
    });
  };

  function showBox(message) {
    if (!box) return;
    box.hidden = false;
    if (note) note.textContent = message || "";
  }

  // 3. downloads
  document.addEventListener("click", function (event) {
    const link = event.target.closest && event.target.closest('a[href^="/api/"]');
    if (!link || !getKey()) return;
    event.preventDefault();
    realFetch(link.getAttribute("href"), { headers: { "X-API-Key": getKey() } }).then(function (response) {
      if (!response.ok) { showBox("Download refused (HTTP " + response.status + ")."); return null; }
      const disposition = response.headers.get("Content-Disposition") || "";
      const match = /filename="([^"]+)"/.exec(disposition);
      return response.blob().then(function (blob) {
        const address = URL.createObjectURL(blob);
        const temp = document.createElement("a");
        temp.href = address; temp.download = match ? match[1] : "webguardian-report";
        document.body.appendChild(temp); temp.click(); temp.remove();
        setTimeout(function () { URL.revokeObjectURL(address); }, 1000);
      });
    });
  });

  // 1. the key box
  if (saveBtn) {
    saveBtn.addEventListener("click", function () {
      setKey(input.value.trim());
      input.value = "";
      if (note) note.textContent = getKey() ? "Key saved for this tab. Reload the page to use it." : "Key cleared.";
      if (getKey()) setTimeout(function () { location.reload(); }, 400);
    });
  }
  realFetch("/api/v1/config").then(function (r) { return r.json(); }).then(function (config) {
    if (config.auth_required) showBox(getKey() ? "Using the key saved for this tab." : "This server needs an API key.");
  }).catch(function () { /* the other scripts report an unreachable API */ });
})();
