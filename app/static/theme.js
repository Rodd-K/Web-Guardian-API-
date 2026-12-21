/* ==========================================================================
   webGuardian THEME SWITCH - Auto / Light / Dark (JavaScript).

   Auto  = follow the computer's own setting (the CSS does this by itself
           with prefers-color-scheme, so it even changes live when the
           computer switches between day and night).
   Light / Dark = the user's choice, remembered in this browser.

   Loaded in <head> (before the page is drawn) so the saved theme is applied
   immediately and the page never flashes the wrong colours.
   Only the word "light" or "dark" is stored. Nothing else, nothing secret.
   ========================================================================== */
(function () {
  "use strict";
  var KEY = "webguardian-theme";
  var root = document.documentElement;

  function readSaved() {
    try {
      var v = window.localStorage.getItem(KEY);
      return v === "light" || v === "dark" ? v : "auto";
    } catch (e) { return "auto"; }          // storage blocked: just use Auto
  }
  function save(choice) {
    try {
      if (choice === "auto") window.localStorage.removeItem(KEY);
      else window.localStorage.setItem(KEY, choice);
    } catch (e) { /* not saved, still works for this visit */ }
  }
  function apply(choice) {
    if (choice === "light" || choice === "dark") root.setAttribute("data-theme", choice);
    else root.removeAttribute("data-theme");
  }
  function mark(choice) {
    document.querySelectorAll("[data-theme-choice]").forEach(function (b) {
      b.setAttribute("aria-pressed", String(b.getAttribute("data-theme-choice") === choice));
    });
  }

  apply(readSaved());                        // runs immediately, before the page is painted

  document.addEventListener("DOMContentLoaded", function () {
    mark(readSaved());
    document.querySelectorAll("[data-theme-choice]").forEach(function (b) {
      b.addEventListener("click", function () {
        var choice = b.getAttribute("data-theme-choice");
        apply(choice); save(choice); mark(choice);
      });
    });
  });
})();
