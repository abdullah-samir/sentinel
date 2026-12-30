/* Sentinel - the page-wide scan indicator.
 *
 * Polls /api/status (a few hundred bytes) while the tab is visible, so that every
 * page notices when a scan starts, is being stopped, or has ended, without a
 * reload. Pages that show the run list listen for the "sentinel:status" event.
 *
 * It also shows the bar for an attack, a disturbed radio or an alarm of the Tripwire
 * (#radio-alarm).
 *
 * Works on what base.html rendered (#live-indicator); without JavaScript that
 * markup is still a correct, if static, link + Stop form.
 */
(function () {
  "use strict";
  var box = document.getElementById("live-indicator");
  if (!box) return;
  var hiddenHere = box.hasAttribute("data-hide");      // the live page has its own
  var $ = function (id) { return document.getElementById(id); };
  var title = $("li-title"), elapsed = $("li-elapsed"), what = $("li-what"),
      note = $("li-note"), link = $("li-link"), form = $("li-stop");
  var run = box.getAttribute("data-run") || "";
  var ended = false;
  var seconds, toldAt;       // how long the scan has run, and when the server said so

  function text(el, t) { if (el && el.textContent !== t) el.textContent = t; }

  function told(elapsedSeconds) {
    seconds = parseFloat(elapsedSeconds);          // NaN: the scan did not say
    toldAt = performance.now();
  }

  /* Counts on from there: the time of day of the appliance and of this device differ. */
  function tick() {
    if (!run || ended || isNaN(seconds)) return;
    var s = Math.floor(seconds + (performance.now() - toldAt) / 1000);
    var h = Math.floor(s / 3600), m = Math.floor(s / 60) % 60;
    text(elapsed, "· " + (h ? h + "h " : "") + (h || m ? m + "m " : "") + (s % 60) + "s");
  }

  function show(on) {
    box.hidden = !on || hiddenHere;
    document.body.classList.toggle("has-live", !box.hidden);
  }

  /* A scan started from the front panel or the command line has no id here: it is
   * shown and can be stopped, but there is no live view of it. */
  var OUTSIDE = "outside";
  function address() { return run === OUTSIDE ? "/runs" : "/run/" + encodeURIComponent(run) + "/live"; }

  function apply(active) {
    if (active) {
      // over an open terminal it would cover the line somebody is typing on
      if (!run && box.hasAttribute("data-stay-hidden")) return;
      run = active.run_id || OUTSIDE; ended = false; told(active.elapsed);
      text(title, active.stop_requested ? "Stopping" : "Scan running");
      text(what, active.title + (active.target ? " → " + active.target : ""));
      text(note, active.stop_requested ? "Ends as soon as the current task lets go."
        : run === OUTSIDE ? "Started outside the dashboard." : "");
      text(link, run === OUTSIDE ? "All runs" : "Live view");
      link.href = address();
      if (form) form.hidden = !!active.stop_requested;
      show(true); tick();
    } else if (run && !ended) {
      ended = true;
      text(title, "Scan ended"); text(note, ""); text(elapsed, "");
      text(link, run === OUTSIDE ? "All runs" : "Open report");
      // its live address leads on to the report, or says why there is none
      link.href = address();
      if (form) form.hidden = true;
      freeStartButtons();
    }
  }

  /* A page rendered during the scan has its Start button disabled. */
  function freeStartButtons() {
    if (box.hasAttribute("data-readonly")) return;
    var bs = document.querySelectorAll('form[action^="/run/"] button[type=submit][disabled]');
    for (var i = 0; i < bs.length; i++) {
      bs[i].disabled = false;
      if (/in progress/i.test(bs[i].textContent)) bs[i].textContent = "Start scan";
    }
  }

  /* The bar for an alarm. Writes only what changed: a screen reader
   * reads every change of it aloud. */
  var bar = $("radio-alarm");
  function clock(at) {
    var d = new Date(at * 1000);
    return isNaN(d) ? "" : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  }
  function when(a) {
    if (!a.since) return "";
    if (a.until === a.since) return "at " + clock(a.since);
    return a.until ? "from " + clock(a.since) + " to " + clock(a.until) : "since " + clock(a.since);
  }
  function alarm(a) {
    if (!bar) return;
    if (a && a.href === location.pathname) a = null;       // this page shows it itself
    if (a) {
      text(bar.querySelector("[data-title]"), String(a.title || ""));
      text(bar.querySelector("[data-when]"), when(a));
      text(bar.querySelector("[data-more]"), String(a.more || ""));
      var to = bar.querySelector("a");
      bar.classList.toggle("warn", a.look === "warn");
      bar.classList.toggle("err", a.look !== "warn");
      if (/^\/(radio#|radar$|tripwire$)/.test(a.href || "") && to.getAttribute("href") !== a.href) to.href = a.href;
    }
    if (bar.hidden !== !a) bar.hidden = !a;
  }

  var busy = false;
  function poll() {
    if (document.hidden || busy) return;
    busy = true;
    fetch("/api/status", { headers: { "Accept": "application/json" } })
      .then(function (r) {
        if (r.status === 401) { clearInterval(timer); return null; }   // signed out
        return r.ok ? r.json() : null;
      })
      .then(function (d) {
        busy = false;
        if (!d) return;
        apply(d.active);
        alarm(d.radio || null);
        document.dispatchEvent(new CustomEvent("sentinel:status", { detail: d }));
      })
      .catch(function () { busy = false; });
  }

  if (form) form.addEventListener("submit", function (e) {
    e.preventDefault();
    if (!window.confirm("Stop the running scan? What it found so far is kept.")) return;
    var btn = form.querySelector("button");
    if (btn) btn.disabled = true;
    text(title, "Stopping"); text(note, "Asking the scan to stop…");
    fetch("/scan/stop", { method: "POST", headers: { "Accept": "application/json" },
                          body: new URLSearchParams(new FormData(form)) })
      .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(function (d) { if (btn) btn.disabled = false; apply(d.active); })
      .catch(function () {
        if (btn) btn.disabled = false;
        text(title, "Scan running"); text(note, "The stop request did not get through. Try again.");
      });
  });

  if (bar && !bar.hidden) {                        // the times of the first picture
    text(bar.querySelector("[data-when]"), when({
      since: +bar.getAttribute("data-since"), until: +bar.getAttribute("data-until") }));
  }
  told(box.getAttribute("data-elapsed"));
  show(!!run);
  tick();
  setInterval(tick, 1000);
  var timer = setInterval(poll, 8000);
  document.addEventListener("visibilitychange", poll);
  window.addEventListener("pageshow", function (e) { if (e.persisted) poll(); });
})();
