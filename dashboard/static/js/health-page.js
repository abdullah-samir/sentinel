/* Health page: the four meters follow the appliance while the page is looked at. */
(function () {
  "use strict";
  var box = document.getElementById("meters");
  if (!box) return;

  function show(key, m) {
    var card = box.querySelector('[data-meter="' + key + '"]');
    if (!card || !m) return;
    card.querySelector(".n").textContent = m.value;
    card.querySelector("p").textContent = m.note;
    var bar = card.querySelector(".bar");
    bar.dataset.level = m.level;
    bar.setAttribute("aria-valuenow", m.pct);
    bar.firstElementChild.style.width = m.pct + "%";
  }

  function refresh() {
    if (document.hidden) return;
    fetch("/api/health/meters", { headers: { Accept: "application/json" } })
      .then(function (r) {
        if (r.status === 401) clearInterval(timer);          // signed out meanwhile
        return r.ok ? r.json() : {};
      })
      .then(function (all) { Object.keys(all).forEach(function (k) { show(k, all[k]); }); })
      .catch(function () { /* the appliance is busy or away: keep the last values */ });
  }

  var timer = setInterval(refresh, 5000);
  document.addEventListener("visibilitychange", refresh);
})();

/* The sections "Downloaded data" and "Tools". The server writes them (_updates.html); this asks
   for them again, soon while something runs and seldom otherwise, and replaces what has changed.
   Without it the page shows the same, and reloads itself while something runs. */
(function () {
  "use strict";
  var box = document.getElementById("updates");
  if (!box || !window.DOMParser) return;
  var EVERY = { reading: 1500, job: 2000, "": 30000 };        // milliseconds, by data-busy
  var known = {}, timer = null, asking = false, again = false, over = false;

  function each(list, fn) { Array.prototype.forEach.call(list, fn); }
  function parts(root) { return root.querySelectorAll("[data-part]"); }

  /* --- seconds since a job began: they count on between two answers ------ */
  function tellAge(part) {
    var age = part.getAttribute("data-elapsed"), out = part.querySelector(".elapsed");
    part.began = age === null ? null : performance.now() - parseFloat(age) * 1000;
    if (out) tick(part, out);
  }
  function tick(part, out) {
    if (part.began === null || isNaN(part.began)) return;
    var s = Math.floor((performance.now() - part.began) / 1000), m = Math.floor(s / 60);
    out.textContent = " · " + (m >= 60 ? Math.floor(m / 60) + "h " + m % 60 + "m" :
      (m ? m + "m " : "") + s % 60 + "s");
  }

  /* --- a part with other content ----------------------------------------- */
  function replace(old, fresh) {
    var folds = {}, scrolled = {}, at = document.activeElement;
    at = at && old.contains(at) ? at.id : "";
    each(old.querySelectorAll("details[id]"), function (d) {      // opened or closed by hand
      if (d.open !== (d.getAttribute("data-open") === "1")) folds[d.id] = d.open;
    });
    each(old.querySelectorAll("pre[id]"), function (p) {
      scrolled[p.id] = p.scrollTop + p.clientHeight >= p.scrollHeight - 8 ? -1 : p.scrollTop;
    });
    old.innerHTML = fresh;
    each(old.querySelectorAll("details[id]"), function (d) {
      if (d.id in folds) d.open = folds[d.id];
    });
    each(old.querySelectorAll("pre[id]"), function (p) {
      if (p.id in scrolled) p.scrollTop = scrolled[p.id] < 0 ? p.scrollHeight : scrolled[p.id];
    });
    at = at && document.getElementById(at);
    if (at) at.focus({ preventScroll: true });
  }

  function show(html) {
    var fresh = new DOMParser().parseFromString(html, "text/html");
    var root = fresh.getElementById("updates");
    if (!root) return;
    box.setAttribute("data-busy", root.getAttribute("data-busy"));
    each(parts(root), function (p) {
      var old = document.getElementById(p.id), age = p.getAttribute("data-elapsed");
      if (!old) return;
      if (age === null) old.removeAttribute("data-elapsed"); else old.setAttribute("data-elapsed", age);
      if (known[p.id] !== p.innerHTML) replace(old, known[p.id] = p.innerHTML);
      tellAge(old);
    });
    if (window.SentinelUI) window.SentinelUI.refresh();           // the times, tap to copy
  }

  /* --- asking ------------------------------------------------------------- */
  function later() {
    clearTimeout(timer);
    if (!over) timer = setTimeout(ask, EVERY[box.getAttribute("data-busy") || ""] || 30000);
  }
  function ask() {
    if (document.hidden) return;                                  // goes on when it is looked at
    if (over) return;
    if (asking) { again = true; return; }                         // that answer may be too old
    asking = true;
    fetch("/api/health/updates")
      .then(function (r) {
        if (r.status === 401) over = true;                        // signed out meanwhile
        return r.ok ? r.text() : "";
      })
      .then(function (html) { if (html) show(html); })
      .catch(function () { /* the appliance is busy or away: keep what is shown */ })
      .then(function () {
        asking = false;
        if (again) { again = false; ask(); } else later();
      });
  }

  /* --- the buttons --------------------------------------------------------- */
  box.addEventListener("submit", function (e) {
    var form = e.target, button = form.querySelector("button");
    var said = form.closest("[data-section]").querySelector(".said");
    function say(text, bad) {
      said.textContent = text; said.hidden = !text; said.classList.toggle("bad", !!bad);
    }
    e.preventDefault();
    if (form.dataset.confirm && !window.confirm(form.dataset.confirm)) return;
    button.disabled = true;
    say("Starting …");
    fetch(form.action, { method: "POST", headers: { Accept: "application/json" },
                         body: new URLSearchParams(new FormData(form)) })
      .then(function (r) { return r.json(); })
      .then(function (d) { button.disabled = false; say(d.ok ? "" : d.message, !d.ok); ask(); })
      .catch(function () {
        button.disabled = false;
        say("That did not get through. Look again in a moment, and try it once more.", true);
      });
  });

  each(parts(box), function (p) { known[p.id] = p.innerHTML; tellAge(p); });
  setInterval(function () {
    each(box.querySelectorAll(".elapsed"), function (out) { tick(out.closest("[data-part]"), out); });
  }, 1000);
  document.addEventListener("visibilitychange", ask);
  // A scan that starts or ends changes what may be updated.
  var scanning = null;
  document.addEventListener("sentinel:status", function (e) {
    var now = !!e.detail.active;
    if (scanning !== null && now !== scanning) ask();
    scanning = now;
  });
  later();
})();
