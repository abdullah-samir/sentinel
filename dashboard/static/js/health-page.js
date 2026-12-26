/* Health page: the meters follow the appliance while the page is looked at. That of the sensor
   board is there only while the board tells its temperature. */
(function () {
  "use strict";
  var box = document.getElementById("meters");
  if (!box) return;

  function show(key, m) {
    var card = box.querySelector('[data-meter="' + key + '"]');
    if (!card) return;
    card.hidden = !m;
    if (!m) return;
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
      .then(function (all) {
        if (all.cpu) all.board = all.board || null;          // an answer without it: not known now
        Object.keys(all).forEach(function (k) { show(k, all[k]); });
      })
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
  var wanted = "";                    // the part where a job that was just started will be seen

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

  /* --- where the keyboard is ------------------------------------------------ */
  function address(el) {              // of an element of a part, to find it in the new content
    var fold = el.tagName === "SUMMARY" ? el.parentNode : null;
    return el.id ? "#" + el.id : fold && fold.id ? "#" + fold.id + ">summary" : "";
  }
  function stay(part, at) {           // else the next Tab would begin at the top of the page
    var el = at && document.querySelector(at);
    if (!el || el.disabled) { el = part; part.tabIndex = -1; }
    el.focus({ preventScroll: true });
  }

  /* --- a part with other content ----------------------------------------- */
  function replace(old, fresh) {
    var folds = {}, scrolled = {}, at = document.activeElement;
    var here = at && old.contains(at);
    at = here && at !== old ? address(at) : "";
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
    if (here) stay(old, at);
  }

  /* --- a job that begins or ends is said once, for who does not see it --- */
  function tell(part, text) {
    if (text === (part.getAttribute("data-tell") || "")) return;
    part.setAttribute("data-tell", text);
    if (text) part.closest("[data-section]").querySelector("[data-tells]").textContent = text;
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
      tell(old, p.getAttribute("data-tell") || "");
      tellAge(old);
    });
    if (wanted) {                                                 // the card may be far away
      var card = document.getElementById(wanted);
      wanted = "";
      card.tabIndex = -1;
      card.focus();
    }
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
    var here = document.activeElement === button;                 // a disabled one loses that
    function release() {
      button.disabled = false;
      if (here && document.activeElement === document.body) button.focus({ preventScroll: true });
    }
    button.disabled = true;
    say("Starting …");
    fetch(form.action, { method: "POST", headers: { Accept: "application/json" },
                         body: new URLSearchParams(new FormData(form)) })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        release();
        say(d.ok ? "" : d.message, !d.ok);
        if (d.ok) {
          wanted = form.dataset.shows;                 // and tell it, if it ends as the last one
          document.getElementById(wanted).setAttribute("data-tell", "");
        }
        ask();
      })
      .catch(function () {
        release();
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
