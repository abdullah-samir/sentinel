/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   "Save a time span" on the page Radar: somebody drags over the strip, presses one of the buttons, types two
   times or taps a movement, reads what is in that time, and saves it under a name. The box builds the record
   (core/radio/motion_record.py); here only two times are chosen and sent. "From now on" asks for a record that the
   box ends and saves by itself.

   Everything between the two grips is the span. With `follows` it ends at this moment and goes on with it. */
(function () {
  "use strict";
  var R = window.Radio, L = window.RadarLog;
  var RUNS = ["begins", "still", "moving", "unsure", "paused"], MOST = 86400, LEAST = 10, AROUND = 60;         /* seconds: a record; before and after a movement */
  if (!R || !L) return;
  /* span: [from, to], epoch seconds; follows: so many seconds until now, "today", or null */
  var el, f = {}, words, v = {}, span = null, follows = null, held = null, counts = 0, later = null, flushed = 0, saving = "", told = "", put = {}, full = false;

  function show(e, yes) { if (e.hidden === !!yes) e.hidden = !yes; }
  function runs() { return RUNS.indexOf(v.now) >= 0; }
  function records() { return v.records && typeof v.records === "object" ? v.records : {}; }
  function open() { return !f.save.hidden; }
  function strip() { return window.RadarStrip; }
  function midnight() { var d = new Date(1000 * L.now()); d.setHours(0, 0, 0, 0); return d.getTime() / 1000; }

  /* --- which time ------------------------------------------------------------------------------------------- */
  /* From a fixed end to a loose one, in the right order, not longer than a record may be and not in the future */
  function between(fixed, loose) {
    var now = Math.ceil(L.now()), far = Math.max(-MOST, Math.min(MOST, Math.min(now, loose) - fixed));
    full = Math.abs(loose - fixed) > MOST;
    if (Math.abs(far) < LEAST) far = far < 0 || fixed + LEAST > now ? -LEAST : LEAST;
    return far < 0 ? [fixed + far, fixed] : [fixed, fixed + far];
  }
  function set(from, to, still) {                /* still: it is being dragged, nothing is asked for yet */
    span = [Math.round(from), Math.round(to)];
    place(); say(still); if (!still) count();
  }
  function follow(what) {
    var now = Math.ceil(L.now());
    follows = what; full = false;
    set(what === "today" ? Math.min(now - LEAST, Math.max(midnight(), now - MOST)) : now - what, now);
    strip().reveal(span[0], span[1]);
  }
  function choose(from, to) {                    /* a movement of the list or of the strip */
    follows = null; full = false; start();
    set(from, Math.min(to, Math.ceil(L.now()))); strip().reveal(span[0], span[1]);
  }

  /* --- on the strip -------------------------------------------------------------------------------------------- */
  function style(e, what, value) { var k = e.dataset.mo + what; if (put[k] !== value) { put[k] = value; e.style[what] = value; } }
  function place() {
    if (!f.mark || !strip()) return;
    var w = strip().view(), long = w[1] - w[0], on = open() && !!span, a, b, edge = 4000 / Math.max(1, f.mark.clientWidth);         /* a grip stands beside the span, at the edge of the strip in it */
    show(f.mark, open() || strip().longer());
    if (on) { a = 100 * (span[0] - w[0]) / long; b = 100 * (span[1] - w[0]) / long; }
    on = on && b > 0 && a < 100;
    [f["mark-in"], f["mark-from"], f["mark-to"]].forEach(function (e) { show(e, on); });
    if (!on) return;
    style(f["mark-in"], "left", Math.max(0, a).toFixed(2) + "%"); style(f["mark-in"], "right", Math.max(0, 100 - b).toFixed(2) + "%");
    [["mark-from", a, span[0]], ["mark-to", b, span[1]]].forEach(function (g) {
      var e = f[g[0]], said = L.when(g[2], true);
      style(e, "left", Math.max(0, Math.min(100, g[1])).toFixed(2) + "%");
      e.classList.toggle("is-in", g[0] === "mark-from" ? a < edge : b > 100 - edge);
      if (e.getAttribute("aria-valuetext") !== said) { e.setAttribute("aria-valuetext", said); e.setAttribute("aria-valuenow", String(Math.round(g[2]))); e.setAttribute("aria-valuemin", String(Math.round(w[0]))); e.setAttribute("aria-valuemax", String(Math.round(w[1]))); }
    });
  }
  function time(e) {                             /* where the finger is, in round seconds or minutes */
    var r = f.mark.getBoundingClientRect(), w = strip().view(), one = strip().step();
    return Math.round((w[0] + Math.max(0, Math.min(1, (e.clientX - r.left) / Math.max(1, r.width))) * (w[1] - w[0])) / one) * one;
  }
  function down(e) {
    if (e.button > 0) return;
    var grip = e.target === f["mark-from"] ? 1 : e.target === f["mark-to"] ? 0 : null;                  /* the other end stays where it is */
    held = { x: e.clientX, fixed: grip === null ? time(e) : span[grip], far: false, grip: grip !== null, before: [span, follows] };
    try { f.mark.setPointerCapture(e.pointerId); } catch (x) { /* it has gone already */ }
  }
  function move(e) {
    if (!held) { if (e.pointerType === "mouse" && strip().longer()) strip().read(time(e)); return; }
    if (!held.far && Math.abs(e.clientX - held.x) < 8) return;                                        /* a tap, or a finger that moves the page */
    if (!held.far) { held.far = true; follows = null; start(); }
    var now = between(held.fixed, time(e)); set(now[0], now[1], true);
  }
  function up(e) {
    var h = held, found;
    held = null;
    if (!h) return;
    if (h.far) { count(); tell(); return; }
    if (h.grip || !strip().longer()) return;
    strip().read(time(e)); found = strip().near(time(e));
    if (found) choose(found.at - AROUND, found.at + found.lasts + AROUND);
  }
  function cancel() {                            /* the browser moves the page instead */
    var h = held;
    held = null;
    if (h && h.far) { span = h.before[0]; follows = h.before[1]; if (span) set(span[0], span[1]); }
  }
  function key(e) {
    var one = strip().step(), by = { ArrowLeft: -1, ArrowRight: 1, ArrowDown: -1, ArrowUp: 1, PageUp: -10, PageDown: 10 }[e.key], first = e.target === f["mark-from"], now;
    if (!by) return;
    e.preventDefault(); follows = null; now = between(span[first ? 1 : 0], span[first ? 0 : 1] + by * one * (one > 1 ? 1 : 5)); set(now[0], now[1]);
  }

  /* --- in words -------------------------------------------------------------------------------------------------- */
  function typed(at) {                           /* as a field for date and time wants it: the clock on the wall */
    var d = new Date(1000 * at), two = function (n) { return (n < 10 ? "0" : "") + n; };
    return d.getFullYear() + "-" + two(d.getMonth() + 1) + "-" + two(d.getDate()) + "T" + two(d.getHours()) + ":" + two(d.getMinutes());
  }
  function field(e, at) { var now = typed(at); if (e.value !== now && document.activeElement !== e) e.value = now; }
  function press(all, yes) { R.each(all, function (b) { var is = String(yes(b)); if (b.getAttribute("aria-pressed") !== is) b.setAttribute("aria-pressed", is); }); }
  function say(still) {
    if (!span) return;
    field(f["span-from"], span[0]); field(f["span-to"], span[1]);
    R.text(f["span-long"], L.lasted(span[1] - span[0]));
    press(f.lasts.children, function (b) { return String(follows) === b.dataset.last; });
    R.text(f["span-when"], L.span(span[0], span[1], span[1] - span[0] < 3600));
    if (still) R.text(f["span-say"], full ? words.full + "." : "");
  }
  function count() {                             /* what is in it: asked of the box, a moment after the last change */
    var me = ++counts;
    clearTimeout(later);
    later = setTimeout(function () {
      var from = span[0], to = span[1], fresh = runs() && L.now() - flushed > AROUND && to > flushed;
      if (fresh) flushed = L.now();
      (fresh ? R.ask("motion", "record_flush", {}, true) : Promise.resolve()).then(function () { return L.ask(from, to, Math.min(600, to - from)); }).then(function (a) {
        if (me !== counts || !open()) return;
        var n = a ? a.events.length : 0, known = a ? L.measured(a) : 0;
        R.text(f["span-say"], !a ? words.lost : !/[^-]/.test(a.slots) ? words.nothing :
          words[a.more ? "events_more" : n === 1 ? "event" : "events"].replace("{n}", n) + ", " + words.measured.replace("{t}", L.lasted(known)) + (full ? ". " + words.full + "." : ""));
      });
    }, 350);
  }
  function read() {                              /* typed by hand */
    var from = new Date(f["span-from"].value).getTime() / 1000, to = new Date(f["span-to"].value).getTime() / 1000, now = Math.ceil(L.now());
    counts += 1; follows = null; press(f.lasts.children, function () { return false; });
    if (to > now && to < now + 120) to = now;
    var odd = !(from > 0 && to > 0) ? words.typed : to <= from ? words.order : from >= now ? words.future : "";
    f["save-go"].disabled = !!odd;
    if (odd) { R.text(f["span-long"], ""); R.text(f["span-when"], ""); R.text(f["span-say"], odd); return; }
    full = to - from > MOST; set(from, Math.min(now, to, from + MOST)); strip().reveal(span[0], span[1]);
  }

  /* --- opening, saving ------------------------------------------------------------------------------------------- */
  function start() {
    if (open()) { if (!held) tell(); return; }
    show(f.save, true); show(f["save-open"], false); show(f["save-done"], false); f["save-go"].disabled = false; f.strip.classList.toggle("is-choosing", true);
    if (window.RadarTime) window.RadarTime.now();
    place();
    if (!held) tell();
  }
  function tell() { el.dispatchEvent(new CustomEvent("saving")); }          /* drawer.js brings the form in sight, but not under a finger that still drags */
  function close() {
    var inside = f.save.contains(document.activeElement);
    show(f.save, false); show(f["save-open"], true); span = follows = null; counts += 1; full = false; f.strip.classList.toggle("is-choosing", false); place();
    if (inside) f["save-open"].focus();
  }
  function save(from, to, name) {                /* true when the box has begun */
    return R.ask("motion", "record_save", { from: Math.floor(from), to: Math.min(Math.ceil(to), Math.ceil(L.now())), name: name }).then(function (a) {
      if (a.ok) { saving = String(a.data.id || ""); told = ""; done(); } else R.text(f["span-say"], a.words);
      return a.ok;
    });
  }
  function done() {                              /* "It is being saved", then the way there */
    var is = (Array.isArray(records().saved) ? records().saved : []).filter(function (r) { return r && r.id === saving; })[0];
    show(f["save-done"], saving);
    if (!saving) return;
    R.text(f["done-words"], is ? words.saved : words.saving); show(f["done-go"], is);
    if (is) f["done-go"].href = "/radar/record/" + encodeURIComponent(saving);
  }
  function plan(seconds, button) {
    button.disabled = true;
    R.ask("motion", "record_plan", { seconds: seconds, name: f["save-name"].value.trim() }).then(function (a) { button.disabled = false; if (a.ok) { f["save-name"].value = ""; close(); } });
  }
  function planned() {
    var p = records().plan, on = !!p && typeof p.to === "number", left = on ? Math.max(0, p.to - L.now()) : 0;
    show(f.plan, on); show(f.next, !on && runs()); show(f["next-off"], !on && !runs());
    if (on) R.text(f["plan-words"], L.fill(words[p.name ? "plan_name" : "plan"], { until: L.when(p.to), left: L.lasted(left < 90 ? left : 60 * Math.ceil(left / 60)), name: String(p.name || "") }));
  }
  function stop(button, args) { button.disabled = true; R.ask("motion", "record_cancel", args).then(function (a) { button.disabled = false; if (a.ok && a.data.id) { saving = String(a.data.id); done(); } }); }

  R.part("motion", {
    init: function (section) {
      el = section;
      R.each(el.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.save || !strip()) { el = null; return; }
      words = JSON.parse(f.top.dataset.words).strip;
      f["save-open"].addEventListener("click", function () { start(); follow({ 600: 600, 3600: 3600 }[Math.round(strip().view()[1] - strip().view()[0])] || 3600); });
      f["save-close"].addEventListener("click", close);
      R.each(f.lasts.children, function (b) { b.addEventListener("click", function () { follow(b.dataset.last === "today" ? "today" : Number(b.dataset.last)); }); });
      R.each(f.nexts.children, function (b) { b.addEventListener("click", function () { plan(Number(b.dataset.next), b); }); });
      f["span-from"].addEventListener("change", read); f["span-to"].addEventListener("change", read);
      f.save.addEventListener("submit", function (e) {
        e.preventDefault();
        if (!span) return;
        if (follows) follow(follows);
        f["save-go"].disabled = true;
        save(span[0], span[1], f["save-name"].value.trim()).then(function (ok) { f["save-go"].disabled = false; if (ok) { f["save-name"].value = ""; close(); } });
      });
      f["plan-save"].addEventListener("click", function () { stop(f["plan-save"], { save: true }); });
      f["plan-drop"].addEventListener("click", function () { stop(f["plan-drop"], {}); });
      f.mark.addEventListener("pointerdown", down); f.mark.addEventListener("pointermove", move);
      f.mark.addEventListener("pointerup", up); f.mark.addEventListener("pointercancel", cancel);
      f.mark.addEventListener("pointerleave", function () { if (!held && strip().longer()) strip().read(null); });
      f["mark-from"].addEventListener("keydown", key); f["mark-to"].addEventListener("keydown", key);
      el.addEventListener("strip", place);
      window.RadarSpan = { choose: choose, save: function (at, lasts) { return save(at - AROUND, at + lasts + AROUND, ""); } };
      setInterval(function () {                  /* the strip moves on, and so does what follows it */
        if (document.hidden || !el || f.past.hidden) return;
        planned();
        if (!open() || held) return;
        if (follows && span) { var now = Math.ceil(L.now()), long = span[1] - span[0]; span = [follows === "today" ? span[0] : now - long, now]; say(); }
        place();
      }, 1000);
    },
    view: function (view) {
      if (!el) return;
      v = view;
      var now = JSON.stringify([records().plan, records().saved, runs()]);
      if (now === told) return;
      told = now; planned(); done(); place();
    }
  });
})();
