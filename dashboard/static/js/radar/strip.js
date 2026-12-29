/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   How far the page Radar looks back: the last ten minutes live (time.js), or an hour to seven days from what
   the box has noted on its card. The longer ones are there also while the radar is off.

   This file knows which time the strip shows, asks the box for it and paints it. Choosing a part of it is
   in span.js, which calls `show` and `read` here and hears of every other view as "strip". */
(function () {
  "use strict";
  var R = window.Radio, L = window.RadarLog;
  var RUNS = ["begins", "still", "moving", "unsure", "paused"];
  var LIVE = 600, PIECES = { 3600: 360, 21600: 360, 86400: 480, 604800: 504 }, AGAIN = 60000;             /* ms: what is shown up to now is asked for again */
  if (!R || !L) return;
  /* chosen: seconds, 0: nobody chose; end: where the view ends, null: now; turn: only the newest answer counts */
  var el, f = {}, words, v = {}, chosen = 0, end = null, log = null, lost = false, waits = false, turn = 0, asked = 0, told = "";

  function show(e, yes) { if (e && e.hidden === !!yes) e.hidden = !yes; }
  function runs() { return RUNS.indexOf(v.now) >= 0; }
  function kept() { return v.records && typeof v.records === "object" ? v.records : {}; }
  function some() { return typeof kept().since === "number"; }                 /* anything noted at all? */
  function length() { return chosen || (runs() ? LIVE : 86400); }
  function longer() { return length() !== LIVE; }
  function view() { var to = end === null ? L.now() : end; return [to - length(), to]; }

  /* --- asking ------------------------------------------------------------------------------------------- */
  function load(fresh) {                         /* fresh: what is still in the box's memory is written first */
    var long = length(), n = PIECES[long], to = Math.ceil(view()[1] / (long / n)) * (long / n), me = ++turn;
    asked = Date.now(); waits = true; draw();
    return (fresh && runs() ? R.ask("motion", "record_flush", {}, true) : Promise.resolve()).then(function () { return L.ask(to - long, to, n); }).then(function (a) {
      if (me !== turn) return;
      waits = false; lost = !a;
      if (a) log = a;
      draw();
    });
  }
  function choose(long, until) {                 /* `until`: seconds, null: now */
    var before = length();
    chosen = long; end = until;
    if (longer()) { if (before !== long) log = null; if (window.RadarTime) window.RadarTime.now(); load(true); } else { turn += 1; log = null; waits = false; }
    draw(); el.dispatchEvent(new CustomEvent("strip"));
  }
  /* So that this time can be seen and taken hold of: not hidden, not a hair's breadth, not wider than the strip */
  function reveal(from, to) {
    var now = view(), long = to - from, all = Object.keys(PIECES).map(Number), best;
    if (from >= now[0] && to <= now[1] + 2 && long >= length() / 24) return;
    best = all.filter(function (s) { return s >= 1.3 * long; })[0] || all[all.length - 1];
    to = (from + to) / 2 + best / 2;
    choose(best, to >= L.now() ? null : Math.round(to));
  }
  function move(way) {
    var long = length(), to = view()[1] + way * long;
    choose(long, to >= L.now() - 1 ? null : Math.round(to));
  }

  /* --- drawing -------------------------------------------------------------------------------------------- */
  function empty() { return !!log && !/[^-]/.test(log.slots); }
  function draw() {
    if (!el) return;
    var on = longer(), w = view(), s, say, sum;
    show(f.past, runs() || some());
    if (f.past.hidden) return;
    R.each(f.ranges.children, function (b) {
      var is = String(Number(b.dataset.range) === length());
      if (b.getAttribute("aria-pressed") !== is) b.setAttribute("aria-pressed", is);
      if (Number(b.dataset.range) === LIVE && b.disabled !== !runs()) b.disabled = !runs();
    });
    show(f.time, !on); show(f.log, on); show(f.ends, !on); show(f["log-ends"], on);
    if (!on) { show(f["log-say"], false); return; }
    s = L.sheet(f.log); if (s) L.paint(s, w[0], w[1], log);
    say = waits && !log ? words.reading : lost ? words.lost : empty() ? some() ? words.nothing : kept().days ? words.never : words.off : "";
    R.text(f["log-say"], say); show(f["log-say"], say);
    if (f.earlier.disabled !== !(some() && kept().since < w[0])) f.earlier.disabled = !f.earlier.disabled;
    if (f.later.disabled !== (end === null)) f.later.disabled = end === null;
    sum = !log ? words.reading : L.span(w[0], w[1]) + ": " + words[log.more ? "events_more" : log.events.length === 1 ? "event" : "events"].replace("{n}", log.events.length) + ", " + words.measured.replace("{t}", L.lasted(L.measured(log)));
    if (f.log.getAttribute("aria-label") !== sum) f.log.setAttribute("aria-label", sum);
  }

  /* --- what stands at a time, in words below the strip ------------------------------------------------------- */
  function near(at) {                            /* the movement there, or within a finger's width */
    var most = 14 * length() / Math.max(1, f.log.clientWidth), best = null;
    (log ? log.events : []).forEach(function (e) {
      var far = Math.max(e.at - at, at - e.at - e.lasts, 0);
      if (far <= most) { best = e; most = far - .001; }
    });
    return best;
  }
  function about(e) {
    return [L.when(e.at, true), e.on ? words.goes : L.lasted(e.lasts), words.speed[e.speed] || "", e.lines.length ? words.near.replace("{to}", e.lines.slice(0, 2).join(", ")) : ""].filter(Boolean).join(", ");
  }
  function read(at) {                            /* null: nobody points any more */
    var e = at === null ? null : near(at), c = L.letter(log, at === null ? 0 : at), n = "abcdefghi".indexOf(c.toLowerCase()) + 1;
    R.text(f["log-read"], at === null || !log ? words.hint : e ? about(e) : L.when(at) + ": " + (n ? words.moved : c === "s" ? words.quiet : c === "p" ? words.paused : words.gap));
  }

  R.part("motion", {
    init: function (section) {
      el = section;
      R.each(el.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.strip) { el = null; return; }
      words = JSON.parse(f.top.dataset.words); words = Object.assign({ speed: words.speed }, words.strip);
      R.each(f.ranges.children, function (b) { b.addEventListener("click", function () { choose(Number(b.dataset.range), null); }); });
      f.earlier.addEventListener("click", function () { move(-1); }); f.later.addEventListener("click", function () { move(1); });
      if (window.ResizeObserver) new window.ResizeObserver(draw).observe(f.strip);
      window.RadarStrip = { view: view, longer: longer, reveal: reveal, near: near, read: read, step: function () { return length() > 3600 ? 60 : length() > LIVE ? 10 : 1; } };
      setInterval(function () { if (longer() && !document.hidden && !f.past.hidden && end === null && Date.now() - asked > AGAIN) load(false); }, 1000);
    },
    view: function (view_) {
      if (!el) return;
      v = view_;
      var now = [runs(), some(), kept().days].join();
      if (now === told) return;
      told = now;
      if (!runs() && chosen === LIVE) chosen = 0;
      draw(); el.dispatchEvent(new CustomEvent("strip"));
      if (longer() && some() && !log && !waits) load(true);
    }
  });
})();
