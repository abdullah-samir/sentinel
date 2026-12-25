/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The section "Movement radar" of the page Radio (templates/radio/motion.html).

   Whether it is off, counts down or runs comes from the view; what it says about movement only
   from the pulse, which is at most a quarter of a second old. Without a pulse the section says
   "Reading" and shows an empty curve: an old "No movement" must never stand there. The words
   and all elements are in the template; here they are only filled, shown and hidden. */
(function () {
  "use strict";
  var COUNTS = ["away", "learning"], RUNS = COUNTS.concat("still", "moving", "unsure", "paused");
  var LONG = 600;                                /* seconds of movement, then a fan is likely */
  var R = window.Radio, el, f = {}, words, v = {}, quick = null;

  function has(list, x) { return list.indexOf(x) >= 0; }
  function show(e, yes) { e.hidden = !yes; }
  function path(e, d) { if (e.getAttribute("d") !== d) e.setAttribute("d", d); }
  function fill(text, values) {
    return text.replace(/\{(\w+)\}/g, function (_, name) { return values[name]; });
  }
  function lasted(s) {
    return s >= 3600 ? "over 1 h" : s >= 120 ? Math.floor(s / 60) + " min" : Math.floor(s) + " s";
  }
  /* exactly 60 numbers from 0 to `top` or null, the newest last */
  function sixty(list, top) {
    var out = (Array.isArray(list) ? list : []).slice(-60).map(function (x) {
      return typeof x === "number" && x >= 0 && x <= top ? x : null;
    });
    while (out.length < 60) out.unshift(null);
    return out;
  }

  /* --- the two charts: ten units wide for each value, a grey field where none is -------- */
  function minute(series) {
    var line = "", wash = "", holes = "", last = null;
    sixty(series, 1).forEach(function (x, i) {
      var at = 10 * i, y = x === null ? null : Math.round(10 * (96 - 90 * x)) / 10;
      if (y === null) holes += "M" + at + " 0h10V100h-10Z";
      else {
        line += (last === null ? "M" + at + " " + y : "") + "L" + (at + 5) + " " + y;
        wash += (last === null ? "M" + at + " 100V" + y : "") + "L" + (at + 5) + " " + y;
      }
      if (last !== null && y === null) { line += "H" + at; wash += "H" + at + "V100Z"; }
      last = y;
    });
    if (last !== null) { line += "H600"; wash += "H600V100Z"; }
    path(f.line, line); path(f.wash, wash); path(f.holes, holes);
  }
  function hour(list, paused) {
    var m = 0, of = 0, gap = 0, bars = "", calm = "", holes = "", said = words.hour;
    sixty(list, 100).forEach(function (x, i) {
      var at = 10 * i;
      if (x === null) { gap += of ? 1 : 0; holes += "M" + at + " -8h10V104h-10Z"; return; }
      of += 1; calm += "M" + at + " 101h10";
      if (x > 0) { m += 1; bars += "M" + (at + 1) + " 100V" + (100 - Math.max(8, Math.floor(x))) + "h8V100Z"; }
    });
    path(f["hour-bars"], bars); path(f["hour-calm"], calm); path(f["hour-holes"], holes);
    R.text(f["hour-words"], !of ? paused ? said.paused : said.nothing :
      fill(said[(m ? "some" : "none") + (of > 1 ? "" : "_1")], { m: m, of: of }) +
      (gap ? " " + fill(gap > 1 ? said.gap : said.gap_1, { gap: gap }) : ""));
  }

  /* --- the section -------------------------------------------------------------------- */
  function draw() {
    var runs = has(RUNS, v.now), can = !runs && v.can === true, p = runs ? quick : null;
    var now = p ? p.now : "reading", phase = p ? p.now : v.now, counts = has(COUNTS, phase);
    var held = document.activeElement;
    var to = v.to === "your access point" ? v.to : "your router";
    R.each(el.querySelectorAll('[data-mo="to"]'), function (e) { R.text(e, to); });
    show(f.steps, can); show(f.on, can); show(f.tell, can); show(f.acts, runs || can);
    var place = !runs && typeof v.place === "string" ? v.place : "";
    show(f.without, place); R.text(f.place, place);

    show(f.top, runs); show(f.off, runs);
    show(f.away, phase === "away"); show(f.learning, phase === "learning");
    R.each([f.minute, f.learn, f.beside, f.hour], function (e) { show(e, runs && !counts); });
    if (runs) {
      var lasts = p && typeof p.lasts === "number" ? p.lasts : 0;
      var left = p && counts && typeof p.left === "number" ? p.left : null;
      R.text(f.word, words.tile[now][0]);
      R.text(f.small, fill(words.tile[now][1], { t: lasted(lasts) }));
      f.tile.classList.toggle("is-moving", now === "moving");
      show(f.count, left !== null);
      R.text(f.count, left === null ? "" : now === "away" ? left :
        Math.floor(left / 60) + ":" + (left % 60 < 10 ? "0" : "") + left % 60);
      R.text(f.beside, now !== "moving" ? "" : lasts >= LONG ? words.long : words.moving);
      minute(p ? p.series : []);
      hour(v.hour, v.now === "paused");
    }
    if (held && el.contains(held) && held.closest("[hidden]")) focus(held);
  }

  /* Whoever uses the keyboard does not fall out of the section when a button goes. */
  function focus(first) {
    [first, f.tile, f.on, el].filter(function (e) { return !e.closest("[hidden]"); })[0].focus({ preventScroll: true });
  }
  function press(button) {
    var held = document.activeElement === button;
    button.disabled = true;                      /* until its answer is there */
    R.ask("motion", button.dataset.do).then(function () {
      var at = document.activeElement;
      button.disabled = false;
      if (held && (!at || at === document.body)) focus(button);
    });
  }

  R.part("motion", {
    init: function (section) {
      el = section;
      el.tabIndex = -1;                          /* not on the way of the Tab key */
      R.each(el.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      words = JSON.parse((f.top || f.readonly).dataset.words);
      R.each(el.querySelectorAll("[data-do]"), function (b) {
        b.disabled = false;
        b.addEventListener("click", function () { press(b); });
      });
    },
    view: function (view) {
      v = view;
      if (f.readonly) { R.text(f.readonly, has(RUNS, v.now) || v.now === "on" ? words.on : words.off); return; }
      if (!has(RUNS, v.now)) quick = null;       /* what it said last is over */
      draw();
    },
    pulse: function (p) {
      if (f.readonly) return;
      quick = p && has(RUNS, p.now) ? p : null;
      draw();
    }
  });
  /* A phone that sleeps wakes up with the picture it had: it must not be an old answer. */
  document.addEventListener("visibilitychange", function () {
    if (document.hidden && f.top) { quick = null; draw(); }
  });
})();
