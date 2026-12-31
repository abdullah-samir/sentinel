/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   Which lines the page Radar watches: the switches Near, Middle and Far, "Choose
   lines", which bands count, and what stands there while not all count. The box keeps the choice; here it is only shown and
   asked for. While somebody chooses, a tap on a device in the picture (show.js) or in the list (list.js)
   arrives here as "pick", and both hear of every change as "choosing". */
(function () {
  "use strict";
  var R = window.Radio, RUNS = ["begins", "still", "moving", "unsure", "paused"], FAINT = "sentinel_radar_faint";
  if (!R) return;
  var el, f = {}, words, bandWords, v = {}, picks = null, faint = true;           /* picks: {key: true}, null: nobody chooses now */

  function show(e, yes) { if (e.hidden === !!yes) e.hidden = !yes; }
  function count(x) { return typeof x === "number" && x % 1 === 0 && x > 0 && x < 10000 ? x : 0; }
  function watch() { return RUNS.indexOf(v.now) >= 0 && v.watch && typeof v.watch === "object" ? v.watch : null; }
  function there() {                             /* who can be chosen: not who was left out by hand */
    var all = v.map && Array.isArray(v.map.points) ? v.map.points : [];
    return all.filter(function (p) { return p && typeof p === "object" && p.on !== false; });
  }
  /* How many lines each band has, how the ear for 5 GHz is, and the switch where there is such an ear */
  function bands() {
    var b = v.bands && typeof v.bands === "object" ? v.bands : {}, five = b.five || {}, on = b.lines || {}, told, B = bandWords;
    told = ["2.4", "5"].filter(function (k) { return count(on[k]); }).map(function (k) { return (on[k] === 1 ? B.line : B.lines).replace("{n}", on[k]).replace("{b}", B.name[k]); });
    told = [told.length ? told.join(", ") + "." : "", five.say, b.say].filter(function (x) { return typeof x === "string" && x; }).join(" ");
    show(f["bands-name"], told && watch()); show(f["bands-say"], told && watch()); R.text(f["bands-say"], told);
    show(f.bands, five.there === true || b.of === "2.4" || b.of === "5");
    R.each(f.bands.children, function (x) {
      var is = String(x.dataset.band === b.of);
      if (x.getAttribute("aria-pressed") !== is) x.setAttribute("aria-pressed", is);
    });
  }
  function chosen() { return there().map(function (p) { return String(p.key); }).filter(function (k) { return picks && picks[k]; }); }

  function draw() {
    var w = watch(), part, n;
    if (f.simple && typeof v.simple === "boolean" && f.simple.getAttribute("aria-pressed") !== String(v.simple)) {
      f.simple.setAttribute("aria-pressed", String(v.simple)); R.text(f["simple-is"], v.simple ? "on" : "off");
    }
    show(f.choice, w); show(f.pickbar, w && picks); show(f["simple-row"], RUNS.indexOf(v.now) >= 0);
    bands();
    if (!w) return;
    part = count(w.on) < count(w.of);
    R.each(f.rings.children, function (b) {
      var on = w.only !== true && Array.isArray(w.rings) && w.rings.indexOf(+b.dataset.ring) >= 0;
      if (b.getAttribute("aria-pressed") !== String(on)) b.setAttribute("aria-pressed", String(on));
    });
    R.text(f.watching, typeof w.say === "string" ? w.say : "");
    n = count(w.hand); show(f.hand, n); R.text(f["hand-words"], n ? words.hand.replace("{n}", n) : "");
    show(f.all, w.every !== true); show(f.others, part); R.text(f.others, faint ? words.hide : words.show);
    f.choice.classList.toggle("is-part", part); f.choice.classList.toggle("is-only", w.only === true);
    if (f.choose.getAttribute("aria-pressed") !== String(!!picks)) f.choose.setAttribute("aria-pressed", String(!!picks));
    if (!picks) return;
    n = chosen().length;
    R.text(f["pick-go"], words.only.replace("{n}", n)); if (f["pick-go"].disabled !== !n) f["pick-go"].disabled = !n;
  }
  function tell() { el.dispatchEvent(new CustomEvent("choosing", { detail: { picks: picks, faint: faint } })); draw(); }
  function begin() {
    picks = {};
    there().forEach(function (p) { if (p.picked === true) picks[p.key] = true; });
    tell();
  }
  function end() { if (picks) { picks = null; tell(); } }
  function ask(button, args, then) {
    button.disabled = true;                      /* until its answer is there */
    R.ask("motion", "watch", args).then(function (a) { button.disabled = false; if (then && a && a.ok) then(); draw(); });
  }
  function ring(b) {
    var n = +b.dataset.ring, w = watch() || {}, now = w.only !== true && Array.isArray(w.rings) ? w.rings : [];
    var args = { rings: now.indexOf(n) < 0 ? now.concat(n).sort() : now.filter(function (r) { return r !== n; }) };
    if (w.only === true) args.only = [];         /* from single lines back to the rings, beginning with this one */
    ask(b, args);
  }

  R.part("motion", {
    init: function (section) {
      el = section;
      R.each(el.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.choice) { el = null; return; }
      words = JSON.parse(f.top.dataset.words); bandWords = words.bands; words = words.choice;
      try { faint = localStorage.getItem(FAINT) !== "0"; } catch (e) { /* then they are shown */ }
      R.each([f.choose, f.others, f.all, f["hand-go"]], function (b) { b.disabled = false; });
      R.each(f.rings.children, function (b) { b.disabled = false; b.addEventListener("click", function () { ring(b); }); });
      R.each(f.bands.children, function (b) {
        b.disabled = false;
        b.addEventListener("click", function () { b.disabled = true; R.ask("motion", "bands", { of: b.dataset.band }).then(function () { b.disabled = false; }); });
      });
      f.choose.addEventListener("click", function () { if (picks) end(); else begin(); });
      f.all.addEventListener("click", function () { ask(f.all, { rings: [1, 2, 3], only: [] }); });
      f["hand-go"].addEventListener("click", function () { ask(f["hand-go"], { hand: [] }); });
      f.others.addEventListener("click", function () {
        faint = !faint; tell();
        try { localStorage.setItem(FAINT, faint ? "1" : "0"); } catch (e) { /* only until the page is loaded again */ }
      });
      f["pick-go"].addEventListener("click", function () { ask(f["pick-go"], { only: chosen() }, end); });
      f["pick-end"].addEventListener("click", end);
      if (f.simple) {
        f.simple.disabled = false;
        f.simple.addEventListener("click", function () {
          f.simple.disabled = true;
          R.ask("motion", "simple", { on: f.simple.getAttribute("aria-pressed") !== "true" }).then(function () { f.simple.disabled = false; });
        });
      }
      el.addEventListener("pick", function (e) {
        if (!picks) return;
        if (picks[e.detail]) delete picks[e.detail]; else picks[e.detail] = true;
        tell();
      });
      el.addEventListener("guide", function () { if (el.dataset.guide) end(); });
      el.addEventListener("keydown", function (e) { if (e.key === "Escape" && picks) { e.preventDefault(); end(); } });
      if (!faint) tell();
    },
    view: function (view) { if (!el) return; v = view; if (!watch()) end(); draw(); }
  });
})();
