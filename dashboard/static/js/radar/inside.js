/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   "How it calculates" on the page Radar: one line, step by step, from the waves that the board measures to
   the large word, with the numbers of this moment. The signal chain sends them (core/radio/signals/
   inside.py, about 3 KB a second), and only while this view of the drawer is open and on the screen: the page asks for them again every
   few seconds, else they end. Nothing is smoothed or invented here. */
(function () {
  "use strict";
  var R = window.Radio, D = window.RadarDraw;
  if (!R || !D) return;
  var ASK = 6000, ROWS = 46, SLICES = 52, KEPT = 120, HALF = 500;       /* the box answers for 10 s; rows of the waterfalls; half minutes of the curve */
  var LOW = [10, 19, 33], OVER = [251, 146, 60], VIOLET = [167, 139, 250];
  var el, f = {}, words, steps = [], v = {}, quick = {}, drawn = "", now = null, line = "", ear = "", chosen = false, seen = true, asked = -1e9, wait = [], due = 0, curve = [], falls = {}, ticking = false, all = [], told = -1e9;

  function list(x) { return Array.isArray(x) ? x : []; }
  function num(x) { return typeof x === "number" && isFinite(x) ? x : null; }
  function open() { return el.dataset.view === "calc"; }                    /* drawer.js */
  function wanted() { return !!el && open() && !f.calc.hidden && seen && !document.hidden && v.now && v.now !== "off" && v.now !== "paused"; }
  function mix(a, b, x) { return "rgb(" + a.map(function (c, i) { return Math.round(c + (b[i] - c) * x); }).join(",") + ")"; }
  function round(x, n) { x = num(x); return x === null ? "\u2013" : x.toFixed(n === undefined ? 1 : n); }

  /* --- a canvas, as sharp as the screen. A small one, below the large step, has no words and hardly a margin --- */
  function paper(name) {
    var c = f[name], scale = Math.min(2, window.devicePixelRatio || 1), W = c.clientWidth, H = c.clientHeight, g;
    if (!W) return null;
    if (c.width !== Math.round(W * scale) || c.height !== Math.round(H * scale)) { c.width = Math.round(W * scale); c.height = Math.round(H * scale); }
    g = c.getContext("2d"); g.setTransform(scale, 0, 0, scale, 0, 0); g.clearRect(0, 0, W, H); g.font = "11px " + D.FONT; g.fillStyle = D.MUTED;
    return { g: g, W: W, H: H, small: H < 90, foot: H < 90 ? 4 : 16 };
  }
  function write(p, said, x, y) { if (!p.small) p.g.fillText(said, x, y); }
  function dashed(p, y, said) {
    p.g.strokeStyle = D.DIM; p.g.lineWidth = 1.2; p.g.setLineDash([5, 4]); p.g.beginPath(); p.g.moveTo(0, y); p.g.lineTo(p.W, y); p.g.stroke(); p.g.setLineDash([]);
    p.g.fillStyle = D.DIM; p.g.textAlign = "left"; write(p, said, 4, y - 5);
  }
  function foot(p, left, right) { p.g.fillStyle = D.MUTED; p.g.textAlign = "left"; write(p, left, 4, p.H - 4); p.g.textAlign = "right"; write(p, right, p.W - 4, p.H - 4); }
  function empty(p, said) { p.g.fillStyle = D.MUTED; p.g.textAlign = "center"; p.g.font = "12px " + D.FONT; said.split("|").forEach(function (row, i) { write(p, row, p.W / 2, p.H / 2 + 4 + 17 * i); }); }
  /* a curve with a soft light below it; green where it is above the limit */
  function curveOf(p, values, top, limit) {
    var n = values.length, high = p.H - p.foot - 8, tone = values.some(function (x) { return x !== null && x > limit; }) ? D.MOVES : D.BOX, began = false;
    function y(x) { return 8 + high * (1 - Math.max(0, Math.min(1, x / top))); }
    [true, false].forEach(function (wash) {
      p.g.beginPath(); began = false;
      values.forEach(function (x, i) {
        var at = p.W * (n > 1 ? i / (n - 1) : 1);
        if (x === null) { if (wash && began) { p.g.lineTo(p.W * Math.max(0, i - 1) / (n - 1), y(0)); p.g.closePath(); } began = false; return; }
        if (!began) { p.g.moveTo(at, wash ? y(0) : y(x)); began = true; }
        p.g.lineTo(at, y(x));
      });
      if (wash) { if (began) { p.g.lineTo(p.W, y(0)); p.g.closePath(); } p.g.fillStyle = D.css(tone, .16); p.g.fill(); }
      else { p.g.strokeStyle = D.css(tone); p.g.lineWidth = 2; p.g.lineJoin = "round"; p.g.stroke(); }
    });
    return y;
  }

  /* --- 1 and 2: the waves themselves, one row for each, the newest at the top ------------------------------ */
  function fall(name) {
    var c = falls[name];
    if (!c) { c = falls[name] = document.createElement("canvas"); c.width = 2 * SLICES + 2; c.height = ROWS; }
    return c;
  }
  function pour(name, pair, tones) {             /* a new row above, the others one down */
    var c = fall(name), g = c.getContext("2d");
    g.globalCompositeOperation = "copy"; g.drawImage(c, 0, 1); g.globalCompositeOperation = "source-over";
    [0, 1].forEach(function (half) {
      D.values(pair[half]).forEach(function (x, i) { if (i < SLICES) { g.fillStyle = tones[half](x); g.fillRect(half * (SLICES + 2) + i, 0, 1, 1); } });
    });
  }
  function strong(x) { return x < .7 ? mix(LOW, D.BOX, x / .7) : mix(D.BOX, [230, 252, 255], (x - .7) / .3); }
  function swings(x) { return mix(LOW, VIOLET, Math.abs(2 * x - 1)); }                       /* the ends of the round are one place */
  function changed(x) { var far = Math.min(1, 1.6 * Math.abs(2 * x - 1)); return mix(LOW, x < .5 ? D.BOX : OVER, far); }
  function falling(name) {
    var p = paper(name);
    if (!p) return;
    p.g.imageSmoothingEnabled = false; p.g.drawImage(fall(name), 0, 0, p.W, p.small ? p.H : p.H - 16);
    p.g.textAlign = "center"; write(p, words.strength, p.W * .25, p.H - 4); write(p, words.phase, p.W * .75, p.H - 4);
  }
  function rows(t) {
    var n = 0;
    while (wait.length && t >= due) { var w = wait.shift(); if (w[0]) pour("calc-1", w[0], [strong, swings]); if (w[1]) pour("calc-2", w[1], [changed, changed]); due = Math.max(due, t - 200) + HALF / Math.max(1, wait.n || 1); n += 1; }
    if (n) { falling("calc-1"); falling("calc-2"); }
  }

  /* --- 3 to 6 -------------------------------------------------------------------------------------------------- */
  function energy() {
    var p = paper("calc-3"), e = now.energy, limit = e ? num(e.limit) || 1 : 1, top;
    if (!p) return;
    if (!curve.some(function (x) { return x !== null; })) { empty(p, words.learns); return; }
    top = Math.max(1.8 * limit, 1.1 * curve.reduce(function (m, x) { return Math.max(m, x || 0); }, 0));
    dashed(p, curveOf(p, curve, top, limit)(limit), words.limit + " " + round(limit)); foot(p, words.minute, words.now);
  }
  function alike() {
    var p = paper("calc-4"), a = now.alike, values;
    if (!p) return;
    values = a ? list(a.values).map(num) : [];
    if (values.length < 2) { empty(p, words.few); return; }
    curveOf(p, values, 1, 9); foot(p, "0", Math.round(values.length * (num(a.ms) || 5)) + " ms " + words.later);
  }
  function rhythm() {
    var p = paper("calc-5"), r = now.rhythm, values, limit, top, y;
    if (!p) return;
    values = r ? list(r.all).map(num) : [];
    if (values.length < 2) { empty(p, words.slow); return; }
    limit = num(r.limit) || 1; values = values.map(function (x) { return x === null ? null : Math.max(0, x); }); top = Math.max(1.35 * limit, 1.1 * Math.max.apply(null, values));
    y = curveOf(p, values, top, limit); dashed(p, y(limit), words.limit + " " + round(limit, 0));
    foot(p, Math.round(r.from) + " " + words.breaths, String(Math.round(r.from + r.step * values.length)));
  }
  function together() {
    var p = paper("calc-6"), scene = window.RadarNow && window.RadarNow.scene, lines, wide, y;
    if (!p || !scene) return;
    lines = scene.points.filter(function (q) { return q.used && q.share !== null; }); wide = p.W / Math.max(1, lines.length); y = p.H - p.foot;
    lines.forEach(function (q, i) {
      var high = Math.max(2, (y - 10) * Math.min(1, q.share)); p.g.fillStyle = q.share > D.LIMIT ? D.tone(q.share) : "#2c6076";
      p.g.beginPath(); p.g.rect(i * wide + 1, y - high, Math.max(1, Math.min(26, wide - 2)), high); p.g.fill();
    });
    dashed(p, y - (y - 10) * D.LIMIT, words.limit); foot(p, words.lines, "");
  }
  /* The last step: how often somebody really walked when the evidence was as strong as this. The dot is now.
     Along the bottom the evidence, as the figures of "one in so many", closer together where it is strong */
  function percent() {
    var e = num(quick.evidence), n = quick.now === "moving" && quick.sure ? num(quick.sure.word) : null, is = [e, n, f["calc-7"].clientWidth, f["calc-7"].clientHeight].join(), p, high, began, g, top = 80, left, top_;
    if (is === drawn) return;                    /* a pulse comes ten times a second */
    p = paper("calc-7"); if (!p) return;
    drawn = is; left = p.small ? 6 : 50; top_ = p.small ? 5 : 14;
    g = p.g; high = p.H - (p.small ? 5 : 30);
    function x(v) { return left + (p.W - left - 12) * Math.sqrt(Math.max(0, Math.min(top, v)) / top); }
    function y(v) { return top_ + (high - top_) * (100 - v) / 50; }
    began = x(steps[0][0]);
    [50, 75, 100].forEach(function (v) { g.strokeStyle = "rgba(126,172,208,.16)"; g.lineWidth = 1; g.beginPath(); g.moveTo(left - 8, y(v)); g.lineTo(p.W - 12, y(v)); g.stroke(); g.fillStyle = D.MUTED; g.textAlign = "right"; write(p, v + " %", 36, y(v) + 4); });
    g.strokeStyle = D.DIM; g.lineWidth = 1.2; g.setLineDash([5, 4]); g.beginPath(); g.moveTo(began, top_); g.lineTo(began, high); g.stroke(); g.setLineDash([]);
    g.fillStyle = D.DIM; g.textAlign = began > p.W * .5 ? "right" : "left"; write(p, words.says, began + (began > p.W * .5 ? -6 : 6), high - 6);
    g.beginPath(); steps.forEach(function (s, i) { var to = i + 1 < steps.length ? x(steps[i + 1][0]) : p.W - 12; g.lineTo(x(s[0]), y(s[1])); g.lineTo(to, y(s[1])); });
    g.strokeStyle = D.css(D.MOVES); g.lineWidth = 2.4; g.lineJoin = "round"; g.stroke();
    if (e !== null) { g.beginPath(); g.arc(x(e), n === null ? high : y(n), p.small ? 4 : 6, 0, 7); g.fillStyle = n === null ? D.MUTED : "#fff"; g.fill(); g.lineWidth = 2; g.strokeStyle = D.css(n === null ? D.BOX : D.MOVES); g.stroke(); }
    foot(p, words.noise, words.clear);
    R.text(f["calc-n7"], n === null ? quick.now === "moving" ? words.simple : words.quiet : words.percent.replace("{n}", Math.round(n)));
  }
  /* How loud the line is beside what is usual on it, and what that says of the rooms, all lines together */
  function rooms() {
    var p = paper("calc-8"), r = quick.rooms || {}, line_ = list((r.lines || {})[line]), now_ = num(line_[0]), usual = num(line_[1]), d = quick.doubt, names, high, left, wide;
    R.text(f["calc-n8"], (now_ === null ? words.no_shift : (usual === null ? words.shift : words.shift_usual).replace("{n}", round(now_)).replace("{u}", round(usual)).replace("{d}", round(Math.abs(now_ - usual))).replace("{side}", words[now_ < usual ? "below" : "above"])) +
      (d && d.now === true ? " " + words[d.on === true ? "doubted" : "doubtful"] : ""));
    if (!p) return;
    names = Object.keys(r.chances || {}).sort(function (a, b) { return r.chances[b] - r.chances[a]; }).slice(0, p.small ? 4 : 12);
    if (!names.length) { empty(p, words.no_rooms); return; }
    high = Math.min(24, p.H / names.length); left = p.small ? 5 : 112; wide = p.small ? p.W - 10 : p.W - 158;
    names.forEach(function (name, i) {
      var x = Math.max(0, Math.min(1, num(r.chances[name]) || 0)), y = i * high;
      p.g.fillStyle = D.DIM; p.g.textAlign = "left"; write(p, name.length > 16 ? name.slice(0, 15) + "\u2026" : name, 4, y + high / 2 + 4);
      p.g.fillStyle = i ? "#2c6076" : D.css(D.MOVES); p.g.fillRect(left, y + (p.small ? 2 : 4), Math.max(1, wide * x), high - (p.small ? 4 : 8));
      p.g.fillStyle = D.DIM; write(p, Math.round(100 * x) + " %", 120 + wide * x, y + high / 2 + 4);
    });
  }
  function above(x) { x = num(x); return round(x === null ? x : Math.max(0, x)); }              /* calmer than usual is calm */
  function numbers() {
    var e = now.energy || {}, a = now.alike || {}, r = now.rhythm || {}, t = now.together || {}, most = list(r.all).reduce(function (m, x) { return Math.max(m, num(x) || 0); }, 0);
    R.text(f["calc-n1"], round(now.rate) + " " + words.waves); R.text(f["calc-n2"], num(now.learned) === null ? "\u2013" : words.known.replace("{n}", Math.round(100 * now.learned)));
    R.text(f["calc-n3"], num(list(e.sigmas)[1]) === null ? "\u2013" : words.of.replace("{a}", above(e.sigmas[1])).replace("{b}", round(e.limit)));
    R.text(f["calc-n4"], num(a.speed) === null ? "\u2013" : words.step.replace("{n}", round(a.speed)));
    R.text(f["calc-n5"], r.all ? words.of.replace("{a}", round(most)).replace("{b}", round(r.limit, 0)) : "\u2013");
    R.text(f["calc-n6"], num(t.sigmas) === null ? "\u2013" : words.of.replace("{a}", above(t.sigmas)).replace("{b}", round(t.limit)));
    var n = quick.now === "moving" && quick.sure ? num(quick.sure.word) : null;
    R.text(f["calc-word"], f.word.textContent + (n === null ? "" : ", " + words.percent.replace("{n}", Math.round(n))));
  }

  /* --- which line ------------------------------------------------------------------------------------------------ */
  function lines() {
    all = list(v.map && v.map.points).filter(function (p) { return p && p.used && p.on !== false && p.kind !== "phone"; });
    var key = all.map(function (p) { return p.key + p.name; }).join();
    if (f["calc-line"].dataset.all !== key) {
      f["calc-line"].dataset.all = key; R.clear(f["calc-line"]);
      all.forEach(function (p) { var o = R.make("option", "", p.name || words.other); o.value = p.key; f["calc-line"].appendChild(o); });
    }
    if (!all.some(function (p) { return p.key === line; })) { chosen = false; take(best()); }
    f["calc-line"].value = line;
  }
  function best() {                              /* the one that gets most waves shows most */
    var scene = window.RadarNow && window.RadarNow.scene, one = null;
    all.forEach(function (p) { var q = scene && scene.points.filter(function (x) { return x.key === p.key; })[0]; if (q && (!one || q.rate > one.rate)) one = q; });
    return one ? one.key : all.length ? all[0].key : "";
  }
  function take(key) {
    if (key === line) return;
    line = key; ear = surest(); anew();
  }
  function anew() {
    now = null; curve = []; wait = []; falls = {}; asked = -1e9; ask(); blank();
  }
  function blank() { ["calc-1", "calc-2", "calc-3", "calc-4", "calc-5"].forEach(function (n) { var p = paper(n); if (p) empty(p, words.asks); }); }
  function again() {                             /* the pictures have another size */
    if (steps.length) { drawn = ""; percent(); rooms(); }
    if (!now) { blank(); return; }
    falling("calc-1"); falling("calc-2"); energy(); alike(); rhythm(); together();
  }
  /* Extra ears in other rooms may hear the same line. The one that is surest when somebody takes the line stays until
     he takes another one, or until it hears the line no more. "" is the box. */
  function surest() { return (quick.by_ear || {})[line] || ""; }
  function listen(who) { if (who !== ear) { ear = who; anew(); } }
  function ears() {
    var by = (quick.heard_by || {})[line], who = by && typeof by === "object" ? Object.keys(by).sort() : [], most = surest(), is = JSON.stringify([who, most]), to = f["calc-ear"];
    f["calc-by"].hidden = !who.some(Boolean);
    if (who.length && who.indexOf(ear) < 0) listen(who.indexOf(most) < 0 ? who[0] : most);
    if (to.dataset.is !== is && document.activeElement !== to) {
      to.dataset.is = is; R.clear(to);
      who.forEach(function (k) { var o = R.make("option", "", nameOf(k) + (k === most && who.length > 1 ? words.surest : "")); o.value = k; to.appendChild(o); });
    }
    to.value = ear;
  }
  function nameOf(k) {
    var one = list(v.ears && v.ears.all).filter(function (x) { return x && x.letter === k; })[0];
    return !k ? words.this_box : one ? words.ear.replace("{room}", one.room) : k;
  }
  function ask() {
    if (!line || !wanted() || performance.now() - asked < ASK) return;
    asked = performance.now();
    R.ask("motion", "inside", ear ? { key: line, ear: ear } : { key: line }, true);
  }
  function tick(t) {
    ticking = false;
    if (!wanted()) return;
    rows(t); ticking = true; window.requestAnimationFrame(tick);
  }

  R.part("motion", {
    init: function (section) {
      el = section;
      R.each(el.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.calc || !f["calc-1"].getContext) { el = null; return; }
      words = JSON.parse(f.top.dataset.words).calc; steps = list(JSON.parse(f.top.dataset.curve || "[]"));
      el.addEventListener("view", function () { if (!open()) return; lines(); if (!chosen) take(best()); ask(); });
      el.addEventListener("step", again);                               /* another step is the large one */
      f["calc-ear"].addEventListener("change", function () { listen(f["calc-ear"].value); });
      f["calc-line"].addEventListener("change", function () { chosen = true; take(f["calc-line"].value); });
      el.addEventListener("calc", function (e) {                        /* from the card of a device */
        lines(); chosen = true; take(e.detail); f["calc-line"].value = line;                  /* in this order: lines() forgets a choice when no line was taken yet, and then opening took the best one */
      });
      if (window.IntersectionObserver) new window.IntersectionObserver(function (x) { seen = x[x.length - 1].isIntersecting; ask(); }).observe(f.calc);
      setInterval(ask, 1000);
    },
    view: function (view) { if (!el) return; v = view; if (open()) lines(); },
    pulse: function (p) {
      var x = p && p.inside, i, a, b;
      if (!el || !wanted()) return;
      if (p && steps.length) { quick = p; percent(); if (performance.now() - told > 450) { told = performance.now(); rooms(); ears(); } }
      if (!x || x === now || x.line !== line || typeof x.ear === "string" && x.ear !== ear) return;
      now = x; a = list(x.measured); b = list(x.clean);
      for (i = Math.max(a.length, b.length) - 1; i >= 0; i--) wait.push([a[i], b[i]]);
      wait = wait.slice(-12); wait.n = Math.max(1, wait.length); due = Math.max(due, performance.now());
      curve.push(x.energy ? num(list(x.energy.sigmas)[1]) : null); while (curve.length > KEPT) curve.shift();
      energy(); alike(); rhythm(); together(); numbers();
      if (!ticking) { ticking = true; window.requestAnimationFrame(tick); }
    }
  });
})();
