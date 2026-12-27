/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   Looking back on the page Radar: a strip of the last ten minutes, one column for each second, as high as
   the most disturbed line was. Drag it, and the picture above shows that moment; it can be played on from
   there. Beside it stands what happened since the radar was switched on; a tap leads there.

   The box remembers these ten minutes in its memory only. It is asked for them once, when the page opens or
   has been away; after that the page goes on by itself with what it hears anyway. */
(function () {
  "use strict";
  var R = window.Radio, D = window.RadarDraw;
  var KEPT = 600, FAST = 10, RUNS = ["begins", "still", "moving", "unsure", "paused"];      /* seconds; how much quicker it plays */
  var STATES = { still: "s", moving: "m", begins: "b", unsure: "u", paused: "p" }, LETTERS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  if (!R || !D) return;
  /* tape: seconds, the newest last; `first`: the number of the oldest one; `back`: the moment that is shown, null: now */
  var el, f = {}, words, v = {}, quick = null, tape = [], first = 0, born = 0, back = null, plays = false, asked = false, events = [], moved = false, was = 0, g, held = false, listed = "", told = "", map = null;

  function list(x) { return Array.isArray(x) ? x : []; }
  function runs() { return RUNS.indexOf(v.now) >= 0; }
  function last() { return first + tape.length - 1; }
  function at(n) { return new Date(born + 1000 * n); }                       /* when a second was */
  function clock(n) { return at(n).toLocaleTimeString("en-GB"); }
  function lasted(s) { return s < 90 ? s + " s" : s < 5400 ? Math.round(s / 60) + " min" : Math.round(s / 3600) + " h"; }
  function most(shares) { var m = null, k; for (k in shares) if (m === null || shares[k] > m) m = shares[k]; return m; }

  /* --- the tape --------------------------------------------------------------------------------------- */
  function take(data) {                          /* the box's own ten minutes: [state, letters, clouds, speed, who kept still] */
    var keys = list(data.keys), rows = list(data.rows).slice(-KEPT), now = Math.floor(Date.now() / 1000);
    tape = rows.map(function (r) {
      var shares = {};
      if (!Array.isArray(r)) return { s: "-", v: shares, c: [], top: null };
      String(r[1] || "").split("").forEach(function (c, i) { var n = LETTERS.indexOf(c); if (n >= 0 && i < keys.length) shares[keys[i]] = n / 61; });
      return { s: String(r[0] || "-"), v: shares, c: list(r[2]), quick: r[3] || null, still: list(r[4]).length > 0, top: most(shares) };
    });
    var moment = back === null ? null : born + 1000 * back;
    born = 1000 * (now - tape.length + 1); first = 0; was = now;
    known(data.events);
    if (moment !== null) go((moment - born) / 1000);                    /* whoever looks back goes on seeing the same moment */
  }
  function known(list_) { events = list(list_).filter(function (e) { return e && typeof e.ago === "number" && typeof e.lasts === "number"; }).map(function (e) { return { at: Date.now() - 1000 * e.ago, e: e }; }); happened(); }
  function fetchAll() {
    asked = true;
    R.ask("motion", "past", {}, true).then(function (a) { if (a.ok && a.data && a.data.rows) { take(a.data); draw(); } });
  }
  function second() {                            /* one more, from what the page has heard */
    var now = Math.floor(Date.now() / 1000), row, shares = {}, scene = window.RadarNow && window.RadarNow.scene;
    if (!runs() || document.hidden || !quick) return;
    if (!asked || was && (now - was > 5 || now < was)) { was = now; fetchAll(); return; }
    if (now === was || !scene) return;
    /* A browser's second is a little too long, so now and then one is left out: it stays a hole, else all times would be wrong after some hours */
    for (; tape.length && now - was > 1; was++) tape.push({ s: "-", v: {}, c: [], top: null });
    was = now;
    row = quick.waves && list(quick.waves.rows)[0];
    scene.all.forEach(function (p) { var x = Array.isArray(row) ? row[p.at] : null; if (p.on && typeof x === "number") shares[p.key] = Math.max(0, Math.min(1, x)); });
    if (!tape.length) { born = 1000 * now; first = 0; }
    tape.push({ s: quick.now === "moving" && quick.much ? "M" : STATES[quick.now] || "-", v: shares, c: quick.now === "moving" ? list(quick.clouds) : [], quick: quick.now === "moving" ? quick.speed : null,
                still: list(quick.still).length > 0, top: most(shares) });
    while (tape.length > KEPT) { tape.shift(); first += 1; }
    if (back !== null && back < first) go(first);
    if (moved && quick.now !== "moving" || !moved && quick.now === "moving") { moved = quick.now === "moving"; R.ask("motion", "past", { events: true }, true).then(function (a) { if (a.ok && a.data) known(a.data.events); }); }
    draw();
  }
  /* The share of a line at a moment, between two seconds */
  function share(key, moment) {
    var k = Math.floor(moment), a = tape[k - first], b = tape[k + 1 - first] || a, x, y;
    if (!a) return null;
    x = key in a.v ? a.v[key] : null; y = b && key in b.v ? b.v[key] : null;
    return x === null ? y : y === null ? x : x + (y - x) * (moment - k);
  }

  /* --- which moment is shown ----------------------------------------------------------------------------- */
  function go(n) {                               /* null: now */
    var N = window.RadarNow;
    if (n !== null) { n = Math.max(first, n); if (n >= last()) n = null; }
    if (!N || n !== null && !tape.length) return;
    back = n; N.scene.tape = { share: share }; N.scene.back = n;
    if (n === null) { plays = false; N.scene.fogs([]); } else N.scene.fogs((tape[Math.round(n) - first] || { c: [] }).c);
    el.classList.toggle("is-back", n !== null);
    says(); draw(); N.wake();
  }
  function says() {
    var there = back !== null, row = there ? tape[Math.round(back) - first] : null, moves = !!row && (row.s === "m" || row.s === "M");
    [f.then, f.now].forEach(function (e) { e.hidden = !there; });
    f.tile.hidden = there; f.play.hidden = !runs() || !there;
    R.text(f.play, plays ? words.pause : words.play);
    var text = there ? clock(Math.round(back)) + ", " + lasted(Math.round(last() - back)) + " " + words.ago : words.live;
    if (f.time.getAttribute("aria-valuetext") !== text) { f.time.setAttribute("aria-valuetext", text); f.time.setAttribute("aria-valuenow", String(there ? Math.round(back - last()) : 0)); }
    if (!there) return;
    R.text(f["then-word"], !row || row.s === "-" || row.s === "b" || row.s === "u" ? words.unknown : row.s === "p" ? words.paused : moves ? words.moved : row.still ? words.kept : words.quiet);
    f.then.classList.toggle("is-moving", moves);
    R.text(f["then-lines"], moves ? trembled(row) : "");
    R.text(f["then-when"], text + (moves && words.speed[row.quick] ? ", " + words.speed[row.quick] : ""));
  }
  function trembled(row) {                       /* the lines that were disturbed then, the most disturbed first */
    var names = {}, keys = Object.keys(row.v).filter(function (k) { return row.v[k] > D.LIMIT; }).sort(function (a, b) { return row.v[b] - row.v[a]; });
    window.RadarNow.scene.all.forEach(function (p) { names[p.key] = p.name; });
    keys = keys.map(function (k) { return names[k]; }).filter(Boolean);
    return keys.length ? words.trembled.replace("{to}", keys.slice(0, 3).join(", ") + (keys.length > 3 ? words.more.replace("{n}", keys.length - 3) : "")) : "";
  }
  function step(t) {                             /* playing on, until it has caught up */
    if (!plays || back === null) return;
    var gone = Math.min(200, t - (step.was || t)); step.was = t;
    go(back + gone / 1000 * FAST);
    if (back !== null) window.requestAnimationFrame(step);
  }
  function play() { plays = !plays; step.was = 0; says(); if (plays) window.requestAnimationFrame(step); }

  /* --- the strip --------------------------------------------------------------------------------------------- */
  function draw() {
    var c = f.time, W = c.clientWidth, H = c.clientHeight, scale = Math.min(2, window.devicePixelRatio || 1), i, x, y, r, wide, none = tape.length < 2;
    if (!W || f.past.hidden) return;
    if (c.width !== Math.round(W * scale) || c.height !== Math.round(H * scale)) { c.width = Math.round(W * scale); c.height = Math.round(H * scale); }
    g = g || c.getContext("2d"); g.setTransform(scale, 0, 0, scale, 0, 0); g.clearRect(0, 0, W, H);
    wide = W / KEPT;
    g.strokeStyle = "rgba(174,188,208,.16)"; g.lineWidth = 1; g.beginPath();
    for (i = 1; i < 10; i++) { x = Math.round(W * i / 10) + .5; g.moveTo(x, 0); g.lineTo(x, H); }
    g.stroke();
    tape.forEach(function (row, n) {
      x = W - (tape.length - n) * wide;
      if (row.top === null || row.s === "-" || row.s === "p") { g.fillStyle = "rgba(49,66,95,.38)"; g.fillRect(x, 3, wide + .4, H - 6); return; }
      r = row.s === "m" || row.s === "M"; y = Math.max(2, (H - 8) * Math.min(1, row.top));
      g.fillStyle = r ? D.tone(Math.max(.5, row.top)) : row.still ? D.css(D.PHONE) : "#2c6076"; g.fillRect(x, H - 2 - y, wide + .4, y);
    });
    if (none) { g.fillStyle = D.MUTED; g.font = "12.5px " + D.FONT; g.textAlign = "center"; g.fillText(words.none, W / 2, H / 2 + 4); }
    x = back === null ? W - 1 : W - (last() - back + .5) * wide;
    if (back !== null) { g.fillStyle = "rgba(10,14,22,.5)"; g.fillRect(x, 0, W - x, H); }
    g.fillStyle = back === null ? D.css(D.BOX) : D.INK; g.fillRect(x - 1, 0, 2, H); g.beginPath(); g.arc(Math.max(5, Math.min(W - 5, x)), 5, 5, 0, 7); g.fill();
  }
  function moment(e) { var r = f.time.getBoundingClientRect(); return last() - (1 - (e.clientX - r.left) / Math.max(1, r.width)) * KEPT; }
  function key(e) {
    var by = { ArrowLeft: -5, ArrowRight: 5, PageUp: -60, PageDown: 60 }[e.key];
    if (e.key === "Home") go(first); else if (e.key === "End" || e.key === "Escape") go(null); else if (by) go((back === null ? last() : back) + by); else return;
    e.preventDefault();
  }

  /* --- what happened ------------------------------------------------------------------------------------------- */
  function happened() {
    var names = {}, now;
    list(v.map && v.map.points).forEach(function (p) { if (p) names[p.key] = String(p.name || ""); });
    now = JSON.stringify([events.map(function (e) { return [Math.round(e.at / 3000), e.e]; }), names]);
    if (now === listed) return;
    listed = now; R.clear(f.events); f["events-none"].hidden = events.length > 0;
    events.forEach(function (x) {
      var e = x.e, li = R.make("li"), b = R.make("button", "rd-event"), when = new Date(x.at).toLocaleTimeString("en-GB"), at_ = (x.at - born) / 1000;
      var to = list(e.lines).map(function (k) { return names[k]; }).filter(Boolean).slice(0, 2).join(", ");
      b.type = "button"; b.disabled = at_ < first || !tape.length;
      b.appendChild(R.make("b", "", when));
      b.appendChild(R.make("span", "", [e.on ? words.goes : lasted(e.lasts), words.speed[e.speed] || "", to ? words.near.replace("{to}", to) : ""].filter(Boolean).join(", ")));
      b.addEventListener("click", function () { go(Math.max(first, at_ - 1)); if (back !== null && !plays && !D.still()) play(); });
      li.appendChild(b); f.events.appendChild(li);
    });
  }

  R.part("motion", {
    init: function (section) {
      el = section;
      R.each(el.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.time || !f.time.getContext) { el = null; return; }
      words = JSON.parse(f.top.dataset.words).past; words.speed = JSON.parse(f.top.dataset.words).speed;
      f.time.addEventListener("pointerdown", function (e) { held = true; plays = false; try { f.time.setPointerCapture(e.pointerId); } catch (x) { /* gone */ } go(moment(e)); });
      f.time.addEventListener("pointermove", function (e) { if (held) go(moment(e)); });
      ["pointerup", "pointercancel"].forEach(function (n) { f.time.addEventListener(n, function () { held = false; }); });
      f.time.addEventListener("keydown", key); f.play.addEventListener("click", play); f.now.addEventListener("click", function () { go(null); });
      if (window.ResizeObserver) new window.ResizeObserver(draw).observe(f.time);
      setInterval(second, 1000);
    },
    view: function (view) {
      if (!el) return;
      v = view;
      if (runs() && v.map && v.map.n !== map) { if (map !== null) { asked = false; go(null); } map = v.map.n; }             /* the devices stand elsewhere now: the box has cleared what is not true there */
      if (!runs()) { map = null; tape = []; events = []; asked = false; was = 0; if (back !== null) go(null); }
      f.past.hidden = !runs(); f.what.hidden = !runs(); happened(); draw();
      if (told !== v.now) { told = v.now; says(); }
    },
    pulse: function (p) { if (!el) return; quick = p && RUNS.indexOf(p.now) >= 0 ? p : null; if (quick && !asked) { was = Math.floor(Date.now() / 1000); fetchAll(); } }
  });
})();
