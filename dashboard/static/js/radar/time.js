/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   Looking back on the page Radar: a strip of the last ten minutes, one column for each second, as high as
   the most disturbed line was. Drag it, and the picture above shows that moment, the plan too (house.js): which room was
   lit then, and which lines moved. It can be played on from there. Longer ago is in strip.js, the list of what happened in happened.js.

   The box is asked for these ten minutes once, when the page opens or has been away; after that the page
   goes on by itself with what it hears anyway. */
(function () {
  "use strict";
  var R = window.Radio, D = window.RadarDraw, L = window.RadarLog;
  var KEPT = 600, FAST = 10, RUNS = ["begins", "still", "moving", "unsure", "paused"];      /* seconds; how much quicker it plays */
  var STATES = { still: "s", moving: "m", begins: "b", unsure: "u", paused: "p" };
  if (!R || !D || !L) return;
  /* tape: seconds, the newest last; `first`: the number of the oldest one; `back`: the moment that is shown, null: now */
  var el, f = {}, words, v = {}, quick = null, tape = [], first = 0, born = 0, back = null, plays = false, asked = false, moved = false, was = 0, g, held = null, told = "", map = null, rooms = {}, shown = null;                          /* rooms: names of those of before; shown: the second that the plan shows */

  function list(x) { return Array.isArray(x) ? x : []; }
  function runs() { return RUNS.indexOf(v.now) >= 0; }
  function last() { return first + tape.length - 1; }
  function at(n) { return new Date(born + 1000 * n); }                       /* when a second was */
  function clock(n) { return at(n).toLocaleTimeString("en-GB"); }
  function most(shares) { var m = null, k; for (k in shares) if (m === null || shares[k] > m) m = shares[k]; return m; }

  /* --- the tape --------------------------------------------------------------------------------------- */
  function take(data) {                          /* the box's own ten minutes: [state, letters, clouds, speed, who kept still] */
    var keys = list(data.keys), rows = list(data.rows).slice(-KEPT), now = Math.floor(L.now());
    tape = rows.map(function (r) { var row = L.row(r, keys); row.lit = lit(r[5], list(data["in"])); return row; });
    rooms = data.names && typeof data.names === "object" ? data.names : {}; shown = null;
    var moment = back === null ? null : born + 1000 * back;
    born = 1000 * (now - tape.length + 1); first = 0; was = now;
    known(data.events);
    if (moment !== null) go((moment - born) / 1000);                    /* whoever looks back goes on seeing the same moment */
  }
  /* The rooms of a second as the box writes them: places in the list of ids, the named one first. null: nobody noted them then */
  function lit(x, ids) {
    if (!Array.isArray(x)) return null;
    x = x.map(function (n) { return typeof ids[n] === "string" ? ids[n] : ""; });
    return { named: x[0] || "", also: x.slice(1).filter(Boolean) };
  }
  /* What happened, for the list; `at` by the box's clock */
  function known(all) {
    var now = L.now();
    el.dispatchEvent(new CustomEvent("happened", { detail: list(all).filter(function (e) { return e && typeof e.ago === "number" && typeof e.lasts === "number"; })
      .map(function (e) { return { at: now - e.ago, lasts: e.lasts, on: e.on === true, much: e.much === true, speed: L.quick(e.speed), room: typeof e.room === "string" ? e.room : "", "in": typeof e["in"] === "string" ? e["in"] : "", lines: list(e.lines) }; }) }));
  }
  function fetchAll() {
    asked = true;
    R.ask("motion", "past", {}, true).then(function (a) { if (a.ok && a.data && a.data.rows) { take(a.data); draw(); } });
  }
  function second() {                            /* one more, from what the page has heard */
    var now = Math.floor(L.now()), row, shares = {}, scene = window.RadarNow && window.RadarNow.scene;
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
                still: list(quick.still).length > 0, top: most(shares), lit: v.lit && typeof v.lit === "object" ? { named: quick.now === "moving" && v.lit.named || "", also: quick.now === "moving" ? list(v.lit.also) : [] } : null });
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
    house(); says(); draw(); N.wake();
  }
  /* The plan shows whole seconds: it is not made for a new picture with each frame */
  function house() {
    var H = window.RadarHome, n = back === null ? null : Math.round(back), row = n === null ? null : tape[n - first], moves = !!row && (row.s === "m" || row.s === "M");
    if (!H || !H.house || shown === n) return;
    shown = n; H.house.then(n === null ? null : { moves: moves, hot: moves ? row.v : {}, named: moves && row.lit ? row.lit.named : "", also: moves && row.lit ? row.lit.also : [] });
  }
  function called(id) { var H = window.RadarHome; return H && H.name(id) || (typeof rooms[id] === "string" ? rooms[id] : ""); }
  function listed(names) { return names.length > 1 ? names.slice(0, -1).join(", ") + " " + words.or + " " + names[names.length - 1] : names[0]; }
  /* In which room it moved then, as it was noted; else the lines, and that nobody noted a room, where one could be known */
  function where(row) {
    var also = row.lit ? row.lit.also.map(called).filter(Boolean) : [], name = row.lit ? called(row.lit.named) : "", H = window.RadarHome;
    if (name) return [L.fill(words.likely, { room: name }) + (also.length ? " " + L.fill(words.also, { rooms: listed(also) }) : ""), true];
    if (also.length) return [L.fill(words.unsure, { rooms: listed(also) }), true];
    return [[trembled(row), !row.lit && H && H.rooms().some(function (r) { return r.walk === true; }) ? words.unnoted : ""].filter(Boolean).join(" "), false];
  }
  function says() {
    var there = back !== null, row = there ? tape[Math.round(back) - first] : null, moves = !!row && (row.s === "m" || row.s === "M");
    [f.then, f.now].forEach(function (e) { e.hidden = !there; });
    f.tile.hidden = there; f.play.hidden = !runs() || !there;
    R.text(f.play, plays ? words.pause : words.play);
    if (f.ends) R.text(f.ends.querySelector(".mo-above"), there ? words.shows : words.drag);
    var text = there ? clock(Math.round(back)) + ", " + L.lasted(last() - back) + " " + words.ago : words.live;
    if (f.time.getAttribute("aria-valuetext") !== text) { f.time.setAttribute("aria-valuetext", text); f.time.setAttribute("aria-valuenow", String(there ? Math.round(back - last()) : 0)); }
    if (!there) return;
    R.text(f["then-word"], !row || row.s === "-" || row.s === "b" || row.s === "u" ? words.unknown : row.s === "p" ? words.paused : moves ? words.moved : row.still ? words.kept : words.quiet);
    f.then.classList.toggle("is-moving", moves);
    var said = moves ? where(row) : ["", false];
    R.text(f["then-lines"], said[0]); f["then-lines"].classList.toggle("is-room", said[1]);
    R.text(f["then-when"], L.fill(words.at, { t: text }) + (moves && words.speed[row.quick] ? ", " + words.speed[row.quick] : ""));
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
    g.fillStyle = D.css(back === null ? D.BOX : D.ROUTER); g.fillRect(x - 1, 0, back === null ? 2 : 3, H); g.beginPath(); g.arc(Math.max(5, Math.min(W - 5, x)), 5, 5, 0, 7); g.fill();
  }
  function moment(e) { var r = f.time.getBoundingClientRect(); return last() - (1 - (e.clientX - r.left) / Math.max(1, r.width)) * KEPT; }
  function key(e) {
    var by = { ArrowLeft: -5, ArrowRight: 5, PageUp: -60, PageDown: 60 }[e.key];
    if (e.key === "Home") go(first); else if (e.key === "End" || e.key === "Escape") go(null); else if (by) go((back === null ? last() : back) + by); else return;
    e.preventDefault();
  }

  /* For the list of what happened: is a moment (seconds, by the box's clock) still on this strip, and: show that movement */
  function holds(when) { return runs() && tape.length > 0 && when - born / 1000 >= first; }
  function watch(e) {                            /* it plays from a second before. Who wants less motion gets the movement itself, standing still, and in the room that its row names: it may have begun in another one */
    var from = Math.round(e.at - born / 1000), n = from + 2, i, row;
    for (i = Math.max(first, from); e["in"] && i < from + e.lasts; i++) { row = tape[i - first]; if (row && row.lit && row.lit.named === e["in"]) { n = i; break; } }
    go(Math.max(first, D.still() ? n : from - 1)); if (back !== null && !plays && !D.still()) play();
  }

  R.part("motion", {
    init: function (section) {
      el = section;
      R.each(el.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.time || !f.time.getContext) { el = null; return; }
      words = JSON.parse(f.top.dataset.words).past; words.speed = JSON.parse(f.top.dataset.words).speed;
      /* A finger may also want to move the page: so its press shows a moment only when it lets go, or goes sidewards */
      f.time.addEventListener("pointerdown", function (e) {
        held = { x: e.clientX, far: e.pointerType !== "touch" }; plays = false;
        try { f.time.setPointerCapture(e.pointerId); } catch (x) { /* gone */ }
        if (held.far) go(moment(e));
      });
      f.time.addEventListener("pointermove", function (e) { if (held && (held.far = held.far || Math.abs(e.clientX - held.x) > 6)) go(moment(e)); });
      f.time.addEventListener("pointerup", function (e) { if (held && !held.far) go(moment(e)); held = null; });
      f.time.addEventListener("pointercancel", function () { held = null; });
      f.time.addEventListener("keydown", key); f.play.addEventListener("click", play); f.now.addEventListener("click", function () { go(null); });
      if (window.ResizeObserver) new window.ResizeObserver(draw).observe(f.time);
      setInterval(second, 1000);
      window.RadarTime = { holds: holds, watch: watch, now: function () { if (back !== null) go(null); } };
    },
    view: function (view) {
      if (!el) return;
      v = view;
      if (runs() && v.map && v.map.n !== map) { if (map !== null) { asked = false; go(null); } map = v.map.n; }             /* the devices stand elsewhere now: the box has cleared what is not true there */
      if (!runs()) { map = null; tape = []; asked = false; was = 0; if (back !== null) go(null); if (told && told !== v.now) known([]); }
      draw();
      if (told !== v.now) { told = v.now; says(); }
    },
    pulse: function (p) { if (!el) return; quick = p && RUNS.indexOf(p.now) >= 0 ? p : null; if (quick && !asked) { was = Math.floor(L.now()); fetchAll(); } }
  });
})();
