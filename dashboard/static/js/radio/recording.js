/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The page of a recording of the air: its picture, to zoom and to move. templates/recording.html
   has written all words and numbers already.

   A recording has up to 12,000 looks at 84 places. They are added up once, in steps of 0.1, 0.2,
   0.4 ... seconds (levels), and every step is painted into small pictures of one pixel for each
   place and time (tiles), when it is needed for the first time. Drawing then means: take the step
   whose columns are at least a pixel wide, and enlarge some of its tiles. So it costs the same
   whether a second or ten minutes are shown. */
(function () {
  "use strict";
  var D = window.AirDraw, W = window.AirRange, root = document.getElementById("recording");
  if (!root) return;
  var data = {};
  try { data = JSON.parse(document.getElementById("rec-data").textContent); } catch (e) { /* the words are there */ }
  var rec = data.recording || {}, study = data.study || {}, rows = list(rec.rows), own = rec.own_channel || 0;

  function list(x) { return Array.isArray(x) ? x : []; }
  function text(el, words) { if (el && el.textContent !== words) el.textContent = words; }
  function each(css, fn) { Array.prototype.forEach.call(root.querySelectorAll(css), fn); }

  /* --- name, delete, and waiting for the study ----------------------------------------- */
  function ask(verb, args) {
    var body = new URLSearchParams();
    body.set("csrf", root.dataset.csrf); body.set("args", JSON.stringify(args));
    return fetch("/api/radio/air/" + verb, { method: "POST", body: body, headers: { Accept: "application/json" } })
      .then(function (r) { return r.json(); }).catch(function () { return { ok: false }; })
      .then(function (a) {
        text(document.getElementById("rec-told"), a.ok ? "" : a.words || "The box did not answer. Try again.");
        return a.ok === true;
      });
  }
  function watchForms() {
    var form = document.getElementById("rec-rename"), remove = document.getElementById("rec-delete"), armed = null;
    if (!form) return;
    form.addEventListener("submit", function (e) {
      e.preventDefault();
      ask("record_rename", { id: root.dataset.id, name: form.querySelector("input").value.trim() }).then(function (ok) { if (ok) location.reload(); });
    });
    remove.addEventListener("click", function () {                      /* two presses */
      function calm() { clearTimeout(armed); armed = null; text(remove, "Delete this recording"); remove.className = "btn"; }
      if (armed === null) {
        text(remove, "Really delete it?"); remove.className = "btn danger"; armed = setTimeout(calm, 5000);
        return;
      }
      calm();
      ask("record_delete", { id: root.dataset.id }).then(function (ok) { if (ok) location.href = "/radio#radio-air"; });
    });
  }
  function waitForStudy() {
    if (root.dataset.state !== "studying") return;
    var again = setInterval(function () {
      if (document.hidden) return;
      fetch("/api/radio").then(function (r) { return r.json(); }).then(function (all) {
        var air = (all.parts || {}).air || {}, me = list(air.recordings).find(function (r) { return r.id === root.dataset.id; });
        if (me && me.state !== "studying") { clearInterval(again); location.reload(); }
      }).catch(function () { /* the next time */ });
    }, 4000);
  }
  watchForms(); waitForStudy();
  if (!document.getElementById("rec-picture") || !rows.length || !D || !W) return;

  /* --- the looks, added up ---------------------------------------------------------------- */
  var FINE = 100, HOLE = 2500, SPOTS = W.SPOTS, FULL = 20, TILE = 1024;          /* ms; ms; places; one row; columns */
  var LEAST = Math.min(2000, total_());          /* ms that are shown at least */
  var total = total_(), first = rec.first, last = Math.min(SPOTS, first + rec.channels);
  function total_() { return Math.max(1000, Math.round(1000 * rec.seconds) || 0, rows[rows.length - 1][0]); }

  /* One radio's part of a row, added to these cells: 10 for a place that was heard in every look.
     One digit for four places (single looks), or one for each place (how many of ten). */
  var DIGIT = new Uint8Array(128);
  "0123456789ABCDEF".split("").forEach(function (c, v) { DIGIT[c.charCodeAt(0)] = DIGIT[c.toLowerCase().charCodeAt(0)] = v; });
  function put(side, cells, at) {
    var single = side.length < rec.channels, i, k, v, p;
    for (i = 0; i < side.length; i++) {
      v = DIGIT[side.charCodeAt(i) & 127];
      if (!v) continue;
      if (!single) { if (first + i < SPOTS) cells[at + first + i] += v; continue; }
      for (k = 0, p = first + 4 * i; k < 4; k++, p++) if (v & 8 >> k && p < last) cells[at + p] += 10;
    }
  }
  /* A row stands for the time since the one before it, `usual` ms when nobody listened then. */
  function spread(items, usual, add) {
    var before = 0, bins = Math.ceil(total / FINE);
    items.forEach(function (item) {
      var from = item[0] - before <= HOLE + usual ? before : item[0] - usual;
      var b = Math.max(0, Math.min(bins - 1, Math.floor(from / FINE))), to = Math.min(bins, Math.max(b + 1, Math.ceil(item[0] / FINE)));
      add(item, b, to);
      before = item[0];
    });
  }
  function finest() {
    var bins = Math.ceil(total / FINE), level = { size: FINE, bins: bins, sum: new Uint16Array(bins * SPOTS), n: new Uint16Array(bins),
      frames: new Float32Array(bins), known: new Uint16Array(bins), kicks: new Uint16Array(bins) };
    var heard = list(rec.heard), gap = heard.length > 1 ? (heard[heard.length - 1][0] - heard[0][0]) / (heard.length - 1) : 100;
    spread(rows, 1000 / Math.max(1, rec.fast || 1), function (row, b, to) {
      for (; b < to; b++) {
        level.n[b]++;
        put(row[1], level.sum, b * SPOTS); put(row[2] === null ? row[1] : row[2], level.sum, b * SPOTS);
      }
    });
    spread(heard, gap, function (row, b, to) {
      level.kicks[to - 1] += row[3] || 0;
      for (; b < to; b++) { level.frames[b] += row[1]; level.known[b]++; }
    });
    return level;
  }
  function coarser(fine, by) {
    var bins = Math.ceil(fine.bins / by), out = { size: fine.size * by, bins: bins, sum: new Uint16Array(bins * SPOTS), n: new Uint16Array(bins),
      frames: new Float32Array(bins), known: new Uint16Array(bins), kicks: new Uint16Array(bins) };
    for (var b = 0; b < fine.bins; b++) {
      var to = Math.floor(b / by), at = b * SPOTS, there = to * SPOTS;
      out.n[to] += fine.n[b]; out.frames[to] += fine.frames[b]; out.known[to] += fine.known[b]; out.kicks[to] += fine.kicks[b];
      if (fine.n[b]) for (var p = first; p < last; p++) out.sum[there + p] += fine.sum[at + p];
    }
    return out;
  }
  var levels = [finest()], seconds = coarser(levels[0], 1000 / FINE);
  while (levels[levels.length - 1].bins > 256) levels.push(coarser(levels[levels.length - 1], 2));
  var holes = [], hole = -1;                     /* [ms, ms]: nobody listened */
  for (var h = 0; h <= levels[0].bins; h++) {
    if (h < levels[0].bins && !levels[0].n[h]) { if (hole < 0) hole = h; }
    else if (hole >= 0) { holes.push([hole * FINE, h * FINE]); hole = -1; }
  }

  var TONES = new Uint32Array(256);
  for (var i = 0; i < 256; i++) {
    var tone = D.shade(i / 255);
    TONES[i] = (255 << 24 | tone[2] << 16 | tone[1] << 8 | tone[0]) >>> 0;
  }
  function tile(level, i) {                      /* where nobody listened it stays clear */
    var tiles = level.tiles || (level.tiles = []), wide = Math.min(TILE, level.bins - i * TILE), c, g, pixels, out;
    if (tiles[i]) return tiles[i];
    c = document.createElement("canvas"); c.width = wide; c.height = SPOTS;
    g = c.getContext("2d"); pixels = g.createImageData(wide, SPOTS); out = new Uint32Array(pixels.data.buffer);
    for (var x = 0; x < wide; x++) {
      var b = i * TILE + x, k = 255 / (FULL * level.n[b]);
      if (level.n[b]) for (var p = first; p < last; p++) {
        var v = level.sum[b * SPOTS + p];
        out[(SPOTS - 1 - p) * wide + x] = TONES[v ? Math.max(1, Math.min(255, Math.round(v * k))) : 0];
      }
    }
    g.putImageData(pixels, 0, 0);
    return tiles[i] = c;
  }
  /* How busy the shown part of the band was, for each column; NaN where nobody listened */
  function loads(level) {
    if (level.of === places) return level.load;
    level.busiest = 0;
    var there = places.filter(function (p) { return p >= first && p < last; });
    level.of = places; level.load = new Float32Array(level.bins);
    for (var b = 0; b < level.bins; b++) {
      for (var i = 0, sum = 0; i < there.length; i++) sum += level.sum[b * SPOTS + there[i]];
      level.load[b] = level.n[b] && there.length ? sum / (FULL * level.n[b] * there.length) : NaN;
      if (level.load[b] > level.busiest) level.busiest = level.load[b];
    }
    return level.load;
  }

  /* --- what is shown ------------------------------------------------------------------------- */
  var at = {}, from = 0, to = total, s = null, asked = false, keeping = null;
  var choice = W.read(W.remembered("show")), places = W.spots(choice, own);
  each("[data-rec]", function (el) { at[el.dataset.rec] = el; });
  var big = at.stage.querySelector("canvas"), small = at.small, room = D.widths(paint);
  var chips = W.chooser(at.choices, pick);
  var marks = list(study.events).filter(function (e) { return e && typeof e.ms === "number" && typeof e.words === "string"; }).slice(0, 60).map(mark);
  var lanes = [];                                /* names that do not overlap share a line; the list below has all */
  list(rec.names).slice().sort(function (a, b) { return a.from_ms - b.from_ms; }).forEach(function (x) {
    var lane = lanes.find(function (l) { return l[l.length - 1].to_ms < x.from_ms; });
    if (lane) lane.push(x); else if (lanes.length < 6) lanes.push([x]);
  });

  function clock(ms, tenths) {
    var t = Math.floor(ms / 1000);
    return Math.floor(t / 60) + ":" + ("0" + t % 60).slice(-2) + (tenths ? "." + Math.floor(ms % 1000 / 100) : "");
  }
  function ofDay(ms) {                           /* on the box's own clock, which the id tells */
    var id = String(rec.id), t = (+id.slice(9, 11) * 3600 + +id.slice(11, 13) * 60 + +id.slice(13, 15) + Math.floor(ms / 1000)) % 86400;
    return [t / 3600, t / 60 % 60, t % 60].map(function (n) { return ("0" + Math.floor(n)).slice(-2); }).join(":");
  }
  function look(a, b) {                          /* returns whether that is something else than before */
    var span = Math.max(LEAST, Math.min(total, b - a)), was = [from, to];
    from = Math.max(0, Math.min(total - span, a)); to = from + span;
    if (from === was[0] && to === was[1]) return false;
    clearTimeout(keeping); keeping = setTimeout(keep, 400);
    paint();
    return true;
  }
  function keep() {
    var all = from === 0 && to === total;
    W.remember({ show: choice, from: all ? null : (from / 1000).toFixed(1), to: all ? null : (to / 1000).toFixed(1) });
  }
  function zoom(by, ms) {                        /* what is at `ms` stays where it is */
    by = Math.max(LEAST / (to - from), Math.min(total / (to - from), by));
    return look(ms - (ms - from) * by, ms + (to - ms) * by);
  }
  function move(ms) { return look(from + ms, to + ms); }
  function pick(what) {
    choice = W.read(what); places = W.spots(choice, own);
    chips.set(choice, own); keep(); s = null; paint();
  }

  /* --- drawing --------------------------------------------------------------------------------- */
  function paint() {
    if (asked) return;
    asked = true;
    window.requestAnimationFrame(function () { asked = false; draw(); });
  }
  var NAME = 22, HEAT = 3 * SPOTS, CURVE = 46, GAP = 6;
  function measure() {
    var wide = room.of(at.stage), narrow = wide < 480, y, parts;
    if (wide < 120) return false;
    if (s && s.wide === wide && s.scale === D.sharp()) return true;
    s = { fresh: true, wide: wide, scale: D.sharp(), narrow: narrow, left: narrow ? 38 : 50, right: narrow ? 24 : 36 };
    s.plot = wide - s.left - s.right;
    s.marks = NAME * lanes.length; s.top = s.marks + (marks.length || lanes.length ? 28 : 18);
    s.axis = s.top + HEAT; s.busy = s.axis + 48; s.heard = s.busy + CURVE + 26;
    s.high = (list(rec.heard).length ? s.heard : s.busy) + CURVE + 6;
    parts = W.runs(places); y = s.top;
    s.each = (HEAT - GAP * (parts.length - 1)) / places.length;
    s.parts = parts.reverse().map(function (run) {                      /* the highest MHz on top */
      var part = { low: run[0], high: run[1], top: y, tall: (run[1] - run[0] + 1) * s.each };
      y += part.tall + GAP;
      return part;
    });
    [[big, s.high], [small, 44]].forEach(function (one) {
      one[0].width = Math.round(wide * s.scale); one[0].height = one[1] * s.scale; one[0].style.height = one[1] + "px";
    });
    s.hatch = D.hatching(big.getContext("2d"), s.scale);
    return true;
  }
  function xOf(ms) { return s.left + (ms - from) / (to - from) * s.plot; }
  function msAt(x) { return from + Math.max(0, Math.min(1, (x - s.left) / s.plot)) * (to - from); }
  function yOf(place) {
    var part = s.parts.find(function (p) { return place >= p.low && place <= p.high; });
    return part ? part.top + (part.high - place + .5) * s.each : null;
  }
  function placeAt(y) {
    var part = s.parts.find(function (p) { return y < p.top + p.tall + GAP / 2; }) || s.parts[s.parts.length - 1];
    return Math.max(part.low, Math.min(part.high, part.high - Math.floor((y - part.top) / s.each)));
  }
  function levelFor(msPerPixel) {
    return levels.find(function (l) { return l.size >= msPerPixel; }) || levels[levels.length - 1];
  }
  /* The looks between two moments into a box, in the canvas's own pixels */
  function heat(g, level, a, b, x, wide, low, high, y, tall) {
    var each = wide / (b - a), begin = Math.floor(a / level.size), end = Math.min(level.bins, Math.ceil(b / level.size));
    function px(bin) { return Math.round(x + (bin * level.size - a) * each); }
    for (var i = Math.floor(begin / TILE); i * TILE < end; i++) {
      var one = Math.max(begin, i * TILE), two = Math.min(end, (i + 1) * TILE);
      g.drawImage(tile(level, i), one - i * TILE, SPOTS - 1 - high, two - one, high - low + 1, px(one), y, px(two) - px(one), tall);
    }
  }
  function hatch(g, x, y, wide, tall) {          /* nobody listened there */
    g.fillStyle = "#0D121D"; g.fillRect(x, y, wide, tall);
    g.fillStyle = s.hatch; g.fillRect(x, y, wide, tall);
  }
  function box(g, x, y, wide, tall) { g.beginPath(); g.rect(x, y, wide, tall); g.clip(); }
  function draw() {
    if (!measure()) return;
    var g = big.getContext("2d"), c = s.scale, level = levelFor((to - from) / (s.plot * c));
    g.setTransform(1, 0, 0, 1, 0, 0);
    g.clearRect(0, 0, big.width, big.height);
    g.save();
    box(g, s.left * c, s.top * c, s.plot * c, HEAT * c);
    if (s.parts.length > 1) { g.fillStyle = D.LINE; g.fillRect(s.left * c, s.top * c, s.plot * c, HEAT * c); }
    g.imageSmoothingEnabled = false;
    s.parts.forEach(function (p) {
      var y = Math.round(p.top * c), tall = Math.round((p.top + p.tall) * c) - y, each = tall / (p.high - p.low + 1);
      heat(g, level, from, to, s.left * c, s.plot * c, p.low, p.high, y, tall);
      if (p.high >= last) hatch(g, s.left * c, y, s.plot * c, each * (p.high - Math.max(last, p.low) + 1));
      if (p.low < first) hatch(g, s.left * c, y + tall - each * (first - p.low), s.plot * c, each * (first - p.low));
      holes.forEach(function (h) {
        if (h[1] > from && h[0] < to) hatch(g, xOf(h[0]) * c, y, (xOf(h[1]) - xOf(h[0])) * c, tall);
      });
    });
    g.restore();
    g.setTransform(c, 0, 0, c, 0, 0);
    names(g); axes(g);
    curve(g, s.busy, "Busy: " + W.title(choice, own), loads(level), level, level.busiest, D.niceShare, D.percent);
    if (s.high > s.heard) curve(g, s.heard, "Wi-Fi heard, frames a second", framesOf(level), level, level.most, D.niceCount, D.grouped);
    marks.forEach(function (m) {
      var x = xOf(m.ms), there = m.ms >= from && m.ms <= to;
      m.el.hidden = !there;
      if (there) { m.el.style.left = x + "px"; m.el.style.top = s.top - 27 + "px"; }
    });
    if (s.fresh) { s.fresh = false; overview(); }
    at.window.hidden = from === 0 && to === total;
    at.window.style.left = s.left + from / total * s.plot + "px"; at.window.style.width = Math.max(4, (to - from) / total * s.plot) + "px";
    tellBusy();
  }
  function letters(g, size, colour, align) {
    g.font = size + "px InterS, system-ui, sans-serif"; g.fillStyle = colour; g.textAlign = align; g.textBaseline = "middle";
  }
  function names(g) {
    g.save();
    box(g, s.left, 0, s.plot, s.top);
    lanes.forEach(function (lane, i) {
      var y = i * NAME, until = -1e9;
      lane.forEach(function (x, k) {
        var next = lane[k + 1] ? xOf(lane[k + 1].from_ms) : s.left + s.plot + 6, a = Math.max(s.left - 6, xOf(x.from_ms)), b = Math.min(s.left + s.plot + 6, Math.max(xOf(x.to_ms), xOf(x.from_ms) + 3));
        if (b < s.left || a > s.left + s.plot) return;
        var maybe = x.sure === "maybe", words = x.name + (maybe ? "?" : ""), long, put;
        g.beginPath();
        if (g.roundRect) g.roundRect(a + .5, y + .5, b - a - 1, NAME - 5, 4); else g.rect(a + .5, y + .5, b - a - 1, NAME - 5);
        g.fillStyle = "#22304A"; g.strokeStyle = D.LINE; g.lineWidth = 1;
        if (!maybe) g.fill();
        g.stroke();
        letters(g, 12, D.INK, "left");
        long = g.measureText(words).width; put = Math.max(a, s.left) + 7;
        if (put + long + 6 > b) { words = x.short + (maybe ? "?" : ""); long = g.measureText(words).width; }
        if (put + long + 4 > b) put = b + 5;                            /* no room in it: beside it, up to the next one */
        if (put + long + 4 <= Math.max(b, next) && put > until) { g.fillText(words, put, y + 9.5); until = put + long; }
      });
    });
    g.restore();
  }
  function axes(g) {
    var steps = [100, 200, 500, 1000, 2000, 5000, 10000, 15000, 30000, 60000, 120000, 300000], c = 1 / s.scale;
    var each = steps.find(function (ms) { return ms / (to - from) * s.plot >= (s.narrow ? 52 : 70); }) || 600000;
    var up = [1, 2, 5, 10, 20].find(function (n) { return n * s.each >= 17; }) || 20;
    letters(g, 11.5, D.DIM, "center");
    for (var t = Math.ceil(from / each) * each; t <= to; t += each) {
      g.fillStyle = D.LINE; g.fillRect(Math.round(xOf(t) / c) * c, s.axis, c, 5);
      g.fillStyle = D.DIM; g.fillText(clock(t, each < 1000), Math.min(s.left + s.plot, xOf(t)), s.axis + 15);
    }
    s.parts.forEach(function (p) {
      letters(g, 11.5, D.DIM, "right");
      for (var n = Math.ceil(p.low / up) * up; n <= p.high; n += up) g.fillText(W.FIRST + n, s.left - 6, yOf(n));
      if (Math.ceil(p.low / up) * up > p.high) g.fillText(W.FIRST + p.low + 1, s.left - 6, yOf(p.low + 1));
      for (var ch = 1; ch <= 13; ch++) {
        n = W.middle(ch);
        if (n < p.low || n > p.high || p.high - p.low < 4) continue;
        letters(g, 11.5, ch === own ? "#22D3EE" : D.DIM, "left");
        g.fillText(ch, s.left + s.plot + 6, yOf(n));
      }
    });
    letters(g, 11, D.DIM, "right"); g.fillText("MHz", s.left - 6, s.top - 9);
    letters(g, 11, D.DIM, "right"); g.fillText("Wi-Fi", s.wide, s.top - 9);
  }
  function framesOf(level) {
    if (!level.fps) {
      level.most = 0;
      level.fps = level.frames.map(function (sum, b) {
        var v = level.known[b] ? sum / level.known[b] : NaN;
        if (v > level.most) level.most = v;
        return v;
      });
    }
    return level.fps;
  }
  function curve(g, top, title, values, level, most, nice, word) {      /* `most` of all of it: moving changes no scale */
    var points = [], begin = Math.floor(from / level.size), end = Math.min(level.bins, Math.ceil(to / level.size)), i;
    most = nice(most);
    letters(g, 11.5, D.DIM, "left"); g.fillText(title, s.left, top - 10);
    letters(g, 11.5, D.DIM, "right"); g.fillText(word(most), s.left - 6, top + 5); g.fillText("0", s.left - 6, top + CURVE - 3);
    g.fillStyle = "#22304A"; g.fillRect(s.left, top, s.plot, 1 / s.scale); g.fillRect(s.left, top + CURVE, s.plot, 1 / s.scale);
    for (i = begin; i < end; i++) {
      points.push(values[i] === values[i] ? [xOf((i + .5) * level.size), top + CURVE - values[i] / most * CURVE] : null);
    }
    g.save();
    box(g, s.left, top - 2, s.plot, CURVE + 4);
    if (title.charAt(0) === "W") for (i = begin; i < end; i++) {
      if (level.kicks[i]) { g.fillStyle = D.WARN; g.fillRect(xOf((i + .5) * level.size) - 1, top, 2, 10); }
    }
    D.trace(g, points, top + CURVE);
    g.strokeStyle = D.rgb(D.CYAN); g.lineWidth = 1.5; g.lineJoin = "round"; g.stroke();
    g.restore();
  }
  function overview() {                          /* it stands still; only the frame above it moves */
    var g = small.getContext("2d"), c = s.scale, a = s.left * c, wide = s.plot * c, high = small.height;
    g.setTransform(1, 0, 0, 1, 0, 0);
    g.clearRect(0, 0, small.width, high);
    g.save();
    box(g, a, 0, wide, high);
    g.fillStyle = "#0D121D"; g.fillRect(a, 0, wide, high);
    g.imageSmoothingEnabled = true;
    heat(g, levelFor(total / wide), 0, total, a, wide, 0, SPOTS - 1, 0, high);
    g.restore();
  }

  /* --- numbers beside it ---------------------------------------------------------------------- */
  function tellBusy() {
    var values = loads(seconds), sum = 0, n = 0, most = 0, ends = W.runs(places).map(function (r) { return W.FIRST + r[0] + " to " + (W.FIRST + r[1]); });
    for (var b = Math.floor(from / 1000); b < Math.min(seconds.bins, Math.ceil(to / 1000)); b++) {
      if (values[b] !== values[b]) continue;
      sum += values[b]; n++; most = Math.max(most, values[b]);
    }
    text(at.busy, W.title(choice, own) + (choice === "all" || /^\d/.test(choice) ? "" : " (" + ends.join(", ") + " MHz)") + ":");
    text(at.busyof, !n ? "nobody listened there" : "busy in " + D.percent(sum / n) + " of the looks" +
      (from > 0 || to < total ? " from " + clock(from) + " to " + clock(to) : "") + ", in the busiest second " + D.percent(most));
  }
  function under(ms, place) {                    /* what lies below the pointer */
    var level = levelFor((to - from) / (s.plot * s.scale)), b = Math.min(level.bins - 1, Math.floor(ms / level.size)), ch, out;
    var there = list(rec.names).filter(function (x) { return x.from_ms <= ms && ms <= x.to_ms; }).map(function (x) { return x.name + (x.sure ? " (" + x.sure + ")" : ""); });
    out = clock(ms, true) + " (" + ofDay(ms) + ")";
    if (place !== null) {
      ch = Math.round((place - 7) / 5);
      out += ", " + (W.FIRST + place) + " MHz" + (ch >= 1 && ch <= 13 && Math.abs(place - W.middle(ch)) <= 2 ? ", Wi-Fi channel " + ch : "") + ": " +
        (!level.n[b] || place < first || place >= last ? "nobody listened" : level.sum[b * SPOTS + place] ?
          "strong in " + D.percent(level.sum[b * SPOTS + place] / (FULL * level.n[b])) + " of the looks" : "nothing strong");
    }
    text(at.under, out + (level.known[b] ? ". Wi-Fi heard: " + D.grouped(framesOf(level)[b]) + " frames a second" : "") + (there.length ? ". " + there.join(", ") : ""));
  }
  function hint() {
    text(at.under, from > 0 || to < total ? "Shown: " + clock(from) + " to " + clock(to) + " of " + clock(total) + "." : "Shown: all of it, " + clock(total) + " minutes.");
  }
  function mark(e) {
    var words = e.words.replace(/^\d+:\d\d: ./, function (head) { return head.slice(-1).toUpperCase(); }), el = at.marks.appendChild(document.createElement("button"));
    el.type = "button"; el.className = "rec-mark"; el.textContent = "\u25be"; el.title = words;
    el.setAttribute("aria-label", clock(e.ms) + ": " + words);
    el.addEventListener("click", function () {
      marks.forEach(function (m) { m.el.className = "rec-mark" + (m.el === el ? " on" : ""); });
      text(at.under, clock(e.ms) + " (" + ofDay(e.ms) + "): " + words);
    });
    return { ms: e.ms, el: el };
  }

  /* --- pointer, wheel and keys ------------------------------------------------------------------ */
  function here(e, el) { var r = el.getBoundingClientRect(); return { x: e.clientX - r.left, y: e.clientY - r.top }; }
  function cross(p) {
    var inside = p && s && p.x >= s.left && p.x <= s.left + s.plot, on = inside && p.y >= s.top && p.y < s.axis;
    at.crossx.hidden = !inside; at.crossy.hidden = !on;
    if (!inside) { hint(); return; }
    at.crossx.style.left = p.x + "px"; at.crossx.style.top = s.top + "px"; at.crossx.style.height = s.high - s.top + "px";
    at.crossy.style.top = p.y + "px"; at.crossy.style.left = s.left + "px"; at.crossy.style.width = s.plot + "px";
    under(msAt(p.x), on ? placeAt(p.y) : null);
  }
  function watchBig() {
    var held = {}, along = null;
    function fingers() { return Object.keys(held).map(function (id) { return held[id]; }); }
    function drop(e) {
      delete held[e.pointerId];
      fingers().forEach(function (f) { f.ms = msAt(f.x); });
      if (!fingers().length) big.className = "";
      if (along) {
        var ends = [along.from, along.to].sort(function (a, b) { return a - b; });
        along = null; at.pick.hidden = true;
        if (e.type === "pointerup" && ends[1] > ends[0]) pick(W.FIRST + ends[0] + "-" + (W.FIRST + ends[1]));
      }
      if (e.pointerType !== "mouse") cross(null);
    }
    big.addEventListener("pointerdown", function (e) {
      var p = here(e, big);
      if (!s || e.button) return;
      if (big.setPointerCapture) big.setPointerCapture(e.pointerId);
      if (p.x < s.left && p.y >= s.top && p.y < s.axis) { along = { from: placeAt(p.y), to: placeAt(p.y) }; return; }
      held[e.pointerId] = { x: p.x, ms: msAt(p.x) };
      if (e.pointerType === "mouse") big.className = "held";
      cross(fingers().length > 1 ? null : p);
    });
    big.addEventListener("pointermove", function (e) {
      var p = here(e, big), two, span, one;
      if (!s) return;
      if (along) {
        along.to = placeAt(p.y);
        var up = Math.min(yOf(along.from), yOf(along.to)) - s.each / 2, down = Math.max(yOf(along.from), yOf(along.to)) + s.each / 2;
        at.pick.style.left = 0; at.pick.style.width = s.left + s.plot + "px"; at.pick.style.top = up + "px"; at.pick.style.height = down - up + "px";
        at.pick.hidden = false;
        text(at.under, W.FIRST + Math.min(along.from, along.to) + " to " + (W.FIRST + Math.max(along.from, along.to)) + " MHz");
        return;
      }
      if (!held[e.pointerId]) {
        if (e.pointerType === "mouse") { big.className = p.x < s.left && p.y >= s.top && p.y < s.axis ? "along" : ""; cross(p); }
        return;
      }
      held[e.pointerId].x = p.x;
      two = fingers();
      if (two.length > 1) {                      /* both fingers stay where they were in time */
        span = (two[1].ms - two[0].ms) / (two[1].x - two[0].x);
        if (span > 0 && isFinite(span)) { one = two[0].ms - (two[0].x - s.left) * span; look(one, one + span * s.plot); }
      } else {
        one = two[0].ms - (p.x - s.left) / s.plot * (to - from);
        look(one, one + to - from); cross(p);
      }
    });
    ["pointerup", "pointercancel"].forEach(function (what) { big.addEventListener(what, drop); });
    big.addEventListener("pointerleave", function () { if (!fingers().length && !along) cross(null); });
    /* Who scrolls the page past the picture does not want to zoom: only a turn of the wheel that
       begins above the picture does. */
    var turned = -1e9, ours = false;
    window.addEventListener("wheel", function (e) {
      if (e.timeStamp - turned > 350) ours = e.target === big;
      turned = e.timeStamp;
    }, { passive: true, capture: true });
    big.addEventListener("wheel", function (e) {
      var by = e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? 400 : 1, x = e.deltaX || (e.shiftKey ? e.deltaY : 0);
      if (!s || !ours && !e.ctrlKey) return;
      if (Math.abs(x) > Math.abs(e.deltaY) || e.shiftKey) { if (move(x * by / s.plot * (to - from))) e.preventDefault(); return; }
      var other = zoom(Math.exp(Math.max(-300, Math.min(300, e.deltaY * by)) * .0018), msAt(here(e, big).x));
      if (other || e.deltaY < 0) e.preventDefault();                    /* all of it is shown: the page goes on */
    }, { passive: false });
    big.addEventListener("keydown", function (e) {
      var what = { ArrowLeft: "left", ArrowRight: "right", "+": "in", "=": "in", "-": "out", "0": "all" }[e.key], span = to - from;
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      if (what) act(what); else if (e.key === "Home") look(0, span); else if (e.key === "End") look(total - span, total); else return;
      e.preventDefault(); hint();
    });
  }
  function act(what) {
    var span = to - from, middle = (from + to) / 2;
    if (what === "in") zoom(.5, middle); else if (what === "out") zoom(2, middle);
    else if (what === "left") move(-span * .3); else if (what === "right") move(span * .3); else look(0, total);
  }
  function watchSmall() {                        /* a drag chooses a part, a press moves there */
    var begun = null;
    function ms(e) { return Math.max(0, Math.min(1, (here(e, small).x - s.left) / s.plot)) * total; }
    small.addEventListener("pointerdown", function (e) {
      if (!s || e.button) return;
      begun = { ms: ms(e), x: e.clientX, far: false };
      if (small.setPointerCapture) small.setPointerCapture(e.pointerId);
    });
    small.addEventListener("pointermove", function (e) {
      if (!begun) return;
      begun.far = begun.far || Math.abs(e.clientX - begun.x) > 5;
      if (begun.far) { look(Math.min(begun.ms, ms(e)), Math.max(begun.ms, ms(e))); hint(); }
    });
    small.addEventListener("pointerup", function () {
      var half = (to - from) / 2;
      if (begun && !begun.far) { look(begun.ms - half, begun.ms + half); hint(); }
      begun = null;
    });
    small.addEventListener("pointercancel", function () { begun = null; });
  }
  function toPicture() { document.getElementById("rec-picture").scrollIntoView({ block: "start", behavior: D.still() ? "auto" : "smooth" }); }

  watchBig(); watchSmall();
  each("[data-do]", function (b) { b.addEventListener("click", function () { act(b.dataset.do); hint(); }); });
  each("[data-share]", function (el) { el.style.background = D.rgb(D.shade(+el.dataset.share)); });
  each(".rec-at", function (b) {                 /* a place in the band, or a moment, out of the lists */
    b.addEventListener("click", function () {
      if (b.dataset.ms) look(+b.dataset.ms - 10000, +b.dataset.ms + 20000); else pick(b.dataset.show);
      hint(); toPicture();
    });
  });
  room.watch(at.stage);
  var asked_ = [W.remembered("from"), W.remembered("to")].map(function (v) { return v === null ? NaN : 1000 * +v; });
  chips.set(choice, own);
  if (asked_[1] > asked_[0]) look(asked_[0], asked_[1]);
  hint(); draw();
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(paint);           /* the letters on the canvas */
})();
