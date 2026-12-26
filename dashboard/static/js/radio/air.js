/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   Live picture of the air on the Radio page. templates/radio/air.html has written the reason,
   the names and the saved examples already; this keeps them up to date and adds what needs a
   script: the picture, how much Wi-Fi is heard, the numbers for each channel and the buttons.

   The box keeps the last minute and the last seconds in tenths ("flow", "heard"); Radio's "pulse"
   always has them whole, so whoever opens the page sees the same picture at once and nothing is
   collected here. What flows is drawn a little behind the newest value (follow), at most 30 times
   a second, only while it runs and can be seen, and in steps for people who asked their device for
   less motion. The names and states come in the view, only when they change. Every text is written
   with Radio.text: nothing that comes from the box can become HTML. */
(function () {
  "use strict";
  var R = window.Radio;
  if (!R) return;
  var LETTERS = "0123456789ABCDEFGHIJK";         /* heard in so many of LOOKS; anything else: not listened */
  var SPOTS = 84, ROWS = 60, LOOKS = 20;         /* 2400 to 2483 MHz; a row is one second */
  var EXAMPLE = 60, NUMBERS = 10;                /* seconds */
  var FAST = 100, SECOND = 10, SPAN = 300;       /* tenths: the upper zone, the bars, the graph */
  var MARK = 14;                                 /* pixels: a disconnect message in the graph */
  var KEEP = 160;                                /* tenths that the small picture holds */
  var SIDE = 20;                                 /* pixels beside the picture, for the names of its zones */
  var CARD = [21, 29, 44], CYAN = [34, 211, 238], WHITE = [255, 255, 255];      /* as in sentinel.css */
  var LINE = "#31425f", INK = "#EAF1FB", PEAK = "#5BE6F7", WARN = "#FBBF24";
  var READONLY = "This dashboard is read-only. Start the picture on the front panel, then it shows here too.";

  var at = {}, now = {};                         /* the places of the section; the newest view */
  var quick = null, lost = "";                   /* the newest pulse; why it is not fresh any more */
  var asked = "";                                /* "start" or "stop" until the box shows it */
  var wish = false, again = false;               /* the picture was wanted here; it was begun anew */
  var rows = {}, order = "", armed = "", disarm = null;                  /* the examples */
  var mine = "", begun = false;                  /* the kind that is being saved from here; the box said so */
  var width = 0, tallest = 0, named = "";        /* of the section; of the list of names; what it says */
  var marked = -1, heir = null;                  /* the own channel below the picture; see leave() */
  var board = {};                                /* what is known of the sensor board */

  /* --- small helpers ---------------------------------------------------------- */
  function list(x) { return Array.isArray(x) ? x : []; }
  function cls(el, name) { if (el.className !== name) el.className = name; }
  function many(n, thing) { return n + " " + thing + (n === 1 ? "" : "s"); }
  function onScreen() {
    var r = at.all.getBoundingClientRect();
    return !document.hidden && r.bottom > 0 && r.top < window.innerHeight;
  }
  /* A button that goes away under the keyboard hands over to its `heir`, once that is there. */
  function leave(el) {
    if (el === document.activeElement) { heir = el.heir || null; el.blur(); }
  }
  function show(el, yes) {
    if (!el || el.hidden === !yes) return;
    if (!yes) leave(el);
    el.hidden = !yes;
  }
  function handOver() {
    if (heir && document.activeElement && document.activeElement !== document.body) heir = null;
    if (heir && !heir.hidden && !heir.disabled && heir.className.indexOf(" off") < 0) {
      heir.focus({ preventScroll: true }); heir = null;
    }
  }

  /* --- what the letters say --------------------------------------------------------- */
  /* 84 numbers from 0 to 20, null where nobody listened; null for a second without any */
  function read(row) {
    if (typeof row !== "string" || !row) return null;
    var out = [], heard = false;
    for (var i = 0; i < SPOTS; i++) {
      var n = i < row.length ? LETTERS.indexOf(row.charAt(i)) : -1;
      out.push(n < 0 ? null : n);
      heard = heard || n >= 0;
    }
    return heard ? out : null;
  }
  /* The share of the looks with something strong, 0 to 1, over these rows and spots */
  function share(some, from, to) {
    var sum = 0, looks = 0;
    some.forEach(function (row) {
      for (var i = Math.max(0, from); row && i <= to && i < SPOTS; i++) {
        if (row[i] !== null) { sum += row[i]; looks += LOOKS; }
      }
    });
    return looks ? sum / looks : null;
  }
  function middle(channel) { return 7 + 5 * channel; }          /* the spot of a Wi-Fi channel */
  function own() {
    var c = now.own_channel;
    return typeof c === "number" && c >= 1 && c <= 13 && c === Math.floor(c) ? c : 0;
  }

  /* --- the colours ------------------------------------------------------------------- */
  function mix(a, b, part) {
    return a.map(function (v, i) { return Math.round(v + (b[i] - v) * part); });
  }
  /* The square root, or an ordinary day (busy in 2 to 6 of 100 looks) would be black. */
  function shade(part) {
    var s = Math.sqrt(part);
    return !part ? CARD : s < .8 ? mix(CARD, CYAN, .25 + .75 * s / .8) : mix(CYAN, WHITE, (s - .8) / .2 * .7);
  }
  function rgb(tone) { return "rgb(" + tone.join(",") + ")"; }
  var TONES = LETTERS.split("").map(function (_, i) { return shade(i / LOOKS); }), SHADES = TONES.map(rgb);
  function hatching(g, scale) {
    var tile = document.createElement("canvas"), t = tile.getContext("2d"), side = 6 * scale;
    tile.width = tile.height = side;
    t.strokeStyle = LINE; t.lineWidth = scale; t.beginPath();
    [-side, 0, side].forEach(function (x) { t.moveTo(x - 1, side + 1); t.lineTo(x + side + 1, -1); });
    t.stroke();
    return g.createPattern(tile, "repeat");
  }

  /* --- time that flows ----------------------------------------------------------------- */
  /* The box numbers its tenths of a second. This says which moment is shown now: so far behind the
     newest one that the next values are there before they are needed, however unevenly they come,
     and never more than that. It runs evenly; only after a longer hole it jumps. */
  function follow() {
    var n = -1, ms = 100, zero = 0, waits = [], head = null, was = 0;
    return {
      newest: function () { return n; },
      forget: function () { n = -1; waits = []; head = null; },
      /* takes the newest number; returns how many are new, Infinity when all begins anew */
      take: function (flow, t) {
        var fresh = flow.n - n, offset = t - flow.n * flow.ms;
        if (!fresh && flow.ms === ms) return 0;
        if (n < 0 || fresh < 0 || fresh > KEEP || flow.ms !== ms) { fresh = Infinity; zero = offset; waits = []; head = null; }
        else {
          zero = Math.min(offset, zero + (t - was) / 1000);          /* two clocks drift a little */
          waits.push([t, (t - zero) / ms - n - 1]);
          waits = waits.filter(function (w) { return t - w[0] < 4000; });
        }
        n = flow.n; ms = flow.ms;
        return fresh;
      },
      /* the moment at the edge of the picture: the end of the newest tenth that is shown */
      at: function (t) {
        var lag = waits.reduce(function (most, w) { return Math.max(most, w[1]); }, 1.5);
        var goal = (t - zero) / ms - Math.min(15, lag + .5), gone = (t - was) / ms;
        if (still || n < 0) return n + 1;
        if (head === null || Math.abs(goal - head) > 20) head = goal;
        else { head += gone; head += (goal - head) * Math.min(1, gone * .05); }
        was = t;
        return head = Math.min(head, n + 1);
      }
    };
  }

  /* --- the picture ------------------------------------------------------------------- */
  /* Its rows are kept in small pictures, one pixel for a spot, and drawn enlarged from there. In
     `strip` every tenth stands twice, KEEP rows apart: so any 100 on end are one piece. */
  var strip = document.createElement("canvas"), minute = document.createElement("canvas");
  var tenths = [], air = follow(), wifi = follow(), size = null, plot = null;
  var bar = [], peak = [], want = [], drawn = {};
  strip.width = minute.width = SPOTS; strip.height = 2 * KEEP; minute.height = ROWS;

  function tint(pixels, y, row) {                /* not listened stays clear, the hatching shows there */
    for (var x = 0, i = 4 * SPOTS * y; x < SPOTS; x++, i += 4) {
      var tone = row && row[x] !== null ? TONES[row[x]] : null;
      for (var k = 0; k < 3; k++) pixels.data[i + k] = tone ? tone[k] : 0;
      pixels.data[i + 3] = tone ? 255 : 0;
    }
  }
  function keep(flow, fresh) {
    var g = strip.getContext("2d"), line = g.createImageData(SPOTS, 1);
    for (var i = Math.min(KEEP, fresh) - 1; i >= 0; i--) {
      var place = (flow.n - i) % KEEP;
      tenths[place] = read(flow.rows[i]);
      tint(line, 0, tenths[place]);
      g.putImageData(line, 0, KEEP - 1 - place); g.putImageData(line, 0, 2 * KEEP - 1 - place);
    }
  }
  /* Asking for a width makes the browser work out the whole page, too much for every second: so it
     is told when one changes, and asked only where it cannot do that. */
  var widths = {};
  function widthOf(name) { return widths[name] || at[name].clientWidth; }
  function watchWidths() {
    if (!window.ResizeObserver) return;
    var watcher = new window.ResizeObserver(function (all) {
      var other = false;
      all.forEach(function (e) {
        var name = e.target.dataset.air, wide = Math.round(e.contentRect.width);
        other = other || widths[name] !== wide; widths[name] = wide;
      });
      if (other) paintPicture();
    });
    watcher.observe(at.picture); watcher.observe(at.plot);
  }
  function measure() {
    var room = widthOf("picture") - 2 - SIDE, small = room < 380;        /* 2: the frame's lines */
    if (room < SPOTS) return null;                                           /* not on the screen */
    var scale = Math.max(1, Math.round(window.devicePixelRatio || 1)), s = { scale: scale };
    s.wide = Math.floor(room * scale / SPOTS); s.width = SPOTS * s.wide;
    s.floor = (small ? 44 : 64) * scale; s.fast = s.floor + scale;           /* the bars, the upper zone */
    s.tenth = Math.round((small ? 1.5 : 2) * scale); s.end = s.fast + FAST * s.tenth;
    s.minute = s.end + 6 * scale; s.row = (small ? 2 : 3) * scale;           /* the lower zone */
    s.height = s.minute + ROWS * s.row;
    return s;
  }
  function fit() {                               /* the canvas and the names of the zones */
    var c = at.canvas, s = measure();
    if (!s) return false;
    if (!size || c.width !== s.width || c.height !== s.height) {
      c.width = s.width; c.height = s.height;
      c.style.width = at.axis.style.width = s.width / s.scale + 2 + "px";
      c.style.height = s.height / s.scale + 2 + "px";
      [[s.fast, s.end], [s.minute, s.height]].forEach(function (zone, i) {
        var name = at.zones.children[i];
        name.style.top = zone[0] / s.scale + 1 + "px"; name.style.height = (zone[1] - zone[0]) / s.scale + "px";
      });
      s.hatch = hatching(c.getContext("2d"), s.scale);
      size = s;
    }
    return true;
  }
  function enlarge(g, from, y, rows, top, high) {
    g.fillStyle = size.hatch; g.fillRect(0, top, size.width, rows * high);
    g.imageSmoothingEnabled = false;
    g.drawImage(from, 0, y, SPOTS, rows, 0, top, size.width, rows * high);
  }
  /* What stands still: the last minute, and all of it while nothing runs */
  function draw(seconds, live) {
    var g = at.canvas.getContext("2d"), small = minute.getContext("2d"), pixels;
    if (!fit()) return;
    drawn = {};
    g.fillStyle = SHADES[0]; g.fillRect(0, 0, size.width, size.height);
    if (!seconds.length && air.newest() < 0) return;
    pixels = small.createImageData(SPOTS, ROWS);
    for (var y = 0; y < ROWS; y++) tint(pixels, y, seconds[y]);
    small.putImageData(pixels, 0, 0);
    enlarge(g, minute, 0, ROWS, size.minute, size.row);
    g.fillStyle = LINE; g.fillRect(0, size.floor, size.width, size.scale); g.fillRect(0, size.end, size.width, size.minute - size.end);
    if (live) { g.fillStyle = size.hatch; g.fillRect(0, 0, size.width, size.floor); step(performance.now(), true); }
    else flow(g, air.newest() + 1);
  }
  /* The upper zone at one moment; true when its newest row is another one */
  function flow(g, head) {
    var top = Math.ceil(head) - 1, under = Math.round((top + 1 - head) * size.tenth), other = top !== drawn.top;
    if (!other && under === drawn.under) return false;
    drawn.top = top; drawn.under = under;
    if (top >= 0) enlarge(g, strip, KEEP - 1 - top % KEEP + under / size.tenth, FAST, size.fast, size.tenth);
    else { g.fillStyle = size.hatch; g.fillRect(0, size.fast, size.width, FAST * size.tenth); }
    return other;
  }
  /* How busy it was in the last second, with a mark for the highest a moment ago, and as a thin
     line how busy it was at the start: that over five spots, for a letter only has steps of 5 in
     100 looks and the line would jump between two of them */
  function wanted(top) {
    var last = [];
    for (var i = 0; i < SECOND && i <= top; i++) last.push(tenths[(top - i) % KEEP]);
    for (var x = 0; x < SPOTS; x++) {
      var part = share(last, x, x);
      want[x] = part === null ? null : Math.sqrt(part);
    }
  }
  function bars(g, gone) {
    var s = size, high = s.floor - 4 * s.scale, gap = s.wide > 4 * s.scale ? s.scale : 0, x, up, most;
    var near = still ? 1 : 1 - Math.exp(-gone / 120), start, joined = false, same = !!drawn.bars;
    if (!same) drawn.bars = [];
    for (x = 0; x < SPOTS; x++) {
      if (want[x] === null) { bar[x] = peak[x] = null; same = same && drawn.bars[x] === -1; drawn.bars[x] = -1; continue; }
      bar[x] = typeof bar[x] === "number" ? bar[x] + (want[x] - bar[x]) * near : want[x];
      peak[x] = Math.max(bar[x], (peak[x] || 0) - gone / 8000);              /* 8 s from top to bottom */
      up = Math.round(bar[x] * high) * 1000 + Math.round(peak[x] * high);
      same = same && drawn.bars[x] === up; drawn.bars[x] = up;
    }
    if (same) return;
    g.fillStyle = s.hatch; g.fillRect(0, 0, s.width, s.floor);
    for (x = 0; x < SPOTS; x++) {
      if (want[x] === null) continue;
      up = Math.floor(drawn.bars[x] / 1000); most = drawn.bars[x] % 1000;
      g.fillStyle = SHADES[0]; g.fillRect(x * s.wide, 0, s.wide, s.floor);
      if (up) { g.fillStyle = rgb(CYAN); g.fillRect(x * s.wide, s.floor - up, s.wide - gap, up); }
      if (most > 1) { g.fillStyle = PEAK; g.fillRect(x * s.wide, s.floor - most - s.scale, s.wide - gap, s.scale); }
    }
    start = read(quick && quick.start);
    if (!start) return;
    g.strokeStyle = INK; g.lineWidth = 1.5 * s.scale; g.lineJoin = "round"; g.beginPath();
    for (x = 0; x < SPOTS; x++) {
      if (start[x] === null) { joined = false; continue; }
      g[joined ? "lineTo" : "moveTo"]((x + .5) * s.wide,
        s.floor - Math.round(Math.sqrt(share([start], x - 2, x + 2)) * high) - s.scale);
      joined = true;
    }
    g.stroke();
  }

  /* --- how much Wi-Fi is heard --------------------------------------------------------- */
  function isFlow(x) { 
    return !!x && typeof x === "object" && typeof x.n === "number" && x.n >= 0 && x.n % 1 === 0 &&
      typeof x.ms === "number" && x.ms > 0 && Array.isArray(x.rows);
  }
  function heard() { return quick && isFlow(quick.heard) ? quick.heard : null; }
  function count(x) { return typeof x === "number" && x >= 0 && x < 1e9 ? x : null; }
  function value(row, i) { return Array.isArray(row) ? count(row[i]) : null; }
  function grouped(n) { return String(Math.round(n)).replace(/\B(?=(\d{3})+$)/g, ","); }
  function weight(n) {
    return n === null ? "" : (n < 1000 ? "under 1 KB" : n < 1e6 ? Math.round(n / 1000) + " KB" :
      (n / 1e6).toFixed(1) + " MB") + " a second";
  }
  function nice(most) {                          /* 100, 200, 300, 500, 1000 ... */
    var ten = 100;
    while (ten * 10 < most) ten *= 10;
    return ten * [1, 2, 3, 5, 10].find(function (n) { return most <= n * ten; });
  }
  function fitPlot() {
    var c = at.graph, scale = Math.max(1, Math.round(window.devicePixelRatio || 1));
    var wide = (widthOf("plot") - 2) * scale, same = plot && plot.width === wide && plot.scale === scale;
    var high = same ? plot.height : c.clientHeight * scale;
    if (wide < SPOTS || !high) return false;
    if (c.width !== wide || c.height !== high) { c.width = wide; c.height = high; }
    plot = { scale: scale, width: wide, height: high, top: plot && plot.top || 0, goal: plot && plot.goal || 0 };
    return true;
  }
  function newScale(rows) {                      /* up at once, down only when there is much room */
    var most = 0;
    for (var i = 0; i < SPAN && i < rows.length; i++) most = Math.max(most, value(rows[i], 0) || 0);
    var goal = nice(most * 1.05);
    if (goal < plot.goal) goal = Math.min(plot.goal, nice(most * 1.3));
    if (goal === plot.goal) return;
    if (!plot.top) plot.top = goal;
    plot.goal = goal;
    R.text(at.ticks.children[0], grouped(goal)); R.text(at.ticks.children[1], grouped(goal / 2));
  }
  function graph(t, gone) {
    var f = heard(), p = plot, g = at.graph.getContext("2d"), points = [], i, x, v;
    if (!f || !p) return;
    var head = wifi.at(t), wide = p.width / SPAN, edge = Math.round(head * wide), s = p.scale;
    if (f.rows !== p.rows) { p.rows = f.rows; newScale(f.rows); }
    p.top += (p.goal - p.top) * (still || Math.abs(p.goal - p.top) < p.goal / 200 ? 1 : 1 - Math.exp(-gone / 150));
    if (edge === p.edge && p.top === p.was && p.rows === p.done) return;
    p.edge = edge; p.was = p.top; p.done = p.rows; p.head = head;
    g.clearRect(0, 0, p.width, p.height);
    g.fillStyle = LINE; g.fillRect(0, Math.round(p.height / 2), p.width, s);
    for (i = 0; i < f.rows.length; i++) {        /* from the newest at the right to the oldest */
      x = p.width - edge + (f.n - i + .5) * wide;
      if (x < -wide) break;
      if (value(f.rows[i], 2)) {                 /* a mark at the top; in a flood of them the line stays readable */
        g.globalAlpha = .2; g.fillStyle = WARN; g.fillRect(Math.round(x - s), MARK * s, 2 * s, p.height);
        g.globalAlpha = 1; g.fillRect(Math.round(x - s), 0, 2 * s, MARK * s);
      }
      v = value(f.rows[i], 0);
      points.push(v === null ? null : [x, p.height - s - Math.min(1, v / p.top) * (p.height - 3 * s)]);
    }
    trace(g, points, p.height);
    g.strokeStyle = rgb(CYAN); g.lineWidth = 2 * s; g.lineJoin = "round"; g.stroke();
  }
  /* The line, and below it a light area; what is not known interrupts both */
  function trace(g, points, floor) {
    var from = null;
    g.fillStyle = "rgba(" + CYAN.join(",") + ",.12)"; g.beginPath();
    points.concat(null).forEach(function (p, i) {
      if (p) { if (from) g.lineTo(p[0], p[1]); else { from = p; g.moveTo(p[0], floor); g.lineTo(p[0], p[1]); } }
      else if (from) { g.lineTo(points[i - 1][0], floor); from = null; }
    });
    g.fill();
    g.beginPath();
    points.forEach(function (p, i) { if (p) g[i && points[i - 1] ? "lineTo" : "moveTo"](p[0], p[1]); });
  }
  function mean(rows, i) {
    var known = rows.map(function (row) { return value(row, i); }).filter(function (v) { return v !== null; });
    return known.length ? known.reduce(function (a, b) { return a + b; }) / known.length : null;
  }
  function tellHeard() {                         /* the numbers: twice a second, or nobody could read them */
    var f = heard(), live = now.state === "ok" && !lost, most = null, away, row, ago;
    if (!f) return;
    var last = f.rows.slice(0, SECOND), fps = live ? mean(last, 0) : null;
    R.text(at.fps, fps === null ? "\u2013" : grouped(fps));
    R.text(at.bytes, live ? weight(mean(last, 1)) : "");
    show(at.cross, pointer !== null && !!plot);
    if (pointer !== null && plot && plot.head) {           /* what stood where somebody points */
      away = Math.max(0, Math.min(SPAN - 1, (1 - pointer / (plot.width / plot.scale)) * SPAN));
      row = f.rows[f.n - Math.ceil(plot.head - away) + 1]; ago = Math.round(away / SECOND);
      at.cross.style.left = Math.round(pointer) + 1 + "px";
      R.text(at.then, (ago ? ago + " s ago: " : "Now: ") + (value(row, 0) === null ? "not known" :
        [grouped(value(row, 0)) + " frames a second", weight(value(row, 1)),
         value(row, 2) ? many(value(row, 2), "disconnect message") : ""].filter(Boolean).join(", ")));
      return;
    }
    f.rows.slice(0, SPAN).forEach(function (r) { var v = value(r, 0); if (v !== null) most = Math.max(most || 0, v); });
    R.text(at.then, most === null ? "" : "Highest in these 30 seconds: " + grouped(most) + " frames a second");
  }
  function paintHeard(live) {
    var f = heard(), channel = count(board.channel);
    show(at.heard, !!f && f.rows.some(function (row) { return value(row, 0) !== null; }));
    if (at.heard.hidden) return;
    cls(at.heard, "air-heard air-js" + (live ? "" : " old"));
    R.text(at.where, channel ? ", here on channel " + channel : "");
    R.text(at.coarse, board.addition ? "At the moment a new value comes only every 5 seconds." :
      "A new value comes only every 5 seconds. For ten a second the board needs the radio addition.");
    show(at.coarse, f.fine !== true); show(at.kicks, f.fine === true);
    if (fitPlot()) graph(performance.now(), 0);
    tellHeard();
  }

  /* --- the movement -------------------------------------------------------------------- */
  var EACH = 30, ticking = false, stepped = 0, told = 0, flowing = false, pointer = null;
  var seen = { air: false, heard: false };       /* which of the two is on the screen */
  var less = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : { matches: false };
  var still = less.matches;
  function inView(el) {
    var r = el.getBoundingClientRect();
    return r.bottom > 0 && r.top < window.innerHeight;
  }
  function step(t, all) {
    var gone = Math.max(0, Math.min(1000, t - stepped)), g = at.canvas.getContext("2d");
    stepped = t;
    if (size && (all || seen.air)) {
      if (flow(g, air.at(t))) wanted(drawn.top);
      if (want.length) bars(g, gone);
    }
    if (seen.heard) graph(t, gone);
    if (t - told >= 500 || t < told) { told = t; tellHeard(); }
  }
  function tick(t) {
    ticking = false;
    if (!flowing || !(seen.air || seen.heard) || document.hidden) return;                /* the next pulse wakes it again */
    if (still || t - stepped >= EACH) step(still ? performance.now() : t);
    wake();
  }
  function wake() {
    if (ticking || !flowing || !(seen.air || seen.heard)) return;
    ticking = true;
    if (still) setTimeout(tick, 500); else window.requestAnimationFrame(tick);
  }
  function take(values) {                        /* the newest tenths of both flows */
    var t = performance.now(), f = isFlow(values.flow) ? values.flow : null, h = values.heard;
    if (f) keep(f, air.take(f, t)); else if (air.newest() >= 0) { air.forget(); tenths = []; want = []; }
    if (isFlow(h)) wifi.take(h, t); else wifi.forget();
  }
  /* "9 looks a second": how often a new row comes, and why it is slower just now */
  function paintPace(live) {
    var rate = live && quick ? count(quick.rate) : null;
    if (rate === null) said = null; else if (said === null || Math.abs(rate - said) > .7) said = rate;
    R.text(at.rate, !said ? "" : said >= 1.5 ? Math.round(said) + " looks a second" :
      said >= .75 ? "1 look a second" : "A look every " + Math.round(1 / said) + " seconds");
    R.text(at.pace, live ? now.pace_note : "");
  }
  var said = null;                               /* the rate that stands there; it must not flicker */

  /* The Wi-Fi channels below it. The number stands exactly at its place; one that would touch
     the words of the own channel gives way to it. */
  function axis() {
    var yours = own(), first = true;
    if (marked === yours || !widthOf("picture")) return;
    marked = yours;
    R.clear(at.axis);
    [1, 6, 11, 13].concat(yours).sort(function (a, b) { return a - b; }).forEach(function (ch, i, all) {
      if (!ch || all.indexOf(ch) !== i || yours && ch !== yours && ch >= yours - 1 && ch <= yours + 3) return;
      var mark = R.make("span", ch === yours ? "own" : "");
      mark.style.left = (middle(ch) + .5) / SPOTS * 100 + "%";
      mark.appendChild(R.make("i", "", first ? (widthOf("picture") < 400 ? "Wi-Fi " : "Wi-Fi channel ") : ""));
      mark.appendChild(R.make("span", "", ch));
      mark.appendChild(R.make("i", "", ch === yours ? ", yours" : ""));
      at.axis.appendChild(mark);
      first = false;
    });
  }
  function paintPicture() {
    var seconds = list(quick && quick.rows).slice(0, ROWS).map(read), v = now, chip = "", head = v.headline || "";
    var starts = asked === "start", idle = v.state === "off" && !starts, live = v.state === "ok" && !lost;
    if (starts) chip = "Listening";
    else if (idle) chip = R.readonly ? READONLY : "";
    else if (v.state !== "ok") chip = v.active ? "Paused" : "Stopped";
    else chip = lost || (seconds.some(Boolean) ? "" : "Listening");
    show(at.picture, idle || starts || v.state === "ok" || v.state === "waiting" || seconds.some(Boolean));
    R.text(at.chip, chip); show(at.chip, !!chip.trim());
    show(at.show, idle);
    if (at.stop) {                               /* keeps its room, or everything below would jump */
      if (!v.active) leave(at.stop);
      cls(at.stop, "btn" + (v.active ? "" : " off"));
    }
    cls(at.frame, "air-frame" + (live || !seconds.length && air.newest() < 0 ? "" : " old"));
    if (at.canvas.getAttribute("aria-label") !== head) at.canvas.setAttribute("aria-label", head);
    flowing = live;
    draw(seconds, live);
    axis();
    paintPace(live);
    paintHeard(live);
    wake();
    paintNumbers(seconds, live);
  }

  /* --- the same in numbers -------------------------------------------------------------- */
  function of100(part, rough) {                  /* the start comes in steps of 5: 0 is anything under 2.5 */
    return part === null ? "–" : rough && !part ? "under 3" : part > 0 && part < .005 ? "under 1" :
      String(Math.round(100 * part));
  }
  function paintNumbers(seconds, live) {
    if (!at.numbers.open) return;
    var yours = own(), start = read(quick && quick.start), n = 0;
    [1, 6, 11].concat(yours).sort(function (a, b) { return a - b; }).forEach(function (ch, i, all) {
      if (!ch || all.indexOf(ch) !== i) return;
      var tr = at.table.children[n++] || at.table.appendChild(R.make("tr"));
      var low = middle(ch) - 8, high = middle(ch) + 8;
      while (tr.children.length < 3) tr.appendChild(R.make("td", tr.children.length ? "mono" : ""));
      R.text(tr.children[0], ch + (ch === yours ? ", yours" : ""));
      R.text(tr.children[1], of100(live ? share(seconds.slice(0, NUMBERS), low, high) : null));
      R.text(tr.children[2], of100(share([start], low, high), true));
    });
    while (at.table.children.length > n) at.table.removeChild(at.table.lastElementChild);
  }

  /* --- what it may be ------------------------------------------------------------------ */
  function paintNames() {
    var say = now.say || null, odd = now.level === "warn", items = list(now.labels).map(function (l) {
      return { name: l.name, sure: l.sure, about: l.about };
    });
    if (say) items[say.line ? "unshift" : "push"]({ name: say.line || say.remark, about: say.about, odd: odd });
    var all = JSON.stringify([items, now.state, now.note, at.picture.hidden]);
    if (all === named) return;                   /* a view comes every second, new names seldom */
    named = all;
    items.forEach(function (item, i) {           /* in place: only a text that differs is written */
      var li = at.names.children[i];
      if (!li) {
        li = at.names.appendChild(R.make("li"));
        li.appendChild(R.make("b")); li.appendChild(R.make("span", "pill")); li.appendChild(R.make("p"));
      }
      cls(li, item.odd ? "odd" : "");
      R.text(li.children[0], item.name); R.text(li.children[1], item.sure); R.text(li.children[2], item.about);
      show(li.children[1], !!item.sure);
    });
    while (at.names.children.length > items.length) at.names.removeChild(at.names.lastElementChild);
    cls(at.names, "r-list air-names" + (now.state === "ok" ? "" : " old"));
    R.text(at.none, now.state === "ok" || now.state === "off" ?
      "Names come after about 15 seconds of listening." : "No names now.");
    show(at.none, !items.length);
    R.text(at.note, now.note || ""); show(at.note, !!now.note);
    show(at.side, !!items.length || !at.picture.hidden);
    var high = at.side.offsetHeight;
    if (high > tallest) { tallest = high; at.side.style.minHeight = high + "px"; }    /* never shorter again */
  }

  /* --- the examples ----------------------------------------------------------------------- */
  function button(li, words, press) {
    var b = R.make("button", "btn sm", words);
    b.type = "button"; b.addEventListener("click", press);
    return li.appendChild(b);
  }
  function makeExample(kind) {
    var li = at.examples.appendChild(R.make("li")), r = {};
    r.name = li.appendChild(R.make("b")); r.note = li.appendChild(R.make("span"));
    if (!R.readonly) {
      r.remove = button(li, "Delete", function () { forget(kind); });
      r.cancel = button(li, "Cancel", function () { R.ask("air", "cancel"); });
      r.save = button(li, "Save 60 s", function () { teach(kind); });
      r.save.heir = r.cancel; r.cancel.heir = r.save; r.remove.heir = r.save;
    }
    r.hint = li.appendChild(R.make("p"));
    r.bar = li.appendChild(R.make("div", "air-bar")); r.bar.appendChild(R.make("i"));
    return r;
  }
  function teach(kind) {
    mine = kind; begun = false;
    R.ask("air", "teach", { kind: kind }).then(function (a) {
      if (a.ok) wish = true; else if (!begun) mine = "";
    });
  }
  function forget(kind) {                        /* two presses, or a slip of the finger deletes it */
    clearTimeout(disarm);
    if (armed === kind) { armed = ""; R.ask("air", "forget", { kind: kind }); } else {
      armed = kind;
      disarm = setTimeout(function () { armed = ""; paintExamples(); }, 5000);
    }
    paintExamples();
  }
  function paintExamples() {
    var all = list(now.examples), ex = now.example || {}, saving = ex.state === "saving";
    var can = now.state === "ok" || now.state === "off", left = quick && !lost ? quick.example_left : null;
    left = typeof left === "number" ? Math.max(0, Math.round(left)) : null;
    var kinds = all.map(function (e) { return e.kind; }).join(" ");
    if (kinds !== order) {
      order = kinds; rows = {};
      R.clear(at.examples);
      all.forEach(function (e) { rows[e.kind] = makeExample(e.kind); });
    }
    all.forEach(function (e) {
      var r = rows[e.kind], here = ex.kind === e.kind, runs = here && saving, over = here && !saving && ex.words;
      R.text(r.name, e.name);
      R.text(r.note, runs ? (left === null ? "Saving" : many(left, "second") + " left") : e.saved + " saved");
      cls(r.note, runs ? "" : "muted"); show(r.note, runs || e.saved > 0);
      R.text(r.hint, over ? ex.words : e.hint);
      cls(r.hint, over ? (ex.state === "saved" ? "good" : "bad") : "");
      show(r.bar, runs);
      if (runs) r.bar.firstChild.style.width = (left === null ? 0 : 100 * (EXAMPLE - left) / EXAMPLE) + "%";
      if (R.readonly) return;
      var sure = armed === e.kind && e.saved > 0;
      R.text(r.remove, sure ? "Delete " + e.saved + "?" : "Delete");
      cls(r.remove, "btn sm del" + (sure ? " danger" : ""));
      r.remove.disabled = saving; r.save.disabled = saving || !can;
      r.remove.setAttribute("aria-label", r.remove.textContent + " " + e.name);
      r.save.setAttribute("aria-label", "Save 60 s: " + e.name);
      show(r.remove, e.saved > 0 && !runs); show(r.cancel, runs); show(r.save, !runs);
    });
    if (saving && ex.kind === mine) begun = true;
    if (begun && !saving) {                      /* the one from here has ended, or was cancelled */
      if (ex.kind === mine && ex.words) R.tell(ex.words, ex.state === "saved");
      mine = ""; begun = false;
    }
  }

  /* --- starting and stopping ----------------------------------------------------------------- */
  function begin(verb, quiet) {
    if (asked) return;
    asked = verb; wish = verb === "start";
    if (verb === "start") lost = "";
    function done() { if (asked === verb) { asked = ""; paint(); } }
    paint();
    R.ask("air", verb, {}, quiet).then(function (a) {
      if (a.ok) setTimeout(done, 4000); else { wish = false; done(); }        /* the view is quicker */
    });
  }
  function paint() { paintPicture(); paintNames(); paintExamples(); handOver(); }

  R.part("air", {
    init: function (el) {
      R.each(el.querySelectorAll("[data-air]"), function (place) { at[place.dataset.air] = place; });
      R.each(el.querySelectorAll("[data-of20]"), function (box) { box.style.background = SHADES[box.dataset.of20]; });
      if (at.show) {
        at.show.heir = at.stop; at.stop.heir = at.show;
        at.show.addEventListener("click", function () { begin("start"); });
        at.stop.addEventListener("click", function () { begin("stop"); });
      }
      at.numbers.addEventListener("toggle", paint);
      watchWidths();
      ["pointermove", "pointerdown"].forEach(function (what) {
        at.plot.addEventListener(what, function (e) {
          pointer = Math.max(0, e.clientX - at.plot.getBoundingClientRect().left - 1); tellHeard();
        });
      });
      ["pointerleave", "pointercancel"].forEach(function (what) {
        at.plot.addEventListener(what, function () { pointer = null; tellHeard(); });
      });
      if (less.addEventListener) less.addEventListener("change", function () { still = less.matches; });
      width = at.all.clientWidth;
      window.addEventListener("resize", function () {
        if (at.all.clientWidth === width) return;            /* a phone only hid its address bar */
        width = at.all.clientWidth; marked = -1; tallest = 0; named = ""; widths = {};
        at.side.style.minHeight = "";
        paint();
      });
    },
    view: function (v, all) {
      now = v || {}; board = all && all.board || {};
      if (asked === (now.active ? "start" : "stop")) asked = "";
      if (now.active) again = false;
      paint();
      /* It ended because nobody looked, and here he is again. Only what was begun on this page
         and not stopped goes on by itself: scrolling past never starts anything. */
      if (now.ended === "left" && wish && !again && onScreen()) { again = true; begin("start", true); }
    },
    pulse: function (values) {
      var before = quick && !lost ? quick : null, away = at.picture.hidden, h;
      seen.air = inView(at.canvas); seen.heard = !at.heard.hidden && inView(at.graph);
      if (values && typeof values === "object") {
        quick = values; lost = ""; h = heard();
        take(values);
        if (before && before.rows === values.rows && before.start === values.start && before.example_left === values.example_left &&
            isFlow(before.heard) === !!h && (!h || before.heard.fine === h.fine)) { paintPace(flowing); wake(); return; }
      } else {
        if (!now.active) { quick = null; take({}); }       /* the box has forgotten it too, a minute after the end */
        lost = onScreen() ? "No answer from the box" : " ";
      }
      paintPicture(); paintExamples(); handOver();
      if (away !== at.picture.hidden) paintNames();
    }
  });
})();
