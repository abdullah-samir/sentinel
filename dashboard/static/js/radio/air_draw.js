/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   What the live picture of the air (air.js, air_record.js) and the page of a recording
   (recording.js) draw with: the colours for "heard in so many looks", the clock of a picture that
   flows, and the graph of the last 30 seconds. It draws on what it is given and knows no page. */
window.AirDraw = (function () {
  "use strict";
  var CARD = [21, 29, 44], CYAN = [34, 211, 238], WHITE = [255, 255, 255];      /* as in sentinel.css */
  var LINE = "#31425f", INK = "#EAF1FB", PEAK = "#5BE6F7", WARN = "#FBBF24", DIM = "#AEBCD0";
  var SPAN = 300, SECOND = 10;                   /* tenths of a second: the graph; one second */
  var MARK = 14;                                 /* pixels: a mark at the upper edge of the graph */
  var KEEP = 160;                                /* new tenths at once after which all begins anew */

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
  function hatching(g, scale) {                  /* where nobody listened */
    var tile = document.createElement("canvas"), t = tile.getContext("2d"), side = 6 * scale;
    tile.width = tile.height = side;
    t.strokeStyle = LINE; t.lineWidth = scale; t.beginPath();
    [-side, 0, side].forEach(function (x) { t.moveTo(x - 1, side + 1); t.lineTo(x + side + 1, -1); });
    t.stroke();
    return g.createPattern(tile, "repeat");
  }

  /* --- small things that several need ------------------------------------------------- */
  var less = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : { matches: false };
  function still() { return less.matches; }      /* asked for on the device: nothing flows then */
  function sharp() { return Math.max(1, Math.round(window.devicePixelRatio || 1)); }
  function count(x) { return typeof x === "number" && x >= 0 && x < 1e9 ? x : null; }
  function grouped(n) { return String(Math.round(n)).replace(/\B(?=(\d{3})+$)/g, ","); }
  function percent(part) {
    return part === null ? "\u2013" : part > 0 && part < .005 ? "under 1 %" : Math.round(100 * part) + " %";
  }
  function isFlow(x) {
    return !!x && typeof x === "object" && typeof x.n === "number" && x.n >= 0 && x.n % 1 === 0 &&
      typeof x.ms === "number" && x.ms > 0 && Array.isArray(x.rows);
  }
  /* Asking for a width makes the browser work out the whole page, too much for every second: so it
     is told when one changes, and asked only where it cannot do that. */
  function widths(changed) {
    var known = new Map(), watcher = window.ResizeObserver && new window.ResizeObserver(function (all) {
      var other = false;
      all.forEach(function (e) {
        var wide = Math.round(e.contentRect.width);
        other = other || known.get(e.target) !== wide; known.set(e.target, wide);
      });
      if (other) changed();
    });
    return {
      watch: function (el) { if (watcher) watcher.observe(el); },
      of: function (el) { return known.get(el) || el.clientWidth; },
      forget: function () { known.clear(); }
    };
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
        if (still() || n < 0) return n + 1;
        if (head === null || Math.abs(goal - head) > 20) head = goal;
        else { head += gone; head += (goal - head) * Math.min(1, gone * .05); }
        was = t;
        return head = Math.min(head, n + 1);
      }
    };
  }

  /* Calls step(t) at most 30 times a second while wanted() is true, twice a second for people who
     asked for less motion. Returns the function that wakes it: it falls asleep by itself. */
  function loop(step, wanted) {
    var ticking = false, last = 0;
    function tick(t) {
      ticking = false;
      if (document.hidden || !wanted()) return;                        /* the next pulse wakes it again */
      if (still()) t = performance.now();
      if (still() || t - last >= 30 || t < last) { last = t; step(t); }
      wake();
    }
    function wake() {
      if (ticking || !wanted()) return;
      ticking = true;
      if (still()) setTimeout(tick, 500); else window.requestAnimationFrame(tick);
    }
    return wake;
  }
  function inView(el) {
    var r = el.getBoundingClientRect();
    return r.bottom > 0 && r.top < window.innerHeight;
  }

  /* --- the last 30 seconds as a line ------------------------------------------------------ */
  /* `at`: its places: canvas, plot (around it), ticks (three words at the left), cross. `how`:
     value(row) a number or null, mark(row) true for a mark at the upper edge, nice(most) the end
     of the scale, word(number) as it stands at the scale. */
  function moving(at, room, how) {
    var flow = null, clock = follow(), plot = null, pointer = null, me = {};
    function rowsOf() { return flow ? flow.rows : []; }

    me.take = function (f, t) {                  /* null: there is nothing now */
      flow = isFlow(f) ? f : null;
      if (flow) clock.take(flow, t); else clock.forget();
    };
    me.known = function () {
      return rowsOf().some(function (row) { return how.value(row) !== null; });
    };
    me.fit = function () {
      var c = at.canvas, scale = sharp();
      var wide = (room.of(at.plot) - 2) * scale, same = plot && plot.width === wide && plot.scale === scale;
      var high = same ? plot.height : c.clientHeight * scale;
      if (wide < 84 || !high) return false;
      if (c.width !== wide || c.height !== high) { c.width = wide; c.height = high; }
      plot = { scale: scale, width: wide, height: high, top: plot && plot.top || 0, goal: plot && plot.goal || 0 };
      return true;
    };
    me.rescale = function () { if (plot) plot.goal = plot.top = 0; };
    function newScale(rows) {                    /* up at once, down only when there is much room */
      var most = 0;
      for (var i = 0; i < SPAN && i < rows.length; i++) most = Math.max(most, how.value(rows[i]) || 0);
      var goal = how.nice(most * 1.05);
      if (goal < plot.goal) goal = Math.min(plot.goal, how.nice(most * 1.3));
      if (goal === plot.goal) return;
      if (!plot.top) plot.top = goal;
      plot.goal = goal;
      [how.word(goal), how.word(goal / 2)].forEach(function (word, i) {
        if (at.ticks.children[i].textContent !== word) at.ticks.children[i].textContent = word;
      });
    }
    me.draw = function (t, gone) {
      var f = flow, p = plot, g = at.canvas.getContext("2d"), points = [], i, x, v;
      if (!f || !p) return;
      var head = clock.at(t), wide = p.width / SPAN, edge = Math.round(head * wide), s = p.scale;
      if (f.rows !== p.rows) { p.rows = f.rows; newScale(f.rows); }
      p.top += (p.goal - p.top) * (still() || Math.abs(p.goal - p.top) < p.goal / 200 ? 1 : 1 - Math.exp(-gone / 150));
      if (edge === p.edge && p.top === p.was && p.rows === p.done) return;
      p.edge = edge; p.was = p.top; p.done = p.rows; p.head = head;
      g.clearRect(0, 0, p.width, p.height);
      g.fillStyle = LINE; g.fillRect(0, Math.round(p.height / 2), p.width, s);
      for (i = 0; i < f.rows.length; i++) {      /* from the newest at the right to the oldest */
        x = p.width - edge + (f.n - i + .5) * wide;
        if (x < -wide) break;
        if (how.mark && how.mark(f.rows[i])) {   /* a mark at the top; in a flood of them the line stays readable */
          g.globalAlpha = .2; g.fillStyle = WARN; g.fillRect(Math.round(x - s), MARK * s, 2 * s, p.height);
          g.globalAlpha = 1; g.fillRect(Math.round(x - s), 0, 2 * s, MARK * s);
        }
        v = how.value(f.rows[i]);
        points.push(v === null ? null : [x, p.height - s - Math.min(1, v / p.top) * (p.height - 3 * s)]);
      }
      trace(g, points, p.height);
      g.strokeStyle = rgb(CYAN); g.lineWidth = 2 * s; g.lineJoin = "round"; g.stroke();
    };
    /* What stood where somebody points: the row and how many seconds ago; null when nobody does */
    me.pointed = function () {
      if (pointer === null || !plot || !plot.head) return null;
      var away = Math.max(0, Math.min(SPAN - 1, (1 - pointer / (plot.width / plot.scale)) * SPAN));
      at.cross.style.left = Math.round(pointer) + 1 + "px";
      return { row: flow && flow.rows[flow.n - Math.ceil(plot.head - away) + 1], ago: Math.round(away / SECOND) };
    };
    me.cross = function () { return pointer !== null && !!plot; };
    me.listen = function (told) {
      ["pointermove", "pointerdown"].forEach(function (what) {
        at.plot.addEventListener(what, function (e) {
          pointer = Math.max(0, e.clientX - at.plot.getBoundingClientRect().left - 1); told();
        });
      });
      ["pointerleave", "pointercancel"].forEach(function (what) {
        at.plot.addEventListener(what, function () { pointer = null; told(); });
      });
      room.watch(at.plot);
    };
    return me;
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
  /* 100, 200, 300, 500, 1000 ... */
  function niceCount(most) {
    var ten = 100;
    while (ten * 10 < most) ten *= 10;
    return ten * [1, 2, 3, 5, 10].find(function (n) { return most <= n * ten; });
  }
  function niceShare(most) {
    return [.1, .2, .3, .5].find(function (n) { return most <= n; }) || 1;
  }

  return { CYAN: CYAN, LINE: LINE, INK: INK, PEAK: PEAK, WARN: WARN, DIM: DIM, SPAN: SPAN, SECOND: SECOND, KEEP: KEEP,
           shade: shade, rgb: rgb, hatching: hatching, still: still, less: less, sharp: sharp, count: count,
           grouped: grouped, percent: percent, isFlow: isFlow, widths: widths, follow: follow, loop: loop, inView: inView, moving: moving,
           trace: trace, niceCount: niceCount, niceShare: niceShare };
})();
