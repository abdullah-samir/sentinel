/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   What the pictures of the page Radar are painted with: its colours, soft lights, the last seconds of
   every line, springs, and one canvas that is drawn as often as the machine can bear. The pictures
   themselves are disc.js (on the floor of ground.js) and waves.js; what stands where comes from
   scene.js, and show.js puts them on the page.

   One rule holds for all of them: what moves is moved by a measured value. A calm line is a
   quiet line, and nothing turns or breathes only to look alive. */
window.RadarDraw = (function () {
  "use strict";
  var A = window.AirDraw;                        /* the clock of a flow, the loop, less motion */
  if (!A) return null;
  var LIMIT = 1 / 3;                             /* a share of 1 is three times the limit */
  var INK = "#EAF1FB", DIM = "#AEBCD0", MUTED = "#7E8CA3", LINE = "#31425f", BACK = "#0A0E16";
  var BOX = [34, 211, 238], ROUTER = [251, 191, 36], DEVICE = [174, 188, 208], PHONE = [167, 139, 250];
  var MOVES = [74, 222, 128];                    /* movement is this green in every picture */
  var FONT = '"InterS",ui-sans-serif,system-ui,"Segoe UI",Roboto,sans-serif';

  /* --- colours: from a calm line to a strongly disturbed one, always brighter -------------- */
  var STEPS = 32;
  var STOPS = [[0, [40, 78, 104]], [.3, [56, 122, 146]], [.36, [52, 168, 130]], [.62, MOVES], [1, [168, 250, 194]]];
  function between(a, b, part) {
    return a.map(function (v, i) { return Math.round(v + (b[i] - v) * part); });
  }
  function colour(share) {
    for (var i = 1; i < STOPS.length - 1 && share > STOPS[i][0]; i++) { /* the stop above it */ }
    var a = STOPS[i - 1], b = STOPS[i];
    return between(a[1], b[1], Math.max(0, Math.min(1, (share - a[0]) / (b[0] - a[0]))));
  }
  function css(rgb, alpha) {
    return alpha === undefined ? rgb.said = rgb.said || "rgb(" + rgb.join(",") + ")" : "rgba(" + rgb.join(",") + "," + alpha + ")";
  }
  var BRIGHT = colour(1), TONES = [];
  for (var s = 0; s <= STEPS; s++) TONES.push(css(colour(s / STEPS)));
  function step(share) { return Math.max(0, Math.min(STEPS, Math.round(share * STEPS))); }
  function tone(share) { return TONES[step(share)]; }

  /* --- soft lights: painted once, then only laid on -------------------------------------------- */
  var lights = {};
  function light(rgb) {
    var name, size = 128, c = rgb.light, g, soft;                      /* asked some hundred times for every picture */
    if (c) return c;
    name = rgb.join(); c = rgb.light = lights[name];
    if (c) return c;
    c = rgb.light = lights[name] = document.createElement("canvas"); c.width = c.height = size;
    g = c.getContext("2d");
    soft = g.createRadialGradient(size / 2, size / 2, 0, size / 2, size / 2, size / 2);
    [[0, 1], [.12, .82], [.3, .46], [.55, .16], [.8, .035], [1, 0]].forEach(function (p) {
      soft.addColorStop(p[0], css(rgb, p[1]));
    });
    g.fillStyle = soft; g.fillRect(0, 0, size, size);
    return c;
  }
  function shine(g, rgb, x, y, r, alpha) {       /* a light around a point */
    if (alpha < .01 || r <= 0) return;
    g.globalAlpha = Math.min(1, alpha);
    g.drawImage(light(rgb), x - r, y - r, 2 * r, 2 * r);
  }

  /* --- signs: every kind has a shape of its own, not only a colour ------------------------------- */
  function sign(g, kind, x, y, r) {
    g.beginPath();
    if (kind === "router") { g.moveTo(x, y - 1.35 * r); g.lineTo(x + 1.35 * r, y); g.lineTo(x, y + 1.35 * r); g.lineTo(x - 1.35 * r, y); g.closePath(); }
    else if (kind === "phone") g.rect(x - .72 * r, y - 1.25 * r, 1.44 * r, 2.5 * r);
    else if (kind === "ear") {                   /* a ring with a dot in it: it listens */
      g.arc(x, y, 1.45 * r, 0, 2 * Math.PI); g.closePath(); g.moveTo(x + r, y); g.arc(x, y, r, 2 * Math.PI, 0, true); g.closePath();
      g.moveTo(x + .48 * r, y); g.arc(x, y, .48 * r, 0, 2 * Math.PI); g.closePath();
    } else g.arc(x, y, r, 0, 2 * Math.PI);
  }
  function rgbOf(kind) { return kind === "router" ? ROUTER : kind === "phone" ? PHONE : DEVICE; }
  function short(words, most) {
    words = String(words || "");
    if (words.length > most) words = words.replace(/^Radar ear, /, "Ear, ");               /* the room is what matters */
    return words.length > most ? words.slice(0, most - 1).trim() + "\u2026" : words;
  }

  /* --- the last seconds of all lines, as they flow ---------------------------------------------- */
  /* A row is [share or null for each point]. The value at a moment lies between two rows, so a line
     bends and does not jump. */
  function past() {
    var clock = A.follow(), flow = null, me = {};
    me.take = function (f, t) {
      flow = A.isFlow(f) ? f : null;
      if (flow) clock.take(flow, t); else clock.forget();
    };
    me.known = function () { return !!flow; };
    me.flow = function () { return flow; };
    me.head = function (t) { return flow ? clock.at(t) : 0; };
    me.slots = function (seconds) { return flow ? 1000 * seconds / flow.ms : 4 * seconds; };
    function one(slot, i) {
      var row = flow.rows[flow.n - slot], v = Array.isArray(row) ? row[i] : null;
      return typeof v === "number" && v >= 0 ? Math.min(1, v) : null;
    }
    me.one = function (slot, i) { return flow ? one(slot, i) : null; };
    me.at = function (moment, i) {
      if (!flow) return null;
      var e = moment - .5, k = Math.floor(e), a = one(k, i), b = one(k + 1, i);
      return a === null ? b : b === null ? a : a + (b - a) * (e - k);
    };
    return me;
  }

  /* --- one canvas, sharp but never larger than an old phone can bear --------------------------------- */
  function stage(canvas) {
    var me = { canvas: canvas, g: canvas.getContext("2d"), scale: 1, most: 2, width: 0, height: 0 };
    me.fit = function (width, height) {          /* in pixels of the page (the style sheet gives it its size); true when it is another one */
      var scale = Math.min(me.most, window.devicePixelRatio || 1), w = Math.round(width * scale), h = Math.round(height * scale);
      if (canvas.width === w && canvas.height === h && me.scale === scale) return false;
      canvas.width = w; canvas.height = h;
      me.scale = scale; me.width = width; me.height = height;
      return true;
    };
    /* a picture of the same size, for what stands still; drawn again only when that changes */
    me.sheet = function () {
      var c = document.createElement("canvas");
      c.width = canvas.width; c.height = canvas.height;
      var g = c.getContext("2d"); g.setTransform(me.scale, 0, 0, me.scale, 0, 0);
      return { canvas: c, g: g };
    };
    me.lay = function (sheet) {
      me.g.setTransform(1, 0, 0, 1, 0, 0); me.g.drawImage(sheet.canvas, 0, 0);
      me.g.setTransform(me.scale, 0, 0, me.scale, 0, 0);
    };
    return me;
  }
  /* --- what follows, follows like a damped spring: it never jumps and never swings over ------------- */
  /* `o[k]` comes nearer to `goal`; `gone`: milliseconds since the last picture, `time`: so long it takes, roughly */
  function pull(o, k, goal, gone, time) {
    var name = "v" + k, v = o[name] || 0, d = o[k] - goal, w = 2 / time, left, j;
    if (d < 1e-5 && d > -1e-5 && v < 1e-7 && v > -1e-7) return o[k] = goal;                                /* it has arrived */
    left = Math.exp(-w * gone); j = (v + w * d) * gone;
    if (left < 1e-6) { o[name] = 0; return o[k] = goal; }
    o[name] = (v - w * j) * left;
    return o[k] = goal + (d + j) * left;
  }

  /* --- how often it is drawn --------------------------------------------------------------------------- */
  /* With every picture of the screen while something moves, with every second one while all is calm. A
     machine that needs too long for one gets fewer lights, then fewer points, then fewer pictures: so it
     never costs much more than a sixth of the time, and it does not stutter. `lights`: one light for so many waves. */
  var LEVELS = [{ most: 2, lights: 1, gap: 16 }, { most: 1.5, lights: 2, gap: 24 }, { most: 1, lights: 3, gap: 33 }, { most: 1, lights: 6, gap: 50 }];
  function pace(draw, wanted, busy, changed) {
    var level = 0, cost = 0, apart = 0, drawn = 0, last = -1e9, ticking = false, rises = 2, calm = 0;
    function set(n) { level = n; drawn = 0; cost = apart = 0; changed(LEVELS[n]); }
    function judge(took, gap, since) {
      cost += (took - cost) * (drawn < 8 ? .3 : .06); drawn += 1;
      apart += (Math.min(400, since) / gap - apart) * .06;
      calm = cost < .05 * gap ? calm + 1 : 0;
      /* it reckons too long, or the screen cannot follow: the browser paints without a graphics chip */
      if (drawn > 14 && level < LEVELS.length - 1 && (cost > .17 * gap || drawn > 40 && apart > 2.2)) set(level + 1);
      else if (calm > 900 && level && rises) { rises -= 1; calm = 0; set(level - 1); }
    }
    function tick(t) {
      ticking = false;
      if (document.hidden || !wanted()) return;                        /* the next pulse wakes it again */
      if (A.still()) t = performance.now();
      var gap = busy() ? LEVELS[level].gap : Math.max(33, LEVELS[level].gap), since = t - last, began;
      if (A.still() || t - last >= gap - 3 || t < last) {
        last = t; began = performance.now(); draw(t); judge(performance.now() - began, gap, since);
      }
      wake();
    }
    function wake() {
      if (ticking || !wanted()) return;
      ticking = true;
      if (A.still()) setTimeout(tick, 500); else window.requestAnimationFrame(tick);
    }
    return wake;
  }

  /* --- how a device looks when nothing moves ------------------------------------------------------------- */
  /* Its waves are 52 narrow slices of the channel, each as strong as walls and furniture let it through. As a
     wreath around its sign that is a picture which no other device has: by it the box knows whose a wave is. */
  var LETTERS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", wreaths = {}, many = 0;
  function values(letters) {                     /* 0 to 1 for each letter */
    return String(letters || "").slice(0, 64).split("").map(function (c) { return Math.max(0, LETTERS.indexOf(c)) / 61; });
  }
  function wreath(letters, rgb, r, scale) {      /* painted once, then only laid on */
    var name = [letters, rgb, r, scale].join(), c = wreaths[name], g, all, side;
    if (c) return c;
    if (++many > 300) { wreaths = {}; many = 0; }                      /* they change a little every few seconds */
    all = values(letters); side = Math.ceil(2 * (r + 2) * scale);
    if (r < 30) all = all.filter(function (_, i) { return i % 2; }).map(function (v, i) { return (v + all[2 * i]) / 2; });              /* small: two slices are one ray */
    c = wreaths[name] = document.createElement("canvas"); c.width = c.height = side;
    g = c.getContext("2d"); g.setTransform(scale, 0, 0, scale, side / 2, side / 2); g.lineCap = "round";
    all.forEach(function (v, i) {
      var a = 2 * Math.PI * (i + .5) / all.length, x = Math.sin(a), y = -Math.cos(a), from = .5 * r, to = from + (.03 + .47 * v) * r;
      g.strokeStyle = css(rgb, (.34 + .62 * v).toFixed(2)); g.lineWidth = 1.7 * r / all.length;
      g.beginPath(); g.moveTo(from * x, from * y); g.lineTo(to * x, to * y); g.stroke();
    });
    return c;
  }

  /* Names that do not lie on each other, nor on a device (`signs`: [x, y, half its size]). The most
     important ones come first; who finds no room can be read by pointing at it or in the list. */
  function labels(g, wanted, area, signs) {
    var taken = signs.map(function (s) { return [s[0] - s[2], s[1] - s[2], s[0] + s[2], s[1] + s[2]]; }), out = [];
    function free(r) {
      return r[0] >= 2 && r[2] <= area[0] - 2 && r[1] >= 2 && r[3] <= area[1] - 2 && !taken.some(function (b) {
        return r[0] < b[2] && b[0] < r[2] && r[1] < b[3] && b[1] < r[3];
      });
    }
    wanted.forEach(function (w) {
      var wide = g.measureText(w.words).width, places = [[w.x + w.gap, w.y + 4], [w.x - w.gap - wide, w.y + 4],
        [w.x - wide / 2, w.y + w.gap + 10], [w.x - wide / 2, w.y - w.gap - 2]];
      if (w.x < area[0] / 2) places.unshift(places.splice(1, 1)[0]);                 /* outwards first */
      places.some(function (p) {
        var r = [p[0] - 3, p[1] - 11, p[0] + wide + 3, p[1] + 4];
        if (!free(r)) return false;
        taken.push(r); out.push({ words: w.words, x: p[0], y: p[1], point: w.point });
        return true;
      });
    });
    return out;
  }

  return { LIMIT: LIMIT, INK: INK, DIM: DIM, MUTED: MUTED, LINE: LINE, BACK: BACK, BOX: BOX, ROUTER: ROUTER,
           DEVICE: DEVICE, PHONE: PHONE, MOVES: MOVES, BRIGHT: BRIGHT, FONT: FONT, colour: colour, css: css, tone: tone, step: step,
           TONES: TONES, light: light, shine: shine, sign: sign, rgbOf: rgbOf, short: short, past: past, stage: stage,
           pull: pull, pace: pace, LEVELS: LEVELS, values: values, wreath: wreath, labels: labels, still: A.still,
           less: A.less, inView: A.inView, isFlow: A.isFlow, pictures: {} };
})();
