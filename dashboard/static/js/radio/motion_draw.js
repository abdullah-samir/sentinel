/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   What the pictures of the movement radar are painted with: its colours, soft lights, the last
   seconds of every line, and one canvas that is drawn at most 30 times a second and never costs an
   old phone more than a fifth of its time. The pictures themselves are motion_sonar.js,
   motion_room.js and motion_waves.js; what stands where comes from motion_scene.js, and
   motion_show.js puts them on the page.

   One rule holds for all of them: what moves is moved by a measured value. A calm line is a
   quiet line, and nothing turns or breathes only to look alive. */
window.MotionDraw = (function () {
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
    return alpha === undefined ? "rgb(" + rgb.join(",") + ")" : "rgba(" + rgb.join(",") + "," + alpha + ")";
  }
  var TONES = [];
  for (var s = 0; s <= STEPS; s++) TONES.push(css(colour(s / STEPS)));
  function step(share) { return Math.max(0, Math.min(STEPS, Math.round(share * STEPS))); }
  function tone(share) { return TONES[step(share)]; }

  /* --- soft lights: painted once, then only laid on -------------------------------------------- */
  var lights = {};
  function light(rgb) {
    var name = rgb.join(), size = 128, c = lights[name], g, soft;
    if (c) return c;
    c = lights[name] = document.createElement("canvas"); c.width = c.height = size;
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
    else g.arc(x, y, r, 0, 2 * Math.PI);
  }
  function rgbOf(kind) { return kind === "router" ? ROUTER : kind === "phone" ? PHONE : DEVICE; }
  function short(words, most) {
    words = String(words || "");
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
    me.fit = function (width, height) {          /* in pixels of the page; true when it is another size */
      var scale = Math.min(me.most, window.devicePixelRatio || 1), w = Math.round(width * scale), h = Math.round(height * scale);
      if (canvas.width === w && canvas.height === h && me.scale === scale) return false;
      canvas.width = w; canvas.height = h; canvas.style.height = height + "px";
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
  /* A slow phone gets fewer pictures a second, not a slow page: after each one it rests twelve times
     as long as the picture took. When they take long, `coarser` is told, once: with half as many
     points in each direction a picture costs a quarter. */
  function thrift(draw, coarser) {
    var cost = 0, took = 0, drawn = 0, next = 0;
    return function (t) {
      var began = performance.now();
      if (began < next && !A.still()) return;
      draw(t);
      took = performance.now() - began;
      cost += (took - cost) * (drawn < 8 ? .4 : .15);
      next = began + 12 * Math.max(cost, .7 * took) - 10;              /* a little early, or every second turn of 30 is missed */
      if (++drawn > 3 && cost > 9 && coarser) { coarser(); coarser = null; drawn = 0; }
    };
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
           DEVICE: DEVICE, PHONE: PHONE, MOVES: MOVES, FONT: FONT, colour: colour, css: css, tone: tone, step: step,
           TONES: TONES, light: light, shine: shine, sign: sign, rgbOf: rgbOf, short: short, past: past, stage: stage,
           thrift: thrift, labels: labels, still: A.still, less: A.less, loop: A.loop, widths: A.widths, inView: A.inView,
           isFlow: A.isFlow, pictures: {} };
})();
