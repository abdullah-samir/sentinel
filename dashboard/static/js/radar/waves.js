/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The waves of the movement radar as they arrive. A Wi-Fi channel is 52 narrow slices side by side; the
   board measures how strong each one is. A still room gives the same line again and again, a body that
   moves bends it. Every line here is one measurement: the newest at the top, older ones further down,
   in front of the newer ones like hills. A slice that differs from its last seconds shines green.

   When the board sends no such shapes, the picture shows how disturbed each line to a device was:
   one lane for each, wide and bright where it was. Every row is painted once and then only moved. */
(function () {
  "use strict";
  var D = window.RadarDraw;
  if (!D) return;
  var LETTERS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  var FOOT = 8, SIDE = 14, HEAD = 48;            /* pixels that stay free; HEAD: for the buttons that lie above */

  function heights(row) {                        /* 0 to 1 for each slice; null when nothing came */
    if (typeof row !== "string" || row.length < 8) return null;
    var out = [], i, v;
    for (i = 0; i < Math.min(64, row.length); i++) { v = LETTERS.indexOf(row[i]); out.push(v < 0 ? 0 : v / 61); }
    return out;
  }

  D.pictures.waves = function (stage, scene) {
    var g = stage.g, me = {}, W = 1, H = 1, paper = null, fade = null, p = null, clock = window.AirDraw.follow();
    var TOP = 90, high = 40, shape = null, usual = null, done = -1, kind = "", lanes = "", picked = null;

    me.shape = function (width, room) { return Math.round(Math.min(width * (width < 420 ? 1.1 : .86), 600, room)); };
    me.place = function () { W = stage.width; H = stage.height; high = Math.min(56, H * .1); paper = fade = null; };
    me.pulse = function (quick, t) {             /* the shapes, which only this picture needs */
      shape = quick && D.isFlow(quick.shape) ? quick.shape : null;
      if (shape) clock.take(shape, t); else clock.forget();
    };
    function steps() { return kind === "shape" ? 7 : 4; }                 /* pixels from one row to the next */

    /* --- the hills ------------------------------------------------------------------------------- */
    function hill(row, y) {
      var v = heights(row), wide = W - 2 * SIDE, i, last = null, other, a, b;
      if (!v) return;
      if (!usual || usual.length !== v.length) usual = v.slice();
      for (i = 1; i < v.length; i++) {           /* neighbours of the same brightness are one stroke */
        other = Math.max(Math.abs(v[i] - usual[i]), Math.abs(v[i - 1] - usual[i - 1]));
        other = Math.round(7 * Math.max(0, Math.min(1, (other - .03) * 4.6))) / 7;
        if (other !== last) {
          if (last !== null) p.stroke();
          p.strokeStyle = D.TONES[D.step(.12 + .88 * other)]; p.globalAlpha = .55 + .45 * other; p.lineWidth = 1.2 + .9 * other;
          p.beginPath(); p.moveTo(SIDE + wide * (i - 1) / (v.length - 1), y - v[i - 1] * high); last = other;
        }
        p.lineTo(SIDE + wide * i / (v.length - 1), y - v[i] * high);
      }
      p.stroke();
      p.globalAlpha = 1; p.fillStyle = "#0b1422"; p.beginPath(); p.moveTo(SIDE, y);                 /* it hides the newer ones behind it */
      for (i = 0; i < v.length; i++) p.lineTo(SIDE + wide * i / (v.length - 1), y - v[i] * high);
      p.lineTo(W - SIDE, y); p.closePath(); p.fill();
      for (i = 0; i < v.length; i++) { a = usual[i]; b = v[i]; usual[i] = a + (b - a) * .06; }
    }
    /* --- the lanes ----------------------------------------------------------------------------------- */
    function used() { return scene.points.filter(function (q) { return q.used; }); }
    function lane(i, many) { var wide = (W - 2 * SIDE) / many; return [SIDE + wide * (i + .5), wide]; }
    function slab(x, y, least, a, b, alpha) {    /* as wide as the line was disturbed: at the top now, at the foot a moment before */
      a = Math.max(least, Math.min(x, a)); b = Math.max(least, Math.min(x, b)); p.globalAlpha = alpha;
      p.beginPath(); p.moveTo(x - a, y); p.lineTo(x + a, y); p.lineTo(x + b, y + 4.2); p.lineTo(x - b, y + 4.2); p.closePath(); p.fill();
    }
    function across(rows, k, y, points) {
      var row = rows[k], older = rows[k + 1];
      if (!Array.isArray(row)) return;
      points.forEach(function (q, i) {
        var v = row[q.at], w = Array.isArray(older) ? older[q.at] : null, l = lane(i, points.length);
        if (typeof v !== "number") return;
        v = Math.min(1, v); w = typeof w === "number" ? w : v; p.fillStyle = D.tone(.85 * v);
        slab(l[0], y, .06 * l[1], .5 * l[1] * v, .5 * l[1] * w, .3 + .2 * v); slab(l[0], y, 1, .22 * l[1] * v, .22 * l[1] * w, .95);
      });
      p.globalAlpha = 1;
    }

    /* The paper is moved down by the rows that are new, and these are painted above */
    function paint(flow, points) {
      var step = steps(), most = Math.ceil((H - TOP) / step) + 14, fresh = paper ? Math.min(most, flow.n - done) : most, k, c;
      if (!paper) { paper = stage.sheet(); p = paper.g; p.lineJoin = "bevel"; usual = null; }
      done = flow.n; TOP = HEAD + (kind === "shape" ? 40 + high : 40);
      if (fresh < most) {
        c = paper.canvas; p.save(); p.setTransform(1, 0, 0, 1, 0, 0); p.globalCompositeOperation = "copy";
        p.drawImage(c, 0, Math.round(fresh * step * stage.scale)); p.restore();
      }
      p.globalCompositeOperation = "destination-over";                    /* the older one stands in front */
      for (k = Math.min(fresh, flow.rows.length) - 1; k >= 0; k--) {
        if (kind === "shape") hill(flow.rows[k], TOP + k * step); else across(flow.rows, k, TOP + k * step, points);
      }
      p.globalCompositeOperation = "source-over";
    }
    me.draw = function (t) {
      var points = used(), waves = scene.past.flow(), flow = shape || waves, now = shape ? "shape" : "lanes", head, names, s;
      names = now + points.map(function (q) { return q.key; }).join();
      if (names !== lanes) { lanes = names; kind = now; paper = null; }
      g.setTransform(1, 0, 0, 1, 0, 0); g.clearRect(0, 0, stage.canvas.width, stage.canvas.height); g.setTransform(stage.scale, 0, 0, stage.scale, 0, 0); g.globalAlpha = 1;
      if (!flow) { paper = null; return; }
      if (!paper || flow.n !== done) { if (flow.n < done || flow.n - done > 200) paper = null; paint(flow, points); }
      head = shape ? clock.at(t) : scene.head;
      s = Math.max(-3, Math.min(0, head - flow.n - 1)) * steps();
      g.save(); g.beginPath(); g.rect(0, 0, W, H - FOOT); g.clip(); g.setTransform(1, 0, 0, 1, 0, 0); g.drawImage(paper.canvas, 0, Math.round((s + 3) * stage.scale)); g.restore();
      frame(flow, points);
    };
    function frame(flow, points) {               /* words and the fading out at the lower edge */
      var long = Math.round((H - TOP) / steps() * flow.ms / 1000), small = W < 420;
      if (!fade) {
        fade = g.createLinearGradient(0, H - 90, 0, H - FOOT);
        fade.addColorStop(0, "rgba(11,20,34,0)"); fade.addColorStop(1, "rgba(11,20,34,.96)");
      }
      g.fillStyle = fade; g.fillRect(0, H - 90, W, 90);
      g.font = "11.5px " + D.FONT; g.fillStyle = D.DIM; g.textAlign = "left"; g.fillText(long + " s ago", SIDE, H - FOOT - 6);
      if (kind === "shape") {
        g.fillText("now", SIDE, HEAD + 18); g.textAlign = "right"; g.fillText(small ? "the channel, slice by slice" : "one Wi-Fi channel, slice by slice, from its left end to its right end", W - SIDE, HEAD + 18);
        return;
      }
      g.textAlign = "center"; g.font = "600 " + (small ? 10.5 : 11.5) + "px " + D.FONT;
      points.forEach(function (q, i) {
        var l = lane(i, points.length), words = q.name || (q.kind === "light" ? "Other" : "");
        if (l[1] < 44 && q !== picked) return;
        g.fillStyle = q === picked || q.share > D.LIMIT ? D.INK : D.DIM; g.fillText(D.short(words, Math.max(4, Math.floor(l[1] / 6.4))), l[0], HEAD + 18);
      });
    }
    me.at = function (x) {
      var points = used(), i = Math.floor((x - SIDE) / ((W - 2 * SIDE) / Math.max(1, points.length)));
      return kind === "lanes" ? points[i] || null : null;
    };
    me.pick = function (q) { picked = q; };
    return me;
  };
})();
