/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The room of the movement radar: the same places as in the sonar, seen from the side. It is a floor of
   dots that can be turned; no walls, because nobody measured any. Three things move, each by a
   measured value:
   - a front of waves leaves the box when it asks a device, brightest towards that device;
   - the floor along a line rises and falls as much as the line was disturbed, from the box outwards;
   - where the cloud of the sonar lies, a column of fog glows: as high and as quick as it is hot.
   Phones that are carried are lights above the floor. Nothing here is a person. */
(function () {
  "use strict";
  var D = window.MotionDraw;
  if (!D) return;
  var ALL = 2 * Math.PI, APART = .05, EDGE = 1.06, HIGH = .15;          /* of the floor's radius: dots; a device above it */
  var RINGS = [.36, .64, .92], FRONTS = 5, TRAVEL = 1500;                /* milliseconds from the box to the edge */

  D.pictures.room = function (stage, scene) {
    var g = stage.g, me = {}, yaw = -.42, pitch = .56, W = 1, H = 1, size = 1, picked = null;
    var dots = [], ways = "", still = null, names = null, told = "", toldAt = 0, fronts = [], lastLit = {};

    me.shape = function (width, room) { return Math.round(Math.min(width * (width < 420 ? .98 : .82), 600, room)); };
    me.place = function () {
      W = stage.width; H = stage.height; size = Math.min(W * .485, H * .66); still = null; names = null;
    };

    /* --- from the floor to the page: x to the right, y to the front, z up; the last one is how near */
    var cy = 1, sy = 0, cp = 1, sp = 0;
    function look() { cy = Math.cos(yaw); sy = Math.sin(yaw); cp = Math.cos(pitch); sp = Math.sin(pitch); }
    function at(x, y, z) {
      var a = x * cy - y * sy, b = x * sy + y * cy, near = 3.4 / (3.4 + b * cp - z * sp);
      return [W / 2 + size * a * near, H * .56 - size * (b * sp + z * cp) * near, near];
    }
    function ring(h, x, y, z, r, from, to) {     /* a circle that lies flat, or a piece of it */
      var many = Math.max(8, Math.round(44 * ((to || ALL) - (from || 0)) / ALL)), i, a, p;
      h.beginPath();
      for (i = 0; i <= many; i++) {
        a = (from || 0) + ((to || ALL) - (from || 0)) * i / many; p = at(x + r * Math.sin(a), y + r * Math.cos(a), z);
        h[i ? "lineTo" : "moveTo"](p[0], p[1]);
      }
    }

    /* --- the floor ------------------------------------------------------------------------------- */
    (function () {
      for (var j = -25; j <= 25; j++) for (var i = -22; i <= 22; i++) {
        var x = (i + (j % 2 ? .5 : 0)) * APART, y = j * APART * .866;
        if (x * x + y * y < EDGE * EDGE) dots.push({ x: x, y: y, line: null, part: 0, heavy: 0 });
      }
    })();
    /* Which line runs beside a dot, and how near? Only worked out when the places change. */
    function near() {
      var lines = scene.points.filter(function (p) { return p.used && !p.walks; });
      var now = lines.map(function (p) { return p.key + p.goal; }).join();
      if (now === ways) return;
      ways = now;
      dots.forEach(function (d) {
        d.line = null; d.heavy = .06;
        lines.forEach(function (p) {
          var x = p.goal[0], y = p.goal[1], long = x * x + y * y, part = long ? (d.x * x + d.y * y) / long : -1;
          if (part < 0 || part > 1.04) return;
          var dx = d.x - part * x, dy = d.y - part * y, heavy = Math.exp(-(dx * dx + dy * dy) / .0072) * Math.min(1, 9 * part);
          if (heavy > d.heavy) { d.heavy = heavy; d.line = p; d.part = Math.min(1, part); }
        });
      });
    }
    function ground() {
      var s = stage.sheet(), h = s.g, c = at(0, 0, 0), soft = h.createRadialGradient(c[0], c[1], 0, c[0], c[1], size * 1.15), i, p;
      soft.addColorStop(0, "rgba(24,52,80,.75)"); soft.addColorStop(.6, "rgba(14,26,42,.5)"); soft.addColorStop(1, "rgba(9,15,26,0)");
      h.fillStyle = soft; ring(h, 0, 0, 0, 1.1); h.fill();
      h.lineWidth = 1; h.strokeStyle = "rgba(91,140,175,.24)";
      RINGS.forEach(function (r) { ring(h, 0, 0, 0, r); h.stroke(); });
      dots.forEach(function (d) {
        p = at(d.x, d.y, 0); i = 1.3 * p[2]; h.fillStyle = "rgba(120,165,200," + (.12 + .3 * Math.max(0, p[2] - .72)).toFixed(3) + ")";
        h.fillRect(p[0] - i / 2, p[1] - i / 2, i, i);
      });
      h.font = "11px " + D.FONT; h.textAlign = "center"; h.fillStyle = "rgba(174,188,208,.55)";
      ["near", "middle", "far"].forEach(function (w, k) {                 /* where the ring is nearest to who looks */
        var a = Math.PI + yaw; p = at(RINGS[k] * Math.sin(a), RINGS[k] * Math.cos(a), 0); h.fillText(w, p[0], p[1] - 4);
      });
      if (scene.looked) {
        p = at(0, 1.02, 0); h.fillStyle = D.DIM; h.fillText("front", p[0], p[1] - 6);
        h.fillStyle = D.css(D.BOX); h.beginPath(); [[0, .93], [-.035, 1], [.035, 1]].forEach(function (q, k) { p = at(q[0], q[1], 0); h[k ? "lineTo" : "moveTo"](p[0], p[1]); }); h.closePath(); h.fill();
      }
      return s;
    }
    /* Dots that a disturbed line lifts, and dots in the light of the cloud, by colour */
    function floor() {
      var by = [], lit = scene.clouds.length > 0, i, k;
      dots.forEach(function (d) {
        var v = 0, up = 0, fog = 0, p, tone;
        if (d.line && d.line.share !== null) {
          v = (scene.along(d.line, d.part) || 0) * d.heavy;
          if (v > .06) up = .075 * scene.wave(d.line, d.part, v);
        }
        if (lit) fog = scene.fog(d.x, d.y);
        v = Math.max(v, .85 * fog);
        if (v < .08) return;
        tone = D.step(Math.min(.86, .3 + .7 * v)); p = at(d.x, d.y, up);
        (by[tone] = by[tone] || []).push(p[0], p[1], (1.1 + 1.7 * v) * p[2]);
      });
      g.globalAlpha = .92;
      for (i = 0; i < by.length; i++) if (by[i]) {
        g.fillStyle = D.TONES[i];
        for (k = 0; k < by[i].length; k += 3) g.fillRect(by[i][k] - by[i][k + 2] / 2, by[i][k + 1] - by[i][k + 2] / 2, by[i][k + 2], by[i][k + 2]);
      }
    }

    /* --- a front of waves for every device that was asked ------------------------------------------- */
    function send(t) {
      scene.points.forEach(function (p) {
        if (p.lit > 0 && p.lit !== lastLit[p.key]) {
          lastLit[p.key] = p.lit;
          if (!fronts.length || p.lit - fronts[fronts.length - 1].at > 320) fronts.push({ at: p.lit, to: Math.atan2(p.x, p.y) });
        }
      });
      fronts = fronts.filter(function (f) { return t - f.at < TRAVEL; }).slice(-FRONTS);
    }
    function domes(t) {
      g.lineWidth = 1.4; g.strokeStyle = D.css(D.BOX);
      fronts.forEach(function (f) {
        var way = Math.max(0, t - f.at) / TRAVEL, r = .05 + 1 * way, left = Math.pow(1 - way, 1.15);
        [0, .42, .84, 1.2].forEach(function (up, i) {                     /* the same dome at four heights */
          var wide = r * Math.cos(up), z = .72 * r * Math.sin(up);
          g.globalAlpha = .42 * left * (1 - .16 * i); ring(g, 0, 0, z, wide); g.stroke();
          g.globalAlpha = .85 * left * (1 - .2 * i); ring(g, 0, 0, z, wide, f.to - .34, f.to + .34); g.stroke();
        });
      });
      g.globalAlpha = 1;
    }

    /* --- the cloud, as fog that rises from the floor ------------------------------------------------- */
    function column(c) {
      var i, part, p, r = Math.sqrt(c.rx * c.ry), high = .26 + .54 * c.heat, a, off;
      if (c.heat < .01) return;
      p = at(c.x, c.y, 0); g.save(); g.translate(p[0], p[1]); g.scale(1, .55); D.shine(g, D.MOVES, 0, 0, 2 * r * size * p[2], .34 * c.heat); g.restore();
      for (i = 0; i < 11; i++) {
        part = i / 10; a = 2.4 * i + c.flown * (.7 + .07 * i); off = r * (.4 - .16 * part);
        p = at(c.x + off * Math.cos(a), c.y + off * Math.sin(a), high * part);
        D.shine(g, D.MOVES, p[0], p[1], r * size * (1.15 - .4 * part) * p[2], .34 * c.heat * (1 - .5 * part));
      }
      p = at(c.x, c.y, .3 * high); D.shine(g, D.colour(1), p[0], p[1], .7 * r * size, .13 * c.heat);
    }
    function trail() {
      scene.trail.forEach(function (a) {
        var left = 1 - Math.min(1, Math.max(0, a[3]) / 10), p = at(a[0], a[1], .01);
        g.save(); g.translate(p[0], p[1]); g.scale(1, .55); D.shine(g, D.MOVES, 0, 0, (.05 + .05 * left) * size, .36 * left * Math.min(1, a[2] + .2)); g.restore();
      });
    }

    /* --- the devices ------------------------------------------------------------------------------------ */
    function high(p) { return p.kind === "light" ? .04 : HIGH; }
    function line(p) {
      var share = p.share, calm = share === null || share < .12 && (scene.along(p, .5) || 0) < .12, many = calm ? 1 : 30, i, part, v, q;
      g.beginPath();
      for (i = 0; i <= many; i++) {
        part = .05 + .92 * i / many; v = calm ? 0 : scene.along(p, part) || 0;
        q = at(p.x * part, p.y * part, HIGH + (high(p) - HIGH) * part + (calm ? 0 : .062 * Math.min(1, 7 * part, 7 * (1 - part)) * scene.wave(p, part, v)));
        g[i ? "lineTo" : "moveTo"](q[0], q[1]);
      }
      if (share > D.LIMIT) { g.globalAlpha = .2 * share; g.lineWidth = 6; g.strokeStyle = D.tone(share); g.stroke(); }
      g.globalAlpha = share === null ? .24 : .7 + .12 * Math.min(1, 2 * share); g.lineWidth = share > D.LIMIT ? 1.4 + share : 1.1; g.strokeStyle = D.tone(share || 0); g.stroke();
    }
    function device(p) {
      var foot = at(p.x, p.y, 0), top = at(p.x, p.y, high(p)), loud = p.used && p.share !== null && p.share > D.LIMIT;
      var r = (p.kind === "light" ? 1.8 : p.kind === "fixed" ? 4.4 : 5.6) * top[2], rgb = D.rgbOf(p.kind);
      if (p.path.length > 1) {
        g.globalAlpha = .6; g.strokeStyle = D.css(D.PHONE); g.lineWidth = 1.6; g.setLineDash([2, 5]); g.beginPath();
        p.path.forEach(function (a, i) { var q = at(a[0], a[1], 0); g[i ? "lineTo" : "moveTo"](q[0], q[1]); }); g.lineTo(foot[0], foot[1]); g.stroke(); g.setLineDash([]);
      }
      if (p.doubt) { g.globalAlpha = .55; g.lineWidth = 1; g.strokeStyle = D.css(D.PHONE); g.fillStyle = D.css(D.PHONE, .16); 
        if (p.anywhere) { ring(g, 0, 0, 0, p.doubt); g.setLineDash([3, 6]); g.stroke(); g.setLineDash([]); } else { ring(g, p.x, p.y, 0, p.doubt); g.fill(); g.stroke(); }
      }
      if (p.kind !== "light") { g.globalAlpha = p.used ? .5 : .25; g.lineWidth = 1; g.strokeStyle = D.css(rgb); g.beginPath(); g.moveTo(foot[0], foot[1]); g.lineTo(top[0], top[1]); g.stroke(); }
      if (loud) D.shine(g, D.colour(Math.max(.6, p.share)), top[0], top[1], r * 5, .35 + .5 * p.share);
      else if (p.carried) D.shine(g, rgb, top[0], top[1], r * 6, .75);
      if (p.beam > 0) D.shine(g, D.BOX, top[0], top[1], r * 4, .55 * p.beam);
      g.globalAlpha = p.used || p.kind === "router" ? 1 : .5; D.sign(g, p.kind, top[0], top[1], r);
      if (p.known || p.kind === "light") { g.fillStyle = D.css(rgb); g.fill(); }
      else { g.fillStyle = "#0b1422"; g.fill(); g.lineWidth = 1.7; g.strokeStyle = D.css(rgb); g.stroke(); }
      if (p === picked) { g.globalAlpha = 1; g.lineWidth = 1.5; g.strokeStyle = D.INK; g.beginPath(); g.arc(top[0], top[1], r + 7, 0, ALL); g.stroke(); }
      p.spot = top;
    }
    function box() {                             /* the box itself: a small case that glows */
      var a = .062, b = .042, z = .085, floorAt = [[-a, -b], [a, -b], [a, b], [-a, b]], low, top, c = at(0, 0, .05);
      low = floorAt.map(function (q) { return at(q[0], q[1], 0); }); top = floorAt.map(function (q) { return at(q[0], q[1], z); });
      D.shine(g, D.BOX, c[0], c[1], .3 * size, .55);
      function face(all, tone) { g.beginPath(); all.forEach(function (q, i) { g[i ? "lineTo" : "moveTo"](q[0], q[1]); }); g.closePath(); g.fillStyle = tone; g.fill(); g.stroke(); }
      g.globalAlpha = 1; g.lineWidth = 1; g.strokeStyle = "rgba(200,246,255,.85)";
      [0, 1, 2, 3].map(function (i) { var j = (i + 1) % 4; return [low[i], low[j], top[j], top[i]]; })
        .sort(function (m, n) { return m[0][2] + m[1][2] - n[0][2] - n[1][2]; }).slice(2).forEach(function (f, i) { face(f, i ? "#0f7f95" : "#0b5f72"); });
      face(top, D.css(D.BOX));
    }
    function written(loud) {
      if (names && Math.abs(scene.now - toldAt) < 200) return;
      toldAt = scene.now;
      var words = yaw + "," + pitch + scene.points.map(function (p) { return p.key + p.name + Math.round(40 * p.x) + "," + Math.round(40 * p.y) + (loud.indexOf(p) < 0 ? "" : "!") + (p === picked ? "?" : "") + p.carried; }).join();
      if (names && words === told) return;
      told = words; names = names || stage.sheet();
      var h = names.g, small = W < 420, few = scene.points.filter(function (p) { return p.name; }).length <= 25, c = at(0, 0, .05);
      h.clearRect(0, 0, W, H); h.font = (small ? "600 11px " : "600 12.5px ") + D.FONT; h.textAlign = "left";
      var wanted = scene.points.filter(function (p) {
        return p.spot && (p.name && few || p === picked || p.name && (p.kind === "router" || p.carried || loud.indexOf(p) >= 0));
      }).map(function (p) {
        return { point: p, words: D.short(p.name || "Another network", small ? 14 : 22), x: p.spot[0], y: p.spot[1], gap: 11,
                 rank: p === picked ? 0 : p.kind === "router" ? 1 : p.carried ? 2 : loud.indexOf(p) >= 0 ? 3 : 4 };
      }).sort(function (a, b) { return a.rank - b.rank || a.point.at - b.point.at; });
      wanted.unshift({ words: "This box", x: c[0], y: c[1], gap: 24 });
      D.labels(h, wanted, [W, H], scene.points.map(function (p) { return p.spot ? [p.spot[0], p.spot[1], p.kind === "light" ? 2 : 6] : [0, 0, 0]; }).concat([[c[0], c[1], 18]])).forEach(function (w) {
        var p = w.point;
        h.lineWidth = 3; h.strokeStyle = "rgba(9,15,26,.88)"; h.lineJoin = "round"; h.strokeText(w.words, w.x, w.y);
        h.fillStyle = !p || p === picked || loud.indexOf(p) >= 0 ? D.INK : p.used ? D.DIM : D.MUTED; h.fillText(w.words, w.x, w.y);
      });
    }

    me.draw = function (t) {
      var loud = scene.disturbed(), order, words;
      look(); near(); send(t);
      words = yaw + "," + pitch + "," + scene.looked;
      if (!still || still.words !== words) { still = ground(); still.words = words; }
      g.setTransform(1, 0, 0, 1, 0, 0); g.clearRect(0, 0, stage.canvas.width, stage.canvas.height); g.globalAlpha = 1; stage.lay(still);
      floor();
      g.globalCompositeOperation = "lighter";
      trail(); domes(t);
      scene.points.forEach(function (p) { if (p.used && !p.walks) line(p); });
      g.globalCompositeOperation = "source-over";
      order = scene.points.slice().sort(function (a, b) { return a.x * sy + a.y * cy > b.x * sy + b.y * cy ? -1 : 1; });
      order.filter(function (p) { return p.x * sy + p.y * cy >= 0; }).forEach(device);
      box();
      order.filter(function (p) { return p.x * sy + p.y * cy < 0; }).forEach(device);
      g.globalCompositeOperation = "lighter"; scene.clouds.forEach(column); g.globalCompositeOperation = "source-over";
      written(loud); g.globalAlpha = 1; stage.lay(names);
    };
    me.turn = function (dx, dy) {                /* dragged by so many pixels */
      yaw = (yaw - dx * .008) % ALL; pitch = Math.max(.2, Math.min(1.35, pitch + dy * .006)); names = null;
    };
    me.at = function (x, y) {
      var best = null, near = 26;
      scene.points.forEach(function (p) {
        if (!p.spot) return;
        var far = Math.sqrt((p.spot[0] - x) * (p.spot[0] - x) + (p.spot[1] - y) * (p.spot[1] - y));
        if (far < near) { near = far; best = p; }
      });
      return best;
    };
    me.pick = function (p) { picked = p; toldAt = -1e9; };
    return me;
  };
})();
