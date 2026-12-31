/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The large picture of the page Radar: the box in the middle, around it all devices that help, and a
   line to each of them. From above it is the sonar, from the side the room (ground.js).

   - A light that runs along a line is a radio wave that has arrived.
   - A line shows its own last three seconds: each measured value starts at the box and runs outwards,
     high when the line was disturbed and flat when it was calm.
   - A line on 5 GHz is dashed, and its name says so.
   - The wreath around a device is how its waves look when nothing moves: by it the box knows it.
   - The green fog lies over the disturbed lines. It is a hint, not a place and not a person.
   - A device that nobody watches is only a faint sign, without a name and a line. It never moves. */
(function () {
  "use strict";
  var D = window.RadarDraw, Ground = window.RadarGround, Round = window.RadarRound;
  if (!D || !Ground || !Round) return;
  var ALL = 2 * Math.PI, BEND = .036, HIGH = .15;                       /* of the radius: a line at its roughest; a device above the floor */
  var FIVE = [7, 5];                             /* a line on 5 GHz */
  var MANY = 30;                                 /* devices; with more of them only the important names */

  D.pictures.disc = function (stage, scene) {
    var g = stage.g, me = {}, ground = Ground(stage, scene), names = null, told = "", toldAt = 0, picked = null, was = 0, W = 1, H = 1, R = 1, big = 14;
    var fade = { hot: 0, box: 0 };
    me.ground = ground; me.hot = false; me.tips = false;

    me.place = function () {
      W = stage.width; H = stage.height; ground.place(); names = null;
      R = Math.min(W, H) / 2; big = Math.max(9.5, Math.min(22, .05 * R));
    };
    me.lean = ground.lean;
    me.turn = function (dx, dy) { if (ground.level()) return; ground.turn(dx, dy); names = null; };
    me.turns = function () { return !ground.level(); };
    me.corrects = function () { return ground.level(); };              /* a device can be dragged to where it stands */

    /* --- where things are ------------------------------------------------------------------------ */
    function high(p) { return (p.kind === "light" ? .05 : HIGH) * ground.tilt; }
    function radius(p) { return (p.kind === "light" ? 2 : p.print ? big * (scene.points.length > 45 ? .8 : 1) : p.kind === "fixed" ? 4.6 : 6) * (1 - .12 * ground.tilt); }
    /* A place on a line, `part` of the way from the box, bent by what was measured: sidewards from
       above, up and down from the side */
    function on(p, part, bend) {
      var far = Math.sqrt(p.x * p.x + p.y * p.y) || 1, side = bend * (1 - ground.tilt), z = (HIGH * ground.tilt + (high(p) - HIGH * ground.tilt) * part) + 1.7 * bend * ground.tilt;
      return ground.at(p.x * part + p.y / far * side, p.y * part - p.x / far * side, z);
    }
    function bent(p, part, v) { return BEND * Math.min(1, 7 * part, 7 * (1 - part)) * scene.wave(p, part, v); }

    /* --- what moves --------------------------------------------------------------------------------- */
    /* Lines that get more waves now, because the box wants to know more of them */
    function near(p) {
      if (p.near_ < .02) return;
      var a = Math.atan2(p.x, p.y), far = Math.min(1, Math.sqrt(p.x * p.x + p.y * p.y) + .06), soft, i, wide;
      ground.at(0, 0, 0); soft = g.createRadialGradient(ground.P[0], ground.P[1], 0, ground.P[0], ground.P[1], far * ground.size);
      soft.addColorStop(0, D.css(D.BOX, .3)); soft.addColorStop(1, D.css(D.BOX, .05)); g.fillStyle = soft;
      for (i = 0; i < 3; i++) {
        wide = [.13, .08, .035][i]; g.globalAlpha = .3 * p.near_; ground.ring(g, 0, 0, 0, far, a - wide, a + wide);
        ground.at(0, 0, 0); g.lineTo(ground.P[0], ground.P[1]); g.closePath(); g.fill();
      }
    }
    function flat(x, y, z, r, rgb, alpha) {      /* a soft light that lies on the floor */
      ground.at(x, y, z); g.save(); g.translate(ground.P[0], ground.P[1]); g.scale(1, ground.squash); D.shine(g, rgb, 0, 0, r * ground.size * ground.P[2], alpha); g.restore();
    }
    function cloud(c) {
      var i, part, a, off, r = Math.sqrt(c.rx * c.ry), up = (.2 + .5 * c.heat) * ground.tilt, u, v, co = Math.cos(c.turn), si = Math.sin(c.turn);
      if (c.heat < .01) return;
      flat(c.x, c.y, 0, 2.1 * r, D.MOVES, .2 * c.heat);
      for (i = 0; i < 9; i++) {                  /* its fog drifts as far as the movement has gone on */
        part = i / 8; a = 2.4 * i + c.flown * (.5 + .07 * i) * (i % 2 ? 1 : -1); off = .62 - .2 * part;
        u = c.rx * off * Math.cos(a); v = c.ry * off * Math.sin(a);
        ground.at(c.x + u * co - v * si, c.y + u * si + v * co, up * part);
        D.shine(g, i % 3 ? D.MOVES : D.BOX, ground.P[0], ground.P[1], r * ground.size * (1.2 - .4 * part) * ground.P[2], .105 * c.heat * (1 - .4 * part * ground.tilt));
      }
    }
    function line(p) {
      var from = ground.spot(0, 0, HIGH * ground.tilt), to = ground.spot(p.x, p.y, high(p)), dx = to[0] - from[0], dy = to[1] - from[1], long = Math.sqrt(dx * dx + dy * dy);
      var begin = 15 / long, end = 1 - (radius(p) + 4) / long, share = p.share, glow = p.glow, i, part, v, many, grains = [];
      if (long < 36) return;
      var calm = share === null || glow < .1 && (scene.along(p, .5) || 0) < .1;
      many = calm ? 1 : Math.max(10, Math.min(48, Math.round(long / 7)));
      g.beginPath();
      for (i = 0; i <= many; i++) {
        part = begin + (end - begin) * i / many; v = calm ? 0 : scene.along(p, part) || 0;
        on(p, part, calm ? 0 : bent(p, part, v)); g[i ? "lineTo" : "moveTo"](ground.P[0], ground.P[1]);
        if (v > D.LIMIT && i % 4 === 2) grains.push(ground.P[0], ground.P[1], v);
      }
      var swell = 1 + .5 * p.swell;              /* the measured breath of somebody who keeps still */
      if (p.swing && scene.back === null) {
        g.globalAlpha = p.here * (.3 + .16 * p.swell); g.lineWidth = Math.max(2, 9 * swell); g.strokeStyle = D.css(D.PHONE); g.stroke();
        g.globalAlpha = .95 * p.here; g.lineWidth = Math.max(1.4, 2.6 * swell); g.stroke();
        return;
      }
      if (glow > .2) { g.globalAlpha = .16 * glow * p.here; g.lineWidth = 10; g.strokeStyle = D.tone(glow); g.stroke(); g.globalAlpha = .3 * glow * p.here; g.lineWidth = 5; g.stroke(); }
      g.globalAlpha = p.here * (share === null ? .2 : Math.min(1, .34 + .3 * Math.min(1, p.rate / 14) + .5 * glow));
      g.lineWidth = 1.1 + 1.3 * Math.max(0, glow - .2); g.strokeStyle = D.tone(glow < .1 ? .22 : glow); if (p.five) g.setLineDash(FIVE); g.stroke(); g.setLineDash([]);
      for (i = 0; i < grains.length; i += 3) D.shine(g, D.MOVES, grains[i], grains[i + 1], (.035 + .05 * grains[i + 2]) * R, .2 * p.here * grains[i + 2]);
    }
    /* Every wave that was heard: a light that runs from its device to the box */
    function lights() {
      var calm = [], loud = [], i, l, p, way, part, v, to;
      for (i = 0; i < scene.lights.length; i++) {
        l = scene.lights[i]; p = l.p; way = scene.way(l);
        if (way < 0 || way > 1) continue;
        part = .97 - .92 * way; v = p.glow > .1 ? scene.along(p, part) || 0 : 0;
        on(p, part, v ? bent(p, part, v) : 0); to = v > D.LIMIT ? loud : calm;
        to.push(ground.P[0], ground.P[1], Math.min(1, 7 * way, 7 * (1 - way)));
        on(p, Math.min(.99, part + .035), v ? bent(p, Math.min(.99, part + .035), v) : 0); to.push(ground.P[0], ground.P[1]);
      }
      [[calm, D.BOX, .5], [loud, D.BRIGHT, .9]].forEach(function (set) {
        var a = set[0], k;
        if (!a.length) return;
        g.globalAlpha = set[2]; g.lineWidth = 1.5; g.strokeStyle = D.css(set[1]); g.beginPath();
        for (k = 0; k < a.length; k += 5) { g.moveTo(a[k], a[k + 1]); g.lineTo(a[k + 3], a[k + 4]); }
        g.stroke();
        for (k = 0; k < a.length; k += 5) D.shine(g, set[1], a[k], a[k + 1], 5.5, .85 * a[k + 2]);
      });
    }
    function wreath(p, x, y, r, rgb, alpha) {
      var c = D.wreath(p.print, rgb, r, stage.scale), side = c.width / stage.scale;
      g.globalAlpha = alpha; g.drawImage(c, x - side / 2, y - side / 2, side, side);
    }
    function device(p) {
      var foot = ground.spot(p.x, p.y, 0), top = ground.spot(p.x, p.y, high(p)), x = top[0], y = top[1], r = radius(p) * (.72 + .28 * top[2]), rgb = D.rgbOf(p.kind), alpha = p.here * (p.kind === "phone" && scene.back !== null ? .3 : p.used || p.kind === "router" || !p.on ? 1 : .42);
      var core = p.print && p.kind !== "light" ? .24 * r : r;
      if (p.here < .98 && (scene.faint || scene.picks)) faint(p, x, y, 1 - p.here);
      p.spot = [x, y, p.here > .5 ? r : 6];
      if (p.here < .02) { tick(p, x, y, 6); return; }
      if (p.path.length > 1 && scene.back === null) {                   /* the way of a phone in the last ten seconds */
        g.globalAlpha = .6 * p.here; g.strokeStyle = D.css(D.PHONE); g.lineWidth = 1.6; g.setLineDash([2, 5]); g.beginPath();
        p.path.forEach(function (a, i) { ground.at(a[0], a[1], 0); g[i ? "lineTo" : "moveTo"](ground.P[0], ground.P[1]); }); g.lineTo(foot[0], foot[1]); g.stroke(); g.setLineDash([]);
      }
      if (p.doubt && scene.back === null) {                             /* somewhere in this circle */
        g.globalAlpha = .55 * p.here; g.lineWidth = 1; g.strokeStyle = D.css(D.PHONE); g.fillStyle = D.css(D.PHONE, .15);
        if (p.anywhere) { ground.ring(g, 0, 0, 0, p.doubt); g.setLineDash([3, 6]); g.stroke(); g.setLineDash([]); } else { ground.ring(g, p.x, p.y, 0, p.doubt); g.fill(); g.stroke(); }
      }
      if (ground.tilt > .05 && p.kind !== "light") {
        g.globalAlpha = .4 * ground.tilt * alpha; g.lineWidth = 1; g.strokeStyle = D.css(rgb); g.beginPath(); g.moveTo(foot[0], foot[1]); g.lineTo(x, y); g.stroke(); g.fillStyle = g.strokeStyle; g.fillRect(foot[0] - 1.5, foot[1] - 1, 3, 2);
      }
      if (p.glow > .2) D.shine(g, D.MOVES, x, y, Math.max(16, 2.5 * r), .75 * p.glow);
      else if (p.carried && scene.back === null) D.shine(g, rgb, x, y, Math.max(20, 2.2 * r), .55);
      if (p.beam > 0) D.shine(g, D.BOX, x, y, Math.max(12, 1.9 * r), .32 * p.beam);
      if (p.kind !== "light") { g.globalAlpha = .82 * p.here; g.fillStyle = "#0a1322"; g.beginPath(); g.arc(x, y, p.print ? 1.03 * r : r + 3, 0, ALL); g.fill(); }
      if (p.print && p.kind !== "light") { wreath(p, x, y, r, rgb, alpha * (1 - .85 * Math.min(1, p.glow))); if (p.glow > .06) wreath(p, x, y, r, D.MOVES, p.here * Math.min(1, 1.3 * p.glow)); }
      g.globalAlpha = alpha; D.sign(g, p.kind, x, y, core); g.fillStyle = g.strokeStyle = D.css(rgb);
      if (p.known || p.kind === "light") g.fill(); else { g.lineWidth = 1.5; g.stroke(); }
      if (p.home && scene.back === null) { g.globalAlpha = p.here; g.lineWidth = 2.5; g.strokeStyle = D.css(D.MOVES); g.beginPath(); g.arc(x, y, r + 4, 0, ALL); g.stroke(); D.shine(g, D.MOVES, x, y, Math.max(26, 3 * r), .5); }
      if (p === picked) { g.globalAlpha = 1; g.lineWidth = 1.5; g.strokeStyle = D.INK; g.beginPath(); g.arc(x, y, r + 5, 0, ALL); g.stroke(); }
      tick(p, x, y, r);
    }
    function faint(p, x, y, part) {              /* nobody watches it */
      g.globalAlpha = (scene.picks ? .8 : .24) * part; D.sign(g, p.kind, x, y, p.kind === "light" ? 2 : 4); g.fillStyle = g.strokeStyle = D.css(D.rgbOf(p.kind));
      if (p.known || p.kind === "light") g.fill(); else { g.lineWidth = 1.2; g.stroke(); }
    }
    /* While somebody chooses: a ring around everybody who can be chosen, and a tick on who is */
    function tick(p, x, y, r) {
      if (!scene.picks || p.hand) return;
      var yes = scene.picks[p.key] === true, a = x + .72 * (r + 5), b = y - .72 * (r + 5);
      g.globalAlpha = yes ? 1 : .34; g.lineWidth = yes ? 2 : 1; g.strokeStyle = yes ? D.css(D.BOX) : D.INK; g.beginPath(); g.arc(x, y, r + 5, 0, ALL); g.stroke();
      if (!yes) return;
      g.fillStyle = D.css(D.BOX); g.beginPath(); g.arc(a, b, 7.5, 0, ALL); g.fill();
      g.strokeStyle = D.BACK; g.lineWidth = 2; g.beginPath(); g.moveTo(a - 3.4, b + .2); g.lineTo(a - .9, b + 2.8); g.lineTo(a + 3.6, b - 2.6); g.stroke();
    }
    function box() {                             /* its light is as strong as many waves arrive */
      var many = Math.min(1, scene.rate / 160), c = ground.spot(0, 0, .05 * ground.tilt), a = .062, b = .042, z = .085, floor, low, top;
      if (scene.back === null) fade.box += (many - fade.box) * .04;
      D.shine(g, D.BOX, c[0], c[1], (.13 + .1 * fade.box) * R, .4 + .4 * fade.box);
      if (ground.tilt < .98) {
        g.globalAlpha = 1 - ground.tilt; g.fillStyle = D.css(D.BOX); g.beginPath(); g.arc(c[0], c[1], 7.5, 0, ALL); g.fill();
        g.lineWidth = 1.2; g.strokeStyle = D.css(D.BOX, .65); g.beginPath(); g.arc(c[0], c[1], 12.5, 0, ALL); g.stroke();
      }
      if (ground.tilt < .02) return;
      floor = [[-a, -b], [a, -b], [a, b], [-a, b]]; low = floor.map(function (q) { return ground.spot(q[0], q[1], 0); }); top = floor.map(function (q) { return ground.spot(q[0], q[1], z); });
      function face(all, tone) { g.beginPath(); all.forEach(function (q, i) { g[i ? "lineTo" : "moveTo"](q[0], q[1]); }); g.closePath(); g.fillStyle = tone; g.fill(); g.stroke(); }
      g.globalAlpha = ground.tilt; g.lineWidth = 1; g.strokeStyle = "rgba(200,246,255,.85)";
      [0, 1, 2, 3].map(function (i) { var j = (i + 1) % 4; return [low[i], low[j], top[j], top[i]]; })
        .sort(function (m, n) { return m[0][2] + m[1][2] - n[0][2] - n[1][2]; }).slice(2).forEach(function (f, i) { face(f, i ? "#0f7f95" : "#0b5f72"); });
      face(top, D.css(D.BOX));
    }

    /* --- names: they lie above the light, and are written anew only when one of them changes -------------- */
    function mine(p) { return p.name && p.kind !== "light"; }
    function written(loud) {
      if (names && Math.abs(scene.now - toldAt) < 200) return;
      toldAt = scene.now;
      var shown = scene.picks ? scene.all : scene.points;                    /* who chooses wants to read them all */
      var words = [ground.yaw, ground.flat, ground.tilt, shown.map(function (p) {
        return p.key + p.name + !!p.five + p.kind + !!p.print + Math.round(40 * p.x) + "," + Math.round(40 * p.y) + (loud.indexOf(p) < 0 ? "" : "!") + (p === picked ? "?" : "") + p.carried;
      })].join();
      if (names && words === told) return;
      told = words; names = names || stage.sheet();
      var h = names.g, small = W < 420, few = shown.filter(mine).length <= MANY, wanted, c = ground.spot(0, 0, 0);
      h.clearRect(0, 0, W, H); h.font = (small ? "600 11px " : W > 900 ? "600 13.5px " : "600 12.5px ") + D.FONT; h.textAlign = "left";
      wanted = shown.filter(function (p) {
        return p.spot && (p.name && (few && (mine(p) || shown.length <= MANY) || p.kind === "router" || p.carried || loud.indexOf(p) >= 0) || p === picked);
      }).map(function (p) {
        return { point: p, words: D.short(p.name || "Another network", small ? 14 : 22) + (p.five ? ", 5 GHz" : ""), x: p.spot[0], y: p.spot[1], gap: p.spot[2] + 6,
                 rank: p === picked ? 0 : p.kind === "router" ? 1 : p.kind === "phone" && p.carried ? 2 : loud.indexOf(p) >= 0 ? 3 : p.used ? 4 : 5 };
      }).sort(function (a, b) { return a.rank - b.rank || a.point.at - b.point.at; });
      wanted.unshift({ words: "This box", x: c[0], y: c[1], gap: 18 + 8 * ground.tilt });
      D.labels(h, wanted, [W, H], shown.map(function (p) { return p.spot ? [p.spot[0], p.spot[1], p.spot[2]] : [0, 0, 0]; }).concat([[c[0], c[1], 13]])).forEach(function (w) {
        var p = w.point;
        h.lineWidth = 3.5; h.strokeStyle = "rgba(9,15,26,.86)"; h.lineJoin = "round"; h.strokeText(w.words, w.x, w.y);
        h.fillStyle = !p || p === picked || loud.indexOf(p) >= 0 ? D.INK : p.used ? D.DIM : D.MUTED; h.fillText(w.words, w.x, w.y);
      });
    }
    /* The first visit: three numbers in the picture; the sentences to them stand beside it */
    function tips(loud) {
      var p = loud[0] || scene.points.filter(function (q) { return q.used; })[0], c = ground.spot(0, 0, 0), all = [[c[0] - 24, c[1] - 20]], q;
      if (p) { q = on(p, .55, 0); all.push([q[0], q[1]]); }
      if (p && p.spot) all.push([p.spot[0] + p.spot[2] + 4, p.spot[1] - p.spot[2] - 4]);
      g.textAlign = "center"; g.font = "700 12px " + D.FONT;
      all.forEach(function (a, i) {
        g.globalAlpha = 1; g.fillStyle = D.INK; g.beginPath(); g.arc(a[0], a[1], 10, 0, ALL); g.fill(); g.fillStyle = D.BACK; g.fillText(String(i + 1), a[0], a[1] + 4);
      });
    }

    me.draw = function (t) {
      var loud = scene.disturbed(), gone = Math.max(0, Math.min(500, t - was)), order;
      was = t; ground.step(gone); D.pull(fade, "hot", me.hot ? 1 : 0, D.still() ? 1e6 : gone, 400);
      g.setTransform(1, 0, 0, 1, 0, 0); g.clearRect(0, 0, stage.canvas.width, stage.canvas.height); g.globalAlpha = 1; ground.lay();
      if (scene.round) { ground.at(0, 0, 0); Round(g, scene, [ground.P[0], ground.P[1]], ground.size); return; }
      g.globalCompositeOperation = "lighter";
      ground.embers(fade.hot); scene.all.forEach(function (p) { if ((p.used || !p.on) && !p.walks) near(p); });
      scene.trail.forEach(function (a) { var left = scene.left(a); flat(a[0], a[1], 0, .09 + .06 * left, D.MOVES, .2 * left * left * a[2]); });
      if (scene.back === null || !D.still()) scene.clouds.forEach(cloud);
      g.globalCompositeOperation = "source-over"; ground.floor(); ground.edge();
      g.globalCompositeOperation = "lighter";
      scene.all.forEach(function (p) { if ((p.on ? p.used || p.rate : p.here > .02) && !p.walks) line(p); });
      lights();
      g.globalCompositeOperation = "source-over";
      order = scene.all.filter(function (p) { return p.here > .02 || scene.faint || !!scene.picks; }).sort(ground.farther);
      order.filter(ground.behind).forEach(device); box(); order.filter(function (p) { return !ground.behind(p); }).forEach(device);
      if (!ground.moving) { written(loud); g.globalAlpha = 1; stage.lay(names); } else names = null;
      if (me.tips && !ground.moving) tips(loud);
      g.globalAlpha = 1;
    };

    /* --- pointing at a device -------------------------------------------------------------------------- */
    me.at = function (x, y) {                    /* the nearest one within a finger's width */
      var best = null, near = 28;
      if (scene.round) return null;
      (scene.picks ? scene.all : scene.points).forEach(function (p) {
        if (!p.spot || scene.picks && p.hand) return;
        var far = Math.sqrt((p.spot[0] - x) * (p.spot[0] - x) + (p.spot[1] - y) * (p.spot[1] - y));
        if (far < near) { near = far; best = p; }
      });
      return best;
    };
    me.back = ground.back;
    me.pick = function (p) { picked = p; toldAt = -1e9; };
    return me;
  };
})();
