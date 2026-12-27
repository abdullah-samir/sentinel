/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The sonar of the movement radar: the box in the middle, near, middle and far as rings, and a
   line to every device that helps. A line shows its own last three seconds: each measured value
   starts at the box and runs outwards, high when the line was disturbed and flat when it was calm.
   The light lies on the device that is being asked at this moment. The green cloud lies over the
   disturbed lines; its grain is made of the same values. Nothing here is a person.

   While somebody turns round with the box ("Look round"), the same disc shows the mark to follow
   and how strongly each device is heard in every direction. */
(function () {
  "use strict";
  var D = window.MotionDraw;
  if (!D) return;
  var RINGS = [[.36, "near"], [.64, "middle"], [.92, "far"]], BEND = .034;          /* of the radius: a line at its roughest */
  var MANY = 25;                                 /* devices; from here on only the important names */
  var ALL = 2 * Math.PI;

  D.pictures.sonar = function (stage, scene) {
    var g = stage.g, still = null, names = null, told = "", toldAt = 0, me = {}, mid = [0, 0], R = 0, picked = null;

    function to(p) { return [mid[0] + p.x * R, mid[1] - p.y * R]; }
    me.shape = function (width, room) {          /* a disc; on a phone it fills the width */
      return Math.round(Math.min(width * (width < 420 ? 1.03 : .97), 640, room));
    };
    me.place = function () {
      mid = [stage.width / 2, stage.height / 2]; R = Math.min(stage.width, stage.height) / 2 - (stage.width < 420 ? 5 : 12);
      still = null; names = null;
    };

    /* --- what stands still --------------------------------------------------------------- */
    function ground() {
      var s = stage.sheet(), h = s.g, soft = h.createRadialGradient(mid[0], mid[1], 0, mid[0], mid[1], R), i, a, r;
      soft.addColorStop(0, "#142740"); soft.addColorStop(.5, "#0e1929"); soft.addColorStop(1, "#090f1a");
      h.fillStyle = soft; h.beginPath(); h.arc(mid[0], mid[1], R, 0, ALL); h.fill();
      h.lineWidth = 1;
      for (i = 0; i < 12; i++) {                 /* the spokes: no more than a hint */
        a = i * Math.PI / 6; h.strokeStyle = "rgba(91,140,175,.07)"; h.beginPath();
        h.moveTo(mid[0] + .07 * R * Math.cos(a), mid[1] + .07 * R * Math.sin(a)); h.lineTo(mid[0] + R * Math.cos(a), mid[1] + R * Math.sin(a)); h.stroke();
      }
      RINGS.concat([[1, ""]]).forEach(function (ring) {
        h.strokeStyle = ring[1] ? "rgba(91,140,175,.22)" : "rgba(91,140,175,.45)";
        h.beginPath(); h.arc(mid[0], mid[1], ring[0] * R, 0, ALL); h.stroke();
      });
      for (i = 0; i < 72; i++) {                 /* the edge of an instrument */
        a = i * Math.PI / 36; r = i % 6 ? .985 : .965; h.strokeStyle = i % 6 ? "rgba(120,165,200,.22)" : "rgba(120,165,200,.5)"; h.beginPath();
        h.moveTo(mid[0] + r * R * Math.sin(a), mid[1] - r * R * Math.cos(a)); h.lineTo(mid[0] + R * Math.sin(a), mid[1] - R * Math.cos(a)); h.stroke();
      }
      h.font = "11px " + D.FONT; h.fillStyle = "rgba(174,188,208,.6)"; h.textAlign = "center";
      if (!scene.round) RINGS.forEach(function (ring) { h.fillText(ring[1], mid[0], mid[1] + ring[0] * R - 5); });
      if (scene.looked || scene.round) front(h);
      return s;
    }
    function front(h) {                          /* the way the box looked when somebody turned round with it */
      var y = mid[1] - R;
      h.fillStyle = D.css(D.BOX); h.beginPath(); h.moveTo(mid[0], y + 13); h.lineTo(mid[0] - 6, y + 2); h.lineTo(mid[0] + 6, y + 2); h.closePath(); h.fill();
      h.fillStyle = D.DIM; h.fillText("front of the box", mid[0], y + 27);
    }
    /* The names lie above the light. They are written anew only when one of them changes. */
    function important(p, loud) { return p === picked || p.kind === "router" || p.carried || loud.indexOf(p) >= 0; }
    function written(loud) {
      if (names && Math.abs(scene.now - toldAt) < 200) return;
      toldAt = scene.now;
      var words = scene.points.map(function (p) {
        return p.key + p.name + p.kind + Math.round(40 * p.x) + "," + Math.round(40 * p.y) + (loud.indexOf(p) < 0 ? "" : "!") + (p === picked ? "?" : "") + p.carried;
      }).join();
      if (names && words === told) return;
      told = words; names = names || stage.sheet();
      var h = names.g, small = stage.width < 420, few = scene.points.filter(function (p) { return p.name; }).length <= MANY, wanted;
      h.clearRect(0, 0, stage.width, stage.height);
      h.font = (small ? "600 11px " : "600 12.5px ") + D.FONT; h.textAlign = "left";
      wanted = scene.points.filter(function (p) { return p.name && few || important(p, loud) && (p.name || p === picked); }).map(function (p) {
        var at = to(p);
        return { point: p, words: D.short(p.name || "Another network", small ? 14 : 22), x: at[0], y: at[1], gap: p.kind === "fixed" ? 10 : 13,
                 rank: p === picked ? 0 : p.kind === "router" ? 1 : p.kind === "phone" && p.carried ? 2 : loud.indexOf(p) >= 0 ? 3 : p.used ? 4 : 5 };
      }).sort(function (a, b) { return a.rank - b.rank || a.point.at - b.point.at; });
      if (!scene.round) wanted.unshift({ words: "This box", x: mid[0], y: mid[1], gap: 17 });
      D.labels(h, wanted, [stage.width, stage.height], scene.points.map(function (p) {
        return to(p).concat(p.kind === "light" ? 2 : 7);
      }).concat([[mid[0], mid[1], 12]])).forEach(function (w) {
        var p = w.point;
        h.lineWidth = 3; h.strokeStyle = "rgba(9,15,26,.88)"; h.lineJoin = "round"; h.strokeText(w.words, w.x, w.y);
        h.fillStyle = !p || p === picked || loud.indexOf(p) >= 0 ? D.INK : p.used ? D.DIM : D.MUTED;
        h.fillText(w.words, w.x, w.y);
      });
    }

    /* --- what moves ------------------------------------------------------------------------- */
    function wedge(a, wide, alpha) {             /* a slice of light; `a`: clockwise from the front */
      g.globalAlpha = alpha; g.beginPath(); g.moveTo(mid[0], mid[1]);
      g.arc(mid[0], mid[1], R, a - Math.PI / 2 - wide / 2, a - Math.PI / 2 + wide / 2); g.closePath(); g.fill();
    }
    var glow = null;
    function beam() {
      var b = scene.beam, i, soft = glow;
      if (!soft || glow.R !== R) {
        soft = glow = g.createRadialGradient(mid[0], mid[1], 0, mid[0], mid[1], R); glow.R = R;
        soft.addColorStop(0, D.css(D.BOX, .5)); soft.addColorStop(.7, D.css(D.BOX, .2)); soft.addColorStop(1, D.css(D.BOX, .12));
      }
      if (b.light > .01) {                       /* it turns: a bright edge, and behind it the light fades */
        if (g.createConicGradient) {
          i = 1.15; g.fillStyle = g.createConicGradient((b.way > 0 ? b.angle - i : b.angle) - Math.PI / 2, mid[0], mid[1]);
          [0, .3, .65, 1].forEach(function (part) {
            var k = b.way > 0 ? part : 1 - part;
            g.fillStyle.addColorStop(part * i / ALL, D.css(D.BOX, (.34 * k * k * k).toFixed(3)));
          });
          g.fillStyle.addColorStop(Math.min(1, i / ALL + .0001), D.css(D.BOX, 0));
          wedge(b.angle - b.way * i / 2, i, b.light);
        } else { g.fillStyle = soft; wedge(b.angle - b.way * .12, .24, .5 * b.light); }
        g.globalAlpha = .75 * b.light; g.strokeStyle = D.css(D.BOX, .8); g.lineWidth = 1.4; g.beginPath(); g.moveTo(mid[0], mid[1]);
        g.lineTo(mid[0] + R * Math.sin(b.angle), mid[1] - R * Math.cos(b.angle)); g.stroke();
      }
      g.fillStyle = soft;
      scene.points.forEach(function (p) {        /* asked in any other order: a soft light on the device */
        if (p.beam > 0 && b.light < .99) [.3, .19, .08].forEach(function (wide) { wedge(Math.atan2(p.x, p.y), wide, .3 * p.beam * (1 - b.light)); });
      });
      g.globalAlpha = 1;
    }
    function cloud(c) {
      var i, a, far;
      g.save(); g.translate(mid[0] + c.x * R, mid[1] - c.y * R); g.rotate(-c.turn);
      g.scale(c.rx * R * 1.8, c.ry * R * 1.8);
      D.shine(g, D.MOVES, 0, 0, 1.2, .46 * c.heat);
      for (i = 0; i < 5; i++) {                  /* its fog drifts as far as the movement has gone on */
        a = 1.256 * i + c.flown * (.45 + .11 * i) * (i % 2 ? 1 : -1); far = .36 + .1 * Math.sin(.8 * c.flown + 2 * i);
        D.shine(g, D.MOVES, far * Math.cos(a), far * Math.sin(a), .56, .2 * c.heat);
      }
      D.shine(g, D.colour(1), 0, 0, .42, .16 * c.heat);
      g.restore();
    }
    function trail() {                           /* where the cloud was in the last ten seconds */
      scene.trail.forEach(function (a) {
        var left = 1 - Math.min(1, Math.max(0, a[3]) / 10), x = mid[0] + a[0] * R, y = mid[1] - a[1] * R;
        D.shine(g, D.MOVES, x, y, (.035 + .05 * left) * R, .55 * left * Math.min(1, a[2] + .2));
      });
    }
    function line(p) {
      var at = to(p), dx = at[0] - mid[0], dy = at[1] - mid[1], long = Math.sqrt(dx * dx + dy * dy), begin = 13, end = 9;
      if (long < begin + end + 4) return;
      var share = p.share, nx = -dy / long, ny = dx / long, calm = share === null || share < .12 && (scene.along(p, .5) || 0) < .12;
      var many = calm ? 1 : Math.max(8, Math.min(44, Math.round(long / 6))), high = BEND * R, i, part, way, v, bend, grains = [];
      g.beginPath();
      for (i = 0; i <= many; i++) {
        part = i / many; way = begin + (long - begin - end) * part;
        v = calm ? 0 : scene.along(p, part) || 0;
        bend = calm ? 0 : high * Math.min(1, 7 * part, 7 * (1 - part)) * scene.wave(p, part, v);
        g[i ? "lineTo" : "moveTo"](mid[0] + dx / long * way + nx * bend, mid[1] + dy / long * way + ny * bend);
        if (v > D.LIMIT && i % 4 === 2) grains.push([mid[0] + dx / long * way, mid[1] + dy / long * way, v, scene.fog(dx / R * way / long, -dy / R * way / long)]);
      }
      if (share > D.LIMIT) { g.globalAlpha = .2 * share; g.lineWidth = 7; g.strokeStyle = D.tone(share); g.stroke(); }
      g.globalAlpha = share === null ? .28 : share > D.LIMIT ? .82 : .7;
      g.lineWidth = share > D.LIMIT ? 1.6 + share : 1.2; g.strokeStyle = D.tone(share || 0); g.stroke();
      grains.forEach(function (d) { D.shine(g, D.MOVES, d[0], d[1], (.05 + .07 * d[2]) * R, .3 * d[2] * d[3]); });
    }
    function device(p) {
      var at = to(p), x = at[0], y = at[1], loud = p.share !== null && p.share > D.LIMIT && p.used, r = p.kind === "light" ? 1.9 : p.kind === "fixed" ? 4.6 : 6;
      var rgb = D.rgbOf(p.kind);
      if (p.path.length > 1) {                   /* the way of a phone in the last ten seconds */
        g.globalAlpha = .55; g.strokeStyle = D.css(D.PHONE); g.lineWidth = 1.6; g.setLineDash([2, 5]); g.beginPath();
        p.path.forEach(function (a, i) { g[i ? "lineTo" : "moveTo"](mid[0] + a[0] * R, mid[1] - a[1] * R); });
        g.lineTo(x, y); g.stroke(); g.setLineDash([]);
      }
      if (p.doubt) {                             /* somewhere in this circle */
        g.globalAlpha = .55; g.lineWidth = 1; g.strokeStyle = D.css(D.PHONE); g.fillStyle = D.css(D.PHONE, .15);
        g.beginPath();
        if (p.anywhere) { g.arc(mid[0], mid[1], p.doubt * R, 0, ALL); g.setLineDash([3, 6]); g.stroke(); g.setLineDash([]); }
        else { g.arc(x, y, p.doubt * R, 0, ALL); g.fill(); g.stroke(); }
      }
      if (loud) D.shine(g, D.colour(Math.max(.6, p.share)), x, y, r * 4.6, .35 + .5 * p.share);
      else if (p.carried) D.shine(g, rgb, x, y, r * 4.2, .55);
      if (p.beam > 0) D.shine(g, D.BOX, x, y, r * 3.8, .5 * p.beam);
      g.globalAlpha = p.used || p.kind === "router" ? 1 : .5;
      g.fillStyle = "#0b1422"; D.sign(g, p.kind, x, y, r + 2); if (p.kind !== "light") g.fill();
      D.sign(g, p.kind, x, y, r);
      if (p.known || p.kind === "light") { g.fillStyle = D.css(rgb); g.fill(); }
      else { g.lineWidth = 1.8; g.strokeStyle = D.css(rgb); g.stroke(); }
      if (p === picked) { g.globalAlpha = 1; g.lineWidth = 1.5; g.strokeStyle = D.INK; g.beginPath(); g.arc(x, y, r + 7, 0, ALL); g.stroke(); }
    }

    /* --- somebody turns round with the box ------------------------------------------------------ */
    function smooth(row) {                       /* over three neighbours, twice: single wild values do not make a star */
      for (var turn = 0, now = row.slice(0, 36); turn < 2; turn++) now = now.map(function (v, i) {
        var sum = 0, of = 0;
        [[35, 1], [0, 2], [1, 1]].forEach(function (n) { var w = now[(i + n[0]) % 36]; if (typeof w === "number") { sum += w * n[1]; of += n[1]; } });
        return typeof v === "number" ? sum / of : null;
      });
      return now;
    }
    function petals(p, row) {                    /* how strongly it was heard in every direction */
      var i, v, a, on = false, router = p.kind === "router", all = smooth(row);
      g.beginPath();
      for (i = 0; i <= 36; i++) {
        v = all[i % 36]; a = (i % 36 + .5) * Math.PI / 18;
        if (typeof v !== "number") { on = false; continue; }
        v = (.16 + .74 * Math.max(0, Math.min(1, v))) * R;
        g[on ? "lineTo" : "moveTo"](mid[0] + v * Math.sin(a), mid[1] - v * Math.cos(a)); on = true;
      }
      g.lineJoin = g.lineCap = "round"; g.strokeStyle = D.css(p === picked ? D.BOX : D.rgbOf(p.kind));
      g.globalAlpha = router ? .18 : .07; g.lineWidth = 9; g.stroke();
      g.globalAlpha = router ? 1 : .6; g.lineWidth = router ? 2.4 : 1.3; g.stroke();
    }
    function mark(r) {
      var a = r.angle, x = Math.sin(a), y = -Math.cos(a), i, way = r.turn === 2 ? -1 : 1, done = Math.max(0, r.done) * ALL, top = -Math.PI / 2;
      g.fillStyle = D.css(D.BOX, .5);
      for (i = 0; i < 9; i++) wedge(a - way * (i + .5) * .06, .064, .5 * Math.pow(1 - i / 9, 1.6));
      g.globalAlpha = 1; g.lineWidth = 6; g.strokeStyle = D.css(D.BOX, .85); g.beginPath();              /* what is done of this turn */
      g.arc(mid[0], mid[1], R - 3, way > 0 ? top : top + ALL - done, way > 0 ? top + done : top + ALL); g.stroke();
      g.lineWidth = 3; g.strokeStyle = D.INK; g.beginPath(); g.moveTo(mid[0] + 40 * x, mid[1] + 40 * y); g.lineTo(mid[0] + (R - 20) * x, mid[1] + (R - 20) * y); g.stroke();
      g.save(); g.translate(mid[0] + (R - 12) * x, mid[1] + (R - 12) * y); g.rotate(a); g.fillStyle = D.INK;
      g.beginPath(); g.moveTo(0, -11); g.lineTo(11, 11); g.lineTo(-11, 11); g.closePath(); g.fill(); g.restore();
      g.fillStyle = "#0b1422"; g.beginPath(); g.arc(mid[0], mid[1], 36, 0, ALL); g.fill(); g.lineWidth = 1.5; g.strokeStyle = D.css(D.BOX, .7); g.stroke();
      g.textAlign = "center"; g.fillStyle = D.INK; g.font = "700 26px " + D.FONT; g.fillText(r.left === null ? "" : String(Math.ceil(r.left)), mid[0], mid[1] + 6);
      g.font = "11px " + D.FONT; g.fillStyle = D.DIM; g.fillText("seconds", mid[0], mid[1] + 21);
    }

    me.draw = function () {
      var loud = scene.disturbed(), turning = !!scene.round, words = scene.looked + "," + turning;
      if (!still || still.words !== words) { still = ground(); still.words = words; }
      g.setTransform(1, 0, 0, 1, 0, 0); g.clearRect(0, 0, stage.canvas.width, stage.canvas.height);
      g.globalAlpha = 1; stage.lay(still);
      if (turning) {
        scene.points.forEach(function (p) { var row = scene.round.seen[p.key]; if (Array.isArray(row)) petals(p, row); });
        mark(scene.round); g.globalAlpha = 1;
        return;
      }
      g.save(); g.beginPath(); g.arc(mid[0], mid[1], R, 0, ALL); g.clip();
      beam();
      g.globalCompositeOperation = "lighter";
      trail(); scene.clouds.forEach(cloud);
      scene.points.forEach(function (p) { if (p.used && !p.walks) line(p); });
      g.globalCompositeOperation = "source-over";
      g.restore();
      scene.points.forEach(device);
      D.shine(g, D.BOX, mid[0], mid[1], 28, .6);
      g.globalAlpha = 1; g.fillStyle = D.css(D.BOX); g.beginPath(); g.arc(mid[0], mid[1], 7.5, 0, ALL); g.fill();
      g.lineWidth = 1.2; g.strokeStyle = D.css(D.BOX, .6); g.beginPath(); g.arc(mid[0], mid[1], 12, 0, ALL); g.stroke();
      written(loud); g.globalAlpha = 1; stage.lay(names);
    };

    /* --- pointing at a device -------------------------------------------------------------------- */
    me.at = function (x, y) {                    /* the nearest one within a finger's width */
      var best = null, near = 26;
      if (scene.round) return null;
      scene.points.forEach(function (p) {
        var a = to(p), far = Math.sqrt((a[0] - x) * (a[0] - x) + (a[1] - y) * (a[1] - y));
        if (far < near) { near = far; best = p; }
      });
      return best;
    };
    me.back = function (x, y) {                  /* a place on the page as a place around the box */
      var a = (x - mid[0]) / R, b = (mid[1] - y) / R, far = Math.max(1, Math.sqrt(a * a + b * b));
      return [a / far, b / far];
    };
    me.pick = function (p) { picked = p; toldAt = -1e9; };
    me.corrects = true;                          /* a device can be dragged to where it stands */
    return me;
  };
})();
