/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The floor of the page Radar, and from where one looks at it: straight from above it is the sonar, from the
   side it is the room. It is one and the same place, so changing between them turns it over.

   A disc of dots with three rings; no walls, because nobody measured any. The dots beside a line
   shine and rise as much as the line was disturbed, from the box outwards. "Last hour" lays a warm
   light on them: the longer a line was disturbed in that hour, the warmer. */
window.RadarGround = (function () {
  "use strict";
  var D = window.RadarDraw;
  if (!D) return null;
  var ALL = 2 * Math.PI, APART = .046, EDGE = 1, SIDE = .74, HEAD = 50;             /* of the radius: dots; how flat the room lies; pixels for the buttons above it on a phone */
  var RINGS = [[.36, "near"], [.64, "middle"], [.92, "far"]], TICKS = 120;
  var COLD = [66, 44, 26], WARM = [251, 146, 60], HOT = [255, 226, 170];                       /* calm to busy: one hue */

  return function (stage, scene) {
    var me = { tilt: 0, yaw: -.42, size: 1, moving: false, P: [0, 0, 1] }, goal = 0, W = 1, H = 1, from = 1, wide = 1, mid = [0, 0];
    var cy = 1, sy = 0, cp = 0, sp = 1, head = 0, dots = [], ways = "", still = null, warm = null, rim = [];

    me.place = function () {
      W = stage.width; H = stage.height; head = W < 500 ? HEAD : 0; from = Math.min(W, H - head) / 2 - (W < 420 ? 13 : 22); wide = Math.min(W * .47, (H - head) * .56); still = warm = null; look();
    };
    function look() {
      var yaw = me.yaw * me.tilt, pitch = Math.PI / 2 - me.tilt * (Math.PI / 2 - me.flat);
      cy = Math.cos(yaw); sy = Math.sin(yaw); cp = Math.cos(pitch); sp = Math.sin(pitch);
      me.size = from + (wide - from) * me.tilt; mid = [W / 2, head + (H - head) * (.5 - .02 * me.tilt)]; me.squash = sp;
    }
    me.flat = SIDE;
    /* From the floor to the page: x to the right, y to the front, z up. The last one is how near it is.
       It writes into P, because this is asked some thousand times for every picture. */
    me.at = function (x, y, z) {
      var a = x * cy - y * sy, b = x * sy + y * cy, near = 3.4 / (3.4 + b * cp - z * sp * me.tilt);
      me.P[0] = mid[0] + me.size * a * near; me.P[1] = mid[1] - me.size * (b * sp + z * cp) * near; me.P[2] = near;
      return me.P;
    };
    me.spot = function (x, y, z) { me.at(x, y, z); return [me.P[0], me.P[1], me.P[2]]; };
    me.behind = function (p) { return p.x * sy + p.y * cy >= 0; };
    me.farther = function (a, b) { return a.x * sy + a.y * cy > b.x * sy + b.y * cy ? -1 : 1; };
    me.ring = function (h, x, y, z, r, a, b) {   /* a circle that lies flat, or a piece of it */
      var span = (b === undefined ? ALL : b) - (a || 0), many = Math.max(8, Math.round(72 * span / ALL)), i, w;
      h.beginPath();
      for (i = 0; i <= many; i++) { w = (a || 0) + span * i / many; me.at(x + r * Math.sin(w), y + r * Math.cos(w), z); h[i ? "lineTo" : "moveTo"](me.P[0], me.P[1]); }
    };
    /* a place on the page as a place around the box, from above */
    me.back = function (x, y) {
      var a = (x - mid[0]) / me.size, b = (mid[1] - y) / me.size, far = Math.max(1, Math.sqrt(a * a + b * b));
      return [a / far, b / far];
    };
    me.lean = function (to) { goal = to; };
    me.level = function () { return goal === 0 && me.tilt < .02; };
    me.turn = function (dx, dy) { me.yaw = (me.yaw - dx * .008) % ALL; me.flat = Math.max(.24, Math.min(1.3, me.flat + dy * .006)); still = null; };
    me.step = function (gone) {
      me.moving = Math.abs(goal - me.tilt) > .002;
      if (me.moving) D.pull(me, "tilt", goal, D.still() ? 1e6 : gone, 420); else me.tilt = goal;
      if (me.moving || !still) look();
    };

    /* --- which lines run beside a dot, and how near? Only worked out when the places change --------- */
    (function () {
      var many = Math.ceil(EDGE / APART) + 2, i, j, x, y;
      for (j = -many - 3; j <= many + 3; j++) for (i = -many; i <= many; i++) {
        x = (i + (j % 2 ? .5 : 0)) * APART; y = j * APART * .866;
        if (x * x + y * y < EDGE * EDGE) dots.push({ x: x, y: y, near: [] });
      }
      for (i = 0; i < TICKS; i++) rim.push(0);
    })();
    function beside() {
      var lines = scene.all.filter(function (p) { return (p.on ? p.used : p.here > .05) && !p.walks; });
      var now = lines.map(function (p) { return p.key + p.goal; }).join();
      if (now === ways) return;
      ways = now; warm = null;
      dots.forEach(function (d) {
        d.near = [];
        lines.forEach(function (p) {
          var x = p.goal[0], y = p.goal[1], long = x * x + y * y, part = long ? (d.x * x + d.y * y) / long : -1;
          if (part < 0 || part > 1.06) return;
          var dx = d.x - part * x, dy = d.y - part * y, heavy = Math.exp(-(dx * dx + dy * dy) / .0105) * Math.min(1, 9 * part);
          if (heavy > .07) d.near.push({ p: p, part: Math.min(1, part), heavy: heavy });
        });
      });
    }

    /* --- what stands still: a sheet that is painted once, and anew only while it turns ---------------- */
    function paint() {
      var s = stage.sheet(), h = s.g, c = me.spot(0, 0, 0), soft = h.createRadialGradient(c[0], c[1], 0, c[0], c[1], me.size * 1.12), i, a, k;
      soft.addColorStop(0, "#16304a"); soft.addColorStop(.42, "#0f1f33"); soft.addColorStop(.9, "#0a1220"); soft.addColorStop(1, "rgba(10,18,32,0)");
      h.fillStyle = soft; me.ring(h, 0, 0, 0, 1.03); h.fill();
      dots.forEach(function (d) {
        me.at(d.x, d.y, 0); i = 1.25 * me.P[2]; h.fillStyle = "rgba(126,172,208," + (.15 + .22 * Math.max(0, me.P[2] - .8)).toFixed(3) + ")";
        h.fillRect(me.P[0] - i / 2, me.P[1] - i / 2, i, i);
      });
      h.lineWidth = 1;
      RINGS.forEach(function (r) { h.strokeStyle = "rgba(103,156,194,.26)"; me.ring(h, 0, 0, 0, r[0]); h.stroke(); });
      h.strokeStyle = "rgba(126,172,208,.42)"; me.ring(h, 0, 0, 0, 1); h.stroke();
      for (i = 0; i < TICKS; i++) {              /* the edge of an instrument */
        a = i * ALL / TICKS; k = i % 10 ? 1.014 : 1.028; h.strokeStyle = i % 10 ? "rgba(126,172,208,.2)" : "rgba(126,172,208,.55)"; h.beginPath();
        me.at(Math.sin(a), Math.cos(a), 0); h.moveTo(me.P[0], me.P[1]); me.at(k * Math.sin(a), k * Math.cos(a), 0); h.lineTo(me.P[0], me.P[1]); h.stroke();
      }
      h.font = "11px " + D.FONT; h.textAlign = "center"; h.fillStyle = "rgba(174,188,208,.62)";
      if (!scene.round) RINGS.forEach(function (r) {                    /* where the ring is nearest to who looks */
        a = Math.PI + me.yaw * me.tilt; me.at(r[0] * Math.sin(a), r[0] * Math.cos(a), 0); h.fillText(r[1], me.P[0], me.P[1] - 5);
      });
      if (scene.looked || scene.round) {         /* the way the box looked when somebody turned round with it */
        h.fillStyle = D.css(D.BOX); h.beginPath(); [[0, .93], [-.022, .985], [.022, .985]].forEach(function (q, n) { me.at(q[0], q[1], 0); h[n ? "lineTo" : "moveTo"](me.P[0], me.P[1]); }); h.closePath(); h.fill();
        me.at(0, .9, 0); h.fillStyle = D.DIM; h.fillText("front of the box", me.P[0], me.P[1] + 8);
      }
      return s;
    }
    me.lay = function () {
      var words = [scene.looked, !!scene.round, me.yaw, me.flat, me.tilt].join();
      if (!still || still.words !== words) { still = paint(); still.words = words; warm = null; }
      stage.lay(still);
    };

    /* --- where it was busy in the last hour ---------------------------------------------------------------- */
    function ember(v) {
      var a = v < .6 ? COLD : WARM, b = v < .6 ? WARM : HOT, part = v < .6 ? v / .6 : (v - .6) / .4;
      return D.css(a.map(function (x, i) { return Math.round(x + (b[i] - x) * part); }));
    }
    me.embers = function (alpha) {
      var key = JSON.stringify(scene.warm), most = .05;
      if (alpha < .01) return;
      beside();
      if (!warm || warm.key !== key) {
        warm = stage.sheet(); warm.key = key;
        scene.points.forEach(function (p) { most = Math.max(most, scene.warm[p.key] || 0); });
        dots.forEach(function (d) {
          var v = 0, r;
          d.near.forEach(function (n) { v = Math.max(v, n.heavy * Math.sqrt((scene.warm[n.p.key] || 0) / most)); });
          if (v < .06) return;
          me.at(d.x, d.y, 0); r = (1.5 + 3.6 * v) * me.P[2]; warm.g.globalAlpha = .3 + .7 * v; warm.g.fillStyle = ember(v);
          warm.g.beginPath(); warm.g.arc(me.P[0], me.P[1], r / 2, 0, ALL); warm.g.fill();
        });
      }
      stage.g.globalAlpha = alpha; stage.lay(warm); stage.g.globalAlpha = 1;
    };

    /* --- dots that a disturbed line lifts, and dots in the light of the cloud, by colour ---------------------- */
    me.floor = function () {
      var g = stage.g, by = [], lit = scene.clouds.length > 0, i, k, awake = {}, some = lit;
      beside();
      scene.all.forEach(function (p) { awake[p.key] = p.glow > .08 || (scene.along(p, .5) || 0) > .12 || (scene.along(p, 1) || 0) > .12; some = some || awake[p.key]; });
      if (!some) return;
      dots.forEach(function (d) {
        var v = 0, up = 0, one, n, m;
        for (m = 0; m < d.near.length; m++) {
          n = d.near[m];
          if (!awake[n.p.key]) continue;
          one = (scene.along(n.p, n.part) || 0) * n.heavy * n.p.here;
          if (one > v) { v = one; up = me.tilt ? .09 * scene.wave(n.p, n.part, one) : 0; }
        }
        if (lit) v = Math.max(v, .42 * scene.fog(d.x, d.y));
        if (v < .07) return;
        k = D.step(Math.min(.94, .28 + .8 * v)); me.at(d.x, d.y, up);
        (by[k] = by[k] || []).push(me.P[0], me.P[1], (1.2 + 2.7 * v) * me.P[2]);
      });
      g.globalAlpha = .95;
      for (i = 0; i < by.length; i++) if (by[i]) {
        g.fillStyle = D.TONES[i];
        for (k = 0; k < by[i].length; k += 3) g.fillRect(by[i][k] - by[i][k + 2] / 2, by[i][k + 1] - by[i][k + 2] / 2, by[i][k + 2], by[i][k + 2]);
      }
    };
    /* The edge shines in the direction of the disturbed lines: seen from across a room */
    me.edge = function () {
      var g = stage.g, loud = scene.all.filter(function (p) { return (p.used || !p.on) && p.glow > .2; }).map(function (p) { return [Math.atan2(p.x, p.y), p.glow]; }), i, a, v, k;
      if (!loud.length) return;
      g.lineCap = "round";
      for (i = 0; i < TICKS; i++) {
        a = i * ALL / TICKS; v = 0;
        for (k = 0; k < loud.length; k++) { var off = ((a - loud[k][0]) % ALL + 3 * Math.PI) % ALL - Math.PI; v = Math.max(v, loud[k][1] * Math.exp(-off * off / .035)); }
        if (v < .07) continue;
        g.globalAlpha = Math.min(1, 1.3 * v); g.strokeStyle = D.tone(Math.min(1, .3 + v)); g.lineWidth = 2.2; g.beginPath();
        me.at(1.012 * Math.sin(a), 1.012 * Math.cos(a), 0); g.moveTo(me.P[0], me.P[1]); me.at((1.022 + .035 * v) * Math.sin(a), (1.022 + .035 * v) * Math.cos(a), 0); g.lineTo(me.P[0], me.P[1]); g.stroke();
      }
      g.globalAlpha = 1; g.lineCap = "butt";
    };
    return me;
  };
})();
