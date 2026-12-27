/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   What stands where in the pictures of the movement radar: the box in the middle, the devices
   around it, how disturbed their lines are at this moment, and the cloud. The sonar and the room
   draw the same scene. Everything comes from the box: here it only becomes a movement without
   jumps between two messages. */
window.MotionScene = (function () {
  "use strict";
  var D = window.MotionDraw;
  if (!D) return null;
  var FLIGHT = 3;                                /* seconds that a value takes along its line */
  var LIT = 900;                                 /* milliseconds that the beam stays visible */
  var KINDS = ["router", "fixed", "phone", "light"], RINGS = { near: 1, middle: 2, far: 3 };

  function number(x) { return typeof x === "number" && isFinite(x) ? x : null; }
  function within(x, most) { return Math.max(-most, Math.min(most, x)); }
  function list(x) { return Array.isArray(x) ? x : []; }
  function toward(now, goal, gone, slow) { return now + (goal - now) * (1 - Math.exp(-gone / slow)); }

  function ringOf(p) { return RINGS[p.ring] || number(p.ring) || 0; }
  /* the way round, in radians, from one direction to another: -pi to pi */
  function turned(from, to) { return ((to - from) % (2 * Math.PI) + 3 * Math.PI) % (2 * Math.PI) - Math.PI; }
  /* A device without a place, or with that of the box itself, stands on its ring, one beside the other */
  function placed(p, i) {
    var x = number(p.x), y = number(p.y), far = [.36, .64, .92][(ringOf(p) || 3) - 1] || .92, a = 2.4 * i + .7;
    return x === null || y === null || !x && !y ? [far * Math.sin(a), far * Math.cos(a)] : [within(x, 1), within(y, 1)];
  }

  return function () {
    var past = D.past(), byKey = {}, spare = {}, was = 0, fresh = false;
    /* `all` has also those that somebody switched off; the pictures show `points` */
    var me = { all: [], points: [], clouds: [], trail: [], looked: false, beside: false, head: 0, past: past, flight: FLIGHT,
               round: null, beam: { angle: 0, goal: 0, way: 1, same: 0, lit: -1e9, light: 0 } };

    me.view = function (v) {
      v = v || {};
      var map = v.map && typeof v.map === "object" ? v.map : {}, known = {};
      me.looked = v.looked === true; me.beside = v.beside === true;
      spare = {};
      list(v.lines).forEach(function (l) { if (l && number(l.share) !== null) spare[l.key] = within(l.share, 1); });
      me.all = list(map.points).map(function (p, i) {
        if (!p || typeof p !== "object") return null;
        var key = String(p.key), to = placed(p, i), old = byKey[key];
        var q = old || { key: key, x: to[0], y: to[1], lit: -1e9, doubt: 0, anywhere: false, share: null, beam: 0, path: [] };
        q.at = i; q.goal = q.held || q.walks && !q.anywhere ? q.goal : to;
        q.name = String(p.name || "");
        q.known = p.known === true || p.known === undefined && (p.how === "round" || p.how === "hand");
        q.kind = KINDS.indexOf(p.kind) < 0 ? "fixed" : p.kind;
        q.ring = ringOf(p); q.used = p.used !== false; q.on = p.on !== false;
        q.carried = p.carried === true; q.near = String(p.near || "");
        known[key] = q;
        return q;
      }).filter(function (q) { return q; });
      me.points = me.all.filter(function (q) { return q.on; });
      byKey = known;
    };
    me.pulse = function (p, t) {
      p = p || {}; fresh = true;
      past.take(p.waves, t);
      if (p.beam !== null && p.beam !== undefined && byKey[p.beam]) asked(byKey[p.beam], t);
      var walking = {};
      list(p.moves).forEach(function (m) {
        var q = Array.isArray(m) && byKey[m[0]];
        if (!q || number(m[1]) === null || number(m[2]) === null) return;
        walking[m[0]] = true;
        q.doubt = Math.max(0, Math.min(1, number(m[3]) || 0));
        /* only how strong it is, not where: somewhere on a ring round the box; it keeps its place */
        q.anywhere = !m[1] && !m[2] && q.doubt > 0;
        if (q.anywhere) { q.path = []; return; }
        q.goal = [within(m[1], 1), within(m[2], 1)];
        if (!q.path.length || t - q.path[q.path.length - 1][2] > 400) q.path.push([q.goal[0], q.goal[1], t]);
      });
      me.all.forEach(function (q) {
        q.walks = walking[q.key] === true;
        if (!q.walks) { q.doubt = 0; q.anywhere = false; }
        q.path = q.path.filter(function (a) { return t - a[2] < 10000; });
      });
      me.trail = list(p.trail).filter(function (a) { return Array.isArray(a) && a.length > 3 && a.slice(0, 4).every(function (x) { return number(x) !== null; }); });
      clouds(list(p.clouds).length ? list(p.clouds) : p.cloud ? [p.cloud] : []);
      round(p.round);
    };
    /* The box asks its devices one after the other. As long as that goes round in one direction the
       light turns with it like a sonar's; asked in any other order, only the device lights up. */
    function asked(p, t) {
      var b = me.beam, to = Math.atan2(p.x, p.y), by = turned(b.goal, to);
      p.lit = t;
      if (Math.abs(by) < .01) { b.lit = t; return; }
      b.same = t - b.lit > 1500 || Math.abs(by) > 2.6 || (by > 0 ? 1 : -1) !== b.way ? 0 : b.same + 1;
      if (t - b.lit > 1500) b.angle = to;
      b.way = by > 0 ? 1 : -1; b.goal = to; b.lit = t;
    }
    /* While somebody turns round with the box: where the mark is, and what was heard so far */
    function round(r) {
      if (!r || typeof r !== "object" || number(r.angle) === null) { me.round = null; return; }
      var goal = r.angle * Math.PI / 180;
      me.round = { goal: goal, angle: me.round ? me.round.angle : goal, turn: r.turn === 2 ? 2 : 1, left: number(r.left),
                   done: within(r.turn === 2 ? 1 - r.angle / 360 : r.angle / 360, 1),
                   seen: r.seen && typeof r.seen === "object" ? r.seen : {} };
    }
    function clouds(now) {
      now = now.slice(0, 4).filter(function (c) {
        return c && ["x", "y", "rx", "ry", "heat"].every(function (k) { return number(c[k]) !== null; });
      });
      now.forEach(function (c, i) {
        var old = me.clouds[i], goal = { x: within(c.x, 1), y: within(c.y, 1), rx: Math.max(.06, Math.min(1.1, c.rx)),
          ry: Math.max(.06, Math.min(1.1, c.ry)), turn: number(c.turn) || 0, heat: Math.max(0, Math.min(1, c.heat)) };
        if (!old || old.heat < .02) me.clouds[i] = { x: goal.x, y: goal.y, rx: goal.rx, ry: goal.ry, turn: goal.turn, heat: old ? old.heat : 0, flown: old ? old.flown : 0 };
        me.clouds[i].goal = goal;
      });
      me.clouds.slice(now.length).forEach(function (c) { c.goal.heat = 0; });
    }
    /* One picture further: from what the box said last towards what it says now. */
    me.step = function (t) {
      var gone = Math.max(0, Math.min(500, t - was)), b = me.beam;
      if (D.still()) gone = 1e6;                 /* less motion: at once where it belongs */
      was = t; me.now = t; me.head = past.head(t);
      me.points.forEach(function (p) {
        if (!p.held) { p.x = toward(p.x, p.goal[0], gone, 500); p.y = toward(p.y, p.goal[1], gone, 500); }
        p.share = !fresh ? null : past.known() ? past.at(me.head, p.at) : p.key in spare ? spare[p.key] : null;
        p.beam = Math.max(0, 1 - (t - p.lit) / LIT);
      });
      b.angle += turned(b.angle, b.goal) * (1 - Math.exp(-gone / 260));
      b.light = Math.max(0, Math.min(1, 1.6 - (t - b.lit) / 1000)) * Math.min(1, b.same / 3);
      if (me.round) me.round.angle += turned(me.round.angle, me.round.goal) * (1 - Math.exp(-gone / 200));
      me.clouds.forEach(function (c) {
        ["x", "y", "rx", "ry"].forEach(function (k) { c[k] = toward(c[k], c.goal[k], gone, 450); });
        c.turn += within(((c.goal.turn - c.turn) % Math.PI + 1.5 * Math.PI) % Math.PI - Math.PI / 2, 2) * (1 - Math.exp(-gone / 450));
        c.heat = toward(c.heat, c.goal.heat, gone, 300);
        c.flown += gone > 500 ? 0 : gone / 1000 * c.heat;          /* its fog drifts as fast as it is hot */
      });
      while (me.clouds.length && me.clouds[me.clouds.length - 1].heat < .01 && !me.clouds[me.clouds.length - 1].goal.heat) me.clouds.pop();
    };
    /* The value that left the box `part` of the way ago: 0 at the box, 1 at the device */
    me.along = function (p, part) {
      return past.at(me.head - part * past.slots(FLIGHT), p.at);
    };
    /* ... and as a wave: how far the line is bent there, -1 to 1 */
    me.wave = function (p, part, share) {
      var e = (me.head - part * past.slots(FLIGHT)) / past.slots(1);
      return share * (.72 * Math.sin(12.6 * e + p.at) + .28 * Math.sin(29.3 * e + 2 * p.at));
    };
    me.disturbed = function () {
      return me.points.filter(function (p) { return p.used && p.share !== null && p.share > D.LIMIT; });
    };
    /* the light of the cloud at a place, 0 to 1 */
    me.fog = function (x, y) {
      var most = 0;
      me.clouds.forEach(function (c) {
        var dx = x - c.x, dy = y - c.y, a = Math.cos(c.turn), b = Math.sin(c.turn);
        var u = (dx * a + dy * b) / c.rx, v = (dy * a - dx * b) / c.ry;
        most = Math.max(most, c.heat * Math.exp(-1.4 * (u * u + v * v)));
      });
      return most;
    };
    me.forget = function () {                    /* no quick values: nothing old stays in the picture */
      fresh = false; past.take(null, 0); me.clouds = []; me.trail = []; me.round = null; me.beam.lit = -1e9;
      me.all.forEach(function (p) { p.share = null; p.walks = p.anywhere = false; p.doubt = 0; p.path = []; });
    };
    return me;
  };
})();
