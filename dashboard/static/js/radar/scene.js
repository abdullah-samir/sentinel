/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   What stands where in the pictures of the page Radar: the box in the middle, the devices around it, how
   disturbed their lines are at this moment, the waves that arrive, and the cloud. Everything comes
   from the box: here it only becomes a movement without jumps between two messages.

   Three things are counted, not invented: a light runs from a device to the box for a wave that was
   heard (the box says twice a second how many there were; they are spread evenly over that half second);
   a line trembles as much as its waves changed; a line swells with a breath only as it was measured.

   With `back` set the same scene shows a moment of the last ten minutes, from the `tape` of time.js. */
window.RadarScene = (function () {
  "use strict";
  var D = window.RadarDraw;
  if (!D) return null;
  var FLIGHT = 3;                                /* seconds that a value takes along its line */
  var TRAVEL = 1100, LIGHTS = 420;               /* milliseconds that a light needs to the box; so many at once */
  var HALF = 500;                                /* the box tells its counts so often */
  var LIT = 900;                                 /* milliseconds that a device stays lit after it was asked */
  var TRAIL = 30000, EACH = 500;                 /* where the cloud was: so long, so often */
  var SWING = 250, LATE = 16;                    /* a breath: milliseconds between two values; shown so many late */
  var KINDS = ["router", "fixed", "phone", "light"], RINGS = { near: 1, middle: 2, far: 3 };

  function number(x) { return typeof x === "number" && isFinite(x) ? x : null; }
  function within(x, most) { return Math.max(-most, Math.min(most, x)); }
  function part(x) { return Math.max(0, Math.min(1, x)); }
  function list(x) { return Array.isArray(x) ? x : []; }
  function record(x) { return x && typeof x === "object" && !Array.isArray(x) ? x : {}; }

  function ringOf(p) { return RINGS[p.ring] || number(p.ring) || 0; }
  /* the way round, in radians, from one direction to another: -pi to pi */
  function turned(from, to) { return ((to - from) % (2 * Math.PI) + 3 * Math.PI) % (2 * Math.PI) - Math.PI; }
  /* A device without a place, or with that of the box itself, stands on its ring, one beside the other */
  function placed(p, i) {
    var x = number(p.x), y = number(p.y), far = [.36, .64, .92][(ringOf(p) || 3) - 1] || .92, a = 2.4 * i + .7;
    return x === null || y === null || !x && !y ? [far * Math.sin(a), far * Math.cos(a)] : [within(x, 1), within(y, 1)];
  }

  return function () {
    var past = D.past(), byKey = {}, spare = {}, was = 0, fresh = false, chain = null, trailed = 0, counted = "", shown = null;
    /* `points` are the devices that count; `all` has also those that nobody watches: with `faint` the
       disc shows them, too, and while somebody chooses lines, `picks` has the chosen ones */
    var me = { all: [], points: [], picks: null, faint: true, clouds: [], trail: [], lights: [], looked: false, beside: false, head: 0, past: past, flight: FLIGHT,
               round: null, every: 1, rate: 0, back: null, tape: null, warm: {} };

    me.view = function (v) {
      v = v || {};
      var known = {}, room = record(record(v.rooms).now);
      me.looked = v.looked === true; me.beside = v.beside === true;
      spare = {}; me.warm = {};
      list(v.lines).forEach(function (l) {
        if (!l || typeof l !== "object") return;
        if (number(l.share) !== null) spare[l.key] = within(l.share, 1);
        me.warm[l.key] = busy(l.hour);
      });
      me.all = list(record(v.map).points).map(function (p, i) {
        if (!p || typeof p !== "object") return null;
        var key = String(p.key), to = placed(p, i), old = byKey[key];
        var q = old || { key: key, x: to[0], y: to[1], lit: -1e9, doubt: 0, anywhere: false, share: null, glow: 0, beam: 0, asked: 0, near_: 0, path: [],
                         print: "", rate: 0, sure: 0, machine: false, heard: null, count: 0, swell: 0, swing: null, here: p.on !== false && p.watched !== false ? 1 : 0 };
        q.at = i; q.goal = q.held || q.walks && !q.anywhere ? q.goal : to;
        q.name = String(p.name || "");
        q.known = p.known === true || p.known === undefined && (p.how === "round" || p.how === "hand");
        q.kind = KINDS.indexOf(p.kind) < 0 ? "fixed" : p.kind;
        q.sign = q.kind === "fixed" && typeof p.ear === "string" ? "ear" : q.kind;       /* an extra ear is a device that stands still */
        q.five = p.band === "5"; q.ring = ringOf(p); q.used = p.used !== false; q.hand = p.on === false; q.on = !q.hand && p.watched !== false;
        q.carried = p.carried === true; q.near = String(p.near || ""); q.room = typeof p.room === "string" ? p.room : null;
        q.home = list(room.keys).indexOf(p.key) >= 0;                /* it stands in the room that is named now */
        known[key] = q;
        return q;
      }).filter(function (q) { return q; });
      me.points = me.all.filter(function (q) { return q.on; });
      byKey = known; choice(JSON.stringify(v.watch ? [v.watch.rings, v.watch.only, v.watch.hand, v.watch.only && me.points.length] : 0));
    };
    /* Somebody has chosen other lines: where the cloud was before says nothing of these */
    function choice(now) { if (now !== counted) { counted = now; me.trail = []; } }
    /* How busy a line was in the last hour, 0 to 1: the mean of its minutes; null: never measured */
    function busy(hour) {
      var of = 0, sum = 0;
      list(hour).forEach(function (x) { if (number(x) !== null) { of += 1; sum += part(x / 100); } });
      return of ? sum / of : null;
    }

    me.pulse = function (p, t) {
      p = p || {}; fresh = true;
      past.take(p.waves, t);
      if (p.beam !== null && p.beam !== undefined && byKey[p.beam]) byKey[p.beam].lit = t;
      var walking = {}, prints = record(p.prints), asks = record(p.asks);
      list(p.moves).forEach(function (m) {
        var q = Array.isArray(m) && byKey[m[0]];
        if (!q || number(m[1]) === null || number(m[2]) === null) return;
        walking[m[0]] = true;
        q.doubt = part(number(m[3]) || 0);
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
        q.print = typeof prints[q.key] === "string" ? prints[q.key] : "";
        q.asked = number(asks[q.key]) || 0;
      });
      heard(p.chain, t); breaths(p.still, t);
      if (me.back === null) me.fogs(list(p.clouds).length ? p.clouds : p.cloud ? [p.cloud] : []);
      round(p.round);
    };
    /* So many waves of each line since the last time: as many lights leave its device within the next half second */
    function heard(now, t) {
      if (now === chain) return;
      chain = now; now = record(now); me.rate = 0;
      me.all.forEach(function (q) {
        var row = list(now[q.key]), n = number(row[5]), more = n !== null && q.heard !== null ? Math.min(60, n - q.heard) : 0, i, off = q.at * .618 % 1;
        q.rate = number(row[4]) || 0; q.sure = part((number(row[1]) || 0) / 100); q.machine = row[3] === 1; q.heard = n;
        me.rate += q.rate;
        for (i = 0; i < more && me.lights.length < LIGHTS && !D.still(); i++) if (q.on && !(q.count++ % me.every)) me.lights.push({ p: q, at: t + HALF * (i + off) / more });
      });
    }
    /* Who keeps still: the measured swing of his line, the newest 4 s of it, shown 4 s late, so that it runs on */
    var stood = null;
    function breaths(now, t) {
      if (now === stood) return;
      stood = now;
      me.all.forEach(function (q) { q.swing = null; });
      list(now).forEach(function (b) {
        if (!b || !Array.isArray(b.swing)) return;
        list(b.keys).concat(b.key).forEach(function (k) { if (byKey[k]) byKey[k].swing = { rows: b.swing, from: t }; });
      });
    }
    function swell(q, t) {
      if (!q.swing || me.back !== null) return 0;
      var rows = q.swing.rows, e = rows.length - 1 - LATE + (t - q.swing.from) / SWING, k = Math.floor(e), a = number(rows[Math.min(rows.length - 1, Math.max(0, k))]) || 0, b = number(rows[Math.min(rows.length - 1, Math.max(0, k + 1))]) || 0;
      return within(a + (b - a) * (e - k), 2);
    }
    /* While somebody turns round with the box: where the mark is, and what was heard so far */
    function round(r) {
      if (!r || typeof r !== "object" || number(r.angle) === null) { me.round = null; return; }
      var goal = r.angle * Math.PI / 180;
      me.round = { goal: goal, angle: me.round ? me.round.angle : goal, turn: r.turn === 2 ? 2 : 1, left: number(r.left),
                   done: within(r.turn === 2 ? 1 - r.angle / 360 : r.angle / 360, 1), seen: record(r.seen) };
    }
    /* The clouds as they are from now on: [{x, y, rx, ry, turn, heat}], or none */
    me.fogs = function (now) {
      now = list(now).slice(0, 4).filter(function (c) {
        return c && ["x", "y", "rx", "ry", "heat"].every(function (k) { return number(c[k]) !== null; });
      });
      now.forEach(function (c, i) {
        var old = me.clouds[i], goal = { x: within(c.x, 1), y: within(c.y, 1), rx: Math.max(.1, Math.min(1.1, c.rx)),
          ry: Math.max(.1, Math.min(1.1, c.ry)), turn: number(c.turn) || 0, heat: part(c.heat) };
        if (!old || old.heat < .02) me.clouds[i] = { x: goal.x, y: goal.y, rx: goal.rx, ry: goal.ry, turn: goal.turn, heat: old ? old.heat : 0, flown: old ? old.flown : 0 };
        me.clouds[i].goal = goal;
      });
      me.clouds.slice(now.length).forEach(function (c) { c.goal.heat = 0; });
    };

    /* One picture further: from what the box said last towards what it says now. */
    me.step = function (t) {
      var gone = Math.max(0, Math.min(500, t - was));
      if (D.still()) gone = 1e6;                 /* less motion: at once where it belongs */
      was = t; me.now = t; me.head = past.head(t);
      me.all.forEach(function (p) {
        D.pull(p, "here", p.on ? 1 : 0, gone, 420);                    /* who does not count any more fades away */
        /* where a phone was then nobody has kept: it waits where it is */
        if (!p.held && !(me.back !== null && p.kind === "phone")) { D.pull(p, "x", p.goal[0], gone, 700); D.pull(p, "y", p.goal[1], gone, 700); }
        p.share = !p.on ? null : me.back !== null ? me.tape.share(p.key, me.back) : !fresh ? null : past.known() ? past.at(me.head, p.at) : p.key in spare ? spare[p.key] : null;
        D.pull(p, "glow", p.share || 0, gone, 220);
        D.pull(p, "near_", p.asked && me.back === null ? 1 : 0, gone, 600);
        D.pull(p, "swell", swell(p, t), gone, 200);
        p.beam = me.back === null ? Math.max(0, 1 - (t - p.lit) / LIT) : 0;
      });
      var before = shown === null || me.back === null ? me.back : shown;
      shown = me.back;
      if (me.round) me.round.angle += turned(me.round.angle, me.round.goal) * (1 - Math.exp(-gone / 200));
      me.clouds.forEach(function (c) {
        ["x", "y", "rx", "ry"].forEach(function (k) { D.pull(c, k, c.goal[k], gone, 900); });
        c.turn += within(((c.goal.turn - c.turn) % Math.PI + 1.5 * Math.PI) % Math.PI - Math.PI / 2, 2) * (1 - Math.exp(-gone / 700));
        D.pull(c, "heat", c.goal.heat, gone, c.goal.heat > c.heat ? 450 : 1300);          /* it comes quickly and dissolves slowly */
        /* its fog drifts as fast as it is hot; while a moment of before is shown, only as far as that goes on */
        c.flown += c.heat * (me.back !== null ? within(me.back - before, 1) : gone > 500 ? 0 : gone / 1000);
      });
      while (me.clouds.length && me.clouds[me.clouds.length - 1].heat < .01 && !me.clouds[me.clouds.length - 1].goal.heat) me.clouds.pop();
      if (t - trailed > EACH) {
        trailed = t; me.trail = me.trail.filter(function (a) { return t - a[3] < TRAIL; });
        if (me.back === null) me.clouds.forEach(function (c) { if (c.heat > .12 && c.goal.heat) me.trail.push([c.x, c.y, c.heat, t]); });
      }
      if (me.back === null) me.lights = me.lights.filter(function (l) { return t - l.at < TRAVEL && l.p.on; }); else me.lights = [];
    };
    /* How far a light has come: 0 at its device, 1 at the box; below 0 it has not left yet */
    me.way = function (l) { return (me.now - l.at) / TRAVEL; };
    me.left = function (a) { return Math.max(0, 1 - (me.now - a[3]) / TRAIL); };
    /* The value that left the box `part` of the way ago: 0 at the box, 1 at the device */
    me.along = function (p, part) {
      return me.back !== null ? me.tape.share(p.key, me.back - part * FLIGHT) : past.at(me.head - part * past.slots(FLIGHT), p.at);
    };
    /* ... and as a wave: how far the line is bent there, -1 to 1 */
    me.wave = function (p, part, share) {
      var e = me.back !== null ? me.back - part * FLIGHT : (me.head - part * past.slots(FLIGHT)) / past.slots(1);
      return share * (.72 * Math.sin(12.6 * e + p.at) + .28 * Math.sin(29.3 * e + 2 * p.at));
    };
    me.disturbed = function () {
      return me.points.filter(function (p) { return p.used && p.share !== null && p.share > D.LIMIT; });
    };
    /* Does anything move in the picture, so that it is worth to be drawn with every picture of the screen? */
    me.lively = function () {
      return me.clouds.length > 0 || !!me.round || me.points.some(function (p) { return p.glow > .12 || p.held; }) || me.all.some(function (p) { return Math.abs(p.here - (p.on ? 1 : 0)) > .02; });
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
      fresh = false; past.take(null, 0); chain = stood = null; me.clouds = []; me.trail = []; me.lights = []; me.round = null; me.rate = 0;
      me.all.forEach(function (p) { p.share = p.heard = p.swing = null; p.rate = p.sure = p.asked = p.doubt = 0; p.walks = p.anywhere = false; p.path = []; });
    };
    return me;
  };
})();
