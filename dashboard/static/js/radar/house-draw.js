/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The plan of a home: its rules, and the picture of one floor. It knows nothing of the box: house.js shows it on the
   page Radar, house-edit.js changes it there, player.js puts it behind a saved record.

   A plan, everywhere in these files:
     { floors: [["f1", "Ground floor"], ...]                        the lowest first
       rooms:  { id: { name, floor, at: [x, y, width, height] } }   in the order of the owner; at null: not on the plan
       things: { key: { name, kind, room, uv, to, none, out } } }   kind: box, router, ear, device; room "": in none; uv: its place in the
                                                                    room, parts of the width and height, null: somewhere in it; to: the
                                                                    key of who hears it; none: nobody does now; out: it does not count
   Lengths are whole steps, y grows downwards. Of two rooms that lie over each other the smaller one is on top: so a
   corner that is cut out of a room is drawn by laying the other room over it.

   The picture is drawn once (`draw`), for another plan, size or floor. After that `paint` only changes attributes, twice a
   second at most and without a transition: drawn anew each time it would cost a whole core of this box, so one or two of 100. */
window.RadarHouse = (function () {
  "use strict";
  var NS = "http://www.w3.org/2000/svg";
  var LEAST = 2, MOST = 40, EDGE = 200;          /* steps: smallest and largest side of a room, how far the ground goes */
  var STEP = 66, FINGER = 44, DOT = 12;          /* pixels: a step at most; what a finger needs; the dot of several devices */
  var NAMES = 12;                                /* so many things on a floor have their names on a phone, too, where there is a place for them */
  var LIMIT = 1 / 3, LOUD = .62;                 /* of a line: from here on it is restless, and very restless */
  var MINI = 132;                                /* pixels: how wide a small floor is at most */
  var SIZES = { small: [4, 4], middle: [6, 5], large: [8, 6], long: [8, 3] };
  var READY = { "living room": "large", garden: "large", garage: "large", basement: "large", attic: "large", bathroom: "small", stairs: "small", toilet: "small",
                hall: "long", hallway: "long", balcony: "long" };

  /* === the rules ============================================================================================= */
  function keys(x) { return Object.keys(x || {}); }
  function on(S, floor) { return keys(S.rooms).filter(function (id) { return S.rooms[id].at && S.rooms[id].floor === floor; }); }
  function layers(S, floor) {                    /* as they are drawn: the largest first */
    function area(id) { return S.rooms[id].at[2] * S.rooms[id].at[3]; }
    return on(S, floor).sort(function (a, b) { return area(b) - area(a) || (a < b ? -1 : 1); });
  }
  function top(S, all, x, y) {                   /* the room that is seen at a place; all: layers() */
    for (var i = all.length - 1, a; i >= 0; i--) { a = S.rooms[all[i]].at; if (x >= a[0] && y >= a[1] && x <= a[0] + a[2] && y <= a[1] + a[3]) return all[i]; }
    return "";
  }
  function under(S, floor, x, y) { return top(S, layers(S, floor), x, y); }
  function gap(a, b) {                           /* steps between two rooms: 0 they share a piece of wall, -1 one lies over the other, null only a corner or further */
    var dx = Math.max(a[0] - b[0] - b[2], b[0] - a[0] - a[2]), dy = Math.max(a[1] - b[1] - b[3], b[1] - a[1] - a[3]);
    return dx < 0 && dy < 0 ? -1 : dy < 0 ? dx : dx < 0 ? dy : null;
  }
  function beside(S, id) {
    var r = S.rooms[id];
    return r.at ? on(S, r.floor).filter(function (o) { var g = o !== id && gap(r.at, S.rooms[o].at); return g === 0 || g === -1; }) : [];
  }
  function clamp(at) {
    var w = Math.max(LEAST, Math.min(MOST, at[2])), h = Math.max(LEAST, Math.min(MOST, at[3]));
    return [Math.max(-EDGE, Math.min(EDGE - w, at[0])), Math.max(-EDGE, Math.min(EDGE - h, at[1])), w, h];
  }
  /* Let go one step beside another room, it is pulled to it: nobody means a gap of one step. Of all such moves the one by which
     it touches the most rooms, and none lies over it that did not before */
  function glue(S, id) {
    var a = S.rooms[id].at, all = on(S, S.rooms[id].floor).filter(function (o) { return o !== id; }).map(function (o) { return S.rooms[o].at; }), X = [0], Y = [0], best;
    function touches(at) { return all.filter(function (b) { return gap(at, b) === 0; }).length; }
    all.forEach(function (b) {
      if (gap(a, b) !== 1) return;
      if (a[0] - b[0] - b[2] === 1) X.push(-1); else if (b[0] - a[0] - a[2] === 1) X.push(1); else Y.push(a[1] - b[1] - b[3] === 1 ? -1 : 1);
    });
    best = [touches(a), a];
    X.forEach(function (x) { Y.forEach(function (y) {
      var to = [a[0] + x, a[1] + y, a[2], a[3]], n = touches(to);
      if (n > best[0] && !all.some(function (b) { return gap(to, b) === -1 && gap(a, b) !== -1; })) best = [n, to];
    }); });
    S.rooms[id].at = best[1];
  }
  function sizeOf(S, id) {                       /* the first size of a room, by its name */
    var many = keys(S.things).filter(function (k) { return S.things[k].room === id; }).length;
    return SIZES[READY[S.rooms[id].name.toLowerCase()] || (many >= 5 ? "large" : "middle")];
  }
  function free(S, floor, w, h) {                /* a free place that touches what is there, near the middle of it */
    var all = on(S, floor).map(function (id) { return S.rooms[id].at; }), x0, y0, x1, y1, best = null;
    if (!all.length) return [0, 0, w, h];
    x0 = Math.min.apply(Math, all.map(function (a) { return a[0]; })); y0 = Math.min.apply(Math, all.map(function (a) { return a[1]; }));
    x1 = Math.max.apply(Math, all.map(function (a) { return a[0] + a[2]; })); y1 = Math.max.apply(Math, all.map(function (a) { return a[1] + a[3]; }));
    [[w, h], [h, w]].forEach(function (s) {
      var x, y, at, g, X, Y, cost;
      for (x = x0 - s[0]; x <= x1; x++) for (y = y0 - s[1]; y <= y1; y++) {
        at = [x, y, s[0], s[1]]; g = all.map(function (a) { return gap(at, a); });
        if (g.indexOf(-1) >= 0 || g.indexOf(0) < 0) continue;
        X = Math.max(x1, x + s[0]) - Math.min(x0, x); Y = Math.max(y1, y + s[1]) - Math.min(y0, y);
        cost = X * Y + 3 * Math.abs(X - 1.3 * Y) - 2 * g.filter(function (v) { return v === 0; }).length + (s[0] === w ? 0 : .5);
        if (!best || cost < best[0]) best = [cost, at];
      }
    });
    return clamp(best[1]);
  }
  function put(S, id, floor) { var s = sizeOf(S, id); S.rooms[id].at = null; S.rooms[id].at = free(S, floor, s[0], s[1]); S.rooms[id].floor = floor; }
  /* Where everything on a floor is drawn, in steps: { key: [x, y, sure] }. What has no place of its own stands along the
     walls of its room, each as far from the others as it can; what a smaller room would cover stands where its room is seen */
  function places(S, floor) {
    var all = layers(S, floor), out = {};
    all.forEach(function (id) {
      var a = S.rooms[id].at, w = a[2], h = a[3], inx = Math.min(w / 2, 1), iny = Math.min(h / 2, 1), mine = keys(S.things).filter(function (k) { return S.things[k].room === id; });
      var had = mine.filter(function (k) { return S.things[k].uv; }).map(function (k) { return [S.things[k].uv[0] * w, S.things[k].uv[1] * h]; });
      mine.forEach(function (k) {
        var t = S.things[k], far = null, at, i, q, e, d, near;
        if (t.uv) at = [t.uv[0] * w, t.uv[1] * h];
        else {
          for (i = 0; i < 24; i++) {
            q = Math.floor(i / 6); e = i % 6 / 6;
            at = q === 0 ? [inx + e * (w - 2 * inx), h - iny] : q === 1 ? [w - inx, h - iny - e * (h - 2 * iny)] : q === 2 ? [w - inx - e * (w - 2 * inx), iny] : [inx, iny + e * (h - 2 * iny)];
            d = had.reduce(function (m, p) { return Math.min(m, Math.hypot(p[0] - at[0], p[1] - at[1])); }, 9) - (at[1] < 1.6 ? .8 : 0);          /* the name stands at the top */
            if (!far || d > far[0] + 1e-9) far = [d, at];
          }
          at = far[1]; had.push(at);
        }
        at = [a[0] + at[0], a[1] + at[1]];
        if (top(S, all, at[0], at[1]) !== id) {
          for (i = 0; i < 144; i++) {
            q = [a[0] + (i % 12 + .5) * w / 12, a[1] + (Math.floor(i / 12) + .5) * h / 12]; d = Math.hypot(q[0] - at[0], q[1] - at[1]);
            if (top(S, all, q[0], q[1]) === id && (!near || d < near[0])) near = [d, q];
          }
          if (near) at = near[1];
        }
        out[k] = [at[0], at[1], !!t.uv];
      });
    });
    return out;
  }
  function bounds(S, floor) {
    var all = on(S, floor).map(function (id) { return S.rooms[id].at; });
    if (!all.length) return [0, 0, 12, 8];
    return [Math.min.apply(Math, all.map(function (a) { return a[0]; })), Math.min.apply(Math, all.map(function (a) { return a[1]; })),
            Math.max.apply(Math, all.map(function (a) { return a[0] + a[2]; })), Math.max.apply(Math, all.map(function (a) { return a[1] + a[3]; }))];
  }
  function used(S) { return S.floors.filter(function (f) { return on(S, f[0]).length > 0; }); }                 /* floors with a room */

  /* === small things of the picture ============================================================================= */
  function make(tag, attrs, words) {
    var e = document.createElementNS(NS, tag), k;
    for (k in attrs || {}) if (attrs[k] !== null && attrs[k] !== undefined) e.setAttribute(k, attrs[k]);
    if (words !== undefined) e.textContent = words;
    return e;
  }
  function set(e, name, value) { if (e.getAttribute(name) !== String(value)) e.setAttribute(name, value); }
  function say(e, words) { if (e.textContent !== words) e.textContent = words; }
  function fixed(x) { return String(Math.round(10 * x) / 10); }
  var pen, known = {}, many = 0, sample = 0;
  function measure(words, size, bold) { pen.font = (bold ? "700 " + size + 'px "Space Grotesk"' : "600 " + size + 'px "InterS"') + ",sans-serif"; return pen.measureText(words).width; }
  function probe() { return pen ? measure("Living room", 16, true) + measure("Living room", 12.5) : 0; }
  function wide(words, size, bold) {             /* pixels; the fonts are those of the style sheet */
    var k = (bold ? "b" : "n") + size + words, c;
    if (k in known) return known[k];
    if (pen === undefined) { c = document.createElement("canvas"); pen = c.getContext ? c.getContext("2d") : null; sample = probe(); }
    if (!pen) return .56 * size * words.length;
    if (++many > 3000) { known = {}; many = 0; }
    return known[k] = measure(words, size, bold);
  }
  function measured() {                          /* fonts have come: true when words are not as wide any more as they were */
    var now = probe();
    if (now === sample) return false;
    sample = now; known = {}; many = 0;
    return true;
  }
  function cut(words, size, bold, room) {        /* as much of it as there is room for, with three dots */
    var all = Array.from(words), n = all.length;
    function first() { return all.slice(0, n).join("").trim() + "\u2026"; }
    if (wide(words, size, bold) <= room) return words;
    while (n > 1 && wide(first(), size, bold) > room) n -= 1;
    return n > 1 ? first() : "";
  }
  function hex(s) { return [0, 1, 2, 3, 4, 5].map(function (i) { return fixed(s * Math.sin(i * Math.PI / 3)) + "," + fixed(-s * Math.cos(i * Math.PI / 3)); }).join(" "); }
  function sign(kind, s) {                       /* every kind has a shape of its own, as on the Sonar */
    if (kind === "box") { var g = make("g", { "class": "sign" }); g.appendChild(make("polygon", { "class": "halo", points: hex(1.75 * s) })); g.appendChild(make("polygon", { "class": "core", points: hex(1.12 * s) })); return g; }
    if (kind === "router") return make("rect", { "class": "sign", x: fixed(-.8 * s), y: fixed(-.8 * s), width: fixed(1.6 * s), height: fixed(1.6 * s), rx: 1.5, transform: "rotate(45)" });
    if (kind === "ear") return make("rect", { "class": "sign", x: fixed(-.8 * s), y: fixed(-.8 * s), width: fixed(1.6 * s), height: fixed(1.6 * s), rx: 3 });
    return make("circle", { "class": "sign", r: fixed(.72 * s) });
  }
  function fill(text, values) { return text.replace(/\{(\w+)\}/g, function (_, n) { return n in values ? values[n] : ""; }); }

  /* === the picture of one floor ================================================================================== */
  /* `words` as in radar/house.html. `view` of draw: { floor, field: [x, y, width, height] in which nothing else lies, guess,
     finger: a phone, few: little room, so of more than NAMES things only the important ones have a name, minis: the small floors beside it, to: {key: who hears it}, sel, watched: [ids], and while somebody edits also
     edit, below: the floor that shines through, zoom, pan: [x, y], still: the ground keeps its place }.
     `now` of paint: { live: it moves, or did at the moment that is shown, named, also: [ids], ago: {id: seconds}, few: [ids], watched: [ids],
     hot: {key: 0 to 1}, to: {key: who hears it}, grades: {id: word} after a tap on the box, pick: a room is asked for, sel, off,
     picks: {key: true} while somebody chooses devices (choose.js) } */
  function picture(svg, words) {
    var me = { k: 1, high: 0, size: [0, 0], plan: null, view: null }, S = null, V = {}, org = [0, 0], all = [], at = {}, last = {}, nodes, names, loudest = "";

    function px(x, y) { return [org[0] + x * me.k, org[1] + y * me.k]; }
    me.steps = function (X, Y) { return [(X - org[0]) / me.k, (Y - org[1]) / me.k]; };
    me.px = px;
    function fit() {
      var b = bounds(S, V.floor), F = V.field, pad = V.edit ? V.finger ? .8 : 1.2 : 0, w = b[2] - b[0] + 2 * pad, h = b[3] - b[1] + 2 * pad, pan = V.pan || [0, 0];
      if (V.still) return;
      me.k = Math.max(4, Math.min(F[2] / w, F[3] / h, STEP)) * (V.edit ? V.zoom || 1 : 1);
      me.high = (h - 2 * pad) * me.k;
      org = [F[0] + (F[2] - me.k * (b[0] + b[2])) / 2 + pan[0], F[1] + (F[3] - me.k * (b[1] + b[3])) / 2 + pan[1]];
    }

    function scale() { return me.k < 17 ? 5 : me.k < 30 ? 6.5 : 8; }                     /* how large a sign is; the ring around it is 7 larger */

    /* --- rooms ------------------------------------------------------------------------------------------------ */
    function rect(id) { var a = S.rooms[id].at, p = px(a[0], a[1]); return [p[0], p[1], a[2] * me.k, a[3] * me.k]; }
    function walls(id, cls) {
      var r = rect(id), g = make("g", { "class": "pl-room " + cls }), d = { x: fixed(r[0] + 1.5), y: fixed(r[1] + 1.5), width: fixed(Math.max(1, r[2] - 3)), height: fixed(Math.max(1, r[3] - 3)), rx: fixed(Math.min(10, me.k / 3)) };
      (cls === "ghost" ? ["body"] : ["aura", "body", "light"]).forEach(function (n) { g.appendChild(make("rect", Object.assign({ "class": n }, d))); });
      return g;
    }
    /* The lines of this floor, as they lie: a name is written where few of them run through it */
    function lines() {
      return V.edit ? [] : keys(at).map(function (k) { var b = at[V.to && V.to[k] || S.things[k].to], a = at[k]; return b && b !== a && !S.things[k].none ? [a[3], a[4], b[3], b[4]] : null; }).filter(Boolean);
    }
    function crossed(x1, y1, x2, y2) {           /* how much of a text there has lines behind it: 1 is one line along all of it */
      return nodes.lines.reduce(function (sum, l) {
        var from = 0, to = 1, dx = l[2] - l[0], dy = l[3] - l[1];
        var in_ = [[-dx, l[0] - x1], [dx, x2 - l[0]], [-dy, l[1] - y1], [dy, y2 - l[1]]].every(function (e) {          /* the part of the line that is inside, cut side by side */
          if (!e[0]) return e[1] >= 0;
          if (e[0] < 0) from = Math.max(from, e[1] / e[0]); else to = Math.min(to, e[1] / e[0]);
          return from <= to;
        });
        return sum + (in_ ? .1 + (to - from) * Math.hypot(dx, dy) / (x2 - x1) : 0);
      }, 0);
    }
    function grips() {                           /* where the four handles of the chosen room lie: no name under them */
      var r = V.edit && S.rooms[V.sel] && S.rooms[V.sel].at && S.rooms[V.sel].floor === V.floor ? rect(V.sel) : null;
      return r ? [[r[0] - 5, r[1] - 5], [r[0] + r[2] + 5, r[1] - 5], [r[0] - 5, r[1] + r[3] + 5], [r[0] + r[2] + 5, r[1] + r[3] + 5]] : [];
    }
    /* A block of text in a room: may it stand there? Nothing of this room stands in it, no handle, and no other room lies over it */
    function open(id, x, y, w, h, far) {
      var a = me.steps(x, y), b = me.steps(x + w, y + h), i;
      if (keys(at).some(function (k) { var p = at[k], hit = p[5] ? DOT + 2 : scale() + far; return S.things[k].room === id && p[3] > x - hit && p[3] < x + w + hit && p[4] > y - hit && p[4] < y + h + hit; })) return false;
      if (id !== V.sel && grips().some(function (c) { return c[0] > x - 9 && c[0] < x + w + 9 && c[1] > y - 9 && c[1] < y + h + 9; })) return false;
      for (i = 0; i < 9; i++) if (top(S, all, a[0] + (b[0] - a[0]) * (i % 3) / 2, a[1] + (b[1] - a[1]) * Math.floor(i / 3) / 2) !== id) return false;
      return true;
    }
    /* Its name with one small word below it: in the corner where they cover nothing and few lines run, else along the upper
       wall; in a low room both stand in one line; in a narrow one the name stands upright */
    function room(id, g) {
      var r = S.rooms[id], q = rect(id), x = q[0], y = q[1], w = q[2], h = q[3], k = me.k, most = k >= 40 ? 16 : k >= 26 ? 14.5 : k >= 17 ? 12.5 : 11;
      function edge(s) { return w < 90 ? 5 : s >= 14 ? 12 : 8; }
      var size = [most, 12.5, 11].filter(function (s) { return s <= most && wide(r.name, s, true) + 4 <= w - 2 * edge(s); })[0] || (w < 110 ? 11 : most), small = size >= 14 ? 12.5 : 11;          /* smaller letters before a name is cut */
      var side = edge(size), upright = h > 1.6 * w && wide(r.name, size, true) > w - 2 * side && w > size + 10, eye = has(V.watched, id) ? 26 : 0;
      var two = !upright && h > size + small + 16, pad = Math.min(side, Math.max(4, (h - size - small - 7) / 2)), said, long, W, H = size + (two ? small + 6 : 0), spot = null, one = false, n = {};
      function place(W_, H_, more) {             /* [x, y, does it end there?, what speaks against it, one line?] */
        var c = [[x + side, y + pad, false, 0], [x + w - side - W_, y + pad, true, .1]], s;
        if (h > 2 * H_ + 3 * pad) c.push([x + side, y + h - pad - H_ - 2, false, .2], [x + w - side - W_, y + h - pad - H_ - 2, true, .3]);
        for (s = x + side + 4; s < x + w - side - W_; s += 4) c.push([s, y + pad, false, .8]);
        c.forEach(function (q) { q[3] += more + crossed(q[0], q[1], q[0] + W_, q[1] + H_); q.push(more > 0, W_, H_); });
        return c;
      }
      function call(share) { said = cut(r.name, size, true, share * ((upright ? h : w) - 2 * side - eye)); long = wide(said, size, true); W = Math.max(long + 4 + eye, two ? 64 : 0); }
      [1, .75, .55, .4].some(function (share) {                        /* a long name is cut shorter where a sign is in its way */
        var before = said;
        call(share);
        return upright || said !== before && [10, 3].some(function (far) {                 /* so far from every sign: its ring fits between, too; or only the sign */
          return (two ? place(W, H, 0).concat(place(long + 4 + eye, size + 2, .9)) : place(W, H, 0)).sort(function (a, b) { return a[3] - b[3]; })
            .some(function (q) { if (q[0] < x + 2 || q[0] + q[5] > x + w - 2 || !open(id, q[0], q[1], q[5], q[6], far)) return false; spot = q; one = q[4]; return true; });
        });
      });
      if (!spot) { call(1); spot = [x + side, y + pad, false]; one = true; }
      var right = !upright && spot[2], X = upright ? x + pad + size - 2 : right ? x + w - side : spot[0], Y = upright ? y + h - side : spot[1] + size - 2, end = right ? "end" : "start", few = wide(words.few[0], small) + 4;
      n.name = make("text", { "class": "pl-name", "font-size": size, "text-anchor": upright ? "start" : end, x: fixed(X), y: fixed(Y), transform: upright ? "rotate(-90 " + fixed(X) + " " + fixed(Y) + ")" : null }, said);
      n.more = two && !one || upright && w > size + small + 14 ? make("text", { "class": "pl-sub", "font-size": small, "text-anchor": upright ? "start" : end, x: fixed(upright ? X + small + 5 : X), y: fixed(upright ? Y : Y + small + 6),
        transform: upright ? "rotate(-90 " + fixed(X + small + 5) + " " + fixed(Y) + ")" : null }) : null;
      n.see = function (L) { return upright ? "translate(" + fixed(X - size + 1) + " " + fixed(Y - L - 25) + ")" : "translate(" + fixed(right ? X - L - 25 : X + L + 7) + " " + fixed(Y - size + 1) + ") scale(" + fixed(size / 16) + ")"; };
      n.eye = make("g", { "class": "pl-eye", transform: n.see(long) });
      n.eye.appendChild(make("path", { d: "M1 8.5S4 3.5 9 3.5s8 5 8 5-3 5-8 5-8-5-8-5z" })); n.eye.appendChild(make("circle", { cx: 9, cy: 8.5, r: 2.3 }));
      n.bars = null;
      if (n.more && !upright) { n.bars = make("g", { "class": "pl-bars" }); [0, 1, 2].forEach(function (i) { n.bars.appendChild(make("rect", { x: 6 * i, y: 8 - 4 * i, width: 4, height: 4 * (i + 1), rx: 1 })); }); }
      n.room = w - 2 * side;
      n.few = open(id, right ? X - few : X, Y - size, few, size + small + 6, 10);
      n.g = g; n.said = said; n.size = size; n.small = small; n.right = right; n.X = X; n.Y = Y; n.upright = upright; n.w = (upright ? h : w) - 2 * side; n.whole = r.name;
      n.box = upright ? [x + pad, Y - Math.max(long, 64), X + (n.more ? small + 8 : 3), Y] : [right ? X - (n.more ? W : long + 4 + eye) : X, Y - size, right ? X : X + (n.more ? W : long + 4 + eye), Y + (n.more ? small + 9 : 4)];
      n.here = keys(S.things).filter(function (t) { return S.things[t].room === id; }).map(function (t) { return S.things[t].name; });
      g.setAttribute("data-room", id); g.setAttribute("tabindex", "0"); g.setAttribute("role", "button");
      if (said !== r.name) g.appendChild(make("title", {}, r.name));
      names.appendChild(n.name); names.appendChild(n.eye); if (n.more) names.appendChild(n.more); if (n.bars) names.appendChild(n.bars);
      nodes.rooms[id] = n;
    }

    /* --- things --------------------------------------------------------------------------------------------------- */
    /* On a phone what stands closer together than a finger is wide becomes one dot with a number; the box and what is
       chosen stay alone */
    function gather() {
      var out = [];
      if (!V.finger || V.edit) return out;
      keys(at).forEach(function (k) {
        var t = S.things[k], p = at[k], g;
        if (t.kind === "box" || k === V.sel) return;
        g = out.filter(function (q) { return S.things[q.keys[0]].room === t.room && Math.hypot(q.x - p[3], q.y - p[4]) < FINGER; })[0];
        if (!g) { out.push({ keys: [k], x: p[3], y: p[4] }); return; }
        g.keys.push(k); ["x", "y"].forEach(function (c, i) { g[c] = g.keys.reduce(function (s, q) { return s + at[q][3 + i]; }, 0) / g.keys.length; });
      });
      return out.filter(function (g) { return g.keys.length > 1; });
    }
    function rank(k) { var t = S.things[k]; return k === V.sel ? 0 : t.kind === "box" ? 1 : t.kind === "router" || t.kind === "ear" ? 2 : 3; }
    /* All of them stand where their dot stands, and the dot beside the name of its room, where there is a place for both */
    function meet(dots) { dots.forEach(function (q) { q.keys.forEach(function (k) { at[k][3] = q.x; at[k][4] = q.y; at[k][5] = true; }); }); }
    function aside(q) {
      var n = nodes.rooms[S.things[q.keys[0]].room], b = n && n.box, r = b && rect(S.things[q.keys[0]].room), d = DOT + 1;
      if (!b || q.x + d < b[0] || q.x - d > b[2] || q.y + d < b[1] || q.y - d > b[3]) return;
      [["y", b[3] + d, r[1] + r[3]], ["y", b[1] - d, r[1]], ["x", b[2] + d, r[0] + r[2]], ["x", b[0] - d, r[0]]].some(function (c, i) { var fits = i % 2 ? c[1] - DOT > c[2] : c[1] + DOT < c[2]; if (fits) q[c[0]] = c[1]; return fits; });
    }
    function things(into) {
      var s = scale(), dots = nodes.groups, inside = {};
      nodes.s = s; nodes.size = me.k < 17 ? 11 : V.finger || V.few ? 11.5 : 12.5; nodes.fixed = [];
      dots.forEach(function (q, i) { q.keys.forEach(function (k) { inside[k] = i; }); nodes.fixed.push([q.x - DOT - 2, q.y - DOT - 2, q.x + DOT + 2, q.y + DOT + 2]); });
      keys(nodes.rooms).forEach(function (id) { nodes.fixed.push(nodes.rooms[id].box); }); grips().forEach(function (c) { nodes.fixed.push([c[0] - 9, c[1] - 9, c[0] + 9, c[1] + 9]); });
      keys(at).sort(function (a, b) { return rank(b) - rank(a); }).forEach(function (k) {             /* the important ones on top */
        var t = S.things[k], p = at[k], g, n;
        if (k in inside) return;
        nodes.fixed.push([p[3] - s - 3, p[4] - s - 3, p[3] + s + 3, p[4] + s + 3]);
        g = make("g", { "data-thing": k, tabindex: "0", role: "button", transform: "translate(" + fixed(p[3]) + " " + fixed(p[4]) + ")" });
        g.appendChild(make("circle", { "class": "hit", r: FINGER / 2 })); g.appendChild(make("circle", { "class": "ring", r: s + 7 })); g.appendChild(sign(t.kind, s));
        n = { g: g, label: make("text", { "class": "pl-label", "font-size": nodes.size }), cls: "pl-thing k-" + t.kind + (t.none ? " k-none" : "") + (t.out ? " is-out" : "") + (p[2] ? "" : " is-auto"), t: t, shown: false };
        g.appendChild(n.label); into.appendChild(g); nodes.things[k] = n;
      });
      dots.forEach(function (q, i) {
        var g = make("g", { "class": "pl-dot", "data-dot": i, tabindex: "0", role: "button", transform: "translate(" + fixed(q.x) + " " + fixed(q.y) + ")" });
        g.appendChild(make("circle", { "class": "hit", r: FINGER / 2 })); g.appendChild(make("circle", { "class": "ring", r: 17 })); g.appendChild(make("circle", { "class": "sign", r: DOT }));
        g.appendChild(make("text", { y: 4.5, "text-anchor": "middle" }, String(q.keys.length))); into.appendChild(g); nodes.dots.push({ g: g, keys: q.keys, x: q.x, y: q.y });
      });
      /* names: the important things first, each where it covers nothing, best inside its own room; what finds no place keeps its sign alone */
      nodes.taken = nodes.fixed.slice();
      keys(nodes.things).sort(function (a, b) { return rank(a) - rank(b); }).forEach(function (k, i, them) { if (!V.few || them.length <= NAMES || rank(k) < 3) label(k, nodes.taken); });
      keys(nodes.rooms).forEach(function (id) { line(nodes.rooms[id]); });
      if (!V.finger) keys(nodes.things).forEach(function (k) { var n = nodes.things[k]; if (!n.shown || n.label.textContent !== n.t.name) n.g.appendChild(make("title", {}, n.t.name)); });          /* for the mouse: the whole name */
    }
    /* How long the one line of a room may become, with its word, before it meets a sign or a name */
    function line(n) {
      if (!n.more && !n.upright) nodes.taken.forEach(function (b) { if (b !== n.box && b[1] < n.Y + 4 && b[3] > n.Y - n.size) n.room = Math.min(n.room, n.right ? b[2] < n.X ? n.X - b[2] - 6 : n.room : b[0] > n.X ? b[0] - n.X - 6 : n.room); });
    }
    /* A name stands beside its sign, best where no line runs through it, best inside its own room */
    function label(k, taken) {
      var n = nodes.things[k], p = at[k], s = nodes.s, size = nodes.size, r = rect(n.t.room), said = cut(n.t.name, size, false, V.finger || V.few ? 120 : 190), w = wide(said, size) + 2;
      return !!said && [[s + 10, 4, "start", 0], [-s - 10, 4, "end", .1], [0, s + 20, "middle", .3], [0, -s - 12, "middle", .4], [s + 5, s + 14, "start", .5], [-s - 5, s + 14, "end", .55], [s + 5, -s - 6, "start", .6], [-s - 5, -s - 6, "end", .65]].map(function (t) {
        var l = p[3] + t[0] - (t[2] === "start" ? 0 : t[2] === "end" ? w : w / 2), q = [l - 3, p[4] + t[1] - size + 1, l + w + 3, p[4] + t[1] + 4];
        return { q: q, t: t, bad: t[3] + Math.min(3, crossed(q[0], q[1], q[2], q[3])) + (q[0] < r[0] + 3 || q[2] > r[0] + r[2] - 3 || q[1] < r[1] + 3 || q[3] > r[1] + r[3] - 2 ? 1.5 : 0) };
      }).sort(function (a, b) { return a.bad - b.bad; }).some(function (o) {
        var q = o.q, t = o.t;
        if (q[0] < 2 || q[2] > me.size[0] - 2 || q[1] < 0 || q[3] > me.size[1] || taken.some(function (b) { return q[0] < b[2] && b[0] < q[2] && q[1] < b[3] && b[1] < q[3]; })) return false;
        taken.push(q); n.box = q; set(n.label, "x", fixed(t[0])); set(n.label, "y", fixed(t[1])); set(n.label, "text-anchor", t[2]); say(n.label, said);
        return n.shown = true;
      });
    }
    /* A restless device that has no name yet gets one while it is restless, if there is a place for it */
    function louder(hot) {
      var now = keys(nodes.things).filter(function (k) { return hot(k) && (!nodes.things[k].shown || nodes.things[k].lent); }), said = keys(nodes.rooms).map(function (id) { return nodes.rooms[id].line; }).filter(Boolean), taken, is = now.join() + said.join();
      if (is === loudest) return;
      loudest = is; taken = nodes.taken.concat(said);
      keys(nodes.things).forEach(function (k) { var n = nodes.things[k]; if (n.lent) { n.lent = n.shown = false; n.box = null; say(n.label, ""); } });
      now.forEach(function (k) { if (label(k, taken)) nodes.things[k].lent = true; });
    }

    /* --- the small floors beside the large one, the highest above, as in a house; a lit room is lit there, too -------- */
    function minis(into) {
      var y = V.field[1] + 2;
      used(S).slice().reverse().forEach(function (f) {
        var b = bounds(S, f[0]), k = Math.min(MINI / (b[2] - b[0]), 78 / (b[3] - b[1])), W = (b[2] - b[0]) * k, H = (b[3] - b[1]) * k, x = V.minis + (MINI - W) / 2 + 6, g = make("g", { "data-floor": f[0], tabindex: "0", role: "button" }), n = { g: g, rooms: {}, id: f[0], name: f[1] };
        g.appendChild(make("rect", { "class": "hit", x: V.minis, y: fixed(y - 8), width: MINI + 12, height: fixed(H + 38), rx: 12 }));
        layers(S, f[0]).forEach(function (id) {
          var a = S.rooms[id].at;
          g.appendChild(n.rooms[id] = make("rect", { x: fixed(x + (a[0] - b[0]) * k + .8), y: fixed(y + (a[1] - b[1]) * k + .8), width: fixed(Math.max(1, a[2] * k - 1.6)), height: fixed(Math.max(1, a[3] * k - 1.6)), rx: 2.5 }));
        });
        g.appendChild(make("text", { x: V.minis + 6 + MINI / 2, y: fixed(y + H + 19), "text-anchor": "middle" }, cut(f[1], 12.5, false, MINI))); into.appendChild(g); nodes.minis.push(n); y += H + 50;
      });
    }
    function ground(into) {                      /* one dot a step, only while somebody edits */
      var defs = make("pattern", { id: "pl-dots", width: me.k, height: me.k, patternUnits: "userSpaceOnUse", patternTransform: "translate(" + fixed(org[0] - me.k / 2) + " " + fixed(org[1] - me.k / 2) + ")" });
      defs.appendChild(make("circle", { "class": "pl-step", cx: me.k / 2, cy: me.k / 2, r: 1.2 })); into.appendChild(defs); into.appendChild(make("rect", { width: "100%", height: "100%", fill: "url(#pl-dots)" }));
    }
    function handles(into) {                     /* at the four corners of the chosen room, a little outside, for a finger */
      var r = rect(V.sel);
      [[0, 0], [1, 0], [0, 1], [1, 1]].forEach(function (c) {
        var X = r[0] + c[0] * r[2] + (c[0] ? 5 : -5), Y = r[1] + c[1] * r[3] + (c[1] ? 5 : -5), g = make("g", { "class": "pl-handle" + (c[0] !== c[1] ? " b" : ""), "data-handle": c.join("") });
        g.appendChild(make("circle", { cx: fixed(X), cy: fixed(Y), r: 7.5 })); g.appendChild(make("rect", { "class": "hit", x: fixed(X - FINGER / 2 + (c[0] ? 5 : -5)), y: fixed(Y - FINGER / 2 + (c[1] ? 5 : -5)), width: FINGER, height: FINGER })); into.appendChild(g);
        nodes.handles.push([X + (c[0] ? 5 : -5), Y + (c[1] ? 5 : -5), c.join("")]);
      });
    }

    /* --- all of it ------------------------------------------------------------------------------------------------------ */
    function held() {                            /* what has the focus here, so that it has it again afterwards */
      var e = document.activeElement, g = e && svg.contains(e) && e.closest ? e : null;
      return g ? ["data-room", "data-thing", "data-dot", "data-floor"].filter(function (n) { return g.getAttribute(n) !== null; }).map(function (n) { return [n, g.getAttribute(n)]; })[0] || null : null;
    }
    me.focus = function (name, value) {
      var found = Array.prototype.filter.call(svg.querySelectorAll("[" + name + "]"), function (e) { return e.getAttribute(name) === String(value); })[0];
      if (found) found.focus({ preventScroll: true });
      return !!found;
    };
    me.draw = function (plan, view) {
      var r = svg.getBoundingClientRect(), kept = held(), wash, ways, on_, hand, p, k;
      S = me.plan = plan; V = me.view = view; me.size = [r.width, r.height]; nodes = me.nodes = { rooms: {}, ways: {}, things: {}, dots: [], minis: [], handles: [] }; loudest = "";
      while (svg.firstChild) svg.removeChild(svg.firstChild);
      if (!(r.width > 60) || !(r.height > 60)) { nodes = me.nodes = null; return false; }
      fit(); all = layers(S, V.floor); at = {}; p = places(S, V.floor);
      for (k in p) at[k] = p[k].concat(px(p[k][0], p[k][1]));
      meet(nodes.groups = gather()); nodes.lines = lines();
      wash = make("g"); ways = make("g"); names = make("g"); on_ = make("g"); hand = make("g");
      k = make("defs"); p = make("pattern", { id: "pl-hatch", width: 8, height: 8, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" });
      p.appendChild(make("rect", { "class": "pl-hatch-a", width: 8, height: 8 })); p.appendChild(make("rect", { "class": "pl-hatch-b", width: 1.6, height: 8 })); k.appendChild(p); svg.appendChild(k);
      if (V.edit) { ground(wash); if (V.below) layers(S, V.below).forEach(function (id) { wash.appendChild(walls(id, "ghost")); }); }
      all.forEach(function (id) { var g = walls(id, ""); wash.appendChild(g); room(id, g); });
      nodes.groups.forEach(aside); meet(nodes.groups);
      if (!V.edit) keys(at).forEach(function (t) { var l = make("line", { "class": "pl-way" }); nodes.ways[t] = { e: l, to: null }; ways.appendChild(l); });
      things(on_);
      if (V.minis !== undefined && V.minis !== null) minis(hand);
      if (V.edit && V.sel && S.rooms[V.sel] && S.rooms[V.sel].at && S.rooms[V.sel].floor === V.floor) handles(hand);
      if (!all.length) hand.appendChild(make("text", { "class": "pl-none", x: fixed(V.field[0] + V.field[2] / 2), y: fixed(V.field[1] + Math.min(120, V.field[3] / 2)), "text-anchor": "middle" }, V.edit ? words.no_floor : words.none));
      [wash, ways, names, on_, hand].forEach(function (g) { svg.appendChild(g); });
      me.paint(last);
      if (kept) me.focus(kept[0], kept[1]);
      return true;
    };

    function ago(s) { return s < 90 ? words.now : s < 3600 ? fill(words.ago, { n: Math.round(s / 60) }) : ""; }
    function has(list, x) { return !!list && list.indexOf(x) >= 0; }
    me.ago = ago;
    /* a line runs from who sends to who hears it, on the same floor; nobody has drawn how it goes through the ceiling */
    function way(k, now) {
      var n = nodes.ways[k], t = S.things[k], to = now.to && k in now.to ? now.to[k] : t.to, a = at[k], b = to && to !== k ? at[to] : null, s = now.live && now.hot && now.hot[k] || 0;
      if (n.to !== to) {
        n.to = to; set(n.e, "class", "pl-way" + (b ? "" : " is-away"));
        if (b) { set(n.e, "x1", fixed(a[3])); set(n.e, "y1", fixed(a[4])); set(n.e, "x2", fixed(b[3])); set(n.e, "y2", fixed(b[4])); }
      }
      if (!b) return;
      set(n.e, "class", "pl-way" + (s > LIMIT ? " is-hot" : "") + (s > LOUD ? " is-hot2" : "") + (t.none || t.out ? " is-away" : ""));
      set(n.e, "style", s > LIMIT ? "stroke-width:" + (Math.round(2 * (1.6 + 2.4 * Math.min(1, s))) / 2) + "px" : "");
    }
    me.paint = function (now) {
      var live = now.live && !V.edit, k, watching = !!now.watched && now.watched.length > 0 && !V.edit, grades = V.edit ? null : now.grades, sel = V.edit ? V.sel : now.sel;
      last = now;
      if (!nodes) return;
      function hot(t) { return !!live && !!now.hot && now.hot[t] > LIMIT; }
      set(svg, "class", "rd-house" + (V.edit ? " is-edit" : "") + (V.guess ? " is-guess" : "") + (watching ? " is-watching" : "") + (grades ? " is-words" : "") + (now.pick ? " is-pick" : "") + (now.picks ? " is-choosing" : "") + (now.off && !V.edit ? " is-quiet" : ""));
      keys(nodes.rooms).forEach(function (id) {
        var n = nodes.rooms[id], named = !!live && !grades && now.named === id, also = !!live && !grades && !named && has(now.also, id), few = !V.edit && !grades && !named && !also && has(now.few, id);
        var watched = watching && has(now.watched, id), was = !V.edit && !grades && !named && !also && now.ago && id in now.ago ? ago(now.ago[id]) : "", grade = grades ? grades[id] || "unknown" : "", kind = grade.replace(" ", "-");
        var word = grades ? grade : named ? words.likely : also ? words.also : few ? n.few ? words.few[0] : words.few[1] : was, plain;
        set(n.g, "class", "pl-room" + (named ? " is-lit" : "") + (also ? " is-also" : "") + (few ? " is-few" : "") + (watched ? " is-watched" : "") + (sel === id ? " is-sel" : "") + (grade ? " is-" + kind : ""));
        set(n.name, "class", "pl-name" + (named ? " is-lit" : "") + (also ? " is-also" : "") + (watched ? " is-watched" : ""));
        set(n.eye, "class", "pl-eye" + (watched ? " is-on" : ""));
        if (n.more) {
          say(n.more, word); set(n.more, "class", "pl-sub" + (named ? " is-lit" : "") + (also ? " is-also" : "") + (grades ? " is-word" : ""));
          if (n.bars) {
            plain = !grades || grade === "here"; set(n.bars, "class", "pl-bars" + (plain ? "" : " is-on is-" + kind)); set(n.more, "x", fixed(plain || n.right ? n.X : n.X + 23));
            if (!plain) set(n.bars, "transform", "translate(" + fixed(n.right ? n.X - wide(word, n.small) - 24 : n.X) + " " + fixed(n.Y + n.small + 6 - 11) + ")");
          }
        } else {                                 /* in one line; after a tap on the box the devices step back, so it may lie over one */
          plain = word && n.said ? n.said + " \u00b7 " + word : n.said;
          if (wide(plain, n.size, true) + (watched ? 26 : 0) > (grades ? n.w : n.room)) plain = n.said;
          say(n.name, plain); plain = wide(plain, n.size, true); if (watched) set(n.eye, "transform", n.see(plain));
          if (!n.upright) { plain += watched ? 30 : 4; n.line = [n.right ? n.X - plain : n.X, n.Y - n.size, n.right ? n.X : n.X + plain, n.Y + 4]; }
        }
        set(n.g, "aria-label", V.edit ? V.told ? V.told(id) : n.whole : n.whole + (named ? ", " + words.likely : also ? ", " + words.also : "") + (watched ? ", " + words.watched : "") + (was ? ", " + was : "") + (grades ? ", " + grade : "") + ". " +
          (n.here.length ? fill(words.here, { things: n.here.join(", ") }) : words.empty));
      });
      for (k in nodes.ways) way(k, now);
      for (k in nodes.things) {
        var n = nodes.things[k], h = hot(k);
        var can = !!now.picks && k !== "box" && !n.t.none && !n.t.out, yes = can && now.picks[k] === true;
        set(n.g, "class", n.cls + (h ? " is-hot" : "") + (sel === k ? " is-sel" : "") + (can ? " is-choice" : "") + (yes ? " is-chosen" : ""));
        if (can) set(n.g, "aria-pressed", String(yes)); else if (n.g.getAttribute("aria-pressed") !== null) n.g.removeAttribute("aria-pressed");
        set(n.g, "aria-label", n.t.name + (n.t.room && S.rooms[n.t.room] ? fill(words["in"], { room: S.rooms[n.t.room].name }) : "") + (h ? ", " + words.hot : n.t.none ? ", " + words.no_line : "") + ".");
      }
      if (!V.edit) louder(hot);
      nodes.dots.forEach(function (d) {
        set(d.g, "class", "pl-dot" + (d.keys.some(hot) ? " is-hot" : ""));
        set(d.g, "aria-label", fill(words.dot, { n: d.keys.length, room: S.rooms[S.things[d.keys[0]].room].name, things: d.keys.map(function (t) { return S.things[t].name; }).join(", ") }) + (d.keys.some(hot) ? " " + words.dot_hot : ""));
      });
      nodes.minis.forEach(function (m) {
        var mine = !!live && !grades && keys(m.rooms).some(function (id) { return now.named === id; }), large = m.id === V.floor, id;
        for (id in m.rooms) set(m.rooms[id], "class", !live || grades ? "" : now.named === id ? "is-lit" : has(now.also, id) ? "is-also" : "");
        set(m.g, "class", "pl-mini" + (large ? " is-on" : "") + (mine ? " is-lit" : "")); set(m.g, "aria-pressed", String(large)); set(m.g, "aria-label", m.name + (large ? ", " + words.large : "") + (mine ? ", " + words.moves : "") + ".");
      });
    };

    /* What lies under a finger or the mouse: the nearest thing within `reach` pixels, not the one that was drawn last; else the
       thing whose name was touched */
    me.hit = function (X, Y, reach) {
      var best = null, i, p, d, a, m;
      if (!nodes) return { kind: "ground", id: "" };
      for (i = 0; i < nodes.handles.length; i++) if (Math.abs(nodes.handles[i][0] - X) <= FINGER / 2 && Math.abs(nodes.handles[i][1] - Y) <= FINGER / 2) return { kind: "size", id: V.sel, corner: nodes.handles[i][2] };
      function near(kind, id, x, y) { d = Math.hypot(x - X, y - Y); if (d <= reach && (!best || d < best.d)) best = { kind: kind, id: id, d: d }; }
      for (i in nodes.things) near("thing", i, at[i][3], at[i][4]);
      nodes.dots.forEach(function (q, n) { near("dot", String(n), q.x, q.y); });
      if (best) return best;
      for (i in nodes.things) { m = nodes.things[i].box; if (m && nodes.things[i].shown && X >= m[0] && X <= m[2] && Y >= m[1] - 4 && Y <= m[3] + 4) return { kind: "thing", id: i }; }
      for (i = 0; i < nodes.minis.length; i++) { m = nodes.minis[i].g.getBoundingClientRect(); a = svg.getBoundingClientRect(); if (X >= m.left - a.left && X <= m.right - a.left && Y >= m.top - a.top && Y <= m.bottom - a.top) return { kind: "floor", id: nodes.minis[i].id }; }
      p = me.steps(X, Y); i = top(S, all, p[0], p[1]);
      return i ? { kind: "room", id: i } : { kind: "ground", id: "" };
    };
    me.at = function (k) { return at[k] ? at[k].slice(3, 5) : null; };
    me.dot = function (i) { return nodes && nodes.dots[i] ? nodes.dots[i].keys : []; };
    me.rect = function (id) { return rect(id); };
    return me;
  }

  return { LEAST: LEAST, MOST: MOST, EDGE: EDGE, STEP: STEP, MINI: MINI, LIMIT: LIMIT, SIZES: SIZES, make: make, fill: fill, measured: measured, wide: wide,
           on: on, layers: layers, under: under, gap: gap, beside: beside, clamp: clamp, glue: glue, sizeOf: sizeOf, free: free, put: put, places: places, bounds: bounds, used: used, picture: picture };
})();
