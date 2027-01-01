/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The view Rooms in the drawer of the page Radar, lens "Last hour": the same rooms, each with a strip of 60 minutes. A
   column is as high as the part of the minute in which that room was named. Below them the minutes in which something
   moved and no room could be said: grey, because that is a "not known" and no movement of a room.

   GET /api/radar/rooms answers {from, step, n, rooms: {id: [share or null]}, noted: [share or null], names: {id: word}};
   null: nothing was noted then. It is asked for when somebody opens the lens and once a minute while it is looked at;
   before that the box writes down what it still has in memory (the order record_flush). */
(function () {
  "use strict";
  var R = window.Radio, H = window.RadarHome;
  if (!R || !H) return;
  var SVG = "http://www.w3.org/2000/svg", AGAIN = 60000, LEAST = .02, MANY = 8, WIDE = 4, HIGH = 32;           /* ms; a share below this is a rounding; rooms from which on the rows are lower; the drawing: units for a minute, and its height */
  var el = null, f = {}, words, last = null, waits = false, lost = false, timer = null, rows = {}, drawn = "";

  function show(e, yes) { if (e && e.hidden === !!yes) e.hidden = !yes; }
  function set(e, name, value) { if (e.getAttribute(name) !== value) e.setAttribute(name, value); }
  function record(x) { return x && typeof x === "object" && !Array.isArray(x) ? x : {}; }
  function fill(text, values) { return text.replace(/\{(\w+)\}/g, function (_, name) { return values[name]; }); }
  function open() { return el.dataset.view === "rooms" && !f["rooms-hour"].hidden; }

  /* 60 shares, whatever came: a number between 0 and 1, or null */
  function shares(x) {
    var out = (Array.isArray(x) ? x : []).slice(-60).map(function (n) { return typeof n === "number" && n >= 0 && n <= 1.05 ? Math.min(1, n) : null; });
    while (out.length < 60) out.unshift(null);
    return out;
  }
  function some(all) { return all.filter(function (x) { return x !== null && x > LEAST; }).length; }

  function row() {
    var r = { li: R.make("li"), name: R.make("b"), said: R.make("small") }, svg = document.createElementNS(SVG, "svg");
    svg.setAttribute("viewBox", "0 0 " + 60 * WIDE + " " + HIGH); svg.setAttribute("preserveAspectRatio", "none"); svg.setAttribute("aria-hidden", "true");
    [["hole", "h-hole"], ["tick", "h-tick"], ["on", "h-on"]].forEach(function (p) { r[p[0]] = document.createElementNS(SVG, "path"); r[p[0]].setAttribute("class", p[1]); svg.appendChild(r[p[0]]); });
    r.tick.setAttribute("d", "M60 0v" + HIGH + "M120 0v" + HIGH + "M180 0v" + HIGH);
    [r.name, svg, r.said].forEach(function (e) { r.li.appendChild(e); });
    return r;
  }
  function paint(r, name, all, unknown) {
    var on = "", hole = "", n = some(all);
    all.forEach(function (x, i) {
      var at = i * WIDE, high;
      if (x === null) hole += "M" + at + " 0h" + WIDE + "v" + HIGH + "h-" + WIDE + "z";
      else if (x > LEAST) { high = Math.round((HIGH - 8) * (.25 + .75 * x)); on += "M" + (at + .5) + " " + (HIGH - 4) + "v-" + high + "h" + (WIDE - 1) + "v" + high + "z"; }
    });
    set(r.hole, "d", hole); set(r.on, "d", on);
    R.text(r.name, name); R.text(r.said, last ? n ? fill(words.min, { n: n }) : words.none : "");
    set(r.li, "aria-label", last ? fill(unknown ? words.said_unknown : words.said, { room: name, n: n }) : name);
    var look = unknown ? "is-unknown" : n || !last ? "" : "is-quiet";
    if (r.li.className !== look) r.li.className = look;
  }
  function draw() {
    if (!el || !open()) return;
    var a = last || {}, of = record(a.rooms), names = record(a.names), noted = shares(a.noted), left = noted.slice(), moved = noted.map(function (x) { return x !== null && x > LEAST; }), best = null, before = null, keep = {}, gaps = 0, known, n, title, say;
    var them = H.rooms().map(function (r) { return { id: r.id, name: r.name }; });
    /* a room that was deleted in this hour was there when something moved in it */
    Object.keys(of).forEach(function (id) { if (!H.room(id) && typeof names[id] === "string" && some(shares(of[id]))) them.push({ id: id, name: names[id] }); });
    them.forEach(function (r) {
      var all = shares(last ? of[r.id] : null).map(function (x, i) { return x === null && noted[i] !== null ? 0 : x; });
      r.all = all; r.n = some(all);
      all.forEach(function (x, i) { if (x) { moved[i] = moved[i] || x > LEAST; if (left[i] !== null) left[i] = Math.max(0, left[i] - x); } });
      if (r.n && (!best || r.n > best.n)) best = r;
    });
    known = last && some(noted.map(function (x) { return x === null ? null : 1; })); gaps = last ? noted.filter(function (x) { return x === null; }).length : 0;
    n = moved.filter(Boolean).length;
    title = !last ? words[lost ? "lost" : "reading"][0] : !known ? words.nothing[0] : best ? fill(words.most, { room: best.name }) : n ? words.somewhere : words.quiet[0];
    say = !last ? words[lost ? "lost" : "reading"][1] : !known ? words.nothing[1] : n ? n > 1 ? fill(words.moved, { n: n }) : words.moved_1 : words.quiet[1];
    R.text(f["hour-word"], title); R.text(f["hour-say"], say);
    var is = JSON.stringify([them, left, !!last]);
    if (is === drawn) return;
    drawn = is;
    them.push({ id: "-", name: words.unknown, all: last ? left : shares(null) });
    them.forEach(function (r) {
      var me = rows[r.id] = rows[r.id] || row();
      keep[r.id] = true; paint(me, r.name, r.all, r.id === "-");
      if (me.li.parentNode !== f["hour-rows"] || me.li.previousSibling !== before) f["hour-rows"].insertBefore(me.li, before ? before.nextSibling : f["hour-rows"].firstChild);
      before = me.li;
    });
    Object.keys(rows).forEach(function (id) { if (!keep[id]) { rows[id].li.parentNode.removeChild(rows[id].li); delete rows[id]; } });
    f["hour-rows"].classList.toggle("is-many", them.length > MANY); show(f["hour-key-gap"], last && gaps); R.text(f["hour-gap"], fill(words.gap, { n: gaps }));
  }

  function ask() {
    clearTimeout(timer); timer = null;
    if (waits || !open()) return;
    waits = true;
    (H.runs() ? R.ask("motion", "record_flush", {}, true) : Promise.resolve()).then(function () {
      var stop = new AbortController(), late = setTimeout(function () { stop.abort(); }, 20000);
      return fetch("/api/radar/rooms", { headers: { Accept: "application/json" }, signal: stop.signal })
        .then(function (r) { if (r.status === 401) location.href = "/login"; return r.status === 200 ? r.json() : null; })
        .catch(function () { return null; }).then(function (a) { clearTimeout(late); return a; });
    }).then(function (a) {
      waits = false; lost = !a || typeof a !== "object" || !a.rooms || !Array.isArray(a.noted);
      if (!lost) last = a;
      if (!open()) return;
      draw(); timer = setTimeout(ask, AGAIN);
    });
  }
  function looked() {
    if (!open()) { clearTimeout(timer); timer = null; return; }
    draw(); if (!waits && !timer) ask();
  }

  R.part("motion", {
    init: function (section) {
      R.each(section.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f["rooms-hour"]) return;
      el = section; words = JSON.parse(f["rooms-page"].dataset.words).hour;
      el.addEventListener("lens", looked); el.addEventListener("view", looked);
    },
    view: function () { if (el) draw(); }
  });
})();
