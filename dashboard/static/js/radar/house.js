/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The plan of the home on the page Radar: which floor is shown, which room is lit, which lines are restless. house-draw.js
   has the picture; here it gets what RadarHome (home.js) knows of the rooms, and what the box says now or said at the
   moment that somebody looks back to (time.js). Which room is lit and named the box alone decides (`lit` in the view).

   It is drawn for another plan, floor or size, painted twice a second at most, and neither while nobody sees it.

     RadarHome.house.select(id)           a room or a thing is chosen: it gets an edge; "": nothing
     RadarHome.house.grades(yes)          every room says how well the box notices it
     RadarHome.house.pick(fn)             the next tap on a room goes to fn(id); null: no more
     RadarHome.house.then(moment)         looking back: { moves, hot: {key: 0 to 1}, named, also }; null: now
     RadarHome.house.show(id)             the floor of this room or thing, if it lies on the plan
   A tap is told on the section as "tapped", { kind: room, thing, dot, floor, ground, id }: cards.js opens what belongs to it. */
(function () {
  "use strict";
  var R = window.Radio, H = window.RadarHome, D = window.RadarHouse;
  if (!R || !H || !D) return;
  /* ms: between two paints; until the floor follows again; until a line belongs to another ear. Pixels: from this width on the small
     floors stand beside the plan, and all things have names; a plan that would be lower than TIGHT may be MUCH high */
  var OFTEN = 480, MINUTE = 60000, HOLDS = 3000, BESIDE = 620, FEW = 520, TIGHT = 100, MUCH = 240, SOON = 250;
  var el = null, f = {}, words, v = {}, quick = null, S = null, picture, drawn = "", size = [0, 0], painted = 0, sel = "", graded = false, picking = null, picks = null, moment = null, tight = false, above = 58, born = 0, narrow = window.matchMedia && window.matchMedia("(max-width:900px)"), laid = [];     /* picking: a room is asked for; picks: devices are being chosen; laid: when the names were placed, and for which lines */
  var floor = "", chosen = "", touched = 0, loud = {}, heard = {}, ears = {}, pills = "", me;

  function list(x) { return Array.isArray(x) ? x : []; }
  function record(x) { return x && typeof x === "object" && !Array.isArray(x) ? x : {}; }
  function word(x) { return typeof x === "string" ? x : ""; }
  function show(e, yes) { if (e && e.hidden === !!yes) e.hidden = !yes; }
  function phone() { return narrow ? narrow.matches : window.innerWidth <= 900; }          /* asking the window for its width has the whole page laid out, this does not */
  function edits() { return el.dataset.mode === "edit"; }
  function seen() { return el.dataset.tab === "plan" && !edits() && !document.hidden; }

  /* --- the home as house-draw.js wants it ------------------------------------------------------------------- */
  function gather() {
    var plan = H.plan, on = H.runs(), out = { floors: plan ? list(plan.floors) : [], rooms: {}, things: {} };
    if (!out.floors.length) out.floors = [["f1", words.floor]];
    H.rooms().forEach(function (r) {
      var at = plan && record(plan.rooms)[r.id];
      out.rooms[r.id] = { name: r.name, floor: at ? at[0] : out.floors[0][0], at: at ? at.slice(1) : null };
    });
    ears = {};
    H.things().forEach(function (t) {
      var at = plan && record(plan.things)[t.key], p = t.point, r = out.rooms[t["in"]], end = r ? ", " + r.name : "";
      if (t.ear) ears[t.ear] = t.key;
      out.things[t.key] = { name: (t.kind === "ear" && end && t.name.slice(-end.length) === end ? t.name.slice(0, -end.length) : t.name) || words.noname,      /* "Radar ear, Kitchen" stands in the kitchen already */
                            kind: t.kind === "fixed" ? "device" : t.kind, room: out.rooms[t["in"]] ? t["in"] : "", uv: at && at[0] === t["in"] ? [at[1], at[2]] : null,
                            to: t.key === "box" || !t.line || !on ? "" : "box", none: on && !t.line, out: !!p && p.on === false };
    });
    return out;
  }
  /* Who hears each line: the box, or the ear that hears it surest. That may change from second to second, and a line
     that jumps is no use: another one counts when it has held for some seconds */
  function hearers(t) {
    var by = record(quick && quick.by_ear), out = {};
    list(record(v.map).points).forEach(function (p) {
      var line, to, h;
      if (!p || !S.things[p.key] || !S.things[p.key].to) return;
      line = p.one ? list(p.one.lines).filter(function (l) { return l.stands; })[0] : null;
      to = ears[by[line ? line.key : p.key]]; if (!to || to === p.key) to = "box";
      if (!quick) { out[p.key] = heard[p.key] ? heard[p.key].to : "box"; return; }                 /* nobody has said it yet */
      h = heard[p.key] = heard[p.key] || { to: to, next: to, at: t };
      if (h.next !== to) { h.next = to; h.at = t; }
      if (h.to !== to && t - h.at >= HOLDS) h.to = to;
      out[p.key] = h.to;
    });
    return out;
  }

  /* --- what is said now ---------------------------------------------------------------------------------------- */
  function moves() { return !!quick && quick.now === "moving" && H.runs(); }
  function restless() {                          /* how much each line moves: at once when it begins, and for a second after it has ended */
    var rows = list(record(quick && quick.waves).rows), out = {};
    if (moves()) list(record(v.map).points).forEach(function (p, i) {
      function most(n) { return rows.slice(0, n).reduce(function (m, r) { return Math.max(m, Array.isArray(r) && typeof r[i] === "number" ? r[i] : 0); }, 0); }
      var is = p ? most(2) : 0;
      if (is <= D.LIMIT && p && loud[p.key] && most(4) > D.LIMIT) is = D.LIMIT + .01;
      if (is > D.LIMIT) out[p.key] = Math.min(1, is);
    });
    return loud = out;
  }
  function lit() {                               /* { moves, named, also } of the moment that is shown */
    var rooms = record(v.rooms), now = record(v.lit), yes = moves() && rooms.busy !== true;
    return moment || { moves: moves(), named: yes ? word(now.named) : "", also: yes ? list(now.also) : [] };
  }
  function said() {
    var rooms = record(v.rooms), is = lit(), grades = null;
    if (graded) { grades = {}; list(rooms.list).forEach(function (r) { grades[r.id] = r.word; }); }
    return { live: is.moves, named: is.named, also: is.also, hot: moment ? record(moment.hot) : restless(), ago: moment ? {} : record(v.ago), few: moment ? [] : list(v.few), watched: list(rooms.watched),
             to: hearers(Date.now()), sel: sel, pick: !!picking, picks: picks, off: !H.runs(), grades: grades };
  }

  /* --- which floor ------------------------------------------------------------------------------------------------ */
  /* ONE floor is large: that of the room that is lit, else the one of before, at first the one of the box. A tap on a
     floor keeps that one, until nobody has touched the page for a minute. An open card holds it, too */
  function floorOf(id) { var t = S.things[id], r = S.rooms[t ? t.room : id]; return r && r.at ? r.floor : ""; }
  function which() {
    var all = D.used(S).map(function (x) { return x[0]; }), is = moment || !S || v.now !== "moving" ? lit() : record(v.lit), now;
    if (sel && all.indexOf(floor) >= 0) return floor;
    if (chosen && (Date.now() - touched > MINUTE || all.indexOf(chosen) < 0)) chosen = "";
    now = chosen || floorOf(word(is.named) || list(is.also)[0] || "");
    return now || (all.indexOf(floor) >= 0 ? floor : floorOf("box") || all[0] || S.floors[0][0]);
  }
  function choose(id) { chosen = floor = id; touched = Date.now(); draw(); }
  function floors(beside) {                      /* as pills, where the small ones have no room beside the plan */
    var all = D.used(S).slice().reverse(), at = lit().named ? floorOf(lit().named) : "", on = all.length > 1 && !beside, is = JSON.stringify([on, all, floor, at]), focus;
    if (is === pills) return;
    pills = is; focus = f.floors.contains(document.activeElement); R.clear(f.floors); show(f.floors, on);
    if (on) all.forEach(function (x) {
      var b = R.make("button", "rd-tab" + (x[0] === at ? " is-lit" : ""), x[1]);
      b.type = "button"; b.setAttribute("aria-pressed", String(x[0] === floor)); if (x[0] === at) b.setAttribute("aria-label", x[1] + ", " + words.moves);
      b.addEventListener("click", function () { el.dispatchEvent(new CustomEvent("tapped", { detail: { kind: "floor", id: x[0] } })); choose(x[0]); }); f.floors.appendChild(b);
      if (focus && x[0] === floor) b.focus({ preventScroll: true });
    });
  }

  /* --- drawing ------------------------------------------------------------------------------------------------------ */
  function besides() { return D.used(S).length > 1 && !phone() && f.house.getBoundingClientRect().width >= BESIDE; }
  function field(beside) {                       /* the part of the svg in which nothing else lies: below the row of buttons, right of the small floors */
    var box = f.house.getBoundingClientRect(), row = f["house-top"].getBoundingClientRect(), top = row.height > 0 ? Math.max(8, row.bottom - box.top + 8) : 10, edge = phone() ? 10 : 14, left = beside ? D.MINI + 38 : edge;
    return [left, top, Math.max(60, box.width - left - edge), Math.max(60, box.height - top - (phone() ? 10 : 16))];
  }
  /* A phone: the picture asks for the height that the plan needs over the whole width; what is left over goes to what happened
     last, and where there is less it gets lower by itself, and the plan in it smaller. That height is written as a rule (so wide
     is the window, so high is a step), so nothing has to be measured first; and at the element that uses it: on the section it
     would have the whole page laid out anew. Only how high the row above the plan is (`above`) has to be looked at */
  function length(e, name, is) {
    if (!e || e.style.getPropertyValue(name) === is) return false;
    e.style.setProperty(name, is); return true;
  }
  function slope() { var b = D.bounds(S, floor); return Math.round(1e4 * (b[3] - b[1]) / (b[2] - b[0])) / 1e4; }                 /* so much higher than wide is the plan */
  function asks(most) {
    var b = D.bounds(S, floor);
    return length(f.pictures, "--house-h", "calc(" + Math.ceil(above + 12) + "px + min((100vw - 20px) * " + slope() + ", " + Math.round(Math.min(most, (b[3] - b[1]) * D.STEP)) + "px))");
  }
  function draw() {
    var box, beside, F, small = phone();
    if (!el || !H.plan || !seen()) return;
    S = gather(); drawn = sign(); floor = which(); laid = [Date.now(), !!quick, JSON.stringify(hearers(Date.now()))];
    if (tight) el.classList.toggle("is-tight", tight = false);
    beside = besides(); floors(beside); if (small) asks(1e4);
    F = field(beside);
    if (small) {
      if (Math.abs(F[1] - above) > 1) { above = F[1]; asks(1e4); F = field(beside); }
      if (F[3] < TIGHT && F[3] < F[2] * slope() - 4) {                   /* very large letters: it gets what it needs, and the page scrolls */
        el.classList.toggle("is-tight", tight = true); asks(MUCH); F = field(beside);
      }
    }
    box = f.house.getBoundingClientRect(); size = [Math.round(box.width), Math.round(box.height)];
    picture.draw(S, { floor: floor, field: F, guess: H.plan.guess === true, finger: small && !picks, few: (small || box.width < FEW) && !picks, minis: beside ? 14 : null, to: hearers(Date.now()), sel: sel, watched: list(record(v.rooms).watched) });
    if (small) length(f.cards, "--house-b", Math.round(box.top - f.view.getBoundingClientRect().top + F[1] + picture.high + 12) + "px");          /* a card is never higher than up to there */
    paint();
  }
  /* The names stand where few lines run. When a line runs to another ear, they may have to stand elsewhere: at once after
     the first word of who hears what, later at most three times a minute */
  function turned() { return !!quick && laid[2] !== JSON.stringify(hearers(Date.now())) && (!laid[1] || Date.now() - laid[0] > 20000); }
  function sign() { return JSON.stringify([S.floors, S.rooms, S.things, H.plan.guess, record(v.rooms).watched]); }
  function look() {                              /* is anything else on it now? then it is drawn anew */
    if (!H.plan || !seen()) return;
    if (!drawn && !quick && H.runs()) {          /* the first word of who hears what comes a moment after the first view: so all of it is drawn once and not twice */
      if (!born) { born = Date.now(); setTimeout(look, SOON); }
      if (Date.now() - born < SOON) return;
    }
    S = gather();
    if (sign() !== drawn || which() !== floor || !picture.nodes || turned()) draw(); else { floors(besides()); paint(); }
  }
  function paint() {
    if (!S || !seen()) return;
    painted = performance.now(); picture.paint(said());
  }
  function resized() {
    var b = f.house.getBoundingClientRect();
    if (seen() && (Math.round(b.width) !== size[0] || Math.round(b.height) !== size[1])) draw();
  }

  function tabbed() { show(f["house-edit"], el.dataset.tab === "plan"); pills = ""; show(f.floors, false); draw(); }              /* another picture, or this one again */

  /* --- a tap: by mouse, finger or key ------------------------------------------------------------------------------------- */
  function named(e) {                            /* the part of the picture that has the focus, or that a script has pressed */
    var out = null;
    ["floor", "dot", "thing", "room"].some(function (kind) { var g = e.target && e.target.closest && e.target.closest("[data-" + kind + "]"); if (g) out = { kind: kind, id: g.getAttribute("data-" + kind) }; return !!g; });
    return out || { kind: "ground", id: "" };
  }
  function tap(at) {
    var fn = picking;
    touched = Date.now();
    if (fn && at.kind === "thing" && S.things[at.id].room) at = { kind: "room", id: S.things[at.id].room };
    if (fn && at.kind !== "floor") { if (at.kind === "room") fn(at.id); return; }
    if (picks && at.kind !== "floor") { if (at.kind === "thing" && at.id !== "box" && !S.things[at.id].none && !S.things[at.id].out) el.dispatchEvent(new CustomEvent("pick", { detail: at.id })); return; }
    el.dispatchEvent(new CustomEvent("tapped", { detail: { kind: at.kind, id: at.id, keys: at.kind === "dot" ? picture.dot(+at.id) : [] } }));
    if (at.kind === "floor") { choose(at.id); picture.focus("data-floor", at.id); }
  }
  function clicked(e) {
    var r = f.house.getBoundingClientRect();
    if (S && !edits()) tap(e.detail ? picture.hit(e.clientX - r.left, e.clientY - r.top, phone() ? 26 : 18) : named(e));
  }
  function key(e) {
    if (!S || edits() || e.key !== "Enter" && e.key !== " ") return;
    e.preventDefault(); tap(named(e));
  }

  me = H.house = {
    plan: function () { return S; }, gather: gather, draw: draw, paint: paint, field: field, floor: function () { return floor; },
    select: function (id) { if (sel === id) return; sel = id; if (phone()) draw(); else paint(); },
    grades: function (yes) { if (graded === yes) return; graded = yes; paint(); },
    pick: function (fn) { picking = fn; paint(); },
    then: function (m) { if (!m && !moment) return; moment = m; if (S && seen()) { if (which() !== floor) draw(); else { floors(besides()); paint(); } } },
    show: function (id) { var at = S && floorOf(id); if (at && at !== floor) choose(at); },
    ago: function (s) { return picture.ago(s); },
    hot: function (k) { return (moment ? moment.moves && record(moment.hot)[k] || 0 : loud[k] || 0) > D.LIMIT; }
  };

  R.part("motion", {
    init: function (section) {
      R.each(section.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.house) return;
      el = section; el.dataset.mode = "";
      words = JSON.parse(f["house-top"].dataset.words).plan; picture = me.picture = D.picture(f.house, words);
      el.addEventListener("plan", look); el.addEventListener("view", function () { setTimeout(resized, 0); });
      el.addEventListener("tab", tabbed); tabbed();
      el.addEventListener("choosing", function (e) { var was = !!picks; picks = e.detail.picks; if (was !== !!picks) draw(); else paint(); });          /* choose.js */
      f.house.addEventListener("click", clicked); f.house.addEventListener("keydown", key);
      ["pointerdown", "keydown"].forEach(function (w) { el.addEventListener(w, function () { touched = Date.now(); }); });
      document.addEventListener("visibilitychange", function () { if (!document.hidden) { quick = null; look(); } });
      if (window.ResizeObserver) new window.ResizeObserver(resized).observe(f.stage); else window.addEventListener("resize", resized);
      if (document.fonts && document.fonts.addEventListener) document.fonts.addEventListener("loadingdone", function () { if (D.measured()) draw(); });          /* (`fonts.ready` would have the page laid out at once) */
    },
    view: function (view) {
      if (!el) return;
      v = view; if (!H.runs()) { quick = null; heard = {}; }
      look();
    },
    pulse: function (p) {
      var was = moves();
      if (!el) return;
      quick = p;
      if (!drawn) { look(); return; }
      if (!seen() || !S) return;
      if (was !== moves()) look(); else if (performance.now() - painted > OFTEN) { if (turned()) draw(); else paint(); }
    }
  });
})();
