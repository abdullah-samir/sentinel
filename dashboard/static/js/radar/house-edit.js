/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   Editing the plan of the home, a mode of the same picture (section[data-mode=edit]): rooms and devices are put where they
   are, by dragging, by taps alone or by keys. The radar goes on meanwhile; nothing is lit here.

   Every change is made on the page at once and saved by itself (save): what differs from the plan that the box has (`base`) is
   sent 0.4 s later, one order at a time. In which room something stands the box keeps in one place, so that goes first and by
   an order of its own (`room`, `box_room`); then `plan_put` with what else changed. "Saved" is said when the box has said so.
   What did not arrive is kept here and tried again. Another page may edit, too: both changes count, and the page says so.

   Undo and redo take back what lies where, 50 steps, until this mode is left. They know only what they changed, so they never take back what
   somebody else has done meanwhile. house-list.js has the same plan as a list, and as a file. */
(function () {
  "use strict";
  var R = window.Radio, H = window.RadarHome, D = window.RadarHouse;
  if (!R || !H || !D) return;
  var OFTEN = 400, AGAIN = 5000, STEPS = 50, PART = 60, EIGHT = 8, NEAR = 6, FINGER = 10, LEAST = .5, MOST = 4;              /* ms; things in one order; pixels until a drag begins; zoom */
  var el = null, f = {}, words, v = {}, S = null, base = null, V = {}, undo = [], redo = [], hold = null, dragged = false, fingers = {}, pinch = null, frame = 0;
  var flying = false, timer = null, careful = false, carries = false, trouble = "", pulled = false, views = 0, handing = false, question = null, me;                    /* careful: an undo waits to be sent; carries: the box was carried to its new room; pulled: something from the tray hangs on the finger; views: since the last answer */

  function keys(x) { return Object.keys(x || {}); }
  function clone(x) { return JSON.parse(JSON.stringify(x)); }
  function same(a, b) { return JSON.stringify(a) === JSON.stringify(b); }
  function show(e, yes) { if (e && e.hidden === !!yes) e.hidden = !yes; }
  function set(e, name, value) { if (e.getAttribute(name) !== value) e.setAttribute(name, value); }
  function phone() { return window.innerWidth <= 900; }
  function edits() { return !!S && el.dataset.mode === "edit"; }
  function fill(name, values) { return D.fill(words[name], values || {}); }
  function floorName(id) { var x = S.floors.filter(function (q) { return q[0] === id; })[0]; return x ? x[1] : ""; }

  /* === what is on the plan, and what of it the box does not have yet ============================================= */
  function rect(r) { return r && r.at ? [r.floor].concat(r.at) : null; }
  function spot(t) { return t && t.uv && t.room ? [t.room, t.uv[0], t.uv[1]] : null; }
  /* what makes `a` into `b`: { floors, rooms: {id: rectangle or null}, things: {key: place or null}, in: {key: room} }; null: nothing */
  function diff(a, b) {
    var d = { floors: same(a.floors, b.floors) ? null : clone(b.floors), rooms: {}, things: {}, "in": {} };
    keys(b.rooms).forEach(function (id) { if (!same(rect(a.rooms[id]), rect(b.rooms[id]))) d.rooms[id] = rect(b.rooms[id]); });
    keys(b.things).forEach(function (k) {
      var t = b.things[k], o = a.things[k] || { room: "", uv: null }, moved = o.room !== t.room;
      if (t.waits) return;                       /* the box: the owner has not said yet whether it was carried */
      if (moved) d["in"][k] = t.room;
      if (!same(moved ? null : spot(o), spot(t))) d.things[k] = spot(t);
    });
    return d.floors || keys(d.rooms).length || keys(d.things).length || keys(d["in"]).length ? d : null;
  }
  function apply(P, d) {
    if (d.floors) P.floors = clone(d.floors);
    keys(d.rooms).forEach(function (id) { var r = P.rooms[id], at = d.rooms[id]; if (r) { r.at = at ? at.slice(1) : null; if (at) r.floor = at[0]; } });
    keys(d["in"]).forEach(function (k) { if (P.things[k]) { P.things[k].room = P.rooms[d["in"][k]] ? d["in"][k] : ""; P.things[k].uv = null; } });
    keys(d.things).forEach(function (k) { var t = P.things[k], at = d.things[k]; if (t && (!at || at[0] === t.room)) t.uv = at ? at.slice(1) : null; });
  }
  function take() {                              /* the plan as the page has it now */
    var g = clone(H.house.gather());
    g.rev = H.plan.rev || 0; g.none = H.plan.guess === true || !H.plan.rev;          /* none: the box has only a guess, or nothing */
    return g;
  }
  function taken(plan) {                         /* the whole plan in an answer: rooms of devices are not in it, they stay */
    base.rev = plan.rev; base.none = plan.guess === true || !plan.rev; base.floors = clone(plan.floors);
    keys(base.rooms).forEach(function (id) { var at = plan.rooms[id]; base.rooms[id].at = at ? at.slice(1) : null; if (at) base.rooms[id].floor = at[0]; });
    keys(base.things).forEach(function (k) { var at = plan.things[k]; base.things[k].uv = at && at[0] === base.things[k].room ? at.slice(1) : null; });
  }
  /* Nobody has drawn yet, so the first plan has to carry every room, and the box has one that was not in it: somebody added it a moment
     ago, mostly on this page itself. That is no quarrel. It goes again with all of them; one that this page did not know is in the tray */
  function missed(plan, sent) {
    if (!base.none || plan.guess !== true) return false;
    if (!keys(plan.rooms).some(function (id) { return !(id in (sent || {})); })) return false;
    keys(plan.rooms).forEach(function (id) { [S, base].forEach(function (P) { if (!P.rooms[id]) P.rooms[id] = { name: H.name(id), floor: plan.rooms[id][0], at: null }; }); });
    return true;
  }
  function hand() {                              /* on to home.js: the drawer and the live plan have it, too */
    var rooms = {}, things = {};
    keys(base.rooms).forEach(function (id) { var x = rect(base.rooms[id]); if (x) rooms[id] = x; });
    keys(base.things).forEach(function (k) { var x = spot(base.things[k]); if (x) things[k] = x; });
    handing = true; H.took(Object.assign({}, H.plan, { rev: base.rev, guess: false, floors: base.floors, rooms: rooms, things: things })); handing = false;
  }

  /* === saving ========================================================================================================= */
  function state(name) {                         /* saved, saving, lost, full */
    trouble = name === "lost" || name === "full" ? name : "";
    R.text(f["edit-saved"], words[name]); f["edit-saved"].className = "rd-edit-saved" + (trouble ? " is-bad" : "");
  }
  function soon(ms) { clearTimeout(timer); timer = setTimeout(save, ms === undefined ? OFTEN : ms); }
  function failed(a) {                           /* true: it is tried again; false: the box does not want it */
    if (!a.lost && !/could not be saved/i.test(a.words)) return false;
    state(a.lost ? "lost" : "full"); soon(AGAIN);
    if (!edits()) H.say(words[a.lost ? "lost" : "full"], save, true);
    return true;
  }
  function refused(a) {                          /* it goes back to what the box has, and says why */
    H.say(a.words); S = clone(base); undo = []; redo = []; careful = false; state("saved"); if (edits()) draw();
  }
  function pick(all, some) { var out = {}; some.forEach(function (k) { out[k] = all[k]; }); return out; }
  function save() {
    var d, k, args, rooms = {}, things = {}, some, back;
    clearTimeout(timer);
    if (flying || !base || !S) return;
    d = diff(base, S);
    if (!d) { careful = false; state("saved"); H.hush(save); return; }                  /* "Not saved yet" is not true any more */
    if (!trouble) state("saving");
    k = keys(d["in"])[0];
    if (k) { stands(k, d["in"][k], k === "box" && carries); return; }
    args = { rev: base.rev };
    if (base.none) {                             /* the first plan carries all floors and rooms */
      keys(S.rooms).forEach(function (id) { rooms[id] = rect(S.rooms[id]); });
      keys(S.things).forEach(function (t) { if (spot(S.things[t]) && !S.things[t].waits) things[t] = spot(S.things[t]); });
    } else { rooms = d.rooms; things = d.things; }
    if (d.floors || base.none) args.floors = clone(S.floors);
    if (keys(rooms).length) args.rooms = rooms;
    some = keys(things).slice(0, PART); if (some.length) args.things = pick(things, some);
    back = careful; careful = false;             /* an undo that comes while this one is on its way counts for the next */
    if (back && !base.none) {                    /* an undo: only where what this page has set still stands */
      args.was = {};
      if (args.floors) args.was.floors = clone(base.floors);
      if (args.rooms) { args.was.rooms = {}; keys(args.rooms).forEach(function (id) { args.was.rooms[id] = rect(base.rooms[id]); }); }
      if (args.things) { args.was.things = {}; some.forEach(function (t) { args.was.things[t] = spot(base.things[t]); }); }
    }
    flying = true;
    R.ask("motion", "plan_put", args, true).then(function (a) {
      var late;
      flying = false; views = 0;
      if (!a.ok) {
        careful = careful || back;
        if (a.data.other && missed(a.data, args.rooms)) { if (edits()) draw(); save(); }
        else if (a.data.other) { taken(a.data); hand(); refused(a); }               /* somebody else changed the same: theirs stays */
        else if (!failed(a)) refused(a);
        return;
      }
      trouble = "";
      apply(base, { floors: args.floors || null, rooms: args.rooms || {}, things: args.things || {}, "in": {} });
      if (a.data.other) { late = diff(base, S); taken(a.data); S = clone(base); if (late) apply(S, late); H.say(words.both); if (edits()) draw(); }
      else { base.rev = a.data.rev; base.none = false; }
      hand(); save();
    });
  }
  /* In which room something stands. For the box: carried, or was the room wrong? */
  function stands(k, id, carried) {
    var box = k === "box", args = box ? { id: id, carried: carried } : { key: k, id: id, was: base.things[k] ? base.things[k].room : "" };
    flying = true;
    R.ask("motion", box ? "box_room" : "room", args, true).then(function (a) {
      flying = false; views = 0;
      if (box && (a.ok || !a.lost)) carries = false;
      if (a.ok) { trouble = ""; if (base.things[k]) { base.things[k].room = id; base.things[k].uv = null; } if (carried) H.say(a.words); hand(); save(); }
      else if (!failed(a)) { if (base.things[k]) { S.things[k].room = base.things[k].room; S.things[k].uv = clone(base.things[k].uv); } H.say(a.words); if (edits()) draw(); save(); }
    });
  }

  /* === changing ========================================================================================================= */
  function tell(id) {                            /* a room in words, for the ear and for the message */
    var r = S.rooms[id], by = D.beside(S, id).map(function (o) { return S.rooms[o].name; });
    return !r.at ? fill("off_plan", { name: r.name }) : by.length ? fill("touches", { name: r.name, rooms: by.join(", ") }) : fill("alone", { name: r.name });
  }
  function stood(k) { var t = S.things[k]; return t.room ? fill("stands", { name: t.name, room: S.rooms[t.room].name }) : fill("nowhere", { name: t.name }); }
  function change(says, what, loud) {            /* everything goes through here: it can be taken back, is told and saved. What one sees anyway is told to the ear alone */
    var before = clone(S), forth;
    what();
    forth = diff(before, S);
    if (!forth) { draw(); return false; }
    undo.push({ back: diff(S, before), forth: forth }); if (undo.length > STEPS) undo.shift(); redo = [];
    draw(); says = typeof says === "function" ? says() : says; if (loud) H.say(says); else R.text(f["edit-told"], says); soon();
    return true;
  }
  /* A step is taken back only where everything still stands as it has left it: what somebody did to the same thing on another page, and
     what this page has already taken over from there, stays */
  function stands_as(d) { var now = clone(S); apply(now, d); return !diff(S, now); }
  function step(from, to, way, says) {
    var x = from.pop();
    if (!x) return;
    if (!stands_as(x[way === "back" ? "forth" : "back"])) { unask(); draw(); H.say(words.changed); return; }
    to.push(x); unask(); apply(S, x[way]); careful = true;
    x = S.rooms[S.things[V.sel] ? S.things[V.sel].room : V.sel]; if (!x || !x.at) V.sel = "";                       /* what is not on the plan any more is not chosen either */
    if (!S.floors.some(function (q) { return q[0] === V.floor; })) V.floor = S.floors[0][0];
    draw(); R.text(f["edit-told"], says); soon();
  }
  function round(n) { return Math.max(0, Math.min(1, Math.round(1000 * n) / 1000)); }
  function drop(k, X, Y) {                       /* a thing is where the finger is, if a room is there */
    var p = H.house.picture.steps(X, Y), r = D.under(S, V.floor, p[0], p[1]), a;
    if (!r) return false;
    a = S.rooms[r].at; S.things[k].room = r; S.things[k].uv = [round((p[0] - a[0]) / a[2]), round((p[1] - a[1]) / a[3])];
    return true;
  }
  /* The box in another room: only the owner knows whether it was carried there or the room was wrong all the time */
  function moved(k, what) {
    var before = clone(S.things[k]);
    if (k !== "box" || !before.room) return change(function () { return stood(k); }, what);
    what();
    if (S.things.box.room === before.room) { var now = S.things.box; S.things.box = before; return change(function () { return stood(k); }, function () { S.things.box = now; }); }
    S.things.box.waits = true;
    function put_(carried) {
      var now = S.things.box;
      delete now.waits; S.things.box = before; question = null;
      carries = carried; change(function () { return stood("box"); }, function () { S.things.box = now; });
    }
    ask(words.box_ask, words.carried, words.wrong, function () { put_(true); }, function () { put_(false); }, function () { S.things.box = before; });
    draw(); return true;
  }
  function nudge(id, by, size) {
    if (S.rooms[id]) change(function () { return tell(id) + (size ? " " + fill("steps", { w: S.rooms[id].at[2], h: S.rooms[id].at[3] }) : ""); }, function () { var a = S.rooms[id].at; S.rooms[id].at = D.clamp(size ? [a[0], a[1], a[2] + by[0], a[3] + by[1]] : [a[0] + by[0], a[1] + by[1], a[2], a[3]]); });
    else if (S.things[id] && S.things[id].room) moved(id, function () {
      var p = D.places(S, V.floor)[id], x, y, r, a;
      if (!p) return;
      x = p[0] + .5 * by[0]; y = p[1] + .5 * by[1]; r = D.under(S, V.floor, x, y); if (!r) return;
      a = S.rooms[r].at; S.things[id].room = r; S.things[id].uv = [round((x - a[0]) / a[2]), round((y - a[1]) / a[3])];
    });
  }
  function off(id) {                             /* a room leaves the plan and stays a room; a device leaves its room */
    if (S.rooms[id]) change(fill("taken_off", { name: S.rooms[id].name }), function () { S.rooms[id].at = null; });
    else if (id !== "box") change(function () { return stood(id); }, function () { S.things[id].room = ""; S.things[id].uv = null; });
    else { H.say(words.box_room); return; }
    V.sel = ""; draw();
  }
  function unask() { var q = question; question = null; if (q && q.never) q.never(); }                    /* not answered: as if nothing had been done */
  function choose(id) { unask(); V.sel = id; V.carry = ""; V.open = ""; draw(); }
  function let_go() { unask(); V.sel = V.carry = V.open = ""; draw(); }
  function ask(text, yes, no, act, other, never, red) { question = { text: text, yes: yes, no: no, act: act, other: other, never: never, red: red }; V.sel = V.carry = V.open = ""; }

  /* === rooms and floors that are new, renamed or gone: orders of their own ================================================ */
  function add(name, at) {                       /* at: [x, y] in steps, where it was let go; else a free place beside the others */
    return R.ask("motion", "room_add", { name: name }, true).then(function (a) {
      var id = a.data.id;
      views = 0;
      if (!a.ok || !id) { H.say(a.words); return ""; }
      if (!S.rooms[id]) S.rooms[id] = { name: name, floor: V.floor, at: null };
      if (!base.rooms[id]) base.rooms[id] = clone(S.rooms[id]);
      S.rooms[id].name = base.rooms[id].name = name;
      lay(id, at);
      return id;
    });
  }
  function lay(id, at) {
    change(function () { return tell(id); }, function () {
      var s;
      if (!at) { D.put(S, id, V.floor); return; }
      s = D.sizeOf(S, id); S.rooms[id].floor = V.floor; S.rooms[id].at = D.clamp([Math.round(at[0] - s[0] / 2), Math.round(at[1] - s[1] / 2), s[0], s[1]]); D.glue(S, id);
    });
  }
  function rename(id, name) {
    var before = S.rooms[id].name;
    function called(n) { S.rooms[id].name = n; if (base.rooms[id]) base.rooms[id].name = n; views = 0; draw(); }
    if (!name || name === before) { V.open = ""; draw(); return; }
    H.order("room_name", { id: id, name: name, was: before }, function () { H.order("room_name", { id: id, name: before, was: name }).then(function (a) { if (a.ok && S) called(before); }); }).then(function (a) {
      if (a.ok) { V.open = ""; called(name); } else if (a.data.join) H.say(a.words);
    });
  }
  function gone(id, sure) {
    var name = S.rooms[id].name;
    H.order("room_gone", { id: id, sure: sure }, function () { H.order("room_back", { id: id }).then(function () { views = 0; }); }).then(function (a) {
      if (a.data.ask) { ask(a.data.ask, fill("gone_yes", { name: name }), words.keep, function () { question = null; gone(id, true); }, let_go, null, true); draw(); return; }
      if (!a.ok) return;
      [S, base].forEach(function (P) { delete P.rooms[id]; keys(P.things).forEach(function (k) { if (P.things[k].room === id) { P.things[k].room = ""; P.things[k].uv = null; } }); });
      undo = []; redo = []; views = 0; let_go();
    });
  }
  function floors(what, says, loud) { change(says, function () { var all = clone(S.floors); S.floors = what(all) || all; }, loud); }
  function floor(name) {                         /* a new one, above the others; a basement below them */
    var i = 1, low = /basement|cellar/i.test(name);
    while (S.floors.some(function (q) { return q[0] === "f" + i; })) i += 1;
    floors(function (all) { if (low) all.unshift(["f" + i, name]); else all.push(["f" + i, name]); }, words.new_floor, true);
    V.floor = "f" + i; V.open = ""; V.zoom = 1; V.pan = [0, 0]; draw();
  }

  /* === the picture while it is edited ======================================================================================== */
  function field() {
    var box = f.house.getBoundingClientRect(), bar = f["edit-bar"].getBoundingClientRect(), tray = f["edit-tray"].getBoundingClientRect(), sel = f["edit-sel"].hidden ? 0 : f["edit-sel"].getBoundingClientRect().height, top = bar.bottom - box.top + (phone() ? 14 : 22), low = box.bottom - tray.top + 14;
    low += Math.min(Math.max(66, sel + 10), Math.max(66, .34 * box.height));                          /* the bar of what is chosen lies there and never on a room */
    return [14, top, Math.max(80, box.width - 28), Math.max(110, box.height - top - low)];
  }
  /* As long as nothing lies on the plan there is nothing to drag: the rooms wait in the tray below */
  function hint() {
    var h = f["edit-hint"], lies = keys(S.rooms).some(function (id) { return S.rooms[id].at; });
    if (!h.dataset.then) h.dataset.then = h.textContent;
    R.text(h, lies ? h.dataset.then : h.dataset.first);
  }
  function draw(still) {
    var i, box;
    if (!edits()) return;
    bar(); tray(); pills(); menu(); hint(); show(f["edit-hint"], !V.list && !undo.length && !redo.length && f["edit-sel"].hidden && keys(S.rooms).length); show(f["edit-aslist"], V.list); if (V.list && me.list) me.list(f["edit-aslist"]);
    if (V.list) f.house.setAttribute("hidden", ""); else f.house.removeAttribute("hidden");
    if (V.list) return;
    i = S.floors.map(function (q) { return q[0]; }).indexOf(V.floor); box = f.house.getBoundingClientRect(); V.size = [Math.round(box.width), Math.round(box.height)];
    H.house.picture.draw(S, { floor: V.floor, field: still ? [0, 0, 1, 1] : field(), still: still === true, edit: true, below: i > 0 ? S.floors[i - 1][0] : "", zoom: V.zoom, pan: V.pan, sel: V.sel, finger: phone(), few: false,
                              told: function (id) { return tell(id) + " " + fill("steps", { w: S.rooms[id].at[2], h: S.rooms[id].at[3] }); } });
    H.house.picture.paint({ pick: !!V.carry });
  }
  function drawing() { if (!frame) frame = window.requestAnimationFrame(function () { frame = 0; if (hold && hold.far) draw(true); }); }

  /* --- the bar of what is chosen ------------------------------------------------------------------------------------------------ */
  function bar() {
    var b = f["edit-sel"], id = V.sel, r = S.rooms[id], t = S.things[id], c = S.things[V.carry], o = V.open, q = question, form = o === "new" || o === "floor" || o === "name" || o === "floor-name", part;
    show(b, !V.list && (q || id || V.carry || o)); if (b.hidden) return;
    b.className = "rd-sel" + (c || form || q ? " is-asking" : t ? " is-thing" : "") + (o === "arrows" ? " has-arrows" : "");
    show(f["edit-q"], q); if (q) { part = H.halves(q.text); R.text(f["edit-q-say"], part[0]); R.text(f["edit-q-then"], part[1]); R.text(f["edit-q-yes"], q.yes); R.text(f["edit-q-no"], q.no); f["edit-q"].className = "rd-ask" + (q.red ? " is-gone" : ""); f["edit-q-yes"].className = "btn" + (q.red ? " danger" : ""); }
    R.text(f["sel-name"], q ? "" : o === "new" ? words.which : o === "floor" ? words.floor_name : o === "here" || o === "floor-name" ? floorName(V.floor) : (c || r || t || { name: "" }).name); show(f["sel-name"], !q);
    show(f["sel-ask"], c); show(f["sel-list"], c && !q); set(f["sel-list"], "aria-expanded", String(o === "rooms"));
    show(f["sel-move"], !q && !c && (r || t) && o !== "name"); show(f["sel-size"], !q && r && o !== "name"); show(f["sel-arrows"], !q && !c && (r || t) && o !== "name"); set(f["sel-arrows"], "aria-expanded", String(o === "arrows"));
    show(f["sel-rename"], !q && r && o !== "name" || o === "here"); show(f["sel-more"], !q && r && o !== "name"); set(f["sel-more"], "aria-expanded", String(o === "more"));
    show(f["sel-room"], !q && t); show(f["sel-out"], !q && t && id !== "box" && t.kind !== "ear"); show(f["sel-close"], !q);
    show(f["sel-form"], form && !q); f["sel-word"].placeholder = o === "new" ? words.own : ""; set(f["sel-word"], "aria-label", o === "new" ? words.new_name : words.floor_name); R.text(f["sel-ok"], o === "new" || o === "floor" ? words.add : words.save);
    extra(o, r, c);
  }
  function plus(b, says) { if (f["edit-plus"].firstElementChild) b.appendChild(f["edit-plus"].firstElementChild.cloneNode(true)); b.appendChild(R.make("span", "", says)); }
  function button(says, act, cls) { var b = R.make("button", cls || "", says); b.type = "button"; b.addEventListener("click", act); return b; }
  function extra(o, r, c) {
    var into = f["sel-extra"], all = [], i, have, is;
    if (o === "rooms" && c) keys(S.rooms).forEach(function (id) { all.push([S.rooms[id].name, function () { var k = V.carry; V.carry = ""; V.open = ""; moved(k, function () { S.things[k].room = id; S.things[k].uv = null; }); if (!question) { if (S.rooms[id].at) V.floor = S.rooms[id].floor; V.sel = k; } draw(); }, "rd-at"]); });
    if (o === "new") { have = keys(S.rooms).map(function (id) { return S.rooms[id].name.toLowerCase(); }); ready().forEach(function (n) { if (have.indexOf(n.toLowerCase()) < 0) all.push([n, function () { add(n); }, "rd-at"]); }); }
    if (o === "floor") { have = S.floors.map(function (q) { return q[1].toLowerCase(); }); words.floors_ready.forEach(function (n) { if (have.indexOf(n.toLowerCase()) < 0) all.push([n, function () { floor(n); }, "rd-at"]); }); }
    if (o === "more" && r) {
      S.floors.forEach(function (q) { if (q[0] !== r.floor) all.push([fill("to", { floor: q[1] }), function () { var id = V.sel; change(fill("moved", { name: r.name, floor: q[1] }), function () { D.put(S, id, q[0]); }); V.floor = q[0]; V.open = ""; draw(); }]); });
      all.push([words.off, function () { off(V.sel); }], [words.gone, function () { gone(V.sel, false); }, "is-gone"]);
    }
    if (o === "here") {
      i = S.floors.map(function (q) { return q[0]; }).indexOf(V.floor);
      if (i < S.floors.length - 1) all.push([words.up, function () { floors(function (x) { x.splice(i + 1, 0, x.splice(i, 1)[0]); }, words.redone); }]);
      if (i > 0) all.push([words.down, function () { floors(function (x) { x.splice(i - 1, 0, x.splice(i, 1)[0]); }, words.redone); }]);
      if (S.floors.length > 1 && !D.on(S, V.floor).length) all.push([words.drop, function () { var now = V.floor; V.open = ""; V.floor = S.floors[i ? i - 1 : 1][0]; floors(function (x) { return x.filter(function (q) { return q[0] !== now; }); }, words.dropped); }]);
    }
    is = JSON.stringify([o, V.sel, V.floor, all.map(function (x) { return x[0]; })]); show(into, all.length);
    if (into.dataset.is === is) return;
    var held = into.contains(document.activeElement);
    into.dataset.is = is; R.clear(into); all.forEach(function (x) { into.appendChild(button(x[0], x[1], x[2])); });
    if (held && into.firstChild) into.firstChild.focus({ preventScroll: true });
  }
  function ready() { var r = v.rooms && Array.isArray(v.rooms.ready) ? v.rooms.ready : []; return r.length ? r : words.rooms_ready; }
  function opened(name) { V.open = V.open === name ? "" : name; draw(); }
  function typed() {
    var name = f["sel-word"].value.trim().replace(/\s+/g, " "), o = V.open;
    if (!name) { f["sel-word"].focus({ preventScroll: true }); return; }
    if (o === "name") { rename(V.sel, name); return; }
    f["sel-word"].value = "";
    if (o === "new") add(name); else if (o === "floor") floor(name.slice(0, 24));
    else { floors(function (all) { all.forEach(function (q) { if (q[0] === V.floor) q[1] = name.slice(0, 24); }); }, fill("called", { name: name.slice(0, 24) })); V.open = "here"; draw(); }
  }

  /* --- the tray: what is not on the plan yet --------------------------------------------------------------------------------------- */
  function chip(kind, id) {
    var x = kind === "room" ? S.rooms[id] : S.things[id], c = button("", function () {
      if (c.pulled) return;
      if (kind === "room") { lay(id); choose(id); } else { unask(); V.carry = V.carry === id ? "" : id; V.sel = V.open = ""; draw(); }
    }, "rd-chip k-" + (kind === "room" ? "room" : x.none ? "none" : x.kind)), from = null, ghost = null;
    c.appendChild(R.make("i")); c.appendChild(R.make("span", "", x.name)); c.setAttribute("data-" + (kind === "room" ? "off" : "thing"), id); if (kind !== "room") c.setAttribute("aria-pressed", String(V.carry === id));
    c.addEventListener("pointerdown", function (e) { from = e.button > 0 ? null : [e.clientX, e.clientY]; c.pulled = false; try { c.setPointerCapture(e.pointerId); } catch (x_) { /* it has gone */ } });
    c.addEventListener("pointermove", function (e) {                                     /* pulled out of the tray: it hangs on the finger until it is let go on the plan */
      if (!from || !ghost && Math.hypot(e.clientX - from[0], e.clientY - from[1]) < 12) return;
      if (!ghost) { pulled = true; ghost = R.make("span", "rd-pulled rd-chip " + c.className.replace("rd-chip", "")); ghost.appendChild(R.make("i")); ghost.appendChild(R.make("span", "", x.name)); el.appendChild(ghost); c.pulled = true; }
      ghost.style.left = e.clientX + "px"; ghost.style.top = e.clientY + "px";
    });
    function end(e) {
      var r = f.house.getBoundingClientRect(), was = ghost, p;
      from = null; if (ghost) { el.removeChild(ghost); pulled = false; } ghost = null; setTimeout(function () { c.pulled = false; }, 60);
      if (!was || !edits()) return;
      if (!(kind === "room" ? S.rooms : S.things)[id] || e.type !== "pointerup" || e.clientY > f["edit-tray"].getBoundingClientRect().top || e.clientY < f["edit-bar"].getBoundingClientRect().bottom) { draw(); return; }
      p = H.house.picture.steps(e.clientX - r.left, e.clientY - r.top); V.carry = "";
      if (kind === "room") { lay(id, p); choose(id); return; }
      if (!D.under(S, V.floor, p[0], p[1])) { H.say(words.over); draw(); return; }
      moved(id, function () { drop(id, e.clientX - r.left, e.clientY - r.top); }); if (!question) V.sel = id; draw();
    }
    c.addEventListener("pointerup", end); c.addEventListener("pointercancel", end);
    return c;
  }
  function tray() {
    var t = f["edit-tray"], rooms = keys(S.rooms).filter(function (id) { return !S.rooms[id].at; }), all = keys(S.things), loose = all.filter(function (k) { return !S.things[k].room; }), lost = all.filter(function (k) { var r = S.rooms[S.things[k].room]; return r && !r.at; }).length, is, held, b;
    show(t, !V.list); if (V.list || pulled) return;                                      /* made anew it would lose what hangs on the finger */
    is = JSON.stringify([rooms.map(function (id) { return S.rooms[id].name; }), loose.map(function (k) { return [S.things[k].name, S.things[k].kind, S.things[k].none]; }), lost, V.carry, V.all, V.open === "new"]);
    if (t.dataset.is === is) return;
    held = t.contains(document.activeElement) ? document.activeElement.textContent : ""; t.dataset.is = is; R.clear(t);
    function part(title, chips) { var s = R.make("section"); s.appendChild(R.make("h2", "", title)); chips.forEach(function (c) { s.appendChild(c); }); t.appendChild(s); }
    b = button("", function () { unask(); V.sel = V.carry = ""; opened("new"); }, "rd-chip is-add"); b.setAttribute("data-new", ""); b.setAttribute("aria-expanded", String(V.open === "new")); plus(b, words["new"]);
    part(words.rooms, rooms.map(function (id) { return chip("room", id); }).concat(rooms.length > 1 ? [button(words.every, every, "rd-chip is-add")] : [], [b]));
    if (loose.length) part(words.loose, loose.slice(0, V.all ? 200 : EIGHT).map(function (k) { return chip("thing", k); }).concat(loose.length > EIGHT && !V.all ? [button(fill("all", { n: loose.length }), function () { V.all = true; draw(); }, "rd-chip is-add")] : []));
    if (lost) t.appendChild(R.make("span", "rd-tray-say", lost === 1 ? words.lost_1 : fill("lost_n", { n: lost })));
    if (held) R.each(t.querySelectorAll("button"), function (x) { if (x.textContent === held) x.focus({ preventScroll: true }); });
    held = Math.round(t.getBoundingClientRect().height) + "px"; ["edit-sel", "edit-hint"].forEach(function (n) { f[n].style.setProperty("--low", held); });                  /* so high is what they stand above */
  }
  function every() { layout(false); }
  /* The box lays the rooms out (floor_plan.laid_out): those that are not on the plan, or all of this floor anew. It works
     from the plan that it has, so what is not saved yet goes first */
  function layout(all) {
    if (flying || diff(base, S)) { save(); setTimeout(function () { if (edits() && !trouble) layout(all); }, 300); return; }
    if (!all && base.none) { change(words.laid, function () { keys(S.rooms).forEach(function (id) { if (!S.rooms[id].at) D.put(S, id, V.floor); }); }, true); return; }
    R.ask("motion", "plan_lay", { floor: V.floor, all: all }, true).then(function (a) {
      if (!a.ok || !a.data.rooms) { H.say(a.words); return; }
      V.zoom = 1; V.pan = [0, 0];
      change(words.laid, function () { keys(a.data.rooms).forEach(function (id) { var r = a.data.rooms[id]; if (S.rooms[id] && Array.isArray(r) && r.length === 5) { S.rooms[id].floor = r[0]; S.rooms[id].at = r.slice(1); } }); }, true);
    });
  }

  /* --- floors, and the menu ------------------------------------------------------------------------------------------------------------ */
  function pills() {
    var into = f["edit-floors"], is = JSON.stringify([S.floors, V.floor, V.open === "floor", V.open === "here"]), held;
    if (into.dataset.is === is) return;
    held = into.contains(document.activeElement); into.dataset.is = is; R.clear(into);
    S.floors.slice().reverse().forEach(function (q) {                                    /* the highest first, as in a house */
      var now = q[0] === V.floor, b = button(q[1], function () { unask(); if (now) { V.sel = V.carry = ""; opened("here"); return; } V.floor = q[0]; V.sel = V.open = ""; V.zoom = 1; V.pan = [0, 0]; draw(); }, "rd-tab");
      b.setAttribute("aria-pressed", String(now)); if (now) b.setAttribute("aria-expanded", String(V.open === "here" || V.open === "floor-name")); into.appendChild(b); if (now && held) b.focus({ preventScroll: true });
    });
    if (S.floors.length >= 6) return;
    var add_ = button("", function () { unask(); V.sel = V.carry = ""; opened("floor"); if (V.open) f["sel-word"].focus({ preventScroll: true }); }, "rd-tab");
    add_.setAttribute("aria-label", words.new_floor_go); add_.setAttribute("aria-expanded", String(V.open === "floor")); plus(add_, words.floor); into.appendChild(add_);
  }
  function menu() {
    f["edit-undo"].disabled = !undo.length; f["edit-redo"].disabled = !redo.length; R.text(f["edit-list"], V.list ? words.picture : words.list);
    f["edit-before"].disabled = !(H.plan && H.plan.back); show(f["edit-forth"], H.plan && H.plan.after === true); f["edit-lay"].disabled = V.list || D.on(S, V.floor).length < 1;
  }
  function unfold(yes) { show(f["edit-menu"], yes); set(f["edit-more"], "aria-expanded", String(!!yes)); }
  function before(forth) {                       /* the plan as it was before this sitting, and back again */
    if (flying || diff(base, S)) { save(); setTimeout(function () { if (edits() && !trouble) before(forth); }, 300); return; }
    R.ask("motion", "plan_back", forth ? { rev: base.rev, forth: true } : { rev: base.rev }, true).then(function (a) {
      views = 0;
      if (a.data.rooms) { taken(a.data); H.took(a.data); S = clone(base); undo = []; redo = []; V.sel = V.open = ""; if (!S.floors.some(function (q) { return q[0] === V.floor; })) V.floor = S.floors[0][0]; draw(); }
      if (!a.ok) { H.say(a.words); return; }
      if (forth) H.say(words.undone); else { H.say(words.before, function () { before(true); }); R.text(f["said-undo"], words.forth); }
    });
  }

  /* === the hand: a mouse, a finger and a pen are the same ================================================================================= */
  function where(e) { var r = f.house.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; }
  function down(e) {
    var p = where(e), at, two;
    if (!edits() || V.list) return;
    fingers[e.pointerId] = p; dragged = false; two = keys(fingers);
    if (two.length === 2) { let_be(); two = two.map(function (k) { return fingers[k]; }); pinch = { d: Math.hypot(two[0][0] - two[1][0], two[0][1] - two[1][1]) || 1, zoom: V.zoom, pan: V.pan.slice(), mid: [(two[0][0] + two[1][0]) / 2, (two[0][1] + two[1][1]) / 2] }; return; }
    if (e.button > 0 || two.length > 1) return;
    at = H.house.picture.hit(p[0], p[1], e.pointerType === "mouse" ? 18 : 26);
    hold = { pointer: e.pointerId, from: p, far: false, kind: V.carry ? "ground" : at.kind, id: at.id, corner: at.corner, before: clone(S), pan: V.pan.slice(), needs: e.pointerType === "mouse" ? NEAR : FINGER, at: at.kind === "room" || at.kind === "size" ? S.rooms[at.id].at.slice() : null, is: "" };
    try { f.house.setPointerCapture(e.pointerId); } catch (x) { /* it has gone */ }
  }
  function move(e) {
    var p = where(e), two, dx, dy, a, k, x, y, W, Q;
    if (fingers[e.pointerId]) fingers[e.pointerId] = p;
    if (pinch) {
      two = keys(fingers).map(function (n) { return fingers[n]; }); if (two.length < 2) return;
      V.zoom = Math.max(LEAST, Math.min(MOST, pinch.zoom * Math.hypot(two[0][0] - two[1][0], two[0][1] - two[1][1]) / pinch.d));
      V.pan = [pinch.pan[0] + (two[0][0] + two[1][0]) / 2 - pinch.mid[0], pinch.pan[1] + (two[0][1] + two[1][1]) / 2 - pinch.mid[1]]; draw(); return;
    }
    if (!hold || e.pointerId !== hold.pointer) return;
    dx = p[0] - hold.from[0]; dy = p[1] - hold.from[1];
    if (!hold.far && Math.hypot(dx, dy) < hold.needs) return;                            /* a drag begins after some pixels, so a tap never moves anything */
    if (!hold.far) { hold.far = dragged = true; V.open = ""; if (hold.kind !== "ground") { unask(); V.sel = hold.id; } }
    if (hold.kind === "ground") { V.pan = [hold.pan[0] + dx, hold.pan[1] + dy]; draw(); return; }
    k = H.house.picture.k; x = Math.round(dx / k); y = Math.round(dy / k); a = hold.at;
    if (hold.kind === "room") S.rooms[hold.id].at = D.clamp([a[0] + x, a[1] + y, a[2], a[3]]);
    if (hold.kind === "size") {
      W = Math.max(D.LEAST, Math.min(D.MOST, hold.corner[0] === "1" ? a[2] + x : a[2] - x)); Q = Math.max(D.LEAST, Math.min(D.MOST, hold.corner[1] === "1" ? a[3] + y : a[3] - y));
      S.rooms[hold.id].at = [hold.corner[0] === "1" ? a[0] : a[0] + a[2] - W, hold.corner[1] === "1" ? a[1] : a[1] + a[3] - Q, W, Q];
    }
    if (hold.kind === "thing") drop(hold.id, p[0], p[1]);
    x = JSON.stringify(hold.kind === "thing" ? S.things[hold.id] : S.rooms[hold.id].at); if (x === hold.is) return;
    hold.is = x; drawing();
  }
  function up(e) {
    var h = hold, now;
    delete fingers[e.pointerId];
    if (pinch) { if (!keys(fingers).length) pinch = null; hold = null; return; }
    if (!h || h.pointer !== e.pointerId) return;
    hold = null; if (!h.far || h.kind === "ground") return;
    now = S; S = h.before;
    if (h.kind === "thing") { moved(h.id, function () { S.things[h.id] = now.things[h.id]; }); return; }
    change(function () { return tell(h.id); }, function () { S.rooms[h.id].at = now.rooms[h.id].at; if (h.kind === "room") D.glue(S, h.id); });
  }
  function let_be() { if (hold && hold.far && hold.kind !== "ground") S = hold.before; hold = null; }
  function cancel(e) { delete fingers[e.pointerId]; if (!keys(fingers).length) pinch = null; let_be(); draw(); }
  function wheel(e) {
    var p = where(e), at, to;
    if (!edits() || V.list) return;
    e.preventDefault(); at = H.house.picture.steps(p[0], p[1]); V.zoom = Math.max(LEAST, Math.min(MOST, V.zoom * (e.deltaY < 0 ? 1.15 : .87))); draw();
    to = H.house.picture.px(at[0], at[1]); V.pan = [V.pan[0] + p[0] - to[0], V.pan[1] + p[1] - to[1]]; draw();           /* what is under the mouse stays there */
  }
  function named(e) {
    var out = { kind: "ground", id: "" };
    ["handle", "thing", "room"].some(function (kind) { var g = e.target && e.target.closest && e.target.closest("[data-" + kind + "]"); if (g) out = kind === "handle" ? { kind: "room", id: V.sel } : { kind: kind, id: g.getAttribute("data-" + kind) }; return !!g; });
    return out;
  }
  function tap(at, p) {                          /* p: pixels, where it was; none: by a key */
    var c = V.carry;
    if (at.kind === "size") at = { kind: "room", id: at.id };
    if (c) {                                     /* something was taken from the tray: this is where it goes */
      if (at.kind === "ground") { V.carry = ""; draw(); return; }
      V.carry = ""; V.open = "";
      moved(c, function () { if (!p || !drop(c, p[0], p[1])) { S.things[c].room = at.kind === "room" ? at.id : S.things[at.id].room; S.things[c].uv = null; } });
      if (!question) V.sel = c;
      draw(); return;
    }
    if (question) let_go();
    choose(at.kind === "ground" || V.sel === at.id ? "" : at.id);
  }
  function clicked(e) {
    var p = where(e);
    if (!edits() || V.list || dragged) { dragged = false; return; }
    if (e.detail) tap(H.house.picture.hit(p[0], p[1], phone() ? 26 : 18), p); else tap(named(e), null);
  }
  function key(e) {
    var at, by = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[e.key];
    if (!edits() || V.list) return;
    at = named(e); if (at.kind === "ground") return;
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); tap(at, null); }
    else if (by) { e.preventDefault(); if (V.sel !== at.id) { V.sel = at.id; V.open = ""; } nudge(at.id, by, e.shiftKey && at.kind === "room"); }
    else if (e.key === "Delete" || e.key === "Backspace") { e.preventDefault(); off(at.id); }
  }
  function keys_(e) {                            /* of the whole mode: Escape lets go and never leaves it; undo and redo */
    var z = (e.ctrlKey || e.metaKey) && String(e.key).toLowerCase(), types = e.target && /^(input|select|textarea)$/i.test(e.target.tagName || "");
    if (!edits()) return;
    if (e.key === "Escape") {
      e.preventDefault();
      if (!f["edit-menu"].hidden) { unfold(false); f["edit-more"].focus({ preventScroll: true }); }
      else if (hold) { let_be(); draw(); }
      else if (question || V.sel || V.carry || V.open) { let_go(); if (types) f["edit-done"].focus({ preventScroll: true }); }
      else if (el.dataset.view && f["drawer-close"]) f["drawer-close"].click();
      return;
    }
    if (types) return;
    if (z === "z" && !e.shiftKey) { e.preventDefault(); step(undo, redo, "back", words.undone); } else if (z === "y" || z === "z") { e.preventDefault(); step(redo, undo, "forth", words.redone); }
  }

  /* === in and out ============================================================================================================================ */
  function enter(id) {                           /* id: this room is chosen at once */
    if (edits()) { if (id) choose(id); return; }
    if (!H.plan) { H.say(words.wait); return; }
    if (!flying && !(base && S && diff(base, S))) { base = take(); S = clone(base); }                  /* else what was not saved yet is still here */
    V = { floor: "", zoom: 1, pan: [0, 0], sel: "", carry: "", open: "", list: false, all: false }; undo = []; redo = []; question = null; careful = false; views = 0;
    V.floor = id && S.rooms[id] && S.rooms[id].at ? S.rooms[id].floor : H.house.floor() && S.floors.some(function (q) { return q[0] === H.house.floor(); }) ? H.house.floor() : S.floors[0][0];
    el.dataset.mode = "edit"; show(f["edit-bar"], true); unfold(false); state("saved");
    el.dispatchEvent(new CustomEvent("mode")); window.RadarSteps.over("edit", function () { leave(true); }, true);
    if (id && S.rooms[id]) { if (!S.rooms[id].at) lay(id); V.sel = id; } else if (!keys(S.rooms).length) V.open = "new";
    draw(); f["edit-done"].focus({ preventScroll: true });
  }
  function leave(told) {                         /* told: the back gesture has done it */
    if (!edits()) return;
    let_be(); unask();
    save(); el.dataset.mode = "";
    ["edit-bar", "edit-hint", "edit-sel", "edit-tray", "edit-aslist", "edit-menu"].forEach(function (n) { show(f[n], false); }); f.house.removeAttribute("hidden");
    if (trouble) H.say(words[trouble], save, true); else H.hush();
    if (told !== true) window.RadarSteps.done("edit");
    el.dispatchEvent(new CustomEvent("mode")); H.house.draw();
    if (!f["house-edit"].hidden) f["house-edit"].focus({ preventScroll: true });
  }
  /* Somebody else has changed something, here or on another page: it is taken over as soon as nothing of this page waits. A view that
     is as old as an own change says nothing, so two of them have to come after it, and the plan that belongs to the newest */
  function follow() {
    var now;
    if (!edits() || !H.plan || handing || flying || hold || pinch || question || views < 2 || trouble || diff(base, S) || H.plan.rev !== (v.plan || {}).rev || !H.fresh()) return;
    now = take(); if (same(now, base)) return;
    base = now; S = clone(base);
    if (!S.floors.some(function (q) { return q[0] === V.floor; })) V.floor = S.floors[0][0];
    if (V.sel && !S.rooms[V.sel] && !S.things[V.sel]) { V.sel = ""; if (/^(name|more|arrows)$/.test(V.open)) V.open = ""; }                  /* somebody has deleted it: no field for its name either */
    if (V.carry && !S.things[V.carry]) V.carry = "";
    draw();
  }

  me = window.RadarEdit = {                      /* for house-list.js */
    plan: function () { return S; }, floor: function () { return V.floor; }, change: change, moved: moved, tell: tell, words: function () { return words; }, add: add, list: null, draw: draw, ask: ask, let_go: let_go,
    reads: function () { undo = []; redo = []; V.sel = V.carry = V.open = ""; V.zoom = 1; V.pan = [0, 0]; V.floor = S.floors[0][0]; }
  };

  R.part("motion", {
    init: function (section) {
      R.each(section.querySelectorAll("[data-mo]"), function (e) { if (/^(edit-.*|sel-.*|house|house-edit|house-top|said-undo|drawer-close)$/.test(e.dataset.mo)) f[e.dataset.mo] = e; });
      if (!f["edit-bar"] || !H.house) return;
      el = section; words = JSON.parse(f["house-top"].dataset.words).edit; H.house.edit = enter;
      function on(name, act) { f[name].addEventListener("click", act); }
      on("house-edit", function () { enter(""); }); on("edit-done", function () { leave(); });
      on("edit-undo", function () { step(undo, redo, "back", words.undone); }); on("edit-redo", function () { step(redo, undo, "forth", words.redone); });
      on("edit-more", function () { unfold(f["edit-menu"].hidden); }); f["edit-menu"].addEventListener("click", function (e) { if (e.target.closest && e.target.closest("button")) unfold(false); });
      on("edit-list", function () { unask(); V.list = !V.list; V.sel = V.carry = V.open = ""; draw(); }); on("edit-lay", function () { layout(true); });
      on("edit-before", function () { before(false); }); on("edit-forth", function () { before(true); });
      R.each(f["sel-move"].querySelectorAll("button"), function (b) { b.addEventListener("click", function () { if (V.sel) nudge(V.sel, b.dataset.by.split(",").map(Number), false); }); });
      R.each(f["sel-size"].querySelectorAll("button"), function (b) { b.addEventListener("click", function () { if (V.sel) nudge(V.sel, b.dataset.by.split(",").map(Number), true); }); });
      on("sel-arrows", function () { opened("arrows"); }); on("sel-more", function () { opened("more"); }); on("sel-list", function () { opened("rooms"); }); on("sel-close", let_go);
      on("sel-rename", function () { var here = V.open === "here"; V.open = here ? "floor-name" : "name"; draw(); f["sel-word"].value = here ? floorName(V.floor) : S.rooms[V.sel].name; f["sel-word"].focus({ preventScroll: true }); if (f["sel-word"].select) f["sel-word"].select(); });
      on("sel-room", function () { V.carry = V.sel; V.sel = V.open = ""; draw(); }); on("sel-out", function () { off(V.sel); });
      f["sel-form"].addEventListener("submit", function (e) { e.preventDefault(); typed(); });
      on("edit-q-yes", function () { if (question) question.act(); }); on("edit-q-no", function () { if (question) question.other(); });
      f.house.addEventListener("pointerdown", down); f.house.addEventListener("pointermove", move); f.house.addEventListener("pointerup", up); f.house.addEventListener("pointercancel", cancel);
      f.house.addEventListener("click", clicked); f.house.addEventListener("keydown", key); f.house.addEventListener("wheel", wheel, { passive: false });
      document.addEventListener("keydown", keys_);                                       /* of the document: a chip that has gone took the focus with it */
      el.addEventListener("pointerdown", function (e) { if (!f["edit-menu"].hidden && !(e.target.closest && e.target.closest(".rd-menu, [data-mo=\"edit-more\"]"))) unfold(false); });
      el.addEventListener("view", function () { if (edits()) setTimeout(function () { draw(); }, 0); });
      document.addEventListener("visibilitychange", function () { if (document.hidden) save(); }); window.addEventListener("resize", function () { if (edits() && !hold) draw(); });
      if (window.ResizeObserver) new window.ResizeObserver(function () { var b = f.house.getBoundingClientRect(); if (edits() && !hold && V.size && !V.list && (Math.round(b.width) !== V.size[0] || Math.round(b.height) !== V.size[1])) draw(); }).observe(f.house);
    },
    view: function (view) { if (!el) return; v = view; views += 1; follow(); if (edits()) menu(); }
  });
})();
