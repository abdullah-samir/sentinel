/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   "Which room" on the page Radar: in which room each device stands, and the walk through the rooms
   with a phone in one hand. Every tap says "I go in here"; afterwards the box examines itself and says how often
   it was right. What counts is decided by the box (core/radio/motion_walk.py). This page may be reloaded, the screen
   may lock: the walk goes on. A tap that did not reach the box is sent again for a while, with how long ago it was. */
(function () {
  "use strict";
  var R = window.Radio;
  if (!R) return;
  var LATE = 14000, AGAIN = 1500, LEAST = 2, MOST = 12;                 /* the box takes a tap that is 15 s old */
  var el, f = {}, words, v = {}, quick = null, open = false, wants = "", busy = false, closed = false;
  var chosen = null, added = [], doors = {}, asked = "", tap = null, flying = false, mine = null, lost = false, awake = null, whose = null, large = false;

  function show(e, yes) { if (e) e.hidden = !yes; }
  function list(x) { return Array.isArray(x) ? x : []; }
  function word(x) { return typeof x === "string" ? x : ""; }
  function fill(text, values) { return text.replace(/\{(\w+)\}/g, function (_, name) { return values[name]; }); }
  function rooms() { return v.rooms && typeof v.rooms === "object" ? v.rooms : {}; }
  function walk() { return rooms().walk && typeof rooms().walk === "object" ? rooms().walk : null; }
  function proof() { return rooms().proof && typeof rooms().proof === "object" ? rooms().proof : null; }
  function runs() { return ["begins", "still", "moving", "unsure", "paused"].indexOf(v.now) >= 0; }
  function points() { return list(v.map && v.map.points).filter(function (p) { return p && typeof p === "object"; }); }
  function same(a, b) { return a.toLowerCase() === b.toLowerCase(); }
  /* P2: the box means a room by its id now, {id, name, ...}; before it was its word. Until this file asks with ids, both are understood */
  function called(x) {
    var r = list(rooms().list).filter(function (r) { return r && r.id === x; })[0];
    return Array.isArray(x) ? x : x && typeof x === "object" ? [word(x.name), "n" in x ? x.n : x.right, x.of] : r ? r.name : word(x);
  }
  function offer() {
    return added.concat(list(rooms().offer || rooms().list && list(rooms().list).map(function (r) { return called(r)[0]; }).concat(list(rooms().ready)) || v.ears && v.ears.offer).filter(word)).filter(function (name, i, all) { return all.findIndex(function (x) { return same(x, name); }) === i; });
  }
  function stage() { return walk() ? "run" : wants !== "choose" && proof() ? "result" : "choose"; }

  /* The room where somebody moves, if the box may name it: then "where" is written large */
  function named() {
    var at = word(v.where);
    return quick && quick.now === "moving" && (rooms().now || offer().some(function (name) { return at.indexOf(name) === 0; })) ? at : "";
  }

  /* --- chips with names of rooms: to choose some of them, or one ------------------------------------------ */
  function chips(into, names, pressed, press) {
    var is = JSON.stringify([names, names.map(pressed)]);
    if (into.dataset.is === is) return;
    var held = into.contains(document.activeElement) ? document.activeElement.textContent : "";
    into.dataset.is = is; R.clear(into);
    names.forEach(function (name) {
      var b = R.make("button", "rd-chip", name);
      b.type = "button"; b.setAttribute("aria-pressed", String(pressed(name)));
      b.addEventListener("click", function () { press(name); });
      into.appendChild(b);
      if (name === held) b.focus({ preventScroll: true });
    });
  }
  function typed(form, field, then) {
    form.addEventListener("submit", function (e) {
      e.preventDefault();
      var name = field.value.trim().replace(/\s+/g, " ");
      if (!name) { field.focus(); return; }
      field.value = ""; then(name);
    });
  }

  /* --- in which room a device stands, or the box, or an extra ear (`ear`: its letter) ------------------------- */
  function where(key, name, ear) {
    whose = { key: key, name: name, ear: ear || "" }; show(f.roomer, true); drawRoomer();
    f.roomer.focus({ preventScroll: true });
  }
  function roomOf(key) {
    if (whose.ear) return word((list(v.ears && v.ears.all).filter(function (e) { return e && e.letter === whose.ear; })[0] || {}).room);
    if (key === "box") return word(rooms().box);
    var p = points().filter(function (p) { return String(p.key) === key; })[0];
    return p ? word(p.room) : "";
  }
  function drawRoomer() {
    if (!whose) return;
    var now = roomOf(whose.key);
    R.text(f["roomer-title"], whose.ear ? whose.name : fill(whose.key === "box" ? words.where_box : words.where, { name: whose.name }));
    chips(f["roomer-chips"], offer(), function (name) { return same(name, now); }, stands);
    show(f["roomer-none"], now && !whose.ear);
  }
  function leave() { whose = null; show(f.roomer, false); }
  function stands(room) {
    var it = whose;
    if (!it) return;
    leave();
    if (it.ear) R.ask("motion", "ears_place", { letter: it.ear, room: room }); else R.ask("motion", "room", { key: it.key, room: room });
  }

  /* --- 1: which rooms --------------------------------------------------------------------------------------- */
  function drawChoose() {
    var names = offer(), n;
    if (!chosen) {                               /* those that somebody has named already */
      chosen = points().map(function (p) { return word(p.room); }).concat(word(rooms().box), list(proof() && proof().rooms).map(function (r) { return word(called(r)[0]); }))
        .filter(function (name, i, all) { return name && all.findIndex(function (x) { return same(x, name); }) === i; }).slice(0, MOST)
        .map(function (name) { return names.filter(function (x) { return same(x, name); })[0] || name; });      /* as it stands on its button */
    }
    n = chosen.length;
    chips(f["walk-rooms"], names, function (name) { return chosen.indexOf(name) >= 0; }, function (name) {
      chosen = chosen.indexOf(name) >= 0 ? chosen.filter(function (x) { return x !== name; }) : chosen.concat(name);
      draw();
    });
    R.text(f["walk-count"], n < LEAST ? words.few : n > MOST ? words.many : fill(words.chosen, { n: n }));
    R.text(f["walk-box"], word(rooms().box) || words.no_room);
    f["walk-go"].disabled = busy || n < LEAST || n > MOST;
  }

  /* --- 2: the walk: one large button for each room ------------------------------------------------------------ */
  function door(name) {
    var b = R.make("button", "rd-door"), dots = R.make("span", "mo-dots"), said = R.make("small");
    b.type = "button"; [1, 2, 3].forEach(function () { dots.appendChild(R.make("i")); });
    [R.make("b", "", name), dots, said].forEach(function (e) { b.appendChild(e); });
    b.addEventListener("click", function () { enter(name); });
    f["walk-doors"].appendChild(b);
    return { b: b, dots: dots, said: said };
  }
  function here() {                              /* what was tapped here, until the box has said it, too */
    if (mine) return mine.room;
    var q = quick && quick.rooms;
    return called(q && typeof q.in === "string" ? q.in : walk() && walk().in);
  }
  function drawRun() {
    var w = walk(), names = list(w.rooms).map(called).filter(Array.isArray), is = JSON.stringify(names.map(function (r) { return r[0]; })), at = here(), any = false;
    if (asked !== is) { asked = is; doors = {}; R.clear(f["walk-doors"]); names.forEach(function (r) { doors[r[0]] = door(String(r[0])); }); f["walk-doors"].classList.toggle("is-many", names.length > 8); }
    names.forEach(function (r) {
      var d = doors[r[0]], n = typeof r[1] === "number" ? r[1] : 0, inside = r[0] === at;
      any = any || n > 0;
      R.each(d.dots.children, function (e, i) { e.className = i < n ? "on" : inside && i === n ? "now" : ""; });
      R.text(d.said, inside ? words.inside : n > 3 ? fill(words.visits, { n: n }) : "");
      d.b.classList.toggle("is-in", inside); d.b.setAttribute("aria-pressed", String(inside));
      d.b.setAttribute("aria-label", r[0] + ", " + fill(n === 1 ? words.visit : words.visits, { n: n }) + (inside ? ", " + words.inside : ""));
    });
    show(f["walk-lost"], lost || tap && Date.now() - tap.at > 3000);
    R.text(f["walk-lost"], lost ? words.lost : words.waits);
    f["walk-back"].disabled = busy || !!tap || flying || !(w.back || mine); f["walk-pause"].disabled = busy || !at;
    f["walk-done"].disabled = busy || !!tap || flying || !any && !at; f["walk-done"].classList.toggle("primary", w.done === true);
    f["walk-stop"].dataset.any = any || at ? "yes" : "";
  }
  /* The tap counts from the moment of the touch, also when the box hears of it later. One after the other, so that
     an older one never overtakes a newer one. */
  function enter(name) {
    if (navigatorOf("vibrate")) window.navigator.vibrate(25);
    tap = { room: name, at: Date.now() }; mine = { room: name }; lost = false;
    draw(); send();
  }
  function send() {
    if (flying || !tap) return;
    var t = tap, ago = Date.now() - t.at;
    if (ago > LATE) { tap = mine = null; lost = true; draw(); return; }
    flying = true;
    R.ask("motion", "walk_in", { room: t.room, ago: Math.round(ago / 100) / 10 }, true).then(function (a) {
      flying = false;
      if (a.lost) { if (tap) setTimeout(send, tap === t ? AGAIN : 0); draw(); return; }
      if (tap !== t) { send(); return; }                                /* another one meanwhile */
      tap = null;
      if (a.ok) { if (mine) mine.until = Date.now() + 4000; } else { mine = null; R.tell(a.words, false); }
      draw();
    });
  }
  function navigatorOf(what) { return window.navigator && typeof window.navigator[what] !== "undefined" && window.navigator[what]; }

  /* --- 3: what came of it --------------------------------------------------------------------------------------- */
  function drawResult() {
    var p = proof(), rows = list(p.rooms).map(called).filter(Array.isArray), is = JSON.stringify(rows);
    R.text(f["walk-right"], p.say); R.text(f["walk-then"], p.then); R.text(f["walk-sure"], p.sure);
    if (f["walk-each"].dataset.is !== is) {
      f["walk-each"].dataset.is = is; R.clear(f["walk-each"]);
      rows.forEach(function (r) { var li = R.make("li"); li.appendChild(R.make("span", "", r[0])); li.appendChild(R.make("b", "", fill(words.each, { r: r[1], n: r[2] }))); f["walk-each"].appendChild(li); });
    }
  }

  function draw() {
    if (!el) return;
    var s = stage(), r = rooms(), w = walk();
    show(f.walk, open && runs()); drawRoomer();
    if (!!named() !== large) { large = !large; f.named.classList.toggle("is-room", large); }      /* the room, in large letters */
    show(f["walk-invite"], runs() && word(r.say) && !open); R.text(f["walk-ask"], word(r.say));
    R.text(f["box-room"], word(r.box) || words.no_room); show(f["box-line"], runs() && v.rooms);
    if (f["exact-rooms"]) R.text(f["exact-rooms"], proof() ? [proof().say, proof().sure || proof().then].filter(word).join(" ") : words.untested);
    if (!open || !runs()) { held(false); return; }
    var on = "mo-guide rd-walk is-" + s;
    if (f.walk.className !== on) f.walk.className = on;
    R.text(f["walk-title"], s === "run" ? here() || words.title.run : words.title[s]);
    R.text(f["walk-say"], s === "run" ? w.say : s === "choose" ? r.gave_up === true ? words.gave_up : words.say : "");
    show(f["walk-choose"], s === "choose"); show(f["walk-doors"], s === "run"); show(f["walk-result"], s === "result");
    [["walk-go", s !== "run"], ["walk-back", s === "run"], ["walk-pause", s === "run"], ["walk-done", s === "run"], ["walk-stop", s === "run"], ["walk-forget", s === "result"], ["walk-close", s !== "run"]]
      .forEach(function (b) { show(f[b[0]], b[1]); f[b[0]].disabled = busy; });
    R.text(f["walk-go"], s === "result" ? words.again : words.go);
    if (s !== "run") show(f["walk-lost"], false);
    if (s === "run") drawRun(); else if (s === "result") drawResult(); else drawChoose();
    held(s === "run");
  }

  /* --- the screen stays on while somebody walks, where the browser lets it ----------------------------------------- */
  function held(yes) {
    if (yes && !awake && !document.hidden && navigatorOf("wakeLock")) {
      awake = "asked";
      window.navigator.wakeLock.request("screen").then(function (lock) { awake = lock; lock.addEventListener("release", function () { awake = null; }); if (!walk()) held(false); }, function () { awake = "never"; });
    } else if (!yes && awake) { if (awake.release) awake.release(); awake = null; }
  }

  /* --- open, begin, end ------------------------------------------------------------------------------------------------ */
  function set(yes) {
    if (open === yes) return;
    open = yes; el.dataset.guide = yes ? "walk" : "";
    if (yes) el.dispatchEvent(new CustomEvent("walk")); else { wants = ""; chosen = null; }
    el.dispatchEvent(new CustomEvent("guide"));
    draw();
    if (yes) { f.walk.focus({ preventScroll: true }); if (f.walk.scrollIntoView && f.walk.getBoundingClientRect().top < 0) f.walk.scrollIntoView({ block: "start" }); }
  }
  function ask(verb, args, then) {
    if (busy) return;
    busy = true; draw();
    R.ask("motion", verb, args || {}).then(function (a) { busy = false; if (then) then(a); draw(); });
  }
  function begin() {
    if (stage() === "result") { wants = "choose"; draw(); return; }
    ask("walk", { rooms: chosen }, function (a) { if (a.ok) { wants = ""; closed = false; tap = mine = null; lost = false; } });
  }
  function stop() {
    if (f["walk-stop"].dataset.any && !window.confirm(words.sure_stop)) return;
    ask("walk_stop", {}, function (a) {
      if (!a.ok) return;
      closed = true; tap = mine = null; lost = false; wants = "choose"; v = Object.assign({}, v, { rooms: Object.assign({}, rooms(), { walk: null }) }); set(false);
    });
  }

  window.RadarRooms = { chips: chips, typed: typed };                     /* also for the room of an extra ear (ears.js) */

  R.part("motion", {
    init: function (section) {
      el = section;
      R.each(el.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.walk) { el = null; return; }
      words = JSON.parse(f.top.dataset.words).rooms;
      function on(name, fn) { f[name].disabled = false; f[name].addEventListener("click", fn); }
      on("walk-open", function () { set(true); }); on("walk-start", function () { set(true); }); on("walk-go", begin); on("walk-stop", stop);
      on("walk-close", function () { set(false); });
      on("walk-people", function () { set(false); el.dispatchEvent(new CustomEvent("teach")); });
      on("walk-back", function () { mine = null; lost = false; ask("walk_back"); });
      on("walk-pause", function () { tap = mine = null; ask("walk_pause"); });
      on("walk-done", function () { mine = null; ask("walk_done"); });
      on("walk-forget", function () { if (window.confirm(words.sure_forget)) ask("walk_forget", {}, function () { wants = "choose"; }); });
      on("walk-where", function () { where("box", words.box); }); on("box-room", function () { where("box", words.box); });
      on("roomer-none", function () { stands(""); }); on("roomer-close", leave);
      typed(f["walk-own"], f["walk-name"], function (name) {
        var known = offer().filter(function (x) { return same(x, name); })[0] || name;
        if (known === name) added = [name].concat(added);
        drawChoose(); if (chosen.indexOf(known) < 0) chosen = chosen.concat(known);
        draw();
      });
      typed(f["roomer-own"], f["roomer-name"], stands);
      f.roomer.addEventListener("keydown", function (e) { if (e.key === "Escape") { e.preventDefault(); leave(); } });
      el.addEventListener("walk-open", function () { set(true); });
      el.addEventListener("room", function (e) { where(String(e.detail.key), e.detail.name, e.detail.ear); });
      el.addEventListener("guide", function () { if (el.dataset.guide && el.dataset.guide !== "walk" && open) { open = false; draw(); } });
      document.addEventListener("visibilitychange", draw);
    },
    view: function (view) {
      if (!el) return;
      v = view;
      if (!walk()) { closed = false; if (!busy) tap = mine = null; }
      if (!runs()) { if (!whose || !whose.ear) leave(); if (open) set(false); }
      else if (walk() && !open && !closed) set(true);                    /* begun on another phone, or the page was reloaded */
      draw();
    },
    pulse: function (p) {
      if (!el) return;
      quick = p;
      if (mine && !tap && (p && p.rooms && called(p.rooms.in) === mine.room || Date.now() > mine.until)) mine = null;
      if (open && walk() || !!named() !== large) draw();
    }
  });
})();
