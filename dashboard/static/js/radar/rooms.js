/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The walk through the rooms on the page Radar, with a phone in one hand, and "in which room": a device, an extra ear or
   the box itself. Every tap of the walk says "I go in here"; afterwards the box examines itself and says how often it was
   right. What counts is decided by the box (core/radio/motion_walk.py). This page may be reloaded, the screen may lock: the
   walk goes on. A tap that did not reach the box is sent again for a while, with how long ago it was. A walk that was
   interrupted waits in the box: it goes on, or it is finished with what there is, or dropped.

   A room is meant by its id; its name is only shown. Two things here are for the other scripts of the drawer, too:

     RadarRooms.question(q)               a question with its buttons, in the place where the finger just was. There is never
                                          more than one, and the rest of its view steps back while it is open
     RadarRooms.chips, typed, sign, both  chips to choose from, a typed name, an icon, "Study and Kitchen" */
(function () {
  "use strict";
  var R = window.Radio, H = window.RadarHome, L = window.RadarLog;
  if (!R || !H) return;
  var LATE = 14000, AGAIN = 1500, ANEW = 90000, LEAST = 2, MOST = 12, TWICE = 2, SVG = "http://www.w3.org/2000/svg";                 /* the box takes a tap that is 15 s old; each room twice */
  var el, f = {}, words, marks, v = {}, quick = null, open = false, wants = "", busy = false, closed = false, laid = "", step = false;
  var chosen = null, added = [], doors = {}, asked = "", tap = null, flying = false, mine = null, trouble = "", awake = null, whose = null, asking = null, went = 0, fell = false, shaken = false;                    /* went: when the walk went on here last; fell: since then the box has begun anew */

  function show(e, yes) { if (e && e.hidden === !!yes) e.hidden = !yes; }
  function set(e, name, value) { if (e.getAttribute(name) !== value) e.setAttribute(name, value); }
  function list(x) { return Array.isArray(x) ? x : []; }
  function word(x) { return typeof x === "string" ? x : ""; }
  function number(x) { return typeof x === "number" && isFinite(x) ? x : 0; }
  function record(x) { return x && typeof x === "object" && !Array.isArray(x) ? x : null; }
  function fill(text, values) { return text.replace(/\{(\w+)\}/g, function (_, name) { return values[name]; }); }
  function same(a, b) { return a.toLowerCase() === b.toLowerCase(); }
  function rooms() { return record(v.rooms) || {}; }
  function walk() { return record(rooms().walk); }
  function proof() { return record(rooms().proof); }
  function draft() { return walk() ? null : record(rooms().draft); }
  function visits(x) { return list(x && x.rooms).filter(function (r) { return r && word(r.id) && word(r.name); }); }
  function runs() { return ["begins", "still", "moving", "unsure", "paused"].indexOf(v.now) >= 0; }
  function anew() { return fell && Date.now() - went < ANEW; }                                         /* in some seconds it knows the walk again: until then nobody is sent away from it */
  function stage() { return walk() ? "run" : rooms().busy === true ? "busy" : draft() ? "draft" : anew() ? "busy" : wants !== "choose" && proof() ? "result" : "choose"; }
  function may() { return runs() || ["draft", "result", "busy"].indexOf(stage()) >= 0; }                /* what the walk has shown can be read, and a draft be finished, also while the radar is off */
  /* The first sentence and the rest; `head`: how it begins, when that is known: a name may have a full stop in it */
  function first(text, head) {                   /* names may have a full stop in them, so nobody looks into names */
    var blind = text, at;
    H.things().concat(H.rooms()).forEach(function (x) { if (/[.?!] /.test(x.name)) blind = blind.split(x.name).join(x.name.replace(/[.?!]/g, "x")); });
    at = head && text.indexOf(head) === 0 ? head.length : blind.search(/[.?!] /) + 1;
    return at > 0 ? [text.slice(0, at), text.slice(at).trim()] : [text, ""];
  }
  function both(names) { return names.length < 2 ? names.join("") : names.slice(0, -1).join(", ") + words.and + names[names.length - 1]; }
  function sign(name) {                          /* one of the signs in rooms.html */
    var s = document.createElementNS(SVG, "svg"), u = document.createElementNS(SVG, "use");
    [["class", "ic"], ["viewBox", "0 0 24 24"], ["fill", "none"], ["stroke", "currentColor"], ["stroke-width", "1.75"], ["stroke-linecap", "round"], ["stroke-linejoin", "round"], ["aria-hidden", "true"], ["focusable", "false"]]
      .forEach(function (a) { s.setAttribute(a[0], a[1]); });
    u.setAttribute("href", "#ic-" + name); s.appendChild(u);
    return s;
  }

  /* --- a question with its buttons ------------------------------------------------------------------------
     q: at (into which element), is (what does not step back with the rest), title, say, gone (a deletion: red),
     buttons [[words, what it does, class]], the careful one last: Escape and the back gesture give it; from: who gets
     the focus afterwards; shut(): it is closed, however that came. Gives back a function that closes it. */
  function question(q) {
    if (asking) asking();
    var box = R.make("div", "rd-ask is-in" + (q.gone ? " is-gone" : "")), acts = R.make("p", "r-acts"), page = q.at.closest(".rd-page"), from = q.from || document.activeElement, head = R.make("p"), S = window.RadarSteps, over = false;
    function end(quiet) {                        /* quiet: something else gets the focus */
      if (over) return;
      over = true; asking = null;
      if (box.parentNode) box.parentNode.removeChild(box);
      if (page) page.classList.toggle("is-asking", false);
      list(q.is).forEach(function (e) { e.classList.toggle("is-asked", false); });
      if (S) S.done("question");
      if (q.shut) q.shut();
      if (quiet !== true && from && from.isConnected !== false && !from.closest("[hidden]")) from.focus({ preventScroll: true });
    }
    box.tabIndex = -1; box.setAttribute("tabindex", "-1"); box.setAttribute("role", "alertdialog"); box.setAttribute("aria-label", [q.title, q.say].filter(Boolean).join(" "));
    head.appendChild(R.make("b", "", q.title)); box.appendChild(head);
    if (q.say) box.appendChild(R.make("p", "", q.say));
    if (q.body) box.appendChild(q.body);
    q.buttons.forEach(function (b) {
      var e = R.make("button", "btn" + (b[2] ? " " + b[2] : ""), b[0]);
      e.type = "button"; e.addEventListener("click", function () { end(!!b[1]); if (b[1]) b[1](); }); acts.appendChild(e);
    });
    box.appendChild(acts); q.at.appendChild(box);
    if (page) page.classList.toggle("is-asking", true);
    list(q.is).forEach(function (e) { e.classList.toggle("is-asked", true); });
    asking = end;
    if (S) S.over("question", end);
    box.focus({ preventScroll: true });
    if (box.scrollIntoView) box.scrollIntoView({ block: "nearest" });
    return end;
  }

  /* --- chips to choose some, or one: names, or {id, name, ready} ------------------------------------------- */
  function chips(into, items, pressed, press) {
    var is = JSON.stringify([items, items.map(pressed)]);
    if (into.dataset.is === is) return;
    var held = into.contains(document.activeElement) ? document.activeElement.textContent : "";
    into.dataset.is = is; R.clear(into);
    items.forEach(function (x) {
      var name = typeof x === "string" ? x : x.name, b = R.make("button", "rd-chip" + (x.ready ? " is-ready" : ""), name);
      b.type = "button"; b.setAttribute("aria-pressed", String(!!pressed(x))); if (x.id) b.dataset.id = x.id;
      b.addEventListener("click", function () { press(x); });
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
  /* The rooms of the home; as long as there are fewer than two, the names that many homes have stand behind them */
  function offer() {
    var all = H.rooms().map(function (r) { return { id: r.id, name: r.name }; }), more = all.length < LEAST ? list(rooms().ready) : [];
    if (!all.length) more = list(v.ears && v.ears.offer).concat(more);
    more.filter(word).forEach(function (n) { if (!all.some(function (x) { return same(x.name, n); })) all.push({ id: "", name: n, ready: true }); });
    return all;
  }

  /* --- in which room a device stands, or the box, or an extra ear (`ear`: its letter) ------------------------- */
  function where(key, name, ear) {
    var S = window.RadarSteps;
    if (whose) leave();
    whose = { key: key, name: name, ear: ear || "", from: document.activeElement }; show(f.roomer, true); f["roomer-name"].value = ""; drawRoomer();
    if (S) S.over("roomer", leave);
    f.roomer.focus({ preventScroll: true });
  }
  function roomOf(it) {                          /* the id of the room that it stands in now */
    var t = it.ear ? list(v.ears && v.ears.all).filter(function (e) { return e && e.letter === it.ear; })[0] : H.things().filter(function (t) { return t.key === it.key; })[0];
    return word(t && t["in"]);
  }
  function drawRoomer() {
    if (!whose) return;
    var now = roomOf(whose), it = whose;
    R.text(f["roomer-title"], it.ear ? it.name : fill(it.key === "box" ? words.where_box : words.where, { name: it.name }));
    chips(f["roomer-chips"], offer(), function (x) { return x.id ? x.id === (it.pick || now) : false; }, function (x) { stands(x.id, x.name); });
    show(f["roomer-none"], now && !it.ear && it.key !== "box" && !it.pick); show(f["roomer-own"], !it.pick);
  }
  function leave() {
    var it = whose, S = window.RadarSteps;
    if (!it) return;
    whose = null; if (it.ask) it.ask(true);
    show(f.roomer, false); if (S) S.done("roomer");
    if (it.from && it.from.isConnected !== false && !it.from.closest("[hidden]")) it.from.focus({ preventScroll: true });
  }
  function stands(id, name) {                    /* "" and "": in no room */
    var it = whose, was = it && roomOf(it);
    if (!it) return;
    if (id && id === was) { leave(); return; }
    if (it.key === "box") { box(id, name, was); return; }
    leave();
    if (it.ear) H.order("ears_place", id ? { letter: it.ear, id: id } : { letter: it.ear, room: name }, was && function () { H.order("ears_place", { letter: it.ear, id: was }); });
    else H.order("room", Object.assign({ key: it.key, was: was }, id || !name ? { id: id } : { room: name }), function () { H.order("room", { key: it.key, id: was, was: id || name }); });
  }
  /* The box: when it had a room already, only the owner knows whether it was carried or the room was wrong */
  function box(id, name, was) {
    function go(carried) {
      function sent(id) {
        H.order("box_room", { id: id, carried: carried }, was && function () { H.order("box_room", carried ? { undo: true } : { id: was, carried: false }); });
      }
      leave();
      if (id) { sent(id); return; }
      R.ask("motion", "room_add", { name: name }, true).then(function (a) { if (a.ok && a.data.id) sent(a.data.id); else H.say(a.words); });
    }
    var known = !id && H.rooms().filter(function (r) { return same(r.name, name); })[0];
    if (known) { id = known.id; if (id === was) { leave(); return; } }
    if (!was) { go(false); return; }
    whose.pick = id || "new";
    whose.ask = question({ at: f["roomer-ask"], title: words.carried[0], from: f.roomer, buttons: [[words.carried[1], function () { go(true); }], [words.carried[2], function () { go(false); }]],
                           shut: function () { if (whose) { whose.pick = whose.ask = null; drawRoomer(); } } });
    drawRoomer();
  }

  /* --- 1: which rooms --------------------------------------------------------------------------------------- */
  function key(x) { return x.id || x.name; }
  function candidates() {
    return offer().concat(added.filter(function (n) { return !H.rooms().some(function (r) { return same(r.name, n); }); }).map(function (n) { return { id: "", name: n }; }));
  }
  function begins() {                            /* all rooms; of more than twelve those with the most lines */
    var all = H.rooms().slice();
    if (all.length > MOST) all = all.sort(function (a, b) { return (b.box === true) - (a.box === true) || number(b.lines) - number(a.lines); }).slice(0, MOST);
    return all.map(function (r) { return r.id; });
  }
  function drawChoose() {
    var all = candidates(), n;
    if (!chosen) chosen = begins();
    chosen = chosen.filter(function (k) { return all.some(function (x) { return key(x) === k; }); });
    n = chosen.length;
    chips(f["walk-rooms"], all, function (x) { return chosen.indexOf(key(x)) >= 0; }, function (x) {
      var k = key(x);
      chosen = chosen.indexOf(k) >= 0 ? chosen.filter(function (y) { return y !== k; }) : chosen.concat(k);
      draw();
    });
    R.text(f["walk-count"], n < LEAST ? words.few : n > MOST ? words.many : fill(words.chosen, { n: n }));
    show(f["walk-box"], H.rooms().length && !word(rooms().box_id));
    f["walk-go"].disabled = busy || n < LEAST || n > MOST;
  }

  /* --- 2: the walk: one large button for each room ------------------------------------------------------------ */
  function dots(n) { var s = R.make("span", "mo-dots"); s.setAttribute("aria-hidden", "true"); for (var i = 0; i < TWICE; i++) s.appendChild(R.make("i", i < n ? "on" : "")); return s; }
  function door(r) {
    var b = R.make("button", "rd-door"), points = dots(0), said = R.make("small"), name = R.make("b", "", r.name);
    b.type = "button"; b.dataset.door = r.id;
    [name, points, said].forEach(function (e) { b.appendChild(e); });
    b.addEventListener("click", function () { enter(r.id); });
    f["walk-doors"].appendChild(b);
    return { b: b, name: name, dots: points, said: said };
  }
  function here() {                              /* the id of the room that was tapped here, until the box has said it, too */
    if (mine) return mine.room;
    var q = quick && quick.rooms;
    return word(q && typeof q["in"] === "string" ? q["in"] : walk() && walk()["in"]);
  }
  function hereName() { var at = here(), r = visits(walk()).filter(function (r) { return r.id === at; })[0]; return r ? r.name : ""; }
  /* Nobody counts while he walks: after half a minute the door says that he can go on, and the phone moves once in the hand. */
  function drawRun() {
    var w = walk(), all = visits(w), is = JSON.stringify(all.map(function (r) { return r.id; })), at = here(), any = false, long = !mine && !!at && at === w["in"] && w["long"] === true;
    if (!long) shaken = false; else if (!shaken) { shaken = true; if (navigatorOf("vibrate")) window.navigator.vibrate([70, 90, 70]); }
    if (asked !== is) { asked = is; doors = {}; R.clear(f["walk-doors"]); all.forEach(function (r) { doors[r.id] = door(r); }); f["walk-doors"].classList.toggle("is-many", all.length > 8); }
    all.forEach(function (r) {
      var d = doors[r.id], n = number(r.n), inside = r.id === at;
      any = any || n > 0; R.text(d.name, r.name);
      R.each(d.dots.children, function (e, i) { var is = i < n || long && inside && i === n ? "on" : inside && i === n ? "now" : ""; if (e.className !== is) e.className = is; });
      R.text(d.said, inside ? long ? words["long"] : words.inside : n > TWICE ? fill(words.visits, { n: n }) : "");
      d.b.classList.toggle("is-in", inside); d.b.classList.toggle("is-long", inside && long); set(d.b, "aria-pressed", String(inside));
      set(d.b, "aria-label", r.name + ", " + fill(n === 1 ? words.visit : words.visits, { n: n }) + (inside ? ", " + (long ? words["long"] : words.inside) : ""));
    });
    f["walk-back"].disabled = busy || !!tap || flying || !(w.back || mine); f["walk-pause"].disabled = busy || !at;
    f["walk-done"].disabled = busy || !!tap || flying || !any && !at; f["walk-done"].classList.toggle("primary", w.done === true);
    f["walk-stop"].dataset.any = any || at ? "yes" : "";
  }
  /* The tap counts from the moment of the touch, also when the box hears of it later. One after the other, so that
     an older one never overtakes a newer one. */
  function enter(id) {
    if (navigatorOf("vibrate")) window.navigator.vibrate(25);
    tap = { room: id, at: Date.now() }; mine = { room: id }; trouble = "";
    draw(); send();
  }
  function send() {
    if (flying || !tap) return;
    var t = tap, ago = Date.now() - t.at;
    if (ago > LATE) { tap = mine = null; trouble = words.lost; draw(); return; }
    flying = true;
    R.ask("motion", "walk_in", { room: t.room, ago: Math.round(ago / 100) / 10 }, true).then(function (a) {
      flying = false;
      if (a.lost) { if (tap) setTimeout(send, tap === t ? AGAIN : 0); draw(); return; }
      if (tap !== t) { send(); return; }                                /* another one meanwhile */
      tap = null;
      if (a.ok) { if (mine) mine.until = Date.now() + 4000; } else { mine = null; trouble = a.words; }
      draw();
    });
  }
  function navigatorOf(what) { return window.navigator && typeof window.navigator[what] !== "undefined" && window.navigator[what]; }

  /* --- 3: it was interrupted: where somebody has been twice, and what becomes of it ------------------------------ */
  function drawDraft() {
    var d = draft(), all = visits(d), is = JSON.stringify(all);
    if (f["walk-visits"].dataset.is === is) return;
    f["walk-visits"].dataset.is = is; R.clear(f["walk-visits"]);
    all.forEach(function (r) {
      var n = number(r.n), li = R.make("li", n >= TWICE ? "is-full" : n ? "" : "is-none", r.name);
      li.setAttribute("aria-label", fill(words.of_visits, { name: r.name, n: n })); li.appendChild(dots(n)); f["walk-visits"].appendChild(li);
    });
  }
  function missing(d) { return visits(d).filter(function (r) { return number(r.n) < TWICE; }).map(function (r) { return r.name; }); }
  function interrupted(d) {
    var left = d.on === true ? missing(d) : [];
    return [first(word(d.say))[1] || word(d.say), left.length && left.length < 5 ? fill(left.length > 1 ? words.missing : words.missing_1, { names: both(left) }) : ""].filter(Boolean).join(" ");
  }

  /* --- 4: what came of it --------------------------------------------------------------------------------------- */
  /* Rooms of this walk in which too little was noticed: they are never named, so the page says which ones they are */
  function leftOut() {
    var has = {};
    visits(proof()).forEach(function (r) { has[r.id] = true; });
    return proof() ? H.rooms().filter(function (r) { return r.walk === true && !has[r.id]; }) : [];
  }
  function drawResult() {
    var p = proof(), always = record(p.always), rows = visits(p), left = leftOut(), graded = {}, is;
    var chance = always && word(always.name) ? fill(words.always, { room: always.name, r: number(always.right) }) : "";
    H.rooms().forEach(function (r) { graded[r.id] = r.word; });
    R.text(f["walk-right"], number(p.of) ? fill(words.right, { r: number(p.right), n: number(p.of) }) : p.say);
    /* not enough: chance stands beside it, because that says why. Enough: what daily life makes of it, and chance is in "How it was counted" */
    R.text(f["walk-then"], [p.ok === true ? "" : chance, word(p.then)].filter(Boolean).join(" "));
    R.text(f["walk-left"], left.length ? fill(words.left, { rooms: both(left.map(function (r) { return r.name; })) }) : ""); show(f["walk-left"], left.length);
    R.text(f["walk-sure"], [p.ok === true ? chance : "", word(p.sure)].filter(Boolean).join(" ")); show(f["walk-sure"], f["walk-sure"].textContent);
    is = JSON.stringify([rows, graded, left.map(function (r) { return r.id; })]);
    if (f["walk-each"].dataset.is === is) return;
    f["walk-each"].dataset.is = is; R.clear(f["walk-each"]);
    rows.concat(left.map(function (r) { return { id: r.id, name: r.name, out: true }; })).forEach(function (r) {
      var li = R.make("li"), tile = R.make("i", "rd-grade"), what = R.make("div");
      tile.dataset.word = graded[r.id] || "unknown"; tile.setAttribute("data-word", tile.dataset.word); tile.setAttribute("aria-hidden", "true"); [1, 2, 3].forEach(function () { tile.appendChild(R.make("i")); });
      what.appendChild(R.make("b", "", r.name)); what.appendChild(R.make("span", "", marks[graded[r.id]] || ""));
      li.appendChild(tile); li.appendChild(what); li.appendChild(R.make("em", "", r.out ? words.never : fill(words.each, { r: number(r.right), n: number(r.of) }))); f["walk-each"].appendChild(li);
    });
  }

  /* --- the whole view --------------------------------------------------------------------------------------------- */
  function said(s) {                             /* the words below its title */
    return s === "run" ? walk().say : s === "busy" ? anew() && rooms().busy !== true ? words.anew : words.busy : s === "draft" ? interrupted(draft()) : s === "choose" ? rooms().gave_up === true ? words.gave_up : words.say : "";
  }
  function draw() {
    if (!el) return;
    var s = stage(), d = draft(), p = proof(), at, on = runs();
    show(f.walk, open && may()); drawRoomer();
    if (f["exact-rooms"]) R.text(f["exact-rooms"], p ? [p.say, p.sure || p.then].filter(word).join(" ") : words.untested);
    R.text(f["walk-start-says"], s === "run" ? [words.goes, hereName() && fill(words.inside_of, { room: hereName() })].filter(Boolean).join(" ") : s === "busy" ? words.busy : d ? words.stopped + " " + (first(word(d.say))[1] || "") :
      p && number(p.of) ? fill(words.done, { day: L ? L.day(number(p.at)) : "", r: number(p.right), n: number(p.of) }) : words.start);
    f["walk-start-row"].classList.toggle("is-first", !!(walk() || d));
    if (!open || !may()) { held(false); return; }
    var look = "mo-guide rd-walk is-" + s + (s === "run" ? "" : " is-still");
    if (f.walk.className !== look) f.walk.className = look;
    at = s === "run" && hereName();
    R.text(f["walk-title"], at ? fill(words.inside_title, { room: at }) : words.title[s]); R.text(f["walk-say"], said(s));
    var waits = s === "run" && !trouble && tap && Date.now() - tap.at > 3000;
    show(f["walk-lost"], trouble || waits); R.text(f["walk-lost"], trouble || (waits ? words.waits : ""));
    show(f["walk-choose"], s === "choose"); show(f["walk-doors"], s === "run"); show(f["walk-visits"], s === "draft"); show(f["walk-result"], s === "result"); show(f["walk-wait"], s === "busy");
    /* the box has just begun anew: in half a minute the walk can go on, so that button stands there already, but grey */
    var soon = s === "draft" && d.on !== true && /Wait a moment/.test(word(d.say)), goes = soon || s === "draft" && d.on === true && on;
    [["walk-go", s === "choose" || s === "result" && on], ["walk-on", goes], ["walk-finish", s === "draft"], ["walk-drop", s === "draft" && !goes], ["walk-back", s === "run"], ["walk-pause", s === "run"],
      ["walk-done", s === "run"], ["walk-stop", s === "run"], ["walk-forget", s === "result" && on], ["walk-later", s === "draft"], ["walk-close", s === "choose" || s === "result" || s === "busy"]]
      .forEach(function (b) { show(f[b[0]], b[1]); f[b[0]].disabled = busy; });
    f["walk-on"].disabled = busy || soon;
    show(f["walk-or"], goes);
    f["walk-finish"].classList.toggle("primary", s === "draft" && !goes);
    R.text(f["walk-go"], s === "result" ? words.again : words.go);
    if (s === "run") drawRun(); else if (s === "result") drawResult(); else if (s === "draft") drawDraft(); else if (s === "choose") drawChoose();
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
  /* It lies over Set up: Escape and the back gesture close it, and a walk that goes on is only put aside */
  function lies() {
    var S = window.RadarSteps, yes = open && el.dataset.view === "setup";
    if (!S || step === yes) return;
    step = yes;
    if (yes) S.over("walk", function () { step = false; aside(); }, true); else S.done("walk");
  }
  function aside() { closed = true; laid = JSON.stringify(rooms().draft || null); turn(false); }
  function turn(yes) {
    if (open === yes) return;
    if (!yes && asking) asking(true);
    open = yes; el.dataset.guide = yes ? "walk" : ""; trouble = "";
    if (yes) el.dispatchEvent(new CustomEvent("walk")); else { wants = ""; chosen = null; }
    el.dispatchEvent(new CustomEvent("guide"));
    lies(); draw();
    if (yes) { f.walk.focus({ preventScroll: true }); if (f.walk.scrollIntoView && f.walk.getBoundingClientRect().top < 0) f.walk.scrollIntoView({ block: "start" }); }
    else if (el.dataset.view === "setup") f["walk-start"].focus({ preventScroll: true });
  }
  function begins_() { closed = false; turn(true); }
  function ask(verb, args, then) {               /* what does not work is told in the walk itself: on a phone it fills the screen */
    if (busy) return;
    busy = true; trouble = ""; draw();
    R.ask("motion", verb, args || {}, true).then(function (a) { busy = false; if (!a.ok) trouble = a.words; if (then) then(a); draw(); });
  }
  function begin() {
    if (stage() === "result") { wants = "choose"; draw(); return; }
    ask("walk", { rooms: chosen }, function (a) { if (a.ok) { wants = ""; closed = false; tap = mine = null; } });
  }
  function without(part) { var o = {}; o[part] = null; v = Object.assign({}, v, { rooms: Object.assign({}, rooms(), o) }); }          /* until the box says it, too */
  function sure(q) { q.at = f["walk-asks"]; q.is = []; question(q); }
  function stop() {
    function go() { ask("walk_stop", {}, function (a) { if (!a.ok) return; closed = true; tap = mine = null; without("walk"); without("draft"); turn(false); }); }
    if (!f["walk-stop"].dataset.any) { go(); return; }
    sure({ title: words.sure_stop[0], say: words.sure_stop[1], gone: true, buttons: [[words.sure_stop[2], go, "danger"], [words.sure_stop[3]]] });
  }
  function drop() {
    function go() { ask("walk_more", { "do": "drop" }, function (a) { if (a.ok) { without("draft"); wants = ""; turn(false); H.say(words.dropped); } }); }
    if (!visits(draft()).some(function (r) { return number(r.n) > 0; })) { go(); return; }
    sure({ title: words.sure_drop[0], say: words.sure_drop[1], gone: true, buttons: [[words.sure_drop[2], go, "danger"], [words.sure_drop[3]]] });
  }
  function forget() {
    sure({ title: words.sure_forget[0], say: words.sure_forget[1], gone: true, buttons: [[words.sure_forget[2], function () {
      ask("walk_forget", {}, function (a) { if (a.ok) { without("proof"); turn(false); H.say(a.words); } });
    }, "danger"], [words.sure_forget[3]]] });
  }
  function later() {                             /* the draft stays; the box does not ask about it again for a while */
    if (record(v.question) && v.question.id === "draft") R.ask("motion", "answer", { id: "draft", yes: "later" }, true);
    aside();
  }

  window.RadarRooms = { chips: chips, typed: typed, question: question, sign: sign, both: both, offer: offer, first: first, interrupted: interrupted, leftOut: leftOut };

  R.part("motion", {
    init: function (section) {
      el = section;
      R.each(el.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.walk) { el = null; return; }
      words = JSON.parse(f.top.dataset.words).rooms; marks = JSON.parse(f["rooms-page"].dataset.words).grade;
      function on(name, fn) { f[name].disabled = false; f[name].addEventListener("click", fn); }
      on("walk-start", begins_); on("walk-go", begin); on("walk-stop", stop); on("walk-close", function () { closed = true; turn(false); });
      on("walk-later", later); on("walk-on", function () { ask("walk_more", { "do": "on" }, function (a) { if (a.ok) closed = false; }); });
      on("walk-finish", function () { ask("walk_more", { "do": "finish" }, function (a) { if (a.ok) { without("draft"); rooms().busy = !proof(); } }); });
      on("walk-drop", drop); on("walk-or-drop", drop);
      on("walk-back", function () { mine = null; ask("walk_back"); });
      on("walk-pause", function () { tap = mine = null; ask("walk_pause"); });
      on("walk-done", function () { mine = null; ask("walk_done"); });
      on("walk-forget", forget);
      on("walk-where", function () { where("box", words.box); });
      on("roomer-none", function () { stands("", ""); }); on("roomer-close", leave);
      typed(f["walk-own"], f["walk-name"], function (name) {
        var known = candidates().filter(function (x) { return same(x.name, name); })[0];
        if (!known) { added.push(name); known = { id: "", name: name }; }
        if (chosen.indexOf(key(known)) < 0) chosen = chosen.concat(key(known));
        draw();
      });
      typed(f["roomer-own"], f["roomer-name"], function (name) {
        var known = H.rooms().filter(function (r) { return same(r.name, name); })[0];
        stands(known ? known.id : "", name);
      });
      el.addEventListener("walk-open", begins_);
      el.addEventListener("room", function (e) { where(String(e.detail.key), e.detail.name || (e.detail.key === "box" ? words.box : ""), e.detail.ear); });
      el.addEventListener("guide", function () { if (el.dataset.guide && el.dataset.guide !== "walk" && open) { open = false; lies(); draw(); } });
      el.addEventListener("view", function () {
        lies();                                  /* a walk that was interrupted is the first thing that Set up shows, until somebody says "Later" */
        if (el.dataset.view === "setup" && !open && !el.dataset.guide && draft() && laid !== JSON.stringify(rooms().draft)) turn(true);
      });
      document.addEventListener("visibilitychange", draw);
    },
    view: function (view) {
      if (!el) return;
      v = view;
      fell = fell || !!went && !walk() && !runs() && !(v.can === true && v.returns !== true);                                 /* not when somebody has switched it off */
      if (!walk()) { if (!open) closed = false; if (!busy) tap = mine = null; }
      if (whose && !whose.ear && !H.rooms().length && !runs()) leave();
      if (open && !may()) turn(false);
      else if (walk() && !open && !closed) turn(true);                    /* begun on another phone, or the page was reloaded */
      if (!open || walk() || draft()) { went = open && walk() ? Date.now() : 0; fell = false; }
      draw();
    },
    pulse: function (p) {
      if (!el) return;
      quick = p;
      if (mine && !tap && (p && p.rooms && p.rooms["in"] === mine.room || Date.now() > mine.until)) mine = null;
      if (open && walk()) draw();
    }
  });
})();
