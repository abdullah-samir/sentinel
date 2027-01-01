/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The cards on the picture of the page Radar: a room, a device, the box, and the devices under one dot of a phone. One at
   a time, all in the same place. house.js and show.js tell on the section what was tapped ("tapped"); a second tap on it,
   a tap beside everything, Escape and the back gesture close the card.

   What a button does the box does (RadarHome.order); its answer stands in the message of the page, with "Undo" where it can be
   taken back. When the box asks back, or a device has a battery, the question stands in the card itself: the careful answer
   is the second one, and Escape gives it. */
(function () {
  "use strict";
  var R = window.Radio, H = window.RadarHome, D = window.RadarDraw, S = window.RadarSteps;
  if (!R || !H) return;
  var CARDS = { room: "room-card", thing: "card", box: "box-card", dot: "dot-card" }, TITLE = { room: "room-name", thing: "card-name", box: "box-name", dot: "dot-name" }, SIX = 6, EIGHT = 8, OFTEN = 480;
  var el = null, f = {}, words, today, v = {}, quick = null, open = null, inner = "", yes_ = null, filled = 0, to = "";                 /* open: {kind, id, keys}; inner: the question or field in it; to: the room that the box may stand in now */

  function list(x) { return Array.isArray(x) ? x : []; }
  function record(x) { return x && typeof x === "object" && !Array.isArray(x) ? x : {}; }
  function word(x) { return typeof x === "string" ? x : ""; }
  function show(e, yes) { if (e && e.hidden === !!yes) e.hidden = !yes; }
  function set(e, name, value) { if (e.getAttribute(name) !== value) e.setAttribute(name, value); }
  function fill(text, values) { return text.replace(/\{(\w+)\}/g, function (_, n) { return n in values ? values[n] : ""; }); }
  function on(name, act) { f[name].addEventListener("click", act); }
  function rooms() { return record(v.rooms); }
  function thing(key) { return H.things().filter(function (t) { return t.key === key; })[0] || null; }
  function named(t) { return t.name || words.plan.noname; }
  function steps() { return S || (S = window.RadarSteps); }                              /* drawer.js comes after this file */

  /* --- a room ------------------------------------------------------------------------------------------------- */
  function room() {
    var r = H.room(open.id), here, was, w = rooms(), ago = record(v.ago), told, one = H.rooms().length < 2;
    if (!r) return false;
    here = H.things().filter(function (t) { return t["in"] === r.id && t.key !== "box"; }).map(named);
    if (here.length > EIGHT) here = here.slice(0, EIGHT - 1).concat(fill(words.room.others, { n: here.length - EIGHT + 1 }));
    title("room", r.name);
    R.text(f["room-here"], here.length ? fill(words.room.here, { things: here.join(", ") }) + (r.box ? " " + words.room.box : "") : r.box ? "" : words.room.empty); show(f["room-here"], here.length || !r.box);
    set(f["room-grade"], "data-word", word(r.word) || "unknown"); f["room-grade"].className = "rd-grade" + (r.walk === true || r.word === "here" ? "" : " is-guess");
    R.text(f["room-say"], word(r.say)); show(f["room-seen"], word(r.say));
    was = r.id in ago && record(v.lit).named !== r.id ? H.house && H.house.ago(ago[r.id]) : "";
    told = word(r.help) || (was ? fill(words.room.was, { ago: was }) : ""); R.text(f["room-help"], told); show(f["room-help"], told);
    was = list(w.watched).indexOf(r.id) >= 0;
    show(f["room-watch"], !one); set(f["room-watch"], "aria-pressed", String(was)); R.text(f["room-watch-say"], was ? words.room.watching : words.room.watch);
    show(f["room-join"], !one);
    return true;
  }
  function watch() {
    var id = open.id, before = list(rooms().watched), likely = rooms().likely === true, ids = before.indexOf(id) >= 0 ? [] : [id];
    R.ask("motion", "watch_rooms", { ids: ids, likely: likely }, true).then(function (a) {
      if (a.ok) { H.say(a.words, function () { H.order("watch_rooms", { ids: before, likely: likely }); }); return; }
      /* a room that was not on the walk is never named, so it cannot be watched: the walk is offered at once */
      if (!a.lost && ids.length && open && open.id === id && record(H.room(id)).walk === false) { ask("room", a.words, words.room.walk, words.room.later, function () { close(); el.dispatchEvent(new CustomEvent("walk-open")); }); return; }
      H.say(a.words);
    });
  }
  function gone(sure) {
    var id = open.id, name = H.name(id);
    H.order("room_gone", { id: id, sure: sure }, function () { H.order("room_back", { id: id }); }).then(function (a) {
      if (a.ok) close(); else if (a.data.ask && open && open.id === id) ask("room", a.data.ask, fill(words.room.gone, { name: name }), words.room.keep, function () { gone(true); }, true);
    });
  }
  function join(into, sure) {
    var id = open.id;
    H.order("room_join", { id: id, into: into, sure: sure }, function () { H.order("room_back", { id: id }); }).then(function (a) {
      if (a.ok) close(); else if (a.data.ask && open && open.id === id) ask("room", a.data.ask, words.room.join, words.room.apart, function () { join(into, true); });
    });
  }
  function which() {                             /* into which room? */
    var id = open.id;
    R.text(f["room-into-say"], fill(words.room.into, { name: H.name(id) })); R.clear(f["room-into-rooms"]);
    H.rooms().forEach(function (r) { if (r.id !== id) f["room-into-rooms"].appendChild(chip(r.name, false, function () { join(r.id, false); })); });
    inside("into"); if (f["room-into-rooms"].firstChild) f["room-into-rooms"].firstChild.focus({ preventScroll: true });
  }

  /* --- a device --------------------------------------------------------------------------------------------------- */
  function point() { var n = window.RadarNow; return n ? n.scene.all.filter(function (p) { return p.key === open.id; })[0] || null : null; }
  function measured(key) {                       /* null: nothing is measured of it just now */
    var i = list(record(v.map).points).map(function (p) { return p && p.key; }).indexOf(key), row = list(record(quick && quick.waves).rows)[0];
    return i >= 0 && Array.isArray(row) && typeof row[i] === "number" ? row[i] : null;
  }
  function about(t, p) {
    if (!t.line) return H.runs() ? words.device.none : "";
    if (p && p.on === false) return words.device.out;
    if (p && p.carried === true) return today.device.carried;
    if (!quick) return "";
    return (el.dataset.tab === "plan" ? H.house.hot(t.key) : measured(t.key) > 1 / 3) ? words.device.hot : measured(t.key) === null ? words.device.unmeasured : words.device.quiet;
  }
  function facts(p) {                            /* what else is known of it, for "More" */
    var q = point(), B = today.bands.name;
    if (!p || !q || !window.RadarNow) return "";
    return [window.RadarNow.kindOf(q) + (p.one ? "" : ", " + B[p.band === "5" ? "5" : "2.4"]) + ".", q.rate ? (q.rate > 1 ? today.device.rate : today.device.rate_1).replace("{n}", Math.round(q.rate)) : "", q.known || q.kind === "light" ? "" : today.device.unknown].filter(Boolean).join(" ");
  }
  function lines(p) {                            /* of a device that several entries are: each keeps its own numbers */
    var all = p && p.one ? list(p.one.lines) : [], is = JSON.stringify(all);
    show(f["card-lines"], all.length);
    if (f["card-lines"].dataset.is === is) return;
    f["card-lines"].dataset.is = is; R.clear(f["card-lines"]);
    all.forEach(function (l) {
      var li = R.make("li"), strong = typeof l.dbm === "number" ? String(Math.round(l.dbm)).replace("-", "\u2212") : "";
      li.appendChild(R.make("b", "", today.bands.name[l.band] || "")); li.appendChild(R.make("span", "", strong ? fill(l.rate > 1.5 ? words.device.line : words.device.line_1, { dbm: strong, n: Math.round(l.rate) }) : words.device.unknown));
      if (l.stands) li.appendChild(R.make("em", "", words.device.stands));
      f["card-lines"].appendChild(li);
    });
  }
  function device() {
    var t = thing(open.id), p, r, more, q;
    if (!t) { p = list(record(v.map).points).filter(function (x) { return x && x.key === open.id; })[0]; if (!p) return false; t = { key: p.key, name: word(p.name), "in": word(p["in"]), line: true, kind: p.kind, point: p }; }           /* a phone or another network, on the Sonar */
    p = t.point; q = point(); r = p && p.room === null ? null : word(t["in"]); more = p ? record(p.more) : {};
    title("card", named(t)); wreath(t, q);
    show(f["card-room"], r !== null); R.text(f["card-room"], r && H.name(r) || p && word(p.room) || words.device.which); f["card-room"].className = "rd-at" + (r || p && word(p.room) ? "" : " is-none");
    R.text(f["card-about"], about(t, p)); lines(p);
    show(f["card-more"], p && p.more && !word(more.cannot)); set(f["card-ask"], "aria-checked", String(more.on === true)); R.text(f["card-ask-say"], more.on === true ? word(more.say) : "");
    show(f["card-cannot"], p && word(more.cannot)); R.text(f["card-cannot"], word(more.cannot));
    show(f["card-off"], p && (p.on === false || p.kind !== "router")); R.text(f["card-off"], p && p.on === false ? words.device.use : words.device.off);
    show(f["card-calc"], p && p.used !== false && p.on !== false && record(v.signals).state); show(f["card-apart"], p && p.one); show(f["card-name-more"], p && p.more);
    show(f["card-rest-go"], p); show(f["card-name-go"], !p && t.kind !== "ear"); show(f["card-acts"], !inner && (p || t.kind !== "ear"));             /* what has no line can only get a name */
    R.text(f["card-rate"], facts(p)); show(f["card-look"], q && q.print); show(f["card-drag"], el.dataset.tab === "sonar" && window.RadarNow && window.RadarNow.corrects());
    return true;
  }
  function wreath(t, q) {                        /* how its waves look when nothing moves: by it the box knows it */
    var c = f["card-print"], kind = t.key === "box" ? "router" : t.kind, is = [t.line, kind, q && q.print].join(), g = c.getContext && D ? c.getContext("2d") : null, rgb;
    if (!g || c.dataset.is === is) return;
    c.dataset.is = is; c.classList.toggle("is-bare", !(q && q.print)); g.setTransform(1, 0, 0, 1, 0, 0); g.clearRect(0, 0, 104, 104); rgb = D.rgbOf(q ? q.kind : kind);
    if (q && q.print) g.drawImage(D.wreath(q.print, rgb, 25, 2), 0, 0, 104, 104);
    g.fillStyle = g.strokeStyle = D.css(rgb);
    if (t.line) { D.sign(g, q ? q.sign : kind, 52, 52, 11); g.fill(); } else { g.lineWidth = 3; g.setLineDash([5, 6]); D.sign(g, kind, 52, 52, 14); g.stroke(); g.setLineDash([]); }
  }
  function more(yes) { var id = open.id; H.order("more", { key: id, on: yes }, function () { H.order("more", { key: id, on: !yes }); }).then(refresh); }
  function often() {
    var p = record(record(thing(open.id)).point), m = record(p.more), yes = f["card-ask"].getAttribute("aria-checked") !== "true";
    if (yes && word(m.warn)) ask("card", m.warn, words.device.more, words.device.less, function () { ask(""); more(true); }); else more(yes);
  }
  function leave() {
    var id = open.id, p = record(record(thing(id)).point), yes = p.on === false;
    if (!p.key) p = list(record(v.map).points).filter(function (x) { return x && x.key === id; })[0] || p;
    H.order("device", { key: id, on: yes }, function () { H.order("device", { key: id, on: !yes }); }).then(function (a) { if (a.ok && !yes && open && open.id === id) close(); });
  }
  function apart() {
    var n = null, id = open.id;
    H.order("one_apart", { key: id }, function () { H.order("one_undo", { n: n }); }).then(function (a) { n = a.data.n; if (a.ok) close(); });
  }

  /* --- the box ------------------------------------------------------------------------------------------------------ */
  function box() {
    var now = word(rooms().box_id), all = H.rooms(), walked = all.some(function (r) { return r.walk === true; }), some = all.slice(0, SIX), is;
    if (now && !some.some(function (r) { return r.id === now; })) some = [H.room(now)].concat(some.slice(0, SIX - 1)).filter(Boolean);
    is = JSON.stringify([some.map(function (r) { return [r.id, r.name]; }), now, all.length]);
    if (f["box-rooms"].dataset.is !== is) {
      f["box-rooms"].dataset.is = is; R.clear(f["box-rooms"]);
      some.forEach(function (r) { f["box-rooms"].appendChild(chip(r.name, r.id === now, function () { stands(r.id); })); });
      if (all.length > SIX) { var b = chip(words.box.more, null, function () { el.dispatchEvent(new CustomEvent("room", { detail: { key: "box", name: f["box-name"].textContent } })); }); b.className = "rd-at is-none"; f["box-rooms"].appendChild(b); }
    }
    R.text(f["box-say"], !now ? words.box.none : all.length < 2 ? words.box.one : walked ? words.box.walked : words.box.before); show(f["box-look"], H.runs());
    return true;
  }
  function chip(name, is, act) {
    var b = R.make("button", "rd-at", name);
    b.type = "button"; if (is !== null && is !== undefined) b.setAttribute("aria-pressed", String(is));
    b.addEventListener("click", act); return b;
  }
  function stands(id) {
    var now = word(rooms().box_id);
    if (id === now) return;
    to = id; if (!now) { moved(false); return; }
    R.text(f["box-q-then"], fill(words.box.then, { room: H.name(id) })); inside("box-q");
  }
  function moved(carried) {
    var before = word(rooms().box_id), id = to;
    inside("");
    H.order("box_room", { id: id, carried: carried }, before ? function () { H.order("box_room", carried ? { undo: true } : { id: before, carried: false }); } : null);
  }

  /* --- several under one dot ---------------------------------------------------------------------------------------- */
  function dot() {
    var all = list(open.keys).map(thing).filter(Boolean), is;
    if (!all.length) return false;
    is = JSON.stringify(all.map(function (t) { return [t.key, named(t), said(t)]; }));
    R.text(f["dot-name"], fill(words.dot.title, { n: all.length, room: H.name(all[0]["in"]) }));
    if (f["dot-list"].dataset.is === is) return true;
    var held = f["dot-list"].contains(document.activeElement) ? document.activeElement.getAttribute("data-of") : null;
    f["dot-list"].dataset.is = is; R.clear(f["dot-list"]);
    all.forEach(function (t) {
      var hot = H.house && H.house.hot(t.key), li = R.make("li", "rd-dev k-" + (t.line || !H.runs() ? t.kind === "device" ? "fixed" : t.kind : "none") + (hot ? " is-hot" : "")), b = R.make("button", "rd-dev-head");
      b.type = "button"; b.setAttribute("data-of", t.key); b.appendChild(R.make("i", "rd-dev-mark")); b.appendChild(R.make("b", "", named(t))); b.appendChild(R.make("span", "", said(t)));
      b.addEventListener("click", function () { begin("thing", t.key, []); }); li.appendChild(b); f["dot-list"].appendChild(li);
      if (held === t.key) b.focus({ preventScroll: true });
    });
    return true;
  }
  function said(t) { return !H.runs() ? "" : !t.line ? words.dot.none : t.point && t.point.on === false ? words.dot.out : H.house && H.house.hot(t.key) ? words.dot.hot : words.dot.quiet; }

  /* --- what stands in a card for a while: a question, a field, the choice of a room ------------------------------------- */
  function title(name, text) { var e = f[name + "-name"]; R.text(e, text); e.className = text.length > 24 ? "is-long" : ""; }
  function inside(what) {                        /* "": nothing; the buttons of the card wait meanwhile */
    var was = inner;
    inner = what;
    ["room-q", "card-q", "box-q"].forEach(function (n) { show(f[n], n === what); });
    ["room", "card"].forEach(function (n) { show(f[n + "-rename"], what === n + "-rename"); show(f[n + "-name"], what !== n + "-rename"); });
    show(f["room-into"], what === "into");
    ["room", "card", "box"].forEach(function (n) { show(f[n + "-acts"], !what || !/^(room|card|box)-q$/.test(what) && what !== "into"); });
    show(f["room-body"], what !== "room-q"); show(f["card-body"], what !== "card-q"); show(f["box-body"], what !== "box-q"); if (what) { show(f["room-more"], false); show(f["card-rest"], false); folded(); }
    if (what && !was) steps().over("ask", function () { inner = ""; inside(""); again(); }); else if (!what && was) steps().done("ask");
    if (what && f[what] && /-q$/.test(what)) f[what].focus({ preventScroll: true });
  }
  function ask(name, text, yes, no, act, red) {  /* no name: the question is answered */
    var part;
    if (!name) { inside(""); return; }
    part = H.halves(text); yes_ = act;
    R.text(f[name + "-q-say"], part[0]); R.text(f[name + "-q-then"], part[1]); R.text(f[name + "-q-yes"], yes); R.text(f[name + "-q-no"], no);
    f[name + "-q"].className = "rd-ask" + (red ? " is-gone" : ""); f[name + "-q-yes"].className = "btn " + (red ? "danger" : "primary");
    inside(name + "-q");
  }
  function typing(name) { f[name + "-word"].value = f[name + "-name"].textContent; inside(name + "-rename"); f[name + "-word"].focus({ preventScroll: true }); if (f[name + "-word"].select) f[name + "-word"].select(); }
  /* "More" takes the place of what stands above it, so a card never grows over the word */
  function folded() {
    [["room-more-go", "room-more", "room-body", "room-q"], ["card-rest-go", "card-rest", "card-body", "card-q"]].forEach(function (p) { var is = !f[p[1]].hidden; set(f[p[0]], "aria-expanded", String(is)); show(f[p[2]], !is && inner !== p[3]); });
  }
  function unfold(name) { show(f[name], f[name].hidden); folded(); }

  /* --- one card -------------------------------------------------------------------------------------------------------- */
  function filled_() { return open.kind === "room" ? room() : open.kind === "thing" ? device() : open.kind === "box" ? box() : dot(); }
  function refresh() { filled = Date.now(); if (open && !filled_()) close(); }
  function begin(kind, id, keys) {
    var was = open;
    if (was) { inside(""); if (was.kind === "thing" && window.RadarNow) window.RadarNow.mark(""); }
    open = { kind: kind, id: id, keys: keys };
    show(f["room-more"], false); show(f["card-rest"], false); folded();
    if (!filled_()) { open = was; if (was) close(); return; }
    Object.keys(CARDS).forEach(function (k) { show(f[CARDS[k]], k === kind); });
    f.cards.dataset.of = kind; show(f.cards, true); el.classList.toggle("has-card", true); if (f.cards.scrollTop) f.cards.scrollTop = 0;
    if (H.house) { H.house.grades(kind === "box"); H.house.select(kind === "dot" ? "" : id); }
    tall();
    if (kind === "thing" && window.RadarNow) window.RadarNow.mark(id);
    if (!was) steps().over("card", function () { close(true); });
    f[TITLE[kind]].focus({ preventScroll: true });
  }
  function tall() { if (open && f.said) f.said.style.setProperty("--card-h", Math.round(f.cards.getBoundingClientRect().height) + "px"); }          /* a message stands above it, never on its buttons */
  function again() { if (open) f[TITLE[open.kind]].focus({ preventScroll: true }); }
  function close(told) {                         /* told: Escape or the back gesture have closed it */
    var was = open, held = f.cards.contains(document.activeElement);
    if (!was) return;
    inside(""); open = null; show(f.cards, false); el.classList.toggle("has-card", false);
    if (H.house) { H.house.grades(false); H.house.select(""); }
    if (window.RadarNow) window.RadarNow.mark("");
    if (told !== true) steps().done("card");
    if (held && H.house && H.house.picture) H.house.picture.focus(was.kind === "room" ? "data-room" : "data-thing", was.id);
  }
  function tapped(e) {
    var at = e.detail, kind = at.kind === "thing" && at.id === "box" ? "box" : at.kind;
    if (kind === "ground" || kind === "floor" || open && open.kind === kind && open.id === at.id) close(); else begin(kind, at.id, at.keys);
  }

  function rename(name, verb, args) {
    var text = f[name + "-word"].value.trim().replace(/\s+/g, " "), before = f[name + "-name"].textContent, id = open.id;
    if (!text || text === before) { inside(""); again(); return; }
    var back = before;
    H.order(verb, args(text, before), function () { H.order(verb, args(back, text)); }).then(function (a) {
      if (a.ok && typeof a.data.was === "string") back = a.data.was;
      if (!open || open.id !== id) return;
      if (a.ok) { inside(""); title(name, text); again(); }
      else if (a.data.join) { H.say(a.words); inside(""); join(a.data.join, false); }                     /* there is a room of that name: the two can be joined */
    });
  }

  R.part("motion", {
    init: function (section) {
      R.each(section.querySelectorAll("[data-mo]"), function (e) { if (/^(cards|house-top|top|rail|said)$/.test(e.dataset.mo)) f[e.dataset.mo] = e; });
      if (!f.cards || !f["house-top"]) return;
      R.each(f.cards.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (window.ResizeObserver) new window.ResizeObserver(tall).observe(f.cards);
      el = section; words = JSON.parse(f["house-top"].dataset.words); today = JSON.parse(f.top.dataset.words);
      el.addEventListener("tapped", tapped); el.addEventListener("tab", function () { close(); }); el.addEventListener("guide", function () { if (el.dataset.guide) close(); }); el.addEventListener("choosing", function (e) { if (e.detail.picks) close(); });
      ["room", "card", "box", "dot"].forEach(function (n) { on(n + "-close", function () { close(); }); });
      ["room", "card"].forEach(function (n) { on(n + "-q-yes", function () { if (yes_) yes_(); }); on(n + "-q-no", function () { inside(""); again(); }); });
      on("room-watch", watch); on("room-delete", function () { gone(false); }); on("room-more-go", function () { unfold("room-more"); }); on("room-join", which);
      R.each([["room-devices", "devices"], ["box-all", "rooms"]], function (x) { on(x[0], function () { var b = f.rail.querySelector('[data-open="' + x[1] + '"]'); if (b && el.dataset.view !== x[1]) b.click(); }); });          /* as the button at the edge does it */
      on("room-move", function () { var id = open.id; close(); if (H.house && H.house.edit) H.house.edit(id); });
      on("room-name-go", function () { typing("room"); }); on("card-name-go", function () { typing("card"); }); on("card-name-more", function () { typing("card"); });
      f["room-rename"].addEventListener("submit", function (e) { e.preventDefault(); var id = open.id; rename("room", "room_name", function (name, was) { return { id: id, name: name, was: was }; }); });
      f["card-rename"].addEventListener("submit", function (e) { e.preventDefault(); var id = open.id; rename("card", "name", function (name) { return { key: id, name: name }; }); });
      on("card-room", function () { el.dispatchEvent(new CustomEvent("room", { detail: { key: open.id, name: f["card-name"].textContent } })); });
      on("card-ask", often); on("card-off", leave); on("card-apart", apart); on("card-rest-go", function () { unfold("card-rest"); });
      on("card-calc", function () { el.dispatchEvent(new CustomEvent("calc", { detail: open.id })); });
      on("box-carried", function () { moved(true); }); on("box-wrong", function () { moved(false); }); on("box-look", function () { close(); el.dispatchEvent(new CustomEvent("look-open")); });
    },
    view: function (view) { if (!el) return; v = view; if (!H.runs()) quick = null; if (open) refresh(); },
    pulse: function (p) { if (!el) return; quick = p; if (open && (open.kind === "thing" || open.kind === "dot") && Date.now() - filled > OFTEN) refresh(); }
  });
})();
