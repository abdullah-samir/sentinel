/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The view Rooms in the drawer of the page Radar, lens "Now": every room of the home in the owner's order, how well it is
   noticed, what stands there, where somebody moves, "Watch". A tap on a row opens it in place: the box's sentence about it,
   what would help, renaming, joining, deleting, its place in the list. A deleted room rests at the end of the list.
   Above it what is told now, below it a new room, the walk, and "another place".

   The box decides what is told and what each room is called; here it is only shown and asked for. A row is made once and
   then changed, because somebody may be typing in it or about to press it. It draws only while it is looked at. */
(function () {
  "use strict";
  var R = window.Radio, H = window.RadarHome, L = window.RadarLog, D = window.RadarRooms;
  if (!R || !H || !D || !L) return;
  var REST = 3, READY = 9, TWELVE = 12, SOON = 90, TITLE = 46;           /* deleted rooms and ready names that stand there at once; rooms of a walk; seconds: "just now"; letters of a headline */
  var el = null, f = {}, words, v = {}, rows = {}, gones = {}, open = "", act = null, lens = "now", all = false, adding = false, order = null, news = "", tall = 0;
  /* open: the id of the open row; act(quiet): ends what it does (a name that is typed, a question); order: as somebody has just put the rooms; news: what the box said to "Watch"; tall: how high the card about it is */

  function show(e, yes) { if (e && e.hidden === !!yes) e.hidden = !yes; }
  function set(e, name, value) { if (e.getAttribute(name) !== value) e.setAttribute(name, value); }
  function look(e, cls) { if (e.className !== cls) e.className = cls; }
  function mark(e, cls, yes) { if ((" " + e.className + " ").indexOf(" " + cls + " ") >= 0 !== !!yes) e.classList.toggle(cls, !!yes); }
  function list(x) { return Array.isArray(x) ? x : []; }
  function word(x) { return typeof x === "string" ? x : ""; }
  function number(x) { return typeof x === "number" && isFinite(x) ? x : 0; }
  function record(x) { return x && typeof x === "object" && !Array.isArray(x) ? x : null; }
  function fill(text, values) { return text.replace(/\{(\w+)\}/g, function (_, name) { return values[name]; }); }
  function make(tag, cls, said, press) { var e = R.make(tag, cls, said); if (tag === "button") { e.type = "button"; e.addEventListener("click", press); } return e; }
  function near(e) { if (e.scrollIntoView) e.scrollIntoView({ block: "nearest" }); }
  function drop(e) { if (e.parentNode) e.parentNode.removeChild(e); }

  function book() { return record(v.rooms) || {}; }
  function lit() { return record(v.lit) || {}; }
  function watched() { return list(book().watched).filter(word); }
  function rooms() {
    var now = H.rooms().slice();
    return order ? now.sort(function (a, b) { return order.ids.indexOf(a.id) - order.ids.indexOf(b.id); }) : now;
  }
  function ids() { return rooms().map(function (x) { return x.id; }); }

  /* --- what a row says ---------------------------------------------------------------------------------------- */
  function guessed(x) { return x.walk !== true && !!words.guess[x.word]; }                  /* before a walk nothing may look measured */
  function graded(x) { return guessed(x) ? words.guess[x.word] : words.grade[x.word] || words.grade.unknown; }
  function ago(id) { var s = number((record(v.ago) || {})[id]); return !s ? "" : s < SOON ? words.now.just : fill(words.now.ago, { n: Math.round(s / 60) }); }
  function moves(id) { return lit().named === id ? "named" : list(lit().also).indexOf(id) >= 0 ? "also" : ago(id) ? "ago" : ""; }
  function there(id, whole) {
    var n = H.things().filter(function (t) { return t["in"] === id && t.kind !== "box" && t.name; }).map(function (t) { return t.name; });
    return !n.length ? H.plan ? words.nothing : "" : whole || n.length <= 3 ? n.join(", ") : fill(words.more, { names: n[0], n: n.length - 1 });
  }
  function tile() { var i = R.make("i", "rd-grade"); i.setAttribute("aria-hidden", "true"); [1, 2, 3].forEach(function () { i.appendChild(R.make("i")); }); return i; }

  function row(id) {
    var r = { id: id, li: R.make("li", "rd-rm"), tile: tile(), name: R.make("b"), now: R.make("span", "rd-rm-now"), about: R.make("span", "rd-rm-in"), more: R.make("div", "rd-rm-more"), said: R.make("span") }, top = R.make("span", "rd-rm-name");
    r.head = make("button", "rd-rm-head", null, function () { toggle(id); });
    r.watch = make("button", "rd-rm-watch", null, function () { watch(id); });
    top.appendChild(r.name); top.appendChild(r.now);
    [r.tile, top, r.about].forEach(function (e) { r.head.appendChild(e); });
    r.watch.appendChild(D.sign("eye")); r.watch.appendChild(r.said);
    r.li.dataset.id = id; r.li.setAttribute("data-id", id); r.more.hidden = true;
    [r.head, r.watch, r.more].forEach(function (e) { r.li.appendChild(e); });
    return r;
  }
  function paint(r, x, i, of) {
    var is = moves(x.id), one = of === 1, whole = open === x.id, things = there(x.id, whole), mine = watched().indexOf(x.id) >= 0, says = graded(x), when = ago(x.id);
    look(r.li, "rd-rm" + (is === "named" ? " is-lit" : is === "also" ? " is-also" : "") + (whole ? " is-open" : "") + (r.asks ? " is-asked" : ""));
    look(r.tile, "rd-grade" + (guessed(x) ? " is-guess" : "")); set(r.tile, "data-word", words.grade[x.word] ? x.word : "unknown");
    R.text(r.name, x.name); R.text(r.now, is === "ago" ? when : is ? words.now[is] : ""); show(r.now, is);
    R.text(r.about, [one ? "" : says, things].filter(Boolean).join(" \u00b7 "));                   /* before the plan is here nobody knows whether nothing stands there */
    set(r.head, "aria-expanded", String(whole));
    set(r.head, "aria-label", [x.name + ".", is === "ago" ? fill(words.says.ago, { t: when }) : is ? words.says[is] : "", one ? "" : says + ".", things && things + "."].filter(Boolean).join(" "));
    show(r.watch, !one); set(r.watch, "aria-pressed", String(mine)); R.text(r.said, mine ? words.watching : words.watch);
    look(r.watch, "rd-rm-watch" + (x.word === "not walked" && !mine ? " is-shut" : "")); set(r.watch, "aria-label", fill(words.watch_only, { room: x.name }));
    show(r.more, whole); if (whole) inside(r, x, i, of);
  }

  /* --- an open row: the sentence, the help, the buttons; or a name that is typed, or a question ------------------ */
  function stop(quiet) { var end = act; act = null; if (end) end(quiet); }
  function toggle(id) {
    stop(true); open = open === id ? "" : id; draw();
    if (open && rows[id]) near(rows[id].li);
  }
  function parts(r) {
    var e = { say: R.make("p", "rd-rm-say"), help: R.make("p", "mo-say"), helps: R.make("span"), acts: R.make("p", "rd-rm-acts"), order: R.make("span", "rd-order") };
    e.again = make("button", "rd-link", words.again, function () { el.dispatchEvent(new CustomEvent("walk-open")); });
    [["name", "btn sm", words.rename, rename, "rename"], ["join", "btn sm", words.join, into, "into"], ["gone", "btn sm danger", words.gone, gone, "gone"], ["up", "", null, function () { move(r, -1); }, "up"], ["down", "", null, function () { move(r, 1); }, "down"]]
      .forEach(function (b) { e[b[0]] = make("button", b[1], b[2], function () { b[3](r); }); e[b[0]].setAttribute("data-act", b[4]); });
    e.up.appendChild(D.sign("up")); e.down.appendChild(D.sign("down")); e.order.appendChild(e.up); e.order.appendChild(e.down);
    e.help.appendChild(e.helps); e.help.appendChild(e.again);
    [e.name, e.join, e.gone, e.order].forEach(function (b) { e.acts.appendChild(b); });
    [e.say, e.help, e.acts].forEach(function (b) { r.more.appendChild(b); });
    return e;
  }
  function inside(r, x, i, of) {
    var e = r.parts = r.parts || parts(r), never = x.word === "not walked", help = word(x.help) || (never && of > TWELVE ? words.twelve : ""), again = never && H.runs();
    if (r.form && r.wish === x.name) { stop(true); return; }                              /* "Try again" in the message has worked */
    R.text(e.say, word(x.say)); show(e.say, word(x.say) && !r.asks); R.text(e.helps, help ? help + " " : ""); show(e.again, again); show(e.help, (help || again) && !r.asks);
    show(e.acts, !r.asks && !r.form); show(e.join, of > 1); show(e.order, of > 1);
    [[e.up, words.up, i === 0], [e.down, words.down, i === of - 1]].forEach(function (b) { set(b[0], "aria-label", fill(b[1], { room: x.name })); if (b[0].disabled !== b[2]) b[0].disabled = b[2]; });
  }
  /* A question about a room stands in its row, in the place of its buttons */
  function ask(r, q) {
    var shut = q.shut;
    stop(true); open = r.id; r.asks = true; draw();
    q.at = r.more; q.is = [r.li]; q.from = q.from || r.head;
    q.shut = function () { r.asks = false; act = null; if (shut) shut(); draw(); };
    act = D.question(q);
  }
  function rename(r) {
    var x = H.room(r.id), S = window.RadarSteps, form = R.make("form", "rd-rename"), field = R.make("input"), ok = R.make("button", "btn primary", words.save);
    if (!x) return;
    field.type = "text"; field.maxLength = 40; field.setAttribute("maxlength", "40"); field.autocomplete = "off"; field.value = x.name; field.setAttribute("aria-label", words.named); ok.type = "submit";
    function end(quiet) {
      if (r.form !== form) return;
      r.form = null; act = null; drop(form); if (S) S.done("name");
      draw(); if (quiet !== true && r.parts) r.parts.name.focus({ preventScroll: true });
    }
    D.typed(form, field, function (name) {
      var was = H.name(r.id);
      field.value = name; r.wish = name;
      if (name === was) { end(); return; }
      ok.disabled = true;
      H.order("room_name", { id: r.id, name: name, was: was }, function () { H.order("room_name", { id: r.id, name: was, was: name }); }).then(function (a) {
        ok.disabled = false;
        if (a.ok) { end(); return; }
        if (a.data.join) { taken(r.id, a.data.join, name); return; }
        field.setAttribute("aria-invalid", "true");                    /* what was typed stays there; the message says why */
      });
    });
    form.appendChild(field); form.appendChild(ok); stop(true); r.form = form; r.wish = ""; act = end;
    draw(); r.more.appendChild(form); near(r.li); field.focus(); if (field.select) field.select();
    if (S) S.over("name", end);
  }

  /* --- deleting, joining, bringing back: nothing is thrown away, each of them can be undone ------------------------- */
  function gone(r) {
    var x = H.room(r.id), title = x && fill(words.gone_ask, { room: x.name });
    if (!x) return;                              /* another page was quicker */
    function undo() { H.order("room_back", { id: r.id }); }
    H.order("room_gone", { id: r.id }, undo).then(function (a) {
      if (a.ok) { left(r); return; }
      if (!a.data.ask || !rows[r.id]) return;
      var said = D.first(word(a.data.ask), title);
      ask(r, { title: said[0], say: said[1], gone: true, from: r.parts && r.parts.gone, buttons: [[fill(words.gone_yes, { room: x.name }), function () {
        H.order("room_gone", { id: r.id, sure: true }, undo).then(function (b) { if (b.ok) left(r); });
      }, "danger"], [words.gone_no]] });
    });
  }
  /* A room leaves the list: the focus goes to the next one */
  function left(r, to) {
    var them = ids(), at = them.indexOf(r.id), next = rows[to] || rows[them[at + 1]] || rows[them[at - 1]], held = document.activeElement;
    if (open === r.id) open = "";
    if (next && (!held || held === document.body || !document.body.contains(held) || r.li.contains(held))) next.head.focus({ preventScroll: true });
    draw();
  }
  function into(r) {
    var chips = R.make("p", "rd-chips");
    D.chips(chips, rooms().filter(function (o) { return o.id !== r.id; }).map(function (o) { return { id: o.id, name: o.name }; }), function () { return false; }, function (o) { join(r, o); });
    ask(r, { title: fill(words.into, { room: H.name(r.id) }), body: chips, from: r.parts.join, buttons: [[words.cancel]] });
  }
  function joined(id, to, r) {
    H.order("room_join", { id: id, into: to, sure: true }, function () { H.order("room_back", { id: id }); }).then(function (a) { if (a.ok && r) left(r, to); });
  }
  function join(r, o) {
    R.ask("motion", "room_join", { id: r.id, into: o.id }, true).then(function (a) {
      if (!a.data.ask) { H.say(a.words); return; }
      var said = D.first(word(a.data.ask), fill(words.join_ask, { room: H.name(r.id), other: o.name }));
      ask(r, { title: said[0], say: said[1], from: r.parts.join, buttons: [[words.join_yes, function () { joined(r.id, o.id, r); }, "primary"], [words.join_no]] });
    });
  }
  /* Another room has this name already: the two may be one. `id` may be a room that was deleted */
  function taken(id, other, name) {
    var at = rows[id] || rows[other];
    if (!at || !H.room(other)) return;
    ask(at, { title: fill(words.taken[0], { room: name || H.name(other) }), say: words.taken[1], from: at.head, buttons: [[words.join_yes, function () { joined(id, other, rows[id]); }, "primary"], [words.join_no]] });
  }
  function back(id) { H.order("room_back", { id: id }).then(function (a) { if (!a.ok && a.data.join) taken(id, a.data.join); }); }
  function move(r, by) {
    var them = ids(), i = them.indexOf(r.id), held = document.activeElement;
    if (i < 0 || i + by < 0 || i + by >= them.length) return;
    them.splice(i + by, 0, them.splice(i, 1)[0]);
    order = { ids: them, until: Date.now() + 4000 }; draw(); near(r.li);
    if (held && r.li.contains(held)) (held.disabled ? r.parts[by < 0 ? "down" : "up"] : held).focus({ preventScroll: true });
    H.order("room_order", { ids: them }, false).then(function (a) { if (!a.ok) { order = null; draw(); } });
  }

  /* --- watching only some rooms ---------------------------------------------------------------------------- */
  function tell(them, likely, undo) { return H.order("watch_rooms", { ids: them, likely: likely }, undo); }
  function watch(id) {                           /* the box refuses a room that was not walked through: then the walk is offered in its row */
    var them = watched(), r = rows[id];
    function first(a) { return !!rows[id] && /^Walk through it/.test(a.words); }
    r.watch.disabled = true;
    H.order("watch_rooms", { ids: them.indexOf(id) < 0 ? them.concat(id) : them.filter(function (i) { return i !== id; }), likely: book().likely === true }, false, first).then(function (a) {
      r.watch.disabled = false;
      if (a.ok) news = a.words;
      else if (first(a)) ask(r, { title: a.words, say: words.shut, from: r.watch, buttons: (H.runs() ? [[words.shut_yes, function () { el.dispatchEvent(new CustomEvent("walk-open")); }, "primary"]] : []).concat([[words.shut_no]]) });
    });
  }
  function told() {
    var mine = watched().map(H.name).filter(Boolean), says = record(book().tells_say) || {}, page = f["rooms-page"], was = f["rooms-told"].hidden, down = page.scrollTop > 8;
    show(f["rooms-told"], mine.length);
    if (mine.length) {
      R.text(f["rooms-told-word"], fill(words[(list(book().list).some(function (x) { return x && x.walk === true; }) ? "told" : "picked") + (mine.length > 1 ? "_more" : "")], { room: D.both(mine) }));
      R.text(f["rooms-told-say"], [book().tells === "all" ? word(says.small) : "", word(says.note), words.alarm].filter(Boolean).join(" "));
      set(f["rooms-told-likely"], "aria-checked", String(book().likely === true));
      show(f["rooms-told-then"], book().likely === true); R.text(f["rooms-told-then"], fill(words.likely, { room: mine[0] }));
    }
    /* it comes above the list: whoever has scrolled down keeps his row under the finger, and reads it in the message */
    tall = f["rooms-told"].offsetHeight || tall;
    if (down && was !== f["rooms-told"].hidden) page.scrollTop += (was ? 1 : -1) * (tall + 14);
    if (news) { if (down || !mine.length) H.say(news); news = ""; }
  }

  /* --- the list ------------------------------------------------------------------------------------------------ */
  function put(li, before) { if (li.parentNode !== f.rooms || li.previousSibling !== before) f.rooms.insertBefore(li, before ? before.nextSibling : f.rooms.firstChild); }
  function keep(of, those) { Object.keys(of).forEach(function (id) { if (!those[id]) { drop(of[id].li); delete of[id]; } }); }
  function draw() {
    if (!el || el.dataset.view !== "rooms") return;
    var now = rooms(), those = {}, before = null, q = record(v.question), asks = q && q.id === "home", none = words[asks ? "none_here" : "none"], box = word(book().box);
    show(f["rooms-lens"], now.length > 1); if (now.length < 2) lens = "now";
    R.each(f["rooms-lens"].children, function (b) { set(b, "aria-pressed", String(b.dataset.lens === lens)); });
    show(f["rooms-now"], lens === "now"); show(f["rooms-hour"], lens === "hour");
    if (lens !== "now") return;
    told(); place(asks ? q : null);
    show(f["rooms-none"], !now.length); R.text(f["rooms-none-word"], none[0]); R.text(f["rooms-none-say"], none[1]);
    show(f["box-line"], now.length); R.text(f["box-room"], box || words.devices.room); mark(f["box-room"], "is-none", !box);
    if (f.rooms.dataset.mine !== "yes") { f.rooms.dataset.mine = "yes"; R.clear(f.rooms); }                    /* what the server wrote is for a page without scripts */
    if (open && !now.some(function (x) { return x.id === open; })) { stop(true); open = ""; }
    now.forEach(function (x, i) {
      var r = rows[x.id] = rows[x.id] || row(x.id);
      those[x.id] = true; paint(r, x, i, now.length); put(r.li, before); before = r.li;
    });
    keep(rows, those);
    rest(before); fresh(now); walk(now);
    show(f["rooms-other"], now.length && !asks && f["rooms-other"].dataset.asks !== "yes");
  }
  /* Deleted rooms, the newest first; one that was joined to another says to which */
  function resting(id) {
    var r = { li: R.make("li", "rd-rm is-gone"), name: R.make("b"), about: R.make("span", "rd-rm-in") }, head = R.make("span", "rd-rm-head"), name = R.make("span", "rd-rm-name");
    r.button = make("button", "btn sm", null, function () { back(id); }); r.button.setAttribute("data-back", id);
    name.appendChild(r.name); [tile(), name, r.about].forEach(function (e) { head.appendChild(e); }); r.li.appendChild(head); r.li.appendChild(r.button);
    r.li.dataset.id = id; r.li.setAttribute("data-id", id);
    return r;
  }
  function rest(before) {
    var them = list(book().gone).filter(function (g) { return g && word(g.id) && word(g.name); }), few = all ? them : them.slice(0, REST), n = them.length - few.length, those = {}, r;
    few.forEach(function (g) {
      r = gones[g.id] = gones[g.id] || resting(g.id); those[g.id] = true;
      R.text(r.name, g.name); mark(r.li, "is-into", word(g.into));
      R.text(r.about, word(g.into) ? fill(words.part, { room: g.into }) : fill(L.sameDay(number(g.at), L.now()) ? words.deleted : words.deleted_on, { t: L.when(number(g.at)) }));
      R.text(r.button, word(g.into) ? words.apart : words.back); set(r.button, "aria-label", r.button.textContent + ": " + g.name);
      put(r.li, before); before = r.li;
    });
    if (n > 0) {
      r = gones.rest = gones.rest || { li: R.make("li", "rd-rm is-gone"), button: make("button", "rd-link", null, function () { all = true; draw(); }) }; those.rest = true;
      if (!r.button.parentNode) r.li.appendChild(r.button);
      R.text(r.button, fill(n > 1 ? words.rest : words.rest_1, { n: n })); put(r.li, before);
    }
    keep(gones, those);
  }

  /* --- a new room, the walk, another place ------------------------------------------------------------------------ */
  function fresh(now) {
    var ready = list(book().ready).filter(word).slice(0, READY).map(function (n) { return { id: "", name: n, ready: true }; });
    show(f["rooms-add"], true); mark(f["rooms-add"], "is-typed", f["rooms-new"].value);
    show(f["rooms-ready"], ready.length && (adding || !now.length));
    if (!f["rooms-ready"].hidden) D.chips(f["rooms-ready"], ready, function () { return false; }, function (x) { add(x.name); });
  }
  function add(name) {
    H.order("room_add", { name: name }, false).then(function (a) {
      if (full(a, function () { add(name); }) || a.ok || f["rooms-new"].value) return;
      f["rooms-new"].value = name; draw();                               /* what was refused can be corrected */
    });
  }
  /* The box keeps the rooms of 24 places. One more needs the room of the one that was used longest ago, and only the owner may
     say so: the box names it and what is lost with it. `again`: what was wanted. True: it is asked */
  function full(a, again) {
    if (a.ok || a.data.full !== true) return false;
    R.ask("motion", "home_gone", {}, true).then(function (b) {
      if (!b.data.ask) { H.say(b.words || a.words); return; }
      var said = D.first(word(b.data.ask));
      stop(true);
      act = D.question({ at: f["rooms-now"], title: said[0], say: said[1], gone: true, shut: function () { act = null; }, buttons: [[words.forget_yes, function () {
        H.order("home_gone", { sure: true, home: word(b.data.home) }, false).then(function (c) { if (c.ok) again(); });
      }, "danger"], [words.forget_no]] });
    });
    return true;
  }
  /* One card, and what it says depends on where the walk is: [headline, sentence, button, is it the first thing to do] */
  function step() {
    var x = book(), w = words.walk, going = record(x.walk), draft = record(x.draft), p = record(x.proof), left = D.leftOut().map(function (r) { return r.name; }), on = H.runs(), at = going && H.name(word(going["in"])), why = word(x.say), two = D.first(why), name = p ? fill(w.proof, { r: number(p.right), n: number(p.of) }) : w.none[0];
    if (going) return [w.run[0], at ? fill(w.run_in, { room: at }) : w.run[1], w.open, true];
    if (x.busy === true) return [w.busy[0], w.busy[1], "", false];
    if (draft) return [w.draft, D.interrupted(draft), w.open, true];
    if (why && !/^Walk /.test(why)) return two[1] && two[0].length < TITLE ? [two[0].replace(/\.$/, ""), two[1], p ? w.open : on ? w.begin : "", false] : [name, why, p ? w.open : on ? w.begin : "", !p];
    if (p) return [name, fill(p.ok === false ? w.of_not : left.length ? w.of_left : w.of, { day: L.day(number(p.at)), rooms: D.both(left) }), w.open, false];
    return on ? [w.none[0], w.none[1], w.begin, true] : [w.off[0], w.off[1], "", false];
  }
  function walk(now) {
    var says = step();
    show(f["rooms-walk"], now.length); show(f["rooms-walk-card"], now.length > 1); show(f["rooms-walk-one"], now.length === 1);
    R.text(f["rooms-walk-word"], says[0]); R.text(f["rooms-walk-say"], says[1]); R.text(f["rooms-walk-go"], says[2]); show(f["rooms-walk-go"], says[2]);
    mark(f["rooms-walk-card"], "is-first", says[3]); mark(f["rooms-walk-go"], "primary", says[3]);
  }
  /* A new place, or the home behind a new router? That question of the box stands here, because here is what it changes */
  function place(q) {
    var at = f["rooms-asks"], is = q ? [q.say, q.yes, q.no].join("|") : "", said, box, acts, head;
    if ((at.dataset.is || "") === is) return;
    at.dataset.is = is; R.clear(at);
    if (!q) return;
    said = D.first(word(q.say)); box = R.make("div", "rd-ask"); acts = R.make("p", "r-acts"); head = R.make("p");
    function busy(yes) { R.each(acts.children, function (b) { b.disabled = yes; }); }
    function answer(yes) { return function me() { busy(true); H.order("answer", { id: "home", yes: yes }).then(function (a) { busy(false); full(a, me); }); }; }
    head.appendChild(R.make("b", "", said[0])); box.appendChild(head); if (said[1]) box.appendChild(R.make("p", "", said[1]));
    acts.appendChild(make("button", "btn primary", word(q.yes), answer(true))); if (word(q.no)) acts.appendChild(make("button", "btn", word(q.no), answer(false)));
    box.setAttribute("role", "group"); box.setAttribute("aria-label", said[0]); box.appendChild(acts); at.appendChild(box);
  }
  function other() {
    var was = word((record(book().home) || {}).id), line = f["rooms-other"];
    stop(true); line.dataset.asks = "yes"; draw();
    act = D.question({ at: f["rooms-now"], title: words.other[0], say: words.other[1], from: f["rooms-other-go"], shut: function () { line.dataset.asks = ""; act = null; draw(); },
                       buttons: [[words.other_yes, function me() { H.order("home_new", {}, was ? function () { H.order("home_same", { home: was }); } : null).then(function (a) { full(a, me); }); }], [words.other_no]] });
  }
  function choose(name) { if (lens !== name) { stop(true); lens = name; draw(); el.dispatchEvent(new CustomEvent("lens")); } }
  function away() { stop(true); open = ""; adding = all = false; lens = "now"; f["rooms-new"].value = ""; }

  R.part("motion", {
    init: function (section) {
      R.each(section.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f["rooms-page"]) return;
      el = section; words = JSON.parse(f["rooms-page"].dataset.words);
      function on(name, fn) { f[name].disabled = false; f[name].addEventListener("click", fn); }
      R.each(f["rooms-lens"].children, function (b) { b.addEventListener("click", function () { choose(b.dataset.lens); }); });
      on("box-room", function () { el.dispatchEvent(new CustomEvent("room", { detail: { key: "box", name: "" } })); });
      on("rooms-told-all", function () { var was = watched(), likely = book().likely === true; tell([], likely, function () { tell(was, likely); }); });
      on("rooms-told-likely", function () { tell(watched(), book().likely !== true, false); });
      on("rooms-walk-go", function () { el.dispatchEvent(new CustomEvent("walk-open")); }); on("rooms-other-go", other);
      D.typed(f["rooms-add"], f["rooms-new"], function (name) { add(name); draw(); });
      f["rooms-new"].addEventListener("focus", function () { if (!adding) { adding = true; draw(); } });
      f["rooms-new"].addEventListener("input", function () { mark(f["rooms-add"], "is-typed", f["rooms-new"].value); });
      f["rooms-new"].addEventListener("keydown", function (e) { if (e.key === "Escape") { e.preventDefault(); f["rooms-new"].value = ""; adding = false; f["rooms-new"].blur(); draw(); } });
      el.addEventListener("view", function () { if (el.dataset.view !== "rooms") away(); draw(); });
      el.addEventListener("plan", draw);
    },
    view: function (view) {
      if (!el) return;
      v = view;
      if (order && (Date.now() > order.until || order.ids.join() === H.rooms().map(function (x) { return x.id; }).join())) order = null;
      draw();
    }
  });
})();
