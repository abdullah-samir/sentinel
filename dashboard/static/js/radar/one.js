/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The view Devices in the drawer of the page Radar: one row for each device, the box first, those without a line now last.
   A tap on a row opens it in place: the lines of one that has several entries, "Ask more often", its name, "Leave out".
   The chip beside it says in which room it stands. While somebody chooses (choose.js) a tap ticks the row, and the bar at
   the lower edge makes the ticked entries one device; the box asks when they stand in two rooms or look like two boxes.
   Above the list stands what the box itself takes for one device, never more than one such card. */
(function () {
  "use strict";
  var R = window.Radio, H = window.RadarHome, D = window.RadarRooms;
  if (!R || !H || !D) return;
  var LIMIT = 1 / 3, CALM = .2, REST = ["rests", "held", "bears"];                  /* shares: something moves near that line; nothing to show; the box asks as usual for a while */
  var el = null, f = {}, words, v = {}, rows = {}, open = "", act = null, picks = null, last = 0, wanted = "";
  /* open: the key of the open row; act(quiet): ends a question or a name that is typed; picks: {key: true} while somebody chooses; wanted: the row to open as soon as it is there */

  function show(e, yes) { if (e && e.hidden === !!yes) e.hidden = !yes; }
  function set(e, name, value) { if (e.getAttribute(name) !== value) e.setAttribute(name, value); }
  function look(e, cls) { if (e.className !== cls) e.className = cls; }
  function list(x) { return Array.isArray(x) ? x : []; }
  function word(x) { return typeof x === "string" ? x : ""; }
  function number(x) { return typeof x === "number" && isFinite(x) ? x : 0; }
  function record(x) { return x && typeof x === "object" && !Array.isArray(x) ? x : null; }
  function fill(text, values) { return text.replace(/\{(\w+)\}/g, function (_, name) { return values[name]; }); }
  function make(tag, cls, said, press) { var e = R.make(tag, cls, said); if (tag === "button") { e.type = "button"; e.addEventListener("click", press); } return e; }
  function near(e) { if (e.scrollIntoView) e.scrollIntoView({ block: "nearest" }); }
  function drop(e) { if (e.parentNode) e.parentNode.removeChild(e); }
  function looked() { return el && el.dataset.view === "devices"; }

  /* --- what there is: the box, every row of the radar, and what has no line now ------------------------------------ */
  function kindOf(p) { return p.ear ? "ear" : /^(router|phone|light)$/.test(p.kind) ? p.kind : "fixed"; }
  function nameless(p) { return fill(words.nameless, { b: words.band[p.band] || words.band["2.4"] }); }
  function nameOf(p) { return word(p.name) || (p.kind === "light" ? words.kind.light.slice(0, 1).toUpperCase() + words.kind.light.slice(1) : nameless(p)); }
  function devices() {
    var out = [{ key: "box", name: words.box[0], kind: "box", "in": word((record(v.rooms) || {}).box_id), p: null, line: true }], off = !H.runs();
    list(record(v.map) && v.map.points).forEach(function (p, i) {
      if (p && typeof p === "object" && p.key) out.push({ key: String(p.key), name: nameOf(p), kind: kindOf(p), "in": word(p["in"]), stands: typeof p.room === "string", p: p, at: i, line: true });
    });
    H.things().forEach(function (t) { if (!t.line) out.push({ key: t.key, name: t.name, kind: off ? t.kind : "none", "in": t["in"], stands: true, p: null, line: false, ear: t.ear }); });
    return out;
  }
  function hears(letter) {
    var n = number((list(v.ears && v.ears.all).filter(function (e) { return e && e.letter === letter; })[0] || {}).devices);
    return n ? fill(n === 1 ? words.hears_1 : words.hears, { n: n }) : "";
  }
  function lines(p) { return list(p && p.one && p.one.lines).filter(function (l) { return l && word(l.key); }); }
  function about(x) {                            /* the small line below the name */
    var p = x.p, them = lines(p), battery;
    if (x.key === "box") return words.box[1];
    if (!p) return H.runs() ? words.no_line : "";
    if (p.on === false) return words.off;
    battery = p.more && /^This one runs on a battery/.test(word(p.more.warn));
    return [them.length > 1 ? fill(words.lines, { n: them.length, b: them.map(function (l) { return words.band[l.band] || ""; }).filter(function (b, i, all) { return b && all.indexOf(b) === i; }).join(", ") }) : "",
            x.kind === "ear" ? hears(p.ear) || words.kind.ear : them.length > 1 || x.kind === "light" ? "" : words.kind[x.kind], them.length > 1 || x.kind === "ear" ? "" : words.ring[{ near: 1, middle: 2, far: 3 }[p.ring] || p.ring],
            them.length > 1 || x.kind === "ear" ? "" : battery ? words.battery : words.band[p.band],
            p.watched === false ? words.out : p.used === false ? words.waits : p.carried === true ? words.carried : ""].filter(Boolean).join(" \u00b7 ");
  }

  function row(key) {
    var r = { key: key, li: R.make("li", "rd-dev"), title: R.make("b"), name: R.make("span"), sign: R.make("span", "rd-n"), many: R.make("span"), about: R.make("span"), meter: R.make("span", "mo-meter"), fill: R.make("i"), more: R.make("div", "rd-dev-more") }, mark = R.make("i", "rd-dev-mark");
    r.head = make("button", "rd-dev-head", null, function () { if (picks) el.dispatchEvent(new CustomEvent("pick", { detail: key })); else toggle(key); });
    r.room = make("button", "rd-at", null, function () { el.dispatchEvent(new CustomEvent("room", { detail: { key: key, name: r.name.textContent } })); });
    mark.setAttribute("aria-hidden", "true"); r.meter.setAttribute("aria-hidden", "true"); r.meter.appendChild(r.fill);
    r.sign.appendChild(D.sign("faster")); r.sign.appendChild(r.many); r.sign.title = words.asked; r.sign.setAttribute("aria-label", words.asked);
    r.title.appendChild(r.name); r.title.appendChild(r.sign);
    [mark, r.title, r.about, r.meter].forEach(function (e) { r.head.appendChild(e); });
    r.li.dataset.key = key; r.li.setAttribute("data-key", key); r.room.setAttribute("data-room-of", key); r.more.hidden = true;
    [r.head, r.room, r.more].forEach(function (e) { r.li.appendChild(e); });
    return r;
  }
  function paint(r, x) {
    var p = x.p, more = p && record(p.more), whole = open === x.key && !picks, mine = !!(picks && picks[x.key]), off = p && p.on === false, room = H.name(x["in"]), small = about(x);
    r.at = p ? x.at : -1; r.x = x;
    look(r.li, "rd-dev k-" + x.kind + (lines(p).length > 1 ? " is-one" : "") + (whole ? " is-open" : "") + (mine ? " is-chosen" : "") + (off ? " is-off" : "") + (r.asks ? " is-asked" : ""));
    R.text(r.name, x.name); show(r.sign, more && more.on === true && !off); if (more && more.on === true) { R.text(r.many, fill(words.a_second, { n: Math.round(number(more.asked)) })); look(r.sign, "rd-n" + (REST.indexOf(more.is) >= 0 ? " is-rests" : "")); }
    R.text(r.about, (picks && room ? room + (small ? " \u00b7 " : "") : "") + small);
    if (picks) { set(r.head, "role", "checkbox"); set(r.head, "aria-checked", String(mine)); if (r.head.getAttribute("aria-expanded") !== null) r.head.removeAttribute("aria-expanded"); }
    else { if (r.head.getAttribute("role") !== null) { r.head.removeAttribute("role"); r.head.removeAttribute("aria-checked"); } set(r.head, "aria-expanded", String(whole)); }
    show(r.room, x.key === "box" || x.stands); R.text(r.room, room || words.room); look(r.room, "rd-at" + (room ? "" : " is-none")); set(r.room, "aria-label", x.name + ", " + (room || words.room));
    show(r.more, whole); if (whole) inside(r, x);
  }

  /* --- an open row ---------------------------------------------------------------------------------------------- */
  function stop(quiet) { var end = act; act = null; if (end) end(quiet); }
  function toggle(key) {
    stop(true); wanted = ""; open = open === key ? "" : key; draw();
    if (open && rows[key]) near(rows[key].li);
  }
  function parts(r) {
    var e = { lines: R.make("ul", "rd-lines"), by: R.make("p", "rd-dev-acts"), who: R.make("span", "mo-say"), acts: R.make("p", "rd-dev-acts"), asks: R.make("button", "rd-switch", ""), why: R.make("span", "mo-say"), say: R.make("p", "mo-say"), them: {} };
    e.apart = make("button", "btn sm", words.apart, function () { apart(r); }); e.apart.setAttribute("data-apart", r.key);
    e.asks.type = "button"; e.asks.setAttribute("role", "switch"); e.asks.setAttribute("data-more", r.key); e.asks.appendChild(R.make("i")); e.asks.appendChild(R.make("span", "", words.more)); e.asks.addEventListener("click", function () { asked(r); });
    e.say.id = "rd-more-" + r.key; e.say.setAttribute("id", e.say.id); e.asks.setAttribute("aria-describedby", e.say.id);
    e.name = make("button", "btn sm", words.rename, function () { rename(r); }); e.name.setAttribute("data-act", "rename");
    e.leave = make("button", "btn sm", null, function () { leave(r); }); e.leave.setAttribute("data-leave", r.key);
    e.by.appendChild(e.who); e.by.appendChild(e.apart); [e.asks, e.why, e.name, e.leave].forEach(function (b) { e.acts.appendChild(b); });
    [e.lines, e.by, e.acts, e.say].forEach(function (b) { r.more.appendChild(b); });
    return e;
  }
  function inside(r, x) {
    var e = r.parts = r.parts || parts(r), p = x.p, more = p && record(p.more), them = lines(p), bound = !!(p && record(p.one)), keep = {}, before = null, off = p && p.on === false, busy = r.asks || r.form, why;
    if (r.form && r.wish === x.name) { stop(true); return; }                              /* "Try again" in the message has worked */
    them.forEach(function (l) {
      var one = e.them[l.key] = e.them[l.key] || { li: R.make("li"), name: R.make("b"), about: R.make("span"), said: R.make("span"), stands: R.make("em", "", words.stands) };
      if (!one.button) { one.about.appendChild(one.said); one.about.appendChild(one.stands); one.button = make("button", "btn sm", words.out_of, function () { apart(r, l.key); }); [one.name, one.about, one.button].forEach(function (b) { one.li.appendChild(b); }); }
      keep[l.key] = true; R.text(one.name, [word(l.name) || x.name, words.band[l.band]].filter(Boolean).join(", "));
      R.text(one.said, fill(number(l.rate) >= 1.5 ? words.line : words.line_1, { dbm: l.dbm === null ? "" : String(Math.round(number(l.dbm))).replace("-", "\u2212"), n: Math.round(number(l.rate)) }) + (l.stands === true ? " \u00b7 " : ""));
      show(one.stands, l.stands === true); show(one.button, them.length > 2); set(one.button, "aria-label", words.out_of + ": " + one.name.textContent);
      if (one.li.parentNode !== e.lines || one.li.previousSibling !== before) e.lines.insertBefore(one.li, before ? before.nextSibling : e.lines.firstChild);
      before = one.li;
    });
    Object.keys(e.them).forEach(function (k) { if (!keep[k]) { drop(e.them[k].li); delete e.them[k]; } });
    show(e.lines, them.length); show(e.by, bound && !busy);
    if (bound) R.text(e.who, (p.one.by === "box" ? words.by_box : words.by_you) + (them.length < 2 ? " " + words.silent : ""));                  /* the others are not heard now */
    /* the switch, or in its place why there is none */
    why = x.key === "box" ? words.box_say : !p ? H.runs() ? words.no_line_say : "" : off ? "" : x.kind === "ear" ? words.ear_say : x.kind === "light" ? words.light_say : more ? word(more.cannot) : "";
    var can = p && more && !off && !why;
    show(e.acts, !busy); show(e.asks, can); show(e.why, !can && why); R.text(e.why, why);
    set(e.asks, "aria-checked", String(!!(more && more.on === true)));
    show(e.name, x.key !== "box" && x.kind !== "light"); show(e.leave, p); R.text(e.leave, off ? words.use : words.leave);
    show(e.say, can && !busy); R.text(e.say, can ? word(more.say) : "");
  }
  function ask(r, q) {                           /* in the row, in the place of its buttons */
    var shut = q.shut;
    stop(true); r.asks = true; draw();
    q.at = r.more; q.is = [r.li]; q.shut = function () { r.asks = false; act = null; if (shut) shut(); draw(); };
    act = D.question(q);
  }
  function asked(r) {
    var more = record(r.x.p && r.x.p.more), on = !!more && more.on !== true, e = r.parts.asks, said;
    function go() { e.disabled = true; H.order("more", { key: r.key, on: on }).then(function () { e.disabled = false; }); }
    if (!on || !word(more.warn)) { go(); return; }
    said = D.first(more.warn);
    ask(r, { title: said[0], say: said[1], from: e, buttons: [[words.warn_yes, go], [words.warn_no, null, "primary"]] });
  }
  function leave(r) {
    var on = r.x.p && r.x.p.on === false, e = r.parts.leave;
    e.disabled = true;
    H.order("device", { key: r.key, on: on }, function () { H.order("device", { key: r.key, on: !on }); }).then(function () { e.disabled = false; });
  }
  function rename(r) {
    var S = window.RadarSteps, form = R.make("form", "rd-rename"), field = R.make("input"), ok = R.make("button", "btn primary", words.save), was = r.x.p && r.x.name === nameless(r.x.p) ? "" : r.x.name;                      /* "": it had none and was only called by what it is */
    field.type = "text"; field.maxLength = 40; field.setAttribute("maxlength", "40"); field.autocomplete = "off"; field.value = was; field.setAttribute("aria-label", words.named); ok.type = "submit";
    function end(quiet) {
      if (r.form !== form) return;
      r.form = null; act = null; drop(form); if (S) S.done("name");
      draw(); if (quiet !== true && r.parts) r.parts.name.focus({ preventScroll: true });
    }
    D.typed(form, field, function (name) {
      field.value = name; r.wish = name;
      if (name === was) { end(); return; }
      ok.disabled = true;
      var before = was;
      H.order("name", { key: r.key, name: name }, function () { H.order("name", { key: r.key, name: before, was: name }); }).then(function (a) {
        ok.disabled = false; if (typeof a.data.was === "string") before = a.data.was;                   /* the name that somebody had given it; "": none */
        if (a.ok) end(); else field.setAttribute("aria-invalid", "true");
      });
    });
    form.appendChild(field); form.appendChild(ok); stop(true); r.form = form; r.wish = ""; act = end;
    draw(); r.more.appendChild(form); near(r.li); field.focus(); if (field.select) field.select();
    if (S) S.over("name", end);
  }

  /* --- several entries that are one device -------------------------------------------------------------------------- */
  function apart(r, line) {
    var n;
    H.order("one_apart", line ? { key: r.key, line: line } : { key: r.key }, function () { H.order("one_undo", { n: n }, false); }).then(function (a) { n = a.data.n; });
  }
  /* The box may have to ask first: in which of two rooms it stands, or whether two boxes shall be one all the same */
  function bind(verb, args, at, done) {
    var n;
    return H.order(verb, args, function () { H.order("one_undo", { n: n }, false); }).then(function (a) {
      var with_ = function (more) { return function () { bind(verb, Object.assign({}, args, more), at, done); }; }, of = list(a.data.rooms).filter(word);
      if (a.ok) { n = a.data.n; if (done) done(); wanted = word(a.data.key); draw(); return; }
      if (a.data.ask === "rooms") question(at, { title: words.rooms, say: word(a.data.say), buttons: of.map(function (id) { return [H.name(id), with_({ room: id })]; }).concat([[words.cancel]]) });
      else if (a.data.ask === "two") question(at, { title: words.two, say: word(a.data.say), buttons: [[words.two_yes, with_({ sure: true })], [words.two_no, null, "primary"]] });
    });
  }
  function question(at, q) {
    var hides = at === f.chosen ? f["chosen-row"] : f["alike-row"];
    stop(true); show(hides, false); q.at = at; q.is = [at]; q.from = at === f.chosen ? f["one-go"] : f["alike-yes"];
    q.shut = function () { act = null; show(hides, true); };
    act = D.question(q);
  }
  function chosen() { return devices().filter(function (x) { return picks && picks[x.key] && x.key !== "box"; }); }
  function bar() {
    var them = chosen(), n = them.length, strange = them.some(function (x) { return x.kind === "light" || x.kind === "phone"; });
    show(f.chosen, picks);
    if (!picks) return;
    R.text(f["chosen-n"], n ? fill(words.chosen, { n: n }) : ""); show(f["chosen-n"], n); R.text(f["chosen-names"], n ? them.map(function (x) { return x.name; }).join(", ") : words.tap);
    if (f["one-go"].disabled !== (n < 2 || strange)) f["one-go"].disabled = n < 2 || strange;
  }
  /* The card above the list: entries that look like one device, or a device that somebody has put together and that may be two boxes after
     all. The second is a question of the box, and while this view is open it is not asked beside the picture */
  function offer() {
    var a = list(v.alike)[0], keys = a && list(a.keys), names = keys && keys.map(function (k) { return (devices().filter(function (x) { return x.key === k; })[0] || {}).name; });
    var q = record(v.question), two = !!q && /^two:/.test(word(q.id)) && !!word(q.say) && !picks, yes = !two && !!a && keys.length > 1 && names.every(Boolean) && !picks;
    var is = two ? JSON.stringify([q.id, q.say, q.yes, q.no]) : yes ? JSON.stringify([a.id, names, a.why]) : "", said;
    show(f.alike, two || yes);
    if (!is || f.alike.dataset.is === is) return;
    f.alike.dataset.is = is; f.alike.dataset.id = two ? q.id : a.id; f.alike.dataset.two = two ? "1" : ""; R.clear(f["alike-who"]);
    R.text(f["alike-yes"], two ? word(q.yes) : words.alike_yes); R.text(f["alike-no"], two ? word(q.no) : words.alike_no);
    if (two) { said = D.first(q.say); f["alike-who"].appendChild(R.make("b", "", said[0])); R.text(f["alike-why"], said[1]); return; }
    f["alike-who"].appendChild(R.make("span", "", words.alike[0]));
    names.forEach(function (n, i) { if (i) f["alike-who"].appendChild(R.make("span", "", i < names.length - 1 ? ", " : words.alike[1])); f["alike-who"].appendChild(R.make("b", "", n)); });
    f["alike-who"].appendChild(R.make("span", "", words.alike[2])); R.text(f["alike-why"], word(a.why));
  }
  function answer(yes) {                         /* what the box has asked, or what it proposes */
    var n, id = f.alike.dataset.id, asked = !!f.alike.dataset.two;
    function back() { H.order("one_undo", { n: n }, false); }
    if (yes && !asked) { bind("one_yes", { id: id }, f.alike); return; }
    (asked ? H.order("answer", { id: id, yes: yes }, back) : H.order("one_no", { id: id }, back)).then(function (a) { n = a.data.n; });
  }

  /* --- the list --------------------------------------------------------------------------------------------------- */
  function draw() {
    show(f["devices-off"], !H.runs()); if (!picks) show(f.chosen, false);
    if (!looked()) return;
    var them = devices(), keep = {}, before = null;
    if (wanted && them.some(function (x) { return x.key === wanted; })) { open = wanted; }
    if (open && !them.some(function (x) { return x.key === open; })) { stop(true); open = ""; }
    f.devices.classList.toggle("is-choosing", !!picks);
    them.forEach(function (x) {
      var r = rows[x.key] = rows[x.key] || row(x.key);
      keep[x.key] = true; paint(r, x);
      if (r.li.parentNode !== f.devices || r.li.previousSibling !== before) f.devices.insertBefore(r.li, before ? before.nextSibling : f.devices.firstChild);
      before = r.li;
    });
    Object.keys(rows).forEach(function (k) { if (!keep[k]) { drop(rows[k].li); delete rows[k]; } });
    if (wanted && open === wanted) { near(rows[wanted].li); wanted = ""; }
    offer(); bar();
  }
  function meters(p) {                           /* how disturbed each line is at this moment */
    var flow = p && p.waves && Array.isArray(p.waves.rows) ? p.waves.rows[0] : null;
    Object.keys(rows).forEach(function (key) {
      var r = rows[key], x = Array.isArray(flow) && r.at >= 0 ? flow[r.at] : null, wide = typeof x === "number" ? Math.round(100 * Math.min(1, Math.max(.02, x))) : 0;
      if (r.fill.dataset.wide === String(wide)) return;
      r.fill.dataset.wide = String(wide); r.fill.style.width = wide + "%"; look(r.fill, x > LIMIT ? "moves" : ""); look(r.meter, "mo-meter" + (x > CALM ? " is-on" : ""));
    });
  }

  R.part("motion", {
    init: function (section) {
      R.each(section.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.devices) return;
      el = section; words = JSON.parse(f["rooms-page"].dataset.words).devices;
      el.addEventListener("choosing", function (e) { if (!e.detail.picks !== !picks) { stop(true); wanted = ""; } picks = e.detail.picks; draw(); });
      el.addEventListener("view", function () { if (!looked()) { stop(true); open = wanted = ""; } draw(); });
      el.addEventListener("plan", draw);
      f["one-go"].addEventListener("click", function () { bind("one", { keys: chosen().map(function (x) { return x.key; }) }, f.chosen, function () { el.dispatchEvent(new CustomEvent("picked")); }); });
      f["alike-yes"].addEventListener("click", function () { answer(true); }); f["alike-no"].addEventListener("click", function () { answer(false); });
      /* question.js: "Yes" to the same question beside the picture, and the box has to ask more */
      el.addEventListener("alike", function (e) { if (looked()) bind("one_yes", { id: String(e.detail).replace(/^one:/, "") }, f.alike); });
    },
    view: function (view) { if (!el) return; v = view; draw(); },
    pulse: function (p) {
      if (!looked() || Date.now() - last < 240 && p) return;
      last = Date.now(); meters(p);
    }
  });
})();
