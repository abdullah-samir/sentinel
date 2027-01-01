/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The card "Ears" on the page Radar: small boards in other rooms that listen for the box (core/radio/motion_ears.py),
   and the steps to set one up. The box decides which step is on and what it says; so the page may be reloaded, and a
   second phone shows the same step. Without an ear there is one line and a button, or not even the button. */
(function () {
  "use strict";
  var R = window.Radio, H = window.RadarHome, rooms = window.RadarRooms;
  if (!R || !H || !rooms) return;
  var el, f = {}, words, v = {}, e = {}, room = null, net = "", step = "", busy = false, drawn = "", asks = "";           /* room: {id, name}, id "" for a name that is new; asks: the letter of the ear that is asked about */

  function show(x, yes) { if (x) x.hidden = !yes; }
  function list(x) { return Array.isArray(x) ? x : []; }
  function word(x) { return typeof x === "string" ? x : ""; }
  function number(x) { return typeof x === "number" && isFinite(x) ? Math.round(x) : 0; }
  function fill(text, values) { return text.replace(/\{(\w+)\}/g, function (_, name) { return values[name]; }); }
  function same(a, b) { return a.toLowerCase() === b.toLowerCase(); }

  /* --- the ears that there are, the box first ------------------------------------------------------------- */
  function hears(x) {
    var n = number(x.devices), w = number(x.waves);
    return w ? fill(n === 1 ? words.hears_1 : words.hears, { n: n, w: w }) : "";
  }
  function row(x) {
    var li = R.make("li", "rd-ear is-" + (/^[a-z]+$/.test(word(x.state)) ? x.state : "on") + (x.good === false ? " is-poor" : "")), acts;
    li.appendChild(R.make("b", "", x.letter ? x.room : words.box));
    li.appendChild(R.make("span", "rd-ear-say", [x.letter ? word(x.say) : word(x.room) && word(x.room) + ".", hears(x), word(x.place)].filter(Boolean).join(" ")));
    if (x.letter) {
      acts = R.make("span", "rd-ear-acts");
      acts.appendChild(button(words.room, x, function () { el.dispatchEvent(new CustomEvent("room", { detail: { key: "", name: words.where, ear: x.letter } })); }));
      acts.appendChild(button(words.forget, x, function () { forget(x, li); }));
      li.appendChild(acts);
    }
    return li;
  }
  /* What it is told cannot be taken back, so it is asked: below the ear, and the list waits until it is answered */
  function forget(x, li) {
    var sure = words.sure;
    asks = x.letter;
    rooms.question({ at: li, is: [li, f.ears], title: fill(sure[0], { room: x.room }), say: sure[1], gone: true, shut: function () { asks = ""; drawn = ""; }, buttons: [[sure[2], function () { H.order("ears_forget", { letter: x.letter }); }, "danger"], [sure[3]]] });
  }
  function button(name, x, press) {
    var b = R.make("button", "btn sm", name);
    b.type = "button"; b.setAttribute("aria-label", name + ": " + x.room); b.addEventListener("click", press);
    return b;
  }
  function drawList() {
    var all = list(e.all).filter(function (x) { return x && typeof x === "object" && word(x.letter); }), box = e.box && typeof e.box === "object" ? [e.box] : [];
    var is = JSON.stringify([box, all.map(function (x) { return [x.letter, x.room, x.state, x.say, x.devices, x.waves, x.place]; }), e.leaving]);
    var held = f["ears-list"].contains(document.activeElement) ? document.activeElement.getAttribute("aria-label") : "";
    if (is === drawn || asks) return;
    drawn = is;
    R.clear(f["ears-list"]);
    (all.length ? box.concat(all) : []).forEach(function (x) { f["ears-list"].appendChild(row(x)); });
    if (held) R.each(f["ears-list"].querySelectorAll("button"), function (b) { if (b.getAttribute("aria-label") === held) b.focus({ preventScroll: true }); });
    R.clear(f["ears-leaving"]); list(e.leaving).filter(word).forEach(function (said) { f["ears-leaving"].appendChild(R.make("p", "rd-walk-lost", said)); });
    R.text(f["ears-add"], e.full === true ? words.full : all.length ? words.more : words.add);
  }

  /* --- the set-up, step by step ----------------------------------------------------------------------------- */
  function drawSet() {
    var s = e.set && typeof e.set === "object" ? e.set : null, now = s ? word(s.step) : "", others, own;
    show(f["ears-set"], s); el.classList.toggle("has-ear-set", !!s);
    if (now !== step) {
      if (now === "choose") { room = word(s.before) ? known(s.before) : null; net = ""; }
      if (now && !step) { el.dispatchEvent(new CustomEvent("ears")); f["ears-set"].focus({ preventScroll: true }); if (f["ears-set"].getBoundingClientRect().top < 0) f["ears-set"].scrollIntoView({ block: "start" }); }
      step = now;
    }
    if (!s) return;
    R.text(f["ears-title"], words.title[now] || ""); R.text(f["ears-say"], word(s.say)); R.text(f["ears-place"], now === "plug" ? words.stays : now === "carry" ? words.waits : word(s.place));
    show(f["ears-choose"], now === "choose"); show(f["ears-clock"], now === "writes");
    R.text(f["ears-percent"], number(s.percent)); f["ears-gone"].style.width = Math.max(0, Math.min(100, number(s.percent))) + "%";
    if (now === "choose") {
      others = list(s.others).filter(Array.isArray).map(function (x) { return [word(x[0]), word(x[1])]; }); own = word(s.network) && !word(s.why);
      R.text(f["ears-board"], [word(s.board), s.before ? fill(words.before, { room: s.before }) : ""].filter(Boolean).join(". "));
      rooms.chips(f["ears-rooms"], offer(), function (x) { return !!room && same(x.name, room.name); }, function (x) { room = { id: x.id, name: x.name }; draw(); });
      var hint = net ? (others.filter(function (x) { return x[0] === net; })[0] || ["", ""])[1] : word(s.hint);
      R.text(f["ears-wifi"], [own ? fill(words.uses, { name: s.network }) : [word(s.why), others.length ? words.other : words.no_other].filter(Boolean).join(" "), hint].filter(Boolean).join(" "));
      show(f["ears-nets"], !own && others.length);
      if (!own) rooms.chips(f["ears-nets"], others.map(function (x) { return x[0]; }), function (name) { return name === net; }, function (name) { net = name; draw(); });
      R.text(f["ears-go"], !room ? words.write_none : !own && !net ? words.write_net : fill(words.write, { room: room.name }));
      f["ears-go"].disabled = busy || !room || !own && !net;
    } else { R.text(f["ears-go"], words.again); f["ears-go"].disabled = busy; }
    show(f["ears-go"], now === "choose" && (own || others.length) || now === "failed");
    show(f["ears-end"], now !== "writes"); f["ears-end"].disabled = busy;
    R.text(f["ears-end"], now === "plug" || now === "choose" ? words.cancel : words.close);
  }
  function known(name) { return H.rooms().filter(function (r) { return same(r.name, name); }).map(function (r) { return { id: r.id, name: r.name }; })[0] || { id: "", name: name }; }
  function offer() {
    var all = rooms.offer();
    return room && !all.some(function (x) { return same(x.name, room.name); }) ? [{ id: "", name: room.name }].concat(all) : all;
  }
  function draw() {
    if (!el) return;
    show(f.ears, v.ears); drawList(); drawSet();
    show(f["ears-add"], e.can === true && !e.set); f["ears-add"].disabled = busy || e.full === true;
  }
  function ask(verb, args) {
    if (busy) return;
    busy = true; draw();
    R.ask("motion", verb, args || {}).then(function () { busy = false; draw(); });
  }
  function go() {
    if (step === "choose") ask("ears_write", Object.assign(room.id ? { id: room.id } : { room: room.name }, net ? { network: net } : {})); else ask("ears_add");
  }

  R.part("motion", {
    init: function (section) {
      el = section;
      R.each(el.querySelectorAll("[data-mo]"), function (x) { f[x.dataset.mo] = x; });
      if (!f.ears) { el = null; return; }                       /* a read-only dashboard has no buttons */
      words = JSON.parse(f.ears.dataset.words);
      f["ears-add"].addEventListener("click", function () { ask("ears_add"); });
      f["ears-go"].addEventListener("click", go);
      f["ears-end"].addEventListener("click", function () { ask("ears_stop"); });
      rooms.typed(f["ears-own"], f["ears-name"], function (name) { room = known(name); draw(); });
    },
    view: function (view) { v = view; e = view.ears && typeof view.ears === "object" ? view.ears : {}; draw(); }
  });
})();
