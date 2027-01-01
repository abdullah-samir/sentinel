/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The page Radar (templates/radar.html): its words, the facts beside the picture and the buttons. The
   picture is in show.js and what it names, looking back ten minutes in time.js and longer in strip.js, saving a time
   span in span.js, "What happened" in happened.js, the saved records in records.js, "How it calculates" in inside.js, the
   lists in list.js, which lines count in choose.js, the drawer with all of that in drawer.js, "Look round", "Teach" and "Test it" in guide.js, a phone's compass in phone.js.
   What the page has to know of the rooms and the plan is in home.js; the plan is drawn by house.js (house-draw.js) and changed by house-edit.js, its cards are in cards.js, the one question
   of the box in question.js, the view Rooms in roomlist.js and hour.js, several entries that are one device in one.js.
   Each of them works without the others.

   While only some rooms are watched the box says what is told of them (`rooms.tells` in the view): then its word takes the place
   of the large one, and only what is told is bright. The eye below it says what the owner has chosen.

   Whether it is off or runs comes from the view; what it says about movement only
   from the pulse, which is at most a quarter of a second old. Without a pulse the page says
   "Reading": an old "No movement" must never stand there. The words and all elements are in the
   template; here they are only filled, shown and hidden. */
(function () {
  "use strict";
  var RUNS = ["begins", "still", "moving", "unsure", "paused"];
  var LIMIT = 1 / 3;                             /* a share of 1 is three times the limit */
  var LONG = 600;                                /* seconds of movement, then a fan is likely */
  var R = window.Radio, el, f = {}, words, v = {}, quick = null, drawn = null;

  function has(list, x) { return list.indexOf(x) >= 0; }
  function show(e, yes) { e.hidden = !yes; }
  function path(e, d) { if (e.getAttribute("d") !== d) e.setAttribute("d", d); }
  function fill(text, values) {
    return text.replace(/\{(\w+)\}/g, function (_, name) { return values[name]; });
  }
  function lasted(s) {
    return s >= 3600 ? "over 1 h" : s >= 120 ? Math.floor(s / 60) + " min" : Math.floor(s) + " s";
  }
  function count(x) { return typeof x === "number" && x % 1 === 0 && x >= 0 && x < 10000 ? x : 0; }
  function wordsOf(x) { return typeof x === "string" ? x : ""; }
  function watch() { return v.watch && typeof v.watch === "object" ? v.watch : {}; }                     /* which lines count */
  /* exactly 60 numbers from 0 to `top` or null, the newest last */
  function sixty(list, top) {
    var out = (Array.isArray(list) ? list : []).slice(-60).map(function (x) {
      return typeof x === "number" && x >= 0 && x <= top ? x : null;
    });
    while (out.length < 60) out.unshift(null);
    return out;
  }

  /* --- the last hour: ten units wide for each minute, a grey field where none is ------------- */
  function hour(list) {
    var m = 0, of = 0, gap = 0, bars = "", calm = "", holes = "", said = words.hour;
    sixty(list, 100).forEach(function (x, i) {
      var at = 10 * i;
      if (x === null) { gap += of ? 1 : 0; holes += "M" + at + " -8h10V104h-10Z"; return; }
      of += 1; calm += "M" + at + " 101h10";
      if (x > 0) { m += 1; bars += "M" + (at + 1) + " 100V" + (100 - Math.max(8, Math.floor(x))) + "h8V100Z"; }
    });
    path(f["hour-bars"], bars); path(f["hour-calm"], calm); path(f["hour-holes"], holes);
    R.text(f["hour-words"], !of ? said.nothing :
      fill(said[(m ? "some" : "none") + (of > 1 ? "" : "_1")], { m: m, of: of }) +
      (gap ? " " + fill(gap > 1 ? said.gap : said.gap_1, { gap: gap }) : ""));
  }

  /* --- the facts beside the picture ----------------------------------------------------- */
  /* A number of people only when the box may say one, else the least that must be there. */
  function many() {
    var of = v.people && typeof v.people === "object" ? v.people : {};
    if (wordsOf(of.say)) return of.say + (wordsOf(of.right) ? ", " + of.right : "");
    return wordsOf(v.many) || words.count;
  }
  function say(e, text) { R.text(e, wordsOf(text)); show(e, wordsOf(text)); }
  function paused() {                            /* by a scan, or because the box is carried */
    var said = wordsOf(v.headline).replace(/^Paused /, "");
    return v.now === "paused" && said && said !== "Paused" ? said : words.tile.paused[1];
  }
  /* So many figures as there must be people at least; they stand beside the words, never in the picture */
  function figures(n) {
    n = Math.min(5, count(n));
    if (f.people.children.length === n) return;
    R.clear(f.people);
    while (f.people.children.length < n) f.people.appendChild(R.make("i"));
  }
  /* How sure it is of the large word, in percent (core/radio/motion_sure.py): a number, a bar, what it counts */
  function ring(p, now) {
    var of = p && p.sure && typeof p.sure === "object" ? p.sure : {}, n = now === "breath" ? of.still : p && (p.now === "moving" || p.now === "still") ? of.word : null;
    n = typeof n === "number" && n >= 50 && n <= 99 ? Math.round(n) : null;
    show(f.ring, n !== null);
    if (n === null) return;
    R.text(f["ring-n"], fill(words.sure.percent, { n: n })); R.text(f["ring-of"], now === "still" ? words.sure.still_ : now === "breath" ? words.sure.breath_ : words.sure.moving_);
    if (f["ring-bar"].style.width !== n + "%") f["ring-bar"].style.width = n + "%";
  }
  /* ... and in words, with what the lines say themselves */
  function sure(p) {
    var row = p && p.waves && Array.isArray(p.waves.rows) ? p.waves.rows[0] : null, of = 0, n = 0, said = "", all = p && p.chain && typeof p.chain === "object" ? p.chain : {}, waves = 0;
    (Array.isArray(row) ? row : []).forEach(function (x) { if (typeof x === "number") { of += 1; n += x > LIMIT ? 1 : 0; } });
    Object.keys(all).forEach(function (k) { if (Array.isArray(all[k])) waves += count(Math.round(all[k][4])); });
    if (p && (p.now === "moving" || p.now === "still")) said = !of ? words.sure.none : p.now === "moving" ? fill(n ? words.sure.moving : words.sure.together, { n: n, of: of }) : n ? fill(words.sure.moving, { n: n, of: of }) : of > 1 ? fill(words.sure.still, { of: of }) : words.sure.one;
    if (said && v.signals && v.signals.state === "learns" && count(v.signals.learned) < 90) said += ". " + fill(words.sure.learns, { n: count(v.signals.learned) });
    if (said && waves) said += ". " + fill(words.sure.waves, { n: waves });
    if (said) said = (wordsOf(p.sure_say) ? p.sure_say + " " : "") + said + ".";
    R.text(f.sure, said); show(f.sure, said); show(f["sure-name"], said);
  }
  /* The swing of who keeps still, as it was measured in the last 20 seconds */
  function breath(b) {
    var rows = b && Array.isArray(b.swing) ? b.swing : [], d = "";
    show(f.breath, rows.length > 1); show(f["breath-name"], rows.length > 1);
    if (rows === b_) return;
    b_ = rows;
    rows.forEach(function (y, i) { d += (i ? "L" : "M") + Math.round(2400 * i / (rows.length - 1)) / 10 + " " + Math.round(10 * (22 - 7 * Math.max(-3, Math.min(3, typeof y === "number" ? y : 0)))) / 10; });
    path(f.swing, d);
  }
  /* --- only some rooms are watched (core/radio/motion_told.py) --- */
  function rooms() { return v.rooms && typeof v.rooms === "object" ? v.rooms : {}; }
  function strings(x) { return (Array.isArray(x) ? x : []).filter(wordsOf); }
  /* What is told now: null when every movement is. The word is that of the box; it comes once a second and the pulse is
     quicker, so between the two it is only "Movement" or "Quiet". where: null, as always; "": the word has said it already */
  function tells(now) {
    var r = rooms(), says = r.tells_say && typeof r.tells_say === "object" ? r.tells_say : {}, is = wordsOf(r.tells), W = words.watched;
    if (!strings(r.watched).length || now !== "moving" && now !== "still") return null;
    if (now === "still") return { word: W.quiet, small: "", where: "", bright: false };
    if (!is) return { word: W.moves, small: "", where: "", bright: false };
    return { word: wordsOf(says.word) || W.moves, small: is === "all" ? wordsOf(says.small) : "", where: is === "all" ? null : wordsOf(says.small), room: is === "elsewhere", bright: is === "here" || is === "all" || is === "likely" && r.likely === true };
  }
  function eye() {
    var r = rooms(), names = {}, only, says = r.tells_say && typeof r.tells_say === "object" ? r.tells_say : {};
    if (!f.told) return;
    (Array.isArray(r.list) ? r.list : []).forEach(function (x) { if (x) names[x.id] = wordsOf(x.name); });
    only = strings(r.watched).map(function (id) { return names[id]; }).filter(wordsOf);
    show(f.told, only.length); if (only.length) R.text(f["told-say"], fill(words.watched.only, { rooms: only.join(", ") }));
    /* here only the figures of this walk, and that they are less in daily life; how much less stands in Rooms */
    say(f["told-note"], only.length ? wordsOf(says.note).replace(/(Daily life is harder):.*$/, "$1.") : ""); show(f["one-room"], v.plan && v.plan.rooms === 1 && Array.isArray(r.list) && r.list.length === 1);
  }
  /* When it moved last, in seconds before now, where the pulse does not know it because the radar has just begun again:
     the newest thing in the list of what happened (time.js) outlasts that */
  function before() { var L = window.RadarLog, now = L ? L.now() : 0; return past && now > past ? now - past : null; }
  var b_ = null, told = 0, past = 0;
  function facts(now, to, is) {
    var found = count(v.found), waits = count(v.waits), helps = (Array.isArray(v.helping) ? v.helping : []).filter(wordsOf);
    var w = watch();
    var lit = v.lit && typeof v.lit === "object" ? v.lit : {}, own = is && is.where !== null, said = own ? is.where : wordsOf(v.where);
    /* a room, or some that it may be, stand there in large letters */
    f.named.classList.toggle("is-room", !!said && now === "moving" && rooms().busy !== true && (!own || is.room) && (!!rooms().now || !!wordsOf(lit.named) || strings(lit.also).length > 0));
    show(f.named, said || !own);
    R.text(f.where, said || own && " " || (now === "moving" ? words.somewhere : wordsOf(w.none) ? words.nowhere_none : count(w.on) < count(w.of) ? words.nowhere_part : words.nowhere));
    R.text(f.many, many());
    say(f.why, v.why); say(f.still, v.still_say); show(f["still-name"], wordsOf(v.still_say));
    say(f.turning, v.turning_say); say(f.chain, v.signals && v.signals.say);
    R.text(f.who, found ? fill(found > 1 ? words.who : words.who_1, { using: count(v.using), found: found }) + (waits ? fill(words.who_wait, { n: waits }) : "") : fill(words.who_none, { to: to }));
    if (f.helps.children.length !== helps.length || helps.some(function (h, i) { return f.helps.children[i].textContent !== h; })) {
      R.clear(f.helps); helps.forEach(function (h) { f.helps.appendChild(R.make("span", "", h)); });
    }
    R.text(f.hint, wordsOf(v.hint)); show(f.hint, wordsOf(v.hint));
    R.text(f.disturbed, wordsOf(v.disturbed)); show(f.disturbed, wordsOf(v.disturbed));
  }

  /* --- the section -------------------------------------------------------------------- */
  function draw() {
    /* A pulse comes ten times a second, and most of them change nothing here */
    var still = quick && quick.now === "still" && Array.isArray(quick.still) && quick.still[0] || null;
    var is = quick ? [quick.now, quick.lasts, quick.much, quick.moved, quick.speed, still && Math.round(still.rate)].join() : "", changed = !drawn || drawn[0] !== v;
    if (quick && Date.now() - told > 450 && has(RUNS, v.now)) { told = Date.now(); sure(quick); breath(still); ring(quick, still && !wordsOf(v.disturbed) ? "breath" : quick.now); if (quick.now === "moving" && tells("moving") && !tells("moving").bright) show(f.ring, false); }
    if (!changed && drawn[1] === is) return;
    drawn = [v, is];
    var runs = has(RUNS, v.now), can = !runs && v.can === true, waits = !runs && v.returns === true, p = runs ? quick : null;
    var now = !p ? "reading" : p.now === "unsure" && wordsOf(v.disturbed) ? "disturbed" : p.now !== "moving" ? still && !wordsOf(v.disturbed) ? "breath" : p.now : p.much === true ? "much" : "little";
    if (p && !wordsOf(v.disturbed) && has(["begins", "still", "unsure"], p.now) && wordsOf(watch().none)) now = "nothing";
    var held = document.activeElement;
    var to = v.to === "your access point" ? v.to : "your router";
    show(f.lead, !runs); show(f.misses, runs); show(f.steps, can && !waits); show(f.on, can); show(f.stay, waits); show(f.tell, can);
    show(f.calc, runs && !!v.signals && has(["learns", "on"], v.signals.state)); show(f.rest, !runs); el.classList.toggle("is-off", !runs); R.text(f["off-word"], (!can || waits) && wordsOf(v.headline) ? v.headline : words.rest);
    var place = !runs && typeof v.place === "string" ? v.place : "";
    show(f.without, place); R.text(f.place, place);

    var hint = runs ? "" : wordsOf(v.hint);
    show(f["hint-off"], hint); R.text(f["hint-off"], hint);

    show(f.top, runs); show(f.off, runs); show(f["sheet-off"], runs);
    R.each([f.side, f.acts, f.over, f.anew, f.look, f["walk-start"], f.teach, f.test, f.beside, f.fitted, f.hour, f.hourlane, f["exact-test"]], function (e) { show(e, runs); });
    show(f["setup-off"], !runs);
    show(f["part-calc"], !f.calc.hidden); show(f["part-details"], runs || v.kept && wordsOf(v.kept.say) || v.falls && wordsOf(v.falls.say));
    var own = v.test && typeof v.test === "object" && Array.isArray(v.test.total) && v.test.step === "choose" ? wordsOf(v.test.say) : "";
    if (own || !runs) R.text(f["exact-own"], own || words.exact);
    if (runs) {
      var lasts = p && typeof p.lasts === "number" ? p.lasts : 0;
      var moves = !!p && p.now === "moving", ago = p && typeof p.moved === "number" ? p.moved : null;
      var quiet = now === "still" ? wordsOf(watch().quiet) : "";                  /* never of the whole place when only some lines count */
      if (p && ago === null && !quiet) ago = before();
      var only = now === "little" || now === "much" ? tells("moving") : now === "still" ? tells("still") : null;
      R.text(f.word, only ? only.word : quiet || words.tile[now][0]); f.tile.classList.toggle("is-part", !!quiet && !only);
      R.text(f.small, only && only.small ? only.small : now === "still" && ago === null ? quiet ? words.never_part : words.never : now === "paused" ? paused() :
        fill(only && moves ? words.watched.lasts : words.tile[now][1], { t: lasted(ago || 0), l: lasted(lasts), r: still ? Math.round(still.rate) : 0 }) +
        (moves && words.speed[p.speed] ? ", " + words.speed[p.speed] : ""));
      f.tile.classList.toggle("is-moving", moves && (!only || only.bright)); f.tile.classList.toggle("is-calm", !moves); eye();
      R.text(f.fitted, v.fitted === true ? words.fitted : words.rough);
      R.text(f.beside, !moves ? "" : lasts >= LONG ? words.long : words.moving);
      facts(p ? p.now : v.now, to, moves ? only : null);
      figures(p && (p.now === "moving" || p.now === "still") ? v.least : 0);
      if (!p) { sure(null); breath(null); ring(null); }
      if (changed) hour(v.hour);
    }
    if (held && el.contains(held) && held.closest("[hidden]")) focus(held);
  }

  /* Whoever uses the keyboard does not fall out of the page when a button goes. */
  function focus(first) {
    [first, f.tile, f.on, el].filter(function (e) { return !e.closest("[hidden]"); })[0].focus({ preventScroll: true });
  }
  function press(button) {
    var held = document.activeElement === button;
    button.disabled = true;                      /* until its answer is there */
    R.ask("motion", button.dataset.do).then(function () {
      var at = document.activeElement;
      button.disabled = false;
      if (held && (!at || at === document.body)) focus(button);
    });
  }

  R.part("motion", {
    init: function (section) {
      el = section;
      el.tabIndex = -1;                          /* not on the way of the Tab key */
      R.each(el.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      words = JSON.parse((f.top || f.readonly).dataset.words);
      if (f.hourlane) f.hourlane.addEventListener("toggle", function () { el.dispatchEvent(new CustomEvent("hours")); });
      el.addEventListener("happened", function (e) { past = e.detail.reduce(function (m, x) { return x.on ? m : Math.max(m, x.at + x.lasts); }, 0); });
      if (f["told-all"]) f["told-all"].addEventListener("click", function () {
        var H = window.RadarHome, before = strings(rooms().watched), likely = rooms().likely === true;
        H.order("watch_rooms", { ids: [], likely: likely }, function () { H.order("watch_rooms", { ids: before, likely: likely }); });
      });
      R.each(el.querySelectorAll("[data-do]"), function (b) {
        b.disabled = false;
        b.addEventListener("click", function () { press(b); });
      });
    },
    view: function (view) {
      v = view;
      if (f.readonly) { R.text(f.readonly, has(RUNS, v.now) || v.now === "on" ? words.on : words.off); return; }
      if (!has(RUNS, v.now)) quick = null;       /* what it said last is over */
      draw();
    },
    pulse: function (p) {
      if (f.readonly) return;
      quick = p && has(RUNS, p.now) ? p : null;
      draw();
    }
  });
  /* A phone that sleeps wakes up with the picture it had: it must not be an old answer. */
  document.addEventListener("visibilitychange", function () {
    if (document.hidden && f.top) { quick = null; draw(); }
  });
})();
