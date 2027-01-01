/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   "What happened" on the page Radar: every movement with its time, the newest first. What the box has in memory
   comes with the last ten minutes (time.js hands it on as "happened"); "Earlier" asks for what is on the card.

   The room stands first, as em.rd-in, once the box can tell the rooms apart: it is the likeliest one, or "not known".
   While only some rooms are watched, theirs stand out and the others say "Elsewhere". The same rows stand beside the
   picture, the newest two, where the style sheet leaves out what is too much there.

   A tap leads to the movement: within the last ten minutes the picture shows it, before that the strip does. One
   more tap saves it, with a minute before and after; what is saved already can be watched. */
(function () {
  "use strict";
  var R = window.Radio, L = window.RadarLog, H = window.RadarHome;
  var RUNS = ["begins", "still", "moving", "unsure", "paused"], FAR = [86400, 604800], SAME = 5;             /* seconds: "Earlier"; two clocks may differ so much */
  if (!R || !L || !H) return;
  /* own: from the box's memory; older: from its card; far: how often somebody pressed "Earlier" */
  var el, f = {}, words, v = {}, own = [], older = [], more = false, far = 0, waits = false, listed = "", was = null;

  function show(e, yes) { if (e.hidden === !!yes) e.hidden = !yes; }
  function list(x) { return Array.isArray(x) ? x : []; }
  function runs() { return RUNS.indexOf(v.now) >= 0; }
  function records() { return v.records && typeof v.records === "object" ? v.records : {}; }
  function some() { return typeof records().since === "number"; }

  function all() {                               /* both together: of the card only what is older than all that the memory has */
    var names = {}, first = own.reduce(function (a, e) { return Math.min(a, e.at); }, Infinity);
    list(v.map && v.map.points).forEach(function (p) { if (p && p.kind !== "light") names[p.key] = String(p.name || ""); });              /* of other networks nothing is listed */
    return own.map(function (e) { return Object.assign({}, e, { lines: e.lines.map(function (k) { return names[k]; }).filter(Boolean) }); })
      .concat(older.filter(function (e) { return e.at < first - SAME; }));
  }
  function goes(e) { return e.on && v.now === "moving"; }          /* the box waits some seconds before it calls a movement over */
  function rooms() { return v.rooms && typeof v.rooms === "object" ? v.rooms : {}; }
  function named(e) { return e["in"] && H.name(e["in"]) || e.room || ""; }          /* as it is called today */
  function tells() { return H.rooms().length > 1 && !!rooms().proof; }                /* before a walk no room can be said, and so nothing about rooms is */
  function savedAs(e) { return list(records().saved).filter(function (r) { return r && r.from <= e.at + 1 && r.to >= e.at + e.lasts - 1; })[0] || null; }

  function row(e) {
    var room = named(e), all = e["in"] || !room ? [] : room.split(", "), watched = list(rooms().watched), mine = watched.some(function (id) { return id === e["in"] || all.indexOf(H.name(id)) >= 0; }),          /* all: he went through several; no name has a comma in it */ asks = room || tells(), near = e.lines.length ? L.fill(words.near, { to: e.lines.slice(0, 2).join(", ") }) : "";
    var li = R.make("li", !asks ? "" : !room ? "is-unknown" : mine ? "is-watched" : watched.length ? "is-else" : ""), go = R.make("button", "rd-event"), said = R.make("span"), em = R.make("em", "rd-in"), is = savedAs(e), keep;
    go.type = "button"; go.appendChild(R.make("b", "", L.clock(e.at, true)));
    if (asks) {
      if (room && watched.length && !mine) em.appendChild(R.make("span", "rd-else", words["else"] + " "));
      em.appendChild(R.make("span", "", room || words.unknown)); said.appendChild(em); said.appendChild(R.make("i", "", ", "));
    }
    said.appendChild(R.make("span", "", [room ? words.likely : "", goes(e) ? words.goes : L.lasted(e.lasts), words.speed[e.speed] || "", room ? "" : near].filter(Boolean).join(", ")));
    if (room && near) go.title = near;
    go.appendChild(said);
    go.addEventListener("click", function () {
      if (window.RadarTime && window.RadarTime.holds(e.at)) window.RadarTime.watch(e);
      else if (window.RadarSpan) window.RadarSpan.choose(e.at - 60, e.at + e.lasts + 60);
    });
    if (is) { keep = R.make("a", "rd-keep is-saved", words.watch); keep.href = "/radar/record/" + encodeURIComponent(is.id); }
    else {
      keep = R.make("button", "rd-keep", words.save); keep.type = "button";
      keep.addEventListener("click", function () { keep.disabled = true; if (window.RadarSpan) window.RadarSpan.save(e.at, e.lasts).then(function (ok) { if (!ok) keep.disabled = false; }); });
    }
    keep.setAttribute("aria-label", keep.textContent + ": " + L.when(e.at, true));
    li.appendChild(go); li.appendChild(keep);
    return li;
  }
  function draw() {
    if (!el) return;
    var on = runs() || some(), them = on ? all() : [], now = JSON.stringify([them.map(function (e) { return [Math.round(e.at / SAME), goes(e), e.lasts, e.lines, named(e), e["in"], (savedAs(e) || {}).id]; }), L.day(L.now()), tells(), rooms().watched]), date = L.now();
    show(f.what, on);
    show(f["events-none"], !them.length); if (!them.length) R.text(f["events-none"], waits ? words.reading : words["none_" + far]);
    show(f["events-more"], more && them.length); show(f["events-earlier"], on && some() && far < FAR.length);
    R.text(f["events-earlier"], words.earlier[Math.min(far, FAR.length - 1)]);
    if (now === listed) return;
    listed = now; R.clear(f.events);
    them.forEach(function (e) {
      if (!L.sameDay(e.at, date)) { f.events.appendChild(R.make("li", "rd-day", L.day(e.at))); date = e.at; }
      f.events.appendChild(row(e));
    });
  }
  function earlier() {
    if (far >= FAR.length || waits) return;
    var held = document.activeElement === f["events-earlier"], long = FAR[far], to = Math.ceil(L.now());
    waits = true; f["events-earlier"].disabled = true; draw();
    (runs() ? R.ask("motion", "record_flush", {}, true) : Promise.resolve()).then(function () { return L.ask(to - long, to, 10); }).then(function (a) {
      waits = false; f["events-earlier"].disabled = false;
      if (a) { older = a.events; more = a.more; far += 1; } else R.tell(words.lost, false);
      draw(); if (held && f["events-earlier"].hidden) f.events.focus();
    });
  }

  R.part("motion", {
    init: function (section) {
      el = section;
      R.each(el.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.what) { el = null; return; }
      words = JSON.parse(f.top.dataset.words); words = Object.assign({ speed: words.speed }, words.happened);
      f["events-earlier"].addEventListener("click", earlier);
      el.addEventListener("happened", function (e) { own = e.detail.slice().sort(function (a, b) { return b.at - a.at; }); draw(); });
    },
    view: function (view) {
      if (!el) return;
      v = view;
      if (was !== runs()) { was = runs(); if (!was) own = []; if (!was && some() && !far) earlier(); }             /* off: what there was in the last day stands there at once */
      draw();
    }
  });
})();
