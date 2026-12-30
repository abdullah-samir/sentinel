/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   "Find it" on the page Radio (templates/radio/find.html; the engine's side is
   core/radio/part_find.py). The words from cold to hot come ready to print; this file shows
   them, and never keeps one when nothing new arrives: silence is not a temperature.

   One of three things is on the screen: the choice of a device, the search, or the question
   where the device stands. Below it, always, the places that are written down. */
(function () {
  "use strict";
  if (!window.Radio) return;
  var R = window.Radio, f = {}, el = null;
  var ROOMS = ["Living room", "Kitchen", "Bedroom", "Bathroom", "Hallway", "Office", "Stairs",
               "Balcony"];                       /* the first of ROOMS in core/radio/places.py */
  var CHIPS = 8, ROWS = 8;
  var EARS = { board: " at the big antenna", adapter: " at the USB adapter",
               link: " at the Pi's own Wi-Fi", search: " in a search for networks" };

  var v = {}, quick = null, lost = false;        /* the view, the quick values, "they stopped" */
  var starting = "", over = 0;                   /* the device just asked for; the search that ended here */
  var asked = null, busy = false;                /* whose place is being written down; an answer is awaited */
  var chosen = "", linked = new URLSearchParams(location.search).get("find"), refused = false;
  var devicesShown = "", placesShown = "";

  function show(e, on) { if (e.hidden === !!on) e.hidden = !on; }
  function by(key, list) { return (list || []).filter(function (d) { return d.key === key; })[0]; }
  function title(d) { return d.name || d.ip || d.what; }
  function sentence(words) { return words && !/[.?!]$/.test(words) ? words + "." : words || ""; }

  /* What is being looked for, null when nothing is. */
  function target() {
    if (starting) return by(starting, v.candidates) || v.ended;
    return v.active && v.target && v.target.id !== over ? v.target : null;
  }

  /* --- everything that does not change by the second ------------------------------- */
  function paint() {
    var t = target(), some = (v.candidates || []).length > 0, off = R.readonly || !!starting || busy;
    /* Whoever has stopped it here knows; in another browser it says who did. */
    var ended = !t && !busy && v.ended && v.ended.id !== over ? v.ended : null;
    var waits = v.state === "unavailable";       /* nothing can listen at the moment */
    devices(); places();

    show(f.form, asked);
    show(f.now, t && !asked);
    show(f.ended, ended && !asked);
    show(f.idle, some && !t && !asked);
    show(f.scan, v.headline === "Scan the network first");
    show(f.places, some);

    f.start.disabled = off || waits || !chosen;
    f.know.disabled = off || !chosen;
    f.here.disabled = f.stop.disabled = off;
    var note = refused ? "This device cannot be looked for: no scan has heard it on Wi-Fi." : v.note;
    R.text(f.idleNote, note); show(f.idleNote, note);
    if (ended) {
      R.text(f.endedName, ended.name); R.text(f.endedWhy, ended.why);
      show(f.again, ended.again);
      f.again.disabled = off || waits; f.hereEnded.disabled = off;
    }
    if (t) {
      R.text(f.name, title(t));
      R.text(f.which, t.door ? "its own hotspot" : t.name ? t.ip : t.what);
      show(f.by, !starting && v.by === "panel");
      R.text(f.nowNote, starting ? "" : v.note); show(f.nowNote, !starting && v.note);
      meter();
    }
    if (asked) {
      f.save.disabled = busy || !f.place.value.trim(); f.cancel.disabled = f.forget.disabled = busy;
      R.each(f.chips.children, function (b) { b.disabled = busy; });
      show(f.ends, t && t.key === asked.key);
    }
    keepFocus();
    awake(!!t && !document.hidden);
  }

  /* Whoever uses the keyboard does not fall out of the section when a part of it goes. */
  function keepFocus() {
    var at = document.activeElement;
    if (!at || !el.contains(at) || !at.closest("[hidden]")) return;
    var to = !f.form.hidden ? f.where : !f.now.hidden ? f.name : !f.ended.hidden && !f.again.hidden ? f.again : f.start;
    (to.disabled ? f.device : to).focus();
  }

  /* The phone in the other hand stays awake during a search, where the browser can do that. */
  var lock = null, wanted = false;
  function awake(on) {
    if (!navigator.wakeLock || on === wanted) return;
    wanted = on;
    if (lock) { lock.release(); lock = null; }
    if (on) navigator.wakeLock.request("screen").then(function (l) { if (wanted) lock = l; else l.release(); }, function () {});
  }

  /* --- the search -------------------------------------------------------------------- */
  function meter() {
    var known = quick && v.target && !starting && quick.id === v.target.id;
    var p = known ? quick : { word: "One moment", step: null, rssi: null, ago: null,
                              say: lost ? "No news from the box" : "", hint: lost ? "Trying again." : "",
                              mood: lost ? "trouble" : "" };
    var step = p.step === null ? -1 : p.step;
    var hint = p.still ? "Nothing changes. Are you carrying the box?" : p.hint;
    R.text(f.word, p.word);
    f.word.classList.toggle("long", p.word.length > 9);
    f.word.classList.toggle("dim", step < 0);
    R.each(f.steps.children, function (li, i) {
      li.classList.toggle("on", i <= step); li.classList.toggle("at", i === step);
    });
    f.steps.classList.toggle("top", step === 5);
    R.text(f.say, (sentence(p.say) + " " + sentence(hint)).trim());
    f.say.className = "fi-say" + (p.say ? "" : " plain") + (p.mood ? " " + p.mood : "");
    R.text(f.ago, step < 0 ? "" : p.ago < 1.5 ? "heard just now" : "heard " + Math.round(p.ago) + " s ago");
    R.text(f.dbm, p.rssi === null ? "" : p.rssi + " dBm" + (EARS[v.source] || "") +
           (v.band === "5" ? ", on 5 GHz." : "."));
    show(f.curve, p.ago !== null);
    if (!f.curve.hidden) curve(p.series || []);
  }

  /* One value a second, the newest at the right, from -95 to -35 dBm. Where nothing was measured
     is a gap, not a low value; a value between two gaps is a dot (a line without length). */
  function curve(series) {
    var line = "", dots = "", area = "", run = [], heard = series.filter(function (s) { return s !== null; });
    function close() {
      if (!run.length) return;
      if (run.length === 1) dots += "M" + run[0] + "L" + run[0]; else line += "M" + run.join("L");
      area += "M" + run[0].split(",")[0] + ",62L" + run.join("L") + "L" + run[run.length - 1].split(",")[0] + ",62Z";
      run = [];
    }
    series.forEach(function (s, i) {
      if (s === null) close();
      else run.push(60 - series.length + i + "," + Math.max(0, Math.min(60, -35 - s)));
    });
    close();
    f.line.setAttribute("d", line); f.dots.setAttribute("d", dots); f.area.setAttribute("d", area);
    var low = Math.min.apply(null, heard), high = Math.max.apply(null, heard);
    R.text(f.range, !heard.length ? "no strength measured" : low === high ? low + " dBm" : low + " to " + high + " dBm");
  }

  function start(key, door) {
    if (!key || starting) return;
    starting = key; quick = null; lost = false; paint();
    R.ask("find", "start", door ? { key: key, door: true } : { key: key }).then(function (a) {
      /* the next view shows the search, or why it has ended already */
      if (a.ok) setTimeout(function () { starting = ""; paint(); }, 3000);
      else { starting = ""; paint(); }
    });
  }
  function stop() {
    var id = v.target && v.target.id;
    busy = true; paint();
    R.ask("find", "stop", {}).then(function (a) { busy = false; if (a.ok) over = id; paint(); });
  }

  /* --- the list of devices ------------------------------------------------------------- */
  function label(d) {
    return [d.name, d.ip, d.name ? "" : d.what, d.heard ? "heard lately" : ""].filter(Boolean).join(", ");
  }
  function devices() {
    var list = v.candidates || [];
    var now = JSON.stringify(list.map(function (d) { return [d.key, label(d), !!d.cable]; }));
    if (linked !== null && list.length) {        /* the link of another page chooses, once */
      var key = linked.toLowerCase(); linked = null;
      refused = !by(key, list);
      if (!refused) {
        chosen = key;
        if (document.activeElement === document.body) setTimeout(function () { f.start.focus(); }, 0);
      }
    }
    if (!chosen && v.active && v.target) chosen = v.target.key;      /* to look for it again */
    if (now !== devicesShown && document.activeElement !== f.device) {
      devicesShown = now;
      R.clear(f.device);
      f.device.appendChild(R.make("option", "", "Choose a device")).value = "";
      [["Your devices", false], ["Not heard on Wi-Fi so far", true]].forEach(function (g) {
        var group = R.make("optgroup"); group.label = g[0];
        list.forEach(function (d) {
          if (!!d.cable === g[1]) group.appendChild(R.make("option", "", label(d))).value = d.key;
        });
        if (group.firstChild) f.device.appendChild(group);
      });
    }
    if (list.length && !by(chosen, list)) chosen = "";
    if (document.activeElement !== f.device) f.device.value = chosen;
  }

  /* --- the places ------------------------------------------------------------------------ */
  function written(at) {
    if (!at) return "";
    var ago = R.ago(at);
    return "written down " + (/ (min|h|days) ago$/.test(ago) ? ago : "just now");
  }
  function row(p) {
    var li = R.make("li"), a = R.make("a", "", p.name), age = R.make("span", "muted", written(p.at));
    var b = R.make("button", "btn sm", "Change");
    a.href = "/assets/" + encodeURIComponent(p.key);
    age.dataset.at = p.at;
    b.type = "button"; b.disabled = R.readonly; b.dataset.change = p.key;
    b.setAttribute("aria-label", "Change: " + p.name);
    li.appendChild(R.make("b")).appendChild(a);
    [R.make("span", "", p.place), age, b].forEach(function (e) { li.appendChild(e); });
    return li;
  }
  function changeButton(key) {
    var found = null;
    R.each(f.places.querySelectorAll("[data-change]"), function (b) { if (b.dataset.change === key) found = b; });
    return found;
  }
  function places() {
    var list = v.places || [], now = JSON.stringify(list);
    if (now === placesShown) return;
    placesShown = now;
    var on = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.change : "";
    R.text(f.count, !list.length ? "None yet. A place stands beside the device in the report and in the list of devices." :
      list.length === 1 ? "1 device has a place." : list.length + " devices have a place.");
    R.clear(f.list); R.clear(f.rest);
    list.forEach(function (p, i) { (i < ROWS ? f.list : f.rest).appendChild(row(p)); });
    show(f.more, list.length > ROWS); R.text(f.others, "Show the other " + Math.max(0, list.length - ROWS));
    if (on) (changeButton(on) || f.device).focus();
  }

  /* --- "Where is it?" --------------------------------------------------------------------- */
  function ask(key, name, fromRow) {
    var known = by(key, v.places), place = known ? known.place : "";
    asked = { key: key, fromRow: fromRow };
    R.text(f.whose, name);
    f.place.value = place;
    show(f.forget, known);
    R.clear(f.chips);
    [place].concat(v.used || [], ROOMS).filter(function (words, i, all) {
      return words && all.indexOf(words) === i;
    }).slice(0, CHIPS).forEach(function (words) {
      f.chips.appendChild(R.make("button", "chip-btn", words)).type = "button";
    });
    paint();
    /* On a phone the field would open the keyboard, over the ready answers. */
    (window.matchMedia("(pointer: fine)").matches ? f.place : f.where).focus();
    if (document.activeElement === f.place) f.place.select();
  }
  function shut() {
    var row = asked.fromRow && changeButton(asked.key);
    asked = null; paint();
    if (row) row.focus();
  }
  function write(text) {
    var key = asked.key;
    busy = true; paint();
    R.ask("find", "place", { key: key, text: text }).then(function (a) {
      busy = false;
      if (!a.ok) { paint(); return; }
      if (v.target && v.target.key === key) over = v.target.id;
      R.tell(text ? "Saved. The report and the list of devices show it from now on." : "The place is forgotten.", true);
      shut();
    });
  }

  /* --- what the page calls -------------------------------------------------------------------- */
  R.part("find", {
    init: function (section) {
      el = section;
      R.each(el.querySelectorAll("[data-f]"), function (e) { f[e.dataset.f] = e; });
      f.device.addEventListener("change", function () { chosen = f.device.value; refused = false; paint(); });
      f.device.addEventListener("blur", function () { setTimeout(paint, 0); });
      f.pick.addEventListener("submit", function (e) { e.preventDefault(); if (!f.start.disabled) start(chosen); });
      f.know.addEventListener("click", function () { var d = by(chosen, v.candidates); if (d) ask(d.key, title(d)); });
      f.here.addEventListener("click", function () { var t = target(); if (t) ask(t.key, title(t)); });
      f.stop.addEventListener("click", stop);
      f.again.addEventListener("click", function () { if (v.ended) start(v.ended.key, v.ended.door); });
      f.hereEnded.addEventListener("click", function () { if (v.ended) ask(v.ended.key, v.ended.name); });
      f.places.addEventListener("click", function (e) {
        var b = e.target.closest("[data-change]"), p = b && by(b.dataset.change, v.places);
        if (p) ask(p.key, p.name, true);
      });
      f.form.addEventListener("submit", function (e) { e.preventDefault(); if (!f.save.disabled) write(f.place.value.trim()); });
      f.form.addEventListener("keydown", function (e) { if (e.key === "Escape" && !busy) shut(); });
      f.place.addEventListener("input", paint);
      f.chips.addEventListener("click", function (e) {
        if (e.target.classList.contains("chip-btn")) { f.place.value = e.target.textContent; paint(); }
      });
      f.cancel.addEventListener("click", shut);
      f.forget.addEventListener("click", function () { write(""); });
      /* No word of warmth from before the phone was in the pocket. */
      document.addEventListener("visibilitychange", function () { quick = null; lost = false; paint(); });
      setInterval(function () {
        R.each(f.places.querySelectorAll("[data-at]"), function (e) { R.text(e, written(+e.dataset.at)); });
      }, 60000);
    },
    view: function (view) {
      v = view || {};
      if (v.active) starting = "";
      else { if (!v.ended || v.ended.id !== over) over = 0; quick = null; }   /* the engine counts from 1 again after a restart */
      paint();
    },
    pulse: function (p) {
      var r = el.getBoundingClientRect();
      quick = p;                                 /* scrolled away: nobody has asked for news */
      lost = !p && r.bottom > 0 && r.top < window.innerHeight;
      if (target() && !asked) meter();
    }
  });
})();
