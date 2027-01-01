/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The drawer of the page Radar: six buttons open its views (Rooms, History, Devices, Set up, Details, Help), one at a
   time, and Details has three parts (now, calc, exact). Which one is open stands on the section as data-view, and as
   data-size how much room it takes; the style sheet does the rest. A small script in the template has set both already
   from the address, before anything was drawn. Other scripts hear "view" when it has changed: what cannot be seen draws
   and asks for nothing (inside.js, list.js, roomlist.js, one.js). On a phone the last button is "More": a sheet with Details,
   Help and Switch off.

   The view stands in the address, so a reload keeps it and a link can lead to it. Opening is a step in the
   history of the browser: the back gesture of a phone closes the drawer and does not leave the page.

   The same for everything that lies over a view for a while: a card, a question, a name that is typed, the sheet,
   editing. Whoever opens one says so, then Escape and the back gesture close it, the last one first:

     RadarSteps.over("card", shut)        it is open now; shut() closes it, and is called at most once
     RadarSteps.done("card")              it was closed by a button of its own
     RadarSteps.over("edit", shut, true)  it stays open when a view of the drawer is opened or closed */
(function () {
  "use strict";
  var R = window.Radio;
  if (!R) return;
  var WIDE = ["calc", "exact"], PARTS = ["details", "calc", "exact"], VIEWS = ["rooms", "history", "devices", "setup", "help"].concat(PARTS), INSIDE = { "about-motion": "help", "ears-guide": "help" };
  var el = null, f = {}, view = "", opener = null, before = null, going = false, buttons = [], over = [];                   /* over: what lies over the view, {name, shut, stays}, the last one on top */

  function has(list, x) { return list.indexOf(x) >= 0; }
  function fits(query) { return !!window.matchMedia && window.matchMedia(query).matches; }
  function phone() { return fits("(max-width:900px)"); }
  function page(name) { return has(PARTS, name) ? "details" : name; }                     /* the button that belongs to a view */
  function buttonOf(name) { return buttons.filter(function (b) { return b.dataset.open === page(name); })[0]; }
  function set(e, name, value) { if (e.getAttribute(name) !== value) e.setAttribute(name, value); }
  /* A part of Details that has nothing to say now is not there: then the next one */
  function there(name) {
    if (name === "calc" && f.calc.hidden) name = "details";
    return name === "details" && f["part-details"].hidden ? "exact" : name;
  }
  function title() { return document.getElementById("rd-" + page(view)); }

  function show(name) {                          /* "": closed */
    name = there(name);
    if (view === name && el.dataset.view === name) return false;
    clear(function (o) { return !o.stays; });
    view = name; el.dataset.view = name; el.dataset.size = !name ? "" : has(WIDE, name) ? "wide" : "narrow";
    marks();
    /* what happened is one block: its newest two stand beside the picture, all of it in History */
    var to = f[name === "history" ? "what-all" : "what-here"];
    if (f.what.parentNode !== to) to.appendChild(f.what);
    if (name && document.fullscreenElement) document.exitFullscreen();
    el.dispatchEvent(new CustomEvent("view"));
    return true;
  }
  function marks() {
    buttons.forEach(function (b) { set(b, "aria-expanded", String(b.dataset.open === page(view))); });
    set(f.more, "aria-expanded", String(!f["more-sheet"].hidden || phone() && has(["details", "help"], page(view))));      /* they are in there */
    PARTS.forEach(function (n) { set(f["part-" + n], "aria-pressed", String(n === view)); });
  }

  /* --- what lies over the view -------------------------------------------------------------------------------- */
  function clear(which) {                        /* the last one first */
    for (var i = over.length - 1, o; i >= 0; i--) if (which(over[i], i)) { o = over.splice(i, 1)[0]; o.shut(); }
  }
  function lies(name, shut, stays) { over.push({ name: name, shut: shut, stays: stays === true }); later(); }
  function done(name) {                          /* what was opened from it goes with it */
    var at = over.map(function (o) { return o.name; }).lastIndexOf(name);
    if (at < 0) return;
    over[at].shut = function () { /* it is closed already */ };
    clear(function (_, i) { return i >= at; }); later();
  }
  function sheet(yes) {
    if (f["more-sheet"].hidden === !yes) return;
    f["more-sheet"].hidden = !yes; marks();
    if (yes) { lies("more", function () { sheet(false); }); f["more-sheet"].querySelector("button").focus({ preventScroll: true }); }
    else { done("more"); if (f["more-sheet"].contains(document.activeElement)) f.more.focus({ preventScroll: true }); }
  }

  /* --- the address ------------------------------------------------------------------------------------------ */
  function asked() { var at = String(location.hash || "").slice(1); return has(VIEWS, at) ? at : INSIDE[at] || ""; }
  /* The steps that this page has made stand in the state of the browser's history as `radar`: the view, then what lies
     over it. An entry without them is where the page began, perhaps with a view in its address. */
  function made() { var s = window.history && window.history.state; return s && Array.isArray(s.radar) ? s.radar : null; }
  function steps() { return made() || (asked() ? [asked()] : []); }
  function wanted() { return (view ? [view] : []).concat(over.map(function (o) { return o.name; })); }
  function write() {
    var H = window.history, is = steps(), want = wanted(), n = Math.min(is.length, want.length);
    if (!H || !H.pushState || going || is.join() === want.join()) return;
    if (is.length > n && made()) {               /* the steps that opened the rest are taken back, then it goes on in route() */
      going = true; setTimeout(function () { going = false; }, 3000);                  /* a browser that does not answer must not hold it for ever */
      if (is.length - n > 1) H.go(n - is.length); else H.back();
      return;
    }
    if (!n && !want.length) { H.replaceState(null, "", location.pathname + location.search); return; }
    if (n && is.slice(0, n).join() !== want.slice(0, n).join()) H.replaceState(made() ? { radar: want.slice(0, n) } : null, "", "#" + want[n - 1]);          /* another view is no new step */
    for (; n < want.length; n++) H.pushState({ radar: want.slice(0, n + 1) }, "", "#" + want[n]);
  }
  function later() { setTimeout(write, 0); }     /* one dialogue may close and another open at once */
  function route() {                             /* the address has changed: a link, back, forward */
    if (going) { going = false; write(); return; }
    var at = String(location.hash || "").slice(1), was = view, to = INSIDE[at] && document.getElementById(at), is = steps(), now = has(VIEWS, is[0]) ? is[0] : "";
    clear(function (_, i) { return i >= is.length - (now ? 1 : 0); });                  /* the back gesture: what lay on top has no step any more */
    if (view !== was) { later(); return; }       /* a dialogue was closed, and the page is where it was opened */
    if (show(now) && !view && was) back(was);
    later();
    if (to) lands(to);
  }
  function lands(to) { if (to.tagName === "DETAILS") to.open = true; to.scrollIntoView({ block: "start" }); if (to.getAttribute("tabindex") !== null) to.focus({ preventScroll: true }); }              /* a question of Help */

  /* --- opening and closing ------------------------------------------------------------------------------------ */
  function open(name, quiet) {                   /* quiet: the focus goes somewhere else */
    var held = document.activeElement;
    if (held && f["more-sheet"].contains(held)) held = f.more;
    if (!view) opener = held && el.contains(held) ? held : null;
    if (!show(name)) return;
    later();
    if (!quiet) title().focus();
    /* in a low window the drawer stands below the first view: whoever opens it wants to see it */
    if (fits("(max-height:599px)") && f.drawer.scrollIntoView) f.drawer.scrollIntoView({ block: "start" });
  }
  function back(was) {                           /* the focus goes where it came from, if that can still be seen */
    var to = opener && opener !== document.body && opener.isConnected !== false && opener.offsetParent !== null && !opener.closest("[hidden]") ? opener : buttonOf(was);
    opener = null; if (to) to.focus({ preventScroll: true });
  }
  function close() {
    var was = view;
    if (!was) return;
    show(""); later(); back(was);
  }
  function lead(name) {                          /* a link inside the page, also when the address is the same already */
    return function (e) {
      if (e && e.preventDefault) e.preventDefault();
      var to = document.getElementById(name);
      open(INSIDE[name] || name, true);
      if (INSIDE[name] && to) lands(to); else title().focus();
    };
  }

  /* --- the other scripts --------------------------------------------------------------------------------------- */
  function guided() {                            /* a dialogue opens in Set up; afterwards the page is as it was */
    if (el.dataset.guide) { if (before === null) { before = view; open("setup", true); } return; }
    var to = before;
    before = null;
    if (to === null || view !== "setup" || to === "setup") return;
    if (to) open(to); else close();
  }
  /* One of several is open: the eight steps of the calculation, and what "How exact is it?" knows */
  function rows(list) {
    var all = list.children;
    R.each(all, function (li) {
      var b = li.querySelector("button");
      b.addEventListener("click", function () {
        R.each(all, function (x) { x.classList.toggle("is-open", x === li); set(x.querySelector("button"), "aria-expanded", String(x === li)); });
        el.dispatchEvent(new CustomEvent("step"));
      });
    });
  }

  R.part("motion", {
    init: function (section) {
      R.each(section.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.drawer) return;                     /* a read-only dashboard has none */
      el = section;
      var foot = document.querySelector(".main > footer");
      if (foot) f.foot.appendChild(foot);        /* whose program it is: the page itself has no lower end any more */
      R.each(el.querySelectorAll("[data-open]"), function (b) {
        if (f.rail.contains(b)) buttons.push(b);
        b.addEventListener("click", function () { if (page(view) === b.dataset.open) close(); else open(b.dataset.open); sheet(false); });
      });
      f.more.addEventListener("click", function () { sheet(f["more-sheet"].hidden); });
      f["sheet-off"].addEventListener("click", function () { sheet(false); });
      f["more-sheet"].addEventListener("click", function (e) { if (e.target === f["more-sheet"]) sheet(false); });          /* its veil: beside it */
      PARTS.forEach(function (n) { f["part-" + n].addEventListener("click", function () { open(n, true); }); });
      f["drawer-close"].addEventListener("click", close);
      f["exact-go"].addEventListener("click", lead("exact")); f["ears-guide-go"].addEventListener("click", lead("ears-guide"));
      R.each(el.querySelectorAll('[href="#exact"]'), function (a) { if (a !== f["exact-go"]) a.addEventListener("click", lead("exact")); });
      rows(f["calc-steps"]); rows(f["exact-rows"]);
      document.addEventListener("keydown", function (e) {
        if (e.key !== "Escape" || e.defaultPrevented) return;
        if (over.length) { e.preventDefault(); over.pop().shut(); later(); return; }
        /* a dialogue or a name that is typed ends first */
        if (view && !(e.target && e.target.closest && e.target.closest("form, .mo-guide"))) close();
      });
      el.addEventListener("guide", guided);
      el.addEventListener("walk-open", function () { open("setup", true); if (!f.walk.hidden) f.walk.focus({ preventScroll: true }); });       /* rooms.js has it open already, perhaps behind another view */
      el.addEventListener("ears", function () { open("setup", true); });                                /* ears.js: an ear is being set up */
      el.addEventListener("saving", function () { open("history", true); document.getElementById("rd-save-h").focus(); });      /* span.js */
      el.addEventListener("calc", function () { open("calc"); });                                       /* the card of a device */
      window.addEventListener("popstate", route); window.addEventListener("hashchange", function () { if (!going) route(); });
      window.RadarSteps = { over: lies, done: done };
      view = null; route();
      /* The other scripts were here first: a walk goes on, somebody turns with the box, an ear is being set up. The page was loaded anew in the middle of it */
      if (el.dataset.guide) guided(); else if (!f["ears-set"].hidden) open("setup", true);
    },
    view: function () { if (el && view && there(view) !== view) show(view); }                          /* switched off: the calculation has gone */
  });
  /* The page of a read-only dashboard is an ordinary one: its description only has to be unfolded */
  function unfold() { var d = document.getElementById("about-motion"); if (d && !el && location.hash === "#about-motion") { d.open = true; d.scrollIntoView(); } }
  unfold(); window.addEventListener("hashchange", unfold);
})();
