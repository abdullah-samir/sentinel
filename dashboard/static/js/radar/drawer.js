/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The drawer of the page Radar: five buttons open its views (History, Devices, Set up, Details, Help), one at a time,
   and Details has three parts (now, calc, exact). Which one is open stands on the section as data-view, and as data-size
   how much room it takes; the style sheet does the rest. A small script in the template has set both already from the
   address, before anything was drawn. Other scripts hear "view" when it has changed: what cannot be seen draws
   and asks for nothing (inside.js, list.js).

   The view stands in the address, so a reload keeps it and a link can lead to it. Opening is a step in the
   history of the browser: the back gesture of a phone closes the drawer and does not leave the page. */
(function () {
  "use strict";
  var R = window.Radio;
  if (!R) return;
  var WIDE = ["calc", "exact", "help"], PARTS = ["details", "calc", "exact"], VIEWS = ["history", "devices", "setup", "help"].concat(PARTS), INSIDE = { "about-motion": "help", "ears-guide": "help" };
  var el = null, f = {}, view = "", opener = null, before = null, chose = false, away = false, going = false, buttons = [];

  function has(list, x) { return list.indexOf(x) >= 0; }
  function phone() { return !!window.matchMedia && window.matchMedia("(max-width:900px)").matches; }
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
    PARTS.forEach(function (n) { set(f["part-" + n], "aria-pressed", String(n === view)); });
  }

  /* --- the address ------------------------------------------------------------------------------------------ */
  function asked() { var at = String(location.hash || "").slice(1); return has(VIEWS, at) ? at : INSIDE[at] || ""; }
  function write() {
    var H = window.history, was = asked(), state;
    if (!H || !H.pushState || going || was === view) return;
    state = H.state || {};
    if (view) H[was ? "replaceState" : "pushState"]({ radar: was ? state.radar : true }, "", "#" + view);
    else if (state.radar) { going = true; H.back(); }                                  /* the step that opened it is taken back */
    else H.replaceState(null, "", location.pathname + location.search);
  }
  function later() { setTimeout(write, 0); }     /* one dialogue may close and another open at once */
  function route() {                             /* the address has changed: a link, back, forward */
    if (going) { going = false; write(); return; }
    var at = String(location.hash || "").slice(1), was = view, to = INSIDE[at] && document.getElementById(at);
    if (show(asked()) && !view && was) back(was);
    if (to) { to.scrollIntoView({ block: "start" }); if (to.tabIndex === -1) to.focus({ preventScroll: true }); }
  }

  /* --- opening and closing ------------------------------------------------------------------------------------ */
  function open(name, quiet) {                   /* quiet: the focus goes somewhere else */
    var held = document.activeElement;
    if (!view) opener = held && el.contains(held) ? held : null;
    if (!show(name)) return;
    later();
    if (!quiet) title().focus();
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
      if (INSIDE[name] && to) { to.scrollIntoView({ block: "start" }); to.focus({ preventScroll: true }); } else title().focus();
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
  function choosing(e) {                         /* devices are tapped in the picture: on a phone it must be in sight */
    var on = !!e.detail.picks;
    if (on === chose) return;
    chose = on;
    if (on) { away = phone(); if (away) close(); return; }
    if (away && !el.dataset.guide) open("devices", true);
    if (view === "devices") f.choose.focus({ preventScroll: true });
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
        b.addEventListener("click", function () { if (page(view) === b.dataset.open) close(); else open(b.dataset.open); });
      });
      PARTS.forEach(function (n) { f["part-" + n].addEventListener("click", function () { open(n, true); }); });
      f["drawer-close"].addEventListener("click", close);
      f["exact-go"].addEventListener("click", lead("exact")); f["ears-guide-go"].addEventListener("click", lead("ears-guide"));
      R.each(el.querySelectorAll('[href="#exact"]'), function (a) { if (a !== f["exact-go"]) a.addEventListener("click", lead("exact")); });
      rows(f["calc-steps"]); rows(f["exact-rows"]);
      document.addEventListener("keydown", function (e) {
        /* a dialogue, a name that is typed or a choice ends first */
        if (e.key === "Escape" && view && !e.defaultPrevented && !chose && f.roomer.hidden && !(e.target && e.target.closest && e.target.closest("form, .mo-guide"))) close();
      });
      el.addEventListener("guide", guided); el.addEventListener("choosing", choosing);
      el.addEventListener("ears", function () { open("setup", true); });                                /* ears.js: an ear is being set up */
      el.addEventListener("saving", function () { open("history", true); document.getElementById("rd-save-h").focus(); });      /* span.js */
      el.addEventListener("calc", function () { open("calc"); });                                       /* the card of a device */
      window.addEventListener("popstate", route); window.addEventListener("hashchange", route);
      view = null; route();
    },
    view: function () { if (el && view && there(view) !== view) show(view); }                          /* switched off: the calculation has gone */
  });
  /* The page of a read-only dashboard is an ordinary one: its description only has to be unfolded */
  function unfold() { var d = document.getElementById("about-motion"); if (d && !el && location.hash === "#about-motion") { d.open = true; d.scrollIntoView(); } }
  unfold(); window.addEventListener("hashchange", unfold);
})();
