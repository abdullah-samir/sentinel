/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The pages Radio and Radar: what all features share. A feature registers itself:

     Radio.part("find", {
       init:  function (el, view) {},     once; el = its <section>, view = what it shows now
       view:  function (view, all) {},    whenever something has changed, about once a second
       pulse: function (values) {}        some times a second, while the section is on screen, always
                                          with everything (see join); null when nothing has come for
                                          3 seconds: clear it
     });
     Radio.ask("find", "start", {mac: "..."}).then(function (a) { a.ok, a.words, a.data });

   A large feature may have several scripts (<key>_*.js beside <key>.js); each registers itself.

   Names of networks and devices come from the air: they are only ever written with
   textContent (Radio.text, Radio.make), never as HTML. */
(function () {
  "use strict";
  var board = document.getElementById("radio-board");
  if (!board) return;
  var FLOW = 400;                                /* rows of a flow that are kept */
  var WARM = 75, HOT = 90;                       /* degrees in the board's chip: core/radio/heat.py */
  var parts = {}, live = {}, shown = {}, source = null, wanted = "", retry = 1000;
  var said = document.getElementById("radio-said"), saidTimer = null;

  function each(list, fn) { Array.prototype.forEach.call(list, fn); }
  function text(el, words) {
    if (!el) return;
    words = words === null || words === undefined ? "" : String(words);
    if (el.textContent !== words) el.textContent = words;
  }
  function make(tag, cls, words) {
    var el = document.createElement(tag);
    if (cls) el.className = cls;
    if (words !== undefined && words !== null) el.textContent = String(words);
    return el;
  }
  function clear(el) { while (el && el.firstChild) el.removeChild(el.firstChild); }
  /* "12 s ago" for an epoch in seconds */
  function ago(at) {
    if (!at) return "never";
    var s = Math.max(0, Math.round((Date.now() + skew) / 1000 - at));
    return s < 2 ? "now" : s < 120 ? s + " s ago" : s < 7200 ? Math.floor(s / 60) + " min ago" :
      s < 172800 ? Math.floor(s / 3600) + " h ago" : Math.floor(s / 86400) + " days ago";
  }
  function clock(at) {
    if (!at) return "";
    var d = new Date(at * 1000), today = new Date(Date.now() + skew).toDateString() === d.toDateString();
    return (today ? "" : d.toLocaleDateString(undefined, { day: "numeric", month: "short" }) + " ") +
      d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  }
  var skew = 0;                                  /* the box's clock against this browser's, ms */

  function safely(key, what) {
    var args = Array.prototype.slice.call(arguments, 2);
    (parts[key] || []).forEach(function (p) {
      if (!p[what]) return;
      try { p[what].apply(p, args); } catch (e) { if (window.console) console.error("radio " + key, e); }
    });
  }

  /* --- what is shown for every feature --------------------------------------- */
  function level(dot, name) { if (dot) dot.className = "r-dot lv-" + name; }
  function showBoard() {                         /* the page Radar has no line about the board */
    var b = live.board || {}, on = live.running;
    level(document.getElementById("rb-dot"), on && b.talking ? "good" : "warn");
    text(document.getElementById("rb-title"), !on ? "Not running" : b.talking ?
      "The sensor board is listening" : b.open ? "The sensor board says nothing" : "No sensor board");
    text(document.getElementById("rb-about"), !on ? live.why : b.talking ?
      (b.channel ? "Wi-Fi channel " + b.channel + ". " : "") + (b.addition ?
        "The radio addition is installed." :
        "The radio addition is not installed: some features can do less or nothing, and the" +
        " board's temperature is not known. How to install it: deploy/esp-guard/README.md on the box.") :
      b.why || "It is connected, but nothing arrives.");
    var far = document.getElementById("rb-far"), said = on && live.far ? live.far.said || "" : "";
    if (far) far.hidden = !said;
    text(far, said);
    showWarmth(on ? b.temp : null);
  }
  function showWarmth(c) {
    var el = document.getElementById("rb-temp"), known = typeof c === "number";
    if (!el) return;
    el.hidden = !known;
    if (!known) return;
    text(el.querySelector("b"), c + " \u00b0C");
    text(el.querySelector("span"), c >= HOT ? ", hot" : c >= WARM ? ", warm" : "");
    el.className = "rb-temp" + (c >= HOT ? " hot" : c >= WARM ? " warm" : "");
  }
  /* The first message has every feature, the later ones only those that have changed. */
  function show(data) {
    var before = live.parts || {}, changed = data.running ? Object.keys(data.parts || {}) : Object.keys(shown);
    if (data.running) {
      Object.keys(before).forEach(function (key) { if (!(key in data.parts)) data.parts[key] = before[key]; });
    }
    live = data;
    if (data.at) skew = data.at * 1000 - Date.now();
    showBoard();
    changed.forEach(function (key) {
      if (!shown[key]) return;
      var v = (data.parts || {})[key] || { state: "unavailable", why: data.why, headline: "Not running",
                                           level: "none", at: 0 };
      var tile = document.querySelector('[data-tile="' + key + '"]');
      if (tile) { level(tile.querySelector(".r-dot"), v.level); text(tile.querySelector(".r-head"), v.headline); }
      var why = shown[key].querySelector("[data-why]");
      if (why) { why.hidden = !v.why; text(why, v.why); }
      safely(key, "view", v, data);
    });
  }

  /* --- the quick values ------------------------------------------------------------- */
  /* The box sends only what this connection does not have yet: fields that differ, null for one
     that has gone, and of a flow the new rows. A flow has one row for each short piece of time,
     the newest first; n is the number of the newest and ms how long one lasts. */
  function isFlow(x) {
    return !!x && typeof x === "object" && typeof x.n === "number" && Array.isArray(x.rows);
  }
  function joinFlow(old, more) {
    var rows = more.rows.slice(0, FLOW), flow = {}, fresh;
    if (isFlow(old) && old.ms === more.ms && more.n >= old.n) {
      fresh = Math.min(FLOW, more.n - old.n);
      while (rows.length < fresh) rows.push("");         /* nobody told what was there */
      rows = rows.concat(old.rows.slice(rows.length - fresh)).slice(0, FLOW);
      Object.keys(old).forEach(function (k) { flow[k] = old[k]; });
    }
    Object.keys(more).forEach(function (k) { flow[k] = more[k]; });
    flow.rows = rows;
    return flow;
  }
  function join(old, more) {
    var all = {}, names = Object.keys(more && typeof more === "object" ? more : {});
    if (old && !names.length) return old;
    Object.keys(old || {}).forEach(function (k) { all[k] = old[k]; });
    names.forEach(function (k) { all[k] = isFlow(more[k]) ? joinFlow(all[k], more[k]) : more[k]; });
    return all;
  }

  /* --- the stream: it also says which sections somebody looks at ----------------- */
  function looking() {
    var out = [];
    if (document.hidden) return "";
    Object.keys(shown).forEach(function (key) {
      var r = shown[key].getBoundingClientRect();
      if (r.bottom > 0 && r.top < window.innerHeight) out.push(key);
    });
    return out.join(",");
  }
  function connect() {
    if (source) source.close();
    wanted = looking(); quick = {};              /* a new connection begins with everything */
    source = new EventSource("/api/radio/stream?look=" + encodeURIComponent(wanted) +
                             (board.dataset.only ? "&only=" + board.dataset.only : ""));
    source.addEventListener("live", function (e) { retry = 1000; show(JSON.parse(e.data)); });
    source.addEventListener("pulse", function (e) {
      var all = JSON.parse(e.data);
      Object.keys(all).forEach(function (key) {
        pulsed[key] = Date.now(); quick[key] = all[key] === null ? null : join(quick[key], all[key]);
        safely(key, "pulse", quick[key]);
      });
    });
    source.onerror = function () {               /* signed out, or the box restarts */
      source.close(); source = null;
      text(document.getElementById("rb-about"), "The connection to the box is lost. Trying again.");
      level(document.getElementById("rb-dot"), "warn");
      each(document.querySelectorAll("[data-tile]"), function (tile) {      /* what they say is old now */
        level(tile.querySelector(".r-dot"), "none"); text(tile.querySelector(".r-head"), "Not up to date");
      });
      setTimeout(function () { if (!source && !document.hidden) connect(); }, retry);
      retry = Math.min(30000, retry * 2);
    };
  }
  var pulsed = {}, quick = {};                   /* when each feature's quick values came last, and all of them */
  setInterval(function () {
    Object.keys(pulsed).forEach(function (key) {
      if (Date.now() - pulsed[key] > 3000) { delete pulsed[key]; safely(key, "pulse", null); }
    });
  }, 1000);
  var settle = null;
  function looked() {                            /* scrolled, or came back to this tab */
    clearTimeout(settle);
    settle = setTimeout(function () {
      if (document.hidden) { if (source) { source.close(); source = null; } return; }
      if (!source || looking() !== wanted) connect();
    }, 300);
  }

  /* --- asking the box for something ------------------------------------------------ */
  function tell(words, ok) {
    clearTimeout(saidTimer);
    said.className = "r-said" + (ok ? "" : " bad");
    text(said, words); said.hidden = !words;
    saidTimer = setTimeout(function () { said.hidden = true; }, 7000);
  }
  function ask(key, verb, args, quiet) {
    var body = new URLSearchParams();
    body.set("csrf", board.dataset.csrf); body.set("args", JSON.stringify(args || {}));
    // Whoever walks around with the phone may leave the reach of the box in the middle of a press.
    var stop = new AbortController(), late = setTimeout(function () { stop.abort(); }, 10000);
    return fetch("/api/radio/" + encodeURIComponent(key) + "/" + encodeURIComponent(verb),
                 { method: "POST", body: body, headers: { Accept: "application/json" }, signal: stop.signal })
      .then(function (r) {
        if (r.status === 401) { location.href = "/login"; }
        return r.json();
      })
      .catch(function () { return { ok: false, lost: true, words: "The box did not answer. Try again." }; })
      .then(function (a) {
        clearTimeout(late);
        a = { ok: a.ok === true, words: a.words || (a.ok ? "" : "That did not work."), data: a.data || {},
              lost: a.lost === true };
        if (!quiet && a.words) tell(a.words, a.ok);
        return a;
      });
  }

  window.Radio = {
    part: function (key, p) {
      if (!shown[key]) return;
      var others = parts[key] || [];
      parts[key] = [p];                          /* the others have begun already */
      safely(key, "init", shown[key], (live.parts || {})[key] || {});
      safely(key, "view", (live.parts || {})[key] || {}, live);
      parts[key] = others.concat(p);
      looked();
    },
    ask: ask, tell: tell, text: text, make: make, clear: clear, each: each, ago: ago, clock: clock,
    readonly: board.dataset.readonly === "yes"
  };

  each(document.querySelectorAll("[data-part]"), function (el) { shown[el.dataset.part] = el; });
  try { show(JSON.parse(document.getElementById("radio-live").textContent)); } catch (e) { /* the stream follows */ }
  connect();
  document.addEventListener("visibilitychange", looked);
  window.addEventListener("scroll", looked, { passive: true });
  window.addEventListener("resize", looked);
  window.addEventListener("pagehide", function () { if (source) source.close(); });
})();
