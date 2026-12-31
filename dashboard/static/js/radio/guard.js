/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The section "Radio guard" of the Radio page. The server has drawn all of it already
   (templates/radio/guard.html); this keeps it up to date in place, says times of day instead of
   ages, and brings the buttons to life. An opened row stays open, a field somebody types in is
   left alone, and nothing moves that has not changed. Names come from the air: only ever text. */
(function () {
  "use strict";
  if (!window.Radio) return;
  var R = window.Radio, DAY = 86400, NEW_SHOWN = 3;
  var BARS = { "very strong": 4, strong: 3, fair: 2, weak: 1 };
  var BY = { panel: "on the panel", dashboard: "in the dashboard" };
  var el = null, v = {}, all = {};               /* the section, what it shows, and all features */
  var ahead = 0;                                 /* the box's clock before ours, seconds */
  var on, asked = "";                            /* is it wanted; the open question: "off", "forget" */

  function now() { return Date.now() / 1000 + ahead; }
  function get(name, from) { return (from || el).querySelector("[data-" + name + "]"); }
  function show(node, on, words) {
    if (node && node.hidden === !!on) node.hidden = !on;
    if (node && words !== undefined) R.text(node, words);
  }
  /* one of the rows, and the words on its right side */
  function row(name, on, words) {
    var node = el.querySelector('[data-row="' + name + '"]');
    show(node, on);
    if (on && words !== undefined) R.text(get("v", node), words);
    return node;
  }
  function set(node, name, value) {
    value = String(value);
    if (node && node.getAttribute(name) !== value) node.setAttribute(name, value);
  }
  function link(node, href) {
    if (href) set(node, "href", href); else node.removeAttribute("href");
  }
  function many(n, one) { return n + " " + one + (n === 1 ? "" : "s"); }

  /* --- times -------------------------------------------------------------------- */
  function today(at) { return new Date(at * 1000).toDateString() === new Date(now() * 1000).toDateString(); }
  function hour(at) { return new Date(at * 1000).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" }); }
  function when(at) { return at ? (today(at) ? "today " : "") + R.clock(at) : ""; }
  function length(seconds) {                     /* as core/radio/guard_words.py says it */
    var s = Math.max(0, Math.floor(seconds)), h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60);
    return s < 120 ? s + " s" : s < 3600 ? m + " min" : s < 2 * DAY ? h + " h" + (m ? " " + m + " min" : "") :
      Math.floor(s / DAY) + " days" + (h % 24 ? " " + h % 24 + " h" : "");
  }

  function far() { return v.state === "off" ? null : v.far || null; }      /* the ear for 5 GHz */

  /* --- the state ------------------------------------------------------------------ */
  function sign() {
    return v.state === "ok" ? "check" : v.state === "learning" ? "eye" :
      v.state === "waiting" ? (v.level === "none" ? "more" : "question") :
      v.level === "none" ? "x" : "alert";
  }
  function small() {
    if (v.state === "learning") return (v.learned_h || 0) + " of 24 hours done";
    return [v.since ? "since " + R.clock(v.since) : "", v.state === "off" ? BY[v.by] : ""]
      .filter(Boolean).join(", ");
  }
  function say() {
    if (v.state === "ok" || v.state === "learning") {
      if (v.mode === "basic") return "Works already: attack reports, and this record of when it listened.";
      var there = far() && far().on && far().channel, to = (v.net ? "To " + v.net + " on" : "On") + " channel ";
      return v.channel ? to + v.channel + ", with the big antenna of the sensor board" +
        (there ? ", and on channel " + there + " with the stick for 5 GHz" : "") + "." :
        there ? to + there + ", with the stick for 5 GHz." : "";
    }
    return v.right_channel === false && v.channel && v.own_channel ? "Your Wi-Fi is on channel " +
      v.own_channel + ", the board listens on channel " + v.channel + "." : "";
  }
  function drawState() {
    var words = say(), line = get("state");
    set(get("level"), "data-level", v.level);
    set(line, "data-sign", sign());
    R.text(get("word"), v.mode === "basic" && v.state === "ok" ? v.headline : v.word || v.headline);
    R.text(get("small"), small());
    show(get("say"), words, words);
  }

  /* --- the last 24 hours, one unit a minute ------------------------------------------ */
  function share(d, ok) {                        /* "" when it cannot be said, as in guard.html */
    if (!d || !d.begun || !ok || d.heard_day === null) return "";
    var heard = d.heard_day * Math.min(DAY, now() - d.begun);
    return heard >= 0.9 * DAY ? "listened " + Math.floor(heard / DAY * 100 + 0.001) + "%" :
      heard >= 3600 ? "listened " + Math.floor(heard / 3600 + 0.001) + " of 24 hours" :
      "listened less than 1 hour";
  }
  function listened() { return share(v, v.since && v.level !== "none"); }
  function drawDay(name, title, d, words, gaps) {
    var box = el.querySelector('[data-day="' + name + '"]'), start = now() - DAY, begun;
    show(box, words);
    if (!words) return;
    begun = Math.min(1440, Math.max(0, Math.round((d.begun - start) / 60)));
    R.text(get("title", box), title);
    R.text(get("share", box), words);
    set(box.querySelector("svg"), "aria-label", title + ": " + words);
    set(get("heard", box), "x", begun);
    set(get("heard", box), "width", 1440 - begun);
    set(get("holes", box), "d", gaps.map(function (g) {
      var from = Math.max(g.from, start), to = g.to === null ? start + DAY : Math.min(g.to, start + DAY);
      if (to <= from) return "";
      var x = Math.min(1439, Math.round((from - start) / 60));
      var w = Math.min(1440 - x, Math.max(1, Math.round((to - from) / 60)));
      return "M" + x + " 0h" + w + "v16h-" + w + "z";
    }).join(""));
    R.each(get("axis", box).children, function (node, i) {
      R.text(node, i === 4 ? "now" : hour(start + i * DAY / 4));
    });
  }

  /* --- lists --------------------------------------------------------------------------- */
  /* Makes `list` show `items`. What is there already stays the same element in its place. */
  function sync(list, items, blank, keyOf, fill) {
    var want = items.map(function (d) { return String(keyOf(d)); }), have = {}, next = null, i, node;
    Array.prototype.slice.call(list.children).forEach(function (old) {
      var key = old.getAttribute("data-key");
      if (want.indexOf(key) >= 0) have["_" + key] = old;
      else if (inUse(old)) leave(old);
      else list.removeChild(old);
    });
    for (i = items.length - 1; i >= 0; i--) {    /* from the end: each stands before the next */
      node = have["_" + want[i]] || document.getElementById(blank).content.firstElementChild.cloneNode(true);
      set(node, "data-key", want[i]);
      fill(node, items[i]);
      if (node.parentNode !== list || following(node) !== next) list.insertBefore(node, next);
      next = node;
    }
  }
  function following(node) {
    do { node = node.nextElementSibling; } while (node && node.hasAttribute("data-gone"));
    return node;
  }

  /* --- new devices: "Do you know it?" ---------------------------------------------------- */
  function inUse(card) {
    var field = card.querySelector("input");
    return !!field && !field.disabled && (field.value !== "" || field === document.activeElement);
  }
  function leave(card) {                         /* somebody writes in it: only say so */
    set(card, "data-gone", "");
    R.text(get("about", card), "It is not in the list any more.");
    card.querySelector("button").disabled = true;
  }
  function fillCard(card, d) {
    if (card.hasAttribute("data-gone")) {
      card.removeAttribute("data-gone");
      card.querySelector("button").disabled = false;
    }
    R.text(get("name", card), "New: " + d.name);
    R.text(get("about", card), (d.joined ? "It " + (d.now ? "uses" : "used") + " your Wi-Fi." :
      "It " + (d.now ? "talks" : "talked") + " to your router. Whether it got in is not known.") + " First heard " + when(d.first) +
      ", last heard " + (d.now ? "just now" : d.last ? R.ago(d.last) : "before that") +
      (d.now && d.signal ? ", signal " + d.signal : "") + ".");
    R.text(get("mac", card), d.mac);
    show(get("near", card), d.near, 'Its address is next to that of "' + d.near + '".');
    show(card.querySelector("form"), true);
    var find = get("find", card);
    if (!find) return;
    show(find, findable(d.key));
    link(find, "/radio?find=" + encodeURIComponent(d.key || "") + "#radio-find");
  }
  /* Can Find it look for this one? Only for what a scan has in the address book. */
  function findable(key) {
    var list = ((all.parts || {}).find || {}).candidates;
    return !!key && Array.isArray(list) && list.some(function (c) {
      return c && String(c.key).toLowerCase() === String(key).toLowerCase();
    });
  }
  function mac(d) { return d.mac; }
  function drawNew(news) {
    var top = get("cards"), more = get("cards-more"), below, rest;
    /* A card stays where it is, so that nobody loses what he types: only at first are there
       three and a fold, later ones come on top. */
    function isIn(list, d) {
      return Array.prototype.some.call(list.children, function (c) { return c.getAttribute("data-key") === d.mac; });
    }
    below = news.filter(function (d, i) { return isIn(more, d) || (i >= NEW_SHOWN && !isIn(top, d)); });
    rest = news.filter(function (d) { return below.indexOf(d) < 0; });
    sync(top, rest, "rg-card", mac, fillCard);
    sync(more, below, "rg-card", mac, fillCard);
    show(get("news"), top.children.length || more.children.length);
    show(get("fold"), more.children.length);
    R.text(get("fold-count"), many(more.children.length, (top.children.length ? "more " : "") + "new device"));
  }
  function know(e) {
    var card = e.target.closest("[data-key]"), field = card.querySelector("input");
    var button = card.querySelector("button");
    e.preventDefault();
    if (button.disabled) return;
    button.disabled = true;
    R.ask("guard", "know", { mac: card.getAttribute("data-key"), name: field.value.trim() }).then(function (a) {
      if (!a.ok) { button.disabled = card.hasAttribute("data-gone"); field.focus(); return; }
      field.value = "";                          /* the next news takes the card away */
      field.disabled = true;
      get("state").focus();
    });
  }

  /* --- who is heard, and the gaps ---------------------------------------------------------- */
  function fillDevice(li, d) {
    var about = [d["new"] && d.first ? "new since " + R.clock(d.first) : "",
      !d.known && !d["new"] ? "in no scan yet" : "", d.kind, d.ip].filter(Boolean);
    if (!d.known) about.push(d.mac); else if (!about.length) about.push(d.maker);
    var name = get("name", li);
    set(li.firstElementChild, "class", "rg-bars b" + (d.now && BARS[d.signal] || 0));
    R.text(name, d.name);
    link(name, d.known ? "/assets/" + encodeURIComponent(d.key) : "");
    R.text(get("about", li), about.join(", "));
    R.text(get("when", li), [d.now ? d.signal : d.last ? R.ago(d.last) : "", d.band === "5" ? "5 GHz" : ""]
      .filter(Boolean).join(", "));
  }
  function drawHeard(devices, lists) {
    var here = devices.filter(function (d) { return d.now; }), hidden = v.hidden_now || 0;
    var quiet = devices.filter(function (d) { return !d.now; });
    row("heard", lists, v.devices_now ? "at least " + many(v.devices_now, "device") : "no device heard");
    if (!lists) return;
    show(get("empty"), !here.length && !quiet.length && !hidden, v.since && now() - v.since < 120 ?
      "Nothing yet. The first list comes within a minute." : "Nothing heard so far.");
    sync(get("here"), here, "rg-device", mac, fillDevice);
    show(get("hidden"), hidden, hidden + " " + (here.length ? "more" : hidden === 1 ? "device" : "devices") +
      (hidden === 1 ? " hides its address, as phones do. Nobody can say whose it is." :
        " hide their address, as phones do. Nobody can say whose they are."));
    show(get("cut"), v.more || v.devices_now > here.length + hidden);
    show(get("quiet"), quiet.length);
    sync(get("silent"), quiet, "rg-device", mac, fillDevice);
  }
  function fillGap(li, g) {
    var long = get("length", li), open = g.to === null;
    R.text(get("from", li), when(g.from));
    R.text(long, open ? "ongoing" : length(g.to - g.from));
    set(long, "class", open ? "open" : "");
    R.text(get("why-gap", li), g.words);
  }
  function drawGaps(name, gaps, on) {
    var lost = gaps.reduce(function (s, g) { return s + (g.to === null ? now() : g.to) - g.from; }, 0);
    var node = row(name, on && gaps.length, (gaps.length >= 64 ? "the last " : "") + gaps.length + ", " + length(lost) + " in all");
    sync(get("gaps", node), gaps, "rg-gap", function (g) { return Math.floor(g.from); }, fillGap);
  }
  function drawFar(f) {
    var hours = f && f.learned_h, taught = hours === null || hours === undefined;
    row("far", f && (f.on || f.said), !f ? "" : !f.on ? f.said : taught ? "listening" : hours + " of 24 hours learned");
    drawGaps("gaps5", f && f.gaps || [], true);
  }

  /* --- the other rows ------------------------------------------------------------------------ */
  function drawAlarms() {
    var a = v.alarms_day, attacks = a && a.attack || 0;
    /* "None heard" would be a claim without a board; an attack stays, whoever pulls the cable. */
    var judges = a !== undefined && v.state !== "off" && !!(all.board && all.board.open);
    row("attack", v.state !== "off" && attacks, many(attacks, "attack") + (a && a.last ? ", last " +
      (today(a.last) ? "at " : "") + R.clock(a.last) : ""));
    var other = row("alarms", judges && !attacks, !a ? "not judged" : a.unclear ? a.unclear + " unclear" : "none heard");
    set(get("v", other), "class", "v " + (a && a.unclear ? "warn" : "dim"));
    R.each(el.querySelectorAll("[data-proof]"), function (node) {
      link(node, all.parts && all.parts.proof ? "#radio-proof" : "");
    });
  }
  function drawRest(lists, news) {
    var n = v.neighbours_now, known = n !== null && n !== undefined, rate = v.frames_s;
    row("crowd", v.crowd);
    row("nobody-new", lists && v.state !== "learning" && !news.length && !v.crowd);
    row("rate", rate !== null && rate !== undefined, many(rate, "Wi-Fi message") + " a second");
    show(get("foot"), lists);
    R.text(get("not-heard"), v.not_heard);
    R.text(get("others"), !known ? "" : !n ? "Neighbours: none heard." :
      "Neighbours: " + (n >= 10 ? "about " : "") + n + (n === 1 ? " address" : " addresses") + ", only counted. One phone can use many.");
  }

  function draw() {
    if (!v.state) return;                        /* nothing known: leave what the server said */
    var devices = v.devices || [], gaps = v.gaps || [];
    var lists = v.devices_now !== null && v.devices_now !== undefined;
    var news = devices.filter(function (d) { return d["new"]; });
    drawState();
    var f = far(), words5 = share(f, true);
    drawDay("2.4", "Last 24 hours" + (words5 ? " on 2.4 GHz" : ""), v, listened(), gaps);
    drawDay("5", "Last 24 hours on 5 GHz", f, words5, f && f.gaps || []);
    /* The engine starts again: without a list, keep the cards, somebody may be writing. */
    if (v.devices) drawNew(news); else show(get("news"), false);
    drawAlarms();
    drawHeard(devices, lists);
    row("no-gaps", !gaps.length && listened());
    drawGaps("gaps", gaps, v.begun);
    drawFar(f);
    drawRest(lists, news);
    if (!R.readonly) drawButtons();
  }

  /* --- switching ------------------------------------------------------------------------------- */
  function drawButtons() {
    var can = { off: on === true, forget: on === true && v.mode === "full" };
    if (asked && !can[asked]) asked = "";
    show(get("start"), on === false);
    show(get("acts"), on === true && !asked);
    ["off", "forget"].forEach(function (name) {
      show(el.querySelector('[data-ask="' + name + '"]'), can[name]);
      show(el.querySelector('[data-question="' + name + '"]'), asked === name);
    });
    show(el.querySelector('[data-do="again"]'), all.board && all.board.fault);
  }
  function question(name) {
    var before = asked;
    asked = name;
    drawButtons();
    var to = name ? el.querySelector('[data-question="' + name + '"] [data-no]') :
      el.querySelector('[data-ask="' + before + '"]');
    if (to) to.focus();
  }
  function act(button) {
    var verb = button.getAttribute("data-do");
    button.disabled = true;
    R.ask("guard", verb === "again" ? "on" : verb, {}).then(function (a) {
      button.disabled = false;
      if (!a.ok) return button.focus();
      asked = "";
      if (verb !== "forget") on = verb !== "off";    /* the news of it is a second behind */
      drawButtons();
      get("state").focus();                      /* the button goes away, the state stays */
    });
  }
  function clicked(e) {
    var button = e.target.closest("button");
    if (!button || button.disabled) return;
    if (button.hasAttribute("data-do")) act(button);
    else if (button.hasAttribute("data-ask")) question(button.getAttribute("data-ask"));
    else if (button.hasAttribute("data-no")) question("");
  }

  R.part("guard", {
    init: function (section) {
      el = section;
      el.addEventListener("click", clicked);
      el.addEventListener("submit", know);
      el.addEventListener("keydown", function (e) { if (e.key === "Escape" && asked) question(""); });
      setInterval(function () { if (!document.hidden) draw(); }, 30000);     /* times go by */
    },
    view: function (view, live) {
      v = view || {}; all = live || {}; on = v.on;
      if (all.at) ahead = all.at - Date.now() / 1000;
      draw();
    }
  });
})();
