/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   Live picture of the air on the Radio page. templates/radio/air.html has written the reason,
   the names and the saved examples already; this keeps them up to date and adds what needs a
   script: the picture, the numbers for each channel and the buttons.

   The box keeps the last minute and sends it whole, about once a second (Radio's "pulse"), so
   whoever opens the page sees the same picture at once and nothing is collected here. The
   names and states come in the view, only when they change. Every text is written with
   Radio.text: nothing that comes from the box can become HTML. */
(function () {
  "use strict";
  var R = window.Radio;
  if (!R) return;
  var LETTERS = "0123456789ABCDEFGHIJK";         /* heard in so many of LOOKS; anything else: not listened */
  var SPOTS = 84, ROWS = 60, LOOKS = 20;         /* 2400 to 2483 MHz; a row is one second */
  var EXAMPLE = 60, NUMBERS = 10, BARS = 5;      /* seconds */
  var CARD = [21, 29, 44], CYAN = [34, 211, 238], WHITE = [255, 255, 255];      /* as in sentinel.css */
  var LINE = "#31425f", INK = "#EAF1FB";
  var READONLY = "This dashboard is read-only. Start the picture on the front panel, then it shows here too.";

  var at = {}, now = {};                         /* the places of the section; the newest view */
  var quick = null, lost = "";                   /* the newest pulse; why it is not fresh any more */
  var asked = "";                                /* "start" or "stop" until the box shows it */
  var wish = false, again = false;               /* the picture was wanted here; it was begun anew */
  var rows = {}, order = "", armed = "", disarm = null;                  /* the examples */
  var mine = "", begun = false;                  /* the kind that is being saved from here; the box said so */
  var width = 0, tallest = 0;                    /* of the section; of the list of names */
  var marked = -1, heir = null;                  /* the own channel below the picture; see leave() */

  /* --- small helpers ---------------------------------------------------------- */
  function list(x) { return Array.isArray(x) ? x : []; }
  function cls(el, name) { if (el.className !== name) el.className = name; }
  function many(n, thing) { return n + " " + thing + (n === 1 ? "" : "s"); }
  function onScreen() {
    var r = at.all.getBoundingClientRect();
    return !document.hidden && r.bottom > 0 && r.top < window.innerHeight;
  }
  /* A button that goes away under the keyboard hands over to its `heir`, once that is there. */
  function leave(el) {
    if (el === document.activeElement) { heir = el.heir || null; el.blur(); }
  }
  function show(el, yes) {
    if (!el || el.hidden === !yes) return;
    if (!yes) leave(el);
    el.hidden = !yes;
  }
  function handOver() {
    if (heir && document.activeElement && document.activeElement !== document.body) heir = null;
    if (heir && !heir.hidden && !heir.disabled && heir.className.indexOf(" off") < 0) {
      heir.focus({ preventScroll: true }); heir = null;
    }
  }

  /* --- what the letters say --------------------------------------------------------- */
  /* 84 numbers from 0 to 20, null where nobody listened; null for a second without any */
  function read(row) {
    if (typeof row !== "string" || !row) return null;
    var out = [], heard = false;
    for (var i = 0; i < SPOTS; i++) {
      var n = i < row.length ? LETTERS.indexOf(row.charAt(i)) : -1;
      out.push(n < 0 ? null : n);
      heard = heard || n >= 0;
    }
    return heard ? out : null;
  }
  /* The share of the looks with something strong, 0 to 1, over these rows and spots */
  function share(some, from, to) {
    var sum = 0, looks = 0;
    some.forEach(function (row) {
      for (var i = Math.max(0, from); row && i <= to && i < SPOTS; i++) {
        if (row[i] !== null) { sum += row[i]; looks += LOOKS; }
      }
    });
    return looks ? sum / looks : null;
  }
  function middle(channel) { return 7 + 5 * channel; }          /* the spot of a Wi-Fi channel */
  function own() {
    var c = now.own_channel;
    return typeof c === "number" && c >= 1 && c <= 13 && c === Math.floor(c) ? c : 0;
  }

  /* --- the picture ------------------------------------------------------------------- */
  function mix(a, b, part) {
    return "rgb(" + a.map(function (v, i) { return Math.round(v + (b[i] - v) * part); }).join(",") + ")";
  }
  /* The square root, or an ordinary day (busy in 2 to 6 of 100 looks) would be black. */
  function shade(part) {
    var s = Math.sqrt(part);
    return !part ? mix(CARD, CARD, 0) : s < .8 ? mix(CARD, CYAN, .25 + .75 * s / .8) :
      mix(CYAN, WHITE, (s - .8) / .2 * .7);
  }
  var SHADES = LETTERS.split("").map(function (_, i) { return shade(i / LOOKS); });
  function hatching(g, scale) {
    var tile = document.createElement("canvas"), t = tile.getContext("2d"), side = 6 * scale;
    tile.width = tile.height = side;
    t.strokeStyle = LINE; t.lineWidth = scale; t.beginPath();
    [-side, 0, side].forEach(function (x) { t.moveTo(x - 1, side + 1); t.lineTo(x + side + 1, -1); });
    t.stroke();
    return g.createPattern(tile, "repeat");
  }
  function draw(seconds, live) {
    var room = at.picture.clientWidth - 2, small = room < 400;               /* 2: the frame's lines */
    if (room < SPOTS) return;                                                /* not on the screen */
    var scale = Math.max(1, Math.round(window.devicePixelRatio || 1));
    var wide = Math.floor(room * scale / SPOTS), high = (small ? 3 : 4) * scale, floor = (small ? 44 : 64) * scale;
    var width = SPOTS * wide, top = floor + scale, height = top + ROWS * high, c = at.canvas, g = c.getContext("2d");
    if (c.width !== width || c.height !== height) {
      c.width = width; c.height = height;
      c.style.width = width / scale + 2 + "px"; c.style.height = height / scale + 2 + "px";
      at.axis.style.width = width / scale + 2 + "px";
    }
    g.fillStyle = SHADES[0]; g.fillRect(0, 0, width, height);
    if (!seconds.length) return;
    g.fillStyle = hatching(g, scale); g.fillRect(0, live ? 0 : top, width, height);
    seconds.forEach(function (row, y) {
      for (var x = 0; row && x < SPOTS; x++) {
        if (row[x] !== null) { g.fillStyle = SHADES[row[x]]; g.fillRect(x * wide, top + y * high, wide, high); }
      }
    });
    if (live) bars(g, seconds.slice(0, BARS), wide, floor, scale);
    g.fillStyle = LINE; g.fillRect(0, floor, width, scale);
  }
  /* How busy it is now, and as a thin line how busy it was at the start: over five spots, for a
     letter only has steps of 5 in 100 looks and the line would jump between two of them */
  function bars(g, newest, wide, floor, scale) {
    var start = read(quick && quick.start), gap = wide > 4 * scale ? scale : 0, joined = false;
    function up(part) { return Math.round(Math.sqrt(part) * (floor - 4 * scale)); }
    for (var x = 0; x < SPOTS; x++) {
      var part = share(newest, x, x);
      if (part === null) continue;
      g.fillStyle = SHADES[0]; g.fillRect(x * wide, 0, wide, floor);
      g.fillStyle = "rgb(" + CYAN.join(",") + ")"; g.fillRect(x * wide, floor - up(part), wide - gap, up(part));
    }
    if (!start) return;
    g.strokeStyle = INK; g.lineWidth = 1.5 * scale; g.lineJoin = "round"; g.beginPath();
    for (x = 0; x < SPOTS; x++) {
      if (start[x] === null) { joined = false; continue; }
      g[joined ? "lineTo" : "moveTo"]((x + .5) * wide, floor - up(share([start], x - 2, x + 2)) - scale);
      joined = true;
    }
    g.stroke();
  }
  /* The Wi-Fi channels below it. The number stands exactly at its place; one that would touch
     the words of the own channel gives way to it. */
  function axis() {
    var yours = own(), first = true;
    if (marked === yours || !at.picture.clientWidth) return;
    marked = yours;
    R.clear(at.axis);
    [1, 6, 11, 13].concat(yours).sort(function (a, b) { return a - b; }).forEach(function (ch, i, all) {
      if (!ch || all.indexOf(ch) !== i || yours && ch !== yours && ch >= yours - 1 && ch <= yours + 3) return;
      var mark = R.make("span", ch === yours ? "own" : "");
      mark.style.left = (middle(ch) + .5) / SPOTS * 100 + "%";
      mark.appendChild(R.make("i", "", first ? (at.picture.clientWidth < 400 ? "Wi-Fi " : "Wi-Fi channel ") : ""));
      mark.appendChild(R.make("span", "", ch));
      mark.appendChild(R.make("i", "", ch === yours ? ", yours" : ""));
      at.axis.appendChild(mark);
      first = false;
    });
  }
  function paintPicture() {
    var seconds = list(quick && quick.rows).slice(0, ROWS).map(read), v = now, chip = "", head = v.headline || "";
    var starts = asked === "start", idle = v.state === "off" && !starts, live = v.state === "ok" && !lost;
    if (starts) chip = "Listening";
    else if (idle) chip = R.readonly ? READONLY : "";
    else if (v.state !== "ok") chip = v.active ? "Paused" : "Stopped";
    else chip = lost || (seconds.some(Boolean) ? "" : "Listening");
    show(at.picture, idle || starts || v.state === "ok" || v.state === "waiting" || seconds.some(Boolean));
    R.text(at.chip, chip); show(at.chip, !!chip.trim());
    show(at.show, idle);
    if (at.stop) {                               /* keeps its room, or everything below would jump */
      if (!v.active) leave(at.stop);
      cls(at.stop, "btn" + (v.active ? "" : " off"));
    }
    cls(at.frame, "air-frame" + (live || !seconds.length ? "" : " old"));
    if (at.canvas.getAttribute("aria-label") !== head) at.canvas.setAttribute("aria-label", head);
    draw(seconds, live);
    axis();
    paintNumbers(seconds, live);
  }

  /* --- the same in numbers -------------------------------------------------------------- */
  function of100(part, rough) {                  /* the start comes in steps of 5: 0 is anything under 2.5 */
    return part === null ? "–" : rough && !part ? "under 3" : part > 0 && part < .005 ? "under 1" :
      String(Math.round(100 * part));
  }
  function paintNumbers(seconds, live) {
    if (!at.numbers.open) return;
    var yours = own(), start = read(quick && quick.start), n = 0;
    [1, 6, 11].concat(yours).sort(function (a, b) { return a - b; }).forEach(function (ch, i, all) {
      if (!ch || all.indexOf(ch) !== i) return;
      var tr = at.table.children[n++] || at.table.appendChild(R.make("tr"));
      var low = middle(ch) - 8, high = middle(ch) + 8;
      while (tr.children.length < 3) tr.appendChild(R.make("td", tr.children.length ? "mono" : ""));
      R.text(tr.children[0], ch + (ch === yours ? ", yours" : ""));
      R.text(tr.children[1], of100(live ? share(seconds.slice(0, NUMBERS), low, high) : null));
      R.text(tr.children[2], of100(share([start], low, high), true));
    });
    while (at.table.children.length > n) at.table.removeChild(at.table.lastElementChild);
  }

  /* --- what it may be ------------------------------------------------------------------ */
  function paintNames() {
    var say = now.say || null, odd = now.level === "warn", items = list(now.labels).map(function (l) {
      return { name: l.name, sure: l.sure, about: l.about };
    });
    if (say) items[say.line ? "unshift" : "push"]({ name: say.line || say.remark, about: say.about, odd: odd });
    items.forEach(function (item, i) {           /* in place: only a text that differs is written */
      var li = at.names.children[i];
      if (!li) {
        li = at.names.appendChild(R.make("li"));
        li.appendChild(R.make("b")); li.appendChild(R.make("span", "pill")); li.appendChild(R.make("p"));
      }
      cls(li, item.odd ? "odd" : "");
      R.text(li.children[0], item.name); R.text(li.children[1], item.sure); R.text(li.children[2], item.about);
      show(li.children[1], !!item.sure);
    });
    while (at.names.children.length > items.length) at.names.removeChild(at.names.lastElementChild);
    cls(at.names, "r-list air-names" + (now.state === "ok" ? "" : " old"));
    R.text(at.none, now.state === "ok" || now.state === "off" ?
      "Names come after about 15 seconds of listening." : "No names now.");
    show(at.none, !items.length);
    R.text(at.note, now.note || ""); show(at.note, !!now.note);
    show(at.side, !!items.length || !at.picture.hidden);
    var high = at.side.offsetHeight;
    if (high > tallest) { tallest = high; at.side.style.minHeight = high + "px"; }    /* never shorter again */
  }

  /* --- the examples ----------------------------------------------------------------------- */
  function button(li, words, press) {
    var b = R.make("button", "btn sm", words);
    b.type = "button"; b.addEventListener("click", press);
    return li.appendChild(b);
  }
  function makeExample(kind) {
    var li = at.examples.appendChild(R.make("li")), r = {};
    r.name = li.appendChild(R.make("b")); r.note = li.appendChild(R.make("span"));
    if (!R.readonly) {
      r.remove = button(li, "Delete", function () { forget(kind); });
      r.cancel = button(li, "Cancel", function () { R.ask("air", "cancel"); });
      r.save = button(li, "Save 60 s", function () { teach(kind); });
      r.save.heir = r.cancel; r.cancel.heir = r.save; r.remove.heir = r.save;
    }
    r.hint = li.appendChild(R.make("p"));
    r.bar = li.appendChild(R.make("div", "air-bar")); r.bar.appendChild(R.make("i"));
    return r;
  }
  function teach(kind) {
    mine = kind; begun = false;
    R.ask("air", "teach", { kind: kind }).then(function (a) {
      if (a.ok) wish = true; else if (!begun) mine = "";
    });
  }
  function forget(kind) {                        /* two presses, or a slip of the finger deletes it */
    clearTimeout(disarm);
    if (armed === kind) { armed = ""; R.ask("air", "forget", { kind: kind }); } else {
      armed = kind;
      disarm = setTimeout(function () { armed = ""; paintExamples(); }, 5000);
    }
    paintExamples();
  }
  function paintExamples() {
    var all = list(now.examples), ex = now.example || {}, saving = ex.state === "saving";
    var can = now.state === "ok" || now.state === "off", left = quick && !lost ? quick.example_left : null;
    left = typeof left === "number" ? Math.max(0, Math.round(left)) : null;
    var kinds = all.map(function (e) { return e.kind; }).join(" ");
    if (kinds !== order) {
      order = kinds; rows = {};
      R.clear(at.examples);
      all.forEach(function (e) { rows[e.kind] = makeExample(e.kind); });
    }
    all.forEach(function (e) {
      var r = rows[e.kind], here = ex.kind === e.kind, runs = here && saving, over = here && !saving && ex.words;
      R.text(r.name, e.name);
      R.text(r.note, runs ? (left === null ? "Saving" : many(left, "second") + " left") : e.saved + " saved");
      cls(r.note, runs ? "" : "muted"); show(r.note, runs || e.saved > 0);
      R.text(r.hint, over ? ex.words : e.hint);
      cls(r.hint, over ? (ex.state === "saved" ? "good" : "bad") : "");
      show(r.bar, runs);
      if (runs) r.bar.firstChild.style.width = (left === null ? 0 : 100 * (EXAMPLE - left) / EXAMPLE) + "%";
      if (R.readonly) return;
      var sure = armed === e.kind && e.saved > 0;
      R.text(r.remove, sure ? "Delete " + e.saved + "?" : "Delete");
      cls(r.remove, "btn sm del" + (sure ? " danger" : ""));
      r.remove.disabled = saving; r.save.disabled = saving || !can;
      r.remove.setAttribute("aria-label", r.remove.textContent + " " + e.name);
      r.save.setAttribute("aria-label", "Save 60 s: " + e.name);
      show(r.remove, e.saved > 0 && !runs); show(r.cancel, runs); show(r.save, !runs);
    });
    if (saving && ex.kind === mine) begun = true;
    if (begun && !saving) {                      /* the one from here has ended, or was cancelled */
      if (ex.kind === mine && ex.words) R.tell(ex.words, ex.state === "saved");
      mine = ""; begun = false;
    }
  }

  /* --- starting and stopping ----------------------------------------------------------------- */
  function begin(verb, quiet) {
    if (asked) return;
    asked = verb; wish = verb === "start";
    if (verb === "start") lost = "";
    function done() { if (asked === verb) { asked = ""; paint(); } }
    paint();
    R.ask("air", verb, {}, quiet).then(function (a) {
      if (a.ok) setTimeout(done, 4000); else { wish = false; done(); }        /* the view is quicker */
    });
  }
  function paint() { paintPicture(); paintNames(); paintExamples(); handOver(); }

  R.part("air", {
    init: function (el) {
      R.each(el.querySelectorAll("[data-air]"), function (place) { at[place.dataset.air] = place; });
      R.each(el.querySelectorAll("[data-of20]"), function (box) { box.style.background = SHADES[box.dataset.of20]; });
      if (at.show) {
        at.show.heir = at.stop; at.stop.heir = at.show;
        at.show.addEventListener("click", function () { begin("start"); });
        at.stop.addEventListener("click", function () { begin("stop"); });
      }
      at.numbers.addEventListener("toggle", paint);
      width = at.all.clientWidth;
      window.addEventListener("resize", function () {
        if (at.all.clientWidth === width) return;            /* a phone only hid its address bar */
        width = at.all.clientWidth; marked = -1; tallest = 0;
        at.side.style.minHeight = "";
        paint();
      });
    },
    view: function (v) {
      now = v || {};
      if (asked === (now.active ? "start" : "stop")) asked = "";
      if (now.active) again = false;
      paint();
      /* It ended because nobody looked, and here he is again. Only what was begun on this page
         and not stopped goes on by itself: scrolling past never starts anything. */
      if (now.ended === "left" && wish && !again && onScreen()) { again = true; begin("start", true); }
    },
    pulse: function (values) {
      if (values) { quick = values; lost = ""; } else {
        if (!now.active) quick = null;           /* the box has forgotten it too, a minute after the end */
        lost = onScreen() ? "No answer from the box" : " ";
      }
      paint();
    }
  });
})();
