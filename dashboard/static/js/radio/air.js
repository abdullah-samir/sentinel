/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   Live picture of the air on the Radio page. templates/radio/air.html has written the reason,
   the names and the saved examples already; this keeps them up to date and adds what needs a
   script: the picture, whole or one part of the band, how busy that part is, how much Wi-Fi is
   heard, the numbers for each channel and the buttons. What it draws with is in air_draw.js, which
   part is shown in air_range.js, recordings and the USB adapter in air_record.js.

   The box keeps the last minute and the last seconds in tenths ("flow", "heard"); Radio's "pulse"
   always has them whole, so whoever opens the page sees the same picture at once and nothing is
   collected here. What flows is drawn a little behind the newest value (follow), at most 30 times
   a second, only while it runs and can be seen, and in steps for people who asked their device for
   less motion. The names and states come in the view, only when they change. Every text is written
   with Radio.text: nothing that comes from the box can become HTML. */
(function () {
  "use strict";
  var R = window.Radio, D = window.AirDraw, W = window.AirRange;
  if (!R || !D || !W) return;
  var LETTERS = W.LETTERS, SPOTS = W.SPOTS, LOOKS = W.LOOKS, ROWS = 60;             /* a row is one second */
  var EXAMPLE = 60, NUMBERS = 10;                /* seconds */
  var FAST = 100, SECOND = D.SECOND, SPAN = D.SPAN;           /* tenths: the upper zone, the bars, the graphs */
  var KEEP = D.KEEP;                             /* tenths that the small picture holds */
  var APART = 6, SLIP = 6;                       /* pixels: between two parts of the band; no drag yet */
  var SIDE = 20;                                 /* pixels beside the picture, for the names of its zones */
  var CYAN = D.CYAN, LINE = D.LINE, INK = D.INK, PEAK = D.PEAK, rgb = D.rgb;
  var isFlow = D.isFlow, count = D.count, grouped = D.grouped, still = D.still;
  var READONLY = "This dashboard is read-only. Start the picture on the front panel, then it shows here too.";

  var at = {}, now = {};                         /* the places of the section; the newest view */
  var quick = null, lost = "";                   /* the newest pulse; why it is not fresh any more */
  var asked = "";                                /* "start" or "stop" until the box shows it */
  var wish = false, again = false;               /* the picture was wanted here; it was begun anew */
  var rows = {}, order = "", armed = "", disarm = null;                  /* the examples */
  var mine = "", begun = false;                  /* the kind that is being saved from here; the box said so */
  var width = 0, tallest = 0, named = "";        /* of the section; of the list of names; what it says */
  var marked = "", heir = null;                  /* what stands below the picture; see leave() */
  var choice = W.read(W.remembered("show")), places = W.spots(choice, 0), show_ = null;     /* the part of the band */
  var board = {};                                /* what is known of the sensor board */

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
  var middle = W.middle;
  function own() {
    var c = now.own_channel;
    return typeof c === "number" && c >= 1 && c <= 13 && c === Math.floor(c) ? c : 0;
  }

  /* --- the colours ------------------------------------------------------------------- */
  var TONES = LETTERS.split("").map(function (_, i) { return D.shade(i / LOOKS); }), SHADES = TONES.map(rgb);

  /* --- the picture ------------------------------------------------------------------- */
  /* Its rows are kept in small pictures, one pixel for a spot, and drawn enlarged from there. In
     `strip` every tenth stands twice, KEEP rows apart: so any 100 on end are one piece. */
  var strip = document.createElement("canvas"), minute = document.createElement("canvas");
  var tenths = [], air = D.follow(), size = null;
  var bar = [], peak = [], want = [], drawn = {};
  strip.width = minute.width = SPOTS; strip.height = 2 * KEEP; minute.height = ROWS;

  function tint(pixels, y, row) {                /* not listened stays clear, the hatching shows there */
    for (var x = 0, i = 4 * SPOTS * y; x < SPOTS; x++, i += 4) {
      var tone = row && row[x] !== null ? TONES[row[x]] : null;
      for (var k = 0; k < 3; k++) pixels.data[i + k] = tone ? tone[k] : 0;
      pixels.data[i + 3] = tone ? 255 : 0;
    }
  }
  function keep(flow, fresh) {
    var g = strip.getContext("2d"), line = g.createImageData(SPOTS, 1);
    for (var i = Math.min(KEEP, fresh) - 1; i >= 0; i--) {
      var place = (flow.n - i) % KEEP;
      tenths[place] = read(flow.rows[i]);
      tint(line, 0, tenths[place]);
      g.putImageData(line, 0, KEEP - 1 - place); g.putImageData(line, 0, 2 * KEEP - 1 - place);
    }
  }
  var room = D.widths(function () { paintPicture(); });
  function measure() {
    var wide = room.of(at.picture) - 2 - SIDE, small = wide < 380;       /* 2: the frame's lines */
    if (wide < SPOTS) return null;                                           /* not on the screen */
    var scale = D.sharp(), s = { scale: scale, places: places };
    s.width = SPOTS * Math.floor(wide * scale / SPOTS);
    layOut(s);
    s.floor = (small ? 44 : 64) * scale; s.fast = s.floor + scale;           /* the bars, the upper zone */
    s.tenth = Math.round((small ? 1.5 : 2) * scale); s.end = s.fast + FAST * s.tenth;
    s.minute = s.end + 6 * scale; s.row = (small ? 2 : 3) * scale;           /* the lower zone */
    s.height = s.minute + ROWS * s.row;
    return s;
  }
  /* Where each spot stands: the shown ones side by side over the whole width, with a little room
     between two parts that do not touch each other (the three places of Bluetooth) */
  function layOut(s) {
    var parts = W.runs(places), apart = APART * s.scale, x = 0;
    s.wide = (s.width - apart * (parts.length - 1)) / places.length;
    s.left = []; s.right = [];
    s.parts = parts.map(function (run) {
      for (var n = run[0], start = x; n <= run[1]; n++) {
        s.left[n] = Math.round(x); x += s.wide; s.right[n] = Math.round(x);
      }
      x += apart;
      return { from: run[0], many: run[1] - run[0] + 1, left: Math.round(start), right: s.right[run[1]] };
    });
  }
  function fit() {                               /* the canvas and the names of the zones */
    var c = at.canvas, s = measure();
    if (!s) return false;
    if (!size || c.width !== s.width || c.height !== s.height || size.places !== places) {
      c.width = s.width; c.height = s.height;
      c.style.width = at.axis.style.width = s.width / s.scale + 2 + "px";
      c.style.height = s.height / s.scale + 2 + "px";
      [[s.fast, s.end], [s.minute, s.height]].forEach(function (zone, i) {
        var name = at.zones.children[i];
        name.style.top = zone[0] / s.scale + 1 + "px"; name.style.height = (zone[1] - zone[0]) / s.scale + "px";
      });
      s.hatch = D.hatching(c.getContext("2d"), s.scale);
      size = s;
    }
    return true;
  }
  function enlarge(g, from, y, rows, top, high) {
    g.fillStyle = size.hatch; g.fillRect(0, top, size.width, rows * high);
    g.imageSmoothingEnabled = false;
    size.parts.forEach(function (p) { g.drawImage(from, p.from, y, p.many, rows, p.left, top, p.right - p.left, rows * high); });
    between(g, top, rows * high);
  }
  function between(g, top, high) {
    size.parts.forEach(function (p, i) {
      if (i) { g.fillStyle = LINE; g.fillRect(size.parts[i - 1].right, top, p.left - size.parts[i - 1].right, high); }
    });
  }
  /* What stands still: the last minute, and all of it while nothing runs */
  function draw(seconds, live) {
    var g = at.canvas.getContext("2d"), small = minute.getContext("2d"), pixels;
    if (!fit()) return;
    drawn = {};
    g.fillStyle = SHADES[0]; g.fillRect(0, 0, size.width, size.height);
    if (!seconds.length && air.newest() < 0) return;
    pixels = small.createImageData(SPOTS, ROWS);
    for (var y = 0; y < ROWS; y++) tint(pixels, y, seconds[y]);
    small.putImageData(pixels, 0, 0);
    enlarge(g, minute, 0, ROWS, size.minute, size.row);
    g.fillStyle = LINE; g.fillRect(0, size.floor, size.width, size.scale); g.fillRect(0, size.end, size.width, size.minute - size.end);
    if (live) { g.fillStyle = size.hatch; g.fillRect(0, 0, size.width, size.floor); step(performance.now(), true); }
    else flow(g, air.newest() + 1);
  }
  /* The upper zone at one moment; true when its newest row is another one */
  function flow(g, head) {
    var top = Math.ceil(head) - 1, under = Math.round((top + 1 - head) * size.tenth), other = top !== drawn.top;
    if (!other && under === drawn.under) return false;
    drawn.top = top; drawn.under = under;
    if (top >= 0) enlarge(g, strip, KEEP - 1 - top % KEEP + under / size.tenth, FAST, size.fast, size.tenth);
    else { g.fillStyle = size.hatch; g.fillRect(0, size.fast, size.width, FAST * size.tenth); }
    return other;
  }
  /* How busy it was in the last second, with a mark for the highest a moment ago, and as a thin
     line how busy it was at the start: that over five spots, for a letter only has steps of 5 in
     100 looks and the line would jump between two of them */
  function wanted(top) {
    var last = [];
    for (var i = 0; i < SECOND && i <= top; i++) last.push(tenths[(top - i) % KEEP]);
    for (var x = 0; x < SPOTS; x++) {
      var part = share(last, x, x);
      want[x] = part === null ? null : Math.sqrt(part);
    }
  }
  function bars(g, gone) {
    var s = size, high = s.floor - 4 * s.scale, gap = s.wide > 4 * s.scale ? s.scale : 0, x, up, most;
    var near = still() ? 1 : 1 - Math.exp(-gone / 120), start, joined = false, same = !!drawn.bars;
    if (!same) drawn.bars = [];
    for (x = 0; x < SPOTS; x++) {
      if (want[x] === null) { bar[x] = peak[x] = null; same = same && drawn.bars[x] === -1; drawn.bars[x] = -1; continue; }
      bar[x] = typeof bar[x] === "number" ? bar[x] + (want[x] - bar[x]) * near : want[x];
      peak[x] = Math.max(bar[x], (peak[x] || 0) - gone / 8000);              /* 8 s from top to bottom */
      up = Math.round(bar[x] * high) * 1000 + Math.round(peak[x] * high);
      same = same && drawn.bars[x] === up; drawn.bars[x] = up;
    }
    if (same) return;
    g.fillStyle = s.hatch; g.fillRect(0, 0, s.width, s.floor);
    between(g, 0, s.floor);
    places.forEach(function (x) {
      var left = s.left[x], wide = s.right[x] - left;
      if (want[x] === null) return;
      up = Math.floor(drawn.bars[x] / 1000); most = drawn.bars[x] % 1000;
      g.fillStyle = SHADES[0]; g.fillRect(left, 0, wide, s.floor);
      if (up) { g.fillStyle = rgb(CYAN); g.fillRect(left, s.floor - up, wide - gap, up); }
      if (most > 1) { g.fillStyle = PEAK; g.fillRect(left, s.floor - most - s.scale, wide - gap, s.scale); }
    });
    start = read(quick && quick.start);
    if (!start) return;
    g.strokeStyle = INK; g.lineWidth = 1.5 * s.scale; g.lineJoin = "round"; g.beginPath();
    places.forEach(function (x, i) {
      if (start[x] === null) { joined = false; return; }
      g[joined && places[i - 1] === x - 1 ? "lineTo" : "moveTo"]((s.left[x] + s.right[x]) / 2,
        s.floor - Math.round(Math.sqrt(share([start], x - 2, x + 2)) * high) - s.scale);
      joined = true;
    });
    g.stroke();
  }

  /* --- how much Wi-Fi is heard --------------------------------------------------------- */
  function heard() { return quick && isFlow(quick.heard) ? quick.heard : null; }
  function value(row, i) { return Array.isArray(row) ? count(row[i]) : null; }
  function weight(n) {
    return n === null ? "" : (n < 1000 ? "under 1 KB" : n < 1e6 ? Math.round(n / 1000) + " KB" :
      (n / 1e6).toFixed(1) + " MB") + " a second";
  }
  var wifi = null;                               /* its graph; made in init */
  function mean(rows, i) {
    var known = rows.map(function (row) { return value(row, i); }).filter(function (v) { return v !== null; });
    return known.length ? known.reduce(function (a, b) { return a + b; }) / known.length : null;
  }
  function tellHeard() {                         /* the numbers: twice a second, or nobody could read them */
    var f = heard(), live = now.state === "ok" && !lost, most = null, away, row, ago;
    if (!f) return;
    var last = f.rows.slice(0, SECOND), fps = live ? mean(last, 0) : null;
    R.text(at.fps, fps === null ? "\u2013" : grouped(fps));
    R.text(at.bytes, live ? weight(mean(last, 1)) : "");
    show(at.cross, wifi.cross());
    away = wifi.pointed();
    if (away) {                                  /* what stood where somebody points */
      row = away.row; ago = away.ago;
      R.text(at.then, (ago ? ago + " s ago: " : "Now: ") + (value(row, 0) === null ? "not known" :
        [grouped(value(row, 0)) + " frames a second", weight(value(row, 1)),
         value(row, 2) ? many(value(row, 2), "disconnect message") : ""].filter(Boolean).join(", ")));
      return;
    }
    f.rows.slice(0, SPAN).forEach(function (r) { var v = value(r, 0); if (v !== null) most = Math.max(most || 0, v); });
    R.text(at.then, most === null ? "" : "Highest in these 30 seconds: " + grouped(most) + " frames a second");
  }
  function paintHeard(live) {
    var f = heard(), channel = count(board.channel);
    show(at.heard, !!f && f.rows.some(function (row) { return value(row, 0) !== null; }));
    if (at.heard.hidden) return;
    cls(at.heard, "air-heard air-js" + (live ? "" : " old"));
    R.text(at.where, channel ? ", here on channel " + channel : "");
    R.text(at.coarse, board.addition ? "At the moment a new value comes only every 5 seconds." :
      "A new value comes only every 5 seconds. For ten a second the board needs the radio addition.");
    show(at.coarse, f.fine !== true); show(at.kicks, f.fine === true);
    if (wifi.fit()) wifi.draw(performance.now(), 0);
    tellHeard();
  }

  /* --- one part of the band --------------------------------------------------------------- */
  var part = null, filled = {};                  /* the graph of how busy it is; what it was made of */
  function pick(what) {
    choice = what; W.remember({ show: what });
    settleChoice(true);
  }
  function settleChoice(again) {                 /* the own channel can move */
    var own_ = own(), next = W.spots(choice, own_);
    show_.set(choice, own_);
    if (!again && next.join() === places.join()) return;
    places = next; filled = {}; part.rescale();
    paint();
  }
  /* One value for each tenth. A page that has just opened knows only twelve seconds of them: before
     that each second counts for its ten. */
  function loads() {
    var f = quick && isFlow(quick.flow) ? quick.flow : null, seconds = list(quick && quick.rows), older = [], rows = [];
    if (!f || choice === "all") return null;
    if (filled.rows === f.rows && filled.seconds === seconds) return filled.flow;
    for (var i = 0; i < Math.max(SPAN + 20, f.rows.length); i++) {
      var s = Math.floor(i / SECOND);
      if (i < f.rows.length) { rows.push(W.busy(f.rows[i], places)); continue; }
      if (!(s in older)) older[s] = W.busy(seconds[s], places);
      rows.push(older[s]);
    }
    filled = { rows: f.rows, seconds: seconds, flow: { n: f.n, ms: f.ms, rows: rows } };
    return filled.flow;
  }
  function tellPart() {
    var live = now.state === "ok" && !lost, minute_ = list(quick && quick.rows).slice(0, ROWS).map(function (row) { return W.busy(row, places); });
    var most = minute_.reduce(function (a, b) { return b !== null && (a === null || b > a) ? b : a; }, null), spot = part.pointed();
    var now_ = live && filled.flow ? W.mean(filled.flow.rows.slice(0, SECOND)) : null;
    R.text(at.load, D.percent(now_));
    show(at.partcross, part.cross());
    R.text(at.partthen, spot ? (spot.ago ? spot.ago + " s ago: " : "Now: ") +
      (typeof spot.row === "number" ? D.percent(spot.row) : "nobody listened") : most === null ?
      (live ? "Nobody has listened there yet." : "") :
      "In the last minute " + D.percent(W.mean(minute_)) + ", in its busiest second " + D.percent(most) + ".");
  }
  function paintPart(live) {
    var all = choice === "all", ch = W.channelOf(choice, own()), ends = W.runs(places).map(function (run) {
      return W.FIRST + run[0] + " to " + (W.FIRST + run[1]);
    });
    show(at.part, !all && (live || air.newest() >= 0));
    if (at.part.hidden) return;
    cls(at.part, "air-heard air-js" + (live ? "" : " old"));
    R.text(at.parttitle, W.title(choice, own())); R.text(at.partends, /^\d/.test(choice) ? "" : ends.join(", ") + " MHz");
    R.text(at.stations, ch ? stationsOf(ch) : "");
    R.text(at.beside, ch && live ? besideOf(ch) : "");
    part.take(loads(), performance.now());
    if (part.fit()) part.draw(performance.now(), 0);
    tellPart();
  }
  function stationsOf(ch) {                      /* own ones by name, those of others only as a number */
    var there = list(now.stations).find(function (s) { return s && s.channel === ch; });
    if (!there) return "";
    var ours = list(there.own).filter(function (name) { return typeof name === "string"; }), others = count(there.others) || 0;
    return "On it: " + [ours.join(", "), others ? many(others, "access point") + " of others" : ""].filter(Boolean).join(" and ") + ".";
  }
  function besideOf(ch) {
    var b = W.beside(list(quick && quick.rows), ch);
    return !b ? "" : !b.channel ? "It was the calmest of 1, 6 and 11 in the last minute." :
      "Channel " + b.channel + " was calmer in the last minute: " + D.percent(b.there) + ", here " + D.percent(b.here) + ".";
  }
  /* Somebody drags over the picture: from spot to spot */
  function spotAt(e) {
    var x = (e.clientX - at.canvas.getBoundingClientRect().left - 1) * size.scale;
    return places.reduce(function (near, n) {
      return Math.abs(x - (size.left[n] + size.right[n]) / 2) < Math.abs(x - (size.left[near] + size.right[near]) / 2) ? n : near;
    }, places[0]);
  }
  function watchDrag() {
    var c = at.canvas, begun_ = null, low = 0, high = 0;
    function end() { begun_ = null; show(at.pick, false); }
    c.addEventListener("pointerdown", function (e) {
      if (!size || e.button) return;
      begun_ = { x: e.clientX, spot: spotAt(e) }; low = high = begun_.spot;
      if (c.setPointerCapture) c.setPointerCapture(e.pointerId);
    });
    c.addEventListener("pointermove", function (e) {
      if (!begun_ || at.pick.hidden && Math.abs(e.clientX - begun_.x) < SLIP) return;
      var spot = spotAt(e);
      low = Math.min(spot, begun_.spot); high = Math.max(spot, begun_.spot);
      at.pick.style.left = size.left[low] / size.scale + 1 + "px";
      at.pick.style.width = (size.right[high] - size.left[low]) / size.scale + "px";
      R.text(at.pick.firstChild, W.FIRST + low + " to " + (W.FIRST + high) + " MHz");
      show(at.pick, true);
    });
    c.addEventListener("pointerup", function () {
      var chosen = begun_ && !at.pick.hidden && high > low;
      end();
      if (chosen) pick(W.FIRST + low + "-" + (W.FIRST + high));
    });
    c.addEventListener("pointercancel", end);
  }

  /* --- the movement -------------------------------------------------------------------- */
  var stepped = 0, told = 0, flowing = false;
  var seen = { air: false, heard: false, part: false };         /* which of them is on the screen */
  function step(t, all) {
    var gone = Math.max(0, Math.min(1000, t - stepped)), g = at.canvas.getContext("2d");
    stepped = t;
    if (size && (all || seen.air)) {
      if (flow(g, air.at(t))) wanted(drawn.top);
      if (want.length) bars(g, gone);
    }
    if (seen.heard) wifi.draw(t, gone);
    if (seen.part) part.draw(t, gone);
    if (t - told >= 500 || t < told) { told = t; tellHeard(); if (choice !== "all") tellPart(); }
  }
  var wake = D.loop(function (t) { step(t); }, function () { return flowing && (seen.air || seen.heard || seen.part); });
  function take(values) {                        /* the newest tenths of both flows */
    var t = performance.now(), f = isFlow(values.flow) ? values.flow : null;
    if (f) keep(f, air.take(f, t)); else if (air.newest() >= 0) { air.forget(); tenths = []; want = []; }
    wifi.take(values.heard, t);
    if (seen.part) part.take(loads(), t);
  }
  /* "9 looks a second": how often a new row comes, and why it is slower just now */
  function paintPace(live) {
    var rate = live && quick ? count(quick.rate) : null;
    if (rate === null) said = null; else if (said === null || Math.abs(rate - said) > .7) said = rate;
    R.text(at.rate, !said ? "" : said >= 1.5 ? Math.round(said) + " looks a second" :
      said >= .75 ? "1 look a second" : "A look every " + Math.round(1 / said) + " seconds");
    R.text(at.pace, live ? now.pace_note : "");
  }
  var said = null;                               /* the rate that stands there; it must not flicker */

  /* The Wi-Fi channels below it. The number stands exactly at its place; one that would touch
     the words of the own channel gives way to it. */
  function axis() {
    var yours = own(), first = true, narrow = room.of(at.picture) < 400, key = choice + " " + yours + narrow;
    if (marked === key || !room.of(at.picture) || !size) return;
    marked = key;
    R.clear(at.axis);
    cls(at.axis, "air-axis" + (choice === "all" ? "" : " two"));
    if (choice !== "all") { partAxis(yours, narrow); return; }
    [1, 6, 11, 13].concat(yours).sort(function (a, b) { return a - b; }).forEach(function (ch, i, all) {
      if (!ch || all.indexOf(ch) !== i || yours && ch !== yours && ch >= yours - 1 && ch <= yours + 3) return;
      var mark = R.make("span", ch === yours ? "own" : "");
      mark.style.left = (middle(ch) + .5) / SPOTS * 100 + "%";
      mark.appendChild(R.make("i", "", first ? (narrow ? "Wi-Fi " : "Wi-Fi channel ") : ""));
      mark.appendChild(R.make("span", "", ch));
      mark.appendChild(R.make("i", "", ch === yours ? ", yours" : ""));
      at.axis.appendChild(mark);
      first = false;
    });
  }
  /* Of one part: the MHz, and below them the middle of every Wi-Fi channel that lies in it */
  function partAxis(yours, narrow) {
    var c = size.scale, each = [1, 2, 5, 10, 20].find(function (n) { return n * size.wide / c >= (narrow ? 38 : 46); }) || 20;
    function mark(n, words, cls_) {
      var el = R.make("span", cls_, words);
      el.style.left = (size.left[n] + size.right[n]) / 2 / c + 1 + "px";
      at.axis.appendChild(el);
    }
    size.parts.forEach(function (p, i) {
      if (p.many < 5) mark(p.from + 1, W.FIRST + p.from + 1 + (i ? "" : " MHz"), "");
      else for (var n = Math.ceil(p.from / each) * each, first = true; n < p.from + p.many; n += each) {
        if (size.left[n] < 14 * c || size.right[n] > size.width - 14 * c) continue;
        mark(n, W.FIRST + n + (first ? " MHz" : ""), ""); first = false;
      }
      for (var ch = 1; ch <= 13; ch++) {
        n = middle(ch);
        if (p.many > 4 && n >= p.from && n < p.from + p.many) {
          mark(n, (narrow || p.many > 30 ? "" : "channel ") + ch + (ch === yours ? ", yours" : ""), "ch" + (ch === yours ? " own" : ""));
        }
      }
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
    cls(at.frame, "air-frame" + (live || !seconds.length && air.newest() < 0 ? "" : " old"));
    if (at.canvas.getAttribute("aria-label") !== head) at.canvas.setAttribute("aria-label", head);
    flowing = live;
    draw(seconds, live);
    axis();
    paintPace(live);
    paintPart(live);
    paintHeard(live);
    wake();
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
    var all = JSON.stringify([items, now.state, now.note, at.picture.hidden]);
    if (all === named) return;                   /* a view comes every second, new names seldom */
    named = all;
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
      room.watch(at.picture);
      show_ = W.chooser(at.choices, pick);
      part = D.moving({ canvas: at.partgraph, plot: at.partplot, ticks: at.partticks, cross: at.partcross }, room,
        { value: count, nice: D.niceShare, word: D.percent });
      wifi = D.moving({ canvas: at.graph, plot: at.plot, ticks: at.ticks, cross: at.cross }, room,
        { value: function (row) { return value(row, 0); }, mark: function (row) { return !!value(row, 2); }, nice: D.niceCount, word: grouped });
      part.listen(tellPart); wifi.listen(tellHeard);
      watchDrag(); settleChoice();
      width = at.all.clientWidth;
      window.addEventListener("resize", function () {
        if (at.all.clientWidth === width) return;            /* a phone only hid its address bar */
        width = at.all.clientWidth; marked = ""; tallest = 0; named = ""; room.forget();
        at.side.style.minHeight = "";
        paint();
      });
    },
    view: function (v, all) {
      now = v || {}; board = all && all.board || {};
      if (asked === (now.active ? "start" : "stop")) asked = "";
      if (now.active) again = false;
      settleChoice();
      paint();
      /* It ended because nobody looked, and here he is again. Only what was begun on this page
         and not stopped goes on by itself: scrolling past never starts anything. */
      if (now.ended === "left" && wish && !again && onScreen()) { again = true; begin("start", true); }
    },
    pulse: function (values) {
      var before = quick && !lost ? quick : null, away = at.picture.hidden, h;
      seen.air = D.inView(at.canvas); seen.heard = !at.heard.hidden && D.inView(at.graph);
      seen.part = !at.part.hidden && D.inView(at.partgraph);
      if (values && typeof values === "object") {
        quick = values; lost = ""; h = heard();
        take(values);
        if (before && before.rows === values.rows && before.start === values.start && before.example_left === values.example_left &&
            isFlow(before.heard) === !!h && (!h || before.heard.fine === h.fine)) { paintPace(flowing); wake(); return; }
      } else {
        if (!now.active) { quick = null; take({}); }       /* the box has forgotten it too, a minute after the end */
        lost = onScreen() ? "No answer from the box" : " ";
      }
      paintPicture(); paintExamples(); handOver();
      if (away !== at.picture.hidden) paintNames();
    }
  });
})();
