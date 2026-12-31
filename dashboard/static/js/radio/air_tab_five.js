/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The live picture of the air on 5 GHz, and the two buttons that choose the band. Above: a column
   for each channel, as high as the share of the time in which somebody was sending, in layers by the
   width of what was sent; layers that belong together touch. Below: the same for the last rounds
   over all channels. It comes from core/radio/five_ear.py; templates/radio/_air_five.html has the
   places (`data-five`). What belongs to one band only stands in a `data-band`. */
(function () {
  "use strict";
  var R = window.Radio, D = window.AirDraw, W = window.AirRange;
  if (!R || !D || !W) return;
  var WIDTHS = [20, 40, 80, 160], TONES = ["#A5F3FC", "#22D3EE", "#0891B2", "#0E7490"];
  var CARD = "#151D2C", LINE = "#31425f", WARN = "#FBBF24";
  var HIGH = 190, ROW = 7, KEPT = 40, HOLE = 8;          /* pixels; the rounds that are kept; between groups */
  var at = {}, now = {}, five = {}, whole = null, quick = null, room = null, bands = [], tabs = [], busy = false, spot = -1;

  function show(el, yes) { if (el && el.hidden === !!yes) el.hidden = !yes; }
  function list(x) { return Array.isArray(x) ? x : []; }
  function chosen() { return W.remembered("band") === "5"; }

  /* --- what is where --------------------------------------------------------------------------- */
  /* The channels lie in three groups; frames of 40 MHz and more have their fixed places in them. */
  function group(ch) { return ch >= 149 ? 149 : ch >= 100 ? 100 : 36; }
  function piece(ch, width) { var g = group(ch), n = width / 5; return width === 160 && ch >= 132 && ch <= 144 ? ch : g + Math.floor((ch - g) / n) * n; }
  function picture() {                             /* what the box sent, checked; null: nothing yet */
    var p = quick && typeof quick.five === "object" && quick.five || {}, by = {};
    var channels = list(p.channels).filter(function (c) { return typeof c === "number" && c >= 36 && c <= 177; });
    list(p.columns).forEach(function (c) {
      if (!Array.isArray(c) || channels.indexOf(c[0]) < 0) return;
      by[c[0]] = { shares: WIDTHS.map(function (_, i) { return Math.min(1, D.count(list(c[1])[i]) || 0); }), more: c[2] === true, frames: D.count(c[3]) || 0 };
      by[c[0]].busy = Math.min(1, by[c[0]].shares.reduce(function (a, b) { return a + b; }, 0));
    });
    return channels.length ? { channels: channels, by: by, here: p.here, said: typeof p.said === "string" ? p.said : "", who: list(p.who),
      networks: list(p.networks).filter(function (n) { return n && typeof n === "object"; }) } : null;
  }
  function places(channels, wide) {                /* the left edge and the width of each column */
    var holes = channels.filter(function (c, i) { return i && group(c) !== group(channels[i - 1]); }).length;
    var each = Math.max(3, Math.floor((wide - holes * HOLE) / channels.length)), x = 0;
    return channels.map(function (c, i) {
      if (i && group(c) !== group(channels[i - 1])) x += HOLE;
      x += each;
      return [x - each, each];
    });
  }
  function sized(canvas, wide, high) {             /* the pen, in pixels of the page */
    var s = D.sharp(), g = canvas.getContext("2d");
    if (canvas.width !== wide * s || canvas.height !== high * s) {
      canvas.width = wide * s; canvas.height = high * s;
      canvas.style.width = wide + "px"; canvas.style.height = high + "px";
    }
    g.setTransform(s, 0, 0, s, 0, 0);
    g.clearRect(0, 0, wide, high);
    return g;
  }

  /* --- drawing ----------------------------------------------------------------------------------- */
  function drawSky(p, where, wide, top) {
    var g = sized(at.sky, wide, HIGH);
    g.fillStyle = LINE;
    g.fillRect(0, Math.round(HIGH / 2), wide, 1);
    p.channels.forEach(function (ch, i) {
      var c = p.by[ch], x = where[i][0], w = where[i][1], y = HIGH, k, high, next, joined;
      if (i === spot) { g.fillStyle = "rgba(255,255,255,.07)"; g.fillRect(x, 0, w, HIGH); }
      if (!c) return;
      for (k = 3; k >= 0; k--) {                   /* the widest at the bottom: so its pieces touch */
        high = c.shares[k] ? Math.max(1, Math.round(HIGH * c.shares[k] / top)) : 0;
        next = p.channels[i + 1];
        joined = k && next && p.by[next] && p.by[next].shares[k] && group(next) === group(ch) && piece(next, WIDTHS[k]) === piece(ch, WIDTHS[k]);
        g.fillStyle = TONES[k];
        g.fillRect(x, y - high, joined ? w : w - 1, high);
        y -= high;
      }
      if (c.more) { g.fillStyle = WARN; g.fillRect(x, Math.max(0, y - 5), w - 1, 2); }
    });
  }
  function drawPast(p, where, wide, rows) {
    var g = sized(at.past, wide, Math.max(1, rows.length) * ROW), hatch = D.hatching(g, 1);
    rows.forEach(function (row, n) {
      p.channels.forEach(function (_, i) {
        var v = D.count(list(row)[i]);
        g.fillStyle = v === null ? hatch : v ? D.rgb(D.shade(Math.min(1, v / 100))) : CARD;
        g.fillRect(where[i][0], n * ROW, where[i][1] - 1, ROW - 1);
      });
    });
  }
  function axis(p, where, wide) {
    var last = -99;
    R.clear(at.axis);
    p.channels.forEach(function (ch, i) {
      var x = where[i][0] + where[i][1] / 2, own = list(five.own).indexOf(ch) >= 0, el;
      if (!own && (x - last < 27 || list(five.own).some(function (o) {
        var j = p.channels.indexOf(o); return j >= 0 && j > i && where[j][0] + where[j][1] / 2 - x < 27;
      }))) return;
      el = at.axis.appendChild(R.make("span", own ? "own" : "", String(ch)));
      el.style.left = Math.min(x, wide - 10) + "px";
      last = x;
    });
  }

  /* --- words --------------------------------------------------------------------------------------- */
  function networks(p, ch) {
    var n = p.networks.filter(function (n) { return n.channel === ch; })[0];
    return n && typeof n.words === "string" ? n.words : "";
  }
  function about(p, ch) {
    var c = p.by[ch], parts, who = networks(p, ch);
    if (!c) return "Channel " + ch + ": not listened yet." + (who ? " " + who + "." : "");
    parts = WIDTHS.map(function (w, i) { return c.shares[i] >= .005 ? D.percent(c.shares[i]) + " with " + w + " MHz" : ""; }).filter(Boolean);
    return "Channel " + ch + ": at least " + D.percent(c.busy) + " of the time" + (parts.length ? " (" + parts.join(", ") + ")" : "") +
      ", " + D.grouped(c.frames) + " frames a second." + (who ? " " + who + "." : "");
  }
  function bars(who) {
    var rows = who.filter(function (w, i) { return w && typeof w.name === "string" && (!i || D.count(w.share) >= .015); });
    show(at.whos, rows.length > 0);
    rows.forEach(function (w, i) {
      var li = at.who.children[i], share = Math.min(1, D.count(w.share) || 0);
      if (!li) {
        li = at.who.appendChild(R.make("li"));
        li.appendChild(R.make("span")); li.appendChild(R.make("i")).appendChild(R.make("b")); li.appendChild(R.make("span"));
      }
      R.text(li.children[0], w.name + ", " + D.count(w.channel) + (w.width > 20 ? " (" + D.count(w.width) + " MHz)" : ""));
      R.text(li.children[2], D.percent(share));
      li.children[1].firstChild.style.width = 100 * share + "%";
    });
    while (at.who.children.length > rows.length) at.who.removeChild(at.who.lastElementChild);
  }
  function table(p) {
    R.clear(at.table);
    p.channels.forEach(function (ch) {
      var c = p.by[ch], tr = at.table.appendChild(R.make("tr"));
      [ch + (list(five.own).indexOf(ch) >= 0 ? ", yours" : ""), c ? D.percent(c.busy) + (c.more ? ", more than that" : "") : "\u2013",
       c ? D.grouped(c.frames) : "\u2013", networks(p, ch) || "\u2013"].forEach(function (words) { tr.appendChild(R.make("td", "", String(words))); });
    });
  }

  /* --- all of it ------------------------------------------------------------------------------------- */
  function paintPicture() {
    var p = picture(), flow = quick && D.isFlow(quick.five_rows) ? quick.five_rows : null, rows, wide, where, top;
    show(at.picture, !!p);
    if (!p || !chosen()) return;
    wide = Math.floor(room.of(at.plot));
    if (wide < 60) return;                       /* not on the page now; it is drawn when it is */
    rows = flow ? flow.rows.slice(0, KEPT) : [];
    where = places(p.channels, wide);
    top = D.niceShare(p.channels.reduce(function (most, ch) { return Math.max(most, p.by[ch] ? p.by[ch].busy : 0); }, 0));
    drawSky(p, where, wide, top); drawPast(p, where, wide, rows); axis(p, where, wide);
    R.text(at.ticks.children[0], D.percent(top)); R.text(at.ticks.children[1], D.percent(top / 2));
    R.text(at.oldest, rows.length > 3 ? Math.max(1, Math.round(rows.length * flow.ms / 60000)) + " min" : "");
    R.text(at.said, p.said);
    if (at.sky.getAttribute("aria-label") !== p.said && p.said) at.sky.setAttribute("aria-label", p.said);
    R.text(at.spot, spot >= 0 && p.channels[spot] ? about(p, p.channels[spot]) : "Point at a channel for its numbers.");
    show(at.frame, true);
    bars(p.who);
    if (at.numbers.open) table(p);
  }
  function paintButtons() {
    var active = five.active === true, recording = now.recording && typeof now.recording === "object" ? now.recording : null;
    if (!at.start) return;
    show(at.start, !active); show(at.stop, active); show(at.quick, active);
    at.start.disabled = busy || five.free !== true;
    at.stop.disabled = busy;
    R.text(at.quick, recording ? "Stop recording" : "Record a minute of 5 GHz");
    at.quick.disabled = busy;
    R.text(at.left, active && D.count(five.left) ? "Ends by itself in " + Math.max(1, Math.round(five.left / 60)) + " min" : "");
  }
  function paint() {
    var on = chosen(), missing = typeof five.missing === "string" ? five.missing : "";
    if (whole.dataset.shows !== (on ? "5" : "2.4")) whole.dataset.shows = on ? "5" : "2.4";      /* for air.css */
    bands.forEach(function (el) { show(el, el.dataset.band === (on ? "5" : "2.4")); });
    tabs.forEach(function (b) { if (b.getAttribute("aria-pressed") !== String(b.five === on)) b.setAttribute("aria-pressed", String(b.five === on)); });
    show(at.missing, !!missing); R.text(at.missing, missing);
    show(at.can, !missing);
    show(at.why, !!five.why); R.text(at.why, five.why || "");
    paintButtons(); paintPicture();
  }
  function ask(verb, args) {
    if (busy) return;
    busy = true; paint();
    R.ask("air", verb, args || {}).then(function () { busy = false; paint(); });
  }
  function point(e) {
    var p = picture(), box = at.plot.getBoundingClientRect(), x = e.clientX - box.left, was = spot;
    if (!p) return;
    spot = places(p.channels, Math.floor(room.of(at.plot))).map(function (w) { return x >= w[0] && x < w[0] + w[1]; }).indexOf(true);
    if (spot !== was) paintPicture();
  }
  function choice(words, high) {
    var b = at.tabs.appendChild(R.make("button", "air-chip-b", words));
    b.type = "button"; b.five = high;
    b.addEventListener("click", function () { W.remember({ band: high ? "5" : null }); });
    tabs.push(b);
  }

  R.part("air", {
    init: function (el) {
      whole = el;
      R.each(el.querySelectorAll("[data-five]"), function (place) { at[place.dataset.five] = place; });
      R.each(el.querySelectorAll("[data-band]"), function (place) { bands.push(place); });
      room = D.widths(paintPicture);
      room.watch(at.plot);
      choice("2.4 GHz", false); choice("5 GHz", true);
      W.changed(paint);
      at.plot.addEventListener("pointermove", point);
      at.plot.addEventListener("pointerdown", point);
      at.plot.addEventListener("pointerleave", function () { spot = -1; paintPicture(); });
      at.numbers.addEventListener("toggle", paintPicture);
      if (at.start) {
        at.start.addEventListener("click", function () { ask("five"); });
        at.stop.addEventListener("click", function () { ask("five_stop"); });
        at.quick.addEventListener("click", function () {
          if (now.recording) ask("record_stop"); else ask("record", { band: "5", minutes: 1, name: "" });
        });
      }
      paint();
    },
    view: function (v) {
      now = v || {}; five = now.five && typeof now.five === "object" ? now.five : {};
      paint();
    },
    pulse: function (values) {
      quick = values && typeof values === "object" && values.five ? values : five.active ? quick : null;
      paintPicture();
    }
  });
})();
