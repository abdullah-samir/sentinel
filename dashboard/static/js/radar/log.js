/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   What both pages of the movement radar (templates/radar.html, radar_record.html) need of the time before
   now: the box's clock, times in words, one noted second, and the strip of a longer time.

   What the box notices stands on its card. For any time it answers with a strip, one letter for each piece
   of it: "-" nothing was noted, "p" paused or not judged, "s" still, "a" to "i" movement in one ninth to
   all of its seconds, "A" to "I" the same when some of it was much. Grey is never the same as still. */
window.RadarLog = (function () {
  "use strict";
  var D = window.RadarDraw, R = window.Radio;
  if (!D) return null;
  var LETTERS = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  var MOST = 200, FOOT = 17;                     /* events of one answer; pixels for the times below the strip */
  var STEPS = [60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800];
  var skew = 0;                                  /* the box's clock against this browser's, ms */

  function list(x) { return Array.isArray(x) ? x : []; }
  function number(x) { return typeof x === "number" && isFinite(x) ? x : null; }

  /* --- times --------------------------------------------------------------------------------------------- */
  function now() { return (Date.now() + skew) / 1000; }                      /* seconds, by the box's clock */
  function hear(at) {                            /* a second more or less is only the way of the message */
    var other = 1000 * at - Date.now();
    if (number(at) && Math.abs(other - skew) > 2000) skew = Math.abs(other) > 2000 ? other : 0;
  }
  function clock(at, seconds) { return new Date(1000 * at).toLocaleTimeString("en-GB", seconds ? {} : { hour: "2-digit", minute: "2-digit" }); }
  function day(at) { return new Date(1000 * at).toLocaleDateString("en-GB", { day: "numeric", month: "short" }); }
  function sameDay(a, b) { return new Date(1000 * a).toDateString() === new Date(1000 * b).toDateString(); }
  function when(at, seconds) { return (sameDay(at, now()) ? "" : day(at) + ", ") + clock(at, seconds); }
  function span(from, to, seconds) { return when(from, seconds) + " to " + (sameDay(from, to) ? clock(to, seconds) : sameDay(to, now()) ? "today, " + clock(to, seconds) : when(to, seconds)); }
  function lasted(s) {
    s = Math.max(0, Math.round(s));
    var m = Math.round(s / 60), h = Math.floor(m / 60);
    return s < 90 ? s + " s" : m < 60 ? m + " min" : h < 48 ? h + " h" + (m % 60 ? " " + m % 60 + " min" : "") : Math.round(s / 86400) + " days";
  }

  function fill(text, values) { return text.replace(/\{(\w+)\}/g, function (_, name) { return name in values ? values[name] : ""; }); }             /* a name may have a "$" in it */
  function quick(x) { return ["slow", "walk", "quick"].indexOf(x) >= 0 ? x : ""; }

  /* --- one second, as the box writes it: [state, a letter for each line, clouds, speed, who kept still] ------ */
  function row(r, keys) {
    var shares = {}, top = null, all, i, n;
    if (!Array.isArray(r)) return { s: "-", v: shares, c: [], quick: "", still: false, top: null };
    all = typeof r[1] === "string" ? r[1] : "";
    for (i = 0; i < all.length && i < keys.length; i++) {
      n = LETTERS.indexOf(all[i]) / 61;
      if (n < 0) continue;
      shares[keys[i]] = n;
      if (top === null || n > top) top = n;
    }
    return { s: String(r[0] || "-"), v: shares, c: list(r[2]), quick: quick(r[3]), still: list(r[4]).length > 0, top: top };
  }

  /* --- asking for a longer time -------------------------------------------------------------------------- */
  function event(e) {
    return e && number(e.at) !== null && number(e.lasts) !== null ? { at: e.at, lasts: Math.max(1, e.lasts), much: e.much === true, speed: quick(e.speed),
      lines: list(e.lines).filter(function (n) { return typeof n === "string" && n; }), room: typeof e.room === "string" ? e.room : "", "in": typeof e["in"] === "string" ? e["in"] : "", on: e.on === true } : null;
  }
  function events(all) { return list(all).slice(0, 5000).map(event).filter(Boolean); }
  function checked(a) {                          /* null: that was no answer */
    if (!a || typeof a !== "object" || typeof a.slots !== "string" || !a.slots || number(a.from) === null || !(a.to > a.from)) return null;
    return { from: a.from, to: a.to, slots: a.slots.slice(0, 2000), since: number(a.since), until: number(a.until), more: a.more === true,
             events: events(a.events).slice(0, MOST).sort(function (x, y) { return y.at - x.at; }) };
  }
  function ask(from, to, slots) {
    var stop = new AbortController(), late = setTimeout(function () { stop.abort(); }, 15000);
    return fetch("/api/radar/log?from=" + Math.floor(from) + "&to=" + Math.ceil(to) + "&slots=" + Math.max(10, Math.min(2000, Math.round(slots))),
                 { headers: { Accept: "application/json" }, signal: stop.signal })
      .then(function (r) { if (r.status === 401) location.href = "/login"; return r.status === 200 ? r.json() : null; })
      .catch(function () { return null; })
      .then(function (a) { clearTimeout(late); return checked(a); });
  }
  function measured(log) {                       /* seconds of which it is known whether something moved */
    var n = 0, i;
    for (i = 0; i < log.slots.length; i++) if (log.slots[i] !== "-" && log.slots[i] !== "p") n += 1;
    return n / log.slots.length * (log.to - log.from);
  }

  /* --- the strip --------------------------------------------------------------------------------------------- */
  function sheet(c) {                            /* a sharp canvas of the size that the style sheet gives it */
    var W = c.clientWidth, H = c.clientHeight, scale = Math.min(2, window.devicePixelRatio || 1), g;
    if (!W || !H) return null;
    if (c.width !== Math.round(W * scale) || c.height !== Math.round(H * scale)) { c.width = Math.round(W * scale); c.height = Math.round(H * scale); }
    g = c.getContext("2d"); g.setTransform(scale, 0, 0, scale, 0, 0); g.clearRect(0, 0, W, H);
    return { g: g, W: W, H: H };
  }
  function ticks(from, to, W) {                  /* round times by the clock on the wall, and a date where a day begins */
    var step = STEPS.filter(function (s) { return (to - from) / s * 58 <= W; })[0] || 604800, d = new Date(1000 * from), at, out = [], i;
    d.setHours(0, 0, 0, 0);
    for (i = 0; i < 2000; i++) {
      if (step < 86400) at = d.getTime() / 1000 + i * step;
      else { at = new Date(d.getFullYear(), d.getMonth(), d.getDate() + i * step / 86400).getTime() / 1000; }
      if (at > to) break;
      if (at >= from) { var t = new Date(1000 * at), begins = !t.getHours() && !t.getMinutes(); out.push({ at: at, words: begins ? day(at) : clock(at), day: begins }); }
    }
    return out;
  }
  function paint(s, from, to, log) {
    var g = s.g, W = s.W, H = s.H - FOOT, wide, i, x, c, n, y, much, one = (to - from) / W;
    g.fillStyle = "rgba(49,66,95,.38)"; g.fillRect(0, 3, W, H - 3);          /* grey, until something is known */
    wide = log ? (log.to - log.from) / log.slots.length : 0;
    for (i = 0; log && i < log.slots.length; i++) {
      c = log.slots[i]; x = (log.from + i * wide - from) / one;
      if (c === "-" || x + wide / one < 0 || x > W) continue;
      n = "abcdefghi".indexOf(c.toLowerCase()) + 1; much = c < "a"; y = c === "p" ? 9 : n ? (H - 6) * (.24 + .76 * n / 9) : 4;
      g.fillStyle = D.BACK; g.fillRect(x, 3, wide / one + .6, H - 3);
      g.fillStyle = c === "p" ? "rgba(126,140,163,.5)" : n ? much ? D.css(D.BRIGHT) : D.tone(.62) : "#2c6076"; g.fillRect(x, H - y, wide / one + .6, y);
    }
    g.font = "11px " + D.FONT; g.textAlign = "center"; g.lineWidth = 1;
    ticks(from, to, W).forEach(function (t) {
      x = (t.at - from) / one; var half = g.measureText(t.words).width / 2;
      g.strokeStyle = t.day ? "rgba(174,188,208,.5)" : "rgba(174,188,208,.16)"; g.beginPath(); g.moveTo(Math.round(x) + .5, 0); g.lineTo(Math.round(x) + .5, H); g.stroke();
      g.fillStyle = t.day ? D.INK : D.DIM; if (x > half && x < W - half) g.fillText(t.words, x, H + 13);
    });
  }
  /* What was at a time: its letter, "-" outside of it */
  function letter(log, at) { return log && at >= log.from && at < log.to ? log.slots[Math.floor((at - log.from) / (log.to - log.from) * log.slots.length)] || "-" : "-"; }

  if (R && R.part) R.part("motion", { view: function (_, all) { if (all) hear(all.at); } });
  return { now: now, clock: clock, day: day, sameDay: sameDay, when: when, span: span, lasted: lasted, fill: fill, quick: quick, row: row, events: events, ask: ask, checked: checked, measured: measured,
           sheet: sheet, paint: paint, ticks: ticks, letter: letter, FOOT: FOOT };
})();
