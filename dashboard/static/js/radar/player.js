/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   A saved record of the radar, played again (templates/radar_record.html). It turns the seconds of the record into what
   the live page gets from the box, so the picture is that of show.js; the strip is that of log.js.

   The box gives one hour at a time; the next one is asked for before it is needed, and hours that are far away are
   forgotten, so a whole day does not fill the memory of a phone. A second that was never noted is a hole: the
   picture is dimmed and says so, and playing waits there a moment and goes on behind it. */
(function () {
  "use strict";
  var R = window.Radio, L = window.RadarLog, D = window.RadarDraw, el = document.getElementById("replay");
  var HOUR = 3600, KEEP = 5, REST = 900, AGAIN = 5000;                        /* s; hours; ms at a hole; ms until it asks again */
  var STATES = { s: "still", m: "moving", M: "moving", b: "unsure", u: "unsure", p: "paused" };
  if (!R || !R.view || !L || !D || !el) return;
  /* hours: number -> { at: [part, row] for each second, or null }; moment: seconds since the beginning */
  var f = {}, words, start = 0, total = 0, events = [], strip = null, hours = {}, asked = {}, failed = false, broken = false, moment = 0, plays = false, speed = 10,
    last = 0, rests = 0, part = null, state = "", listed = -1, held = null, read = {};

  function list(x) { return Array.isArray(x) ? x : []; }
  function show(e, yes) { if (e.hidden === !!yes) e.hidden = !yes; }

  /* --- the record, hour by hour ---------------------------------------------------------------------------- */
  function take(k, a) {
    var h = [], n;
    for (n = 0; n < HOUR; n++) h.push(null);
    list(a.parts).forEach(function (p) {
      if (!p || typeof p.at !== "number") return;
      var from = Math.round(p.at - start) - k * HOUR;
      p = { keys: list(p.keys).map(String), points: list(p.points), rows: list(p.rows) };
      p.rows.forEach(function (_, i) { if (from + i >= 0 && from + i < HOUR) h[from + i] = [p, i]; });
    });
    hours[k] = h; read = {};
    Object.keys(hours).map(Number).sort(function (x, y) { return Math.abs(x - k) - Math.abs(y - k); }).slice(KEEP).forEach(function (far) { delete hours[far]; });
  }
  function load(k) {
    if (hours[k] || asked[k] || broken || k < 0 || k > 0 && k * HOUR >= total) return;
    asked[k] = true;
    fetch("/api/radar/record/" + encodeURIComponent(el.dataset.id) + "?from=" + k * HOUR, { headers: { Accept: "application/json" } })
      .then(function (r) { if (r.status === 401) location.href = "/login"; broken = r.status === 404; return r.status === 200 ? r.json() : null; }).catch(function () { return null; })
      .then(function (a) {
        failed = !a || typeof a !== "object" || !a.about;
        if (failed) setTimeout(function () { delete asked[k]; look(); }, AGAIN);                   /* not at once, or a box that is busy gets no rest */
        else {
          var first = !total;
          delete asked[k];
          if (first) { start = Number(a.about.from) || 0; total = Math.max(1, Math.min(90000, Math.round(Number(a.seconds) || 0))); }
          take(k, a); if (first) begin(a);
        }
        look();
      });
  }
  function begin(a) {                            /* the first answer: what the whole record is */
    events = L.events(a.events).sort(function (x, y) { return x.at - y.at; });
    strip = { from: start, to: start + total, slots: letters(list(a.marks)) };
    R.text(f.from, L.when(start)); R.text(f.to, L.sameDay(start, start + total) ? L.clock(start + total) : L.when(start + total));
    f.tape.setAttribute("aria-valuemax", String(total));
    happened(); f.play.disabled = false;
    if (events.length && events[0].at - start > 20) go(events[0].at - start - 5);          /* who watches wants to see something */
  }
  /* The strip as the box would write it (log.js), from what happened and from the holes */
  function letters(marks) {
    var n = Math.min(900, total), one = total / n, sum = [], much = [], out = "", i;
    for (i = 0; i < n; i++) { sum.push(0); much.push(false); }
    function over(at, lasts, act) {              /* every piece that it touches, and for how long */
      var from = Math.max(0, at - start), to = Math.min(total, at - start + lasts), k;
      for (k = Math.floor(from / one); k < n && k * one < to; k++) act(k, Math.min(to, (k + 1) * one) - Math.max(from, k * one));
    }
    events.forEach(function (e) { over(e.at, e.lasts, function (k, s) { sum[k] += s; much[k] = much[k] || e.much; }); });
    marks.forEach(function (m) { if (m && (m.what === "hole" || m.what === "off")) over(Number(m.at) || 0, Number(m.lasts) || 0, function (k, s) { if (s > one / 2 && !sum[k]) sum[k] = -1; }); });
    sum.forEach(function (s, k) { var c = s < 0 ? "-" : !s ? "s" : "abcdefghi"[Math.max(0, Math.min(8, Math.ceil(9 * s / one) - 1))]; out += much[k] ? c.toUpperCase() : c; });
    return out;
  }

  /* --- one second ------------------------------------------------------------------------------------------------ */
  function found(n) { var h = hours[Math.floor(n / HOUR)]; return h ? h[n % HOUR] : undefined; }             /* undefined: not here yet, null: a hole */
  function row(n) {
    if (n in read) return read[n];
    var is = found(n);
    if (!is) return is;
    if (Object.keys(read).length > 60) read = {};
    return read[n] = L.row(is[0].rows[is[1]], is[0].keys);
  }
  function share(key, at) {                      /* between two seconds, as on the live page */
    var n = Math.floor(at), a = n >= 0 && row(n), b = row(n + 1) || a, x, y;
    if (!a) return null;
    x = key in a.v ? a.v[key] : null; y = key in b.v ? b.v[key] : null;
    return x === null ? y : y === null ? x : x + (y - x) * (at - n);
  }

  /* --- the moment that is shown ------------------------------------------------------------------------------------ */
  function go(at) { moment = Math.max(0, Math.min(total - 1, at)); look(); }
  function look() {
    var n = Math.floor(moment), k = Math.floor(n / HOUR), r = row(n), is = found(n), N = window.RadarNow, now, moves, names = {}, keys;
    load(k); if ((k + 1) * HOUR - n < Math.max(600, 20 * speed)) load(k + 1);
    if (is && is[0] !== part) { part = is[0]; state = ""; }
    now = !r ? "paused" : STATES[r.s] || "paused"; moves = now === "moving";
    if (state !== now + !!r) { state = now + !!r; R.view({ now: now, headline: "", map: { points: part ? part.points : [] }, lines: [] }); R.pulse({ now: now }); }
    if (N) { N.scene.tape = { share: share }; N.scene.back = moment; N.scene.fogs(r ? r.c : []); N.wake(); }
    (part ? part.points : []).forEach(function (p) { if (p) names[p.key] = String(p.name || ""); });
    keys = r && moves ? Object.keys(r.v).filter(function (key) { return r.v[key] > D.LIMIT && names[key]; }).sort(function (a, b) { return r.v[b] - r.v[a]; }) : [];
    R.text(f.word, broken && !r ? words.broken : failed && !r ? words.lost : r === undefined ? words.reading : !r || r.s === "-" ? words.gap : now === "paused" ? words.paused : now === "unsure" ? words.unknown : moves ? r.s === "M" ? words.much : words.moved : r.still ? words.kept : words.quiet);
    f.tile.classList.toggle("is-moving", moves);
    R.text(f.lines, keys.length ? L.fill(words.trembled, { to: keys.slice(0, 3).map(function (key) { return names[key]; }).join(", ") + (keys.length > 3 ? L.fill(words.more, { n: keys.length - 3 }) : "") + (words.speed[r.quick] ? ", " + words.speed[r.quick] : "") }) : "");
    if (!total) return;
    var at = L.sameDay(start, start + total) ? L.clock(start + n, true) : L.day(start + n) + ", " + L.clock(start + n, true);
    R.text(f.when, L.day(start + n) + ", " + L.clock(start + n, true)); R.text(f.clock, at);
    if (f.tape.getAttribute("aria-valuenow") !== String(n)) { f.tape.setAttribute("aria-valuenow", String(n)); f.tape.setAttribute("aria-valuetext", at + ", " + f.word.textContent); }
    mark(n); draw();
  }
  function mark(n) {                             /* the line of the list that belongs to this moment */
    var is = -1;
    events.forEach(function (e, i) { if (e.at - start <= n + 6 && e.at - start + e.lasts + 1 >= n) is = i; });
    if (is === listed) return;
    if (f.events.children[listed]) f.events.children[listed].firstChild.removeAttribute("aria-current");
    listed = is;
    if (!f.events.children[is]) return;
    var li = f.events.children[is], box = f.events;
    li.firstChild.setAttribute("aria-current", "true");
    if (li.offsetTop < box.scrollTop || li.offsetTop + li.offsetHeight > box.scrollTop + box.clientHeight) box.scrollTop = li.offsetTop - box.clientHeight / 3;
  }

  /* --- playing ------------------------------------------------------------------------------------------------------ */
  function behind() {                            /* the next second that was noted; null: that hour is not here yet */
    for (var n = Math.floor(moment); n < total; n++) { var is = found(n); if (is) return n; if (is === undefined) { load(Math.floor(n / HOUR)); return null; } }
    return total;
  }
  function step(t) {
    var gone = Math.max(0, Math.min(200, t - last)), is, next;
    last = t;
    if (!plays) return;
    is = found(Math.floor(moment));
    if (is === null) {
      rests = rests || t;
      if (t - rests > REST) { next = behind(); if (next !== null) { rests = 0; if (next >= total) stop(); else go(next); } }
    } else if (is) { rests = 0; if (moment + gone / 1000 * speed >= total - 1) { go(total - 1); stop(); } else go(moment + gone / 1000 * speed); }
    if (plays) window.requestAnimationFrame(step);
  }
  function said() { R.text(f.play, plays ? words.stop : words.play); f.play.setAttribute("aria-pressed", String(plays)); }
  function stop() { plays = false; said(); }
  function play() {
    if (plays) { stop(); return; }
    if (moment >= total - 1.5) go(0);
    plays = true; rests = 0; last = performance.now(); said(); window.requestAnimationFrame(step);
  }
  function pace(n) { speed = n; R.each(f.speeds.children, function (b) { b.setAttribute("aria-pressed", String(Number(b.dataset.speed) === n)); }); }

  /* --- the strip and the list ------------------------------------------------------------------------------------------ */
  function draw() {
    var s = strip && L.sheet(f.tape), x;
    if (!s) return;
    L.paint(s, strip.from, strip.to, strip);
    x = (moment + .5) / total * s.W; s.g.fillStyle = D.INK; s.g.fillRect(x - 1, 0, 2, s.H); s.g.beginPath(); s.g.arc(Math.max(6, Math.min(s.W - 6, x)), 6, 6, 0, 7); s.g.fill();
  }
  function there(e) { var r = f.tape.getBoundingClientRect(); return (e.clientX - r.left) / Math.max(1, r.width) * total; }
  function key(e) {
    var by = { ArrowLeft: -5, ArrowRight: 5, PageUp: -60, PageDown: 60 }[e.key];
    if (e.key === "Home") go(0); else if (e.key === "End") go(total - 1); else if (e.key === " " || e.key === "Enter") play(); else if (by) go(moment + by); else return;
    e.preventDefault();
  }
  function happened() {
    show(f["events-none"], !events.length);
    events.forEach(function (e) {
      var li = R.make("li"), b = R.make("button", "rd-event");
      b.type = "button"; b.appendChild(R.make("b", "", L.clock(e.at, true)));
      b.appendChild(R.make("span", "", [L.lasted(e.lasts), words.speed[e.speed] || "", e.room ? L.fill(words.room, { room: e.room }) : "", e.lines.length ? L.fill(words.near, { to: e.lines.slice(0, 2).join(", ") }) : ""].filter(Boolean).join(", ")));
      b.addEventListener("click", function () { go(e.at - start - 2); if (!plays) play(); });
      li.appendChild(b); f.events.appendChild(li);
    });
  }

  R.each(el.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
  words = JSON.parse(f.top.dataset.words); words = Object.assign({ speed: words.speed }, words.replay);
  var from = Number(el.dataset.from), to = Number(el.dataset.to), long = Math.max(1, to - from), part_ = Math.round(100 * Math.min(1, Number(el.dataset.measured) / long)), many = Number(el.dataset.events);
  if (from > 0 && to > from) {                   /* times are told in the time zone of the browser */
    if (!el.dataset.name) R.text(f.name, L.span(from, to));
    R.text(f.about, [(el.dataset.name ? L.span(from, to) : ""), L.lasted(long), words[many === 1 ? "event" : "events"].replace("{n}", many), part_ >= 99 ? words.whole : words.part.replace("{n}", part_)].filter(Boolean).join(", ") + ".");
  }
  f.play.addEventListener("click", play);
  R.each(f.speeds.children, function (b) { b.addEventListener("click", function () { pace(Number(b.dataset.speed)); }); });
  /* A finger may also want to move the page: its press counts when it lets go, or goes sidewards */
  f.tape.addEventListener("pointerdown", function (e) {
    held = { x: e.clientX, far: e.pointerType !== "touch" };
    try { f.tape.setPointerCapture(e.pointerId); } catch (x) { /* gone */ }
    if (held.far) go(there(e));
  });
  f.tape.addEventListener("pointermove", function (e) { if (held && (held.far = held.far || Math.abs(e.clientX - held.x) > 6)) go(there(e)); });
  f.tape.addEventListener("pointerup", function (e) { if (held && !held.far) go(there(e)); held = null; });
  f.tape.addEventListener("pointercancel", function () { held = null; });
  f.tape.addEventListener("keydown", key);
  if (window.ResizeObserver) new window.ResizeObserver(draw).observe(f.tape);
  pace(10); said(); look();
})();
