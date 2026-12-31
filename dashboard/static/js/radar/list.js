/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   Two lists of the page Radar: "Last hour", with a strip for each line to a device, and all the
   devices, each with a switch; while somebody chooses lines, a tap on a row chooses it. Both say in words and lengths what the pictures show with light. */
(function () {
  "use strict";
  var R = window.Radio, D = window.RadarDraw;
  if (!R) return;
  var SVG = "http://www.w3.org/2000/svg", LIMIT = 1 / 3;
  var el, f = {}, words, v = {}, strips = {}, rows = {}, last = 0, picks = null;          /* picks: while somebody chooses lines (choose.js) */

  function list(x) { return Array.isArray(x) ? x : []; }
  function path(e, d) { if (e.getAttribute("d") !== d) e.setAttribute("d", d); }
  function nameOf(p) { return p.name || (p.kind === "light" ? words.kind.light : words.kind[p.kind] || "Device"); }
  function points() { return list(v.map && v.map.points).filter(function (p) { return p && typeof p === "object"; }); }

  /* --- the last hour of every line: 60 columns, as high as the share of the minute with movement ------ */
  function sixty(hour) {
    var out = list(hour).slice(-60).map(function (x) { return typeof x === "number" && x >= 0 && x <= 100 ? x : null; });
    while (out.length < 60) out.unshift(null);
    return out;
  }
  function strip() {
    var li = R.make("li"), name = R.make("span", "mo-strip-name"), plot = R.make("span", "mo-plot"), svg = document.createElementNS(SVG, "svg"), me = { li: li, name: name };
    svg.setAttribute("viewBox", "0 0 600 100"); svg.setAttribute("preserveAspectRatio", "none"); svg.setAttribute("aria-hidden", "true");
    [["holes", "mo-hole"], ["calm", "mo-calm"], ["bars", "mo-bars"]].forEach(function (p) {
      me[p[0]] = document.createElementNS(SVG, "path"); me[p[0]].setAttribute("class", p[1]); svg.appendChild(me[p[0]]);
    });
    plot.appendChild(svg); li.appendChild(name); li.appendChild(plot);
    return me;
  }
  function hours() {                             /* only while it is looked at */
    if (!f.hourlane.open || el.dataset.view !== "history") return;
    var known = {}, before = null;
    points().forEach(function (p) { known[p.key] = p; });
    var lines = list(v.lines).filter(function (l) { return l && Array.isArray(l.hour); }), keep = {};
    lines.forEach(function (l) {
      var key = String(l.key), s = strips[key] = strips[key] || strip(), bars = "", calm = "", holes = "", m = 0, of = 0;
      keep[key] = true;
      sixty(l.hour).forEach(function (x, i) {
        var at = 10 * i;
        if (x === null) { holes += "M" + at + " 0h10V100h-10Z"; return; }
        of += 1; calm += "M" + at + " 98h10";
        if (x > 0) { m += 1; bars += "M" + (at + 1) + " 97V" + (97 - Math.max(12, Math.floor(.92 * x))) + "h8V97Z"; }
      });
      R.text(s.name, nameOf(known[l.key] || { kind: "" })); path(s.holes, holes); path(s.calm, calm); path(s.bars, bars);
      s.hour = sixty(l.hour);
      var said = s.name.textContent + ": " + words.strip.replace("{m}", m).replace("{of}", of);
      if (s.li.getAttribute("aria-label") !== said) s.li.setAttribute("aria-label", said);
      if (s.li.parentNode !== f.strips || s.li.previousSibling !== before) f.strips.insertBefore(s.li, before ? before.nextSibling : f.strips.firstChild);
      before = s.li;
    });
    Object.keys(strips).forEach(function (key) { if (!keep[key]) { if (strips[key].li.parentNode) strips[key].li.parentNode.removeChild(strips[key].li); delete strips[key]; } });
    if (f["strips-none"].hidden !== lines.length > 0) f["strips-none"].hidden = lines.length > 0;
  }
  /* Pointing at a minute: which one, and which lines were disturbed then */
  function pointed(e) {
    var plot = f.strips.querySelector(".mo-plot"), r = plot && plot.getBoundingClientRect(), i;
    if (!r || !r.width || e.clientX < r.left || e.clientX > r.right) { left(); return; }
    i = Math.max(0, Math.min(59, Math.floor(60 * (e.clientX - r.left) / r.width)));
    f.cross.hidden = false; f.cross.style.left = Math.round(e.clientX - f.strips.parentNode.getBoundingClientRect().left) + "px";
    var some = Object.keys(strips).filter(function (k) { return strips[k].hour[i] > 0; }).map(function (k) { return strips[k].name.textContent + " " + Math.round(strips[k].hour[i]) + " %"; });
    R.text(f.minuteof, (i === 59 ? "Last minute" : 60 - i + " min ago") + ": " + (some.length ? some.slice(0, 6).join(", ") + (some.length > 6 ? words.more.replace("{n}", some.length - 6) : "") :
      Object.keys(strips).some(function (k) { return strips[k].hour[i] !== null; }) ? words.calm : words.gap));
  }
  function left() { f.cross.hidden = true; R.text(f.minuteof, words.pointing); }

  /* --- all devices ------------------------------------------------------------------------------------- */
  function row(key) {
    var li = R.make("li"), name = R.make("b"), line = R.make("span", "mo-dev-about"), about = R.make("span"), meter = R.make("span", "mo-meter"), fill = R.make("i"), b = R.make("button", "btn sm"), room = R.make("button", "rd-at");
    room.type = "button"; line.appendChild(about); line.appendChild(room);
    room.addEventListener("click", function () { el.dispatchEvent(new CustomEvent("room", { detail: { key: key, name: name.textContent } })); });
    b.type = "button"; meter.setAttribute("aria-hidden", "true"); meter.appendChild(fill);
    function pick() { if (rows[key].on) el.dispatchEvent(new CustomEvent("pick", { detail: String(key) })); }
    li.addEventListener("click", function (e) { if (picks && !b.contains(e.target) && !room.contains(e.target)) pick(); });
    b.addEventListener("click", function () {
      if (picks) { pick(); return; }
      b.disabled = true;
      R.ask("motion", "device", { key: key, on: !rows[key].on }).then(function () { b.disabled = false; });
    });
    [name, line, meter, b].forEach(function (e) { li.appendChild(e); });
    return { li: li, name: name, about: about, room: room, fill: fill, button: b, on: true };
  }
  function open() { return el.dataset.view === "devices"; }                /* drawer.js */
  function devices() {
    var all = points(), keep = {}, before = null;
    R.text(f["list-title"], words.devices.replace("{n}", all.length));
    if (!open()) return;
    all.forEach(function (p, i) {
      var key = String(p.key), r = rows[key] = rows[key] || row(p.key), ring = { near: 1, middle: 2, far: 3 }[p.ring] || p.ring;
      keep[key] = true; r.on = p.on !== false; r.at = i;
      R.text(r.name, nameOf(p));
      R.text(r.about, [p.kind === "light" ? "" : words.kind[p.ear ? "ear" : p.kind], words.ring[ring], words.band[p.band], p.near && p.near !== p.room ? "near " + p.near : "", !r.on ? words.device.off : p.watched === false ? words.device.out : p.used === false ? words.device.waits : p.carried === true ? words.device.carried : ""]
        .filter(Boolean).join(", "));
      r.room.hidden = typeof p.room !== "string"; R.text(r.room, p.room || words.room); r.room.classList.toggle("is-none", !p.room);
      r.room.setAttribute("aria-label", nameOf(p) + ", " + (p.room || words.room));
      var look = "mo-dev k-" + (p.ear ? "ear" : /^(router|phone|light)$/.test(p.kind) ? p.kind : "fixed") + (picks ? picks[key] && r.on ? " is-picked" : "" : r.on && p.watched !== false ? "" : " is-off");
      if (r.li.className !== look) r.li.className = look;
      R.text(r.button, picks ? picks[key] && r.on ? words.picked : words.pick : r.on ? words.off : words.use); r.button.hidden = picks ? !r.on : p.kind === "router";
      if (picks) r.button.setAttribute("aria-pressed", String(!!picks[key])); else if (r.button.getAttribute("aria-pressed")) r.button.removeAttribute("aria-pressed");
      if (r.li.parentNode !== f.devices || r.li.previousSibling !== before) f.devices.insertBefore(r.li, before ? before.nextSibling : f.devices.firstChild);
      before = r.li;
    });
    Object.keys(rows).forEach(function (key) { if (!keep[key]) { if (rows[key].li.parentNode) rows[key].li.parentNode.removeChild(rows[key].li); delete rows[key]; } });
  }
  function meters(p) {                           /* how disturbed each one is at this moment */
    var flow = p && p.waves && Array.isArray(p.waves.rows) ? p.waves.rows[0] : null;
    Object.keys(rows).forEach(function (key) {
      var x = Array.isArray(flow) ? flow[rows[key].at] : null, wide = typeof x === "number" ? Math.round(100 * Math.min(1, Math.max(.02, x))) : 0, fill = rows[key].fill;
      if (fill.dataset.wide === String(wide)) return;
      fill.dataset.wide = String(wide); fill.style.width = wide + "%"; fill.className = x > LIMIT ? "moves" : "";
    });
  }

  R.part("motion", {
    init: function (section) {
      el = section;
      R.each(el.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.strips) { el = null; return; }
      words = JSON.parse(f.top.dataset.words).list;
      el.addEventListener("choosing", function (e) {
        picks = e.detail.picks; f.list.classList.toggle("is-choosing", !!picks);
        devices();
      });
      el.addEventListener("view", function () { hours(); devices(); }); el.addEventListener("hours", hours);
      f.hours.addEventListener("pointermove", pointed); f.hours.addEventListener("pointerdown", pointed); f.hours.addEventListener("pointerleave", left);
    },
    view: function (view) { if (!el) return; v = view; hours(); devices(); },
    pulse: function (p) {
      if (!el || !open() || Date.now() - last < 240 && p) return;
      last = Date.now(); meters(p);
    }
  });
})();
