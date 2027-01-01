/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The plan of the home on the page Radar: its rooms, the box and every device at its place, and which room is lit.
   It is drawn once, when RadarHome (home.js) has another plan ("plan"), when it comes into sight ("tab") or its size
   changes; then only the classes of the rooms change. No transition and no loop: that keeps it cheap.

   P1: this is only the frame's plain drawing, so that there is something in the place of the plan: replace all of it
   (build/design/picture/picture.js, parts 2 to 4, and DESIGN-PAGE.md 3, 9, 12). The names of the elements are those of
   the design, so the scenes of the stand-in find what they tap. */
(function () {
  "use strict";
  var R = window.Radio, H = window.RadarHome, NS = "http://www.w3.org/2000/svg";
  if (!R || !H) return;
  var el = null, f = {}, v = {}, rooms = {}, TOP = 74, EDGE = 16;                         /* pixels: the row above, all round */

  function make(tag, cls, more) {
    var e = document.createElementNS(NS, tag), k;
    if (cls) e.setAttribute("class", cls);
    for (k in more || {}) e.setAttribute(k, more[k]);
    return e;
  }
  function floor(plan) {                         /* the one that is shown: of the box, else the first */
    var r = plan.rooms[H.things()[0]["in"]] || plan.rooms[Object.keys(plan.rooms)[0]];
    return r ? r[0] : "";
  }
  function draw() {
    var plan = H.plan, W = f.house.clientWidth, h = f.house.clientHeight, on, ids, x0, y0, x1, y1, k, left, top;
    if (!plan || !(W > 40) || !(h > 40)) return;
    R.clear(f.house); rooms = {}; on = floor(plan);
    ids = Object.keys(plan.rooms).filter(function (id) { return plan.rooms[id][0] === on && H.room(id); });
    f.house.setAttribute("viewBox", "0 0 " + W + " " + h);
    if (!ids.length) return;
    function most(fn, i) { return fn.apply(Math, ids.map(i)); }
    x0 = most(Math.min, function (id) { return plan.rooms[id][1]; }); y0 = most(Math.min, function (id) { return plan.rooms[id][2]; });
    x1 = most(Math.max, function (id) { return plan.rooms[id][1] + plan.rooms[id][3]; }); y1 = most(Math.max, function (id) { return plan.rooms[id][2] + plan.rooms[id][4]; });
    k = Math.min((W - 2 * EDGE) / (x1 - x0), (h - TOP - EDGE) / (y1 - y0), 66);
    left = (W - k * (x1 - x0)) / 2 - k * x0; top = TOP + (h - TOP - EDGE - k * (y1 - y0)) / 2 - k * y0;
    ids.forEach(function (id) {
      var r = plan.rooms[id], g = rooms[id] = make("g", "pl-room", { "data-room": id }), at = { x: left + k * r[1] + 1.5, y: top + k * r[2] + 1.5, width: k * r[3] - 3, height: k * r[4] - 3, rx: 7 }, t = make("text", "pl-name", { x: at.x + 11, y: at.y + 22 });
      t.textContent = H.name(id);
      g.appendChild(make("rect", "body", at)); g.appendChild(make("rect", "light", at)); g.appendChild(t); f.house.appendChild(g);
    });
    H.things().forEach(function (t) {
      var r = plan.rooms[t["in"]], s = plan.things[t.key] || [t["in"], .5, .6], g;
      if (!r || r[0] !== on) return;
      g = make("g", "pl-thing k-" + (t.line ? t.kind : "none"), { "data-thing": t.key });
      g.appendChild(make("circle", "sign", { cx: left + k * (r[1] + s[1] * r[3]), cy: top + k * (r[2] + s[2] * r[4]), r: t.kind === "box" ? 8 : 5 }));
      f.house.appendChild(g);
    });
    f.house.setAttribute("class", "rd-house" + (plan.guess ? " is-guess" : ""));
    paint();
  }
  function paint() {
    var lit = v.lit && typeof v.lit === "object" ? v.lit : {}, also = Array.isArray(lit.also) ? lit.also : [];
    Object.keys(rooms).forEach(function (id) {
      var is = "pl-room" + (id === lit.named ? " is-lit" : also.indexOf(id) >= 0 ? " is-also" : "");
      if (rooms[id].getAttribute("class") !== is) rooms[id].setAttribute("class", is);
    });
  }

  R.part("motion", {
    init: function (section) {
      R.each(section.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.house) return;
      el = section;
      el.addEventListener("plan", draw); el.addEventListener("tab", draw);
      if (window.ResizeObserver) new window.ResizeObserver(draw).observe(f.house);
    },
    view: function (view) { v = view; if (el) paint(); }
  });
})();
