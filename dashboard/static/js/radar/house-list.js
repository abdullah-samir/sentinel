/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The plan of the home without a picture, while it is edited (house-edit.js): the same rooms and devices as a list, for a screen reader
   and for whoever likes it better. And the plan as a file: floors, rooms and what stands where, by their names, without any
   address. The public backup of the box leaves the plan out, so this file is the one to keep. */
(function () {
  "use strict";
  var R = window.Radio, H = window.RadarHome, D = window.RadarHouse, E = window.RadarEdit;
  if (!R || !H || !D || !E) return;
  var WHAT = "sentinel plan", LARGE = 200000, ROOMS = 48, THINGS = 200, FLOORS = 6, el = null, f = {};

  function keys(x) { return Object.keys(x || {}); }
  function w(name, values) { return D.fill(E.words()[name], values || {}); }

  /* --- the list ----------------------------------------------------------------------------------------------- */
  function select(label, options, value, act) {
    var s = R.make("select");
    s.setAttribute("aria-label", label);
    options.forEach(function (o) { var x = R.make("option", "", o[1]); x.value = o[0]; x.selected = o[0] === value; s.appendChild(x); });
    s.addEventListener("change", function () { act(s.value); });
    return s;
  }
  function beside(id, other, side) {             /* the room lies on that side of the other one, wall at wall */
    E.change(function () { return E.tell(id); }, function () {
      var S = E.plan(), a = S.rooms[other].at, m = S.rooms[id].at;
      S.rooms[id].floor = S.rooms[other].floor;
      S.rooms[id].at = D.clamp(side === "right" ? [a[0] + a[2], a[1], m[2], m[3]] : side === "left" ? [a[0] - m[2], a[1], m[2], m[3]] : side === "above" ? [a[0], a[1] - m[3], m[2], m[3]] : [a[0], a[1] + a[3], m[2], m[3]]);
    });
  }
  function list(into) {
    var S = E.plan(), W = E.words(), is = JSON.stringify(S), held = into.contains(document.activeElement) ? document.activeElement.getAttribute("aria-label") : "", scroll = into.scrollTop, ul, off;
    if (into.dataset.is === is && into.firstChild) return;
    into.dataset.is = is; R.clear(into);
    function heading(text) { into.appendChild(R.make("h2", "", text)); ul = R.make("ul"); into.appendChild(ul); }
    function line(name, says) { var li = R.make("li"); li.appendChild(R.make("b", "", name)); if (says) li.appendChild(R.make("span", "", says)); ul.appendChild(li); return li; }
    S.floors.slice().reverse().forEach(function (q) {
      var all = D.on(S, q[0]);
      heading(q[1]);
      all.forEach(function (id) {
        var r = S.rooms[id], side = "right", li = line(r.name, E.tell(id).slice(r.name.length + 1)), others = all.filter(function (o) { return o !== id; });
        if (others.length) {
          li.appendChild(select(w("side") + ", " + r.name, keys(W.sides).map(function (s) { return [s, W.sides[s]]; }), "right", function (s) { side = s; }));
          li.appendChild(select(w("beside") + ", " + r.name, [["", w("choose")]].concat(others.map(function (o) { return [o, S.rooms[o].name]; })), "", function (o) { if (o) beside(id, o, side); }));
        }
        li.appendChild(select(w("size", { name: r.name }), [["", w("by", { w: r.at[2], h: r.at[3] })]].concat(keys(D.SIZES).map(function (s) { return [s, W.sizes[s]]; })), "", function (s) { if (s) E.change(function () { return E.tell(id); }, function () { var x = E.plan().rooms[id]; x.at = D.clamp([x.at[0], x.at[1]].concat(D.SIZES[s])); }); }));
      });
      if (!all.length) line("", w("no_floor"));
    });
    off = keys(S.rooms).filter(function (id) { return !S.rooms[id].at; });
    if (off.length) {
      heading(w("unplaced"));
      off.forEach(function (id) {
        var li = line(S.rooms[id].name, "");
        S.floors.forEach(function (q) { var b = R.make("button", "rd-at", w("put", { floor: q[1] })); b.type = "button"; b.setAttribute("aria-label", S.rooms[id].name + ": " + b.textContent); b.addEventListener("click", function () { E.change(function () { return E.tell(id); }, function () { D.put(E.plan(), id, q[0]); }); }); li.appendChild(b); });
      });
    }
    heading(w("things"));
    keys(S.things).forEach(function (k) {
      var t = S.things[k], li = line(t.name, w("in_it"));
      li.appendChild(select(w("room_of", { name: t.name }), (k === "box" && t.room || t.kind === "ear" ? [] : [["", w("no_room")]]).concat(keys(S.rooms).map(function (id) { return [id, S.rooms[id].name]; })), t.room, function (id) { E.moved(k, function () { var x = E.plan().things[k]; x.room = id; x.uv = null; }); }));
    });
    into.scrollTop = scroll;
    if (held) R.each(into.querySelectorAll("select, button"), function (e) { if (e.getAttribute("aria-label") === held) e.focus({ preventScroll: true }); });
  }

  /* --- the file ------------------------------------------------------------------------------------------------- */
  function write() {
    var S = E.plan(), a, text = JSON.stringify({
      what: WHAT, version: 1, floors: S.floors.map(function (q) { return q[1]; }),
      rooms: keys(S.rooms).map(function (id) { var r = S.rooms[id]; return { name: r.name, floor: S.floors.map(function (q) { return q[0]; }).indexOf(r.floor), at: r.at }; }),
      things: keys(S.things).filter(function (k) { return S.things[k].room; }).map(function (k) { var t = S.things[k]; return { name: t.name, box: k === "box" || undefined, room: S.rooms[t.room].name, at: t.uv }; })
    }, null, 1);
    a = R.make("a"); a.href = window.URL.createObjectURL(new window.Blob([text], { type: "application/json" })); a.download = "sentinel-plan.json"; a.hidden = true;
    el.appendChild(a); a.click(); el.removeChild(a); setTimeout(function () { window.URL.revokeObjectURL(a.href); }, 20000);
    H.say(w("file"));
  }
  function whole(x, low, high) { return typeof x === "number" && x % 1 === 0 && x >= low && x <= high; }
  function named(x, most) { return typeof x === "string" && x.trim() ? x.trim().replace(/\s+/g, " ").slice(0, most) : ""; }
  /* What the file says, or null: that is no plan. Nothing in it is believed */
  function read(d) {
    var out = { floors: [], rooms: [], things: [] }, seen = {};
    if (!d || typeof d !== "object" || d.what !== WHAT || d.version !== 1 || !Array.isArray(d.floors) || !Array.isArray(d.rooms) || !d.floors.length || d.floors.length > FLOORS) return null;
    out.floors = d.floors.map(function (x, i) { return ["f" + (i + 1), named(x, 24) || "Floor " + (i + 1)]; });
    d.rooms.slice(0, ROOMS).forEach(function (r) {
      var name = named(r && r.name, 40), at = r && r.at;
      if (!name || seen[name.toLowerCase()]) return;
      seen[name.toLowerCase()] = true;
      out.rooms.push({ name: name, floor: (out.floors[whole(r.floor, 0, FLOORS) ? r.floor : 0] || out.floors[0])[0],
                       at: Array.isArray(at) && at.length === 4 && whole(at[0], -D.EDGE, D.EDGE) && whole(at[1], -D.EDGE, D.EDGE) && whole(at[2], D.LEAST, D.MOST) && whole(at[3], D.LEAST, D.MOST) ? D.clamp(at) : null });
    });
    (Array.isArray(d.things) ? d.things.slice(0, THINGS) : []).forEach(function (t) {
      var at = t && t.at, name = named(t && t.name, 60), room = named(t && t.room, 40).toLowerCase();
      if (name && seen[room]) out.things.push({ name: name, box: t.box === true, room: room, uv: Array.isArray(at) && at.length === 2 && at.every(function (x) { return typeof x === "number" && x >= 0 && x <= 1; }) ? at.slice() : null });
    });
    return out.rooms.length ? out : null;
  }
  /* Rooms are found by their names, others are made; a device only when exactly one has that name. The room of the box is asked
     nowhere here, so it stays as it is */
  function put(d) {
    var made = d.rooms.filter(function (r) { return !id(r.name); }), lost = 0;
    function id(name) { var S = E.plan(); return keys(S.rooms).filter(function (x) { return S.rooms[x].name.toLowerCase() === name.toLowerCase(); })[0] || ""; }
    function next() {
      var r = made.shift();
      if (r) { E.add(r.name).then(next); return; }
      E.change(function () { return lost ? w("read_lost", { n: lost }) : w("read"); }, function () {
        var S = E.plan(), by = {};
        keys(S.things).forEach(function (k) { var n = S.things[k].name; by[n] = n in by ? "" : k; });
        S.floors = d.floors; keys(S.rooms).forEach(function (x) { S.rooms[x].at = null; S.rooms[x].floor = d.floors[0][0]; });
        d.rooms.forEach(function (x) { var q = S.rooms[id(x.name)]; if (q) { q.floor = x.floor; q.at = x.at; } });
        d.things.forEach(function (t) {
          var k = t.box ? "box" : by[t.name], room = id(t.room), x = k && k !== "box" || t.box ? S.things[k] : null;
          if (!x || !room || k === "box" && x.room && x.room !== room) { lost += k === "box" ? 0 : 1; return; }
          x.room = room; x.uv = t.uv;
        });
      }, true);
      E.reads(); E.draw();
    }
    next();
  }
  function chosen(file) {
    var from = new window.FileReader();
    if (file.size > LARGE) { H.say(w("no_plan")); return; }
    from.onload = function () {
      var d = null;
      try { d = read(JSON.parse(from.result)); } catch (e) { /* no plan */ }
      if (!d) { H.say(w("no_plan")); return; }
      E.ask(w("take", { n: d.rooms.length }), w("take_yes"), w("take_no"), function () { E.let_go(); put(d); }, E.let_go); E.draw();
    };
    from.readAsText(file);
  }

  E.list = list; E.read = read;
  R.part("motion", {
    init: function (section) {
      R.each(section.querySelectorAll("[data-mo]"), function (e) { if (/^edit-(file|read|pick)$/.test(e.dataset.mo)) f[e.dataset.mo] = e; });
      if (!f["edit-pick"]) return;
      el = section;
      f["edit-file"].addEventListener("click", write);
      f["edit-read"].addEventListener("click", function () { f["edit-pick"].click(); });
      f["edit-pick"].addEventListener("change", function () { var x = f["edit-pick"].files && f["edit-pick"].files[0]; if (x) chosen(x); f["edit-pick"].value = ""; });
    }
  });
})();
