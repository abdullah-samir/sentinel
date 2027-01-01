/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   What both halves of the page Radar have to know of the home: its rooms, its plan, what stands where. The picture
   (house.js, house-edit.js, cards.js) and the drawer (roomlist.js, one.js) read it here, so they never say two things.

   The rooms come with every view. The plan is asked for only when the box says that it is another one: `plan` in the
   view has `rev`, which counts its changes, and `stamp`, which changes with everything else that stands in the answer
   (a name, the room of a device). Whoever draws hears "plan" on the section when a new answer is there.

     RadarHome.plan                       the last answer of the order `plan`, null before the first
     RadarHome.fresh()                    it is that of the newest view: nothing newer is on its way
     RadarHome.rooms(), .room(id), .name(id)      as the owner has ordered and called them
     RadarHome.things()                   everything that stands somewhere: [{key, name, kind, in, ear, line, point}]
     RadarHome.took(data)                 the page has an answer with a newer plan already (plan_put, plan_back)
     RadarHome.order(verb, args, undo, mine)      an order whose answer is told as the message of the page; `undo` false: when it
                                          has worked, that is to be seen anyway, and only a refusal is told; `mine`: see there
     RadarHome.say(words, undo, bad)      that message: ten seconds with "Undo"; `bad`: it is not saved, "Try again"
                                          stays there until somebody has pressed it
     RadarHome.hush(undo)                 no message any more; with `undo` only when it is still the one with that button
     RadarHome.halves(words)              [the question, what will happen]: what the box asks is one text (`question`, `data.ask`)

   Here is also said, once in each browser, that a file of the box could not be read (`unread` in the view). */
(function () {
  "use strict";
  var R = window.Radio;
  if (!R) return;
  var RUNS = ["begins", "still", "moving", "unsure", "paused"], LONG = 10000, AGAIN = 5000, UNREAD = "sentinel_radar_unread";      /* ms: a message; after an answer that did not come */
  var el = null, f = {}, v = {}, stamp = "", flying = false, late = 0, back = null, ends = null, heard = "", me;

  function list(x) { return Array.isArray(x) ? x : []; }
  function record(x) { return x && typeof x === "object" && !Array.isArray(x) ? x : {}; }
  function word(x) { return typeof x === "string" ? x : ""; }
  function runs() { return RUNS.indexOf(v.now) >= 0; }

  /* --- the rooms -------------------------------------------------------------------------------------------- */
  function rooms() { return list(record(v.rooms).list).filter(function (r) { return r && word(r.id) && word(r.name); }); }
  function room(id) { return rooms().filter(function (r) { return r.id === id; })[0] || null; }
  function name(id) { var r = room(id); return r ? r.name : ""; }
  /* Everything that may stand on the plan: the box, every device that keeps its place, and what has no line now */
  function things() {
    var out = [{ key: "box", name: "This box", kind: "box", "in": word(record(v.rooms).box_id), ear: "", line: true, point: null }], seen = {};
    list(record(v.map).points).forEach(function (p) {
      if (!p || p.kind !== "router" && p.kind !== "fixed") return;
      seen[p.key] = true;
      out.push({ key: String(p.key), name: word(p.name), kind: p.ear ? "ear" : p.kind, "in": word(p["in"]), ear: word(p.ear), line: true, point: p });
    });
    list(me.plan && me.plan.others).forEach(function (t) {
      if (t && !seen[t.key]) out.push({ key: String(t.key), name: word(t.name), kind: word(t.kind) || "fixed", "in": word(t["in"]), ear: word(t.ear), line: false, point: null });
    });
    return out;
  }

  /* --- the plan ------------------------------------------------------------------------------------------------ */
  function told() { if (el) el.dispatchEvent(new CustomEvent("plan")); }
  function look() {
    var now = record(v.plan), was;
    if (!word(now.stamp) || flying || Date.now() < late || me.plan && me.plan.rev === now.rev && stamp === now.stamp) return;
    was = now.stamp; flying = true;
    R.ask("motion", "plan", {}, true).then(function (a) {
      flying = false;
      if (!a.ok || !a.data.rooms) { late = Date.now() + AGAIN; return; }
      stamp = was; me.plan = a.data; told();
      look();                                    /* it may have changed meanwhile */
    });
  }
  function took(data) {                          /* {rev} of an own change, or the whole plan */
    if (!data) return;
    me.plan = data.rooms ? data : Object.assign({}, me.plan, data);
    if (data.rooms) told();
  }

  function fresh() { return !!me.plan && !flying && stamp === record(v.plan).stamp; }

  /* --- the one message of the page ----------------------------------------------------------------------------------- */
  function hush(of) { if (of && of !== back) return; clearTimeout(ends); back = null; if (f.said) f.said.hidden = true; }
  function say(words, undo, bad) {               /* undo: what "Undo" does; bad: it is not saved, `undo` is then "Try again" */
    if (!f.said || !words) return;
    hush(); back = undo || null;
    R.text(f["said-words"], words); R.text(f["said-undo"], bad ? "Try again" : "Undo");
    f["said-undo"].hidden = !undo;
    f.said.className = "rd-msg rd-said" + (bad ? " is-bad" : "") + (undo && !bad ? " has-undo" : "");
    f.said.hidden = false;
    if (!bad) ends = setTimeout(function () { hush(); }, LONG);
  }
  function unread() {
    var now = word(v.unread), said = heard;
    try { said = localStorage.getItem(UNREAD) || ""; if (said !== now) localStorage.setItem(UNREAD, now); } catch (e) { /* then once for each time that the page is opened */ }
    heard = now;
    if (now && said !== now) say(now);
  }
  /* An order that is told in this message and not at the foot of the page. What the box asks back (`data.ask`,
     `data.join`, `data.full`) is no message: whoever has ordered it asks. `mine(a)`: he tells this refusal himself, too. */
  function order(verb, args, undo, mine) {
    return R.ask("motion", verb, args || {}, true).then(function (a) {
      var again = !a.ok && (a.lost || /could not be saved/i.test(a.words));
      if (a.ok) { if (undo !== false) say(a.words, undo); }
      else if (!a.data.ask && !a.data.join && !a.data.full && !(mine && mine(a))) say(a.words, again ? function () { order(verb, args, undo, mine); } : null, again);
      return a;
    });
  }

  /* The first sentence and the rest. A name may have a full stop or a question mark in it, so names are not looked into */
  function halves(words) {
    var blind = word(words), at;
    things().concat(rooms()).forEach(function (x) { if (/[.?] /.test(x.name)) blind = blind.split(x.name).join(x.name.replace(/[.?]/g, "x")); });
    at = blind.search(/[.?] /);
    return at < 0 ? [word(words), ""] : [words.slice(0, at + 1), words.slice(at + 2)];
  }

  me = window.RadarHome = { plan: null, rooms: rooms, room: room, name: name, things: things, took: took, fresh: fresh, order: order, say: say, hush: hush, halves: halves, runs: runs };

  R.part("motion", {
    init: function (section) {
      R.each(section.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.house) return;                      /* a read-only dashboard is told nothing of the home */
      el = section;
      f["said-undo"].addEventListener("click", function () { var undo = back; hush(); if (undo) undo(); });
    },
    view: function (view) { v = view; if (el) { look(); unread(); } }
  });
})();
