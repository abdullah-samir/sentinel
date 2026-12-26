/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The two guided dialogues of the movement radar: "Look round" (turn once with the box in the hands,
   so that the directions of the devices are known) and "Teach" (a minute with 0, 1, 2 or 3 people,
   twice, so that it may say how many there are). What happens is decided by the box: here stand only
   the step it is at and what a person has to do now. Closing the dialogue also ends it on the box. */
(function () {
  "use strict";
  var R = window.Radio;
  if (!R) return;
  var el, f = {}, words, v = {}, quick = null, open = "", what = "people", most = 3, cells = {}, busy = false;
  var read = false, closed = { round: false, teach: false };   /* here; the box may still show it for a moment */

  function show(e, yes) { if (e) e.hidden = !yes; }
  function turns(r) { return ["ready", "first", "second"].indexOf(r.step) >= 0; }
  /* How the last turn ended stands there for a while: who has read it, or begins anew, does not see it again */
  function round() {
    var r = v.round && typeof v.round === "object" ? v.round : null;
    if (r && turns(r)) read = false;
    return r && (turns(r) || !read) ? r : null;
  }
  function teach() { return v.teach && typeof v.teach === "object" ? v.teach : null; }
  function teaching(t) { return t.step === "walk" || t.step === "rest"; }
  function has(done, n, turn) { return (Array.isArray(done) ? done : []).some(function (d) { return Array.isArray(d) && d[0] === n && d[1] === turn; }); }

  function set(name) {
    if (open === name) return;
    open = name; el.dataset.guide = name;
    el.dispatchEvent(new CustomEvent("guide"));
    draw();
    if (name) { f.guide.focus({ preventScroll: true }); if (f.guide.scrollIntoView && f.guide.getBoundingClientRect().top < 0) f.guide.scrollIntoView({ block: "start" }); }
  }
  function ask(verb, args, then) {
    if (busy) return;
    busy = true; draw();
    R.ask("motion", verb, args || {}).then(function (a) { busy = false; if (then) then(a); draw(); });
  }
  function close() {
    var was = open;
    closed[was] = read = true;
    if (was === "round" && v.round && turns(v.round)) R.ask("motion", "round_stop", {}, true);
    if (was === "teach" && teach() && teaching(teach())) R.ask("motion", "teach_stop", {}, true);
    v = Object.assign({}, v, was === "round" ? { round: null } : { teach: null });
    set("");
    f[was === "round" ? "look" : "teach"].focus({ preventScroll: true });
  }

  /* --- how long is left: a large number and a bar ------------------------------------------------------- */
  function clock(left, of) {
    var known = typeof left === "number" && left >= 0;
    show(f.clock, known);
    if (!known) return;
    R.text(f.left, Math.ceil(left));
    var wide = typeof of === "number" && of > 0 ? Math.round(100 * (1 - Math.min(1, left / of))) : 0;
    if (f.gone.style.width !== wide + "%") f.gone.style.width = wide + "%";
  }

  /* --- look round ---------------------------------------------------------------------------------------- */
  function drawRound() {
    var r = round(), q = quick && quick.round || null, step = r ? r.step : "begin", ends = step === "done" || step === "failed";
    var turning = step === "ready" || step === "first" || step === "second";
    R.text(f["guide-title"], words.round.title[step] || words.round.title.begin);
    show(f["round-steps"], !r); show(f["teach-box"], false);
    R.text(f["guide-say"], r && r.say || (turning ? words.round[step] : ""));
    clock(turning && q ? q.left : null, step === "ready" ? 8 : 40);
    show(f["guide-go"], !r || ends); R.text(f["guide-go"], ends ? words.round.again : words.round.go);
    f["guide-go"].disabled = busy;
    R.text(f["guide-end"], ends ? words.close : words.stop);
  }

  /* --- teach ------------------------------------------------------------------------------------------------ */
  function cell(n) {                             /* one number of people: how many of its two minutes are done */
    var b = R.make("button", "mo-num"), big = R.make("b", "", n), dots = R.make("span", "mo-dots"), said = R.make("small");
    b.type = "button"; [1, 2].forEach(function () { dots.appendChild(R.make("i")); });
    [big, dots, said].forEach(function (e) { b.appendChild(e); });
    b.addEventListener("click", function () { ask("teach", { what: "people", n: n }); });
    return { b: b, dots: dots, said: said };
  }
  function next(done) {                          /* what would help most: first every number once, then twice */
    for (var turn = 1; turn <= 2; turn++) for (var n = 0; n <= 3; n++) if (!has(done, n, turn)) return n;
    return -1;
  }
  function drawTeach() {
    var t = teach() || { step: "choose", what: what }, step = t.step, exam = v.exam && typeof v.exam === "object" ? v.exam : null, n, c, want;
    var choosing = !teaching(t), rooms = (choosing ? what : t.what) === "rooms", q = quick && quick.teach || {};
    R.text(f["guide-title"], choosing ? words.teach.title : rooms ? String(t.room || words.teach.room) : words.teach.people[t.n] || t.n + " people");
    show(f["round-steps"], false); show(f["teach-box"], choosing);
    /* what the box says of its next step, but only about the list that is shown */
    R.text(f["guide-say"], (!choosing || teach() && t.what === what) && t.say || (choosing ? words.teach[rooms ? "choose_rooms" : "choose"] : step === "walk" ? words.teach.walk : ""));
    clock(choosing ? null : q.left, q.of);
    show(f["guide-go"], false); R.text(f["guide-end"], choosing ? words.close : words.stop);
    show(f.numbers, !rooms); show(f.rooms, rooms); show(f["numbers-more"], !rooms && most < 6);
    R.each(f["teach-what"].querySelectorAll("[data-what]"), function (b) { b.setAttribute("aria-pressed", String(b.dataset.what === what)); });
    if (!choosing) return;
    var done = Array.isArray(t.done) ? t.done.filter(Array.isArray) : [], names = {};
    done.forEach(function (d) { if (typeof d[0] === "string") names[d[0]] = (names[d[0]] || 0) + 1; });
    want = typeof t.proposed === "number" && !(has(t.done, t.proposed, 1) && has(t.done, t.proposed, 2)) ? t.proposed : next(t.done);
    for (n = 0; n <= most; n++) {
      if (!cells[n]) { cells[n] = c = cell(n); f.numbers.insertBefore(c.b, f["numbers-more"]); }
      c = cells[n]; c.b.disabled = busy; c.b.classList.toggle("is-next", n === want);
      var one = has(t.done, n, 1), two = has(t.done, n, 2);
      R.each(c.dots.children, function (d, i) { d.className = (i ? two : one) ? "on" : ""; });
      R.text(c.said, two ? words.teach.both : one ? words.teach.once : words.teach.never);
      c.b.setAttribute("aria-label", (words.teach.people[n] || n + " people") + ", " + c.said.textContent);
    }
    R.text(f.phones, !rooms && typeof t.proposed === "number" ? words.teach.phones.replace("{n}", t.proposed) : "");
    R.text(f.exam, (!teach() || t.what === what) && exam && exam.say || words.teach[rooms ? "noexam_rooms" : "noexam"]);
    f.exam.className = "mo-exam" + (exam && exam.say ? exam.ok === true ? " good" : " odd" : "");
    f["room-go"].disabled = busy;
    R.text(f["rooms-done"], Object.keys(names).map(function (n) { return n + ": " + (names[n] > 1 ? words.teach.both : words.teach.once); }).join(", "));
    show(f.forget, done.length || exam);
  }
  function draw() {
    show(f.guide, open);
    if (open === "round") drawRound(); else if (open === "teach") drawTeach();
  }

  R.part("motion", {
    init: function (section) {
      el = section;
      R.each(el.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.guide) { el = null; return; }
      words = JSON.parse(f.top.dataset.words).guide;
      [f.look, f.look2].forEach(function (b) { b.disabled = false; b.addEventListener("click", function () { set("round"); }); });
      f.teach.disabled = false; f.teach.addEventListener("click", function () { set("teach"); });
      f["guide-end"].addEventListener("click", close);
      f["guide-go"].addEventListener("click", function () { ask("round"); });
      f["numbers-more"].addEventListener("click", function () { most = 6; draw(); });
      R.each(f["teach-what"].querySelectorAll("[data-what]"), function (b) { b.addEventListener("click", function () { what = b.dataset.what; draw(); }); });
      f.rooms.addEventListener("submit", function (e) {
        e.preventDefault();
        var name = f.room.value.trim();
        if (name) ask("teach", { what: "rooms", room: name }, function (a) { if (a.ok) f.room.value = ""; }); else f.room.focus();
      });
      f.forget.addEventListener("click", function () { if (window.confirm(words.teach.sure)) ask("teach_forget"); });
      f.guide.addEventListener("keydown", function (e) { if (e.key === "Escape") close(); });
    },
    view: function (view) {
      if (!el) return;
      v = view;
      if (["begins", "still", "moving", "unsure", "paused"].indexOf(v.now) < 0) { set(""); return; }
      var r = round(), t = teach();
      if (!r) closed.round = false;
      if (!t) closed.teach = false;
      /* begun at the panel or on another phone: this page follows */
      if (!open && r && !closed.round && turns(r)) set("round");
      else if (!open && t && !closed.teach && teaching(t)) set("teach");
      draw();
    },
    pulse: function (p) { if (!el) return; quick = p; if (open) draw(); }
  });
})();
