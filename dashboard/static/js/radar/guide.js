/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   Three guided dialogues of the movement radar (the walk through the rooms has rooms.js): "Look round" (turn once with the box in the hands,
   so that the directions of the devices are known), "Teach" (a minute with 0, 1, 2 or 3 people,
   twice, so that it may say how many there are) and "Test it" (how often it is right here). What happens is decided by the box: here stand only
   the step it is at and what a person has to do now. Closing the dialogue also ends it on the box; Escape and the back
   gesture close it, too. Other scripts open "Look round" with the event look-open. */
(function () {
  "use strict";
  var R = window.Radio;
  if (!R) return;
  var el, f = {}, words, v = {}, quick = null, open = "", most = 3, cells = {}, tries = {}, busy = false;
  var read = false, step_ = false, closed = { round: false, teach: false, test: false };   /* here; the box may still show it for a moment */

  function show(e, yes) { if (e) e.hidden = !yes; }
  function turns(r) { return ["ready", "first", "second"].indexOf(r.step) >= 0; }
  /* How the last turn ended stands there for a while: who has read it, or begins anew, does not see it again */
  function round() {
    var r = v.round && typeof v.round === "object" ? v.round : null;
    if (r && turns(r)) read = false;
    return r && (turns(r) || !read) ? r : null;
  }
  function teach() { return v.teach && typeof v.teach === "object" ? v.teach : null; }
  function test() { return v.test && typeof v.test === "object" ? v.test : null; }
  function testing(t) { return t.step === "ready" || t.step === "run"; }
  function teaching(t) { return t.step === "walk" || t.step === "rest"; }
  function has(done, n, turn) { return (Array.isArray(done) ? done : []).some(function (d) { return Array.isArray(d) && d[0] === n && d[1] === turn; }); }

  function lies() {                              /* a step of the browser, as long as Set up shows it */
    var S = window.RadarSteps, yes = !!open && el.dataset.view === "setup";
    if (!S || step_ === yes) return;
    step_ = yes;
    if (yes) S.over("guide", function () { step_ = false; close(); }, true); else S.done("guide");
  }
  function set(name) {
    if (open === name) return;
    open = name; if (name || el.dataset.guide !== "walk") el.dataset.guide = name;
    el.dispatchEvent(new CustomEvent("guide"));
    lies(); draw();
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
    if (was === "test" && test() && testing(test())) R.ask("motion", "test_stop", {}, true);
    v = Object.assign({}, v, was === "round" ? { round: null } : was === "teach" ? { teach: null } : { test: null });
    set("");
    f[was === "round" ? "look" : was].focus({ preventScroll: true });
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
    show(f["round-steps"], !r); show(f["teach-box"], false); show(f["test-box"], false);
    R.text(f["guide-say"], r && r.say || (turning ? words.round[step] : ""));
    clock(turning && q ? q.left : null, step === "ready" ? 8 : 40);
    show(f["guide-go"], !r || ends); R.text(f["guide-go"], ends ? words.round.again : words.round.go);
    f["guide-go"].disabled = busy;
    R.text(f["guide-end"], !r || ends ? words.close : words.stop);                      /* before it has begun there is nothing to stop */
  }

  /* --- teach ------------------------------------------------------------------------------------------------ */
  function cell(n) {                             /* one number of people: how many of its two minutes are done */
    var b = R.make("button", "mo-num"), big = R.make("b", "", n), dots = R.make("span", "mo-dots"), said = R.make("small");
    b.type = "button"; [1, 2].forEach(function () { dots.appendChild(R.make("i")); });
    [big, dots, said].forEach(function (e) { b.appendChild(e); });
    b.addEventListener("click", function () { ask("teach", { n: n }); });
    return { b: b, dots: dots, said: said };
  }
  function next(done) {                          /* what would help most: first every number once, then twice */
    for (var turn = 1; turn <= 2; turn++) for (var n = 0; n <= 3; n++) if (!has(done, n, turn)) return n;
    return -1;
  }
  function drawTeach() {
    var t = teach() || { step: "choose" }, step = t.step, exam = v.exam && typeof v.exam === "object" ? v.exam : null, n, c, want;
    var choosing = !teaching(t), q = quick && quick.teach || {};
    R.text(f["guide-title"], choosing ? words.teach.title : words.teach.people[t.n] || t.n + " people");
    show(f["round-steps"], false); show(f["teach-box"], choosing); show(f["test-box"], false);
    R.text(f["guide-say"], t.say || (choosing ? words.teach.choose : step === "walk" ? words.teach.walk : ""));
    clock(choosing ? null : q.left, q.of);
    show(f["guide-go"], false); R.text(f["guide-end"], choosing ? words.close : words.stop);
    show(f["numbers-more"], most < 6);
    if (!choosing) return;
    var done = Array.isArray(t.done) ? t.done.filter(Array.isArray) : [];
    want = typeof t.proposed === "number" && !(has(t.done, t.proposed, 1) && has(t.done, t.proposed, 2)) ? t.proposed : next(t.done);
    for (n = 0; n <= most; n++) {
      if (!cells[n]) { cells[n] = c = cell(n); f.numbers.insertBefore(c.b, f["numbers-more"]); }
      c = cells[n]; c.b.disabled = busy; c.b.classList.toggle("is-next", n === want);
      var one = has(t.done, n, 1), two = has(t.done, n, 2);
      R.each(c.dots.children, function (d, i) { d.className = (i ? two : one) ? "on" : ""; });
      R.text(c.said, two ? words.teach.both : one ? words.teach.once : words.teach.never);
      c.b.setAttribute("aria-label", (words.teach.people[n] || n + " people") + ", " + c.said.textContent);
    }
    R.text(f.phones, typeof t.proposed === "number" ? words.teach.phones.replace("{n}", t.proposed) : "");
    R.text(f.exam, exam && exam.say || words.teach.noexam);
    f.exam.className = "mo-exam" + (exam && exam.say ? exam.ok === true ? " good" : " odd" : "");
    show(f.forget, done.length || exam);
  }

  /* --- test it ----------------------------------------------------------------------------------------------- */
  function step(name) {
    var b = R.make("button", "mo-num"), said = R.make("small");
    b.type = "button"; b.appendChild(R.make("b", "", words.test.steps[name] || name)); b.appendChild(said);
    b.addEventListener("click", function () { ask("test", { what: name }); });
    f.tries.appendChild(b);
    return { b: b, said: said };
  }
  function drawTest() {
    var t = test() || {}, runs = testing(t), w = words.test, q = quick && quick.test || {}, chain = v.signals && v.signals.state;
    var steps = Array.isArray(t.steps) ? t.steps : chain === "on" || chain === "learns" ? ["alone", "still", "walk", "two"] : ["alone", "walk"];
    show(f["round-steps"], false); show(f["teach-box"], false); show(f["test-box"], !runs); show(f["guide-go"], false);
    R.text(f["guide-title"], runs ? w[t.step] : w.title); R.text(f["guide-end"], runs ? words.stop : words.close);
    R.text(f["guide-say"], runs && t.say || w.choose);
    clock(runs ? q.left : null, q.of);
    if (runs) return;
    Object.keys(tries).forEach(function (name) { show(tries[name].b, steps.indexOf(name) >= 0); });
    steps.forEach(function (name) {
      var s = tries[name] = tries[name] || step(name), d = (Array.isArray(t.done) ? t.done : []).filter(function (d) { return Array.isArray(d) && d[0] === name; })[0];
      R.text(s.said, d ? w.right.replace("{r}", d[1]).replace("{n}", d[2]) : w.takes[name] || "");
      s.b.disabled = busy; s.b.classList.toggle("is-next", name === (t.next || "alone"));
    });
    R.text(f["test-total"], Array.isArray(t.total) ? w.total.replace("{r}", t.total[0]).replace("{n}", t.total[1]) : "");
  }
  function draw() {
    show(f.guide, open);
    if (open === "round") drawRound(); else if (open === "teach") drawTeach(); else if (open === "test") drawTest();
  }

  R.part("motion", {
    init: function (section) {
      el = section;
      R.each(el.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.guide) { el = null; return; }
      words = JSON.parse(f.top.dataset.words).guide;
      f.look.disabled = false; f.look.addEventListener("click", function () { set("round"); }); el.addEventListener("look-open", function () { set("round"); });
      f.teach.disabled = false; f.teach.addEventListener("click", function () { set("teach"); });
      R.each([f.test, f["exact-test"]].filter(Boolean), function (b) { b.disabled = false; b.addEventListener("click", function () { set("test"); }); });
      f["guide-end"].addEventListener("click", close);
      f["guide-go"].addEventListener("click", function () { ask("round"); });
      f["numbers-more"].addEventListener("click", function () { most = 6; draw(); });
      el.addEventListener("walk", function () { if (open) set(""); }); el.addEventListener("view", lies);
      f.forget.addEventListener("click", function () {
        var sure = words.teach.sure;
        window.RadarRooms.question({ at: f["guide-asks"], title: sure[0], say: sure[1], gone: true, from: f.forget, buttons: [[sure[2], function () { ask("teach_forget"); }, "danger"], [sure[3]]] });
      });
    },
    view: function (view) {
      if (!el) return;
      v = view;
      if (["begins", "still", "moving", "unsure", "paused"].indexOf(v.now) < 0) { set(""); return; }
      var r = round(), t = teach(), x = test();
      if (!r) closed.round = false;
      if (!t) closed.teach = false;
      if (!x || !testing(x)) closed.test = false;
      /* begun at the panel or on another phone: this page follows */
      if (!open && r && !closed.round && turns(r)) set("round");
      else if (!open && t && !closed.teach && teaching(t)) set("teach");
      else if (!open && x && !closed.test && testing(x)) set("test");
      draw();
    },
    pulse: function (p) { if (!el) return; quick = p; if (open) draw(); }
  });
})();
