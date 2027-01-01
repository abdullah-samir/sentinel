/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The ONE question of the box on the page Radar (`question` in the view): which one, and when, the box decides. What it opens
   (`opens`: the walk, the plan, the room of the box, "Look round") is opened here; every other answer goes to the box. "Not now"
   puts it away for a month, and the box keeps that, so another browser is not asked either.

   It is not shown while a card, editing or a step by step dialogue is open, nor while an open view of the drawer asks the same.
   After "Choose" the strip says what to do: the next tap on a room of the plan is the answer. */
(function () {
  "use strict";
  var R = window.Radio, H = window.RadarHome;
  if (!R || !H) return;
  /* where the drawer has the same question or what answers it */
  var THERE = { home: ["rooms"], "box-room": ["rooms"], draft: ["rooms", "setup"], walk: ["rooms", "setup"], look: ["setup"], one: ["devices"], two: ["devices"] };
  var el = null, f = {}, words, v = {}, picks = false, busy = "", shown = "";              /* busy: the question that is being answered */

  function word(x) { return typeof x === "string" ? x : ""; }
  function show(e, yes) { if (e && e.hidden === !!yes) e.hidden = !yes; }
  function now() { var q = v.question; return q && typeof q === "object" && word(q.id) && word(q.say) ? q : null; }
  function there(q) { return (THERE[q.id.split(":")[0]] || []).indexOf(el.dataset.view) >= 0; }

  function draw() {
    var q = now(), part, on;
    if (!el) return;
    if (picks && !(q && q.id === "box-room")) pick(false);                        /* answered somewhere else */
    on = !!q && q.id !== busy && el.dataset.mode !== "edit" && !el.dataset.guide && !there(q);
    show(f.ask, on); el.classList.toggle("has-ask", on);
    if (!on) { shown = ""; return; }
    part = picks ? [words.pick, ""] : H.halves(q.say);
    if (shown === q.id + picks + q.say) { if (f.said && !f.said.hidden) above(); return; }
    shown = q.id + picks + q.say; f.ask.dataset.ask = q.id;
    R.text(f["ask-say"], part[0]); R.text(f["ask-then"], part[1]); show(f["ask-then"], part[1]);
    R.text(f["ask-yes"], word(q.yes)); show(f["ask-yes"], !picks && word(q.yes)); R.text(f["ask-no"], picks ? words.cancel : word(q.no)); show(f["ask-no"], picks || word(q.no));
    above();
  }
  /* On a phone a message stands above the question, wherever that is: below it there may be free room. 76: the 84 of radar-house.css less a gap of 8 */
  function above() {
    var at = f.ask.getBoundingClientRect();
    if (f.said && at.height) f.said.style.setProperty("--ask-h", Math.max(0, Math.round(window.innerHeight - at.top - 76)) + "px");          /* no height: a card lies there instead */
  }
  function answer(q, yes) {
    var again = function () { answer(q, yes); };
    busy = q.id; draw();
    R.ask("motion", "answer", { id: q.id, yes: yes }, true).then(function (a) {
      busy = a.ok ? q.id : "";                   /* until the view has another one; it is there again when the box still asks after that */
      if (a.ok) setTimeout(function () { if (busy === q.id) { busy = ""; draw(); } }, 4000);
      if (a.ok) H.say(a.words || (!yes && word(q.no) === "Not now" ? words.later : ""), a.data.n ? function () { H.order("one_undo", { n: a.data.n }); } : null);          /* two entries became one, or never will: that can be taken back */ else if (a.data.ask) devices(q.id); else H.say(a.words, a.lost || /could not be saved/i.test(a.words) ? again : null, a.lost || /could not be saved/i.test(a.words));
      draw();
    });
  }

  function devices(id) {                         /* two entries in two rooms, or two boxes: the view Devices asks which one counts */
    var b = f.rail.querySelector('[data-open="devices"]');
    if (b && el.dataset.view !== "devices") b.click();
    el.dispatchEvent(new CustomEvent("alike", { detail: id }));
  }

  /* --- "In which room does this box stand?": the plan is the list; without one the dialogue "Which room?" asks ------------- */
  function pick(yes) {
    if (picks === yes) return;
    picks = yes; H.house.pick(yes ? chosen : null);
    if (yes) window.RadarSteps.over("pick", function () { pick(false); draw(); }); else window.RadarSteps.done("pick");
    draw();
  }
  function chosen(id) { pick(false); H.order("box_room", { id: id, carried: false }); busy = "box-room"; draw(); setTimeout(function () { busy = ""; draw(); }, 4000); }
  function open(q) {
    if (q.opens === "walk") el.dispatchEvent(new CustomEvent("walk-open"));
    else if (q.opens === "look") el.dispatchEvent(new CustomEvent("look-open"));
    else if (q.opens === "plan") H.house.edit("");
    else if (el.dataset.tab === "plan" && H.house && H.plan && Object.keys(H.plan.rooms).length > 1) pick(true);
    else el.dispatchEvent(new CustomEvent("room", { detail: { key: "box", name: words.box } }));
  }

  R.part("motion", {
    init: function (section) {
      R.each(section.querySelectorAll("[data-mo]"), function (e) { if (/^(ask|ask-.*|house-top|rail|said)$/.test(e.dataset.mo)) f[e.dataset.mo] = e; });
      if (!f.ask) return;
      el = section; words = JSON.parse(f["house-top"].dataset.words).ask;
      f["ask-yes"].addEventListener("click", function () { var q = now(); if (!q) return; if (q.opens) open(q); else answer(q, true); });
      f["ask-no"].addEventListener("click", function () { var q = now(); if (picks) pick(false); else if (q) answer(q, false); });
      ["view", "guide", "mode"].forEach(function (w) { el.addEventListener(w, draw); }); el.addEventListener("tab", function () { if (picks) pick(false); });
    },
    view: function (view) { if (!el) return; v = view; if (busy && !(now() && now().id === busy)) busy = ""; draw(); }
  });
})();
