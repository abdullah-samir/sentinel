/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   Jamming alarm on the Radio page. templates/radio/jam.html has drawn it already; this keeps
   every place marked data-jam up to date and makes the button "Look now", which could do
   nothing without a script. The sentences come ready-made from the box. Only what differs is
   touched, so nothing flickers, the keyboard keeps its place, and a new headline is read out
   once. */
(function () {
  "use strict";
  var R = window.Radio;
  if (!R) return;
  var at = {}, now = {};                 /* the places of the section; the view that is shown */
  var button = null, hint = null, pressed = false;    /* pressed: until the box itself says that it looks */
  var byHand = false;                    /* somebody has opened or closed the list of signs */

  function show(el, yes) { if (el.hidden === yes) el.hidden = !yes; }
  function cls(el, name) { if (el.className !== name) el.className = name; }

  /* As many rows as there are items; rows that stay are only written anew. */
  function rows(list, items, make, write) {
    while (list.children.length > items.length) list.removeChild(list.lastElementChild);
    items.forEach(function (item, i) {
      write(list.children[i] || list.appendChild(make()), item);
    });
  }
  function step() { return R.make("li"); }
  function sign() {
    var li = R.make("li");
    li.appendChild(R.make("b")); li.appendChild(R.make("span", "pill")); li.appendChild(R.make("span"));
    return li;
  }
  function writeSign(li, s) {
    var pill = li.children[1], text = s.text || "", about = s.about || "";
    R.text(li.children[0], s.name);
    cls(pill, "pill" + (s.bad ? " jam-odd" : "")); show(pill, !!s.word); R.text(pill, s.word);
    if (text.toLowerCase().indexOf(about.toLowerCase()) >= 0) about = "";     /* said already */
    R.text(li.children[2], [text, s.usual, about].filter(Boolean).join(" "));
  }

  function drawButton() {
    var busy = pressed || now.checking === true;
    if (!button) return;
    show(at.acts, now.can_look === true);
    R.text(button, busy ? "Looking" : "Look now");
    R.text(hint, !busy && now.looked || "Takes about 15 seconds. It only listens.");
    /* not "disabled": the keyboard would lose its place */
    if (button.getAttribute("aria-disabled") !== String(busy)) button.setAttribute("aria-disabled", String(busy));
  }
  function press() {
    if (pressed || now.checking === true) return;
    pressed = true;
    drawButton();
    R.ask("jam", "check").then(function (a) {
      function free() { pressed = false; drawButton(); }
      if (a.ok) setTimeout(free, 3000); else free();        /* the next view comes within a second */
    });
  }

  function viewFar(f, there) {
    var signs = f.signs || [], todo = f.todo || [];
    show(at.far, there); show(at.only24, !there); show(at.both, there);
    show(at.farline, !f.headed);
    cls(at.fardot, "r-dot lv-" + (f.level || "none"));
    R.text(at.farhead, f.headline);
    R.text(at.farwhy, f.why);
    show(at.fartodo, todo.length > 0);
    rows(at.fartodo, todo, step, R.text);
    show(at.farhears, signs.length > 0);
    R.text(at.farsummary, f.summary);
    rows(at.farsigns, signs, sign, writeSign);
    show(at.farlast, !!f.last);
    R.text(at.farlast, f.last);
  }

  R.part("jam", {
    init: function (el) {
      R.each(el.querySelectorAll("[data-jam]"), function (place) { at[place.dataset.jam] = place; });
      at.hears.querySelector("summary").addEventListener("click", function () { byHand = true; });
      if (R.readonly || !at.acts) return;
      button = R.make("button", "btn");
      button.type = "button";
      button.addEventListener("click", press);
      at.acts.appendChild(button);
      hint = at.acts.appendChild(R.make("span"));
      hint.setAttribute("role", "status");          /* the answer is read out */
      drawButton();
    },
    view: function (v) {
      if (!v.state) return;              /* nothing is known yet: what the server wrote stays */
      var signs = v.signs || [], todo = v.todo || [], learning = v.state === "learning";
      var last = (v.last_alarm || {}).text, open = learning || signs.some(function (s) { return s.bad; });
      now = v;
      cls(at.now, "jam-now" + (v.level === "bad" ? " banner err" : v.level === "warn" ? " banner warn" : ""));
      cls(at.dot, "r-dot lv-" + v.level);
      R.text(at.headline, v.headline);
      R.text(at.why, v.why);
      show(at.bar, learning);
      var width = (learning ? Math.min(100, Math.floor(100 * (v.learned_h || 0) / (v.need_h || 1))) : 0) + "%";
      if (at.bar.firstElementChild.style.width !== width) at.bar.firstElementChild.style.width = width;
      show(at.todo, todo.length > 0);
      rows(at.todo, todo, step, R.text);
      show(at.air, v.state === "ok" && v.verdict === "strong" && !!document.getElementById("radio-air"));
      if (at.itself) show(at.itself, !!(v.can_look && (learning || v.state === "unavailable" || v.verdict)));
      drawButton();
      show(at.hears, signs.length > 0);
      R.text(at.summary, v.summary);
      rows(at.signs, signs, sign, writeSign);
      if (!byHand && at.hears.open !== open) at.hears.open = open;
      show(at.missing, !!v.not_measured);
      R.text(at.missing, v.not_measured);
      show(at.last, !!last);
      R.text(at.last, last ? "Last alarm: " + last : "");
      show(at.limits, v.state === "ok" || learning);
      viewFar(v.far || {}, !!v.far);
    }
  });
})();
