/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   Reach test: keeps the section of templates/radio/reach.html up to date and passes on what is
   pressed. The template has every element already (data-rt); here they are only filled and shown,
   so a word that stays the same is not touched, and nothing flickers or loses the focus.

   Losing the box is an ordinary step of a walk. While a test runs the box sends its quick values
   all the time; when they stop, the page says so and its buttons rest until it hears from the box
   again. Buttons rest with aria-disabled and not with disabled: that would take the focus away
   from "Measure here", and a person who walks wants to press the same key again. */
(function () {
  "use strict";
  if (!window.Radio) return;
  var SILENT_MS = 3500, CHIPS = 9;
  var el, view = {}, part = {};                  /* part: the elements, by their data-rt */
  var past = null;                               /* an earlier test in place of the newest */
  var left = null, heard = 0, lost = false;      /* seconds; when the box last said something */
  var busy = "", busyTimer = null;               /* the verb that is on its way */
  var saving = false;                            /* a typed name goes first, then the verb */
  var typed = false, nameOf = "", chipsOf = "", waiting = "";    /* "test:spot" */
  var text = Radio.text;

  function show(node, yes) { if (node && node.hidden === !!yes) node.hidden = !yes; }
  function find(node, what) { return node.querySelector(what); }
  function sentence(words) { return words && words.charAt(0).toUpperCase() + words.slice(1) + "."; }
  function copy(name) {
    var node = part[name].content.firstElementChild.cloneNode(true);
    Radio.each(node.querySelectorAll("button"), function (b) { b.disabled = false; });
    return node;
  }
  function spots() { return view.running ? view.running.spots : []; }
  function present() { return spots()[spots().length - 1] || null; }     /* the spot of the card */
  function listens() { var s = present(); return !!s && s.state === "listening"; }
  function result() { return view.running ? null : past || view.last || null; }
  function test() { return view.running || result(); }
  function name(s) { return s.label || "Spot " + s.n; }
  function onlyBig(s) { return !!s && s.only === "big"; }
  function big(s) {
    return s.big && (onlyBig(s) ? "Only the big antenna: " : "Big antenna: ") + s.big;
  }
  function five(s) { return s.five ? "5 GHz: " + s.five : ""; }

  /* --- the left side -------------------------------------------------------------- */
  function drawRest() {
    var t = result(), start = view.start || {};
    show(part.rest, !view.running && !!view.start);
    text(part.headline, t ? t.headline : view.headline);
    text(part.advice, t ? t.advice : "Carry the box from spot to spot and measure at each one. " +
      "Turn round once, slowly, while it listens.");
    if (Radio.readonly) return;
    show(part.newest, !!past);
    show(part.again, !!t);
    Radio.each(part.rest.querySelectorAll(".rt-start .btn"), function (b) {
      b.classList.toggle("primary", !t);
    });
    text(part.refused, start.why);
    show(part.refused, !start.ok && !!start.why && start.why !== view.why);
  }
  function drawWalk() {
    var run = view.running, s = present(), on = listens();
    show(part.walk, !!run);
    if (!run) return;
    part.card.className = "rt-now t-" + (on ? "live" : s ? s.tone : "plain");
    text(part.which, s ? "Spot " + s.n : run.outside ? "Outside" : "Inside");
    text(part.label, s ? s.label : "");
    text(part.word, on ? "Turn round slowly" : s ? s.word : "Ready");
    show(part.bars, !!s && !on && s.state !== "failed");
    Radio.each(part.bars.children, function (bar, i) {
      bar.classList.toggle("on", !!s && i < s.bars);
    });
    text(part.about, on || onlyBig(s) ? "" : s ? s.why || sentence(s.about) :
      run.outside ? "Begin at your door." : "Begin at the router.");
    text(part.big, s ? big(s) : "");
    show(part.big, !!s && !!s.big);
    text(part.five, s ? five(s) : "");
    show(part.five, !!s && !!s.five);
    drawSeconds();
    text(part.blocked, run.blocked);
    show(part.blocked, !!run.blocked && run.blocked !== view.why && !(s && s.why === run.blocked));
    text(part.note, run.note);
    show(part.note, !!run.note);
    text(part.nofive, run.no_five);
    show(part.nofive, !!run.no_five);
    if (Radio.readonly) return;
    text(part.measureword, on ? "Listening" : busy === "spot" ? "One moment" : "Measure here");
    text(part.undo, s ? "Remove spot " + s.n : "");
    show(part.finish, !!s); show(part.undo, !!s); show(part.cancel, !s);
    drawName(run, s);
  }
  function drawSeconds() {
    var s = present(), on = listens(), takes = view.running && view.running.takes || 6;
    var now = left === null ? takes : left;
    text(part.aside, !on ? s ? s.strength : "" : now ? now + " s" : "One moment");
    show(part.progress, on);
    part.progress.firstElementChild.style.width =
      Math.max(0, Math.min(100, Math.round((takes - now) / takes * 100))) + "%";
  }
  /* What somebody is typing stays, also when the box sends something new. */
  function drawName(run, s) {
    show(part.name, !!s && s.state !== "failed");
    if (!s) return;
    var of = run.id + ":" + s.n;
    if (of !== nameOf) { nameOf = of; typed = false; }
    if (!typed && part.input.value !== s.label) part.input.value = s.label;
    text(part.nameof, "Name of spot " + s.n);
    /* The ready names stay as they are for this spot: the box leaves out those that are taken,
       and the one that was just pressed must not vanish under the finger. */
    if (of !== chipsOf) {
      chipsOf = of;
      Radio.each(part.chips.querySelectorAll('[data-do="chip"]'), function (b) { b.remove(); });
      (run.names || []).forEach(function (word) {
        var b = Radio.make("button", "chip-btn", word);
        b.type = "button"; b.dataset.do = "chip";
        part.chips.insertBefore(b, part.more);
      });
      allNames(false);
    }
    Radio.each(part.chips.querySelectorAll('[data-do="chip"]'), function (b) {
      var sel = b.textContent === s.label;
      b.classList.toggle("sel", sel);
      b.setAttribute("aria-pressed", sel ? "true" : "false");
    });
  }
  function allNames(yes) {
    part.chips.classList.toggle("all", yes);
    part.more.setAttribute("aria-expanded", yes ? "true" : "false");
    text(part.more, yes ? "Fewer names" : "More names");
    show(part.more, part.chips.children.length - 1 > CHIPS);
  }

  /* --- the right side ------------------------------------------------------------- */
  function rows(list, count, make) {             /* as many rows as needed, the old ones stay */
    while (list.children.length > count) list.removeChild(list.lastElementChild);
    while (list.children.length < count) list.appendChild(make());
  }
  function hour(at) {
    return new Date(at * 1000).toLocaleTimeString(undefined,
                                                  { hour: "2-digit", minute: "2-digit" });
  }
  function drawList() {
    var t = test(), of = String(t && t.id);
    var all = (t ? t.spots : []).filter(function (s) { return s.state !== "listening"; });
    if (part.list.dataset.of !== of) {           /* another test: an open field is not its own */
      if (part.list.dataset.of) Radio.clear(part.list);
      part.list.dataset.of = of;
    }
    show(part.result, all.length > 0);
    part.grid.classList.toggle("one", !view.running && !all.length);
    rows(part.list, all.length, function () { return copy("row"); });
    all.forEach(function (s, i) {
      var li = part.list.children[i], nm = find(li, ".nm");
      li.className = "t-" + s.tone;
      li.dataset.n = s.n;
      text(find(li, ".n"), s.n);
      text(nm.firstElementChild, name(s));
      if (!Radio.readonly) {
        nm.setAttribute("aria-label", name(s) + ": change the name of spot " + s.n);
      }
      find(li, ".bar i").style.width =
        (s.signal === null ? 0 : Math.max(4, Math.min(100, (s.signal + 95) * 2))) + "%";
      text(find(li, ".w"), s.word);
      text(find(li, ".db"), s.strength);
      text(find(li, ".big"), big(s));
      show(find(li, ".big"), !!s.big);
      text(find(li, ".five"), five(s));
      show(find(li, ".five"), !!s.five);
    });
    if (!t) return;
    text(part.when, (t.outside ? "Outside" : "Inside") + (view.running ?
      ", since " + Radio.clock(t.began) : ", " + Radio.clock(t.at) + " to " + hour(t.end)));
    text(find(part.network, "bdi"), t.network);
    show(part.network, !!t.network);
    var notes = view.running ? [] : t.notes || [];
    rows(part.notes, notes.length, function () { return Radio.make("p", "r-note rt-print"); });
    notes.forEach(function (line, i) { text(part.notes.children[i], line); });
    show(part.drop, !view.running);
  }
  function drawOlder() {
    var all = view.tests || [];
    show(part.older, all.length > 0);
    text(part.oldercount, "Earlier tests (" + all.length + ")");
    rows(part.tests, all.length, function () { return copy("oldrow"); });
    all.forEach(function (t, i) {
      var li = part.tests.children[i];
      li.dataset.id = t.id;
      text(find(li, ".at"), Radio.clock(t.at));
      text(find(li, ".what"), (t.outside ? "Outside. " : "Inside. ") + t.headline);
      var b = find(li, '[data-do="show"]');
      if (b) show(b, !view.running);                /* during a walk its place is taken */
    });
  }

  /* --- everything ------------------------------------------------------------------- */
  function allowed(verb) {
    if (lost) return verb === "more" || verb === "close";
    if (verb === "inside" || verb === "outside") return !busy && !!(view.start || {}).ok;
    if (verb === "spot") return !busy && !listens() && !(view.running || {}).blocked;
    if (verb === "finish") return !busy && !listens();
    return !busy || verb !== "undo" && verb !== "cancel";
  }
  function drawButtons() {
    Radio.each(el.querySelectorAll("button"), function (b) {
      var rest = allowed(b.dataset.do) ? null : "true";
      if (b.getAttribute("aria-disabled") === rest) return;
      if (rest) b.setAttribute("aria-disabled", rest); else b.removeAttribute("aria-disabled");
    });
  }
  function draw() {
    var had = document.activeElement, ours = had && el.contains(had);
    drawRest(); drawWalk(); drawList(); drawOlder(); drawButtons();
    show(part.lost, lost);
    if (ours && (!el.contains(had) || !had.getClientRects().length)) {       /* it is gone */
      (view.running && part.measure || part.headline).focus();
    }
  }
  /* The word is said once, for those who cannot see it; the seconds are not. */
  function announce() {
    var run = view.running, s = present();
    var of = run && s && run.id + ":" + s.n;
    if (listens()) {
      if (waiting !== of) { waiting = of; left = null; text(part.ear, ""); }
      return;
    }
    if (waiting && waiting === of) {
      text(part.ear, "Spot " + s.n + (s.label ? ", " + s.label : "") + ": " + s.word.toLowerCase());
    }
    waiting = "";
  }
  function seen() {                              /* does somebody look at this section now? */
    var r = el.getBoundingClientRect();
    return !document.hidden && r.bottom > 0 && r.top < window.innerHeight;
  }
  function check() {                             /* the box sends only what is looked at */
    if (!view.running || !seen()) heard = Date.now();
    var now = !!view.running && Date.now() - heard > SILENT_MS;
    if (now !== lost) { lost = now; draw(); }
  }

  /* --- pressing ------------------------------------------------------------------------ */
  function ready() { clearTimeout(busyTimer); busy = ""; }
  /* One of the verbs that change the walk. The buttons rest until the new state is here. */
  function walk(verb, args) {
    busy = verb; draw();
    return Radio.ask("reach", verb, args || {}, true).then(function (a) {
      clearTimeout(busyTimer);
      busyTimer = setTimeout(function () { ready(); draw(); }, a.ok ? 1500 : 0);
      if (a.words && (!a.ok || verb !== "finish")) {        /* the result says it itself */
        Radio.tell(view.running && a.lost ?
          "The box did not answer. Press OK on the box instead." : a.words, a.ok);
      }
      return a;
    });
  }
  function rename(id, n, label) {
    return Radio.ask("reach", "rename", { id: id, n: n, label: label });
  }
  function saveName(label) {
    var run = view.running, s = present();
    if (!run || !s) return Promise.resolve();
    return rename(run.id, s.n, label).then(function (a) {
      if (!a.ok) return;
      if (nameOf === run.id + ":" + s.n) typed = false;
      setTimeout(draw, 800);                     /* by then it has sent the name as it keeps it */
    });
  }
  function measure() {
    var count = spots().length;
    saving = typed;                              /* what was typed and not saved is not lost */
    busy = "spot"; draw();
    (typed ? saveName(part.input.value) : Promise.resolve()).then(function () {
      saving = false;
      walk("spot", { after: count });            /* so that a press that comes late is refused */
    });
  }
  function fetchPast(id) {
    return Radio.ask("reach", "show", { id: id }).then(function (a) {
      if (a.ok && !view.running) { past = a.data; draw(); }
    });
  }
  function drop(id) {
    if (!window.confirm("Delete this test? It cannot be brought back.")) return;
    Radio.ask("reach", "delete", { id: id }).then(function (a) {
      if (a.ok && past && past.id === id) { past = null; draw(); }
    });
  }
  function closeEdit(form) {
    var li = form.parentNode;
    form.remove();
    find(li, ".nm").focus();
  }
  function openEdit(li) {
    var form = find(li, ".rt-edit"), t = test(), n = Number(li.dataset.n);
    if (form) { closeEdit(form); return; }
    Radio.each(part.list.querySelectorAll(".rt-edit"), function (other) { other.remove(); });
    form = copy("edit");
    var input = find(form, "input");
    input.value = (t.spots[n - 1] || {}).label || "";
    input.setAttribute("aria-label", "Name of spot " + n);
    li.appendChild(form);
    input.focus(); input.select();
  }
  function saveEdit(form) {
    var t = test(), n = Number(form.parentNode.dataset.n);
    rename(t.id, n, find(form, "input").value).then(function (a) {
      if (!a.ok) return;
      if (form.isConnected) closeEdit(form);
      if (past && past.id === t.id) fetchPast(t.id);         /* only the newest comes by itself */
    });
  }
  var presses = {
    inside: function () { walk("begin", { outside: false }); },
    outside: function () { walk("begin", { outside: true }); },
    spot: measure,
    finish: function () { walk("finish"); },
    undo: function () { walk("undo"); },
    cancel: function () { walk("cancel"); },
    chip: function (b) { typed = false; saveName(b.textContent); },
    more: function () { allNames(!part.chips.classList.contains("all")); },
    edit: function (b) { openEdit(b.closest("li")); },
    close: function (b) { closeEdit(b.closest("form")); },
    newest: function () { past = null; draw(); part.headline.focus(); },
    show: function (b) {
      fetchPast(Number(b.closest("li").dataset.id)).then(function () { part.headline.focus(); });
    },
    "delete": function (b) {
      var li = b.closest("[data-id]");
      drop(li ? Number(li.dataset.id) : result().id);
    }
  };

  Radio.part("reach", {
    init: function (section, first) {
      el = section; view = first; heard = Date.now();
      Radio.each(el.querySelectorAll("[data-rt]"), function (node) {
        part[node.dataset.rt] = node;
      });
      part.more = find(el, '[data-do="more"]');
      Radio.each(el.querySelectorAll("button, input"), function (node) { node.disabled = false; });
      el.addEventListener("click", function (e) {
        var b = e.target.closest("button[data-do]");
        if (b && b.getAttribute("aria-disabled") !== "true") presses[b.dataset.do](b);
      });
      el.addEventListener("submit", function (e) {
        e.preventDefault();
        if (lost) return;
        if (e.target === part.name) saveName(part.input.value); else saveEdit(e.target);
      });
      el.addEventListener("input", function (e) { if (e.target === part.input) typed = true; });
      el.addEventListener("keydown", function (e) {
        var form = e.key === "Escape" && e.target.closest(".rt-edit");
        if (form) closeEdit(form);
      });
      setInterval(check, 1000);
    },
    view: function (v) {
      var newest = (view.last || {}).id;
      if (lost) saving = false;
      view = v; heard = Date.now(); lost = false;
      if (!saving) ready();
      if (past && (v.running || (v.last || {}).id !== newest ||
          !(v.tests || []).some(function (t) { return t.id === past.id; }))) past = null;
      announce();
      draw();
    },
    pulse: function (p) {
      if (!p) { check(); return; }
      heard = Date.now();
      if (lost) {                                /* do not wait for an answer from before */
        lost = saving = false; ready(); draw();
      }
      if (typeof p.left === "number") left = p.left;
      if (view.running) drawSeconds();
    }
  });
})();
