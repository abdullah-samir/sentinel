/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The pictures of the movement radar on the page: which one is shown, how large, and what a finger or
   a mouse does with it. They are drawn by motion_sonar.js, motion_room.js and motion_waves.js, only
   while they are on the screen; the picture "Last hour" is made by motion_list.js. */
(function () {
  "use strict";
  var R = window.Radio, D = window.MotionDraw, S = window.MotionScene;
  var RUNS = ["begins", "still", "moving", "unsure", "paused"];
  if (!R || !D || !S) return;                    /* then there are the words and the curves */
  var el, f = {}, words, v = {}, live = false, tab = "sonar", at = "", seen = true, stood = "", scene, stage, made = {}, wake, room, picked = null, drag = null;

  function show(e, yes) { if (e) e.hidden = !yes; }
  function runs() { return RUNS.indexOf(v.now) >= 0; }
  function turning() { return el.dataset.guide === "round" || !!v.round && ["ready", "first", "second"].indexOf(v.round.step) >= 0; }
  function name() { return turning() ? "sonar" : tab; }
  function picture() {
    var n = name();
    if (!made[n] && D.pictures[n]) made[n] = D.pictures[n](stage, scene);
    return made[n] || null;
  }
  function wanted() { return runs() && !f.stage.hidden && seen; }
  /* Whether it is on the screen says the browser, once; asking it for every picture costs much */
  function watch() {
    if (window.IntersectionObserver) new window.IntersectionObserver(function (all) { seen = all[all.length - 1].isIntersecting; wake(); }).observe(f.stage);
    else window.addEventListener("scroll", function () { seen = D.inView(f.canvas); wake(); }, { passive: true });
  }

  /* --- one picture ------------------------------------------------------------------------------ */
  function fit(p) {
    var wide = room.of(f.stage), high;
    if (wide < 120) return false;
    high = p.shape(wide, el.contains(document.fullscreenElement) ? window.innerHeight - 190 : 1e4);
    if (stage.fit(wide, high) || at !== name()) { at = name(); p.place(); }
    return true;
  }
  var draw = D.thrift(function (t) {
    var p = picture();
    if (!p || !fit(p)) return;
    scene.step(t); p.draw(t);
  }, function () { stage.most = 1; });

  /* --- which one --------------------------------------------------------------------------------- */
  function choose(n) {
    tab = n; pick(null);
    R.each(f.tabs.querySelectorAll("[data-tab]"), function (b) { b.setAttribute("aria-pressed", String(b.dataset.tab === n)); });
    below(); wake();
  }
  function below() {                             /* what stands under it */
    var n = name(), hour = n === "hour", shapes = !!(n === "waves" && live && live.shape), now = [n, shapes, live && live.now, turning(), f.word.textContent].join();
    if (now === stood) return;                   /* a pulse comes ten times a second */
    stood = now;
    show(f.stage, !hour);
    if (f.hours.hidden === hour) { show(f.hours, hour); el.dispatchEvent(new CustomEvent("hours")); }
 show(f.key, !hour && n !== "waves" && !turning());
    R.text(f.caption, words.caption[turning() ? "round" : n === "waves" && !shapes ? "lanes" : n]);
    f.stage.classList.toggle("is-old", !live || live.now === "paused");
    var wait = !live ? words.stage.reading : live.now === "paused" ? words.stage.paused : live.now === "begins" ? words.stage.begins : "";
    show(f.chip, wait && !turning()); R.text(f.chip, wait);
    var said = [words.look[n] || "", f.word.textContent, v.where || ""].filter(Boolean).join(". ");
    if (f.canvas.getAttribute("aria-label") !== said) f.canvas.setAttribute("aria-label", said);
    /* unless the box says the same already */
    var turn = runs() && v.looked !== true && String(v.hint).indexOf("Look round") < 0 && scene.points.length > 0 && !turning() && (n === "sonar" || n === "room");
    show(f.unturned, turn); R.text(f["unturned-words"], v.beside === true ? words.beside : words.unturned);
  }

  /* --- a device under the finger -------------------------------------------------------------------- */
  function kindOf(p) { return p.kind === "light" ? words.kind.light : (words.kind[p.kind] || "") + (p.ring ? ", " + words.ring[p.ring] : ""); }
  function pick(p) {
    picked = p;
    Object.keys(made).forEach(function (n) { made[n].pick(p); });
    show(f.card, p);
    f.canvas.style.touchAction = p && picture() && picture().corrects ? "none" : "pan-y";
    if (p) card();
    if (wake) wake();
  }
  function card() {
    var p = picked, now = p.share === null || p.share === undefined ? words.device.none : p.share > D.LIMIT ? words.device.disturbed : words.device.calm;
    R.text(f["card-name"], p.name || words.kind.light);
    R.text(f["card-about"], kindOf(p) + ". " + (p.carried ? words.device.carried : now) + (p.known || p.kind === "light" ? "" : " " + words.device.unknown));
    show(f["card-drag"], picture() && picture().corrects);
    show(f["card-off"], p.kind !== "router");
  }
  function spot(e) { var r = f.canvas.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; }
  function down(e) {
    var p = picture(), s = spot(e), hit = p && p.at && p.at(s[0], s[1]);
    if (!p || e.button > 0) return;
    drag = { x: s[0], y: s[1], from: s, hit: hit, far: false, can: !!hit && !!p.corrects && (e.pointerType === "mouse" || hit === picked) };
    if (f.canvas.setPointerCapture && (drag.can || p.turn)) try { f.canvas.setPointerCapture(e.pointerId); } catch (x) { /* it has gone already */ }
  }
  function move(e) {
    var p = picture(), s = spot(e), to;
    if (!p) return;
    if (!drag) {
      if (e.pointerType === "mouse" && p.at) f.canvas.style.cursor = p.at(s[0], s[1]) ? "pointer" : p.turn ? "grab" : "default";
      return;
    }
    if (Math.abs(s[0] - drag.from[0]) + Math.abs(s[1] - drag.from[1]) > 8) drag.far = true;
    if (!drag.far) return;
    if (p.turn && !drag.can) { p.turn(s[0] - drag.x, s[1] - drag.y); f.canvas.style.cursor = "grabbing"; }
    if (drag.can) { to = p.back(s[0], s[1]); drag.hit.held = true; drag.hit.x = to[0]; drag.hit.y = to[1]; f.canvas.style.cursor = "grabbing"; }
    drag.x = s[0]; drag.y = s[1]; wake();
  }
  function up(e) {
    var d = drag, q = d && d.hit;
    drag = null;
    if (!d) return;
    if (d.can && d.far) {
      q.goal = [q.x, q.y];
      if (e.type === "pointerup") R.ask("motion", "put", { key: q.key, x: Math.round(1000 * q.x) / 1000, y: Math.round(1000 * q.y) / 1000 });
      setTimeout(function () { q.held = false; }, 3000);                    /* until the box has said so itself */
      pick(null);
    } else if (!d.far) pick(q && q !== picked ? q : null);
  }

  /* --- large: nothing but the radar, for a projector ------------------------------------------------- */
  function large() {
    if (document.fullscreenElement) document.exitFullscreen();
    else if (f.top.requestFullscreen) f.top.requestFullscreen().catch(function () { /* the browser does not want to */ });
  }

  R.part("motion", {
    init: function (section) {
      el = section;
      R.each(el.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.canvas || !f.canvas.getContext) { el = null; return; }
      words = JSON.parse(f.top.dataset.words);
      stage = D.stage(f.canvas); scene = S();
      room = D.widths(function () { wake(); }); room.watch(f.stage);
      wake = D.loop(draw, wanted);
      show(f.pictures, true); f.top.classList.add("with-pictures");
      R.each(f.tabs.querySelectorAll("[data-tab]"), function (b) { b.addEventListener("click", function () { choose(b.dataset.tab); }); });
      f.canvas.addEventListener("pointerdown", down); f.canvas.addEventListener("pointermove", move);
      f.canvas.addEventListener("pointerup", up); f.canvas.addEventListener("pointercancel", up);
      f["card-close"].addEventListener("click", function () { pick(null); });
      f["card-off"].addEventListener("click", function () { if (picked) R.ask("motion", "device", { key: picked.key, on: false }); pick(null); });
      show(f.large, !!f.top.requestFullscreen); f.large.addEventListener("click", large);
      if (D.less.addEventListener) D.less.addEventListener("change", function () { wake(); });
      el.addEventListener("guide", function () { below(); wake(); });       /* motion_guide.js opened or closed one */
      watch();
      choose("sonar");
    },
    view: function (view) {
      if (!el) return;
      v = view; scene.view(v);
      if (!runs()) { live = false; scene.forget(); pick(null); }
      if (picked && scene.points.indexOf(picked) < 0) pick(null);
      stood = "";
      below(); wake();
    },
    pulse: function (p) {
      if (!el) return;
      live = p && RUNS.indexOf(p.now) >= 0 ? p : false;
      var t = performance.now();
      if (live) scene.pulse(p, t); else scene.forget();
      picture();                                 /* the one that is shown is there from now on */
      Object.keys(made).forEach(function (n) { if (made[n].pulse) made[n].pulse(live || null, t); });
      if (picked) card();
      below(); wake();
    }
  });
})();
