/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The large picture on the page Radar: which one is shown, how large, what a finger or a mouse does with
   it, and the three sentences of the first visit. disc.js draws the Sonar, also from the side, waves.js the waves;
   only while they are on the screen. Off, the empty disc stands still behind the words. While it is paused,
   for example because the sensor board restarts, the last picture stays, dimmed.

   The plan of the home is the first of the three as soon as it has two rooms; house.js draws it, here is only decided
   that it is shown (data-tab on the section, and "tab" for whoever wants to hear of it). The one that a person chose
   last in this browser wins. While the radar is off the plan stays, whichever was chosen.

   A device that is tapped here is told as "tapped", as on the plan: cards.js opens its card and marks it with
   RadarNow.mark. The page of a saved record (player.js) shows its picture with this file, too; it has fewer buttons, and
   a small card of its own. */
(function () {
  "use strict";
  var R = window.Radio, D = window.RadarDraw, S = window.RadarScene;
  var RUNS = ["begins", "still", "moving", "unsure", "paused"], SEEN = "sentinel_radar_seen", LAST = "sentinel_radar_tab";
  if (!R || !D || !S || !D.pictures.disc) return;                    /* then there are the words */
  var el, f = {}, words, v = {}, live = false, tab = "sonar", leans = false, wish = "", at = "", seen = true, stood = "", scene, stage, made = {}, wake, size = [0, 0], picked = null, drag = null, touched = 0, rest = 0;

  function show(e, yes) { if (e) e.hidden = !yes; }
  function on(name, what, act) { if (f[name]) f[name].addEventListener(what, act); }
  function runs() { return RUNS.indexOf(v.now) >= 0; }
  function turning() { return el.dataset.guide === "round" || !!v.round && ["ready", "first", "second"].indexOf(v.round.step) >= 0; }
  function name() { return tab === "waves" && runs() && !turning() ? "waves" : "disc"; }           /* off: always the empty disc */
  function picture() {
    var n = name();
    if (!made[n] && D.pictures[n]) made[n] = D.pictures[n](stage, scene);
    return made[n] || null;
  }

  /* --- one picture ------------------------------------------------------------------------------ */
  function draw(t) {
    var p = picture();
    if (!p || size[0] < 120) return;
    if (stage.fit(size[0], size[1]) || at !== name()) { at = name(); p.place(); }
    if (!paused() || scene.back !== null) rest = t + 1500;
    scene.step(Math.min(t, rest)); p.draw(t);
  }
  /* Paused, nothing is measured: the picture comes to rest, and is drawn no more until something happens */
  function paused() { return !!live && live.now === "paused"; }
  function shows() { return turning() ? "sonar" : f.house && !runs() && house() ? "plan" : tab; }
  function drawn() { return shows() !== "plan"; }                                          /* by this file: not the plan */
  function wanted() { return seen && drawn() && (runs() && !(paused() && (!busy() || performance.now() > rest)) || touched > performance.now()); }
  function busy() { return scene.lively() || !!drag || touched > performance.now() || !!(made.disc && made.disc.ground.moving) || scene.lights.length > 0 && !D.still(); }
  function touch() { touched = performance.now() + 1500; wake(); }                    /* somebody does something: draw it, also when it is off */
  function resized() {
    size = [f.canvas.clientWidth, f.canvas.clientHeight]; touch();
  }

  /* --- which one --------------------------------------------------------------------------------- */
  function kept() { try { return localStorage.getItem(LAST) || ""; } catch (e) { return ""; } }
  function house() { return !!v.plan && typeof v.plan === "object" && v.plan.rooms >= 2; }              /* a plan, or the guess of the box */
  function has(n) { return !!f.tabs && !!f.tabs.querySelector('[data-tab="' + n + '"]'); }                 /* a saved record has fewer pictures */
  function one() { return !!v.plan && typeof v.plan === "object" && v.plan.rooms === 1; }                   /* somebody has drawn his only room: nothing is guessed of one */
  function best() { return wish && (wish !== "plan" || house() || one() || tab === "plan") ? wish : house() ? "plan" : "sonar"; }
  function choose(n) {
    if (n === tab && el.dataset.tab) return;
    tab = n; pick(null);
    if (f.tabs) R.each(f.tabs.querySelectorAll("[data-tab]"), function (b) { b.setAttribute("aria-pressed", String(b.dataset.tab === n)); });
    stood = ""; mark(); lean(); below(); touch();
  }
  function tapped(n) {                           /* a person has chosen it */
    wish = n; choose(n); keep(n);
  }
  function keep(n) { try { localStorage.setItem(LAST, n); } catch (e) { /* only until the page is loaded again */ } }
  function mark() {                              /* for the style sheet and for house.js */
    var now = shows();
    if (el.dataset.tab === now) return;
    el.dataset.tab = now; el.dispatchEvent(new CustomEvent("tab"));
  }
  function aside() { leans = !leans; f["from-side"].setAttribute("aria-pressed", String(leans)); pick(null); stood = ""; lean(); below(); touch(); }
  function halted() { return words.stage[/restart/i.test(v.headline) ? "restart" : /silent/i.test(v.headline) ? "silent" : "paused"]; }
  function lean() { var p = made.disc || drawn() && name() === "disc" && picture(); if (p) p.lean(leans && tab === "sonar" && !turning() ? 1 : 0); }
  function fives() { return scene.points.some(function (p) { return p.five; }); }
  function below() {                             /* what stands under it */
    var n = turning() ? "round" : shows() === "sonar" && leans ? "room" : shows(), shapes = !!(n === "waves" && live && live.shape), now = [n, shapes, fives(), runs(), live && live.now, f.word.textContent, made.disc && made.disc.hot].join();
    if (now === stood) return;                   /* a pulse comes ten times a second */
    stood = now;
    show(f.key, runs() && (n === "sonar" || n === "room" || n === "plan")); show(f.caption, runs()); show(f.hot, n === "sonar" || n === "room"); show(f["from-side"], n === "sonar" || n === "room"); show(f["key-hot"], made.disc && made.disc.hot); show(f["key-ear"], live && scene.points.some(function (p) { return p.sign === "ear"; })); show(f["key-room"], live && scene.points.some(function (p) { return p.home; })); show(f["key-five"], fives());
    R.text(f.caption, words.caption[n === "waves" && !shapes ? "lanes" : n]);
    f.stage.classList.toggle("is-old", runs() && (!live || paused()));
    var wait = !runs() || v.watch && v.watch.none ? "" : !live ? words.stage.reading : paused() ? halted() : live.now === "begins" ? words.stage.begins : "";
    show(f.chip, wait && drawn() && !turning()); R.text(f.chip, wait);                   /* beside the plan the word says it */
    var said = [words.look[n] || "", f.word.textContent, v.where || ""].filter(Boolean).join(". ");
    if (f.canvas.getAttribute("aria-label") !== said) f.canvas.setAttribute("aria-label", said);
  }

  /* --- a device under the finger -------------------------------------------------------------------- */
  function kindOf(p) { return p.kind === "light" ? words.kind.light : (words.kind[p.sign] || "") + (p.ring ? ", " + words.ring[p.ring] : ""); }
  function ringed(p) { picked = p; Object.keys(made).forEach(function (n) { made[n].pick(p); }); corrects(); if (wake) touch(); }
  function pick(p) {
    if (f.cards) { if (p || picked) el.dispatchEvent(new CustomEvent("tapped", { detail: { kind: p ? "thing" : "ground", id: p ? p.key : "", keys: [] } })); ringed(p); return; }
    ringed(p); show(f.card, p);
    if (p) { stood = ""; card(); }
  }
  function find(key) { return scene.points.filter(function (p) { return p.key === key; })[0] || null; }
  function corrects() { var p = drawn() && picture(), can = !!(f["card-drag"] && p && p.corrects && p.corrects()); f.canvas.style.touchAction = picked && can ? "none" : "pan-y"; return can; }
  function card() {                              /* of a saved record; that of the live page is in cards.js */
    var p = picked, now = p.share === null || p.share === undefined ? words.device.none : p.share > D.LIMIT ? words.device.disturbed : words.device.calm, c = f["card-print"], g, w;
    R.text(f["card-name"], p.name || words.kind.light);
    R.text(f["card-about"], kindOf(p) + ", " + words.bands.name[p.five ? "5" : "2.4"] + ". " + (p.carried ? words.device.carried : now) + (p.known || p.kind === "light" ? "" : " " + words.device.unknown));
    show(c, p.print);
    if (!p.print || c.dataset.print === p.print) return;
    c.dataset.print = p.print; c.width = c.height = 208; g = c.getContext("2d"); w = D.wreath(p.print, D.rgbOf(p.kind), 50, 2);
    g.clearRect(0, 0, 208, 208); g.drawImage(w, 0, 0); g.setTransform(2, 0, 0, 2, 0, 0); g.fillStyle = D.css(D.rgbOf(p.kind)); D.sign(g, p.sign, 52, 52, 9); g.fill();
  }
  function spot(e) { var r = f.canvas.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; }
  function down(e) {
    var p = picture(), s = spot(e), hit = p && p.at && p.at(s[0], s[1]);
    if (!p || e.button > 0) return;
    drag = { x: s[0], y: s[1], from: s, hit: hit, far: false, can: !!hit && !scene.picks && corrects() && (e.pointerType === "mouse" || hit === picked) };
    if (f.canvas.setPointerCapture && (drag.can || p.turn)) try { f.canvas.setPointerCapture(e.pointerId); } catch (x) { /* it has gone already */ }
  }
  function move(e) {
    var p = picture(), s = spot(e), to;
    if (!p) return;
    if (!drag) {
      if (e.pointerType === "mouse" && p.at) f.canvas.style.cursor = p.at(s[0], s[1]) ? "pointer" : p.turns && p.turns() ? "grab" : "default";
      return;
    }
    if (Math.abs(s[0] - drag.from[0]) + Math.abs(s[1] - drag.from[1]) > 8) drag.far = true;
    if (!drag.far) return;
    if (p.turn && !drag.can) p.turn(s[0] - drag.x, s[1] - drag.y);
    if (drag.can) { to = p.back(s[0], s[1]); drag.hit.held = true; drag.hit.x = to[0]; drag.hit.y = to[1]; }
    if (drag.can || p.turns && p.turns()) f.canvas.style.cursor = "grabbing";
    drag.x = s[0]; drag.y = s[1]; touch();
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
    } else if (d.far) return;
    else if (scene.picks) { if (q) el.dispatchEvent(new CustomEvent("pick", { detail: q.key })); }
    else pick(q && q !== picked ? q : null);
  }

  /* --- large: nothing but the picture and the word, for a projector ------------------------------------ */
  function large() {
    if (document.fullscreenElement) document.exitFullscreen();
    else if (f.view.requestFullscreen) f.view.requestFullscreen().catch(function () { /* the browser does not want to */ });
  }
  /* --- the first visit ----------------------------------------------------------------------------------- */
  function met() { try { return localStorage.getItem(SEEN) === "1"; } catch (e) { return true; } }
  function tips(yes) { made.disc.tips = yes; show(f.tips, yes); touch(); }
  function asked() { return !!f.ask && !f.ask.hidden && !!window.matchMedia && window.matchMedia("(max-width:900px)").matches; }          /* a phone has no room for a question and three sentences */
  function greet() {
    if (live && f.tips && made.disc && tab === "sonar" && scene.points.length > 2 && !met() && !turning() && f.tips.hidden !== asked()) tips(!asked());
  }
  function known() {
    tips(false);
    try { localStorage.setItem(SEEN, "1"); } catch (e) { /* then it comes again */ }
  }

  R.part("motion", {
    init: function (section) {
      el = section;
      R.each(el.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.canvas || !f.canvas.getContext) { el = null; return; }
      words = JSON.parse(f.top.dataset.words);
      stage = D.stage(f.canvas); scene = S();
      /* for time.js, inside.js and cards.js; mark: only the ring around it, corrects: can it be dragged now? */
      window.RadarNow = { scene: scene, wake: touch, pick: function (key) { pick(find(key)); }, mark: function (key) { ringed(find(key)); }, corrects: corrects, kindOf: kindOf };
      wake = D.pace(draw, wanted, busy, function (level) { stage.most = level.most; scene.every = level.lights; });
      show(f.pictures, true);
      if (f.tabs) R.each(f.tabs.querySelectorAll("[data-tab]"), function (b) { b.addEventListener("click", function () { tapped(b.dataset.tab); }); });
      on("from-side", "click", aside);
      on("hot", "click", function () { var p = made.disc; p.hot = !p.hot; f.hot.setAttribute("aria-pressed", String(p.hot)); stood = ""; below(); touch(); });
      f.canvas.addEventListener("pointerdown", down); f.canvas.addEventListener("pointermove", move);
      f.canvas.addEventListener("pointerup", up); f.canvas.addEventListener("pointercancel", up);
      if (!f.cards) f["card-close"].addEventListener("click", function () { pick(null); });
      on("tips-go", "click", known);
      show(f.large, !!f.view.requestFullscreen); on("large", "click", large);
      if (D.less.addEventListener) D.less.addEventListener("change", function () { touch(); });
      el.addEventListener("guide", function () { mark(); lean(); stood = ""; below(); touch(); });       /* guide.js opened or closed one */
      el.addEventListener("mode", function () { if (el.dataset.mode === "edit") { wish = "plan"; keep(wish); } });       /* whoever draws wants to see it afterwards, also a home with one room */
      el.addEventListener("choosing", function (e) { scene.picks = e.detail.picks; scene.faint = e.detail.faint; pick(null); touch(); });          /* choose.js */
      if (window.ResizeObserver) new window.ResizeObserver(resized).observe(f.canvas); else window.addEventListener("resize", resized);
      if (window.IntersectionObserver) new window.IntersectionObserver(function (all) { seen = all[all.length - 1].isIntersecting; wake(); }).observe(f.stage);
      wish = f.house && has(kept()) ? kept() : ""; tab = el.dataset.tab || "sonar"; delete el.dataset.tab;
      resized(); choose(tab);
    },
    view: function (view) {
      if (!el) return;
      v = view; scene.view(v);
      if (f.house) { el.classList.toggle("has-house", house()); choose(best()); }
      if (!runs()) { live = false; scene.forget(); pick(null); show(f.tips, false); }
      if (picked && scene.points.indexOf(picked) < 0) pick(null);
      stood = ""; mark(); lean(); below(); touch();
    },
    pulse: function (p) {
      if (!el) return;
      live = p && runs() && RUNS.indexOf(p.now) >= 0 ? p : false;
      var t = performance.now();
      if (drawn()) picture();                    /* the one that is shown is there from now on */
      if (!live) scene.forget(); else if (!paused()) scene.pulse(p, t);                /* paused: nothing new is known, so the last picture stays */
      if (!paused()) Object.keys(made).forEach(function (n) { if (made[n].pulse) made[n].pulse(live || null, t); });
      greet();
      if (picked && !f.cards) card();
      below(); wake();
    }
  });
})();
