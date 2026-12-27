/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   A phone that has the page open helps the movement radar: it says twice a second which way it faces
   (its compass) and how many steps its owner has made. From that the box draws a real path. Nothing has
   to be switched on. Browsers give these values only to a page that came by https; an iPhone asks its
   owner once, at the first touch of this section. Nothing is sent while the section is not on the
   screen or the radar is off. */
(function () {
  "use strict";
  var R = window.Radio;
  if (!R || R.readonly) return;
  var STEP = 1.1, REST = 300, EVERY = 500, QUIET = 3000;                    /* m/s² above rest; milliseconds */
  var el, f = {}, words, v = {}, seen = 0, on = false, denied = false, asking = false, key = null, which = false;
  var deg = null, steps = 0, told = { deg: null, at: 0 }, calm = 9.8, high = false, stepped = 0, busy = false, wait = 0;

  function hand() { return window.matchMedia && window.matchMedia("(pointer: coarse)").matches; }
  function possible() { return window.isSecureContext && "DeviceOrientationEvent" in window; }
  function say(text) { f.phone.hidden = !text; R.text(f["phone-words"], text); }

  function compass(e) {
    var a = typeof e.webkitCompassHeading === "number" ? e.webkitCompassHeading : e.absolute && typeof e.alpha === "number" ? 360 - e.alpha : null;
    if (a === null) return;
    var turned = window.screen && window.screen.orientation && window.screen.orientation.angle || 0;
    deg = Math.round(a + turned + 360) % 360;
  }
  /* A step is a push well above rest, and not two within a third of a second */
  function motion(e) {
    var a = e.accelerationIncludingGravity, now = Date.now(), size;
    if (!a || typeof a.x !== "number") return;
    size = Math.sqrt(a.x * a.x + a.y * a.y + a.z * a.z); calm += (size - calm) * .02;
    if (!high && size - calm > STEP && now - stepped > REST) { high = true; stepped = now; steps += 1; }
    if (size - calm < .3 * STEP) high = false;
  }
  function begin() {
    if (on) return;
    on = true;
    window.addEventListener("ondeviceorientationabsolute" in window ? "deviceorientationabsolute" : "deviceorientation", compass);
    window.addEventListener("devicemotion", motion);
  }
  function touch() {                             /* an iPhone gives them only after a touch, and asks */
    var kinds = [window.DeviceOrientationEvent, window.DeviceMotionEvent].filter(function (k) { return k && k.requestPermission; });
    if (on || denied || asking || !kinds.length) return;
    asking = true;
    Promise.all(kinds.map(function (k) { return k.requestPermission(); })).then(function (all) {
      asking = false;
      if (all.every(function (x) { return x === "granted"; })) { begin(); say(""); } else { denied = true; say(words.denied); }
    }).catch(function () { asking = false; });
  }
  function send() {
    var now = Date.now(), body, made = steps;
    if (!on || busy || which || now < wait || now - seen > 1500 || document.hidden || deg === null) return;
    var by = told.deg === null ? 360 : Math.abs((deg - told.deg + 540) % 360 - 180);
    if (!steps && by < 5 && now - told.at < QUIET) return;
    body = { deg: deg, steps: made }; if (key !== null) body.key = key;
    busy = true; steps = 0; told = { deg: deg, at: now };
    R.ask("motion", "heading", body, true).then(function (a) {
      busy = false;
      if (a.ok) { say(words.helps); return; }
      wait = Date.now() + 30000;
      if (!a.lost && key === null && phones().length) choose(phones()); else say("");
    });
  }
  function phones() {
    return (v.map && Array.isArray(v.map.points) ? v.map.points : []).filter(function (p) { return p && p.kind === "phone" && p.on !== false; })
      .map(function (p) { return [p.key, p.name || words.phone]; });
  }
  /* The box cannot tell which phone this is, for example through a tunnel: its owner says it once */
  function choose(list) {
    which = true; say(words.which); R.clear(f["phone-which"]); f["phone-which"].hidden = false;
    list.slice(0, 12).concat([[null, words.none]]).forEach(function (p) {
      var b = R.make("button", "btn sm", p[1]);
      b.type = "button";
      b.addEventListener("click", function () {
        f["phone-which"].hidden = true;
        if (p[0] === null) { on = false; say(""); return; }                   /* and it is not asked again */
        key = p[0]; which = false; wait = 0; say(words.helps);
      });
      f["phone-which"].appendChild(b);
    });
  }

  R.part("motion", {
    init: function (section) {
      el = section;
      R.each(el.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.phone || !hand()) { el = null; return; }
      words = JSON.parse(f.top.dataset.words).phone;
      if (!possible()) { say(window.isSecureContext ? "" : words.https); el = null; return; }
      if (window.DeviceOrientationEvent.requestPermission) { say(words.touch); el.addEventListener("click", touch); }
      else begin();
      setInterval(send, EVERY);
    },
    view: function (view) {
      v = view;
      if (key !== null && ["begins", "still", "moving", "unsure", "paused"].indexOf(v.now) < 0) { key = null; wait = 0; }    /* the next run numbers the phones anew */
    },
    pulse: function (p) { if (el && p && p.now !== "paused") seen = Date.now(); }
  });
})();
