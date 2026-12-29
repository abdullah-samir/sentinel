/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The page of a saved record of the radar (templates/radar_record.html) has no connection to what happens now.
   This stands there in place of js/radio/core.js, so that show.js draws a record with the same code as the live
   picture: the scripts register themselves with `part`, and player.js feeds them. Nothing is ever asked of the box
   from here, so no button of a replay can change the radar that runs. */
(function () {
  "use strict";
  var el = document.getElementById("replay"), parts = [];
  if (!el || window.Radio) return;
  function each(list, fn) { Array.prototype.forEach.call(list, fn); }
  function text(e, words) {
    if (!e) return;
    words = words === null || words === undefined ? "" : String(words);
    if (e.textContent !== words) e.textContent = words;
  }
  function make(tag, cls, words) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (words !== undefined && words !== null) e.textContent = String(words);
    return e;
  }
  function clear(e) { while (e && e.firstChild) e.removeChild(e.firstChild); }
  window.Radio = {
    part: function (_, p) { if (p.init) p.init(el, {}); parts.push(p); },
    view: function (v) { parts.forEach(function (p) { if (p.view) p.view(v); }); },
    pulse: function (v) { parts.forEach(function (p) { if (p.pulse) p.pulse(v); }); },
    ask: function () { return Promise.resolve({ ok: false, words: "", data: {}, lost: false }); },
    tell: function () { /* there is nothing to say */ },
    text: text, make: make, clear: clear, each: each, readonly: true
  };
})();
