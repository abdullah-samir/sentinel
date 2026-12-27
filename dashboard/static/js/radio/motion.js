/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The card "Movement radar" on the page Radio: on or off, and the way to its own page, /radar
   (templates/radio/motion.html; that page has its scripts in js/radar/). Whether something moves
   is not said here: that comes many times a second, and only there. */
(function () {
  "use strict";
  var R = window.Radio, RUNS = ["begins", "still", "moving", "unsure", "paused", "on"], f = {}, words;

  R.part("motion", {
    init: function (el) {
      R.each(el.querySelectorAll("[data-mc]"), function (e) { f[e.dataset.mc] = e; });
      words = JSON.parse((f.say || f.readonly).dataset.words);
      [f.on, f.off].forEach(function (b) {
        if (!b) return;
        b.disabled = false;
        b.addEventListener("click", function () {
          b.disabled = true;                     /* until its answer is there */
          R.ask("motion", b.dataset.mc).then(function () { b.disabled = false; });
        });
      });
    },
    view: function (v) {
      var runs = RUNS.indexOf(v.now) >= 0;
      if (f.readonly) { R.text(f.readonly, runs ? words.on : words.off); return; }
      R.text(f.say, runs ? words.runs : words.off);
      f.on.hidden = runs || v.can !== true; f.off.hidden = !runs && v.returns !== true;
    }
  });
})();
