/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The cards on the picture of the page Radar: of a room, a device, the box, and the list under a dot of a phone.

   P1: this file is yours. From build/design/picture/picture.js, part 7. RadarSteps.over("card", close) makes Escape and the back gesture close it;
   RadarHome.order(verb, args, undo) tells the answer as the message of the page. */
(function () {
  "use strict";
  var R = window.Radio, H = window.RadarHome;
  if (!R || !H) return;
  var el = null, f = {};

  R.part("motion", {
    init: function (section) {
      R.each(section.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.cards) return;
      el = section;
    },
    view: function (view) { if (!el) return; }
  });
})();
