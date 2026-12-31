/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The one question of the box on the page Radar (view.question): which one, the box decides.

   P1: this file is yours. A question that opens something ("opens": walk, plan, box-room, look) opens it, the others send answer {"id", "yes"}. It is
   not shown while an open drawer shows the same one ("view" on the section says that another view is open). */
(function () {
  "use strict";
  var R = window.Radio, H = window.RadarHome;
  if (!R || !H) return;
  var el = null, f = {};

  R.part("motion", {
    init: function (section) {
      R.each(section.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.ask) return;
      el = section;
    },
    view: function (view) { if (!el) return; }
  });
})();
