/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   Editing the plan of the home, a mode of the same picture: rooms and devices are put where they are, by finger, by mouse, by taps
   alone or by keys. Every change is saved by itself and can be taken back.

   P1: this file is yours. From build/design/picture/picture.js, parts 5 and 6. The section gets data-mode="edit"; RadarSteps.over("edit", leave, true)
   makes the back gesture leave it. One plan_put at a time, at most one each 0.4 s; RadarHome.took(data) hands on its answer. */
(function () {
  "use strict";
  var R = window.Radio, H = window.RadarHome;
  if (!R || !H) return;
  var el = null, f = {};

  R.part("motion", {
    init: function (section) {
      R.each(section.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f["house-edit"]) return;
      el = section;
    },
    view: function (view) { if (!el) return; }
  });
})();
