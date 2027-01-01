/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The view Devices in the drawer of the page Radar: one row for each device, and several entries that are one device.

   P2: this file is yours. From build/design/drawers/drawers.js: the rows .rd-dev, choosing, the two questions, the proposal of the box, "Ask more often".
   list.js draws the rows of today and the strips of the last hour; what of it goes, you decide. */
(function () {
  "use strict";
  var R = window.Radio, H = window.RadarHome;
  if (!R || !H) return;
  var el = null, f = {};

  R.part("motion", {
    init: function (section) {
      R.each(section.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.devices) return;
      el = section;
    },
    view: function (view) { if (!el) return; }
  });
})();
