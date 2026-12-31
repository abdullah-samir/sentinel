/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The view Rooms in the drawer of the page Radar, lens "Last hour": for each room the minutes in which it was named.

   P2: this file is yours. From GET /api/radar/rooms ({from, step, n, rooms, noted, names}), after the order record_flush, once a minute while it is looked at. */
(function () {
  "use strict";
  var R = window.Radio, H = window.RadarHome;
  if (!R || !H) return;
  var el = null, f = {};

  R.part("motion", {
    init: function (section) {
      R.each(section.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f["rooms-hour"]) return;
      el = section;
    },
    view: function (view) { if (!el) return; }
  });
})();
