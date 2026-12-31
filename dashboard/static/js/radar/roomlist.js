/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   The view Rooms in the drawer of the page Radar, lens "Now": every room of the home, how well it is noticed, what stands
   there, "Watch"; adding, renaming, joining, deleting, bringing back; in which room the box stands; the walk.

   P2: this file is yours. From build/design/drawers/drawers.js. It draws only while data-view is "rooms" ("view" on the section). A question or a name
   that is typed lies over the view: RadarSteps.over("ask", shut). RadarHome.order(verb, args, undo) tells the answer. */
(function () {
  "use strict";
  var R = window.Radio, H = window.RadarHome;
  if (!R || !H) return;
  var el = null, f = {};

  R.part("motion", {
    init: function (section) {
      R.each(section.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.rooms) return;
      el = section;
    },
    view: function (view) { if (!el) return; }
  });
})();
