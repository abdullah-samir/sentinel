/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   "Look round": while somebody turns round with the box, the disc of the page Radar shows the mark to
   follow, and how strongly each device is heard in every direction. */
window.RadarRound = (function () {
  "use strict";
  var D = window.RadarDraw, ALL = 2 * Math.PI;
  if (!D) return null;

  return function (g, scene, mid, R) {           /* one picture; `mid` and `R`: the disc on the page */
    function wedge(a, wide, alpha) {             /* a slice of light; `a`: clockwise from the front */
      g.globalAlpha = alpha; g.beginPath(); g.moveTo(mid[0], mid[1]);
      g.arc(mid[0], mid[1], R, a - Math.PI / 2 - wide / 2, a - Math.PI / 2 + wide / 2); g.closePath(); g.fill();
    }
    function smooth(row) {                       /* over three neighbours, twice: single wild values do not make a star */
      for (var turn = 0, now = row.slice(0, 36); turn < 2; turn++) now = now.map(function (v, i) {
        var sum = 0, of = 0;
        [[35, 1], [0, 2], [1, 1]].forEach(function (n) { var w = now[(i + n[0]) % 36]; if (typeof w === "number") { sum += w * n[1]; of += n[1]; } });
        return typeof v === "number" ? sum / of : null;
      });
      return now;
    }
    function petals(p, row) {                    /* how strongly it was heard in every direction */
      var i, v, a, on = false, router = p.kind === "router", all = smooth(row);
      g.beginPath();
      for (i = 0; i <= 36; i++) {
        v = all[i % 36]; a = (i % 36 + .5) * Math.PI / 18;
        if (typeof v !== "number") { on = false; continue; }
        v = (.16 + .74 * Math.max(0, Math.min(1, v))) * R;
        g[on ? "lineTo" : "moveTo"](mid[0] + v * Math.sin(a), mid[1] - v * Math.cos(a)); on = true;
      }
      g.lineJoin = g.lineCap = "round"; g.strokeStyle = D.css(D.rgbOf(p.kind));
      g.globalAlpha = router ? .18 : .07; g.lineWidth = 9; g.stroke();
      g.globalAlpha = router ? 1 : .6; g.lineWidth = router ? 2.4 : 1.3; g.stroke();
    }
    function mark(r) {
      var a = r.angle, x = Math.sin(a), y = -Math.cos(a), i, way = r.turn === 2 ? -1 : 1, done = Math.max(0, r.done) * ALL, top = -Math.PI / 2;
      g.fillStyle = D.css(D.BOX, .5);
      for (i = 0; i < 9; i++) wedge(a - way * (i + .5) * .06, .064, .5 * Math.pow(1 - i / 9, 1.6));
      g.globalAlpha = 1; g.lineWidth = 6; g.strokeStyle = D.css(D.BOX, .85); g.beginPath();              /* what is done of this turn */
      g.arc(mid[0], mid[1], R - 3, way > 0 ? top : top + ALL - done, way > 0 ? top + done : top + ALL); g.stroke();
      g.lineWidth = 3; g.strokeStyle = D.INK; g.beginPath(); g.moveTo(mid[0] + 40 * x, mid[1] + 40 * y); g.lineTo(mid[0] + (R - 20) * x, mid[1] + (R - 20) * y); g.stroke();
      g.save(); g.translate(mid[0] + (R - 12) * x, mid[1] + (R - 12) * y); g.rotate(a); g.fillStyle = D.INK;
      g.beginPath(); g.moveTo(0, -11); g.lineTo(11, 11); g.lineTo(-11, 11); g.closePath(); g.fill(); g.restore();
      g.fillStyle = "#0b1422"; g.beginPath(); g.arc(mid[0], mid[1], 36, 0, ALL); g.fill(); g.lineWidth = 1.5; g.strokeStyle = D.css(D.BOX, .7); g.stroke();
      g.textAlign = "center"; g.fillStyle = D.INK; g.font = "700 26px " + D.FONT; g.fillText(r.left === null ? "" : String(Math.ceil(r.left)), mid[0], mid[1] + 6);
      g.font = "11px " + D.FONT; g.fillStyle = D.DIM; g.fillText("seconds", mid[0], mid[1] + 21);
    }

    scene.points.forEach(function (p) { var row = scene.round.seen[p.key]; if (Array.isArray(row)) petals(p, row); });
    mark(scene.round); g.globalAlpha = 1;
  };
})();
