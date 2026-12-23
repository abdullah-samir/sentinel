/* Sentinel - where the topology map puts things, as plain arithmetic (no DOM), so that
 * "nothing overlaps and everything fits" is tested without a browser.
 *
 * Wide canvas: the router in the middle and the internet above it. Around the router lies
 * one arc per group, and from it short straight lines lead out to the devices of the group,
 * which stand on rings further out. An arc that its label would hide is not drawn. The groups
 * always come in the same order, clockwise from the top, and inside a group the devices are
 * sorted by address: the same scan always looks the same. While the page is open a device
 * stays where it is when others come or go.
 * A few devices hang below the router like a small tree; more of them close the ring.
 *
 * Narrow canvas (a phone): internet, router, then one block per group with rows of
 * devices. It is as tall as it needs to be, because a page scrolls.
 *
 * With more devices the discs shrink and the labels thin out (TIERS). Beyond a full /24
 * every group folds into one bubble, and one group at a time can be opened.
 *
 * Several sizes and heights are possible for most networks. Each is tried, and the one with
 * the least against it is drawn (see "what speaks against a picture").
 */
(function (root) {
  "use strict";
  var NARROW = 700;              // canvas px; below this the blocks are used
  var FOLD_FROM = 260;           // more devices than this: one bubble per group
  var EDGE = 8;                  // kept clear along the edge of the canvas
  var LINE = 8;                  // half the width kept clear around the line to the internet
  var CHIP_H = 32, CARD_H = 42;  // the label of a group: its name beside the icon, or below it
  var LEAST = 560, SHORTEST = 100;   // of the whole map, and of the line to the internet
  var STUB = 25;                 // so much of an arc has to show beside its label, or it is not drawn
  var FULL = 2 * Math.PI;
  var USUAL = 1124 * 720;        // the canvas the numbers of devices below are meant for

  /* How a device is drawn, largest first. The box w x h holds the disc and its label; boxes
   * never overlap. `px`: the size of its name; `line`: the height of a second line, for
   * names that need one. `max`: with more devices than this the next size is used (a larger
   * canvas holds more). */
  var TIERS = [
    { name: "large", r: 28, w: 132, h: 100, px: 13.5, line: 17, gap: 8, max: 10 },
    { name: "full", r: 23, w: 112, h: 84, px: 12.5, line: 16, gap: 6, max: 34 },
    { name: "compact", r: 16, w: 88, h: 63, px: 11, line: 14, gap: 5, max: 72 },
    { name: "numbers", r: 12, w: 40, h: 39, px: 0, line: 0, gap: 4, max: 260 },    // no name
    { name: "dots", r: 8, w: 19, h: 19, px: 0, line: 0, gap: 5, max: Infinity }    // only the disc
  ];
  function sized(tier, w, lines) {          // the same with another width, or with a second line
    return { name: tier.name, r: tier.r, w: w, h: tier.h + (lines - 1) * tier.line, px: tier.px,
             line: tier.line, gap: tier.gap, max: tier.max, lines: lines };
  }
  function needsTwo(tier, widest) { return widest * tier.px > tier.w - 6; }
  /* The same sizes in the rows of the narrow layout: `cell` is the least width of a column. */
  var CELLS = { large: 100, full: 78, compact: 66, numbers: 41, dots: 27 };

  /* What speaks against a picture: small discs, a name that is cut, a label without a name and a
   * line to a group behind the label of another one (both only when there is no other way), a line
   * that touches the disc of another device or runs behind its words, every pixel that the reader
   * has to scroll to see all of it, and more so every one that is higher than the window. While a
   * map is refreshed: discs of another size. */
  var SMALL = { large: 0, full: 2, compact: 7, numbers: 100, dots: 140 };
  var CUT = 2.5, NAMELESS = 10, BEHIND = 10, TOUCHED = 3, CROSSED = 0.3, SCROLL = 0.015, HIGHER = 0.05, CHANGED = 3;
  var WORSE = 2.4;               // so much worse a refreshed map may be before everything moves: no name may be cut

  function box(x, y, w, h) { return { x: x, y: y, w: w, h: h }; }
  function overlap(a, b) {
    return a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
  }
  function hits(b, list) {
    for (var i = 0; i < list.length; i++) if (overlap(b, list[i])) return true;
    return false;
  }
  function wider(b, by) { return box(b.x - by, b.y - by, b.w + 2 * by, b.h + 2 * by); }
  /* The room for the label of a group in box b: 3 px on each side, and above it also the part of
   * its marks that sticks out, 9 px (.tp-chip .tp-mark in topology.css). Marks come and go with
   * the view and with every refresh; the room is always kept, so no label moves for them. */
  function labelRoom(b) { return box(b.x - 3, b.y - 12, b.w + 6, b.h + 15); }
  function inside(b, w, h) { return b.x >= 0 && b.y >= 0 && b.x + b.w <= w && b.y + b.h <= h; }
  function clamp(v, lo, hi) { return Math.max(lo, Math.min(hi, v)); }
  function round(v) { return Math.round(v * 10) / 10; }
  function xy(x, y) { return round(x) + " " + round(y); }

  /* The box of a device whose disc has its centre at x, y. */
  function nodeBox(x, y, tier) { return box(x - tier.w / 2, y - tier.r - 1, tier.w, tier.h); }

  /* A device's place, from the centre of its box. */
  function nodeAt(item, group, bx, by, tier) {
    var y = by - tier.h / 2 + tier.r + 1;
    return { id: item.id, group: group, x: bx, y: y, r: tier.r, box: nodeBox(bx, y, tier) };
  }

  /* Rough width of a text of the UI font. The page passes a function that measures. */
  function estimate(text, px) {
    var units = 0;
    for (var i = 0; i < text.length; i++) {
      units += /[iljtfr.,:' ]/.test(text[i]) ? 0.34 : /[mwMW@]/.test(text[i]) ? 0.9
        : /[A-Z]/.test(text[i]) ? 0.7 : 0.6;
    }
    return units * px;
  }

  /* The width of a name at a size of 1 px: `one` in one line, `two` the longer half of it in
   * two. A name without a gap can be broken anywhere. */
  function nameWidths(name, measure) {
    var one = (measure || estimate)(name, 100) / 100, two = Infinity, gap = /[\s\-\/]+/g, at;
    while ((at = gap.exec(name))) {
      var from = at.index + at[0].length, head = name.slice(0, from).trim(), tail = name.slice(from).trim();
      if (!head || !tail) continue;
      two = Math.min(two, Math.max((measure || estimate)(head, 100), (measure || estimate)(tail, 100)) / 100);
    }
    return { one: one, two: two === Infinity ? one * 0.55 : two };
  }
  /* How many names do not fit under their discs. */
  function cutNames(o, tier) {
    var room = (tier.w - 6) / tier.px, n = 0;
    o.groups.forEach(function (g) {
      g.items.forEach(function (d) { if (tier.px && (tier.lines === 2 ? d.two : d.one) > room) n++; });
    });
    return n;
  }

  /* ---------------------------------------------------------------- rings ---- */
  /* A ring is an ellipse {x, y, a, b}; phi runs clockwise from the top, in radians. */
  function onRing(ring, phi) {
    return { x: ring.x + ring.a * Math.sin(phi), y: ring.y - ring.b * Math.cos(phi) };
  }
  /* SVG: from the point at `from`, where the pen is, along the ring to `to`. */
  function along(ring, from, to) {
    var p = onRing(ring, to);
    return "A" + xy(ring.a, ring.b) + " 0 " + (Math.abs(to - from) > Math.PI ? 1 : 0) + " " +
      (to > from ? 1 : 0) + " " + xy(p.x, p.y);
  }

  /* A ring as a ruler whose unit is "one box further": places that are at least one unit
   * apart on it do not overlap. Starts and ends beside the line to the internet. */
  function ruler(ring, tier, keepOut) {
    var STEP = Math.PI / 720, start = 0;
    var bw = tier.w + tier.gap, bh = tier.h + tier.gap;
    function free(phi) {
      var p = onRing(ring, phi);
      return !hits(box(p.x - bw / 2, p.y - bh / 2, bw, bh), keepOut);
    }
    while (start < Math.PI / 2 && !(free(start) && free(FULL - start))) start += STEP;
    var phis = [start], sums = [0], end = FULL - start;
    for (var phi = start; phi < end;) {
      var p = onRing(ring, phi);
      phi = Math.min(end, phi + STEP);
      var q = onRing(ring, phi);
      sums.push(sums[sums.length - 1] + Math.max(Math.abs(q.x - p.x) / bw, Math.abs(q.y - p.y) / bh));
      phis.push(phi);
    }
    var total = sums[sums.length - 1];
    return {
      length: total,
      at: function (s) {
        var lo = 0, hi = sums.length - 1;
        s = clamp(s, 0, total);
        while (hi - lo > 1) { var mid = (lo + hi) >> 1; if (sums[mid] <= s) lo = mid; else hi = mid; }
        var part = sums[hi] > sums[lo] ? (s - sums[lo]) / (sums[hi] - sums[lo]) : 0;
        return phis[lo] + (phis[hi] - phis[lo]) * part;
      }
    };
  }

  /* `count` places spread over a ruler. */
  function spread(rule, count) {
    for (var i = 0, out = []; i < count; i++) out.push(rule.at(rule.length / count * (i + 0.5)));
    return out;
  }

  /* All places for `need` devices in `groups` groups, clockwise, as {ring, phi}; null when
   * this many rings do not hold them. Between two groups some places stay free. */
  function allPlaces(rings, rules, need, groups) {
    var slots = [], k = rings.length, total, i;
    if (k === 1) {
      total = need + (groups - 1) * 0.5;
      // half a place of distance between groups: lay out in half places
      var unit = Math.min(rules[0].length / total, 1.55);
      if (unit < 1.01) return null;
      return { single: true, unit: unit, from: (rules[0].length - unit * total) / 2 };
    }
    if (k === 2) {
      // One place on the inner ring for two on the outer one, each inner place midway
      // between two outer ones, so that no line runs behind another device.
      var columns = Math.max(Math.ceil((need + groups - 1) / 3), 3);
      if (rules[0].length / (2 * columns) < 1.01) columns = Math.ceil(need / 3);
      if (rules[0].length / (2 * columns) >= 1.01) {
        var wide = Math.min(rules[0].length, 2 * columns * 1.7);
        var from = (rules[0].length - wide) / 2;
        for (i = 0; i < columns; i++) {
          [[0, 0.25], [1, 0.5], [0, 0.75]].forEach(function (s) {
            slots.push({ ring: s[0], phi: rules[0].at(from + wide * (i + s[1]) / columns) });
          });
        }
        return slots;
      }
    }
    // Each ring takes its share, and what one ring cannot hold goes to the others.
    var room = 0, holds = rules.map(function (r) { room += r.length; return Math.floor(r.length / 1.01); });
    total = Math.min(need + (groups - 1) * k, holds.reduce(function (a, b) { return a + b; }));
    if (total < need) return null;
    var left = total, share = rules.map(function (r, i) {
      var n = Math.min(holds[i], Math.floor(total * r.length / room));
      left -= n;
      return n;
    });
    for (i = 0; left > 0; i = (i + 1) % k) if (share[i] < holds[i]) { share[i]++; left--; }
    share.forEach(function (n, i) { spread(rules[i], n).forEach(function (phi) { slots.push({ ring: i, phi: phi }); }); });
    return slots.sort(function (a, b) { return a.phi - b.phi || a.ring - b.ring; });
  }

  /* Gives every device a place {item, ring, phi}, group after group. Places that are left
   * over go between the groups first and to the two ends then; `free` lists them. */
  function assign(groups, slots, rules) {
    var out = [], pos = 0, free = [];
    function seat(d, s) { return { item: d, ring: s.ring, phi: s.phi }; }
    if (slots.single) {
      var unit = slots.unit, s = slots.from;
      function spot(at) { return { ring: 0, phi: rules[0].at(at) }; }
      for (var at = s - unit / 2; at >= unit / 2; at -= unit) free.push(spot(at));
      groups.forEach(function (g, i) {
        s += i ? unit / 2 : 0;
        out.push(g.items.map(function (d) { s += unit; return seat(d, spot(s - unit / 2)); }));
      });
      for (at = s + unit / 2; at <= rules[0].length - unit / 2; at += unit) free.push(spot(at));
      return { places: out, free: free };
    }
    var need = groups.reduce(function (n, g) { return n + g.items.length; }, 0);
    var spare = slots.length - need, between = groups.length - 1, used = {};
    var per = between ? Math.min(4, Math.floor(spare / between)) : 0;
    pos = Math.floor((spare - per * between) / 2);
    groups.forEach(function (g) {
      out.push(g.items.map(function (d, i) { used[pos + i] = true; return seat(d, slots[pos + i]); }));
      pos += g.items.length + per;
    });
    return { places: out, free: slots.filter(function (s, i) { return !used[i]; }) };
  }

  /* The same for a map that is refreshed (`keep`: see places()): every device stays exactly
   * where it was. A new one gets a place in its group that has become free, or else the next
   * one beside it; when that one is taken, the devices up to the nearest free place move on by
   * one. null when no place is left that `fits`. */
  function stay(groups, keep, fits) {
    var used = {}, seats = [], fresh = [], full = false;
    groups.forEach(function (g, i) {
      g.items.forEach(function (d) {
        var id = keep.at[d.id] ? d.id : d.twin, was = keep.at[id];
        if (!was || was.group !== g.key || used[id]) { fresh.push({ item: d, group: i }); return; }
        used[id] = true;
        seats.push({ ring: was.ring, phi: was.phi, item: d, group: i });
      });
    });
    Object.keys(keep.at).filter(function (id) { return !used[id]; }).map(function (id) { return keep.at[id]; })
      .concat(keep.free).filter(fits).forEach(function (s) { seats.push({ ring: s.ring, phi: s.phi }); });
    seats.sort(function (a, b) { return a.phi - b.phi || a.ring - b.ring; });

    fresh.forEach(function (d) {
      var first = -1, last = -1, before = -1, after = seats.length, at = -1, n;
      seats.forEach(function (s, n) {
        if (!s.item) return;
        if (s.group < d.group) before = n;
        else if (s.group > d.group) after = Math.min(after, n);
        else { last = n; if (first < 0) first = n; }
      });
      for (n = Math.max(0, first); n < last && at < 0; n++) if (!seats[n].item) at = n;
      if (first < 0 && after - before > 1) at = (before + after) >> 1;         // the first one of its group
      if (at < 0) {
        var right = first < 0 ? after : last + 1, left = first < 0 ? before : first - 1, r = right, l = left;
        while (seats[r] && seats[r].item) r++;
        while (seats[l] && seats[l].item) l--;
        if (seats[r] && (!seats[l] || r - right <= left - l)) {
          for (at = right, n = r; n > right; n--) pass(n - 1, n);
        } else if (seats[l]) {
          for (at = left, n = l; n < left; n++) pass(n + 1, n);
        } else { full = true; return; }
      }
      seats[at].item = d.item;
      seats[at].group = d.group;
    });
    function pass(from, to) { seats[to].item = seats[from].item; seats[to].group = seats[from].group; }
    return full ? null : {
      places: groups.map(function (g, i) { return seats.filter(function (s) { return s.item && s.group === i; }); }),
      free: seats.filter(function (s) { return !s.item; }).map(function (s) { return { ring: s.ring, phi: s.phi }; })
    };
  }

  /* --------------------------------------------------------------- groups ---- */
  /* The label of a group: icon, name, count. Its forms: the full name; the short name; the
   * short name below the icon and the count, which is less wide; no name. */
  function chipSizes(g, measure) {
    var short = g.short || g.label, count = 7.3 * g.tally.length;
    function row(name) { return { w: Math.ceil(measure(name, 12.5) + count) + 60, h: CHIP_H }; }
    return [row(g.label), row(short), { w: Math.ceil(Math.max(measure(short, 11) + 24, count + 46)), h: CARD_H },
            { w: Math.ceil(count) + 52, h: CHIP_H }];
  }
  // How far out a label may stand: on its arc (1), or a little inside or outside of it.
  var SIZES = [1, 0.95, 1.05, 0.9, 1.1, 0.85, 1.15, 0.8, 0.75], BETWEEN = [0.975, 1.025, 0.925, 1.075, 0.875, 1.125, 0.825, 0.775];

  /* The places a label could take on the ring of the groups, the best one first: near the
   * middle of its sector, on its arc, by name, and not on top of another group's lines. The
   * arc has to reach the label, so the label of a narrow sector may stand beyond its end.
   * `forms`: which ones are allowed; `close`: many more places. */
  function candidates(s, forms, close, hub, taken, W, H) {
    return [].concat.apply([], forms.map(function (form) {
      var known = form + (close ? " close" : "");               // each form is looked at once
      return s[known] || (s[known] = spots(s, form, close, hub, taken, W, H));
    })).sort(function (a, b) { return a.cost - b.cost; }).slice(0, close ? 400 : 90);
  }
  function spots(s, form, close, hub, taken, W, H) {
    var out = [], steps = close ? 90 : 30, sizes = close ? SIZES.concat(BETWEEN) : SIZES, w = s.sizes[form].w, h = s.sizes[form].h;
    var rings = sizes.map(function (size) { return { x: hub.x, y: hub.y, a: hub.a * size, b: hub.b * size }; });
    for (var t = 0; t <= steps; t++) {              // up to 45 degrees to either side
      var turn = (t % 2 ? -1 : 1) * Math.ceil(t / 2) * Math.PI / 2 / steps, phi = s.middle + turn;
      var beyond = phi < s.lo || phi > s.hi;
      for (var i = 0; i < (beyond ? 1 : sizes.length); i++) {      // beyond the sector only the first: on the arc itself
        var size = sizes[i], p = onRing(rings[i], phi);
        var b = box(p.x - w / 2, p.y - h / 2, w, h), end = size === 1 ? arcEnd(hub, phi, s, b) : phi, room = labelRoom(b);
        if (end < s.lo || end > s.hi || !inside(b, W, H) || hits(room, taken)) continue;
        var hides = 0;
        for (var n = 0; n < s.others.length; n++) {
          var o = s.others[n];
          if (o.x > b.x - 2 && o.x < b.x + b.w + 2 && o.y > b.y - 2 && o.y < b.y + b.h + 2) hides++;
        }
        if (beyond && hides) continue;
        var off = Math.abs(turn) * 1.6 + Math.abs(1 - size) * 4 + hides * 0.7;
        out.push({ phi: phi, size: size, form: form, box: b, room: room, end: end, from: Math.min(s.from, end), to: Math.max(s.to, end),
                   off: off, cost: off + (form === 3 ? NAMELESS : (form - 1) * 1.5) });
      }
    }
    return out;
  }

  /* How far the arc of sector s must go for a label in box b, whose middle is at phi: well
   * under its near end is enough. */
  function arcEnd(hub, phi, s, b) {
    var step = phi > s.to ? -0.02 : phi < s.from ? 0.02 : 0, under = wider(b, -9);
    for (; step; phi += step) {
      var p = onRing(hub, phi + step);
      if (phi + step < s.from && step < 0 || phi + step > s.to && step > 0) break;
      if (p.x < under.x || p.x > under.x + under.w || p.y < under.y || p.y > under.y + under.h) break;
    }
    return phi;
  }

  /* Does the line from a to the middle of box b run behind box o, or along its edge? */
  function through(a, b, o) {
    var x = b.x + b.w / 2 - a.x, y = b.y + b.h / 2 - a.y;
    var x1 = (o.x - 4 - a.x) / x, x2 = (o.x + o.w + 4 - a.x) / x, y1 = (o.y - 4 - a.y) / y, y2 = (o.y + o.h + 4 - a.y) / y;
    return Math.max(0, Math.min(x1, x2), Math.min(y1, y2)) < Math.min(1, Math.max(x1, x2), Math.max(y1, y2));
  }

  /* One place per label, so that no two touch, the arcs stay apart, and all together are as
   * good as possible: weighed from the first group to the last. null when there is none.
   * `behind`: how many lines to a group still run behind the label of another one;
   * `nameless`: how many labels have no name. */
  function placeChips(list, forms, close, hub, router, taken, W, H) {
    var rows = [];
    for (var i = 0; i < list.length; i++) {
      var row = candidates(list[i], forms, close, hub, taken, W, H), last = rows[i - 1];
      if (last) {
        row = row.filter(function (me) {
          me.sum = Infinity;
          for (var j = 0; j < last.length && last[j].sum + me.cost < me.sum; j++) {      // from here on it only gets worse
            var it = last[j];
            if (it.to + 0.06 > me.from || overlap(it.room, me.room)) continue;
            // the line to one label should not run behind the other one
            var sum = it.sum + me.cost + (through(router, me.box, it.box) || through(router, it.box, me.box) ? BEHIND : 0);
            if (sum >= me.sum) continue;
            me.sum = sum;
            me.before = it;
          }
          return me.sum < Infinity;
        });
      } else row.forEach(function (me) { me.sum = me.cost; });
      if (!row.length) return null;
      rows.push(row.sort(function (a, b) { return a.sum - b.sum; }));
    }
    // no groups at all: the router alone, or a search without a hit
    var out = [];
    for (var best = rows.length && rows[rows.length - 1][0]; best; best = best.before) out.unshift(best);
    out.behind = out.nameless = 0;
    for (i = 0; i < out.length; i++) {            // neighbours are clear; are the others?
      if (out[i].form === 3) out.nameless++;
      for (var j = i + 1; j < out.length; j++) {
        if (j > i + 1 && overlap(out[i].room, out[j].room)) return null;
        if (through(router, out[i].box, out[j].box) || through(router, out[j].box, out[i].box)) out.behind++;
      }
    }
    return out;
  }

  /* Where the line to a device leaves the arc of its group: straight below the device, or a
   * little beside that when another device stands in the way, or when it would cross the line
   * to a device `before` it in the group. `lift`: how far a disc is above the middle of its
   * box. The line is a curve with the points foot, via and the disc. */
  function leaves(hub, rings, node, nodes, before, lift, lo, hi) {
    var next = rings[node.ring + 1], best = null, weight = rings.length > 2 ? 22 : 8;
    for (var t = 0; t <= (next && nodes.length < 80 ? 28 : 0); t++) {
      var turn = (t % 2 ? -1 : 1) * Math.ceil(t / 2) * 0.025, phi = node.phi + turn;
      if (t && (phi < lo || phi > hi)) continue;
      var foot = onRing(hub, phi), via = { x: (foot.x + node.x) / 2, y: (foot.y + node.y) / 2 };
      if (next) {                                   // straight out until it has passed that ring
        var gate = onRing(next, phi);
        via = { x: foot.x + (gate.x - foot.x) * 1.25, y: foot.y + (gate.y - lift - foot.y) * 1.25 };
      }
      var way = { phi: phi, foot: foot, via: via }, x = Math.min(foot.x, via.x, node.x), y = Math.min(foot.y, via.y, node.y);
      way.box = box(x, y, Math.max(foot.x, via.x, node.x) - x, Math.max(foot.y, via.y, node.y) - y);
      if (!next || nodes.length >= 80) return way;
      way.cost = Math.abs(turn) * weight;
      way.touches = 0;                              // discs of other devices
      for (var n = 0; n < nodes.length; n++) {
        var o = nodes[n];
        if (o === node || o.ring <= node.ring || !overlap(way.box, o.box)) continue;
        if (near(way, node, o, o.r + 6)) way.touches++;
        else if (crosses(way, node, o)) way.cost += 1.5;
      }
      way.cost += way.touches * 6;
      before.forEach(function (d) { if (d.way.phi > phi) way.cost += 2; });
      if (!best || way.cost < best.cost) best = way;
      if (best.cost <= Math.abs(turn) * weight) break;
    }
    return best;
  }
  function onWay(way, node, t) {
    var u = 1 - t;
    return { x: u * u * way.foot.x + 2 * u * t * way.via.x + t * t * node.x,
             y: u * u * way.foot.y + 2 * u * t * way.via.y + t * t * node.y };
  }
  function near(way, node, o, r) {                  // does the line touch the disc of o?
    for (var t = 0.06; t < 0.95; t += 0.04) {
      var p = onWay(way, node, t);
      if (Math.hypot(p.x - o.x, p.y - o.y) < r) return true;
    }
    return false;
  }
  function crosses(way, node, o) {                  // or its words?
    if (!overlap(way.box, o.box)) return false;
    for (var t = 0.06; t < 0.95; t += 0.04) {
      var p = onWay(way, node, t);
      if (Math.abs(p.x - o.x) < o.box.w * 0.4 && p.y > o.y && p.y < o.box.y + o.box.h) return true;
    }
    return false;
  }

  /* The line itself, coming along the arc from `from`: it leaves the arc in a small bend,
   * like a branch line. `d` starts at the bend, `end` is the way from `from` on. */
  function branch(hub, from, way, node) {
    var far = Math.hypot(way.via.x - way.foot.x, way.via.y - way.foot.y) || 1, t = Math.min(0.4, 8 / far);
    var speed = Math.hypot(hub.a * Math.cos(way.phi), hub.b * Math.sin(way.phi));
    var turn = Math.min(Math.abs(way.phi - from), 14 / speed) * (from < way.phi ? -1 : 1);
    var start = onRing(hub, way.phi + turn), p = onWay(way, node, t);
    var bend = "Q" + xy(way.foot.x, way.foot.y) + " " + xy(p.x, p.y) +
      "Q" + xy(way.via.x + (node.x - way.via.x) * t, way.via.y + (node.y - way.via.y) * t) + " " + xy(node.x, node.y);
    return { d: "M" + xy(start.x, start.y) + bend, end: along(hub, from, way.phi + turn) + bend };
  }

  function raise(by, things) { things.forEach(function (t) { t.y -= by; }); }

  /* One attempt with `k` rings in a canvas `H` high; null when something does not fit.
   * `known`: rulers of this size and height that were made for another number of rings, and
   * whether it were the labels of the groups that did not fit (`cramped`). `close`: look at many
   * more places before a label goes without a name or lies on the line to another one. `was`:
   * the map until now, whose devices have to stay where they are. */
  function tryRadial(o, tier, H, k, apart, known, close, was) {
    var W = o.width, c = { x: W / 2, y: H / 2 }, groups = o.groups, i, g, n;
    var need = groups.reduce(function (n, g) { return n + g.items.length; }, 0), first = was ? was.how.need : need;
    var internet = { x: c.x, y: 58, r: 24 };
    internet.box = box(c.x - 42, 10, 84, 74);                    // its name is above the disc
    var router = { x: c.x, y: c.y - 14, r: 34 }, tall = o.routerLines === 2 ? 18 : 0;
    router.box = box(c.x - 74, router.y - 37, 148, 110 + tall);
    // for the labels of the groups: beside the disc there is more room than beside its name
    var core = [box(c.x - 45, router.y - 45, 90, 90), box(c.x - 74, router.y + 34, 148, 39 + tall)];
    var line = box(c.x - LINE, 0, 2 * LINE, router.y);
    var keepOut = [internet.box, line, router.box];

    var outer = { x: c.x, y: c.y, a: W / 2 - EDGE - tier.w / 2, b: H / 2 - EDGE - tier.h / 2 };
    if (k === 1) outer.a = Math.min(outer.a, 230 + 27 * first);
    var rings = [outer];
    for (i = 1; i < k; i++) {
      rings.push({ x: c.x, y: c.y, a: outer.a - i * apart * (tier.w + tier.gap), b: outer.b - i * apart * (tier.h + tier.gap) });
    }
    // The arcs of the groups go between the router and the innermost devices. Like the discs
    // they lie a little higher than the boxes, so the lines between them run straight out.
    var least = rings[k - 1], room = { a: least.a - tier.w / 2, b: least.b - tier.h / 2 };
    if (room.b < 100 + tall || room.a < 92) return null;
    var lift = tier.h / 2 - tier.r - 1, hub = { x: c.x, y: c.y - Math.min(lift / 2, 10) };
    hub.b = clamp((60 + tall + room.b) / 2 + c.y - hub.y, 84, 150);
    hub.a = clamp(room.a - 62, 84, 2.1 * hub.b);
    var rules = rings.map(function (r) {
      var name = r.a + " " + r.b;
      return known[name] || (known[name] = ruler(r, tier, keepOut));
    });

    /* Later everything but the internet moves up by `spare`. How far can the box of a device go
     * before it reaches the edge of the map, or the internet? */
    var nodes = [], taken = keepOut.slice(), sectors = [], cost = 0, free = [], spare = was ? was.spare : 0;
    var low = internet.box.y + internet.box.h;
    function rises(x, y) { return y - tier.h / 2 - (Math.abs(x - c.x) < tier.w / 2 + 46 ? low + 6 : EDGE); }
    function fits(s) { var p = onRing(rings[s.ring], s.phi); return rises(p.x, p.y) >= spare; }
    if (need) {
      var slots = was ? null : allPlaces(rings, rules, need, groups.length);
      if (!was && !slots) return null;
      var given = was ? stay(groups, was, fits) : assign(groups, slots, rules);
      if (!given) return null;
      free = given.free;
      for (g = 0; g < groups.length; g++) {
        var mine = given.places[g];
        for (n = 0; n < mine.length; n++) {
          var p = onRing(rings[mine[n].ring], mine[n].phi), node = nodeAt(mine[n].item, groups[g].key, p.x, p.y, tier);
          if (!inside(node.box, W, H) || hits(node.box, taken)) return null;
          node.phi = mine[n].phi;
          node.ring = mine[n].ring;
          taken.push(node.box);
          nodes.push(node);
        }
        sectors.push({ key: groups[g].key, from: mine[0].phi, to: mine[n - 1].phi, first: Infinity, last: -Infinity });
      }
    }

    /* The lines of a group leave its arc within its sector, never near the next one. */
    sectors.forEach(function (s, i) {
      var before = sectors[i - 1], after = sectors[i + 1];
      s.lo = before ? (before.to + s.from) / 2 + 0.05 : s.from - 0.1;
      s.hi = after ? (s.to + after.from) / 2 - 0.05 : s.to + 0.1;
      nodes.filter(function (d) { return d.group === s.key; }).forEach(function (d, i, mine) {
        d.way = leaves(hub, rings, d, nodes, mine.slice(0, i), lift, s.lo, s.hi);
        if (d.way.touches) cost += TOUCHED;
        s.first = Math.min(d.way.phi, s.first);
        s.last = Math.max(d.way.phi, s.last);
      });
    });
    if (tier.px) nodes.forEach(function (d) {
      d.crossed = nodes.some(function (e) { return e !== d && crosses(e.way, e, d); });
      if (d.crossed) cost += CROSSED;
    });

    var list = sectors.map(function (s, i) {
      var before = sectors[i - 1], after = sectors[i + 1];
      return { sizes: chipSizes(groups[i], o.measure), from: s.first, to: s.last, middle: (s.first + s.last) / 2,
               lo: before ? before.last + 0.06 : 0.04, hi: after ? after.first - 0.06 : FULL - 0.04,
               others: nodes.filter(function (d) { return d.group !== s.key; }).map(function (d) { return d.way.foot; }) };
    });
    // what a label could touch, wherever it stands
    var zone = box(hub.x - 1.15 * hub.a - 110, hub.y - 1.15 * hub.b - 36, 2.3 * hub.a + 220, 2.3 * hub.b + 72), put = null;
    var roof = was ? [box(0, 0, W, low + spare)] : [];
    var solid = core.concat([internet.box, line], roof, nodes.map(function (d) { return d.box; })).filter(function (b) { return overlap(b, zone); });
    var fee = Infinity;
    function attempt(forms, closer, price) {
      var them = placeChips(list, forms, closer, hub, router, solid, W, H);
      if (!them) return;
      price += them.behind * BEHIND + them.nameless * NAMELESS + them.reduce(function (sum, it) { return sum + it.off * 0.5; }, 0);
      if (price < fee) { fee = price; put = them; }
    }
    attempt([1], false, 0);                        // all labels alike look best
    if (!put || put.behind) attempt([2], false, 0.5);
    if (!put || put.behind) attempt([1, 2], false, 1);
    if (!put) attempt([1, 2, 3], false, 1.5);
    if (close && put && put.nameless + put.behind) attempt([1, 2], true, 1);
    if (close && put && put.nameless) attempt([1, 2, 3], true, 1.5);
    known.cramped = !put;
    if (!put) return null;
    cost += fee;

    // When no device stands at the top of the rings, everything but the internet moves up, and
    // the map is that much lower. In a canvas of a fixed height it stays in the middle.
    if (!was) {
      spare = Math.min(H - LEAST, router.y - 37 - low - SHORTEST);
      nodes.forEach(function (d) { spare = Math.min(spare, rises(d.x, d.box.y + tier.h / 2)); });
      put.forEach(function (it) { spare = Math.min(spare, it.room.y - low); });
      spare = Math.max(0, Math.floor(spare / 2) * 2);
      free = free.filter(fits);
    }
    raise(o.fixed ? spare / 2 : spare, [router, router.box, hub].concat(rings, put.map(function (it) { return it.box; })));
    nodes.forEach(function (d) { raise(o.fixed ? spare / 2 : spare, [d, d.box, d.way.foot, d.way.via]); });
    if (o.fixed) raise(-spare / 2, [internet, internet.box]);

    var chips = [], trunks = [], links = [], byKey = {};
    put.forEach(function (it, i) {
      var key = groups[i].key, foot = onRing(hub, it.phi), b = it.box;
      chips.push(byKey[key] = { key: key, x: b.x + b.w / 2, y: b.y + b.h / 2, w: b.w, h: b.h, box: b, form: it.form, phi: it.phi, end: it.end });
      // the label can lie a little beside its arc
      trunks.push({ key: key, d: "M" + xy(router.x, router.y) + "L" + xy(b.x + b.w / 2, b.y + b.h / 2) +
                    (it.size === 1 ? "" : "L" + xy(foot.x, foot.y)) });
    });
    nodes.forEach(function (d) {
      var chip = byKey[d.group], way = d.way, line = branch(hub, chip.phi, way, d), foot = onRing(hub, chip.phi);
      var points = [[router.x, router.y], [chip.x, chip.y], [foot.x, foot.y]], steps = Math.ceil(Math.abs(way.phi - chip.phi) / 0.12);
      function to(p) { points.push([round(p.x), round(p.y)]); }
      for (var i = 1; i <= steps; i++) to(onRing(hub, chip.phi + (way.phi - chip.phi) * i / steps));
      for (var t = 0.25; t <= 1; t += 0.25) to(onWay(way, d, t));
      links.push({ id: d.id, group: d.group, fromArc: line.d, fromLabel: "M" + xy(foot.x, foot.y) + line.end, points: points,
                   way: "M" + xy(router.x, router.y) + "L" + xy(chip.x, chip.y) + "L" + xy(foot.x, foot.y) + line.end });
      d.leave = way.phi;
      delete d.way;
    });
    return arcs({ mode: "radial", tier: tier, width: W, height: o.fixed ? H : H - spare, room: H, spare: spare, cost: cost,
                  poor: put.nameless + put.behind,
                  how: was ? was.how : { tier: tier.name, lines: tier.lines, k: k, apart: apart, need: need, fixed: o.fixed }, free: free,
                  internet: internet, router: router, hub: hub, rings: rings, nodes: nodes, chips: chips, trunks: trunks, links: links });
  }

  /* Adds the arc of every group, which spans the places where its lines leave it and reaches
   * its label, and the ground from there to its outermost devices. The line to a device starts
   * at the arc, or at the label where that part of the arc is not drawn. */
  function arcs(plan) {
    var hub = plan.hub, tier = plan.tier, all = plan.chips.map(function (chip) {
      var s = { key: chip.key, first: chip.end, last: chip.end, from: Infinity, to: -Infinity, ring: Infinity };
      plan.nodes.forEach(function (d) {
        if (d.group !== chip.key) return;
        s.first = Math.min(s.first, d.leave); s.last = Math.max(s.last, d.leave);
        s.from = Math.min(s.from, d.phi); s.to = Math.max(s.to, d.phi);
        s.ring = Math.min(s.ring, d.ring);
      });
      return s;
    });
    var drawn = {};
    plan.buses = [];
    all.forEach(function (s, i) {
      var ends = drawn[s.key] = shown(hub, s.first - 0.015, s.last + 0.015, plan.chips[i].box), start = ends && onRing(hub, ends[0]);
      if (ends) plan.buses.push({ key: s.key, d: "M" + xy(start.x, start.y) + along(hub, ends[0], ends[1]) });
    });
    plan.links = plan.links.map(function (l, i) {
      var ends = drawn[l.group], at = plan.nodes[i].leave;
      return { id: l.id, group: l.group, d: ends && at > ends[0] && at < ends[1] ? l.fromArc : l.fromLabel,
               fromArc: l.fromArc, fromLabel: l.fromLabel, points: l.points, way: l.way };
    });
    // The ground ends half a box beyond the last device, but not more than half way to the next group.
    plan.areas = all.map(function (s, i) {
      var ring = plan.rings[s.ring], by = 0.62 * (tier.w + tier.gap) / ring.a, before = all[i - 1], after = all[i + 1];
      var reach = { x: ring.x, y: ring.y, a: ring.a + tier.w / 2 + 4, b: ring.b + tier.h / 2 + 4 };
      return { key: s.key, reach: reach, d: sector(hub, reach,
        before ? s.from - Math.min(by, Math.abs(s.from - before.to) / 2 - 0.012) : Math.max(0.02, s.from - by),
        after ? s.to + Math.min(by, Math.abs(after.from - s.to) / 2 - 0.012) : Math.min(FULL - 0.02, s.to + by)) };
    });
    return plan;
  }

  /* The part of an arc that is drawn, as two angles. An end that would show only a little
   * beside the label (STUB) stops under it. null when both would. */
  function shown(hub, from, to, label) {
    var before = 0, after = 0, first = null, last, p = onRing(hub, from), steps = Math.ceil((to - from) / 0.01);
    for (var i = 0; i <= steps; i++) {
      var phi = from + (to - from) * i / steps, q = onRing(hub, phi), far = Math.hypot(q.x - p.x, q.y - p.y);
      if (overlap(box(q.x, q.y, 0, 0), label)) { first = first == null ? phi : first; last = phi; after = 0; }
      else if (first == null) before += far;
      else after += far;
      p = q;
    }
    if (first == null) return before < STUB ? null : [from, to];         // the label lies beside its arc
    var under = (first + last) / 2;
    return before < STUB && after < STUB ? null : [before < STUB ? under : from, after < STUB ? under : to];
  }

  /* The ground of a group: from its arc to just beyond its outermost device. */
  function sector(inner, outer, from, to) {
    var a = onRing(outer, from), d = onRing(inner, to);
    return "M" + xy(a.x, a.y) + along(outer, from, to) + "L" + xy(d.x, d.y) + along(inner, to, from) + "Z";
  }

  /* The same picture without some of its devices (`gone`: their ids as keys). Nothing moves:
   * their places stay free, and a group that has no other device is not drawn. */
  function without(plan, gone) {
    var out = {}, left = {};
    function here(d) { return !gone[d.id]; }
    function used(g) { return left[g.key]; }
    Object.keys(plan).forEach(function (k) { out[k] = plan[k]; });
    out.nodes = plan.nodes.filter(here);
    out.links = plan.links.filter(here);
    out.nodes.forEach(function (d) { left[d.group] = true; });
    ["chips", "trunks", "buses", "areas"].forEach(function (k) { out[k] = plan[k].filter(used); });
    return plan.hub ? arcs(out) : out;
  }

  /* Which device of a group stands on which of its places. In a first picture they follow
   * the addresses. Devices that were on the map before (`keep`: see places()) come as near to
   * where they were as the new places allow. */
  function settle(plan, keep) {
    var groups = {}, sx = plan.width / keep.width, sy = plan.height / keep.height;
    plan.nodes.forEach(function (n, i) { (groups[n.group] = groups[n.group] || []).push(i); });
    Object.keys(groups).forEach(function (key) {
      var mine = groups[key], ids = mine.map(function (i) { return plan.nodes[i].id; });
      var far = ids.map(function (id) {           // from the old place of each to all the new ones
        var was = keep.at[id];
        return mine.map(function (i) {
          var b = plan.nodes[i].box;
          return was ? Math.hypot(b.x + b.w / 2 - was.x * sx, b.y + b.h / 2 - was.y * sy) : 0;
        });
      });
      var a = trade(far, ids.map(function (id, i) { return i; })), b = trade(far, nearest(far, ids, keep.at));
      var best = sum(far, b) < sum(far, a) ? b : a;
      best.forEach(function (slot, i) { plan.nodes[mine[slot]].id = plan.links[mine[slot]].id = ids[i]; });
    });
  }
  function sum(far, to) { return to.reduce(function (n, slot, i) { return n + far[i][slot]; }, 0); }
  function nearest(far, ids, at) {
    var pairs = [], to = [], used = {}, next = 0;
    far.forEach(function (row, i) { if (at[ids[i]]) row.forEach(function (d, slot) { pairs.push([d, i, slot]); }); });
    pairs.sort(function (a, b) { return a[0] - b[0] || a[1] - b[1] || a[2] - b[2]; });
    pairs.forEach(function (p) {
      if (to[p[1]] != null || used[p[2]]) return;
      to[p[1]] = p[2];
      used[p[2]] = true;
    });
    for (var i = 0; i < far.length; i++) {        // the new ones take what is left
      if (to[i] != null) continue;
      while (used[next]) next++;
      to[i] = next;
      used[next] = true;
    }
    return to;
  }
  function trade(far, to) {                       // two devices swap places when that is shorter
    for (var again = true, turns = 0; again && turns < 30; turns++) {
      again = false;
      for (var i = 0; i < to.length; i++) {
        for (var j = i + 1; j < to.length; j++) {
          if (far[i][to[i]] + far[j][to[j]] <= far[i][to[j]] + far[j][to[i]] + 0.5) continue;
          var slot = to[i];
          to[i] = to[j];
          to[j] = slot;
          again = true;
        }
      }
    }
    return to;
  }

  function radial(o, need) {
    var start = clamp(o.height, 480, 1400);
    if (need <= 10) start = Math.min(start, 560 + 12 * need);
    // The canvas may grow beyond the room there is, because a page scrolls; a screen does not.
    var most = o.fixed ? start : Math.max(start, 1000);
    var more = Math.max(1, o.width * start / USUAL), best = null;
    function tall(height) { return SCROLL * Math.max(0, height - start) + (HIGHER - SCROLL) * Math.max(0, height - o.screen); }
    function weight(size) { return SMALL[size.name] + CUT * cutNames(o, size); }
    var same = o.keep && refreshed(o, need);
    if (same) {
      same.cost += weight(same.tier) + tall(same.height);
      if (same.cost <= same.how.cost + WORSE) return same;     // compared with the first one, however often it was refreshed
    }
    var here = start;
    if (o.keep && !o.fixed) here = clamp(o.keep.room, start, most);        // else everything moves
    function search(close) {
      TIERS.forEach(function (tier, t) {
        if (tier.max * more < need) return;
        var first = need <= 10 * more ? 1 : 2, last = t < 2 ? 2 : t === 2 ? 4 : 14, one = sized(tier, tier.w, 1);
        (needsTwo(one, o.widest) ? [sized(tier, tier.w, 2), one] : [one]).forEach(function (size) {
          var least = weight(size) + (o.keep && o.keep.size !== size.name + size.lines ? CHANGED : 0);
          for (var H = here; ; H = Math.min(most, H + 25)) {
            // the least it can cost from here on
            if (best && least + tall(H - 150) >= best.cost) break;
            var plan = atHeight(o, size, H, first, last, close);
            if (plan) {
              plan.cost += least + tall(plan.height);
              if (!best || plan.cost < best.cost) best = plan;
            }
            if (H >= most) break;
          }
        });
      });
    }
    search(false);
    // A label without a name or on the line to another one is the last resort: before one is
    // drawn, many more places are tried.
    if (best && best.poor) search(true);
    if (best) best.how.cost = best.cost;
    if (best && o.keep) settle(best, o.keep);
    return best;
  }
  /* The map as it was, with a few devices more or less: nothing else moves. null when there is
   * no place for a new one, or when too many places would be empty. */
  function refreshed(o, need) {
    var keep = o.keep, how = keep.how;
    if (!how || keep.width !== o.width || how.fixed !== o.fixed || (o.fixed && keep.room > o.height)) return null;
    var tier = TIERS.filter(function (t) { return t.name === how.tier; })[0];
    var plan = tryRadial(o, sized(tier, tier.w, how.lines), keep.room, how.k, how.apart, {}, true, keep);
    return plan && plan.free.length <= 0.4 * (need + plan.free.length) ? plan : null;
  }
  function atHeight(o, tier, H, first, last, close) {
    for (var k = first, known = {}; k <= last; k++) {
      // Two rings 1.42 boxes apart can never touch; staggered ones often do not either.
      for (var apart = k === 2 ? 1.14 : 1.42; apart < 1.43; apart += 0.14) {
        var plan = tryRadial(o, tier, H, k, apart, known, close);
        // With more rings there is less room inside. Only the last size there is tries them all.
        if (plan || known.cramped && tier.max < Infinity) return plan;
      }
    }
    return null;
  }

  /* --------------------------------------------------------------- blocks ---- */
  function stack(o, need) {
    var W = o.width, narrow = W < 520, mid = W / 2, SPINE = 13, LEFT = 26, RIGHT = 6;
    var tier = null, i, tall = o.routerLines === 2 ? 18 : 0;
    for (i = narrow && !o.folded ? 1 : 0; i < TIERS.length; i++) if (need <= TIERS[i].max) { tier = TIERS[i]; break; }
    var room = W - LEFT - RIGHT, columns = Math.max(1, Math.floor(room / CELLS[tier.name]));
    function label(n) { return Math.min(tier.w, Math.floor(room / n) - 2); }
    // Two lines in a narrow column are not enough for many of the names: one column less.
    if (columns > 3 && cutNames(o, sized(tier, label(columns), 2)) > need / 10) columns--;
    var cell = room / columns;
    // Here the label may be as wide as its column, never wider.
    tier = sized(tier, label(columns), 1);
    if (needsTwo(tier, o.widest)) tier = sized(tier, tier.w, 2);
    var internet = { x: mid, y: 56, r: 24, box: box(mid - 42, 8, 84, 74) };
    var router = { x: mid, y: 156, r: 32 };
    router.box = box(mid - 78, router.y - 35, 156, 106 + tall);
    var y = router.box.y + router.box.h + 14, nodes = [], chips = [], areas = [], links = [], buses = [], trunks = [];
    var turn = router.y + 14;
    var down = "M" + xy(router.x, router.y) + "H" + round(SPINE + 14) + "Q" + xy(SPINE, router.y) + " " + xy(SPINE, turn);
    o.groups.forEach(function (g, at) {
      var top = y, sizes = chipSizes(g, o.measure), form = sizes[0].w <= W - 16 ? 0 : 1;
      var w = Math.min(sizes[form].w, W - 16), bus = "";
      var chip = { key: g.key, x: 6 + w / 2, y: top + 8 + CHIP_H / 2, w: w, h: CHIP_H, form: form };
      chip.box = box(6, top + 8, w, CHIP_H);
      chips.push(chip);
      // All groups hang on one line down the left side: only the longest part is drawn.
      trunks.push({ key: g.key, d: down + "V" + round(chip.y), shared: at < o.groups.length - 1 });
      y = chip.box.y + CHIP_H + 6;
      for (var n = 0; n < g.items.length; n++) {
        var column = n % columns, rail = y + 4;
        if (column === 0 && n) { y += tier.h + 14; rail = y + 4; }
        var bx = LEFT + cell * (column + 0.5), node = nodeAt(g.items[n], g.key, bx, rail + 8 + tier.h / 2, tier);
        var corner = "V" + round(rail - 6) + "Q" + xy(SPINE, rail) + " " + xy(SPINE + 6, rail) + "H" + round(bx - 5);
        var off = "Q" + xy(bx, rail) + " " + xy(bx, rail + 5) + "V" + round(node.y);
        nodes.push(node);
        if (column === columns - 1 || n === g.items.length - 1) bus += "M" + xy(SPINE, chip.y) + corner;
        links.push({ id: node.id, group: g.key, d: "M" + xy(bx - 5, rail) + off, way: down + corner + off,
                     points: [[router.x, router.y], [SPINE + 6, router.y], [SPINE, turn], [SPINE, rail], [bx, rail], [bx, node.y]] });
      }
      if (g.items.length) y += tier.h + 12;
      if (bus) buses.push({ key: g.key, d: bus });
      y += 8;
      areas.push({ key: g.key, d: roundRect(2, top, W - 4, y - top, 14) });
      y += 10;
    });
    return { mode: "stack", tier: tier, width: W, height: Math.ceil(y), cost: 0, internet: internet, router: router, hub: null, rings: [],
             nodes: nodes, chips: chips, areas: areas, buses: buses, trunks: trunks, links: links };
  }

  function roundRect(x, y, w, h, r) {
    return "M" + xy(x + r, y) + "h" + round(w - 2 * r) + "a" + r + " " + r + " 0 0 1 " + r + " " + r +
      "v" + round(h - 2 * r) + "a" + r + " " + r + " 0 0 1 -" + r + " " + r + "h" + round(2 * r - w) +
      "a" + r + " " + r + " 0 0 1 -" + r + " -" + r + "v" + round(2 * r - h) +
      "a" + r + " " + r + " 0 0 1 " + r + " -" + r + "Z";
  }

  /* ------------------------------------------------------------- the whole ---- */
  /* input:  {width, height, screen, groups: [{key, label, short, tally, items: [{id, twin, one, two}]}],
   *          open, widest, routerLines, keep, fixed, measure}
   *         `height` is the room below the words of the page, `screen` the height of the window.
   *         The result says how much is used, never more than `height` when that is `fixed`.
   *         `one` and `two` come from nameWidths(); `widest` is the widest `one` unless it is
   *         given. `twin`: another id that the device may have had on the map until now.
   *         `tally`: the count as it is written on the label. `open` names the group that is
   *         unfolded when there are too many devices for one picture; then only that group is
   *         drawn. `routerLines`: 2 when the router's name needs them. `keep`: what places()
   *         said about the map until now: on a wide canvas its devices stay where they are.
   * result: {mode, tier, width, height, cost, internet, router, hub, rings, nodes, chips,
   *          areas, buses, trunks, links, folded, bubbles}: positions are canvas pixels, x and y
   *          the centre of a disc or of a ring. A trunk leads from the router to a group, its
   *          bus along the group (none when the label would hide it), a link from there to one
   *          device; `way` is the whole way from the router to the device as one path, `points`
   *          the same as corners. A node is `crossed` when the line to another one runs behind
   *          its words. */
  function layout(input) {
    var keep = input.keep && input.keep.room ? input.keep : null;      // blocks do not move
    var groups = (input.groups || []).map(function (g) {
      var items = g.items || [], count = g.count == null ? items.length : g.count;
      return { key: g.key, label: g.label || g.key, short: g.short, items: items, count: count,
               tally: g.tally == null ? String(count) : g.tally };
    });
    var total = groups.reduce(function (n, g) { return n + g.items.length; }, 0);
    var folded = total > FOLD_FROM, bubbles = {};
    if (folded && input.open) groups = groups.filter(function (g) { return g.key === input.open; });
    else if (folded) {
      var most = groups.reduce(function (n, g) { return Math.max(n, g.count); }, 1);
      groups.forEach(function (g) {
        // A bubble takes the place of a device; the larger its disc, the more devices.
        bubbles[g.key] = round(17 + 11 * Math.sqrt(g.count / most));
        g.items = [{ id: "group:" + g.key }];
      });
    }
    groups = groups.filter(function (g) { return g.items.length; });
    var need = groups.reduce(function (n, g) { return n + g.items.length; }, 0);
    var widest = input.widest != null ? input.widest : groups.reduce(function (most, g) {
      return g.items.reduce(function (most, d) { return Math.max(most, d.one || 0); }, most);
    }, 0);
    var height = input.height || 640;
    var o = { width: Math.max(240, input.width || 0), height: height, screen: Math.max(height, input.screen || height + 250), groups: groups,
              widest: folded && !input.open ? 0 : widest,                       // a bubble has no name
              routerLines: input.routerLines || 1, keep: keep, folded: folded, fixed: !!input.fixed, measure: input.measure || estimate };
    var plan = (o.width >= NARROW && radial(o, need)) || stack(o, need);
    plan.folded = folded;
    plan.bubbles = bubbles;
    return plan;
  }

  /* Where everything is, to be handed to the next layout() as `keep`: the size of the map and
   * of its discs, how it was made, what is free, and by id the place of every device. */
  function places(plan) {
    var at = {};
    plan.nodes.forEach(function (n) {
      at[n.id] = { x: n.box.x + n.box.w / 2, y: n.box.y + n.box.h / 2, ring: n.ring, phi: n.phi, group: n.group };
    });
    return { width: plan.width, height: plan.height, room: plan.room, spare: plan.spare, size: plan.tier.name + plan.tier.lines,
             how: plan.how, free: plan.free, at: at };
  }

  /* The way of a device to the internet, as points from the internet to the device. */
  function route(plan, id) {
    var out = [[plan.internet.x, plan.internet.y], [plan.router.x, plan.router.y]];
    for (var i = 0; i < plan.links.length; i++) {
      if (plan.links[i].id === id) return out.concat(plan.links[i].points.slice(1));
    }
    return out;
  }

  /* Overlapping or outlying boxes of a plan, for the tests: [] when all is well. */
  function faults(plan) {
    var all = [["internet", plan.internet.box], ["router", plan.router.box]], out = [];
    plan.nodes.forEach(function (n) { all.push(["device " + n.id, n.box]); });
    plan.chips.forEach(function (c) { all.push(["label " + c.key, c.box]); });
    if (plan.mode === "radial") {
      // Beside its disc the router leaves room for a label; its box is as wide as its name.
      var r = plan.router;
      all[1] = ["router", box(r.x - r.r - 5, r.y - r.r - 5, 2 * r.r + 10, 2 * r.r + 10)];
      all.push(["the router's name", box(r.box.x, r.y + r.r, r.box.w, r.box.y + r.box.h - r.y - r.r)]);
      all.push(["the line to the internet", box(r.x - 4, plan.internet.box.y + plan.internet.box.h, 8,
                                               r.y - r.r - 6 - plan.internet.box.y - plan.internet.box.h)]);
    }
    for (var i = 0; i < all.length; i++) {
      if (!inside(all[i][1], plan.width, plan.height)) out.push(all[i][0] + " is outside");
      for (var j = i + 1; j < all.length; j++) {
        if (plan.mode === "radial" && i === 1 && j === all.length - 2) continue;      // a disc and its own name
        if (overlap(all[i][1], all[j][1])) out.push(all[i][0] + " on " + all[j][0]);
      }
    }
    return out;
  }

  /* Lines that run behind the disc of another device: they would tell a wrong story. */
  function behind(plan) {
    var out = [];
    plan.links.forEach(function (l) {
      for (var i = 1; i < l.points.length; i++) {
        var a = l.points[i - 1], b = l.points[i], steps = Math.ceil(Math.hypot(b[0] - a[0], b[1] - a[1]) / 4);
        for (var s = 0; s <= steps; s++) {
          var x = a[0] + (b[0] - a[0]) * s / steps, y = a[1] + (b[1] - a[1]) * s / steps;
          for (var n = 0; n < plan.nodes.length; n++) {
            var o = plan.nodes[n], text = l.id + " behind " + o.id;
            if (o.id !== l.id && Math.hypot(x - o.x, y - o.y) < o.r && out.indexOf(text) < 0) out.push(text);
          }
        }
      }
    });
    return out;
  }

  var api = { layout: layout, without: without, places: places, nameWidths: nameWidths, route: route, faults: faults, behind: behind,
              TIERS: TIERS, NARROW: NARROW, FOLD_FROM: FOLD_FROM };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.TopologyLayout = api;
})(typeof window !== "undefined" ? window : this);
