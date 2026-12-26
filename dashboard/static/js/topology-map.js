/* Sentinel - draws the Topology page: the map, its three views, search, zoom, and the panel
 * that explains one thing at a time.
 *
 * What is said comes from the server (dashboard/topology_data.py), where things go from
 * topology-layout.js; this file only draws. Devices choose their own names, so a name is
 * only ever set as text, never as markup.
 */
(function () {
  "use strict";
  var L = window.TopologyLayout;
  function $(id) { return document.getElementById(id); }
  var page = $("topology"), stage = $("tp-stage"), room = $("tp-room"), canvas = $("tp-canvas"), view = $("tp-view"),
      lines = $("tp-lines"), dotsBox = $("tp-dots"), box = $("tp-nodes"), panel = $("tp-panel"), dock = $("tp-dock"),
      tip = $("tp-tip"), search = $("tp-search"), found = $("tp-found");
  if (!page || !L) return;

  var BAD = { critical: 1, high: 1, medium: 1 };
  // what changed about a device, the same words as in topology_data.MARKS
  var TAGS = { "new": "New", finding: "Finding", ports: "Ports", moved: "Moved", back: "Back", resolved: "Resolved" };
  var pinned = page.getAttribute("data-run") || "";
  var url = new URLSearchParams(location.search);
  var state = { view: "devices", q: "", group: "", open: "", chosen: "" };
  var data = null, byId = {}, plan = null, drawn = {}, chips = {}, opening = false;
  var narrow = window.matchMedia("(max-width:988px)");         // no room for a panel beside the map
  var calm = window.matchMedia("(prefers-reduced-motion:reduce)");

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }
  function add(parent) {
    for (var i = 1; i < arguments.length; i++) if (arguments[i]) parent.appendChild(arguments[i]);
    return parent;
  }
  function svg(tag, attrs) {
    var e = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    return e;
  }
  function icon(name) {
    return add(svg("svg", { "class": "ic", viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": 1.75,
                            "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" }),
               svg("use", { href: "#ic-" + name }));
  }
  function disc(name) { return add(el("span", "tp-disc"), icon(name)); }
  function show(e, on) { if (e) e.hidden = !on; }
  function each(list, act) { Array.prototype.forEach.call(list, act); }
  function plural(n, one) { return n + " " + one + (n === 1 ? "" : "s"); }

  /* ------------------------------------------------------------- the data ---- */
  function take(d) {
    data = d;
    byId = Object.create(null);
    plans = {};
    everyone().forEach(function (r) {
      byId[r.id] = r;
      r.words = [r.name, r.names.join(" "), r.place, r.ip, r.mac, r.vendor, r.device_type,
                 data.kinds[r.kind].label, (group(r.group) || {}).label, r.worst,
                 r.services.map(function (s) { return s.name + " " + s.port; }).join(" ")]
        .join(" ").toLowerCase();
    });
  }
  /* Data as text, the same for the same data: the page and the API order their keys
   * differently. */
  function plain(value) {
    return JSON.stringify(value, function (key, v) {
      if (key === "words") return undefined;
      if (!v || typeof v !== "object" || Array.isArray(v)) return v;
      return Object.keys(v).sort().reduce(function (out, k) { out[k] = v[k]; return out; }, {});
    });
  }
  function everyone() { return data.hosts.concat(data.extra, data.changes.missing); }
  function group(key) {
    for (var i = 0; i < data.groups.length; i++) if (data.groups[i].key === key) return data.groups[i];
    return null;
  }
  function groupKey(id) { return id.indexOf("group:") === 0 ? id.slice(6) : ""; }
  function hubId() { return (data.router && data.router.ip) || "hub"; }
  function kind(row) { return data.kinds[row.kind]; }
  function missing(row) { return !!row.change && row.change.state === "missing"; }
  function rank(row) { return ["", "info", "low", "medium", "high", "critical"].indexOf(row.worst); }
  function unsure(row) { return row.found && row.role !== "core" && row.checked !== "scanned"; }
  function doubt(row) {
    return data.run.running ? "Its ports have not all been checked yet"
      : row.checked === "partial" ? "Not all of its ports were checked" : "Its ports were not checked";
  }

  /* The devices a view shows, without the router: it has its own place. */
  function matches(row) {
    return state.q.toLowerCase().split(/\s+/).every(function (w) { return row.words.indexOf(w) >= 0; });
  }
  function shown() {
    var hub = hubId();
    return everyone().filter(function (r) {
      return r.id !== hub && (state.view === "changes" || !missing(r)) && (!state.group || r.group === state.group) && matches(r);
    });
  }
  function members(key) { return shown().filter(function (r) { return r.group === key; }); }
  function attention(key) { return distinct(members(key).filter(function (r) { return BAD[r.worst]; })); }
  function needs(n) { return (n === 1 ? " needs" : " need") + " attention"; }
  /* The classes of a group whose devices need attention: those of its worst one. */
  function worstOf(key) {
    var worst = members(key).reduce(function (a, r) { return rank(r) > rank(a) ? r : a; }, { worst: "" }).worst;
    return BAD[worst] ? " is-bad sev-" + worst : "";
  }
  /* The groups whose devices nobody could check, but for those that have a "!" anyway. That is
   * said once, on the label, and not on every disc. */
  var vague = {};
  function blur(rows) {
    vague = {};
    data.groups.forEach(function (g) {
      var rest = rows.filter(function (r) { return r.group === g.key && r.role !== "core" && !missing(r) && !BAD[r.worst]; });
      vague[g.key] = rest.length > 2 && rest.every(unsure);
    });
  }
  /* One row per device: one that had two addresses in the scan is drawn at both. */
  function distinct(rows) {
    var seen = Object.create(null);
    return rows.filter(function (r) { return !seen[r.key] && (seen[r.key] = true); });
  }
  function doubts(rows) {
    var sure = {};
    rows.forEach(function (r) { if (!unsure(r)) sure[r.key] = true; });
    var of = distinct(rows.filter(function (r) { return !sure[r.key]; }));
    if (!of.length) return "";
    return "The ports of " + plural(of.length, "device") + (data.run.running ? " have not all been checked yet"
      : of.some(function (r) { return r.checked === "partial"; }) ? " were not all checked" : " were not checked");
  }
  /* "4 +1": four devices, and one that only the earlier scan saw. */
  function tally(rows) {
    rows = distinct(rows);
    var old = rows.filter(missing).length;
    return rows.length - old + (old ? " +" + old : "");
  }
  function counted(rows) {
    rows = distinct(rows);
    var old = rows.filter(missing).length;
    return plural(rows.length - old, "device") + (old ? ", and " + old + " not seen in this scan" : "");
  }

  /* ---------------------------------------------------------- where it goes ---- */
  var pen = document.createElement("canvas").getContext("2d"), widths = Object.create(null), grow = 0;
  function measure(text, px, font) {
    pen.font = font || "600 " + px + "px InterS, sans-serif";
    return pen.measureText(text).width;
  }
  function full() { return document.fullscreenElement === stage; }
  function item(row) {
    var w = widths[row.name] || (widths[row.name] = L.nameWidths(row.name, measure));
    // a device that a newer scan does not see has another id, but the same place
    return { id: row.id, twin: missing(row) ? row.ip : "was-" + row.ip, one: w.one, two: w.two };
  }
  function layout(rows, more) {
    var hub = byId[hubId()], open = state.open || state.group, groups = [];
    data.groups.forEach(function (g) {
      var mine = rows.filter(function (r) { return r.group === g.key; });
      if (!mine.length) return;
      groups.push({ key: g.key, label: g.label, short: g.short, count: distinct(mine).length,
                    tally: rows.length > L.FOLD_FROM && !open ? "" : tally(mine),       // a bubble has the number itself
                    // those of the earlier scan at the end, where a free place is hardly seen
                    items: mine.filter(function (r) { return !missing(r); }).concat(mine.filter(missing)).map(item) });
    });
    return L.layout(Object.assign({
      groups: groups, open: open, measure: measure, width: Math.floor(canvas.clientWidth / grow), fixed: full(),
      height: full() ? Math.floor(room.clientHeight / grow) : Math.max(560, Math.min(900, window.innerHeight - 250)),
      screen: full() ? 0 : window.innerHeight,
      routerLines: hub && measure(hub.name, 15, "700 15px 'Space Grotesk', sans-serif") > 130 ? 2 : 1
    }, more));
  }

  /* Each map is worked out once and kept until the data or the canvas changes, so a device
   * is where it was when a view or a filter is left and entered again. */
  var plans = {}, whole = {};                   // `whole`: the last map of all devices, alone and beside the panel
  function once(name, make) {
    if (Object.keys(plans).length > 40) plans = {};
    return plans[name] || (plans[name] = make());
  }
  function anew() { plans = {}; whole = {}; grow = 0; }
  /* In full screen everything grows with the screen, but not so far that the names do not fit.
   * A screen lower than the map can be shrinks it, because there is nothing to scroll. */
  function scale() {
    if (!full()) return 1;
    var most = Math.max(1, Math.min(1.6, room.clientWidth / 1500, room.clientHeight / 800)), best = most, least = Infinity;
    var rows = everyone().filter(function (r) { return r.id !== hubId(); }), high = Math.max(150, room.clientHeight), map;
    for (grow = most; grow > 0.9 && least > 10; grow -= 0.06) {
      var p = layout(rows), cost = p.cost + 40 * (most - grow);
      if (cost < least) { least = cost; best = grow; map = p; }
    }
    for (grow = best; map.height * grow > high + 1 && grow > 0.25; map = layout(rows)) {
      grow = map.mode === "radial" ? high / map.height : grow - 0.1;          // a list of groups needs more width
    }
    return grow;
  }

  /* The map for the current view and filter. All three views show the same picture: when only
   * a few devices are missing from this scan, the views that do not show them keep their
   * places free. `more`: what else the layout has to know for a map beside the panel. */
  function picture(more) {
    var side = more ? " beside" : "", part = [state.q, state.group, state.open].join("\n"), changes = state.view === "changes";
    function make(rows, keep) { return layout(rows, Object.assign({}, more, { keep: keep })); }
    if (part !== "\n\n") return once([part, state.view, side].join("\n"), function () { return make(shown(), more && more.keep); });

    var hub = hubId(), old = data.changes.missing, gone = {}, p, both;
    var was = whole[side] ? L.places(whole[side]) : more && more.keep;
    var now = data.hosts.concat(data.extra).filter(function (r) { return r.id !== hub; });
    var few = canvas.clientWidth >= L.NARROW && old.length <= Math.max(3, 0.15 * now.length) &&
      (now.length > L.FOLD_FROM || now.length + old.length <= L.FOLD_FROM);
    old.forEach(function (r) { gone[r.id] = true; });
    function all(keep) { return once("all" + side, function () { return make(now.concat(old), keep); }); }
    if (few && old.length) {
      both = all(was);
      p = changes ? both : once("now" + side, function () { return L.without(both, gone); });
    } else {
      p = both = once("now" + side, function () { return make(now, was); });
      if (changes && old.length) p = both = all(L.places(p));
    }
    whole[side] = both;
    return p;
  }
  /* Beside the open panel the map is drawn less wide, so that nothing is behind the panel;
   * if that would cost the names, the panel lies over a part of it. Where there is less room
   * than a map needs, all of it is shrunk to that room (`fits`). */
  function arrange() {
    var p = picture(), W = Math.floor((canvas.clientWidth - covered()) / grow), small = W * Math.min(1, grow) < L.NARROW;
    fits = 1;
    if (!covered() || p.mode !== "radial") return p;
    var wide = small ? Math.max(L.NARROW, W) : W, H = small ? Math.floor(p.height * wide / W) : p.height;
    var q = picture({ width: wide, height: H, screen: H, fixed: true, keep: L.places(p) });
    if (q.mode !== "radial" || !(small || q.tier.px || !p.tier.px)) q = p;
    if (small) fits = W / q.width;
    return q;
  }

  /* ---------------------------------------------------------------- drawing ---- */
  function still() { return calm.matches || page.classList.contains("is-still"); }

  /* Redraws everything. Whatever was there before moves to its new place. */
  function draw(glide) {
    if (!data || data.empty || !canvas.clientWidth) return;
    var before = plan, list = shown(), at = box.contains(document.activeElement) ? document.activeElement : null;
    if (list.length <= L.FOLD_FROM && !state.q && !state.group) state.open = "";       // nothing is folded any more
    blur(list);
    grow = grow || scale();
    plan = arrange();
    canvas.style.height = picture().height * grow + "px";      // the panel does not change it
    view.style.width = plan.width + "px";
    view.style.height = plan.height + "px";
    box.setAttribute("data-tier", plan.tier.name);
    stage.setAttribute("data-size", plan.tier.name);
    box.classList.toggle("is-tall", plan.tier.lines === 2);
    stage.setAttribute("data-mode", plan.mode);
    var moved = !before || before.width !== plan.width || spot(before) !== spot(plan);
    if (moved) resting = mouse;
    drawNodes();
    drawChips();
    rove();
    if (!before || still() || opening) drawLines();
    else if (moved) swapLines();
    else if (!lines.classList.contains("is-swapping")) drawLines();

    var hits = list.length + (state.q && byId[hubId()] && matches(byId[hubId()]) ? 1 : 0), none = !hits && !!(state.q || state.group);
    found.textContent = state.q ? hits + " found" : "";
    search.classList.toggle("is-used", !!state.q);
    show($("tp-none"), none);
    $("tp-none").style.top = (plan.router.box.y + plan.router.box.h + 20) * grow + "px";      // below the router
    strip();
    if (none) camera(0, 0, 0); else camera(cam.k, cam.x, cam.y, glide);
    mark();
    if (at && (!at.isConnected || at.classList.contains("is-leaving"))) carry(place(at.getAttribute("data-id")));
    stopDots();
    if (!opening) startDots(500);
  }
  function spot(p) { return p.nodes.map(function (n) { return n.id + "@" + n.x + "," + n.y; }).join(" "); }

  /* The line between the controls and the map: a way back to all groups, and a running scan. */
  function strip() {
    var only = plan && group(state.group || (plan.folded ? state.open : "")), running = scanning && follows();
    show($("tp-back"), !!only);
    show($("tp-only"), !!only);
    if (only) $("tp-only").textContent = only.label + ": " + counted(members(only.key));
    show($("tp-live"), running);
    show($("tp-strip"), !!only || running);
  }

  function put(e, x, y) { e.style.transform = "translate(" + x + "px," + y + "px)"; }

  /* The classes of a device; `worst`: how bad it is, as far as the view is about that. */
  function look(row, worst) {
    var c = "tp-node g-" + row.group;
    if (worst) c += " sev-" + worst;
    if (BAD[worst]) c += " is-bad";
    if (worst === "critical" || worst === "high") c += " is-alarm";
    if (row.role === "core") c += " is-self";
    if (row.id === hubId()) c += " is-router";
    else if (!row.named && row.role !== "core") c += " is-unnamed";
    var change = row.change ? row.change.state : data.changes.available && "same";
    if (change) c += change === "missing" ? " is-ghost" : " is-" + change;
    return c;
  }

  function spoken(row) {
    var words = [row.name], changed = state.view === "changes" && row.change && TAGS[row.change.state];
    if (row.named) words.push(kind(row).label);
    words.push(row.ip);
    if (missing(row)) words.push("not seen in this scan");
    else if (row.worst) words.push("worst finding " + row.worst);
    else words.push(unsure(row) ? doubt(row).toLowerCase() : "nothing found");
    if (changed) words.push(changed + ": " + row.change.notes.join(" "));
    return words.join(", ");
  }

  /* "New" in a small colour of its own. Where there is no room for the word, its first letter
   * stays (CSS). */
  function tag(row) {
    var word = TAGS[row.change.state], e = el("i", "tp-tag is-" + row.change.state, word.charAt(0));
    if (row.change.state === "finding") e.className += " sev-" + row.change.alarm;
    return add(e, el("span", "", word.slice(1)));
  }
  function sign(cls, text) { return el("i", "tp-mark " + cls, text); }

  /* Fills a button with what is known about a device, unless it says so already. */
  function dress(e, row) {
    // The Changes view is about what is new, not about what was as bad before.
    var changes = state.view === "changes", worst = changes ? (row.change && row.change.alarm) || "" : row.worst, bad = BAD[worst] && worst;
    var doubtful = !changes && !bad && unsure(row) && (row.id === hubId() || !vague[row.group]), tail = row.id === hubId() ? row.ip : row.tail;
    var changed = changes && row.change && TAGS[row.change.state], label = spoken(row);
    var says = [look(row, worst), row.name, tail, bad, doubtful, changed, label].join("\n");
    if (e.says === says) return;
    e.says = says;
    var lit = e.classList.contains("is-lit"), fresh = e.classList.contains("is-fresh");
    e.className = look(row, worst) + (lit ? " is-lit" : "") + (fresh ? " is-fresh" : "");
    e.textContent = "";
    add(e, disc(kind(row).icon), add(el("span", "tp-name"), el("span", "", row.name)), el("span", "tp-tail", tail),
        bad ? sign("is-bad sev-" + bad, "!") : doubtful ? sign("is-unsure", "?") : null, changed ? tag(row) : null);
    e.setAttribute("aria-label", label);
  }

  function button(id, cls) {
    var e = el("button", cls);
    e.type = "button";
    e.tabIndex = -1;
    e.setAttribute("data-id", id);
    return e;
  }

  function drawNodes() {
    var keep = {}, last = null, first = !Object.keys(drawn).length;
    function one(id, b, fill) {
      var d = drawn[id];
      keep[id] = 1;
      if (!d) {
        d = drawn[id] = button(id, "tp-node");
        if (!first) arrive(d);
        put(d, b.x, b.y);
        box.insertBefore(d, last ? last.nextSibling : box.firstChild);
      }
      fill(d);
      d.style.width = b.w + "px";
      d.style.height = b.h + "px";
      put(d, b.x, b.y);
      last = d;
      return d;
    }
    one("internet", plan.internet.box, function (e) {
      if (e.firstChild) return;
      e.className = "tp-node is-internet g-network";
      add(e, disc("globe"), el("span", "tp-name", "Internet"));
      e.setAttribute("aria-label", "Internet");
    }).style.setProperty("--r", plan.internet.r + "px");
    one(hubId(), plan.router.box, function (e) {
      if (byId[hubId()]) return dress(e, byId[hubId()]);
      e.className = "tp-node is-router g-unknown";
      e.textContent = "";
      add(e, disc("network"), el("span", "tp-name", "One network"), el("span", "tp-tail", data.network));
      e.setAttribute("aria-label", "This network. No router was recognised.");
    }).style.setProperty("--r", plan.router.r + "px");

    var order = {}, at = {};
    plan.chips.forEach(function (c, i) { order[c.key] = i; at[c.key] = 0; });
    plan.nodes.forEach(function (n) {
      var bubble = !!groupKey(n.id), r = bubble ? plan.bubbles[n.group] : n.r;
      var e = one(n.id, n.box, function (e) { if (bubble) inflate(e, n.group); else dress(e, byId[n.id]); });
      e.classList.toggle("is-crossed", !!n.crossed);
      e.style.setProperty("--r", r + "px");
      e.firstChild.style.marginTop = bubble ? n.r - r + "px" : "";
      if (opening) e.style.setProperty("--d", wait(order[n.group], at[n.group]++, plan.nodes.length) + "ms");
    });
    Object.keys(drawn).forEach(function (id) {
      if (keep[id]) return;
      leave(drawn[id]);
      delete drawn[id];
    });
  }

  /* A whole group in one disc: how many devices, and what the view is about. */
  function inflate(e, key) {
    var mine = members(key), bad = attention(key).length, changed = mine.filter(function (r) { return r.change && r.change.state !== "same"; }).length;
    var says = state.view === "changes" ? (changed ? changed + " with changes" : "No change known") : bad ? bad + needs(bad) : "Show devices";
    e.className = "tp-node is-bubble g-" + key + (state.view === "changes" ? "" : worstOf(key));
    e.textContent = "";
    add(e, el("span", "tp-disc", mine.length - mine.filter(missing).length), el("span", "tp-name", says), bad && state.view !== "changes" ? sign("is-bad", "!") : null);
    e.setAttribute("aria-label", group(key).label + ", " + counted(mine) + (says === "Show devices" ? "" : ", " + says) + ". Shows the devices.");
  }

  /* When a device appears on opening: group by group, all within about a second. */
  function wait(g, i, all) {
    var groups = Math.max(1, plan.chips.length - 1);
    return Math.round(120 + (g || 0) * Math.min(120, 420 / groups) + (i || 0) * Math.min(26, 380 / all));
  }

  function arrive(e) {
    if (still()) return;
    e.classList.add("is-fresh");
    setTimeout(function () { e.classList.remove("is-fresh"); }, 500);
  }
  /* It fades away. Meanwhile it is not there for the keyboard and the pointer. */
  function leave(e) {
    if (still()) { e.remove(); return; }
    e.classList.add("is-leaving");
    e.tabIndex = -1;
    setTimeout(function () { e.remove(); }, 260);
  }

  function drawChips() {
    var keep = {};
    plan.chips.forEach(function (c, i) {
      var g = group(c.key), e = chips[c.key], mine = members(c.key), bad = attention(c.key).length, unknown = vague[c.key];
      keep[c.key] = 1;
      if (!e) {
        e = chips[c.key] = button("group:" + c.key, "tp-chip");
        if (plan.nodes.length && !opening) arrive(e);
        box.appendChild(e);
      }
      e.className = "tp-chip g-" + c.key + (c.form === 2 ? " is-card" : "") + worstOf(c.key) +
        (e.classList.contains("is-fresh") ? " is-fresh" : "") + (e.classList.contains("is-lit") ? " is-lit" : "");
      e.textContent = "";
      add(e, icon(g.icon), c.form < 3 ? el("span", "", c.form ? g.short : g.label) : null,
          plan.bubbles[c.key] ? null : el("b", "", tally(mine)),
          bad ? sign("is-bad", bad) : null, unknown ? sign("is-unsure", "?") : null);
      e.setAttribute("aria-label", [g.label, counted(mine), bad ? bad + needs(bad) : "", unknown ? doubts(mine).toLowerCase() : ""]
        .filter(Boolean).join(", ") + ". Explains the group.");
      e.style.width = c.w + "px";
      e.style.height = c.h + "px";
      if (opening) e.style.setProperty("--d", wait(i, 0, 1) + "ms");
      put(e, c.x - c.w / 2, c.y - c.h / 2);
    });
    Object.keys(chips).forEach(function (key) {
      if (keep[key]) return;
      leave(chips[key]);
      delete chips[key];
    });
  }

  var swapping = null;
  function swapLines() {          // the old lines fade while the discs travel
    lines.classList.add("is-swapping");
    clearTimeout(swapping);
    swapping = setTimeout(function () {
      drawLines();
      requestAnimationFrame(function () { lines.classList.remove("is-swapping"); });
    }, 330);
  }

  function drawLines() {
    var P = plan, R = P.router, I = P.internet, guess = !data.router.ip || data.router.assumed;
    clearTimeout(swapping);
    lines.classList.remove("is-swapping");
    lines.textContent = "";
    lines.setAttribute("viewBox", "0 0 " + P.width + " " + P.height);
    var from = "transform-origin:" + R.x + "px " + R.y + "px", defs = add(lines, svg("defs", {})).lastChild;
    var wan = "M" + I.x + " " + I.y + "L" + R.x + " " + R.y;
    P.rings.forEach(function (r) {
      add(lines, svg("ellipse", { cx: r.x, cy: r.y, rx: r.a, ry: r.b, "class": "tp-ring" }));
    });
    P.areas.forEach(function (a, i) {
      var ground = svg("path", { d: a.d, "class": "tp-ground g-" + a.key, "data-group": a.key, style: "--d:" + wait(i, 0, 1) + "ms" });
      if (P.hub) {                 // like light from its arc, gone behind its last device
        var R2 = a.reach, near = Math.min(0.9, P.hub.a / R2.a);
        add(defs, add(svg("radialGradient", { id: "tp-ground-" + a.key, "class": "g-" + a.key, gradientUnits: "userSpaceOnUse", cx: 0, cy: 0,
          r: R2.a, gradientTransform: "translate(" + R2.x + " " + R2.y + ") scale(1 " + R2.b / R2.a + ")" }),
          svg("stop", { offset: near * 0.8, "class": "tp-stop-in" }), svg("stop", { offset: (1 + near) / 2, "class": "tp-stop-mid" }),
          svg("stop", { offset: 1, "class": "tp-stop-out" })));
        ground.style.fill = "url(#tp-ground-" + a.key + ")";
      } else ground.classList.add("is-block");
      add(lines, ground);
    });
    add(lines, svg("path", { d: wan, "class": "tp-wan-glow" }), svg("path", { d: wan, "class": "tp-wan" + (guess ? " is-dashed" : "") }));
    P.trunks.forEach(function (t, i) {
      var g = svg("g", { "class": "tp-bundle g-" + t.key, "data-group": t.key, style: from + ";--d:" + wait(i, 0, 1) + "ms" });
      P.links.forEach(function (l) {
        if (l.group !== t.key) return;
        var row = byId[l.id], cls = "tp-link";
        if (row && row.elsewhere) cls += " is-dashed";
        if (row && row.change) cls += missing(row) ? " is-ghost" : " is-" + row.change.state;
        add(g, svg("path", { d: l.d, "class": cls }));
      });
      // On a phone all groups hang on one line down the side: the longest part of it is enough.
      if (!t.shared) add(g, svg("path", { d: t.d, "class": "tp-trunk" }));
      P.buses.forEach(function (b) {
        if (b.key === t.key) add(g, svg("path", { d: b.d, "class": "tp-bus-glow" }), svg("path", { d: b.d, "class": "tp-bus" }));
      });
      add(lines, g);
    });
    // The Risk view colours the whole way to each device that needs attention, the worst on top.
    P.links.map(function (l) { return { way: l.way, row: byId[l.id] }; })
      .filter(function (a) { return a.row && BAD[a.row.worst]; })
      .sort(function (a, b) { return rank(a.row) - rank(b.row); })
      .forEach(function (a) { add(lines, svg("path", { d: a.way, "class": "tp-alarm sev-" + a.row.worst })); });
    add(lines, svg("path", { "class": "tp-way-glow" }), svg("path", { "class": "tp-way" }));
    placeRadar();
    if (lit) light(lit);
  }

  /* -------------------------------------------------------------- one thing lit ---- */
  var lit = "";
  /* Lights the way of a device, or of a whole group, to the internet and quietens the rest.
   * Nothing is quietened for the router and the internet: every device depends on them. */
  function light(id) {
    lit = id;
    var key = groupKey(id), on = {}, way = [];
    stage.classList.toggle("has-lit", !!id && id !== "internet" && id !== hubId());
    if (id) {
      on.internet = on[hubId()] = on[id] = true;
      plan.links.forEach(function (l) {
        if (key ? l.group !== key : l.id !== id) return;
        on["group:" + l.group] = on[l.id] = true;
        way.push(key ? l.d : l.way);
      });
      if (key) plan.trunks.concat(plan.buses).forEach(function (t) { if (t.key === key) way.push(t.d); });
      way.push("M" + plan.internet.x + " " + plan.internet.y + "L" + plan.router.x + " " + plan.router.y);
    }
    each(box.children, function (e) { e.classList.toggle("is-lit", !!on[e.getAttribute("data-id")]); });
    each(lines.querySelectorAll(".tp-way,.tp-way-glow"), function (e) {
      if (id) e.setAttribute("d", way.join(""));
      e.classList.toggle("on", !!id);
    });
    each(lines.querySelectorAll(".tp-ground"), function (e) {
      e.classList.toggle("is-chosen", !!key && e.getAttribute("data-group") === key);
    });
  }
  /* Back to what is chosen (its panel is open), or to nothing. */
  function mark() {
    if (state.chosen && !place(state.chosen)) close();
    light(state.chosen);
    each(box.children, function (e) { e.setAttribute("aria-expanded", String(e.getAttribute("data-id") === state.chosen)); });
  }
  function place(id) { return drawn[id] || chips[groupKey(id)] || null; }

  /* --------------------------------------------------------------- moving dots ---- */
  var dots = [], dotTimer = null;
  function stopDots() {
    clearTimeout(dotTimer);
    dots.forEach(function (a) { a.onfinish = null; a.cancel(); });
    dots = [];
    dotsBox.textContent = "";
  }
  function startDots(delay) {
    clearTimeout(dotTimer);
    if (still() || !plan) return;
    dotTimer = setTimeout(function () {
      var ids = plan.nodes.filter(function (n) { return byId[n.id] ? byId[n.id].found : true; })
        .map(function (n) { return n.id; });
      if (!data.router.ip || !ids.length || !dotsBox.animate) return;
      var count = Math.min(plan.mode === "stack" ? 5 : 9, Math.ceil(ids.length / 2));
      for (var i = 0; i < count; i++) travel(add(dotsBox, el("i", "tp-dot")).lastChild, ids, i, count, true);
    }, delay || 0);
  }
  /* One dot along the way between a device and the internet, then on to another device. */
  function travel(dot, ids, n, step, first) {
    // steps through all devices in an order that looks spread out but is always the same
    var way = L.route(plan, ids[(n * 7) % ids.length]), length = 0, at = [0];
    if (n % 3) way = way.slice().reverse();
    for (var i = 1; i < way.length; i++) {
      length += Math.hypot(way[i][0] - way[i - 1][0], way[i][1] - way[i - 1][1]);
      at.push(length);
    }
    var frames = way.map(function (p, i) {
      return { transform: "translate(" + p[0] + "px," + p[1] + "px)", offset: length ? at[i] / length : i / (way.length - 1) };
    });
    var time = Math.max(4200, Math.min(9000, length * 15)), delay = first ? n * 620 : 300;
    var go = dot.animate(frames, { duration: time, delay: delay, fill: "both" });
    var fade = dot.animate([{ opacity: 0 }, { opacity: 1, offset: 0.08 }, { opacity: 1, offset: 0.92 }, { opacity: 0 }],
                           { duration: time, delay: delay, fill: "both" });
    if (document.hidden) { go.pause(); fade.pause(); }
    dots.push(go, fade);
    go.onfinish = function () {
      dots = dots.filter(function (a) { return a !== go && a !== fade; });
      go.cancel(); fade.cancel();
      travel(dot, ids, n + step, step, false);
    };
  }

  /* ---------------------------------------------------------------- the radar ---- */
  var radar = add(el("div", "tp-radar"), el("i"));
  view.insertBefore(radar, dotsBox);
  function placeRadar() {
    var own = data.appliance && place(data.appliance.ip) ? data.appliance.ip : "", at = plan.router;
    plan.nodes.forEach(function (n) { if (n.id === own) at = n; });
    put(radar, at.x, at.y);
    radar.classList.toggle("on", scanning && follows() && !still());
  }

  /* ------------------------------------------------------------- pause, replay ---- */
  function motion(on, keep) {
    page.classList.toggle("is-still", !on);
    mirror();
    var b = $("tp-motion"), text = on ? "Pause motion" : "Play motion";
    b.setAttribute("aria-label", text);
    b.title = text;
    $("tp-replay").disabled = !on;
    if (keep) try { localStorage.setItem("sentinel_map_motion", on ? "on" : "off"); } catch (e) { /* private mode */ }
    if (!plan) return;
    stopDots();
    placeRadar();
    if (on) startDots();
  }
  function calmed() {              // the system asks for less motion: nothing to pause
    show($("tp-motion"), !calm.matches);
    show($("tp-replay"), !calm.matches);
    var kept = null;
    try { kept = localStorage.getItem("sentinel_map_motion"); } catch (e) { /* private mode */ }
    motion(!calm.matches && kept !== "off");
  }

  var openTimer = null;
  function open() {
    if (still() || document.hidden) { draw(); return; }
    clearTimeout(openTimer);
    stopDots();
    opening = true;
    stage.classList.remove("is-opening");
    draw();
    void stage.offsetWidth;                     // lets the same animation start again
    stage.classList.add("is-opening");
    openTimer = setTimeout(function () {
      opening = false;
      stage.classList.remove("is-opening");
      startDots();
    }, 1500);
  }

  /* -------------------------------------------------------------- zoom and pan ---- */
  /* `k`: how much larger than drawn. At `fits` all of the map is in view; 0 stands for that. */
  var cam = { k: 0, x: 0, y: 0 }, MOST = 4, fits = 1, fitted = 1;
  function zoomed() { return cam.k > fits * 1.01; }
  function sheet() { return narrow.matches && !full(); }       // the panel comes up over the page
  /* What the open panel takes of the width of the map. */
  function covered() { return !panel.hidden && !sheet() && canvas.clientWidth > 700 ? panel.offsetWidth + 24 : 0; }
  function camera(k, x, y, glide) {
    if (!plan) return;
    var W = canvas.clientWidth - covered(), H = canvas.clientHeight;
    if (fits !== fitted && k <= fitted * 1.01) k = fits;       // all of it was in view, and still is
    fitted = fits;
    cam.k = Math.max(fits, Math.min(MOST, k));
    var f = factor();
    cam.x = Math.max(Math.min(0, W - plan.width * f), Math.min(0, x));
    cam.y = Math.max(Math.min(0, H - plan.height * f), Math.min(0, y));
    view.classList.toggle("is-gliding", !!glide && !still());
    view.style.transform = f === 1 && !cam.x && !cam.y ? "" : "translate(" + cam.x + "px," + cam.y + "px) scale(" + f + ")";
    stage.toggleAttribute("data-zoomed", zoomed());
    stage.style.setProperty("--z", cam.k);
    stage.style.setProperty("--soft", Math.sqrt(cam.k).toFixed(3));
    stage.classList.toggle("is-near", cam.k >= (plan.tier.name === "dots" ? 2.2 : 1.7));
    $("tp-out").disabled = !zoomed();
    $("tp-in").disabled = cam.k >= MOST - 0.01;
    hideTip();
  }
  function factor() { return cam.k * grow; }                  // from the plan to the screen
  function zoom(by, cx, cy, glide) {
    if (cx == null) {                           // the buttons zoom to what is chosen
      var at = state.chosen && frame(state.chosen, true);
      cx = at ? (at.left + at.right) / 2 : (canvas.clientWidth - covered()) / 2;
      cy = at ? (at.top + at.bottom) / 2 : visibleMiddle(canvas.clientHeight);
    }
    var k = Math.max(fits, Math.min(MOST, cam.k * by)), f = k / cam.k;
    camera(k, cx - (cx - cam.x) * f, cy - (cy - cam.y) * f, glide);
    if (at) uncover(state.chosen, true);                    // larger, it can reach behind the panel
  }
  function visibleMiddle(H) {                   // a phone shows a part of a long map
    var r = canvas.getBoundingClientRect();
    return (Math.max(0, -r.top) + Math.min(H, window.innerHeight - r.top)) / 2;
  }
  function fit() { camera(0, 0, 0, true); }

  /* Where on the canvas a device is, or a group: with its devices, or its label `alone`. From
   * the plan, because on the screen it may still be on its way. */
  function frame(id, alone) {
    var key = groupKey(id), all = id === "internet" ? [plan.internet.box] : id === hubId() ? [plan.router.box] : [], f = factor();
    plan.chips.forEach(function (c) { if (c.key === key) all.push(c.box); });
    plan.nodes.forEach(function (n) { if (n.id === id || (key && !alone && n.group === key)) all.push(n.box); });
    if (!all.length) return null;
    function most(pick, side) { return pick.apply(null, all.map(side)); }
    return { left: cam.x + f * most(Math.min, function (b) { return b.x; }), right: cam.x + f * most(Math.max, function (b) { return b.x + b.w; }),
             top: cam.y + f * most(Math.min, function (b) { return b.y; }), bottom: cam.y + f * most(Math.max, function (b) { return b.y + b.h; }) };
  }

  /* Moves the map so that a disc, or a group, is in the canvas and not behind the panel. */
  function uncover(id, alone) {
    var r = frame(id, alone), pad = 4 + 10 * cam.k, dx = 0, dy = 0, W = canvas.clientWidth - covered(), H = canvas.clientHeight;
    if (r.right > W - pad) dx = W - pad - r.right; else if (r.left < pad) dx = pad - r.left;
    if (zoomed()) { if (r.bottom > H - pad) dy = H - pad - r.bottom; else if (r.top < pad) dy = pad - r.top; }
    if (dx || dy) camera(cam.k, cam.x + dx, cam.y + dy, true);
  }
  /* And the page, so that it is in the window too. */
  function reveal(id) {
    var low = sheet(), pad = 4 + 10 * cam.k;
    if (!frame(id, true)) return;
    uncover(id, low);
    if (full()) return;
    // The sheet may still be on its way up, so its height counts, not where it is.
    var up = canvas.getBoundingClientRect().top, by = 0, label = frame(id, true);
    // Zoomed in on a small screen, the controls keep to its upper edge.
    var from = low ? 70 + (zoomed() ? Math.max($("tp-bar").offsetHeight, $("tp-tools").offsetHeight) : 0) : 8;
    var to = window.innerHeight - (low && !panel.hidden ? panel.offsetHeight : 0) - pad;
    if (up + label.top < from || (low && groupKey(id))) by = up + label.top - from;
    else if (up + label.bottom > to) by = Math.min(up + label.bottom - to, up + label.top - from);
    if (by) window.scrollBy({ top: by, behavior: still() ? "instant" : "smooth" });
  }

  var hintTimer = null;
  function hint(text) {
    $("tp-hint").textContent = text;
    $("tp-hint").classList.add("on");
    clearTimeout(hintTimer);
    hintTimer = setTimeout(function () { $("tp-hint").classList.remove("on"); }, 1600);
  }

  // `vain`: somebody tried to drag a map that is all in view, which is no click beside the devices;
  // `mouse`: where the pointer is; `resting`: where it was when the discs began to move
  var armed = false, fingers = {}, drag = null, pinch = null, wasDrag = false, vain = false, mouse = "", resting = "";
  function pointers() { return Object.keys(fingers).map(function (k) { return fingers[k]; }); }
  function here(p) { var r = canvas.getBoundingClientRect(); return { x: p.clientX - r.left, y: p.clientY - r.top }; }
  function gestures() {
    canvas.addEventListener("wheel", function (e) {
      // The page keeps scrolling when the pointer only happens to be over the map.
      if (!(e.ctrlKey || e.metaKey || armed || zoomed() || full())) {
        hint("Click the map first, or hold Ctrl, to zoom with the wheel");
        return;
      }
      if (!zoomed() && e.deltaY > 0 && !e.ctrlKey && !full()) return;
      e.preventDefault();
      // Two fingers on a touchpad arrive as Ctrl with many small steps, a wheel in few large ones.
      var p = here(e), by = Math.max(-240, Math.min(240, e.deltaMode === 1 ? e.deltaY * 18 : e.deltaY));
      zoom(Math.exp(-by * (e.ctrlKey && Math.abs(by) < 40 ? 0.008 : 0.0022)), p.x, p.y);
    }, { passive: false });

    canvas.addEventListener("pointerdown", function (e) {
      if (e.button) return;
      armed = true;
      fingers[e.pointerId] = e;
      wasDrag = vain = false;
      var ps = pointers();
      if (ps.length === 2) {
        pinch = { d: Math.hypot(ps[0].clientX - ps[1].clientX, ps[0].clientY - ps[1].clientY), k: cam.k };
        drag = null;
      } else if (ps.length === 1) {
        drag = { x: e.clientX, y: e.clientY, cx: cam.x, cy: cam.y, page: 0, on: false };
      }
    });
    window.addEventListener("pointermove", function (e) {
      mouse = e.clientX + " " + e.clientY;
      if (!fingers[e.pointerId]) return;
      fingers[e.pointerId] = e;
      var ps = pointers();
      if (pinch && ps.length === 2) {
        var d = Math.hypot(ps[0].clientX - ps[1].clientX, ps[0].clientY - ps[1].clientY), a = here(ps[0]), b = here(ps[1]);
        wasDrag = true;
        zoom(pinch.k * d / pinch.d / cam.k, (a.x + b.x) / 2, (a.y + b.y) / 2);
      } else if (drag) {
        var dx = e.clientX - drag.x, dy = e.clientY - drag.y;
        if (!drag.on && Math.hypot(dx, dy) < 5) return;
        if (!drag.on && !zoomed() && plan.width * factor() <= canvas.clientWidth - covered() + 1) {       // the whole map is in view
          if (e.pointerType === "mouse") { hint("Zoom in to move the map"); }
          drag = null;
          vain = true;
          return;
        }
        drag.on = wasDrag = true;
        stage.setAttribute("data-dragging", "");
        camera(cam.k, drag.cx + dx, drag.cy + dy);
        if (e.pointerType !== "mouse" && !full()) pull(drag.cy + dy - cam.y);
      }
    });
    function up(e) {
      delete fingers[e.pointerId];
      pinch = null;
      drag = null;
      stage.removeAttribute("data-dragging");
    }
    window.addEventListener("pointerup", up);
    window.addEventListener("pointercancel", up);
    canvas.addEventListener("pointerleave", function (e) { if (e.pointerType === "mouse" && !e.buttons) armed = false; });
    $("tp-in").addEventListener("click", function () { zoom(1.6, null, null, true); });
    $("tp-out").addEventListener("click", function () { zoom(1 / 1.6, null, null, true); });
    $("tp-fit").addEventListener("click", fit);
    if (document.fullscreenEnabled && stage.requestFullscreen && window.innerWidth > 820) {
      show($("tp-full"), true);
      $("tp-full").addEventListener("click", function () {
        if (full()) document.exitFullscreen(); else stage.requestFullscreen().catch(function () {});
      });
      document.addEventListener("fullscreenchange", function () {
        $("tp-full").title = full() ? "Leave full screen" : "Full screen";
        $("tp-full").setAttribute("aria-label", $("tp-full").title);
        if (!panel.hidden) house();
        cam = { k: 0, x: 0, y: 0 };
        anew();
        draw();
      });
    }
  }
  /* A finger moves a zoomed map, and at the end of the map the page: `over` is how far it is
   * beyond that end. Else nobody could get past a map that fills the screen. */
  function pull(over) {
    var rest = over - drag.page, was = window.scrollY;
    if (!rest) return;
    window.scrollBy({ top: -rest, behavior: "instant" });
    var went = was - window.scrollY;
    drag.page += went;
    drag.cy -= rest - went;                     // the page is at its end too: turning back works at once
  }

  /* ----------------------------------------------------------------- pointing ---- */
  function hideTip() { show(tip, false); }
  function tell(e) {
    var id = e.getAttribute("data-id"), row = byId[id], text = [];
    if (row) {
      text = [row.name, (row.named ? kind(row).label + " · " : "") + row.ip];
      if (missing(row)) text.push("Not seen in this scan");
      else if (row.found) {
        text.push(BAD[row.worst] ? "Needs attention: " + row.worst + " finding"
          : row.worst ? "Only minor findings" : unsure(row) ? doubt(row) : "Nothing found");
        if (row.services_total) text.push(plural(row.services_total, "open port"));
      }
      if (state.view === "changes" && row.change && !missing(row)) {
        text = text.slice(0, 2).concat(row.change.notes.length ? row.change.notes.slice(0, 2) : ["No change"]);
      }
    } else if (id === "internet") text = ["Internet", "Everything outside this network"];
    else if (id === "hub") text = ["One network", "No router was recognised"];
    else {
      var g = group(groupKey(id));
      if (!g) return hideTip();
      text = [g.label, g.about, counted(members(g.key))];
      var bad = attention(g.key).length;
      if (bad) text.push(plural(bad, "device") + needs(bad));
      if (vague[g.key]) text.push(doubts(members(g.key)));
    }
    tip.textContent = "";
    text.forEach(function (t, i) { add(tip, el(i ? "span" : "b", "", t)); });
    show(tip, true);
    // from the plan: the disc itself may still be on its way there
    var at = frame(id, true), most = canvas.clientWidth - covered() - tip.offsetWidth - 6, y = at.top - tip.offsetHeight - 10;
    if (canvas.offsetTop + y < 6) y = at.bottom + 8;
    put(tip, Math.round(canvas.offsetLeft + Math.max(6, Math.min(most, (at.left + at.right - tip.offsetWidth) / 2))),
        Math.round(canvas.offsetTop + y));
  }
  function target(e) { return e.target.closest ? e.target.closest("[data-id]") : null; }

  function pointing() {
    function point(e) {
      var t = target(e);
      if (!t || e.pointerType !== "mouse" || (drag && drag.on)) return;
      light(t.getAttribute("data-id"));
      tell(t);
    }
    // Discs that pass under a pointer that does not move are not pointed at. The one that is
    // there in the end is, as soon as the pointer moves.
    box.addEventListener("pointerover", function (e) {
      if (resting && resting === e.clientX + " " + e.clientY) return;
      resting = "";
      point(e);
    });
    window.addEventListener("pointermove", function (e) {
      if (!resting || resting === e.clientX + " " + e.clientY) return;
      resting = "";
      if (box.contains(e.target)) point(e);
    });
    box.addEventListener("pointerout", function (e) {
      if (e.pointerType !== "mouse" || (e.relatedTarget && target(e) && target(e).contains(e.relatedTarget))) return;
      hideTip();
      light(state.chosen);
    });
    box.addEventListener("focusin", function (e) {
      var t = target(e);
      if (!t) return;
      rove(t);
      if (!t.matches(":focus-visible")) return;
      light(t.getAttribute("data-id"));
      reveal(t.getAttribute("data-id"));
      tell(t);
    });
    box.addEventListener("focusout", function () { hideTip(); if (!box.matches(":hover")) light(state.chosen); });
    // One handler for the discs and for the empty map: drawing replaces what a label is made of,
    // so a second one, further up, could not tell any more what was clicked.
    canvas.addEventListener("click", function (e) {
      var t = target(e), id = t && t.getAttribute("data-id");
      if (wasDrag && e.detail) return;           // the Enter key has no `detail`
      if (!t) { if (!vain) close(); }
      else if (t.classList.contains("is-bubble")) unfold(groupKey(id));
      else if (state.chosen === id && e.detail) close();
      else choose(id);
    });
    box.addEventListener("keydown", function (e) {
      var way = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[e.key];
      if (!way || e.altKey || e.ctrlKey || e.metaKey) return;
      var next = neighbour(target(e), way);
      e.preventDefault();
      if (next) next.focus({ preventScroll: true });
    });
    stage.addEventListener("keydown", function (e) {
      if (e.ctrlKey || e.metaKey || e.altKey || e.target === search || panel.contains(e.target)) return;
      if (e.key === "+" || e.key === "=") zoom(1.6, null, null, true);
      else if (e.key === "-") zoom(1 / 1.6, null, null, true);
      else if (e.key === "0") fit();
    });
  }
  function staying() {
    return Array.prototype.filter.call(box.children, function (e) { return !e.classList.contains("is-leaving"); });
  }
  /* One stop for the Tab key; the arrow keys go on from there. */
  function rove(to) {
    var all = staying();
    to = to || all.filter(function (e) { return e.tabIndex === 0; })[0] || drawn[hubId()];
    all.forEach(function (e) { e.tabIndex = e === to ? 0 : -1; });
  }
  /* Moves the focus on to a disc or a label of the map; to the router when it is not there. */
  function carry(to) {
    if (!to || !to.isConnected || to.classList.contains("is-leaving")) to = drawn[hubId()];
    if (!to) return;
    rove(to);
    to.focus({ preventScroll: true });
  }
  function neighbour(from, way) {
    var best = null, least = Infinity, a = from.getBoundingClientRect();
    staying().forEach(function (e) {
      if (e === from) return;
      var b = e.getBoundingClientRect();
      var dx = b.left + b.width / 2 - a.left - a.width / 2, dy = b.top + b.height / 2 - a.top - a.height / 2;
      var along = dx * way[0] + dy * way[1], across = Math.abs(dx * way[1]) + Math.abs(dy * way[0]);
      if (along > 4 && along + across * 2.4 < least) { least = along + across * 2.4; best = e; }
    });
    return best;
  }

  /* ------------------------------------------------------------------ the panel ---- */
  /* `about`: what the panel was opened for; `lost`: the device it is about when a newer scan
   * does not have that any more; `told`: what the panel was filled from. */
  var overlay = null, about = "", lost = null, told = "";
  function house() {                // a sheet over the page on a phone, else beside the map
    if (sheet() && !overlay) overlay = document.body.appendChild(el("div"));
    mirror();
    var home = sheet() ? overlay : dock;
    if (panel.parentNode !== home) home.appendChild(panel);
  }
  function mirror() { if (overlay) overlay.className = page.className + " tp-sheet"; }       // the same colours and motion
  function choose(id) {
    state.chosen = about = id;
    lost = null;
    fill();
    house();
    show(panel, true);
    hideTip();
    settle();
    reveal(id);
    panel.focus({ preventScroll: true });
    remember();
  }
  function close(back) {
    if (!state.chosen && panel.hidden) return;
    var inside = panel.contains(document.activeElement);
    state.chosen = "";
    lost = null;
    show(panel, false);
    settle();
    if (back || inside) carry(place(about));
    remember();
  }
  /* The panel has opened or closed: is there another map for the width that is left? */
  function settle() {
    if (!plan) return;
    if (arrange() !== plan) { draw(true); return; }
    mark();
    camera(cam.k, cam.x, cam.y, true);
  }

  function para(text, cls) { return text ? el("p", cls, text) : null; }
  function heading(text, n) { var h = el("h3", "", text); if (n) add(h, el("b", "", n)); return h; }
  function fact(list, name, value, cls) { if (value) add(list, el("dt", "", name), el("dd", cls || "", value)); }
  function severity(s) { return el("span", "tp-chip-sev sev-" + s, s); }
  function link(href, name, text) { var a = add(el("a", "btn sm"), icon(name), el("span", "", text)); a.href = href; return a; }
  function spruce() { if (window.SentinelUI && window.SentinelUI.refresh) window.SentinelUI.refresh(); }

  /* `again`: the panel is open already. It is only written anew when it would say something
   * else, and the reader stays where he is in it. */
  function fill(again) {
    var id = state.chosen, row = lost || byId[id], key = row ? "" : groupKey(id);
    var from = plain([id, lost, data.run, row ? [row, kind(row) || ""] : key ? [group(key), members(key)]
      : [data.texts.internet, data.router, data.network]]);
    if (again && from === told) return;
    told = from;
    var old = panel.querySelector(".tp-panel-body"), at = again && panel.contains(document.activeElement) ? document.activeElement : null;
    var down = again && old ? old.scrollTop : 0;

    var head = el("div", "tp-panel-head"), body = el("div", "tp-panel-body"), words = el("div");
    var x = add(el("button", "tp-close"), icon("x"));
    x.type = "button";
    x.setAttribute("aria-label", "Close");
    x.addEventListener("click", function () { close(true); });
    function top(name, cls, title, sub) {
      var h = el("h2", "", title);
      h.id = "tp-panel-title";
      add(words, h, el("p", "", sub));
      add(head, add(el("span", cls), disc(name)), words, x);
    }
    if (row) {
      var sort = kind(row) || row.was;           // what the newer data does not know
      top(sort.icon, look(row, row.worst).replace("tp-node", "").replace("is-router", "g-network"), row.name,
          row.named || row.role === "core" ? sort.label : row.ip);
      aboutDevice(body, row, sort);
    } else if (key) {
      var g = group(key);
      top(g.icon, "g-" + key, g.label, counted(members(key)));
      aboutGroup(body, g);
    } else if (id === "internet") {
      top("globe", "g-network", "Internet", "Outside this network");
      add(body, para(data.texts.internet, "tp-say"));
    } else {
      top("network", "g-unknown", "One network", data.network);
      add(body, para(data.router.why, "tp-say"));
    }
    panel.textContent = "";
    add(panel, head, body);
    spruce();
    body.scrollTop = down;
    if (at) (twin(at) || panel).focus({ preventScroll: true });
  }
  /* The link or button of the new panel that stands for one of the old. */
  function twin(e) {
    function name(e) { return e.tagName + (e.getAttribute("aria-label") || "") + e.textContent; }
    return Array.prototype.filter.call(panel.querySelectorAll("a,button"), function (b) { return name(b) === name(e); })[0];
  }

  function aboutDevice(body, row, sort) {
    add(body, para(sort.about));
    var state_ = el("p", "tp-state" + (row.worst && row !== lost ? " sev-" + row.worst : ""));
    if (missing(row)) state_.textContent = row.change.notes[0];
    else if (row === lost) {
      state_.textContent = data.run.running ? "The scan that is running has not found this device yet."
        : "This device is not in the newer scan that the map shows now.";
    } else if (row.findings_total) {
      state_.textContent = plural(row.findings_total, "finding") + (BAD[row.worst]
        ? ". The worst is " + row.worst + ": somebody should look at it." : ", none of them urgent.");
    } else state_.textContent = row.role === "core" ? "The appliance does not scan itself."
      : row.checked !== "scanned" ? row.checked_note || doubt(row) + "." : "The scan found nothing wrong here.";
    add(body, state_);

    var facts = el("dl", "tp-facts");
    fact(facts, "Address", row.ip, "mono copyable");
    fact(facts, "Place", row.place);
    fact(facts, "Hardware address", row.mac, "mono copyable");
    fact(facts, "Maker", row.vendor);
    fact(facts, row.names.length > 1 ? "Names" : "Name", row.named ? row.names.slice(0, 4).join(", ") : "");
    add(body, facts, heading(row.id === hubId() ? "Why this is the router" : "How it was recognised"), para(row.why));

    if (row !== lost) results(body, row);
    var foot = el("div", "tp-panel-foot");
    if (row.href) add(foot, link(row.href, "server", "Asset page"));
    if (data.run && data.run.run_id && row.found && row !== lost) add(foot, link("/run/" + encodeURIComponent(data.run.run_id), "list", "Scan report"));
    add(body, foot);
  }
  /* What the scan found out about a device. */
  function results(body, row) {
    if (row.change && row.change.notes.length && !missing(row)) {
      add(body, heading("Since the earlier scan"));
      row.change.notes.forEach(function (n) { add(body, para(n)); });
    }
    if (row.findings.length) {
      var found_ = el("ul", "tp-list");
      row.findings.forEach(function (f) {
        add(found_, add(el("li"), severity(f.severity), el("span", "", f.title), f.detail && f.detail !== f.title ? el("small", "", f.detail) : null));
      });
      add(body, heading("Findings", row.findings_total), found_);
      if (row.findings_total > row.findings.length) {
        add(body, para("The " + row.findings.length + " most severe are listed. The report has all " + row.findings_total + "."));
      }
    }
    if (row.services.length) {
      var open_ = el("ul", "tp-list");
      row.services.forEach(function (s) {
        var name = el("span", "", s.name + " ");
        if (s.change === "new") add(name, el("i", "tp-tag is-new", "New"));
        add(open_, add(el("li", "tp-svc"), name, el("span", "mono", s.port + (s.proto === "tcp" ? "" : "/" + s.proto)),
                       el("small", "", s.about), s.version ? el("small", "mono", s.version) : null));
      });
      add(body, heading(row.found ? "Open services" : "Open services in the earlier scan", row.services_total), open_);
    }
  }

  function aboutGroup(body, g) {
    var list = el("ul", "tp-members"), mine = members(g.key), bad = attention(g.key), title = heading("Devices", tally(mine));
    add(body, para(g.about));
    add(body, el("p", "tp-state" + (bad.length ? worstOf(g.key) : ""), bad.length ? plural(bad.length, "device") + needs(bad.length) + "."
                 : "No finding of medium severity or higher in this group."),
        para(doubts(mine) && doubts(mine) + "."));
    mine.forEach(function (r) {
      var b = el("button");
      b.type = "button";
      add(b, add(el("span", look(r, r.worst).replace("tp-node", "")), disc(kind(r).icon)), el("span", "", r.name), el("span", "mono", r.tail));
      b.addEventListener("click", function () { find(byId[r.id] || r); });
      add(list, add(el("li"), b));
    });
    add(body, title, list);
    var only = el("button", "btn sm", state.group === g.key ? "Show all groups" : "Show only this group");
    only.type = "button";
    only.addEventListener("click", function () {
      state.group = state.group === g.key ? "" : g.key;
      close();
      select();
    });
    if (data.groups.length > 1) body.insertBefore(add(el("div", "tp-panel-foot"), only), title);
  }

  /* ------------------------------------------------------- views, search, address ---- */
  /* ?device=: the device another page sent the reader to, as long as the map did not have it. */
  var asked = "";
  function askedFor() {
    var rows = everyone();
    return rows.filter(function (r) { return r.key.toLowerCase() === asked; })[0] ||
           rows.filter(function (r) { return r.ip === asked; })[0];
  }
  function setView(name) {
    state.view = name;
    page.setAttribute("data-view", name);
    $("tp-lead").textContent = data.texts[name];
    show($("tp-compared"), name === "changes" && !!data.changes.compared);
    notes();
  }
  function notes() {
    var list = $("tp-notes"), all = data.notes.concat(state.view === "changes" ? data.changes.notes : []);
    if (asked && !askedFor()) all.unshift("The device you are looking for is not in this scan. It may be in an earlier one.");
    list.textContent = "";
    all.forEach(function (n) { add(list, el("li", "", n)); });
    show(list, all.length > 0);
  }
  /* Another part of the map than before: all of it is in view. */
  function select() {
    cam = { k: 0, x: 0, y: 0 };
    draw();
    remember();
  }
  function unfold(key) {
    var at = box.contains(document.activeElement);
    state.open = key;
    close();
    select();
    if (at && plan.nodes.length) carry(drawn[plan.nodes[0].id]);        // the bubble is not there any more
  }
  function everything() {
    var only = state.group || state.open, at = document.activeElement;
    state.q = state.group = state.open = search.value = "";
    select();
    if (at === $("tp-back") || at === $("tp-reset")) carry(place("group:" + only));       // the button is hidden now
  }
  /* Opens a device wherever it is: behind a filter, in a folded group, or only in the
   * earlier scan, which the changes view shows. */
  function find(row) {
    if (missing(row) && state.view !== "changes") {
      $("tp-view-changes").checked = true;
      setView("changes");
      draw();
    }
    if (!place(row.id)) {
      state.q = state.group = state.open = search.value = "";
      select();
      if (!place(row.id)) { state.open = row.group; select(); }
    }
    if (place(row.id)) choose(row.id);
  }
  /* The address of the page says what it shows, so that it can be reloaded and shared. */
  function remember() {
    var q = new URLSearchParams(), row = lost || byId[state.chosen];
    if (pinned) q.set("run", pinned);
    if (state.view !== "devices") q.set("view", state.view);
    if (state.group) q.set("group", state.group);
    if (state.q) q.set("q", state.q);
    if (row) q.set("device", row.key);
    else if (state.chosen) q.set("show", state.chosen);
    var text = q.toString();
    try { history.replaceState(history.state, "", location.pathname + (text ? "?" + text : "")); } catch (e) { /* not essential */ }
  }

  function controls() {
    each(document.querySelectorAll('input[name="tp-view"]'), function (r) {
      r.addEventListener("change", function () {
        if (!r.checked) return;
        setView(r.value);
        if (lost) follow(lost, lost.was);                    // the Changes view may still show it
        draw();
        if (!panel.hidden) fill(true);
        remember();
      });
    });
    var typing = null;
    search.addEventListener("input", function () {
      clearTimeout(typing);
      typing = setTimeout(function () { state.q = search.value.trim(); select(); }, 160);
    });
    search.addEventListener("keydown", function (e) {
      if (e.key !== "Enter") return;
      e.preventDefault();
      clearTimeout(typing);
      state.q = search.value.trim();
      select();
      var hub = byId[hubId()], first = plan.nodes.filter(function (n) { return byId[n.id]; })[0];
      if (first) choose(first.id); else if (state.q && hub && matches(hub)) choose(hub.id);
    });
    $("tp-reset").addEventListener("click", everything);
    $("tp-back").addEventListener("click", everything);
    $("tp-replay").addEventListener("click", function () { fit(); open(); });
    $("tp-motion").addEventListener("click", function () { motion(page.classList.contains("is-still"), true); });
    document.addEventListener("keydown", function (e) {
      if (e.key !== "Escape" || document.querySelector(".cmdk.on,.modal-back:not([hidden])")) return;
      if (panel.hidden) hideTip(); else close(true);
    });
    var known = canvas.clientWidth, again = null;
    function resized() {
      clearTimeout(again);
      again = setTimeout(function () {
        if (canvas.clientWidth === known && !full()) return;
        known = canvas.clientWidth;
        anew();
        if (!panel.hidden) house();
        draw();
      }, 90);
    }
    if ("ResizeObserver" in window) new ResizeObserver(resized).observe(room); else window.addEventListener("resize", resized);
    document.addEventListener("visibilitychange", function () {
      page.classList.toggle("is-away", document.hidden);
      mirror();
      dots.forEach(function (a) { if (document.hidden) a.pause(); else a.play(); });
      if (!document.hidden && waiting) { waiting = false; open(); }
    });
    if (calm.addEventListener) calm.addEventListener("change", calmed);
    $("tp-table").addEventListener("focusout", function () { setTimeout(function () { if (owed) table(); }, 0); });
  }

  /* The list of scans: times as the reader's clock shows them, and no extra button. */
  function picker() {
    var pick = $("topology-run");
    if (!pick) return;
    each(pick.options, function (o) {
      var t = Date.parse(o.getAttribute("data-when") || "");
      if (isNaN(t)) return;
      o.textContent = new Date(t).toLocaleString([], { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) +
        o.textContent.replace(/^.*? UTC/, "");
    });
    var here = pinned || "latest", typed = 0, opened = "";
    function own() { pick.value = here; opened = ""; }
    function go() {
      var q = new URLSearchParams();
      if (pick.value === here) return;
      opened = pick.value;
      if (pick.value !== "latest") q.set("run", pick.value);
      if (state.view !== "devices") q.set("view", state.view);
      location.href = "/topology" + (q.toString() ? "?" + q : "");
    }
    own();
    window.addEventListener("pageshow", own);      // back on this page, the list still has what was chosen in it
    // The arrow keys pass the scans one by one: only Enter, or leaving the list, opens one.
    pick.addEventListener("keydown", function (e) {
      if (e.key === "Enter") { typed = 0; go(); } else typed = Date.now();
    });
    pick.addEventListener("change", function () { if (Date.now() - typed > 300) go(); });
    // A page that is on its way already is not asked for again.
    pick.addEventListener("blur", function () { if (document.hasFocus() && pick.value !== opened) go(); });
  }

  /* ------------------------------------------------------ a scan is running ---- */
  /* How things were when the server wrote the page: whether a scan was running, and what
   * /api/status calls `runs`: another one as soon as a result is new, finished or deleted. */
  var scanning = page.hasAttribute("data-scanning"), seen = page.getAttribute("data-runs"), turns = 0, asking = false, due = false;
  /* A chosen scan changes only while it is running. */
  function follows() { return !pinned || !!(data.run && data.run.running); }
  function live() {
    strip();
    document.addEventListener("sentinel:status", function (e) {
      var d = e.detail, now = !!d.active, other = now !== scanning;
      if (!follows()) return;
      // While a scan runs its result file grows; looking every third time is enough.
      if (other || d.runs !== seen || (now && ++turns % 3 === 0)) due = true;
      seen = d.runs;
      scanning = now;
      if (other) strip();
      if (other && plan) placeRadar();
      if (due) ask();
    });
  }
  /* `due` stays until an answer has come: the last one, at the end of a scan, must not be lost. */
  function ask() {
    if (asking || document.hidden) return;
    asking = true;
    due = false;
    fetch("/api/topology" + (pinned ? "?run=" + encodeURIComponent(pinned) : ""), { headers: { "Accept": "application/json" } })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (d) {
        asking = false;
        if (!d) due = true;
        else if (data.empty || d.empty) { if (blank(d) !== blank(data)) location.reload(); }       // another page altogether
        else if (plain(d) !== plain(data)) news(d);
      })
      .catch(function () { asking = false; due = true; });
  }
  /* What a page without a map says, and about which scan. */
  function blank(d) { return plain([d.empty, d.run && [d.run.run_id, d.run.running]]); }
  /* Newer data. The server writes the words around the map, the legend and the table; when
   * something changes while the page is open, they are written again here. */
  function news(d) {
    var was = lost || byId[state.chosen], sort = was && (kind(was) || was.was);
    function which(x) { return plain([x.run, x.changes.compared]); }
    var other = which(d) !== which(data);
    take(d);
    $("topology-heading-count").textContent = distinct(data.hosts).length;
    setView(state.view);
    if (!group(state.group)) state.group = "";
    if (!group(state.open)) state.open = "";
    if (was) follow(was, sort);
    draw();
    if (!panel.hidden) fill(true);
    if (other) caption();
    legend();
    table();
  }
  /* The panel stays with its device, also at a new address. When the newer scan does not
   * have it, the panel says that instead of closing while somebody reads it. */
  function follow(was, sort) {
    var rows = everyone(), same = rows.filter(function (r) { return r.key === was.key; });
    var now = same.filter(function (r) { return r.ip === was.ip; })[0] || same[0] ||
      rows.filter(function (r) { return r.ip === was.ip && (!r.mac || !was.mac); })[0];
    var there = !!now && (!missing(now) || state.view === "changes");
    state.chosen = there ? now.id : "";
    if (there) about = now.id;
    lost = there ? null : now || Object.assign({}, was, { was: sort });
  }
  function caption() {
    var run = data.run, than = data.changes.compared;
    function time(ts) {
      var t = el("time", "", ts.slice(0, 16).replace("T", " ") + " UTC");
      t.setAttribute("datetime", ts);
      return t;
    }
    function to(href, what) {
      var a = typeof what === "string" ? el("a", "", what) : add(el("a"), what);
      a.href = href;
      return a;
    }
    function say(line, parts) {
      line.textContent = "";
      parts.forEach(function (p) { add(line, typeof p === "string" ? document.createTextNode(p) : p); });
    }
    say($("tp-meta"), [run.title + ", " + (run.running ? "started " : ""),
                       time(run.started_at), (run.running ? ", still running" : "") + " · ",
                       to("/run/" + encodeURIComponent(run.run_id), "report"), " · ", to("/assets", "all devices")]);
    say($("tp-compared"), than ? ["Compared with: " + than.title + ", ",
                                  to("/topology?run=" + encodeURIComponent(than.run_id), time(than.started_at)), "."] : []);
    spruce();
  }
  function legend() {
    var list = $("tp-legend-groups"), rows = data.groups.length ? data.groups
      : Object.keys(data.kinds).map(function (k) { return Object.assign({ key: data.kinds[k].group }, data.kinds[k]); });
    list.textContent = "";
    rows.forEach(function (g) {
      var sample = add(el("span", "tp-sample"), disc(g.icon));
      sample.setAttribute("aria-hidden", "true");
      add(list, add(el("li", "g-" + g.key), sample, add(el("span"), el("b", "", g.label), document.createTextNode(" " + g.about))));
    });
  }
  var owed = false;                          // the table is out of date, because somebody is in it
  function table() {
    owed = $("tp-table").contains(document.activeElement);
    if (owed) return;
    var rows = $("tp-rows"), head = $("tp-table").querySelector("thead").querySelector("tr"), CHANGES = "Since the earlier scan";
    var names = ["Device", "Address", "Maker", "Open services", "Worst finding"].concat(data.changes.available ? CHANGES : []);
    head.textContent = "";
    names.forEach(function (n) { add(head, el("th", "", n)); });
    rows.textContent = "";
    data.hosts.concat(data.changes.missing).forEach(function (h) {
      var tr = el("tr"), name = el("span"), services = el("span"), worst = el("span"), at = 0;
      function cell(content, cls) {
        var td = add(el("td", cls || ""), typeof content === "string" ? document.createTextNode(content) : content);
        td.setAttribute("data-label", names[at++]);
        add(tr, td);
      }
      tr.setAttribute("data-ip", h.ip);
      tr.setAttribute("data-role", h.role);
      var a = el(h.href ? "a" : "span", "", h.name);
      if (h.href) a.href = h.href;
      add(name, a, h.named || h.role === "core" ? el("span", "muted tp-kind", kind(h).label) : null);
      h.services.slice(0, 6).forEach(function (s, i) {
        add(services, document.createTextNode((i ? ", " : "") + s.name + " "), el("span", "mono muted", s.port));
      });
      var none = h.checked === "not_scanned", rest = h.services_total - 6;
      add(services, document.createTextNode(rest > 0 ? " and " + rest + " more" : h.services.length ? "" : none ? "not checked" : "none"));
      if (h.worst) add(worst, el("span", "sdot sev-" + h.worst));
      add(worst, document.createTextNode(h.worst ? " " + h.worst.charAt(0).toUpperCase() + h.worst.slice(1) : none ? "—" : "None"));
      cell(name);
      cell(h.ip, "mono");
      cell(h.vendor || "—");
      cell(services);
      cell(worst);
      if (data.changes.available) cell(h.change && h.change.notes.length ? h.change.notes.join(" ") : "No change");
      add(rows, tr);
    });
  }

  /* ------------------------------------------------------------------- start ---- */
  var waiting = false;
  if ($("tp-table")) $("tp-table").open = false;             // the map shows the same
  take(JSON.parse($("tp-data").textContent));
  picker();
  live();
  if (data.empty) return;
  controls();
  gestures();
  pointing();
  if (/^(risk|changes)$/.test(url.get("view") || "")) {
    $("tp-view-" + url.get("view")).checked = true;
    setView(url.get("view"));
  }
  state.q = (url.get("q") || "").slice(0, 80);
  search.value = state.q;
  if (group(url.get("group") || "")) state.group = url.get("group");
  calmed();
  function start() {
    waiting = document.hidden;
    draw();
    var wanted = url.get("show") || "";
    asked = (url.get("device") || "").trim().toLowerCase();
    if (asked && askedFor()) {
      find(askedFor());
      asked = "";                            // from now on its panel says whether a newer scan has it
    } else if (asked) notes();
    else if (place(wanted)) choose(wanted);
    open();                                  // on the map as it is now, beside an open panel
  }
  // The labels are measured, so wait for the font, but not for long.
  var begun = false;
  function begin() { if (!begun) { begun = true; start(); } }
  function measured() {
    if (!begun) return begin();
    widths = Object.create(null);            // the font came late: once more with its widths
    anew();
    draw();
  }
  setTimeout(begin, 400);
  if (document.fonts && document.fonts.load) document.fonts.load("600 12.5px InterS").then(measured, begin); else begin();
})();
