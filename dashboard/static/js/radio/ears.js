/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   Ear check on the Radio page. templates/radio/ears.html has already written everything once;
   this writes the same words into the same places, so nothing jumps when new values come. A
   change here needs the same change there. While a check runs, its first results come with the
   pulse and stand in the rows of the ears that count along. */
(function () {
  "use strict";
  var NAMES = { board: "big antenna", adapter: "USB adapter" };
  var RECENT = 600;                                  /* seconds that a result stays */
  var at = {}, rows = {}, view = {}, pulse = null, asking = "", timer = null, drawn = null;
  var ahead = 0;                                     /* the box's clock against this browser's, s */

  function isNumber(x) { return typeof x === "number" && isFinite(x); }
  function show(el, yes) { if (el && el.hidden === yes) el.hidden = !yes; }
  function set(el, name, value) { if (el.getAttribute(name) !== String(value)) el.setAttribute(name, value); }
  function width(bar, percent) {
    var wide = Math.max(0, Math.min(100, percent)) + "%", i = bar.firstElementChild;
    if (i.style.width !== wide) i.style.width = wide;
  }
  /* as Python rounds: a half goes to the even number */
  function round(x) { var r = Math.round(x); return x - Math.floor(x) === 0.5 && r % 2 ? r - 1 : r; }
  function up(words) { words = String(words); return words.charAt(0).toUpperCase() + words.slice(1); }
  function thousands(n) { return String(n).replace(/\B(?=(\d{3})+$)/g, ","); }
  function dbm(n) { return String(round(n)).replace("-", "\u2212") + "\u00a0dBm"; }
  function networks(n) { return n + "\u00a0network" + (n === 1 ? "" : "s"); }
  function since(at) {
    if (!isNumber(at)) return "\u2013";
    var words = Radio.ago(at);
    return /^(now|\d+ s ago|never)$/.test(words) ? "just now" : words;
  }

  /* hearing.of_100: never 100 when a call was lost, never 0 when one was heard */
  function of100(share) {
    if (!isNumber(share) || share < 0 || share > 1.02) return "not counted";
    var s = Math.min(1, share), n = round(100 * s);
    return (n === 100 && s < 1 ? 99 : n === 0 && s > 0 ? 1 : n) + " of 100";
  }
  function much(e) {
    if (isNumber(e.of100)) {
      return e.about ? "about " + Math.max(e.of100 ? 1 : 0, round(e.of100 / 10)) + " of 10" : e.of100 + " of 100";
    }
    if (!e.value || e.value === "\u2013") return up(e.small || "No number");
    if (e.key === "link") return up(e.value) + " signal";
    return e.key === "radios" && e.value === "answer" ? "Both answer" : up(e.value);
  }
  /* a word without a sentence: the engine's short note takes its place. What the reason above
     says already is not said again */
  function say(e) {
    if (e.words) return String(view.why || "").indexOf(e.words) < 0 ? e.words : "";
    return e.small && e.value && e.value !== "\u2013" ? up(e.small) + "." : "";
  }
  function detail(e) {
    var out = [];
    if (e.at && (e.by === "check" || e.by === "scan")) out.push(e.by + " " + since(e.at));
    if (e.at && e.key === "radios" && e.value && e.value !== "\u2013") out.push("asked " + since(e.at));
    if (isNumber(e.of100) && e.wanted && isNumber(e.heard)) {
      out.push(thousands(e.heard) + " of " + thousands(e.wanted) + " calls" + ((e.key !== "board" && e.key !== "far") || !e.seconds ? "" :
        e.seconds < 120 ? " in " + Math.floor(e.seconds) + " s" : " in " + Math.floor(e.seconds / 60) + " min"));
    }
    if (isNumber(e.signal)) out.push(dbm(e.signal) + (isNumber(e.usual) ? ", usually " + dbm(e.usual) : ""));
    if (isNumber(e.networks)) out.push(networks(e.networks) + " heard well");
    return out.join(" \u00b7 ");
  }
  function find(list, key) {
    return (list || []).filter(function (r) { return r && r.key === key; })[0];
  }

  /* --- drawing ----------------------------------------------------------------- */
  function drawRow(key, li) {
    var e = find(view.ears, key) || {}, now = pulse && find(pulse.rows, key);
    show(li, key !== "far" || !!e.key);              /* only where 5 GHz is anybody's business */
    if (now && isNumber(now.of100)) {              /* a check runs and has counted enough */
      e = { key: key, of100: now.of100, level: now.level, words: "In this check, so far.",
            heard: now.heard, wanted: now.wanted, signal: now.signal };
    }
    var bar = li.querySelector(".ear-bar"), words = much(e), n = isNumber(e.of100) ? e.of100 : 0;
    set(li, "data-level", e.level || "none");
    set(bar, "aria-valuenow", n); set(bar, "aria-valuetext", words); width(bar, n);
    show(bar, isNumber(e.of100));
    Radio.text(li.querySelector(".ear-much"), words);
    Radio.text(li.querySelector(".ear-say span"), say(e));
    Radio.text(li.querySelector(".ear-say small"), detail(e));
  }
  function drawActs(running) {
    var held = at.acts.contains(document.activeElement);
    show(at.acts, !!view.ears); show(at.bar, running); show(at.compare, !running); show(at.stop, running);
    if (at.compare) at.compare.disabled = !!(asking || view.busy);
    if (at.stop) at.stop.disabled = asking === "stop";
    if (pulse) width(at.bar, (60 - pulse.left) / 0.6);
    Radio.text(at.note, running ? (!pulse ? "A check is running. It takes about a minute." :
      pulse.left > 0 ? pulse.left + " s left." : "Almost done.") :
      Radio.readonly ? "Read-only here. The front panel can start a check." :
      asking === "compare" ? "Starting." : view.busy ? view.busy.words : "Takes about a minute and only listens.");
    /* the button that had the focus is gone or grey: stay at this place, but press nothing */
    if (held && !at.acts.hidden && (document.activeElement.hidden || document.activeElement.disabled ||
                                    !at.acts.contains(document.activeElement))) at.acts.focus();
  }
  function result(last) {
    if (last.running || !isNumber(last.at) || Date.now() / 1000 + ahead - last.at >= RECENT) return "";
    if (last.cut) return last.cut;
    var said = Object.keys(NAMES).map(function (key) {
      var r = find(last.rows, key);
      return r && NAMES[key] + " " + of100(r.share);
    }).filter(Boolean);
    return said.length ? "Checked" + (last.clock ? " at " + last.clock : "") + ": " + said.join(", ") + "." + (last.words ? " " + last.words : "") : "";
  }
  function drawChecks(checks) {
    show(at.checks, checks.length > 0);
    if (drawn === JSON.stringify(checks)) return;
    drawn = JSON.stringify(checks);
    var body = at.checks.querySelector("tbody");
    Radio.clear(body);
    checks.forEach(function (c) {
      var tr = Radio.make("tr");
      tr.appendChild(Radio.make("td", "", isNumber(c.at) ? Radio.clock(c.at) : "\u2013"));
      Object.keys(NAMES).forEach(function (key) {
        var r = find(c.rows, key);
        tr.appendChild(Radio.make("td", "", !r ? "\u2013" :
          of100(r.share) + (isNumber(r.networks) ? ", " + networks(r.networks) : "")));
      });
      body.appendChild(tr);
    });
  }
  function draw() {
    var last = view.compare || {};
    set(at.head, "data-level", view.level || "none");
    Radio.text(at.headline, view.headline); Radio.text(at.say, view.say);
    drawActs(!!last.running);
    Radio.text(at.result, result(last));
    show(at.ears, !!view.ears);
    Object.keys(rows).forEach(function (key) { drawRow(key, rows[key]); });
    drawChecks(view.checks || []);
  }

  /* --- the buttons ----------------------------------------------------------------- */
  function ask(verb) {
    if (asking) return;
    asking = verb; clearTimeout(timer); draw();
    Radio.ask("ears", verb).then(function (a) {      /* the next view follows within a second */
      timer = setTimeout(function () { asking = ""; draw(); }, a.ok ? 3000 : 0);
    });
  }

  Radio.part("ears", {
    init: function (el) {
      Radio.each(el.querySelectorAll("[data-e]"), function (e) { at[e.getAttribute("data-e")] = e; });
      Radio.each(el.querySelectorAll("[data-ear]"), function (e) { rows[e.getAttribute("data-ear")] = e; });
      if (at.compare) at.compare.addEventListener("click", function () { ask("compare"); });
      if (at.stop) at.stop.addEventListener("click", function () { ask("stop"); });
      setInterval(draw, 10000);                      /* "12 min ago" goes on without news */
    },
    view: function (v, all) {
      var running = !!(v.compare && v.compare.running), was = !!(view.compare && view.compare.running);
      view = v;
      if (all && all.at) ahead = all.at - Date.now() / 1000;
      if (!running) pulse = null;
      if (running !== was) { clearTimeout(timer); asking = ""; }
      draw();
    },
    pulse: function (p) {                            /* null: nothing came for 3 s, keep the last */
      if (!p || !(view.compare && view.compare.running)) return;
      pulse = { left: isNumber(p.left) ? p.left : 0, rows: p.rows };
      draw();
    }
  });
})();
