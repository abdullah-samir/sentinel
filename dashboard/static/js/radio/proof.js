/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   Wi-Fi alarms on the Radio page. The server has written everything already; this fills the
   same places again when there is news, and adds what a page without JavaScript cannot have:
   the buttons, and "for 3:12" counted once a second while an attack goes on.

   Somebody may be reading: news never opens or closes a fold, and while a fold that he opened
   is open, or the keyboard stands in the list, no row changes its place. */
(function () {
  "use strict";
  if (!window.Radio) return;
  var SILENT_S = 100;                /* a running attack brings news every minute, or it is over */
  var box, cases = {}, heard = 0, skew = null, timer = null, asking = false;

  function at(root, name) { return root.querySelector("[data-" + name + "]"); }
  function show(node, yes) { if (node && node.hidden === !!yes) node.hidden = !yes; }
  function setClass(node, cls) { if (node.className !== cls) node.className = cls; }
  function fresh(name) { return at(box, "new-" + name).content.firstElementChild.cloneNode(true); }
  function number(n) { return n < 1000 ? n : Math.floor(n / 1000) + "k"; }

  /* As many children as there are items, each filled with its own. */
  function fill(parent, items, make, write) {
    while (parent.children.length > items.length) parent.removeChild(parent.lastElementChild);
    items.forEach(function (item, i) {
      write(parent.children[i] || parent.appendChild(make(i)), item);
    });
  }

  /* --- one case ----------------------------------------------------------------- */
  function sign(li, s) {
    var kind = s.fits === true ? ["yes", "✓", "fits"] : s.fits === false ? ["no", "✕", "does not fit"] :
      ["open", "–", "not known"];
    var mark = li.firstElementChild;
    setClass(li, "pf-" + kind[0]);
    Radio.text(mark, kind[1]);
    if (mark.getAttribute("aria-label") !== kind[2]) mark.setAttribute("aria-label", kind[2]);
    Radio.text(li.lastElementChild, s.long);
  }
  function fact(i) {                                 /* label, value, label, value ... */
    var node = Radio.make(i % 2 ? "dd" : "dt");
    if (i % 2) node.appendChild(Radio.make("bdi"));
    return node;
  }
  function when(c) {
    if (!c.runs) return c.when;
    var now = (Date.now() + skew) / 1000, s = Math.max(0, Math.floor(now - c.first));
    if (now - heard > SILENT_S) return "as of " + Radio.clock(heard);     /* the box is out of reach */
    var h = Math.floor(s / 3600), m = Math.floor(s / 60) % 60;
    return "now, for " + (h ? h + ":" + ("0" + m).slice(-2) : m) + ":" + ("0" + s % 60).slice(-2);
  }
  function row(li, c) {
    var signs = c.signs || [], notes = c.notes || [];
    setClass(li.querySelector(".r-dot"), "r-dot lv-" + (c.level || "none"));
    Radio.text(at(li, "title"), c.title);
    Radio.text(at(li, "when"), when(c));
    Radio.text(at(li, "words"), c.words);
    Radio.text(at(li, "fold"), c.do ? "Why, and what to do" : signs.length || notes.length ? "Why" : "More");
    Radio.text(at(li, "do"), c.do);
    show(at(li, "todo"), c.do);
    show(at(li, "mine"), c.mine);
    Radio.text(at(li, "asks"), c.asks);
    show(at(li, "asks"), signs.length);
    fill(at(li, "signs"), signs, function () { return fresh("sign"); }, sign);
    fill(at(li, "facts"), [].concat.apply([], c.facts || []), fact, function (node, words) {
      Radio.text(node.firstElementChild || node, words);
    });
    fill(at(li, "notes"), notes, function () { return Radio.make("p", "r-note"); }, Radio.text);
  }
  function old(li, c) {
    setClass(li.querySelector(".r-dot"), "r-dot lv-" + (c.level || "none"));
    Radio.text(at(li, "title"), c.title);
    Radio.text(at(li, "when"), c.when);
  }

  /* --- the lists: a row belongs to its case, wherever that stands now --------------- */
  function arrange(list, items, kind, write) {
    var held = list.querySelector("[data-reading]") || list.contains(document.activeElement);
    var rows = {}, wanted = {};
    items.forEach(function (c) { wanted[c.id] = true; });
    Array.prototype.slice.call(list.children).forEach(function (li) {
      if (wanted[li.dataset.id]) rows[li.dataset.id] = li; else list.removeChild(li);
    });
    items.forEach(function (c, i) {
      var li = rows[c.id] || fresh(kind);
      if (!rows[c.id]) {
        li.setAttribute("data-id", c.id);
        list.insertBefore(li, held ? null : list.children[i] || null);
      } else if (!held && list.children[i] !== li) list.insertBefore(li, list.children[i]);
      write(li, c);
    });
  }

  /* --- the whole section -------------------------------------------------------------- */
  function count() {
    Object.keys(cases).forEach(function (id) {
      var li = cases[id].runs && box.querySelector('[data-id="' + id + '"]');
      if (li) Radio.text(at(li, "when"), when(cases[id]));
    });
  }
  function view(v, all) {
    if (!v.state) return;                            /* nothing runs yet: the server has said so */
    var list = v.incidents || [], cleared = v.cleared || [], others = v.others || {}, own = v.router;
    var before = box.contains(document.activeElement) ? document.activeElement : null, runs = false;
    var ahead = all && all.at ? all.at * 1000 - Date.now() : 0;
    if (skew === null || Math.abs(ahead - skew) > 2000) skew = ahead;     /* else the seconds jump */
    heard = (Date.now() + skew) / 1000;
    cases = {};
    list.forEach(function (c) { cases[c.id] = c; runs = runs || c.runs; });

    setClass(at(box, "dot"), "r-dot lv-" + (v.level || "none"));
    Radio.text(at(box, "headline"), v.headline);
    Radio.text(at(box, "limits"), v.limits);
    show(at(box, "limits"), v.limits);
    Radio.text(at(box, "far"), v.far ? v.far.words : "");
    show(at(box, "far"), v.far);
    arrange(at(box, "cases"), list, "row", row);
    show(at(box, "look"), list.length);
    Radio.text(at(box, "more").lastElementChild, v.more || 0);
    show(at(box, "more"), v.more);
    arrange(at(box, "own"), own ? [own] : [], "row", row);
    Radio.text(at(box, "verdict"), own && own.verdict === "own" ? "Normal alarms" : "Probably normal alarms");
    show(at(box, "normal"), own);
    ["devices", "networks"].forEach(function (who) {
      Radio.text(at(box, who).lastElementChild, number(others[who] || 0));
      show(at(box, who), others[who]);
    });
    show(at(box, "others"), others.devices || others.networks);
    arrange(at(box, "old"), cleared, "old", old);
    Radio.text(at(box, "count"), cleared.length);
    show(at(box, "cleared"), cleared.length);
    show(at(box, "clearable"), v.can_clear);
    show(at(box, "scan"), v.can_scan && !v.scanning);
    show(at(box, "scanning"), v.can_scan && v.scanning);
    show(at(box, "clear"), v.can_clear);

    if (before && (!box.contains(before) || before.closest("[hidden]"))) {
      at(box, "headline").focus({ preventScroll: true });          /* what had the keyboard is gone */
    }
    if (runs && !timer) timer = setInterval(count, 1000);
    if (!runs && timer) { clearInterval(timer); timer = null; }
  }

  /* --- the buttons ---------------------------------------------------------------------- */
  function press(button, verb, args) {
    if (asking) return;
    asking = true;
    button.setAttribute("aria-busy", "true");
    Radio.ask("proof", verb, args).then(function () {
      asking = false;
      button.removeAttribute("aria-busy");
    });
  }
  function click(e) {
    var fold = e.target.closest("summary"), button = e.target.closest("button"), li, c;
    if (fold && (li = fold.closest("[data-id]"))) {                /* it is still as it was before */
      if (fold.parentNode.open) li.removeAttribute("data-reading");
      else li.setAttribute("data-reading", "");
    }
    if (!button) return;
    if (button === at(box, "clear")) press(button, "clear");
    else if ((li = button.closest("[data-id]")) && (c = cases[li.dataset.id]) && c.mine &&
             window.confirm("Is " + c.mine + " really your own access point? Then it counts as yours and this alarm ends.")) {
      press(button, "mine", { id: c.id });
    }
  }

  Radio.part("proof", {
    init: function (el) {
      box = el.querySelector("[data-proof]");
      box.addEventListener("click", click);
    },
    view: view
  });
})();
