/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   "Side doors" on the page Radio. The template radio/doors.html has a place with a name
   (data-f) for every value and has filled them once; this script writes newer values into the
   same places and changes nothing else: an open row stays open and the focus stays where it
   is. The words here are those of the template (tests/radio/test_doors_page.py compares
   them); the sentences about a door come ready-made in the view. */
(function () {
  "use strict";
  var R = window.Radio;
  if (!R) return;
  var el = null, now = {}, answered = {};

  function place(root, name) { return root.querySelector('[data-f="' + name + '"]'); }
  function put(root, name, words) { R.text(place(root, name), words); }
  function show(root, name, on) { var e = place(root, name); if (e && e.hidden === !!on) e.hidden = !on; }
  /* a line that is only there when it has something to say */
  function line(root, name, words) { put(root, name, words || ""); show(root, name, words); }

  /* --- words -------------------------------------------------------------------- */
  function signal(dbm) {
    if (dbm === null || dbm === undefined) return "not known";
    return (dbm >= -50 ? "very strong" : dbm >= -65 ? "strong" : dbm >= -78 ? "fair" : "weak") + " (" + dbm + " dBm)";
  }
  function after(d, old) {
    return !old ? "" : d.back ? "Seen back in your network " + R.ago(d.back) + "." :
      d.kind === "elsewhere" ? "Not heard there since then." :
        "Not heard since then. That does not prove that it is closed.";
  }
  function how(v) {
    var c = v.checked, words = "", last = (v.earlier || [])[0], s;
    if (!c) return "";
    /* not when that scan, or the board after it, did hear one and its device is back since */
    if (!(v.doors || []).length && !v.burst && !(last && last.back && last.last >= c.at) && c.networks && v.known) {
      words = v.known === 1 ? "No hotspot of your one known device was heard. " :
        "No hotspot of your " + v.known + " known devices was heard. ";
    }
    s = Math.round(c.seconds || 0);
    words += "Listened" + (s ? " for" : "") + (s >= 60 ? " " + Math.floor(s / 60) + " min" : "") + (s % 60 ? " " + s % 60 + " s" : "");
    if (c.channels === "all") words += " over all 2.4 GHz channels";
    else if (c.channels && c.channels.length) words += " on channel " + c.channels.join(" and ") + " only";
    return words + ", " + R.ago(c.at) + ".";
  }
  function problem(v) {
    var why = v.checked && !v.why ? v.checked.problem : "";
    if (!why) return "";
    why = why.split(". ")[0].replace(/\.+$/, "");
    return "The last scan could not listen: " + (why.length > 120 ? why.slice(0, 119) + "…" : why) + ".";
  }

  /* --- one door ----------------------------------------------------------------- */
  /* Find it needs to know for certain whose hotspot it follows. */
  function findable(d, old) {
    return !old && d.sure && d.kind === "hotspot" && !!d.device && !!document.getElementById("radio-find");
  }
  function fill(li, d, old) {
    var elsewhere = d.kind === "elsewhere", key = (d.device || {}).key,
      look = "door is-" + (old ? (d.back ? "back" : "old") : d.level), about = place(li, "about"),
      href = "/assets/" + encodeURIComponent(key || "");
    if (li.className !== look) li.className = look;
    put(li, "title", d.title);
    put(li, "when", d.now ? "heard now" : "heard " + R.ago(d.last));
    line(li, "which", d.one_of && d.one_of.length ? d.why : "");
    line(li, "guests", old ? "" : d.guests);
    put(li, "more", d.back ? "What was heard" : "What it means, and what to do");
    show(li, "do", !d.back);
    line(li, "after", after(d, old));
    put(li, "means", d.means);
    put(li, "todo", d.todo);
    put(li, "whose", elsewhere ? "The other Wi-Fi" : "Name of the hotspot");
    put(li, "ssid", d.ssid ? "“" + d.ssid + "”" : "hidden");
    put(li, "bssid", d.bssid);
    put(li, "lock", d.open ? "none" : d.open === false ? "asks for one" : "not known");
    put(li, "channel", d.channel || "not known");
    put(li, "signal", signal(d.rssi));
    put(li, "first", R.ago(d.first));
    put(li, "scans", d.seen ? d.seen + " of " + d.looks + " that listened" : "not yet, only the sensor board has heard it");
    put(li, "reason", elsewhere ? "How we know" : d.sure ? "Why yours" : "Why it may be yours");
    put(li, "why", d.why);
    show(li, "reason", !(d.one_of && d.one_of.length));
    show(li, "why", !(d.one_of && d.one_of.length));
    show(li, "acts", key);
    show(li, "find", findable(d, old));
    if (about.getAttribute("href") !== href) about.setAttribute("href", href);
  }
  /* Rows that stay are kept; only what is new, gone or in another order is touched. */
  function list(name, doors, old) {
    var ul = el.querySelector('[data-list="' + name + '"]'), rows = {}, wanted = {};
    doors.forEach(function (d) { wanted["door-" + d.id] = true; });
    Array.prototype.slice.call(ul.children).forEach(function (li) {
      if (wanted[li.id]) rows[li.id] = li; else ul.removeChild(li);
    });
    doors.forEach(function (d, i) {
      var id = "door-" + d.id, li = rows[id];
      if (!li) {
        li = el.querySelector("template").content.querySelector("li").cloneNode(true);
        li.id = id;
        li.querySelector("details").open = !old && i === 0;
      }
      fill(li, d, old);
      if (ul.children[i] !== li) ul.insertBefore(li, ul.children[i] || null);
    });
  }

  /* --- the section -------------------------------------------------------------- */
  function draw() {
    var v = now, burst = v.burst || {}, point = v.unknown_point, button = place(el, "button"),
      there = v.doors !== undefined && v.state !== "error" && v.headline !== "Reading the scans",
      nobody = there && v.known === 0;
    put(el, "headline", v.headline);
    line(el, "how", how(v));
    line(el, "problem", problem(v));
    line(el, "busy", v.scanning ? "A scan is running. What it hears appears here when it ends." : "");
    show(el, "scan", nobody);
    show(el, "listen", there && !nobody);
    if (button) {
      R.text(button, "Listen " + (v.checked ? "again" : "now") + " (3 min)");
      button.disabled = !!v.scanning;
    }
    var box = place(el, "burst"), look = "door-burst is-" + (burst.level || "");
    if (box.className !== look) box.className = look;
    show(el, "burst", v.burst);
    put(el, "burst-title", burst.title);
    line(el, "burst-means", burst.means);
    line(el, "burst-todo", burst.todo);
    list("doors", v.doors || [], false);
    show(el, "ask", point && !answered[point.bssid]);
    if (point) {
      put(el, "question", point.count + " of your devices use" + (point.count === 1 ? "s" : "") +
        " an access point that is not known as yours. Is it yours?");
      line(el, "point-name", (point.ssid ? "Its name: “" + point.ssid + "”" : "Its name is hidden") +
        (point.channel ? ", channel " + point.channel : "") + ".");
      put(el, "point", point.bssid);
    }
    show(el, "earlier", (v.earlier || []).length);
    list("earlier", v.earlier || [], true);
    put(el, "between", (v.live || {}).words);
  }

  /* --- buttons ------------------------------------------------------------------ */
  function find(button) {
    var id = button.closest("li").id, d = (now.doors || []).filter(function (o) { return "door-" + o.id === id; })[0];
    if (!d || !d.device) return;
    button.disabled = true;
    R.ask("find", "start", { key: d.device.key, door: true }).then(function (a) {
      button.disabled = false;
      if (!a.ok) return;
      if (location.hash === "#radio-find") document.getElementById("radio-find").scrollIntoView();
      else location.hash = "radio-find";
    });
  }
  function answer(button) {
    var bssid = (now.unknown_point || {}).bssid, both = el.querySelectorAll("[data-answer]");
    if (!bssid) return;
    R.each(both, function (b) { b.disabled = true; });
    R.ask("doors", "mine", { bssid: bssid, yes: button.dataset.answer === "yes" }).then(function (a) {
      R.each(both, function (b) { b.disabled = false; });
      if (a.ok) { answered[bssid] = true; draw(); }      /* the box takes some seconds to agree */
    });
  }
  /* A link from another page leads to one door: show all of it. */
  function openTarget() {
    var li = location.hash.indexOf("#door-") === 0 && document.getElementById(location.hash.slice(1));
    if (li && el.contains(li)) li.querySelector("details").open = true;
  }

  R.part("doors", {
    init: function (section) {
      el = section;
      show(el, "answers", true);
      el.addEventListener("click", function (e) {
        var b = e.target.closest("button");
        if (b && b.dataset.f === "find") find(b);
        else if (b && b.dataset.answer) answer(b);
      });
      openTarget();
      window.addEventListener("hashchange", openTarget);
      setInterval(function () { if (!document.hidden) draw(); }, 15000);        /* the ages go on */
    },
    view: function (v) { now = v; draw(); }
  });
})();
