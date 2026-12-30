/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   Roll call on the Radio page. templates/radio/rollcall.html has written the section already;
   this keeps its places (data-rc) up to date and draws exactly the same, plus the button
   "Find it", which needs JavaScript. A list is built again only when its data has changed, and
   what somebody has opened stays open. */
(function () {
  "use strict";
  if (!window.Radio) return;
  var make = Radio.make, section, drawn = {}, ended = 0;
  var EARS = { board: "by the big antenna", adapter: "by the USB adapter",
               both: "by the big antenna and the USB adapter" };

  function at(mark) { return section.querySelector('[data-rc="' + mark + '"]'); }
  function show(mark, yes) {
    var el = at(mark);
    if (el) el.hidden = !yes;                    /* a read-only page has no buttons */
  }
  /* The page brings its first data with sorted keys, the stream does not: that is no change. */
  function changed(what, data) {
    var before = drawn[what], now = JSON.stringify(data, function (_key, value) {
      return !value || typeof value !== "object" || Array.isArray(value) ? value :
        Object.keys(value).sort().map(function (key) { return [key, value[key]]; });
    });
    drawn[what] = now;
    return now !== before;
  }

  /* --- words --------------------------------------------------------------------- */
  function spell(s) {
    var hours = Math.floor(s / 3600), minutes = Math.floor(s % 3600 / 60);
    if (!(s > 0)) return "not known";
    if (s < 120) return Math.floor(s) + " s";
    return (hours ? hours + " h" : "") + (hours && minutes ? " " : "") + (minutes ? minutes + " min" : "");
  }
  /* "full_spectrum" -> "Full spectrum", as core.schema.workflow_title */
  function title(workflow) {
    var spelled = { wifi: "Wi-Fi", esp: "ESP", ids: "IDS" };
    var words = String(workflow || "scan").split(/[_\s]+/).map(function (w) {
      return spelled[w.toLowerCase()] || w;
    }).join(" ").trim();
    return words.charAt(0).toUpperCase() + words.slice(1);
  }
  function on5(one) { return one.band === "5" ? " on 5 GHz" : ""; }
  function neverFound(n, proven) {
    if (n <= 5) {
      return "No saved scan has found it. " + (proven ? "If it is not yours, change the Wi-Fi password." :
        "It talks to your access point, but it is not known whether it got in.");
    }
    return "No saved scan has found them. " + (proven ? "If they are not yours, change the Wi-Fi password." :
      "They talk to your access point, but it is not known whether they got in.") +
      (n > 20 ? " So many at once: somebody may be making them up." : "");
  }

  /* --- who gave no answer ---------------------------------------------------------- */
  function row(cls, name, why, place, address, signal) {
    var li = make("li", cls), who = make("div", "who"), where = make("div", "", place);
    who.appendChild(make("b", "", name));
    who.appendChild(document.createTextNode(why));
    if (address) where.appendChild(make("span", "mono", address));
    [who, where, make("div", "", signal), make("div", "do")].forEach(function (cell) { li.appendChild(cell); });
    return li;
  }
  function unknownRows(unknown) {
    var n = unknown.n, why = neverFound(n, unknown.proven), cls = unknown.proven ? "unknown" : "";
    if (n > 5) {                                 /* only five of them are in the list */
      var makers = unknown.list.map(function (one) { return one.maker; }).filter(function (maker, i, all) {
        return maker && all.indexOf(maker) === i;
      });
      return [row(cls, n + " unknown devices", why, makers.length ? "among them " + makers.join(", ") : "")];
    }
    return unknown.list.map(function (one) {
      return row(cls, n === 1 ? "1 unknown device" : "Unknown device", why,
                 (one.maker || "Maker not known") + ", ", one.mac, one.signal && one.signal + " signal" + on5(one));
    });
  }
  function silentRow(one, live, mayAsk, mayFind) {
    var name = one.name || one.kind || one.mac, when = !live ? "in the scan" : one.now ? "now" : "earlier";
    var li = row("", name, one.why, one.ip && "last at ", one.ip,
                 one.signal ? one.signal + " signal" + on5(one) + ", " + when : "heard" + on5(one) + " " + when);
    function act(tag, words) {
      var b = make(tag, "btn sm", words);
      b.setAttribute("aria-label", words + ": " + name);
      b.setAttribute("data-id", (tag === "a" ? "scan-" : "find-") + one.mac);
      return li.lastChild.appendChild(b);
    }
    if (mayFind) {
      var b = act("button", "Find it");
      b.type = "button";
      b.addEventListener("click", function () { find(one.mac); });
    }
    if (mayAsk && one.scan && one.ip) {
      act("a", "Scan this device").href = "/scan?workflow=vuln_audit&target=" + encodeURIComponent(one.ip);
    }
    return li;
  }
  function find(mac) {
    Radio.ask("find", "start", { mac: mac }).then(function (a) {
      var there = document.getElementById("radio-find");
      if (!a.ok || !there) return;
      location.hash = "#radio-find";
      there.scrollIntoView();                    /* the hash alone does nothing the second time */
    });
  }
  /* Puts these rows into a list. The keyboard keeps its place when a button is there again. */
  function fill(list, rows) {
    var had = list.contains(document.activeElement) && document.activeElement.getAttribute("data-id");
    Radio.clear(list);
    rows.forEach(function (li) { list.appendChild(li); });
    if (had) {
      Radio.each(list.querySelectorAll("[data-id]"), function (b) {
        if (b.getAttribute("data-id") === had) b.focus();
      });
    }
  }

  /* --- everything ------------------------------------------------------------------ */
  function names(mark, list, n) {
    show(mark, list.length && n);
    if (!changed(mark, [list, n])) return;
    Radio.text(at(mark).querySelector("summary span"), n);
    var rows = list.map(function (one) {
      var li = make("li"), a = li.appendChild(make("a", "", one.name || one.key));
      a.href = "/assets/" + encodeURIComponent(one.key);
      a.setAttribute("data-id", one.key);
      if (on5(one)) li.appendChild(document.createTextNode(on5(one)));
      return li;
    });
    if (n > list.length) rows.push(make("li", "", "and " + (n - list.length) + " more"));
    fill(at(mark).querySelector("ul"), rows);
  }
  function number(mark, n) {
    show(mark, typeof n === "number");
    Radio.text(at(mark).querySelector("dd"), n);
  }
  function age() { Radio.text(at("about").querySelector("span"), ended ? ", " + Radio.ago(ended) : ""); }

  function view(v, all) {
    var ok = v.state === "ok", run = (ok && v.run) || {}, finder = (all.parts || {}).find || {};
    var silent = v.missing || [], unknown = v.unknown || {}, strangers = unknown.list || [];
    var known = v.names || {}, listened = v.listened || {};
    var mayAsk = !Radio.readonly && !v.running, mayFind = mayAsk && finder.state === "ok";

    show("head", ok || v.state === "waiting" || v.state === "learning");
    at("head").firstChild.className = "r-dot lv-" + (v.level || "none");
    Radio.text(at("head").lastChild, v.headline);

    show("about", run.id);
    if (run.id && changed("run", run.id)) {
      var link = at("about").querySelector("a");
      link.href = "/run/" + encodeURIComponent(run.id);
      Radio.text(link, title(run.workflow));
    }
    ended = run.end && run.end <= all.at + 120 ? run.end : 0;   /* the clock was wrong: say no time */
    age();
    show("running", v.running);
    Radio.text(at("running"), ok ? "A scan is running: this is the one before." : "A scan is running.");
    show("apart", ok && v.apart);

    var total = (strangers.length ? unknown.n : 0) + (silent.length ? v.missing_n : 0);
    show("silent", ok && total);
    Radio.text(at("silent").querySelector("h3 span"), total);
    if (changed("silent", [silent, v.missing_n, unknown, v.source, mayAsk, mayFind])) {
      var rows = (strangers.length ? unknownRows(unknown) : []).concat(silent.map(function (one) {
        return silentRow(one, v.source === "live", mayAsk, mayFind);
      }));
      if (silent.length && v.missing_n > silent.length) {
        var more = make("li");
        more.appendChild(make("div", "who", "and " + (v.missing_n - silent.length) + " more"));
        rows.push(more);
      }
      fill(at("silent").querySelector("ul"), rows);
    }

    show("nums", ok && typeof v.answered === "number");
    number("answered", v.answered); number("heard", v.heard); number("both", v.both);
    show("listened", EARS[listened.by]);         /* the adapter's time is partly calculated */
    Radio.text(at("listened").querySelector("dd span"),
               (listened.by !== "board" && listened.seconds ? "about " : "") + spell(listened.seconds));
    Radio.text(at("listened").querySelector("small"), EARS[listened.by]);

    show("new", mayAsk);
    show("without", !ok && v.state !== "waiting" && v.state !== "learning");
    if (at("call")) at("call").className = ok ? "btn" : "btn primary";

    names("unheard", ok && known.unheard || [], v.unheard || 0);
    names("both-names", ok && known.both || [], v.both || 0);
    Radio.text(at("where"), "On " + (v.where || "a cable or 5\u00a0GHz") +
      ", too far away, or quiet while the box listened.");
    Radio.text(at("talks"), !v.only_spoken ? "" :
      v.unheard === 1 ? " Your router talks to it." : " Your router talks to " + v.only_spoken + " of them.");
    var said = at("unheard").hidden ? "" : v.unheard + " answered, but ";    /* the folded list says this one */
    var notes = (ok && v.notes || []).filter(function (note) { return !said || note.indexOf(said) !== 0; });
    if (changed("notes", notes)) {
      Radio.clear(at("notes"));
      notes.forEach(function (note) { at("notes").appendChild(make("p", "r-note", note)); });
    }
  }

  Radio.part("rollcall", {
    init: function (el) { section = el; setInterval(age, 30000); },
    view: view
  });
})();
