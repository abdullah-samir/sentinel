/* The card "Wi-Fi network" of the page Interfaces: what the box is connected to, the networks in
   reach, and a change to another one. During a change the box can be away for a while: the page
   keeps asking until it hears how it ended. Names come off the air, so they are only ever set as
   text. */
(function () {
  "use strict";
  var card = document.getElementById("wifi");
  if (!card) return;
  var readonly = card.dataset.readonly === "1", hotspot = card.dataset.hotspot;
  var FIRST = 8;                      // networks before "Show all"
  var OLD_LIST = 120;                 // seconds; an older list is made anew when the page opens
  var TOO_LONG = 120;                 // seconds without the outcome: then say what to do
  var SHOWN_FOR = 3600;               // seconds; for so long the last outcome is news
  var last = null;                    // the last answer
  var waiting = null;                 // {id, before, to, began, sent, beside}: a change asked for here
  var said = "";                      // why the last request was refused
  var lost = false;                   // the last request never reached the service
  var away = false, all = false, opened = false, over = false, timer = null, asking = null;
  var form = part("form"), list = part("list");

  function part(name) { return card.querySelector("[data-" + name + "]"); }
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function add(parent) {
    for (var i = 1; i < arguments.length; i++) {
      var c = arguments[i];
      if (c) parent.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
    }
    return parent;
  }
  function name(text) { return el("bdi", "", text); }
  function button(text, cls, press) {
    var b = el("button", "btn " + cls, text);
    b.type = "button";
    b.addEventListener("click", press);
    return b;
  }
  function ago(epoch) {
    if (!epoch || !window.SentinelUI) return "";
    return window.SentinelUI.relText(Date.now() - Math.max(0, last.clock - epoch) * 1000);
  }
  function waited() { return Math.round((Date.now() - waiting.began) / 1000); }

  /* ---- talking to the box ------------------------------------------------ */
  function ask(path, fields) {
    var stop = window.AbortController ? new AbortController() : null;
    var how = { headers: { Accept: "application/json" }, cache: "no-store" };
    var limit = setTimeout(function () { if (stop) stop.abort(); }, waiting && !fields ? 8000 : 15000);
    if (stop) how.signal = stop.signal;
    if (fields) {
      var body = new URLSearchParams();
      body.set("csrf", card.dataset.csrf);
      Object.keys(fields).forEach(function (k) { body.set(k, fields[k]); });
      how.method = "POST";
      how.body = body;
    }
    return fetch(path, how).then(function (r) {
      if (r.status === 401) { signedOut(); throw new Error("signed out"); }
      // the tunnel in front of the box answers with a page of its own while the box is away
      return r.json();
    }).finally(function () { clearTimeout(limit); });
  }

  function refresh() {
    clearTimeout(timer);
    if (over || asking) return;
    if (document.hidden) return;                       // asked again when it is looked at
    asking = ask("/api/wifi").then(function (answer) {
      if (!Array.isArray(answer.networks)) throw new Error("no answer");
      last = answer;
      away = false;
      settle();
    }).catch(function () { away = true; }).then(function () {
      asking = null;
      if (over) return;
      show();
      timer = setTimeout(refresh, waiting || last && last.busy ? 2000 : away ? 5000 : 15000);
    });
  }

  /* Has the change that was asked for here ended? */
  function settle() {
    if (!waiting) return;
    var c = last.change, ours = c && (waiting.id ? c.id >= waiting.id : c.id > waiting.before);
    if (ours && c.state === "done") waiting = null;
    else if (!ours && !last.busy && last.ok && waiting.sent && waited() > 10) {
      waiting = null;
      lost = true;
    }
  }

  function look() {
    opened = true;
    said = "";
    lost = false;
    ask("/api/wifi/look", {}).then(function (answer) {
      if (answer.ok) last.busy = "looking"; else said = answer.error;
      show();
      clearTimeout(timer);
      timer = setTimeout(refresh, 1500);
    }).catch(function () { refresh(); });
  }

  function use(fields, to) {
    waiting = { id: 0, before: last.change ? last.change.id : 0, to: to, began: Date.now(), sent: false,
                beside: last.beside };
    said = "";
    lost = false;
    show();
    ask("/api/wifi/use", fields).then(function (answer) {
      if (answer.ok) { waiting.id = answer.id; close(); } else { waiting = null; complain(answer.error); }
    }).catch(function () { close(); }).then(function () {        // no answer: it may have begun
      if (over) return;
      show();
      if (!waiting) return;
      waiting.sent = true;
      if (card.getBoundingClientRect().top < 0) card.scrollIntoView();        // to the progress
      clearTimeout(timer);
      timer = setTimeout(refresh, 1500);
    });
  }

  function signedOut() {
    over = true;
    clearTimeout(timer);
    close();
    list.textContent = "";
    ["look", "other", "all", "change", "why"].forEach(function (k) { if (part(k)) part(k).hidden = true; });
    var a = el("a", "", "Sign in again");
    a.href = "/login";
    part("now").textContent = "You are signed out. ";
    part("now").appendChild(a);
  }

  /* ---- the form under a network ------------------------------------------ */
  function close() {
    form.hidden = true;
    form.textContent = "";                             // and with it the password
    card.insertBefore(form, list);
  }
  function complain(text) {
    var p = form.querySelector(".bad");
    if (!p) { said = text; return; }
    p.textContent = text;
    p.hidden = false;
  }
  function field(label, type, max) {
    var i = el("input");
    i.type = type;
    i.maxLength = max;
    i.autocomplete = type === "password" ? "new-password" : "off";
    i.setAttribute("autocapitalize", "none");
    i.spellcheck = false;
    form.appendChild(add(el("label", "field"), el("span", "", label), i));
    return i;
  }
  function tick(label) {
    var i = el("input");
    i.type = "checkbox";
    form.appendChild(add(el("label", "tick"), i, label));
    return i;
  }

  /* n: the network, or null for one that is not in the list. typed: ask for a password although
     the box has one. */
  function open(n, under, typed) {
    close();
    var from = last.now && last.now.ssid, called = null, secret = null, stay = null;
    form.appendChild(n ? add(el("h3"), "Connect to ", name(n.ssid)) : el("h3", "", "Another network"));
    if (!n) {
      form.appendChild(el("p", "", "For a network that does not show its name. Write the name exactly as it is, also capital letters and spaces."));
      called = field("Name", "text", 32);
      called.required = true;
    }
    if (!n || typed || !n.saved && !n.open) {
      secret = field(n ? "Password" : "Password (empty for an open network)", "password", 64);
      secret.required = !!n;
      var see = tick("Show the password");
      see.addEventListener("change", function () { secret.type = see.checked ? "text" : "password"; });
    } else if (!n.open) {
      form.appendChild(el("p", "", "The box has the password."));
    } else {
      form.appendChild(el("p", "", "This network is open: it needs no password, and others nearby can read what is not encrypted."));
    }
    if (n && n.with) {
      form.appendChild(el("p", "", "It is only on 5 GHz. The box joins it with " + n.with + ", and leaves the network before only when that works."));
    }
    stay = tick("Keep this network also when it has no internet");
    form.appendChild(add(el("p"), "This page may be away for up to a minute. If the new network does not work, the box ",
      from ? n && n.with ? "stays on " : "goes back to " : "leaves it again", from ? name(from) : "", from && n && n.with ? "" : " by itself", ". On the new network it can have another address."));
    if (last.beside) {
      form.appendChild(el("p", "", "This device is in the network that the box leaves. Let it join the new one too, and the page comes back."));
    }
    var bad = el("p", "bad");
    bad.hidden = true;
    bad.setAttribute("role", "alert");
    form.appendChild(bad);
    var go = el("button", "btn primary", "Connect");
    go.type = "submit";
    var acts = add(el("div", "acts"), go, button("Cancel", "", function () { close(); show(); }));
    if (n && n.saved && !typed && !n.login && !n.open) {
      acts.appendChild(button("Use another password", "", function () { open(n, under, true); }));
    }
    form.appendChild(acts);
    form.onsubmit = function (e) {
      e.preventDefault();
      if (go.disabled) return;
      bad.hidden = true;
      var to = n ? n.ssid : called.value, fields = { stay: stay.checked ? "1" : "" };
      if (n && n.saved && !typed) {
        fields.uuid = n.saved;
      } else {
        fields.ssid = to;
        fields.password = secret ? secret.value : "";
        fields.hidden = !n && !last.networks.some(function (o) { return o.ssid === to; }) ? "1" : "";
      }
      use(fields, to);
    };
    if (under) under.appendChild(form);
    form.hidden = false;
    show();
    (called || secret || go).focus();
  }

  /* ---- what is shown ----------------------------------------------------- */
  function bars(signal) {
    var b = el("span", "bars"), level = signal >= 75 ? 4 : signal >= 50 ? 3 : signal >= 25 ? 2 : signal ? 1 : 0;
    for (var i = 0; i < 4; i++) b.appendChild(el("i", i < level ? "on" : ""));
    b.setAttribute("role", "img");
    b.setAttribute("aria-label", signal ? "Strength " + signal + "%" : "Strength not known");
    b.title = b.getAttribute("aria-label");
    return b;
  }

  /* On which bands it is heard. Two bands: with the strength of each. Where nothing is heard on
     5 GHz the band goes without saying, and an older service says nothing. */
  function onBands(n) {
    if (!last.networks.some(function (o) { return o.bands && "5" in o.bands; })) return [];
    var on = Object.keys(n.bands || {}).sort();
    return on.map(function (b) {
      return el("span", "pill band", b + " GHz" + (on.length > 1 ? " " + n.bands[b] + "%" : ""));
    });
  }

  function row(n, stopped) {
    var li = el("li"), what = add(el("span", "name"), name(n.ssid));
    if (n.now && !waiting && last.busy !== "changing") what.appendChild(el("span", "pill on", "connected"));
    else if (n.saved) what.appendChild(el("span", "pill", "saved"));
    what.appendChild(el("span", "kind", n.open ? "open" : n.login ? "asks for a user name" : "password"));
    onBands(n).forEach(function (pill) { what.appendChild(pill); });
    add(li, bars(n.signal), what);
    if (!readonly && !n.now && (n.saved || !n.login)) {
      var b = button("Connect", "sm", function () { said = ""; open(n, li); });
      b.disabled = stopped;
      b.setAttribute("aria-label", "Connect to " + n.ssid);
      li.appendChild(b);
    }
    return li;
  }

  function showList(stopped) {
    if (!form.hidden) return;                          // somebody is typing in it
    var held = document.activeElement, kept = list.contains(held) && held.getAttribute("aria-label");
    var rows = last.networks.slice().sort(function (a, b) {
      return b.now - a.now || !!b.saved - !!a.saved || b.signal - a.signal;
    });
    list.textContent = "";
    rows.slice(0, all ? rows.length : FIRST).forEach(function (n) {
      var li = row(n, stopped), b = li.querySelector("button");
      list.appendChild(li);
      if (kept && b && b.getAttribute("aria-label") === kept) b.focus();
    });
    if (last.ok && last.iface && rows.length < 2 && !last.busy && !last.blocked && last.clock - (last.looked_at || 0) > 600) {
      list.appendChild(el("li", "kind", readonly ? "The other networks are not listed: nobody has looked for them for a while."
        : "Press Look again to see the other networks in reach."));
    }
    var more = part("all");
    more.hidden = all || rows.length <= FIRST;
    more.textContent = "Show all " + rows.length + " networks";
  }

  function showChange() {
    var box = part("change"), c = last && last.change, head = null, lines = [], cls = "";
    if (waiting || last && last.busy === "changing" && c) {
      var to = waiting ? waiting.to : c.to, words = !away && last.busy === "changing" && c ? c.words : "";
      head = add(el("div"), el("span", "turn"), add(el("b"), "Changing to ", name(to)));
      if (away) lines.push("The box does not answer at the moment. That is normal during a change. This page keeps asking.");
      else if (words) lines.push(words);
      if (away && waiting && waiting.beside) lines.push("From the old network this device cannot reach it any more: let it join the new one too.");
      if (waiting && waited() >= TOO_LONG) {
        cls = "warn";
        var ul = el("ul"), steps = [
          "Open this page by the public address of the box, if it has one.",
          hotspot ? "Or join the management hotspot of the box, " + hotspot + ", and open the dashboard there."
            : "Or join the management hotspot of the box, if it is switched on, and open the dashboard there.",
          "Or look at the front panel of the box: its page Network shows the network and the address."];
        lines.push("This takes longer than it should. What you can do:");
        steps.forEach(function (s) { ul.appendChild(el("li", "", s)); });
        lines.push(ul);
      }
    } else if (lost) {
      cls = "warn";
      head = el("b", "", "The request did not reach the box");
      lines.push("Nothing was changed. Try again.");
    } else if (last && c && c.state === "done" && last.clock - c.at < SHOWN_FOR) {
      cls = c.result === "ok" ? "ok" : c.back === false ? "bad" : "warn";
      head = add(el("div"), c.result === "ok" ? add(el("b"), "Changed to ", name(c.to))
        : add(el("b"), "The change to ", name(c.to), " did not work"), el("span", "muted", ago(c.at)));
      lines.push(c.words);
    }
    box.hidden = !head;
    var text = head ? head.textContent + lines.map(function (l) { return l.textContent || l; }).join("") : "";
    if (box.told === cls + text) return;               // so that it is read out once
    box.told = cls + text;
    box.className = "wifi-change " + cls;
    box.textContent = "";
    if (!head) return;
    box.appendChild(head);
    lines.forEach(function (l) { box.appendChild(typeof l === "string" ? el("p", "", l) : l); });
  }

  function show() {
    if (over) return;
    showChange();
    if (!last) {
      if (away) part("now").textContent = "The box does not answer. This page keeps asking.";
      return;
    }
    var now = part("now"), why = part("why"), busy = waiting || last.busy;
    var stopped = !!(busy || last.blocked || away && !waiting);
    now.hidden = !!waiting;
    if (!waiting) {
      now.textContent = "";
      if (last.now) add(now, "The box is connected to ", add(el("b"), name(last.now.ssid)), last.now.signal ? ", strength " + last.now.signal + "%." : ".");
      else if (last.ok) now.textContent = "The box is not connected to a Wi-Fi network.";
      now.hidden = !now.textContent;
    }
    why.textContent = said || last.blocked || (away ? "The box does not answer. This page keeps asking." : "");
    why.hidden = !why.textContent || !!waiting;
    part("looked").textContent = last.busy === "looking" ? "Looking for networks"
      : last.looked_at ? "Looked " + ago(last.looked_at) : "";
    ["look", "other"].forEach(function (k) {
      if (part(k)) { part(k).disabled = stopped; part(k).hidden = !last.ok; }
    });
    var go = form.querySelector("[type=submit]");
    if (go) go.disabled = stopped;
    showList(stopped);
    // Not without a link: it may be the setup hotspot, which a look switches off for a moment.
    if (!opened && !readonly && !stopped && last.now && last.clock - (last.looked_at || 0) > OLD_LIST) look();
  }

  if (!readonly) {
    part("look").addEventListener("click", look);
    part("other").addEventListener("click", function () { said = ""; open(null, null); });
  }
  part("all").addEventListener("click", function () { all = true; show(); });
  document.addEventListener("visibilitychange", refresh);
  setInterval(function () { if (waiting && !document.hidden) showChange(); }, 1000);
  refresh();
})();
