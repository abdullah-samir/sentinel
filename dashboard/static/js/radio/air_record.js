/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   Beside the live picture of the air: the closer look with the USB Wi-Fi adapter, and recordings.
   templates/radio/_air_record.html has written what is there already; this keeps it up to date and
   adds the buttons. The part of the band that is chosen above the picture says on which Wi-Fi
   channel the adapter listens; else it is the own one. */
(function () {
  "use strict";
  var R = window.Radio, D = window.AirDraw, W = window.AirRange;
  if (!R || !D || !W) return;
  var MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(" ");
  var FILES = [["picture.png", "Picture (PNG)"], ["looks.csv", "Numbers for a spreadsheet (CSV)"],
               ["recording.json", "Everything (JSON)"], ["study.html", "The study as one page"]];
  var STUDIES = "The box is studying it.";
  var FAILED = "The study did not work out. The picture and the numbers are there.";
  var at = {}, now = {}, quick = null, share = null, frames = null;
  var items = {}, order = "", armed = "", disarm = null, naming = "", busy = false, seen = false;

  function list(x) { return Array.isArray(x) ? x : []; }
  function show(el, yes) { if (el && el.hidden === !!yes) el.hidden = !yes; }
  function ids(r) { return typeof r === "object" && r && /^\d{8}-\d{6}-[0-9a-f]{4}$/.test(r.id); }
  /* The id begins with the time on the box's own clock: so every page says the same time. */
  function recorded(id) {
    return +id.slice(6, 8) + " " + MONTHS[+id.slice(4, 6) - 1] + ", " + id.slice(9, 11) + ":" + id.slice(11, 13);
  }
  function clock(s) { return Math.floor(s / 60) + ":" + ("0" + Math.floor(s % 60)).slice(-2); }
  function lasted(s) { return s % 60 === 0 && s ? s / 60 + " min" : clock(s) + " min"; }
  function channel() {
    var own = now.own_channel;
    own = typeof own === "number" && own >= 1 && own <= 13 ? own : 0;
    return W.channelOf(W.read(W.remembered("show")), own) || own;
  }
  function chosen() { return W.channelOf(W.read(W.remembered("show")), channel()) > 0; }
  function five() { return W.remembered("band") === "5"; }     /* chosen above the picture: air_tab_five.js */
  function adapter() { return now.adapter && typeof now.adapter === "object" ? now.adapter : { free: false, why: "" }; }

  /* the own network on 5 GHz: the pictures end at 2.4 GHz, an adapter that hears it does not */
  function far() {
    var f = now.far && typeof now.far === "object" ? now.far : {}, ch = D.count(f.channel);
    return { channel: ch !== null && ch > 14 ? ch : 0, free: f.free === true, why: typeof f.why === "string" ? f.why : "" };
  }
  function named(ch) { return ch > 14 ? ch + " (5\u00a0GHz)" : String(ch); }

  /* --- the closer look ---------------------------------------------------------------- */
  function closer() { return now.closer && typeof now.closer === "object" ? now.closer : null; }
  function flow() { return closer() && quick && D.isFlow(quick.closer) ? quick.closer : null; }
  function value(i) { return function (row) { return Array.isArray(row) ? D.count(row[i]) : null; }; }
  function paintCloser() {
    var c = closer(), can = adapter(), five = far(), one = chosen();
    var ch = c ? c.channel : one || !five.free ? channel() : five.channel;
    show(at.closer, !!c || one || five.free && !!five.channel);
    if (at.closer.hidden) return;
    R.text(at.on, ch ? "Wi-Fi channel " + named(ch) : "this channel");
    if (at.closerstart) {
      R.text(at.closerstart, ch ? "Listen closely on channel " + named(ch) : "Listen closely");
      show(at.closerstart, !c && one); show(at.closerstop, !!c);
      at.closerstart.disabled = busy || !can.free || !ch;
      R.text(at.closerfar, "Listen closely on channel " + named(five.channel));
      show(at.closerfar, !c && !!five.channel);
      at.closerfar.disabled = busy || !five.free;
      R.text(at.closerleft, c && D.count(c.left) !== null ? clock(c.left) + " left" : "");
    }
    /* why it is not possible, or why the last one ended */
    R.text(at.closerwhy, can.why || (can.free || R.readonly ? "" : "The box is looking whether the adapter can be used."));
    show(at.closerwhy, !c && !!at.closerwhy.textContent);
    R.text(at.closerfarwhy, five.channel && !five.free ? five.why : "");
    show(at.closerfarwhy, !c && !!at.closerfarwhy.textContent && at.closerfarwhy.textContent !== at.closerwhy.textContent);
    show(at.closernow, !!c);
    if (!c) return;
    paintWho(c);
    R.text(at.points, D.count(c.points) ? c.points + " access point" + (c.points === 1 ? "" : "s") + " of others heard on this channel." : "");
    R.text(at.closernote, c.listens === false ? "The adapter begins to listen." : c.note);
    [share, frames].forEach(function (g) { g.take(flow(), performance.now()); if (g.fit()) g.draw(performance.now(), 0); });
    tellCloser();
  }
  function tellCloser() {
    var f = flow(), last = f ? f.rows.slice(0, D.SECOND) : [];
    function tell(graph, big, then, cross, i, word) {
      var spot = graph.pointed(), v = spot && value(i)(spot.row);
      var most = f ? f.rows.slice(0, D.SPAN).map(value(i)).reduce(function (a, b) { return b !== null && (a === null || b > a) ? b : a; }, null) : null;
      R.text(big, word(W.mean(last.map(value(i)))));
      show(cross, graph.cross());
      R.text(then, spot ? (spot.ago ? spot.ago + " s ago: " : "Now: ") + (v === null ? "not known" : word(v)) :
        most === null ? "" : "Highest in these 30 seconds: " + word(most));
    }
    tell(share, at.share, at.sharethen, at.sharecross, 1, D.percent);
    tell(frames, at.frames, at.framesthen, at.framescross, 0, function (v) { return v === null ? "\u2013" : D.grouped(v); });
  }
  function paintWho(c) {                         /* own devices by name; all others are one number */
    var rows = list(c.who).filter(function (w) { return w && typeof w.name === "string"; }).map(function (w) {
      return [w.name, D.count(w.share), ""];
    });
    if (D.count(c.others)) rows.push(["Others, not your devices", c.others, ""]);
    if (D.count(c.free) !== null) rows.push(["Nobody heard", c.free, "rest"]);
    rows.forEach(function (row, i) {
      var li = at.who.children[i];
      if (!li) {
        li = at.who.appendChild(R.make("li"));
        li.appendChild(R.make("span")); li.appendChild(R.make("i")).appendChild(R.make("b")); li.appendChild(R.make("span"));
      }
      if (li.className !== row[2]) li.className = row[2];
      R.text(li.children[0], row[0]); R.text(li.children[2], D.percent(row[1]));
      li.children[1].firstChild.style.width = 100 * Math.min(1, row[1] || 0) + "%";
    });
    while (at.who.children.length > rows.length) at.who.removeChild(at.who.lastElementChild);
  }
  function ask(verb, args) {                     /* one press at a time */
    if (busy) return Promise.resolve({ ok: false });
    busy = true; paint();
    return R.ask("air", verb, args).then(function (a) { busy = false; paint(); return a; });
  }

  /* --- recording ------------------------------------------------------------------------- */
  function paintRunning() {
    var run = now.recording && typeof now.recording === "object" ? now.recording : null, can = adapter(), left, all;
    if (!at.begin) return;
    show(at.begin, !run); show(at.runs, !!run);
    R.text(at.quick, run ? "Stop recording" : "Record a minute");
    at.quick.disabled = busy || now.state === "unavailable" || now.state === "error";
    at.record.disabled = five() ? busy || !(now.five && now.five.free === true) : at.quick.disabled;
    at.adapter.disabled = !can.free;
    if (!can.free) at.adapter.checked = false;
    R.text(at.adapterwhy, can.why || ""); show(at.adapterwhy, !can.free && !!can.why);
    R.text(at.onto, channel() ? "channel " + channel() : "your channel");
    if (!run) { R.text(at.quickleft, ""); return; }
    left = quick && D.count(quick.record_left); all = D.count(run.until);
    left = typeof left === "number" ? left : all === null ? null : Math.max(0, all - (D.count(run.seconds) || 0));
    R.text(at.runsfor, all === null ? "for " + clock(D.count(run.seconds) || 0) + ", until you stop it" : clock(left) + " left of " + lasted(all));
    R.text(at.quickleft, "Recording, " + (all === null ? clock(D.count(run.seconds) || 0) : clock(left) + " left"));
    at.runsbar.style.width = Math.min(100, 100 * (all ? (all - left) / all : (D.count(run.seconds) || 0) / 600)) + "%";
    R.text(at.runswith, run.band === "5" ? "5 GHz, with the USB adapter" : run.adapter ? "With the USB adapter on channel " + run.channel : "");
    at.stop.disabled = busy;
  }

  /* --- the recordings that are there -------------------------------------------------------- */
  function button(to, words, press) {
    var b = R.make("button", "btn sm", words);
    b.type = "button"; b.addEventListener("click", press);
    return to.appendChild(b);
  }
  function link(to, id, file, words) {
    var a = to.appendChild(R.make("a", file ? "" : "btn sm", words));
    a.setAttribute("href", "/radio/recording/" + id + (file ? "/" + file : ""));
    if (file) a.setAttribute("download", "");
    return a;
  }
  function make(id) {
    var li = R.make("li"), r = { li: li }, get;
    li.setAttribute("data-id", id);
    r.name = li.appendChild(R.make("b")); r.note = li.appendChild(R.make("span", "muted"));
    r.line = li.appendChild(R.make("p"));
    r.open = link(li, id, "", "Open");
    get = li.appendChild(R.make("details", "air-get"));
    get.appendChild(R.make("summary", "btn sm", "Download"));
    get = get.appendChild(R.make("div"));
    r.files = FILES.map(function (f) { return link(get, id, f[0], f[1]); });
    if (R.readonly) return r;
    r.rename = button(li, "Rename", function () { naming = naming === id ? "" : id; paintList(); if (naming) r.box.focus(); });
    r.remove = button(li, "Delete", function () { remove(id); });
    r.form = li.appendChild(R.make("form", "air-name"));
    r.box = r.form.appendChild(R.make("input"));
    r.box.type = "text"; r.box.maxLength = 40; r.box.setAttribute("aria-label", "New name");
    r.form.appendChild(R.make("button", "btn sm", "Save")).type = "submit";
    r.form.addEventListener("submit", function (e) {
      e.preventDefault();
      ask("record_rename", { id: id, name: r.box.value }).then(function (a) { if (a.ok) { naming = ""; paintList(); r.rename.focus(); } });
    });
    return r;
  }
  function remove(id) {                          /* two presses, or a slip of the finger deletes it */
    clearTimeout(disarm);
    if (armed === id) { armed = ""; ask("record_delete", { id: id }); } else {
      armed = id;
      disarm = setTimeout(function () { armed = ""; paintList(); }, 5000);
    }
    paintList();
  }
  function paintList() {
    var all = list(now.recordings).filter(ids), key = all.map(function (r) { return r.id; }).join(" ");
    if (key !== order) {
      order = key;
      R.clear(at.list);
      all.forEach(function (r) { at.list.appendChild((items[r.id] = items[r.id] || make(r.id)).li); });
    }
    show(at.all, !R.readonly || !!all.length);
    all.forEach(function (r) {
      var it = items[r.id], when = recorded(r.id), long = lasted(D.count(r.seconds) || 0);
      R.text(it.name, r.name || when); R.text(it.note, (r.name ? when + ", " : "") + long + (r.band === "5" ? ", 5 GHz" : ""));
      R.text(it.line, r.line || (r.state === "studying" ? STUDIES : FAILED));
      show(it.files[3], r.state === "ready");
      it.open.setAttribute("aria-label", "Open " + (r.name || when));
      if (!it.remove) return;
      R.text(it.remove, armed === r.id ? "Really delete?" : "Delete");
      it.remove.className = "btn sm" + (armed === r.id ? " danger" : "");
      it.remove.setAttribute("aria-label", it.remove.textContent + " " + (r.name || when));
      it.rename.setAttribute("aria-label", "Rename " + (r.name || when));
      if (it.form.hidden === (naming === r.id)) { it.form.hidden = naming !== r.id; it.box.value = r.name || ""; }
    });
  }

  function paint() { paintCloser(); paintRunning(); paintList(); }
  var stepped = 0, told = 0, wake = D.loop(function (t) {
    var gone = Math.max(0, Math.min(1000, t - stepped));
    stepped = t;
    share.draw(t, gone); frames.draw(t, gone);
    if (t - told >= 500 || t < told) { told = t; tellCloser(); }
  }, function () { return seen && !!flow(); });

  R.part("air", {
    init: function (el) {
      var room = D.widths(function () { paintCloser(); });
      R.each(el.querySelectorAll("[data-rec]"), function (place) { at[place.dataset.rec] = place; });
      share = D.moving({ canvas: at.sharegraph, plot: at.shareplot, ticks: at.shareticks, cross: at.sharecross }, room,
        { value: value(1), nice: D.niceShare, word: D.percent });
      frames = D.moving({ canvas: at.framesgraph, plot: at.framesplot, ticks: at.framesticks, cross: at.framescross }, room,
        { value: value(0), nice: D.niceCount, word: D.grouped });
      share.listen(tellCloser); frames.listen(tellCloser);
      W.changed(paint);
      R.each(at.list.querySelectorAll("li"), function (li) { at.list.removeChild(li); });
      if (!at.begin) return;
      at.closerstart.addEventListener("click", function () { ask("closer", { channel: channel() }); });
      at.closerfar.addEventListener("click", function () { ask("closer", { channel: far().channel }); });
      at.closerstop.addEventListener("click", function () { ask("closer_stop", {}); });
      at.quick.addEventListener("click", function () {
        if (now.recording) ask("record_stop", {}); else ask("record", { minutes: 1, adapter: false, channel: null, name: "" });
      });
      at.stop.addEventListener("click", function () { ask("record_stop", {}); });
      at.begin.addEventListener("submit", function (e) {
        var minutes = 1, near = !!at.adapter.checked;
        e.preventDefault();
        R.each(at.begin.querySelectorAll("input"), function (box) { if (box.type === "radio" && box.checked) minutes = +box.value; });
        ask("record", five() ? { minutes: minutes, band: "5", name: at.name.value.trim() } :
          { minutes: minutes, adapter: near, channel: near ? channel() : null, name: at.name.value.trim() })
          .then(function (a) { if (a.ok) at.name.value = ""; });
      });
    },
    view: function (v) { now = v || {}; paint(); wake(); },
    pulse: function (values) {
      var left = quick && quick.record_left;
      quick = values && typeof values === "object" ? values : null;
      seen = !at.closernow.hidden && D.inView(at.closernow);
      if (seen && flow()) { share.take(flow(), performance.now()); frames.take(flow(), performance.now()); wake(); }
      if (!quick || quick.record_left !== left) paintRunning();
    }
  });
})();
