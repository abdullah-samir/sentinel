/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   "Saved records" on the page Radar, how long the box keeps everything by itself, and the sentences about
   what it has learned and about restarts of the sensor board. All of it is there also while the radar is off.

   What cannot be undone asks once more: the same button, other words, for five seconds. */
(function () {
  "use strict";
  var R = window.Radio, L = window.RadarLog, SURE = 5000;                    /* ms for the second press */
  if (!R || !L) return;
  var el, f = {}, words, v = {}, listed = "", before = null, renames = "", wish = null;

  function show(e, yes) { if (e.hidden === !!yes) e.hidden = !yes; }
  function wordsOf(x) { return typeof x === "string" ? x : ""; }
  function number(x) { return typeof x === "number" && isFinite(x) ? x : 0; }
  function records() { return v.records && typeof v.records === "object" ? v.records : null; }
  function saved() { var r = records(); return (r && Array.isArray(r.saved) ? r.saved : []).filter(function (x) { return x && typeof x.id === "string" && number(x.from) > 0 && number(x.to) > x.from; }); }
  function room(bytes) { bytes = number(bytes); return bytes < 1e6 ? Math.max(1, Math.round(bytes / 1000)) + " KB" : (bytes / 1e6).toFixed(bytes < 1e7 ? 1 : 0) + " MB"; }
  function twice(button, sure, act) {
    var calm = button.textContent, armed = null;
    function rest() { clearTimeout(armed); armed = null; R.text(button, calm); button.classList.toggle("danger", false); }
    button.addEventListener("click", function () {
      if (armed === null) { R.text(button, sure); button.classList.toggle("danger", true); armed = setTimeout(rest, SURE); return; }
      rest(); act();
    });
  }

  /* --- one record --------------------------------------------------------------------------------------------- */
  function about(r) {
    var long = Math.max(1, r.to - r.from), n = Math.round(number(r.events)), part = Math.round(100 * Math.min(1, number(r.measured) / long));
    return [L.lasted(long), words[n === 1 ? "event" : "events"].replace("{n}", n), part >= 99 ? words.whole : words.part.replace("{n}", part)].join(", ");
  }
  function link(id, file, said) { var a = R.make("a", "", said); a.href = "/radar/record/" + encodeURIComponent(id) + (file ? "/" + file : ""); if (file) a.setAttribute("download", ""); return a; }
  function button(said, act) { var b = R.make("button", "btn sm", said); b.type = "button"; if (act) b.addEventListener("click", act); return b; }
  function row(r, fresh) {
    var li = R.make("li", "rd-rec" + (fresh ? " is-new" : "")), head = R.make("div", "rd-rec-head"), acts = R.make("p", "rd-rec-acts"), files = R.make("p", "rd-files"), watch = link(r.id, "", words.watch), b;
    var name = wordsOf(r.name) || L.span(r.from, r.to);
    head.appendChild(R.make("b", "", name)); if (wordsOf(r.name)) head.appendChild(R.make("span", "", L.span(r.from, r.to)));
    head.appendChild(R.make("span", "", about(r))); li.appendChild(head);
    if (renames === r.id) li.appendChild(rename(r));
    else {
      watch.className = "btn sm primary"; watch.setAttribute("aria-label", words.watch + ": " + name); acts.appendChild(watch);
      b = button(words.rename, function () { renames = r.id; draw(true); }); b.setAttribute("aria-label", words.rename + ": " + name); acts.appendChild(b);
      b = button(words.remove); b.setAttribute("aria-label", words.remove + ": " + name); twice(b, words.sure, function () { R.ask("motion", "record_delete", { id: r.id }); }); acts.appendChild(b);
      li.appendChild(acts);
    }
    files.appendChild(R.make("span", "", words.files)); [["events.csv", words.events_csv], ["seconds.csv", words.seconds_csv], ["record.json", words.record_json]].forEach(function (x) { files.appendChild(link(r.id, x[0], x[1])); });
    li.appendChild(files);
    return li;
  }
  function rename(r) {
    var form = R.make("form", "rd-rename"), field = R.make("input"), ok = R.make("button", "btn sm primary", words.ok), no = button(words.cancel, end);
    function end() { renames = ""; draw(true); }
    field.type = "text"; field.maxLength = 40; field.value = wordsOf(r.name); field.autocomplete = "off"; field.setAttribute("aria-label", words.name); ok.type = "submit";
    form.addEventListener("submit", function (e) {
      e.preventDefault(); ok.disabled = true;
      R.ask("motion", "record_rename", { id: r.id, name: field.value.trim() }).then(function (a) { ok.disabled = false; if (a.ok) end(); });
    });
    form.addEventListener("keydown", function (e) { if (e.key === "Escape") { e.preventDefault(); end(); } });
    [field, ok, no].forEach(function (e) { form.appendChild(e); });
    setTimeout(function () { field.focus(); }, 0);
    return form;
  }
  function draw(anew) {
    var all = saved(), now = JSON.stringify([all, L.day(L.now())]);
    if (now === listed && !anew) return;
    if (renames && !anew && all.some(function (r) { return r.id === renames; })) return;                  /* somebody is typing a name: the list waits */
    listed = now; R.clear(f["saved-list"]);
    all.forEach(function (r) { f["saved-list"].appendChild(row(r, before && before.indexOf(r.id) < 0)); });
    before = all.map(function (r) { return r.id; });
    show(f["saved-none"], !all.length);
  }

  /* --- how long everything is kept ------------------------------------------------------------------------------ */
  function days(n) { return words.days[[0, 1, 7, 30].indexOf(n)] || String(number(n)); }
  function keep(n) { wish = null; R.ask("motion", "record_keep", { days: n }).then(settings); settings(); }
  function settings() {
    var r = records(), n = r ? r.days : 0, old = r && typeof r.since === "number" ? r.since : null;
    R.text(f["kept-now"], (n ? words.kept.replace("{d}", days(n)) : words.kept_none) + (old !== null ? ", " + words.room.replace("{b}", room(r.bytes)) : ""));
    R.each(f["keep-days"].children, function (b) { var is = String(Number(b.dataset.days) === n); if (b.getAttribute("aria-pressed") !== is) b.setAttribute("aria-pressed", is); });
    R.text(f["kept-room"], old === null ? words.empty : words.oldest.replace("{t}", L.when(old)).replace("{b}", room(r.bytes)));
    show(f["kept-forget"], old !== null); show(f["keep-sure"], wish !== null);
    if (wish !== null) R.text(f["keep-words"], (wish ? words.less.replace("{d}", days(wish)) : words.less_none));
    R.text(f["note-kept"], n ? words.note.replace("{d}", days(n)) : words.note_none);
  }
  function pressed(b) {                          /* keeping less deletes what is older, so it asks */
    var n = Number(b.dataset.days), r = records(), old = r && typeof r.since === "number" ? r.since : null;
    if (r && n === r.days) wish = null;
    else if (old !== null && old < L.now() - 86400 * n) wish = n;
    else { keep(n); return; }
    settings(); if (wish !== null) f["keep-go"].focus();
  }

  R.part("motion", {
    init: function (section) {
      el = section;
      R.each(el.querySelectorAll("[data-mo]"), function (e) { f[e.dataset.mo] = e; });
      if (!f.records) { el = null; return; }
      words = JSON.parse(f.top.dataset.words).records;
      R.each(f["keep-days"].children, function (b) { b.addEventListener("click", function () { pressed(b); }); });
      f["keep-go"].addEventListener("click", function () { if (wish !== null) keep(wish); });
      f["keep-no"].addEventListener("click", function () { wish = null; settings(); });
      twice(f["kept-forget"], words.forget_sure, function () { R.ask("motion", "record_forget"); });
    },
    view: function (view) {
      if (!el) return;
      v = view;
      var r = records(), kept = wordsOf(v.kept && v.kept.say), falls = wordsOf(v.falls && v.falls.say);
      R.text(f.kept, kept); show(f.kept, kept); R.text(f.falls, falls); show(f.falls, falls);
      show(f.records, r); show(f["kept-lane"], r);
      if (!r) return;
      draw(); settings();
      R.text(f["saved-none"], v.now !== "off" || typeof r.since === "number" ? words.none : words.none_off);   /* as strip.js shows that button */
      show(f["saved-busy"], r.busy === true); R.text(f["saved-failed"], wordsOf(r.failed)); show(f["saved-failed"], wordsOf(r.failed));
    }
  });
})();
