/* Sentinel - search and filters of the Assets page. Without JavaScript the page simply
 * shows everything. */
(function () {
  "use strict";
  var page = document.querySelector(".assets-page");
  if (!page) return;
  var search = document.getElementById("asset-search");
  var none = document.getElementById("asset-none");
  var tiles = Array.prototype.slice.call(page.querySelectorAll("[data-filter]"));
  var kinds = Array.prototype.slice.call(page.querySelectorAll("[data-kind]"));
  var groups = Array.prototype.slice.call(page.querySelectorAll("details.group"));
  var state = { filter: "", kind: "", words: [] };
  var opened = groups.map(function (g) { return g.open; });      // as the reader left them

  function active() { return !!(state.filter || state.kind || state.words.length); }

  function wanted(row) {
    if (state.kind && row.dataset.group !== state.kind) return false;
    if (state.filter === "attention" && !row.dataset.attention) return false;
    if (state.filter === "new" && !row.dataset.new) return false;
    if (state.filter === "here" && row.dataset.state !== "here") return false;
    if (state.filter === "away" && row.dataset.state !== "away") return false;
    return state.words.every(function (w) { return row.dataset.search.indexOf(w) >= 0; });
  }

  function apply() {
    var any = false, on = active();
    groups.forEach(function (g, i) {
      var hits = 0;
      Array.prototype.forEach.call(g.querySelectorAll(".dev"), function (row) {
        var show = wanted(row);
        row.hidden = !show;
        if (show) hits++;
      });
      g.hidden = !hits;
      g.open = on ? hits > 0 : opened[i];
      any = any || hits > 0;
    });
    none.hidden = any;
    tiles.forEach(function (t) { t.setAttribute("aria-pressed", String(t.dataset.filter === state.filter)); });
    kinds.forEach(function (k) {
      var sel = k.dataset.kind === state.kind;
      k.classList.toggle("sel", sel);
      k.setAttribute("aria-pressed", String(sel));
    });
  }

  function change(fn) {
    if (!active()) opened = groups.map(function (g) { return g.open; });
    fn();
    apply();
  }

  tiles.forEach(function (t) {
    t.addEventListener("click", function () {
      change(function () { state.filter = state.filter === t.dataset.filter ? "" : t.dataset.filter; });
    });
  });
  kinds.forEach(function (k) {
    k.addEventListener("click", function () { change(function () { state.kind = k.dataset.kind; }); });
  });
  search.addEventListener("input", function () {
    change(function () { state.words = search.value.toLowerCase().split(/\s+/).filter(Boolean); });
  });
  document.getElementById("asset-reset").addEventListener("click", function () {
    search.value = "";
    change(function () { state = { filter: "", kind: "", words: [] }; });
    search.focus();
  });
  // "/assets#attention": a link on another page that wants one of the filters.
  function fromAddress() {
    var wish = location.hash.slice(1);
    if (tiles.some(function (t) { return t.dataset.filter === wish; }))
      change(function () { state.filter = wish; });
  }
  window.addEventListener("hashchange", fromAddress);
  fromAddress();
  // A browser that restores the search field after "back" must not show the wrong list.
  if (search.value) search.dispatchEvent(new Event("input"));
})();
