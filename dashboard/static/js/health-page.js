/* Health page: the four meters follow the appliance while the page is looked at. */
(function () {
  "use strict";
  var box = document.getElementById("meters");
  if (!box) return;

  function show(key, m) {
    var card = box.querySelector('[data-meter="' + key + '"]');
    if (!card || !m) return;
    card.querySelector(".n").textContent = m.value;
    card.querySelector("p").textContent = m.note;
    var bar = card.querySelector(".bar");
    bar.dataset.level = m.level;
    bar.setAttribute("aria-valuenow", m.pct);
    bar.firstElementChild.style.width = m.pct + "%";
  }

  function refresh() {
    if (document.hidden) return;
    fetch("/api/health/meters", { headers: { Accept: "application/json" } })
      .then(function (r) {
        if (r.status === 401) clearInterval(timer);          // signed out meanwhile
        return r.ok ? r.json() : {};
      })
      .then(function (all) { Object.keys(all).forEach(function (k) { show(k, all[k]); }); })
      .catch(function () { /* the appliance is busy or away: keep the last values */ });
  }

  var timer = setInterval(refresh, 5000);
  document.addEventListener("visibilitychange", refresh);
})();
