/* Sentinel - Repairs. The ticks of "What if" are answered by the server, which also draws the
 * answer; this only asks at once instead of after a press. Without JavaScript the same form has
 * a button. The page of one thing to do waits here for the end of its check. */
(function () {
  "use strict";
  document.documentElement.classList.add("js");

  function whatIf() {
    var form = document.getElementById("what-if");
    if (!form) return;
    var says = document.getElementById("what-if-says"), none = form.querySelector("[data-none]");
    var ticks = Array.prototype.slice.call(document.querySelectorAll('input[name="without"]'));
    var asking = 0;

    function query(best) {
      return best ? "best=1" : ticks.filter(function (t) { return t.checked; })
        .map(function (t) { return "without=" + encodeURIComponent(t.value); }).join("&");
    }
    function ask(best) {
      var mine = ++asking, wanted = query(best);
      fetch("/api/repairs/what-if?" + wanted, { credentials: "same-origin" })
        .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
        .then(function (got) {
          if (mine !== asking) return;                 // a later tick is on its way
          says.innerHTML = got.html;                   // drawn and escaped by the server
          if (best) ticks.forEach(function (t) { t.checked = got.ids.indexOf(t.value) >= 0; });
          none.hidden = !got.ids.length;
          var now = query(false);
          history.replaceState(null, "", "/repairs" + (now ? "?" + now : ""));
        })
        .catch(function () {
          if (mine === asking) says.textContent = "The answer did not come. Load the page again.";
        });
    }
    ticks.forEach(function (t) { t.addEventListener("change", function () { ask(false); }); });
    form.addEventListener("submit", function (e) {
      e.preventDefault();
      ask(!!(e.submitter && e.submitter.name === "best"));
    });
    none.addEventListener("click", function (e) {
      e.preventDefault();
      ticks.forEach(function (t) { t.checked = false; });
      ask(false);
      form.querySelector("button").focus();            // this link hides itself
    });
  }

  function waitForCheck() {
    var box = document.querySelector("[data-waiting]");
    if (!box) return;
    var step = box.querySelector("[data-step]");
    function look() {
      fetch("/api/repairs/" + encodeURIComponent(box.dataset.waiting), { credentials: "same-origin" })
        .then(function (r) { return r.json(); })
        .then(function (got) {
          if (!got.running) { location.replace(location.pathname + "#verdict"); location.reload(); return; }
          step.textContent = got.step ? "Now: " + got.step : "";
          setTimeout(look, 2500);
        })
        .catch(function () { setTimeout(look, 5000); });
    }
    setTimeout(look, 1500);
  }

  whatIf();
  waitForCheck();
})();
