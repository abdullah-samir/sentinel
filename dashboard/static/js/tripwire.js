/* The page Tripwire. The server writes the page; this puts a new one in its place as soon as the
   box says that something happened, and sends the buttons without leaving the page. What is open
   stays open, and the focus stays where it was. */
(function () {
  "use strict";
  var root = document.getElementById("tw"), lost = document.getElementById("tw-lost");
  if (!root || !window.fetch) return;
  var EACH = 700;                     // milliseconds between two new pages at least
  var shown = "", asked = 0, asking = false, again = false, timer = null, busy = false, over = false;
  var said = null;                    // the answer to the last button, until the next one

  function part(html) {
    var box = document.createElement("div");
    box.innerHTML = html;             // our own server's page; every name in it is escaped there
    return box;
  }

  function put(html) {
    if (html === shown) return;
    shown = html;
    var open = {}, focus = document.activeElement, key = "";
    root.querySelectorAll("details[data-k]").forEach(function (d) { open[d.dataset.k] = d.open; });
    if (focus && root.contains(focus)) {
      key = focus.dataset.k || (focus.parentNode.dataset && focus.parentNode.dataset.k) || "";
    }
    var next = part(html);
    next.querySelectorAll("details[data-k]").forEach(function (d) {
      if (open[d.dataset.k] !== undefined) d.open = open[d.dataset.k];
    });
    root.replaceChildren.apply(root, Array.prototype.slice.call(next.childNodes));
    if (said) root.insertBefore(said, root.firstChild);
    if (key) {
      var to = Array.prototype.find.call(root.querySelectorAll("[data-k]"), function (e) {
        return e.dataset.k === key;
      });
      if (to && to.tagName === "DETAILS") to = to.querySelector("summary");
      if (to) to.focus({ preventScroll: true });
    }
  }

  /* One question at a time, and a pause between two: while somebody searches there is news many
     times a second. */
  function refresh() {
    if (over) return;
    if (asking || document.hidden) { again = true; return; }
    var wait = asked + EACH - Date.now();
    if (wait > 0) { clearTimeout(timer); timer = setTimeout(refresh, wait); return; }
    asking = true; again = false; asked = Date.now();
    fetch("/api/tripwire/page", { cache: "no-store" }).then(function (r) {
      if (r.status === 401) { over = true; location.reload(); }
      return r.ok ? r.text() : null;
    }).then(function (html) { if (html) put(html); }).catch(function () {}).then(function () {
      asking = false;
      if (again) refresh();
    });
  }

  function tell(answer) {
    said = document.createElement("div");
    said.className = "banner tw-said" + (answer.ok ? "" : " warn");
    said.setAttribute("role", "status");
    said.textContent = answer.words || "It gave no answer.";
    if (answer.links && answer.links.length) {
      var list = document.createElement("ul");
      list.className = "tw-links";
      answer.links.forEach(function (l) {
        var li = document.createElement("li"), b = document.createElement("b");
        if (l.ok) li.className = "ok";
        b.textContent = l.what;
        li.append(b, " " + l.words);
        list.appendChild(li);
      });
      said.appendChild(list);
    }
    root.querySelectorAll(".tw-said").forEach(function (e) { e.remove(); });
    root.insertBefore(said, root.firstChild);
    if (said.getBoundingClientRect().top < 0) said.scrollIntoView({ block: "center" });
  }

  root.addEventListener("submit", function (e) {
    e.preventDefault();
    if (busy) return;
    var form = e.target, button = form.querySelector("button"), label = button.textContent;
    busy = true;
    root.classList.add("busy");
    if (/\/test$/.test(form.action)) button.textContent = "Testing";
    fetch(form.action, { method: "POST", headers: { Accept: "application/json" },
                         body: new URLSearchParams(new FormData(form)) })
      .then(function (r) { return r.json(); })
      .catch(function () { return { ok: false, words: "The box did not answer. Try again." }; })
      .then(function (answer) {
        busy = false;
        root.classList.remove("busy");
        button.textContent = label;
        tell(answer);
        shown = "";
        refresh();
      });
  });

  var stream = null;
  function listen() {
    if (over || stream || !window.EventSource) return;
    stream = new EventSource("/api/tripwire/news");
    stream.addEventListener("news", function () { lost.hidden = true; refresh(); });
    stream.onopen = function () { lost.hidden = true; };
    stream.onerror = function () {
      lost.hidden = false;
      if (stream.readyState === 2) {        // it does not try again by itself
        stream = null;
        setTimeout(listen, 5000);
        refresh();
      }
    };
  }
  document.addEventListener("visibilitychange", function () { if (!document.hidden && again) refresh(); });
  window.addEventListener("pagehide", function () { if (stream) stream.close(); stream = null; });
  window.addEventListener("pageshow", listen);
  listen();
})();
