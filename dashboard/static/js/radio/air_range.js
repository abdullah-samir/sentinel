/* Sentinel - © 2026 Abdullah Samir. All rights reserved.
   "Show": one Wi-Fi channel, Bluetooth's three places or a range of one's own instead of the whole
   band, for the live picture (air.js) and for a recording (recording.js). Every look covers the
   whole band anyway, so a choice only changes what is drawn. The arithmetic is that of
   core/radio/air_range.py, written once more; a test holds the two against the same rows. */
window.AirRange = (function () {
  "use strict";
  var LETTERS = "0123456789ABCDEFGHIJK";         /* heard in so many of LOOKS; anything else: not listened */
  var FIRST = 2400, SPOTS = 84, LOOKS = 20;      /* 2400 to 2483 MHz */
  var CALLING = [2, 26, 80], AROUND = 1, HALF = 8;
  var CLEAR = .015, PARTS = 12;                  /* a difference that counts; parts of a minute */

  /* --- which places ------------------------------------------------------------------- */
  function read(words) {                         /* a choice as it stands in an address, else "all" */
    var m = /^(?:own|ble|wifi-([1-9]|1[0-3])|(24\d\d)-(24\d\d))$/.exec(words || "");
    return m && (!m[2] || +m[2] <= +m[3] && +m[3] < FIRST + SPOTS) ? words : "all";
  }
  function middle(channel) { return 7 + 5 * channel; }          /* the place of a Wi-Fi channel */
  function channelOf(choice, own) {              /* 0: it is no Wi-Fi channel */
    return choice === "own" ? own || 0 : choice.slice(0, 5) === "wifi-" ? +choice.slice(5) : 0;
  }
  function from(low, high) {
    var out = [];
    for (var i = Math.max(0, low); i <= high && i < SPOTS; i++) out.push(i);
    return out;
  }
  function spots(choice, own) {
    var channel = channelOf(choice, own), ends;
    if (channel) return from(middle(channel) - HALF, middle(channel) + HALF);
    if (choice === "ble") return CALLING.reduce(function (all, n) { return all.concat(from(n - AROUND, n + AROUND)); }, []);
    ends = /^(\d{4})-(\d{4})$/.exec(choice);
    return ends ? from(ends[1] - FIRST, ends[2] - FIRST) : from(0, SPOTS - 1);
  }
  function runs(places) {                        /* [2,3,4,26,27] -> [[2,4],[26,27]] */
    var out = [];
    places.forEach(function (n) {
      var last = out[out.length - 1];
      if (last && last[1] === n - 1) last[1] = n; else out.push([n, n]);
    });
    return out;
  }

  /* --- how busy ------------------------------------------------------------------------- */
  /* The share of the looks at these places that heard something strong; null: nobody listened */
  function busy(row, places) {
    var sum = 0, looks = 0;
    for (var i = 0; typeof row === "string" && i < places.length; i++) {
      var n = places[i] < row.length ? LETTERS.indexOf(row.charAt(places[i])) : -1;
      if (n >= 0) { sum += n; looks += LOOKS; }
    }
    return looks ? sum / looks : null;
  }
  function mean(values) {
    values = values.filter(function (v) { return v !== null; });
    return values.length ? values.reduce(function (a, b) { return a + b; }, 0) / values.length : null;
  }
  /* Is `b` clearly busier than `a`? Both are parts of the same time. By CLEAR at least, half as much
     again, and far more than the difference wobbles from part to part (Student's t): chance does
     that once in 2,000 cases, for people ask again and again. */
  function differs(a, b) {
    var off = [], low = 0, high = 0, n, gap, error;
    a.forEach(function (x, i) {
      if (x === null || b[i] === null) return;
      low += x; high += b[i]; off.push(b[i] - x);
    });
    n = off.length; gap = (high - low) / n;
    if (n < 6 || gap < CLEAR || high < 1.5 * low) return false;
    error = Math.sqrt(off.reduce(function (sum, d) { return sum + (d - gap) * (d - gap); }, 0) / (n - 1) / n);
    return gap > error * (3.3 + 11 / (n - 1) + 35 / ((n - 1) * (n - 1)));
  }
  /* This channel beside the calmest of 1, 6 and 11 in the last minute (rows of a second each):
     {channel, here, there}; channel 0: this one was it. null when the difference is not clear. */
  function beside(seconds, channel) {
    var size = 60 / PARTS, best = 0, parts = {}, means = {};
    [1, 6, 11, channel].forEach(function (ch) {
      var places = spots("wifi-" + ch);
      parts[ch] = [];
      for (var i = 0; i < PARTS; i++) {
        parts[ch].push(mean(seconds.slice(i * size, (i + 1) * size).map(function (row) { return busy(row, places); })));
      }
      means[ch] = mean(parts[ch]);
    });
    if (means[1] === null || means[6] === null || means[11] === null) return null;
    best = [1, 6, 11].reduce(function (a, b) { return means[b] < means[a] ? b : a; });
    if (best !== channel) {
      return differs(parts[best], parts[channel]) ? { channel: best, here: means[channel], there: means[best] } : null;
    }
    return [1, 6, 11].every(function (ch) { return ch === best || differs(parts[best], parts[ch]); }) ?
      { channel: 0, here: means[best], there: means[best] } : null;
  }

  /* --- its words ------------------------------------------------------------------------ */
  function title(choice, own) {
    var channel = channelOf(choice, own), ends;
    if (channel) return "Channel " + channel + (channel === own ? ", yours" : "");
    if (choice === "ble") return "Where Bluetooth announces itself";
    ends = choice.split("-");
    return ends.length === 2 && +ends[0] ? ends[0] + " to " + ends[1] + " MHz" : "The whole band";
  }

  /* --- in the address, so that it can be shared and loaded again --------------------------- */
  var listeners = [];
  function changed(fn) { listeners.push(fn); }
  function remembered(name) { return new URLSearchParams(window.location.search).get(name); }
  function remember(values) {
    var u = new URL(window.location.href);
    Object.keys(values).forEach(function (k) {
      if (values[k] === null || values[k] === "all") u.searchParams.delete(k); else u.searchParams.set(k, values[k]);
    });
    window.history.replaceState(window.history.state, "", u.pathname + u.search + u.hash);
    listeners.forEach(function (fn) { fn(); });
  }

  /* --- the row of buttons ------------------------------------------------------------------- */
  /* Fills `el` and calls picked(choice) for every press. .set(choice, own) says what is shown. */
  function chooser(el, picked) {
    var row = add(el, "div", "air-chips"), form = add(el, "form", "air-ends"), chips = [], had = null, ends = [];
    row.setAttribute("role", "group"); row.setAttribute("aria-label", "Which part of the band is shown");
    function add(to, tag, cls, words) {
      var e = document.createElement(tag);
      if (cls) e.className = cls;
      if (words !== undefined) e.textContent = words;
      return to.appendChild(e);
    }
    function chip(choice, words, about) {
      var b = add(row, "button", "air-chip-b", words);
      b.type = "button";
      if (about) b.setAttribute("aria-label", about);
      b.addEventListener("click", function () {
        if (choice) { form.hidden = true; picked(choice); }
        else { form.hidden = !form.hidden; if (!form.hidden) ends[0].focus(); }
      });
      chips.push([choice, b]);
    }
    function end(words, value) {
      var label = add(form, "label", "", words + " "), box = add(label, "input");
      box.type = "number"; box.min = FIRST; box.max = FIRST + SPOTS - 1; box.value = value;
      box.setAttribute("inputmode", "numeric");
      ends.push(box);
    }
    function fill(own) {
      while (row.firstChild) row.removeChild(row.firstChild);
      chips = [];
      chip("all", "Whole band");
      if (own) chip("own", "Channel " + own + ", yours");
      for (var ch = 1; ch <= 13; ch++) if (ch !== own) chip("wifi-" + ch, String(ch), "Wi-Fi channel " + ch);
      chip("ble", "Bluetooth", "The three places where Bluetooth announces itself");
      chip("", "A range");
    }
    form.hidden = true;
    end("From", 2412); end("to", 2437);
    add(form, "span", "", "MHz");
    add(form, "button", "btn sm", "Show").type = "submit";
    add(form, "p", "r-note", "Or drag over the picture.");
    form.addEventListener("submit", function (e) {
      var low = Math.round(+ends[0].value), high = Math.round(+ends[1].value);
      var choice = read(Math.min(low, high) + "-" + Math.max(low, high));
      e.preventDefault();
      if (choice !== "all") picked(choice);
    });
    return {
      set: function (choice, own) {
        var range = /^\d/.test(choice), i;
        if (had !== own) { had = own; fill(own); }
        for (i = 0; i < chips.length; i++) {
          var on = chips[i][0] === choice || !chips[i][0] && range ||
            chips[i][0] === "own" && channelOf(choice, own) === own;
          if (chips[i][1].getAttribute("aria-pressed") === String(on)) continue;
          chips[i][1].setAttribute("aria-pressed", String(on));
          if (on && row.scrollTo) row.scrollTo({ left: chips[i][1].offsetLeft - 60 });
        }
        if (range) { ends[0].value = choice.slice(0, 4); ends[1].value = choice.slice(5); }
      }
    };
  }

  return { SPOTS: SPOTS, FIRST: FIRST, LETTERS: LETTERS, LOOKS: LOOKS, read: read, middle: middle, channelOf: channelOf,
           spots: spots, runs: runs, busy: busy, mean: mean, beside: beside, title: title,
           remembered: remembered, remember: remember, changed: changed, chooser: chooser, differs: differs };
})();
