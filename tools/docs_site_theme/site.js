// Search over search-index.json (loaded on first use) and chapter links that seek the player.
(function () {
  "use strict";
  document.addEventListener("click", function (e) {
    var a = e.target.closest && e.target.closest("a[data-seek]");
    if (!a) return;
    var v = document.getElementById(a.getAttribute("data-player"));
    if (!v || !v.play) return;
    e.preventDefault();
    v.currentTime = Number(a.getAttribute("data-seek"));
    v.play();
    v.scrollIntoView({ block: "center" });
  });

  var box = document.getElementById("search");
  var list = document.getElementById("results");
  if (!box || !list) return;
  var root = document.body.getAttribute("data-root") || "";
  var index = null;
  function load(cb) {
    if (index) return cb();
    fetch(root + "search-index.json").then(function (r) { return r.json(); }).then(function (j) {
      index = j; cb();
    }).catch(function () { index = []; cb(); });
  }
  function score(p, words) {
    var t = p.t.toLowerCase(), h = (p.h || "").toLowerCase(), x = (p.x || "").toLowerCase(), s = 0;
    for (var i = 0; i < words.length; i++) {
      var w = words[i], hit = 0;
      if (t.indexOf(w) >= 0) hit += 10;
      if (h.indexOf(w) >= 0) hit += 4;
      if (x.indexOf(w) >= 0) hit += 1;
      if (!hit) return 0;
      s += hit;
    }
    return s;
  }
  function show() {
    var words = box.value.toLowerCase().split(/\s+/).filter(Boolean);
    list.textContent = "";
    if (!words.length) { list.hidden = true; return; }
    var hits = index.map(function (p) { return [score(p, words), p]; })
      .filter(function (x) { return x[0] > 0; })
      .sort(function (a, b) { return b[0] - a[0]; }).slice(0, 15);
    hits.forEach(function (h) {
      var li = document.createElement("li"), a = document.createElement("a"), s = document.createElement("small");
      a.href = root + h[1].u; a.textContent = h[1].t;
      s.textContent = (h[1].x || "").slice(0, 140);
      li.appendChild(a); li.appendChild(s); list.appendChild(li);
    });
    if (!hits.length) { var li = document.createElement("li"); li.textContent = "No page matches."; list.appendChild(li); }
    list.hidden = false;
  }
  box.addEventListener("input", function () { load(show); });
})();
