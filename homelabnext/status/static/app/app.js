// SPDX-License-Identifier: Apache-2.0
// The phone app of the status hub (docs/status.md, "The phone app").  It asks the hub's five JSON
// routes (homelabnext/status/app.py) and draws what they say.  It only reads: no answer of the hub
// is written anywhere, and there is nothing here that changes anything.  Rules it keeps:
//  * Every value goes in as text.  An attribute's name comes from ATTRS, a class from this file and
//    never from data, a link from way() or out().  HTML becomes nodes in one function, rendered(),
//    which takes only a field whose name ends in _html and keeps only the elements in KEPT.
//  * States, words and counts are the hub's.  A count that is null is "Could not measure".
//  * What is on the screen is never older than it says.  No answer: a screen that says so, and no
//    figure.  An answer older than two rounds of asking: a line that says so, and no count beside a
//    tab.  The title of the page never carries a count.
//  * "Signed out", "not allowed", "the hub does not answer" and "the lab is out of reach" are four
//    different screens (STOPS).
(() => {
  "use strict";

  const POLL_MS = 30000;
  const OLD_MS = 2 * POLL_MS;
  const PATIENCE_MS = 15000; // a request that hangs longer is no answer
  const RETRY_MS = 1000; // a phone that just woke often loses its first request
  const MAX_PINS = 8;
  const PIN_KEY = "hubapp-pins";
  const HOME = "/app/home.json";
  const REQUESTS = "/app/requests.json";
  const BRIEF = "/app/brief.json";
  const PLACES = {
    "/app": "now", "/app/requests": "requests", "/app/reading": "reading", "/app/lab": "lab",
    "/app/more": "more", "/app/brief": "brief",
  };
  const TABS = [["/app", "Now"], ["/app/requests", "Approvals"], ["/app/lab", "Lab"], ["/app/more", "More"]];

  const byId = (id) => document.getElementById(id);
  const headBox = byId("head"), viewBox = byId("view"), barBox = byId("bar"), tabsBox = byId("tabs");

  // ---------------------------------------------------------------- building nodes
  const SVG_NS = "http://www.w3.org/2000/svg";
  const ATTRS = new Set([
    "class", "href", "rel", "type", "role", "tabindex", "hidden", "aria-hidden", "aria-current", "aria-pressed", "aria-label",
    "viewBox", "width", "height", "d", "points", "cx", "cy", "r", "x", "y", "x1", "x2", "y1", "y2", "rx",
  ]);
  const ACTS = new WeakMap(); // a button -> what it does
  const KEYS = new WeakMap(); // a node that stands for one thing -> that thing's id

  function set(node, attrs) {
    for (const [name, value] of Object.entries(attrs)) {
      if (!ATTRS.has(name)) throw new Error("not an attribute this app sets");
      node.setAttribute(name, value);
    }
    return node;
  }

  function add(node, kids) {
    for (const kid of kids.flat(Infinity)) {
      if (kid === null || kid === undefined || kid === false || kid === "") continue;
      node.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return node;
  }

  const el = (tag, cls, ...kids) => add(set(document.createElement(tag), cls ? { class: cls } : {}), kids);
  const draw = (tag, attrs, ...kids) => add(set(document.createElementNS(SVG_NS, tag), attrs), kids);
  const picture = (attrs, ...kids) => draw("svg", { "aria-hidden": "true", ...attrs }, kids);
  const mute = (node) => set(node, { "aria-hidden": "true" });
  const chevron = () => mute(el("span", "chev", "\u203a"));

  function keyed(id, node) {
    KEYS.set(node, id);
    return node;
  }

  function button(cls, act, ...kids) {
    const node = set(el("button", cls, kids), { type: "button" });
    ACTS.set(node, act);
    return node;
  }

  /** The address of a view of this app. */
  const address = (path, query) => path + (query ? "?" + new URLSearchParams(query) : "");
  const way = (to, cls, ...kids) => set(el("a", cls, kids), { href: to });

  /** A link the hub gave: a path of the website, or a web address.  Anything else is only text. */
  function out(href, cls, ...kids) {
    const good = typeof href === "string" && /^(?:\/(?![/\\])|https?:\/\/)[^\s"'<>\\]*$/.test(href);
    if (!good) return el("span", cls, kids);
    const node = way(href, cls, kids);
    return href.startsWith("/") ? node : set(node, { rel: "noopener noreferrer" });
  }

  // The elements homelabnext/status/mdsafe.py writes.  Of any other element only its text is kept.
  const KEPT = new Set(("P BR HR UL OL LI H2 H3 H4 H5 H6 PRE CODE STRONG EM BLOCKQUOTE "
    + "TABLE THEAD TBODY TR TH TD A").split(" "));

  function copy(from, to) {
    for (const node of from.childNodes) {
      if (node.nodeType === Node.TEXT_NODE) to.append(document.createTextNode(node.data));
      else if (node.nodeType === Node.ELEMENT_NODE) {
        let into = to;
        if (KEPT.has(node.nodeName)) {
          const link = node.nodeName === "A";
          into = link ? out(node.getAttribute("href"), "") : el(node.nodeName);
          to.append(node.nodeName === "TABLE" ? el("div", "frame", into) : into); // a wide one scrolls in there
        }
        copy(node, into);
      }
    }
  }

  /** The one place where HTML becomes nodes: `name` is a field of `from` that the hub rendered.
   *  `above`: what the head of the view says already, by the name a text gives it in its first lines. */
  function rendered(from, name, above) {
    if (!name.endsWith("_html")) throw new Error("this field is text");
    const box = el("div", "md");
    const { body } = new DOMParser().parseFromString(String(from[name] || ""), "text/html");
    const first = above && body.querySelector("table.fm");
    if (first) {
      // Left out only where name and value are the same, letter for letter: another value than the
      // head's, or one with a link in it, is something to see before a decision.
      for (const line of [...first.rows]) {
        const [word, value] = line.cells;
        const said = Object.hasOwn(above, word.textContent) && above[word.textContent];
        if (said && value.textContent === said && !value.childElementCount) line.remove();
      }
      if (!first.rows.length) first.remove();
    }
    copy(body, box);
    return box;
  }

  // Make the children of `old` those of `fresh` and touch only what differs, so that a round of
  // asking moves neither the focus nor the reading position, and closes nothing a person opened.
  function patch(old, fresh) {
    const keep = new Map([...old.childNodes].filter((n) => KEYS.has(n)).map((n) => [KEYS.get(n), n]));
    const wanted = new Set([...fresh.childNodes].map((n) => KEYS.get(n)));
    for (const [id, node] of keep) if (!wanted.has(id)) node.remove();
    let at = old.firstChild;
    for (const node of [...fresh.childNodes]) {
      const same = KEYS.has(node) ? keep.get(KEYS.get(node)) : (at && !KEYS.has(at) ? at : null);
      keep.delete(KEYS.get(node)); // two things with one id are still two
      if (!same || same.nodeName !== node.nodeName) {
        old.insertBefore(node, at);
        continue;
      }
      if (same === at) at = at.nextSibling;
      else old.insertBefore(same, at);
      if (same.nodeType !== Node.ELEMENT_NODE) {
        if (same.data !== node.data) same.data = node.data;
        continue;
      }
      for (const name of same.getAttributeNames()) {
        if (!node.hasAttribute(name) && name !== "open") same.removeAttribute(name);
      }
      for (const name of node.getAttributeNames()) {
        const value = node.getAttribute(name);
        if (same.getAttribute(name) !== value) set(same, { [name]: value });
      }
      if (ACTS.has(node)) ACTS.set(same, ACTS.get(node));
      patch(same, node);
    }
    while (at) {
      const next = at.nextSibling;
      at.remove();
      at = next;
    }
  }

  const fill = (box, kids) => patch(box, add(document.createDocumentFragment(), kids));

  // ---------------------------------------------------------------- words and shapes
  const LOOKS = { ok: "ok", warn: "warn", fail: "fail", unknown: "unk", stale: "stale" };
  const VERDICTS = { ok: "good", caveat: "cav", warn: "dup", bad: "bad" };
  const DECIDED = { approved: "say g", applied: "say g", denied: "say r" }; // a lapsed one is neither
  const RISKS = ["critical", "high", "medium", "low", "info"];
  const NOT_MEASURED = "Could not measure";
  const from = (table, word, other) => (Object.hasOwn(table, word) ? table[word] : other);
  const look = (state) => from(LOOKS, state, "unk");

  /** A state as the hub writes it, its shape and its word: the colour is never alone. */
  function tag(said, state) {
    const cut = said.indexOf(" ") + 1;
    return el("span", "st " + look(state), cut ? mute(el("span", "", said.slice(0, cut))) : null, el("span", "", said.slice(cut)));
  }

  /** `14:02Z`, as the hub writes a time, with its date when that is not the day of `now` (UTC). */
  function stamp(iso, now) {
    const at = /^\d{4}-\d\d-\d\dT/.test(iso) ? Date.parse(iso) : NaN;
    if (Number.isNaN(at)) return String(iso); // as its source wrote it
    const day = (t) => new Date(t).toISOString().slice(0, 10);
    return (day(at) === day(now) ? "" : day(at) + " ") + new Date(at).toISOString().slice(11, 16) + "Z";
  }

  const lastRead = (iso, now) => (iso ? "last read " + stamp(iso, now) : null);
  /** The latest of all sources: it says nothing of a silent one, and so it is not "last read". */
  function newest(sources, now) {
    const times = sources.map((s) => s.last_read).filter((t) => Date.parse(t));
    const last = times.reduce((a, b) => (a && Date.parse(a) >= Date.parse(b) ? a : b), "");
    return last && "newest reading " + stamp(last, now);
  }
  const joined = (...parts) => parts.filter(Boolean).join(" \u00b7 ");

  const ICONS = {
    "/app": "M4 13h4l3-8 4 14 3-6h3",
    "/app/requests": "M5 12l5 5L20 7",
    "/app/lab": "M4 6h5l6 12h5M4 18h5",
    "/app/more": "M5 12h.01M12 12h.01M19 12h.01",
    back: "M15 5l-7 7 7 7",
  };
  const icon = (name) => picture({ width: 24, height: 24, viewBox: "0 0 24 24", class: name === "/app/more" ? "ic dots" : "ic" },
    draw("path", { d: ICONS[name] }));
  const mark = (size) => picture({ width: size, height: size, viewBox: "0 0 100 100", class: "mark" },
    [[8, 16], [8, 62], [54, 62]].map(([x, y]) => draw("rect", { x, y, width: 38, height: 38, rx: 8 })),
    draw("rect", { x: 64, y: 6, width: 34, height: 34, rx: 8, class: "dot" }));

  /** The line of a trend.  Its words always stand beside it, so a reader without it loses nothing. */
  function spark(trend, state) {
    const points = trend ? trend.points : [];
    if (points.length < 2) return null;
    const [first, last] = [points[0][0], points[points.length - 1][0]];
    const values = points.map((p) => p[1]);
    const [low, high] = [Math.min(...values), Math.max(...values)];
    const x = (at) => (4 + 102 * (last > first ? (at - first) / (last - first) : 0)).toFixed(1);
    const y = (v) => (36 - 32 * (high > low ? (v - low) / (high - low) : 0.5)).toFixed(1);
    const bound = trend.bound;
    const limit = bound !== null && high > low && bound >= low && bound <= high
      ? draw("line", { x1: 0, x2: 110, y1: y(bound), y2: y(bound) }) : null;
    return picture({ viewBox: "0 0 110 40", class: "spark " + look(state) }, limit,
      draw("polyline", { points: points.map(([at, v]) => x(at) + "," + y(v)).join(" ") }),
      draw("circle", { cx: x(last), cy: y(values[values.length - 1]), r: 3.5 }));
  }

  // ---------------------------------------------------------------- pins: ids only, on this phone
  let pins = [];
  try {
    const kept = JSON.parse(localStorage.getItem(PIN_KEY));
    const id = (x) => typeof x === "string" && x.length > 0 && x.length <= 300;
    if (Array.isArray(kept)) {
      pins = kept.filter((p) => Array.isArray(p) && p.length === 2 && p.every(id)).slice(0, MAX_PINS);
    }
  } catch (err) {
    /* storage is blocked, or not ours: no pins */
  }
  const pinned = (source, item) => pins.some((p) => p[0] === source && p[1] === item);

  function pin(source, item) {
    pins = pinned(source, item) ? pins.filter((p) => p[0] !== source || p[1] !== item) : [...pins, [source, item]];
    try {
      localStorage.setItem(PIN_KEY, JSON.stringify(pins));
    } catch (err) {
      /* the pin lasts until the app is closed */
    }
    show();
  }

  // ---------------------------------------------------------------- where the person is
  function place() {
    const query = new URLSearchParams(location.search);
    const one = (name) => (query.getAll(name).length === 1 ? query.get(name) : "");
    const name = from(PLACES, location.pathname, "lost");
    if (name === "requests" && query.has("request")) return { name: "request", id: one("request") };
    if (name === "reading") return { name, source: one("source"), item: one("item") };
    return { name };
  }

  const readingData = (source, item) => address("/app/reading.json", { source, item });
  const requestData = (id) => address("/app/request.json", { request: id });

  /** The data a view is drawn from, its own first.  A request's text is asked for once (each opening
   *  is a line in the access log); the list then tells whether anything about it changed. */
  function needs(here) {
    if (here.name === "requests") return [REQUESTS];
    if (here.name === "request") return held.has(requestData(here.id)) ? [REQUESTS] : [REQUESTS, requestData(here.id)];
    if (here.name === "reading") return [readingData(here.source, here.item), HOME];
    if (here.name === "lab") return [HOME, ...pins.map((p) => readingData(...p))];
    if (here.name === "more") return [HOME, REQUESTS];
    if (here.name === "brief") return [BRIEF, HOME];
    return [HOME];
  }

  // ---------------------------------------------------------------- asking the hub
  const held = new Map(); // address of the data -> { doc, status, at, read, now }: in memory only
  let stopped = null; // why nothing can be shown, a key of STOPS, or null
  let stoppedBy = 0; // the HTTP status behind it
  let asking = false;
  let round = 0;
  let cancel = null;
  let nextRound = 0;
  let turnsOld = 0;

  const clocks = () => [Date.now(), performance.now()];
  // the larger of two clocks: one stops while the phone sleeps, the other can be set back
  const ageOf = (entry) => Math.max(Date.now() - entry.at[0], performance.now() - entry.at[1]);
  const isOld = (entry) => ageOf(entry) >= OLD_MS;
  const pause = (ms) => new Promise((done) => setTimeout(done, ms));

  /** One answer: `{ doc, status, at, read, now }`, or `{ stop, status }` when there is none to draw. */
  async function read(url, signal) {
    const ask = () => fetch(url, {
      cache: "no-store", credentials: "same-origin", redirect: "manual", headers: { Accept: "application/json" }, signal,
    });
    let answer, text;
    try {
      answer = await ask().catch((err) => {
        if (signal.aborted) throw err;
        return pause(RETRY_MS).then(ask);
      });
      if (answer.type === "opaqueredirect" || answer.status === 401) return { stop: "out", status: 401 };
      if (answer.status === 403) return { stop: "denied", status: 403 };
      text = await answer.text();
    } catch (err) {
      return { stop: "away", status: 0 };
    }
    const status = answer.status;
    const schema = "homelabnext.app_" + url.slice("/app/".length, url.indexOf(".json")) + "/";
    let doc = null;
    try {
      doc = JSON.parse(text);
    } catch (err) {
      /* not an answer of the hub */
    }
    if (doc && doc.schema === schema + "1") {
      const at = clocks(); // `at` moves on when the list says that nothing changed, `read` does not
      return { doc, status, at, read: at, now: Date.parse(answer.headers.get("Date")) || Date.now() };
    }
    const other = doc && String(doc.schema).startsWith(schema);
    return { stop: other ? "old" : status === 404 ? "gone" : "down", status };
  }

  /** What the list says of a request, and what its own answer said: another word means ask again. */
  function standing(entry, id) {
    const doc = entry.doc;
    const one = "request" in doc ? doc.request : (doc.requests || []).find((r) => r.id === id);
    if (one) return [one.digest, one.approval_state, one.can_decide].join(" ");
    return entry.status === 404 || doc.requests ? "gone" : "silent";
  }

  /** "Approved 3m ago" is wrong soon after it was said, and what became of a request may be known
   *  the next time: only a request that waits is not asked for again. */
  function passes({ doc, read }) {
    return (!doc.request || Boolean(doc.request.approval)) && ageOf({ at: read }) >= OLD_MS;
  }

  async function ask() {
    if (document.hidden) { // nobody is looking: the return to the app asks
      show();
      return;
    }
    const mine = ++round;
    clearTimeout(nextRound);
    if (cancel) cancel.abort();
    const mineOnly = cancel = new AbortController();
    const late = setTimeout(() => mineOnly.abort(), PATIENCE_MS);
    asking = true;
    show();
    const here = place();
    const wanted = needs(here);
    const got = await Promise.all(wanted.map((url) => read(url, mineOnly.signal)));
    if (here.name === "request" && wanted.length === 1 && !got[0].stop && mine === round) {
      const url = requestData(here.id);
      const before = held.get(url);
      const same = standing(before, here.id) === standing(got[0], here.id) && !passes(before);
      wanted.push(url);
      got.push(same ? { ...before, at: got[0].at, now: got[0].now } : await read(url, mineOnly.signal));
    }
    clearTimeout(late);
    if (mine !== round) return; // another round has begun: its answers count
    asking = false;
    const why = ["out", "denied", "old", "down", "gone", "away"].find((w) => got.some((g) => g.stop === w));
    if (why) held.clear(); // no old figure stays behind a screen that says there is no answer
    // a phone in a pocket has no network: no reason to greet a returning person with "out of reach"
    stopped = why === "away" && document.hidden ? null : why || null;
    stoppedBy = why ? got.find((g) => g.stop === why).status : 0;
    if (!why) wanted.forEach((url, n) => held.set(url, got[n]));
    show();
    plan();
  }

  function plan() {
    clearTimeout(nextRound);
    clearTimeout(turnsOld);
    if (document.hidden) return;
    nextRound = setTimeout(ask, POLL_MS);
    turnsOld = setTimeout(show, OLD_MS);
  }

  /** How many requests wait, for the tab: a number, null for "not known", undefined before any answer. */
  function waiting() {
    const counts = [[HOME, "requests"], [REQUESTS, "waiting"]].filter(([url]) => held.has(url))
      .map(([url, field]) => [ageOf(held.get(url)), held.get(url).doc[field]]).sort((a, b) => a[0] - b[0]);
    if (!counts.length) return undefined;
    return counts[0][0] >= OLD_MS ? null : counts[0][1];
  }

  // ---------------------------------------------------------------- parts of the views
  const heading = (title, count) => el("h2", "", el("span", "", title), count === undefined ? null : el("small", "", count));
  const rows = (...kids) => el("div", "rows", kids);

  function row(link, title, sub, extra) {
    const kids = [el("span", "", title, sub ? el("span", "m", sub) : null), extra, link ? chevron() : null];
    return link ? add(set(link, { class: "row" }), kids) : el("div", "row", kids);
  }

  const again = () => button("btn pri", ask, asking ? "Asking the lab\u2026" : "Try again");

  /** A whole screen for one thing to say, below the page's title.  `art`: its picture. */
  const full = (art, title, said, ...ways) => el("div", "full", art, el("h2", "", title),
    [said].flat().filter(Boolean).map((s) => el("p", "", s)), ways);
  /** The same instead of the page: its title is the page's. */
  const stopScreen = (art, title, said, ...ways) => el("div", "full", art,
    set(el("h1", "", title), { tabindex: "-1" }), el("p", "", said), ways);

  const question = () => mute(el("div", "st unk big", "?"));
  const unmeasured = (...said) => full(question(), NOT_MEASURED, said, again());
  const waitForIt = () => el("p", "m calm", "Asking the lab\u2026");

  /** Where a card or row of the home page leads: its reading in the app, else the website. */
  function onward(item) {
    if (item.reading) return way(address("/app/reading", item.reading));
    return item.links.length ? out(item.links[0].href) : null;
  }

  function card(item, now) {
    const kids = [
      tag(item.tag, item.state), el("div", "t", item.title), el("p", "", item.sentence),
      item.do && el("p", "do", el("b", "", "What to do: "), item.do),
      item.who && el("p", "do", el("b", "", "Who: "), item.who),
      item.trend_said && el("p", "m", "Trend: ", item.trend_said, "."),
      el("p", "m", joined(item.when, lastRead(item.last_read, now))),
    ];
    if (item.reading) return keyed(item.id, add(way(address("/app/reading", item.reading), "card"), kids));
    return keyed(item.id, el("div", "card", kids, item.links.map((l) => out(l.href, "lnk", l.said))));
  }

  function lane({ id, title, count, calm, items }, now) {
    if (!count && !calm) return null;
    const more = count - items.length;
    const list = id === "now" ? items.map((i) => card(i, now)) : rows(items.map((i) => keyed(i.id,
      row(onward(i), i.title, joined(i.who ? "Who: " + i.who : i.sentence, i.when), tag(i.tag, i.state)))));
    return [heading(title, count), count ? list : el("div", "card", el("p", "", calm)),
      more > 0 ? out("/", "lnk", more + " more on the website") : null];
  }

  function pinCard(source, item, one, now) {
    const unread = one.state === "unknown" || one.state === "stale";
    return keyed(source + " " + item, add(way(address("/app/reading", { source, item }), "card pin"), [
      el("span", "m", one.name), el("strong", "", one.value || (unread ? "?" : "")), spark(one.trend, one.state),
      el("span", "pinned", tag(one.tag, one.state), el("span", "m", unread ? NOT_MEASURED : null)),
      el("span", "m", joined(one.said, lastRead(one.last_read, now)))]));
  }

  function ownPin([source, item]) {
    const entry = held.get(readingData(source, item));
    if (!entry) {
      return keyed(source + " " + item, way(address("/app/reading", { source, item }), "card pin",
        el("span", "m", item), waitForIt()));
    }
    const one = (entry.doc.readings || [])[0];
    const gone = { name: item, state: "unknown", tag: "? UNKNOWN", value: null, said: entry.doc.why, trend: null };
    return pinCard(source, item, one ? { ...one, said: one.trend ? one.trend.said : one.sentence } : gone, entry.now);
  }

  function line({ title, note, stations }, n) {
    const shape = { warn: "M9 2l7 13H2z", fail: "M3 3h12v12H3z" };
    const stop = (s) => (from(shape, s.look, "") ? draw("path", { d: shape[s.look] }) : draw("circle", { cx: 9, cy: 9, r: 6 }));
    const track = el("span", "trk", stations.map((s, i) => [i ? el("u", "") : null,
      picture({ viewBox: "0 0 18 18", class: "stn " + look(s.look) }, stop(s))]));
    const bad = stations.filter((s) => s.look !== "ok").length;
    return keyed("line " + title, el("details", "ln l" + (n % 4), el("summary", "",
      el("span", "lname", el("b", "", title), el("span", "m", note)), mute(track),
      el("span", "vh", bad ? bad + " of " + stations.length + " stations are not OK" : "every station is OK")),
    el("ol", "", stations.map((s) => el("li", look(s.look), el("b", "", s.title), " ", tag(s.tag, s.look),
      el("span", "m", s.short))))));
  }

  const RISK_CLASS = Object.fromEntries(RISKS.map((r) => [r, r]));
  const requestTags = (r) => el("div", "tags",
    el("span", "tag " + from(RISK_CLASS, r.risk, ""), r.risk === "unrated" ? "risk unrated" : r.risk + " risk"),
    el("span", "tag " + from(VERDICTS, r.verdict.look, ""), r.verdict.said), el("span", "tag", r.kind));

  /** What was decided about a request: the hub's sentence, and why a part of it is not known. */
  const decision = (made) => (made
    ? el("div", from(DECIDED, made.kind, "say"), [made.said, made.why].filter(Boolean).join(" ")) : null);

  /** What the home page says when it says nothing else: why, in the hub's words. */
  const homeWhy = (entry) => (entry.doc.why ? unmeasured(entry.doc.why) : null);

  // ---------------------------------------------------------------- the views
  // Each gives { title, main, wait?, age?, back?, tab?, bar? }.  `wait`: there is no answer yet.
  const VIEWS = {
    now() {
      const page = { title: "Now", tab: "/app" };
      const entry = held.get(HOME);
      if (!entry) return { ...page, wait: true, main: waitForIt() };
      const { doc, now } = entry;
      if (doc.why) return { ...page, main: homeWhy(entry) };
      const n = doc.requests;
      const said = doc.requests_said;
      const read = lastRead(doc.requests_last_read, now);
      const words = n === null && !said.startsWith(NOT_MEASURED) ? [NOT_MEASURED, el("em", "", said)]
        : [n && said.startsWith(n + " ") ? said.slice(String(n).length + 1) : said, read ? el("em", "", read) : null];
      const hero = way("/app/requests", "hero" + (n === null ? " dead" : n ? "" : " calm"),
        el("strong", "", n === null ? "?" : n), " ", el("span", "", words), chevron());
      return { ...page, age: newest(doc.sources, now), main: [hero, doc.lanes.map((l) => lane(l, now))] };
    },

    requests() {
      const page = { title: "Approvals", tab: "/app/requests" };
      const entry = held.get(REQUESTS);
      if (!entry) return { ...page, wait: true, main: waitForIt() };
      const { doc, now } = entry;
      if (!doc.requests) {
        return { ...page, main: unmeasured(doc.why, doc.last_read && "The approvals service last answered at " + stamp(doc.last_read, now) + ".") };
      }
      const open = doc.requests.filter((r) => r.approval_state !== "valid");
      const armed = doc.requests.filter((r) => r.approval_state === "valid");
      const count = (k) => open.filter((r) => r.risk === k).length;
      const kinds = [...RISKS, "unrated"].filter(count);
      if (!kinds.includes(risk)) risk = "all";
      const chip = (k, label, n) => keyed(k, set(button("", () => { risk = k; show(); }, label + " " + n), { "aria-pressed": String(risk === k) }));
      const chips = set(el("div", "chips", chip("all", "All", open.length), kinds.map((k) => chip(k, k, count(k)))), { role: "group", "aria-label": "Filter by risk" });
      const list = open.filter((r) => risk === "all" || r.risk === risk).map((r) => keyed(r.id,
        way(address("/app/requests", { request: r.id }), "card",
          el("span", "m", joined(r.agent, r.created && "asked " + stamp(r.created, now))), el("div", "t", r.title),
          r.summary ? el("p", "m", r.summary) : null, requestTags(r))));
      const waits = (r) => keyed(r.id, row(way(address("/app/requests", { request: r.id })), r.title, r.agent));
      return {
        ...page, age: lastRead(doc.last_read, now), main: [
          open.length > 1 ? chips : null,
          list.length ? list : el("div", "card", el("div", "t", "Nothing waits for a decision"), el("p", "m", "New requests show up here.")),
          armed.length ? [heading("Approved, waiting to run", armed.length), rows(armed.map(waits))] : null],
      };
    },

    request(here) {
      const page = { title: "Request", tab: "/app/requests", back: "/app/requests" };
      const entry = held.get(requestData(here.id));
      if (!entry) return { ...page, wait: true, main: waitForIt() };
      const { doc, status, now } = entry;
      const r = doc.request;
      if (!r && status !== 404) return { ...page, main: unmeasured(doc.why) };
      if (!r) {
        const became = doc.became;
        return {
          ...page, main: [decision(became), el("div", "card", el("p", "", doc.why)),
            way("/app/requests", "btn wide", "All requests")],
        };
      }
      const list = held.get(REQUESTS);
      const checked = (list && list.doc.last_read) || doc.last_read;
      const approved = r.approval && r.approval.kind === "approved";
      const verdict = from(VERDICTS, r.verdict.look, "none");
      const fact = (word, text) => (text ? [el("dt", "", word), el("dd", "", text)] : null);
      // what a program asks for; of a proposal it says only how the hub files it
      const does = [fact("Action", r.action), fact("Target", r.target)];
      const filed = r.action === "vault.gate";
      const title = el("h2", "t top", r.title);
      return {
        ...page,
        main: [
          approved ? el("p", "st waits", "Approved, waiting to run") : null,
          el("p", "m", joined(r.agent, r.created && "asked " + stamp(r.created, now))), title,
          r.summary ? el("p", "", r.summary) : null, requestTags(r),
          decision(r.approval),
          r.note ? el("div", "say", r.note) : null,
          el("section", "rev " + verdict,
            r.review_html ? [el("h3", "", "The validator says: ", r.verdict.said), rendered(r, "review_html"),
              el("p", "m", r.grounding.said)] : el("h3", "up", r.grounding.said)),
          r.proposal_html ? rendered(r, "proposal_html", { agent: r.agent, title: r.title }) : null,
          r.others.map((o) => [el("h3", "", o.name), rendered(o, "text_html")]),
          r.params_text ? el("pre", "", r.params_text) : null,
          el("div", "card", el("dl", "", fact("Asked by", r.agent), r.actor !== r.agent && fact("Sent by", r.actor),
            filed ? null : does, checked && fact("Last read", stamp(checked, now)))),
          el("details", "fold", el("summary", "", "Technical text"),
            el("dl", "", filed ? does : null, fact("File", r.file), fact("Text id", el("code", "", r.digest)))),
        ],
        // deciding is the website's until the app can do it
        bar: out(address("/approvals", { request: r.id }), "btn pri", r.can_decide ? "Decide on the website" : "Open on the website"),
      };
    },

    lab() {
      const page = { title: "Lab", tab: "/app/lab" };
      const entry = held.get(HOME);
      if (!entry) return { ...page, wait: true, main: waitForIt() };
      const { doc, now } = entry;
      if (doc.why) return { ...page, main: homeWhy(entry) };
      const cards = [...pins.map(ownPin), ...doc.pins.filter((p) => !pinned(p.source, p.item)).map((p) => pinCard(p.source, p.item, p, now))];
      const unread = doc.running_count === null; // a job that is known still shows
      const more = unread ? 0 : doc.running_count - doc.running.length;
      return {
        ...page, age: newest(doc.sources, now), main: [
          heading("Pinned"), cards.length ? cards : el("p", "m", "Nothing pinned. Open any reading and pin it."),
          doc.lines.length ? [heading("Running now"), rows(doc.lines.map(line))] : null,
          heading("Running jobs", unread ? "?" : doc.running_count),
          unread ? el("div", "card", el("div", "t", NOT_MEASURED), el("p", "m", doc.running_said)) : null,
          doc.running.length ? rows(doc.running.map((r) => row(null, r.module + " / " + r.item, r.summary, el("span", "m end", lastRead(r.last_read, now)))))
            : unread ? null : el("p", "m", "Nothing is running right now."),
          more > 0 ? out("/", "lnk", more + " more on the website") : null,
          heading("Everything the hub watches"),
          rows(doc.sections.map((s) => keyed(s.id, row(out(s.href), s.title, s.sentence, tag(s.tag, s.look))))),
          el("details", "fold", el("summary", "", "When the hub last read each source (" + doc.sources.length + ")"),
            rows(doc.sources.map((s) => keyed(s.id, row(null, s.title, joined(lastRead(s.last_read, now) || "never read",
              s.last_try && s.last_try !== s.last_read && "last try " + stamp(s.last_try, now)), tag(s.tag, s.state)))))),
        ],
      };
    },

    more() {
      const page = { title: "More", tab: "/app/more" };
      const entry = held.get(HOME);
      if (!entry) return { ...page, wait: true, main: waitForIt() };
      const { doc } = entry;
      const list = held.get(REQUESTS);
      // no rule about who may decide without the Approvals page, and none is known from an error
      const may = !list || list.status !== 200 ? null : list.doc.can_decide ? "read and approve requests" : "read requests, not approve them";
      return {
        ...page, main: [
          doc.why ? homeWhy(entry) : null,
          rows(row(way("/app/brief"), "Daily brief", "What the lab did, and what waits")),
          heading("Better on the website"), el("p", "m gap", "Wide or long pages. You are already signed in there."),
          rows(row(out("/"), "The website's home page", "Everything the hub shows"),
            (doc.website || []).map((p) => row(out(p.href), p.title))),
          doc.user ? [heading("Signed in"), el("div", "card", el("dl", "", el("dt", "", "As"), el("dd", "", doc.user),
            may ? [el("dt", "", "May"), el("dd", "", may)] : null))] : null,
        ],
      };
    },

    brief() {
      const page = { title: "Daily brief", tab: "/app/more", back: "/app/more" };
      const entry = held.get(BRIEF);
      if (!entry) return { ...page, wait: true, main: waitForIt() };
      const { doc, now } = entry;
      const stale = doc.stale ? el("div", "say", doc.stale) : null;
      const said = doc.page;
      if (!said) return { ...page, main: [stale, el("div", "card", el("p", "", doc.why))] };
      return {
        ...page, main: [
          stale, el("p", "m", "Written " + stamp(doc.last_read, now)), el("h2", "t top", said.title), el("p", "m", said.covers),
          el("p", "gap", said.summary), heading("What waits for you", said.needs.length),
          said.needs.length ? rows(said.needs.map((x) => row(null, x.said, null, tag(x.tag, x.look)))) : el("div", "card", el("p", "", said.calm)),
          said.sections.map((s) => [el("h2", "", el("span", "", s.title), tag(s.tag, s.look)), s.said.map((x) => el("p", "", x)),
            s.cards.map((c) => el("div", "card", c.tag ? tag(c.tag, c.look) : null, el("div", "t", c.title), c.said ? el("p", "", c.said) : null,
              c.meta ? el("p", "m", c.meta) : null))]),
          el("p", "m", said.written_by)],
      };
    },

    reading(here) {
      const back = (history.state && history.state.from) === "/app/lab" ? "/app/lab" : "/app";
      const page = { title: "Reading", tab: back, back };
      const entry = held.get(readingData(here.source, here.item));
      if (!entry) return { ...page, wait: true, main: waitForIt() };
      const { doc, status, now } = entry;
      if (!doc.readings && status !== 404) return { ...page, main: unmeasured(doc.why) };
      const list = doc.readings || [];
      const home = held.get(HOME);
      const hubs = home && (home.doc.pins || []).some((p) => p.source === here.source && p.item === here.item);
      const mine = pinned(here.source, here.item);
      const label = mine ? "Unpin from Lab" : "Pin to Lab";
      const pinning = hubs && !mine ? el("p", "m", "Pinned for everybody on this hub.")
        : !mine && (!list.length || pins.length >= MAX_PINS) ? (list.length ? el("p", "m", "You have " + MAX_PINS + " pins. Unpin one to pin this.") : null)
          : button("btn wide", () => pin(here.source, here.item), label);
      return { ...page, main: [doc.why ? el("div", "card", el("p", "", doc.why)) : null, list.map((one) => reading(one, now)), pinning] };
    },

    lost: () => ({
      title: "No such page", tab: "",
      main: full(question(), "There is no such page in the app", "The address may be old or cut short.", way("/app", "btn pri", "Go to Now")),
    }),
  };

  function reading(one, now) {
    const unread = one.state === "unknown" || one.state === "stale";
    const ways = one.facts.filter((f) => f.href);
    const doing = one.facts.find((f) => f.id === "do");
    const when = one.facts.find((f) => f.id === "when");
    const facts = one.facts.filter((f) => !f.href && f !== doing && f !== when);
    const figure = one.value || (unread ? NOT_MEASURED : null);
    return keyed(one.id, el("article", "", tag(one.tag, one.state), el("h2", "t top", one.name),
      one.sentence ? el("p", "", one.sentence) : null, when ? el("p", "m", when.text) : null,
      figure || one.trend ? el("div", "card pin", el("span", "m", unread ? "Now" : "Last value"), el("strong", one.value ? "" : "words", figure),
        spark(one.trend, one.state), one.trend ? el("span", "m", "Trend: ", one.trend.said, ".") : null,
        one.normal ? el("span", "m", one.normal) : null) : null,
      doing ? el("div", "say", el("b", "", doing.word + ": "), doing.text) : null,
      el("div", "card", el("dl", "", facts.map((f) => [el("dt", "", f.word), el("dd", "", f.text)]),
        el("dt", "", "Last read"), el("dd", "", one.last_read ? stamp(one.last_read, now) : "never, or not known"))),
      ways.length ? rows(ways.map((f) => row(out(f.href), f.text, f.word + ", on the website"))) : null,
      one.what ? el("p", "m gap", one.what) : null,
      one.technical ? el("details", "fold", el("summary", "", "Technical text"), el("pre", "", one.technical)) : null));
  }

  // ---------------------------------------------------------------- when nothing can be shown
  const crossed = (...paths) => picture({ width: 96, height: 96, viewBox: "0 0 96 96", class: "art" },
    paths.map((d, n) => draw("path", { d, class: n === paths.length - 1 ? "slash" : "" })));
  const signIn = () => way("/oauth2/sign_in?rd=" + encodeURIComponent(location.href), "btn pri", "Sign in");
  const STOPS = {
    away: () => stopScreen(crossed("M14 40a50 50 0 0 1 68 0M28 55a30 30 0 0 1 40 0M48 72h.01", "M18 14l60 68"), "The phone can't reach the lab",
      "Away from home, the hub works only over the lab's VPN. Turn it on, then try again. The app shows no old figures, because they could look fine when they aren't.", again()),
    out: () => stopScreen(mark(84), "Your sign-in has ended", "Sign in. You come back to the page you were on.", signIn()),
    denied: () => stopScreen(crossed("M28 44v-8a20 20 0 0 1 40 0v8M22 44h52v36H22z", "M48 56v12"), "This account may not read the hub",
      "You are signed in and the lab can be reached, but the hub refused this account (HTTP 403). Whoever runs the lab can add it to the group that may read the hub.", again(),
      out("/", "lnk", "The public status page")),
    down: () => stopScreen(question(), "The hub gives no answer", "The phone reached the lab, but what came back was not the hub's answer (HTTP " + stoppedBy + "). The app shows no old figures.", again()),
    // HTTP 404: this copy of the app is all that is left of it
    gone: () => stopScreen(question(), "This hub has no phone app", "The hub answers, but it no longer has the phone app.", again(),
      button("btn", renew, "Load the new app"), out("/", "lnk", "The website"), el("p", "m", "HTTP " + stoppedBy)),
    old: () => stopScreen(question(), "This app is older than the hub", "The hub answers in a way this copy of the app does not know. Load the new one.", button("btn pri", renew, "Load the new app")),
    broken: () => stopScreen(question(), "The app could not draw this", "The hub did answer. The website shows the same.", again(), out("/", "lnk", "The website")),
  };
  const STOP_TITLES = {
    away: "Out of reach", out: "Signed out", denied: "No access", down: "No answer", gone: "No app", old: "Old app", broken: "Not drawn",
  };

  /** Give up this copy of the app, worker and store, and ask the hub for the page. */
  async function renew() {
    try {
      const worker = await navigator.serviceWorker.getRegistration("/app");
      if (worker) await worker.unregister();
      const names = await caches.keys();
      await Promise.all(names.filter((n) => n.startsWith("hubapp-shell-")).map((n) => caches.delete(n)));
    } catch (err) {
      /* no worker or no store here: the page itself is asked for again */
    }
    location.reload();
  }

  // ---------------------------------------------------------------- drawing
  let risk = "all"; // the chip chosen on Approvals
  let arrived = false; // a change of view: draw anew, and move the focus to its title
  let wantTop = 0;
  let drawn = ""; // which screen stands there now
  let whole = ""; // the address whose view stands there with its answer, or ""
  let aside = null; // that view, while a screen without an answer stands in its place
  const positions = new Map();

  function show() {
    const here = place();
    const why = stopped;
    let page;
    try {
      page = why ? { stop: why, main: STOPS[why]() } : VIEWS[here.name](here);
    } catch (err) {
      console.error(err);
      page = { stop: "broken", main: STOPS.broken() };
    }
    const entry = page.wait || page.stop || here.name === "lost" ? null : held.get(needs(here)[0]);
    const old = entry && isOld(entry)
      ? keyed("old", set(el("div", "say", "Last answer from the lab: " + stamp(new Date(entry.now).toISOString(), entry.now + ageOf(entry))
        + ". What you see may have changed since."), { role: "status" })) : null;
    const screen = page.stop ? "stop " + page.stop : spot();
    const blank = Boolean(page.stop || page.wait);
    // Who is signed out or refused leaves no text behind, not even out of sight.
    const barred = page.stop === "out" || page.stop === "denied";
    if (arrived || barred) aside = null;
    // One lost round must not lose the reader's place: the view is put aside, nowhere to be seen,
    // and is made to say the new answer when it comes back.
    const leaves = blank && !barred && !arrived && whole === spot();
    if (leaves) aside = { at: spot(), nodes: [...viewBox.childNodes], top: viewBox.scrollTop, focus: document.activeElement };
    const back = !blank && aside && aside.at === spot() ? aside : null;
    if (!blank) aside = null;
    const anew = arrived || leaves || Boolean(back) || screen !== drawn;
    if (anew) viewBox.replaceChildren(...(back ? back.nodes : []));
    document.title = (page.stop ? STOP_TITLES[page.stop] : page.title) + " \u00b7 Lab hub";
    headBox.hidden = Boolean(page.stop);
    fill(headBox, page.stop ? [] : [
      page.back ? keyed("back", way(page.back, "ico", icon("back"), el("span", "vh", "Back"))) : mark(34),
      set(el("h1", "", page.title), { tabindex: "-1" }),
      page.age ? el("span", "age", page.age) : null]);
    fill(viewBox, [old, page.main]);
    barBox.hidden = !page.bar;
    fill(barBox, [page.bar]);
    tabsBox.hidden = Boolean(page.bar);
    fill(tabsBox, TABS.map(([to, name]) => tab(to, name, page)));
    if (anew && drawn) {
      const kept = back && back.focus !== document.body && back.focus.isConnected ? back.focus : null;
      (kept || (page.stop ? viewBox : headBox).querySelector("h1")).focus({ preventScroll: true });
    }
    if (anew) viewBox.scrollTop = back ? back.top : 0;
    if (!page.wait && wantTop) {
      viewBox.scrollTop = wantTop;
      wantTop = 0;
    }
    arrived = false;
    drawn = screen;
    whole = blank ? "" : spot();
  }

  function tab(to, name, page) {
    const n = to === "/app/requests" && !page.stop ? waiting() : undefined;
    const badge = n === undefined || n === 0 ? null
      : el("span", n === null ? "badge not" : "badge", n === null ? "?" : n, el("span", "vh", n === null ? " not known how many wait" : " waiting"));
    const node = way(to, "tab", icon(to), el("span", "", name), badge);
    return page.tab === to ? set(node, { "aria-current": "page" }) : node;
  }

  // ---------------------------------------------------------------- moving about
  function arrive(position) {
    arrived = true;
    wantTop = position || 0;
    for (const [url, entry] of [...held]) if (isOld(entry)) held.delete(url);
    ask();
  }

  const spot = () => location.pathname + location.search;

  function go(to) {
    const before = spot();
    positions.set(before, viewBox.scrollTop);
    if (history.state && history.state.from === to) {
      history.back(); // where the person came from: no second copy of it in the history
      return;
    }
    if (to !== before) history.pushState({ from: before }, "", to);
    arrive(TABS.some(([path]) => path === to) && to !== before ? positions.get(to) : 0);
  }

  document.addEventListener("click", (e) => {
    const hit = e.target instanceof Element ? e.target.closest("a[href], button") : null;
    if (!hit || e.defaultPrevented || e.button || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
    if (ACTS.has(hit)) {
      ACTS.get(hit)();
      return;
    }
    const to = hit.nodeName === "A" ? new URL(hit.href) : null;
    if (!to || to.origin !== location.origin || !Object.hasOwn(PLACES, to.pathname)) return; // the website's
    e.preventDefault();
    go(to.pathname + to.search);
  });
  window.addEventListener("popstate", () => {
    positions.set(drawn, viewBox.scrollTop); // the address is the new one already
    arrive(positions.get(spot()));
  });
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) plan();
    else ask();
  });
  window.addEventListener("pageshow", (e) => {
    if (e.persisted) ask();
  });

  history.scrollRestoration = "manual";
  ask();
  if (navigator.serviceWorker) {
    // the app works without it: it only starts slower, and says less when the lab is out of reach
    navigator.serviceWorker.register("/app/sw.js", { scope: "/app", updateViaCache: "none" }).catch(() => {});
  }
})();
