// SPDX-License-Identifier: Apache-2.0
// The phone app of the status hub (docs/status.md, "The phone app").  It asks the hub's JSON
// routes (homelabnext/status/app.py) and draws what they say.  What it changes: a person's
// decision on a request, posted as the website's own closed form to POST /approvals/decide, and,
// on a hub that takes them, a person's answer to a question (POST /question/answer) and a
// press that closes one security alert with a reason (POST /alert/close).  No
// answer of the hub is written anywhere.  Rules it keeps:
//  * A decision is made from the opened request or from its card in the list, by a press that cannot
//    happen by itself, on a copy less than a minute old.  Nobody has to scroll or open for it,
//    whatever the risk: the risk is said, and that there is more text.  The app sends it once:
//    it never queues it and never sends it again.  The browser may repeat it when the line breaks,
//    and the hub files it once.
//  * What became of it is read from the hub before it is said.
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
  const PROJECTS = "/app/projects.json";
  const PLACES = {
    "/app": "now", "/app/requests": "requests", "/app/reading": "reading", "/app/group": "group", "/app/lab": "lab",
    "/app/more": "more", "/app/brief": "brief",
    "/app/projects": "projects", "/app/hubs": "hubs",
  };
  // what this hub's page says of it (homelabnext/status/appshell.py, page): text, never markup
  const ofHub = (name) => document.querySelector('meta[name="' + name + '"]').content;
  const HUB = ofHub("application-name");
  const FEATURES = ofHub("hub-features").split(" ");
  const PARTS = ["requests", "brief", "projects"]; // the views a hub may do without
  const has = (part) => FEATURES.includes(part);
  const TABS = [["/app", "Now"], ["/app/requests", "Decide", "requests"], ["/app/lab", "Lab"],
    ["/app/projects", "Projects", "projects"], ["/app/more", "More"]]
    .filter(([, , part]) => !part || has(part));
  const DECIDE = "/approvals/decide";
  const ANSWER = "/question/answer"; // an answer to a question; it approves nothing
  const MAX_ANSWER = 1000;
  const CLOSE = "/alert/close"; // close one security alert with a reason
  const CLOSE_WORDS = "Close this alert";
  // Dismiss and Undo are one tap each, posted as the website's own closed forms
  const DISMISS = "/item/dismiss";
  const UNDO = "/item/undo";
  const CHOICES = [["worse", "Until it gets worse or comes back, 7 days at most"], ["1d", "For one day"]];
  const HOLD_MS = 900;
  const SLIP_PX = 10; // in the list: a finger, or a button under it, that moved this far approves nothing
  const ARM_MS = 5000; // the second press of a keyboard or a screen reader
  const FRESH_MS = OLD_MS; // an older copy of a text is read again before it can be approved
  const MAX_REASON = 500;
  const READ_MS = 3000; // this long before the person, a notice was seen and a changed text may be approved
  const TAP_MS = 600; // a button that files by one press takes none this long after it appeared
  // What the hub's page marks (mdsafe.unseen): control, format, private and half characters, blanks
  // other than the plain space, separators, fillers and variation selectors, and a combining mark
  // with no letter before it.  Tab and line break are not.
  const UNSEEN = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Zl}\p{Zp}\p{Zs}\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2065\u2800\u3164\uffa0\ufe00-\ufe0f\ufff0-\ufff8\u{e0000}-\u{e0fff}]/u;
  // the broker's stand-in for a secret argument
  const KEYED = /^hmac-sha256:[0-9a-f]{64}$/;
  const DRAFT = "hubapp-draft:"; // in sessionStorage, for the trip to the sign-in only

  const byId = (id) => document.getElementById(id);
  const headBox = byId("head"), viewBox = byId("view"), barBox = byId("bar"), tabsBox = byId("tabs");

  // ---------------------------------------------------------------- building nodes
  const SVG_NS = "http://www.w3.org/2000/svg";
  const ATTRS = new Set([
    "class", "href", "rel", "type", "role", "tabindex", "hidden", "aria-hidden", "aria-current", "aria-pressed", "aria-label",
    "aria-checked",
    "viewBox", "width", "height", "d", "points", "cx", "cy", "r", "x", "y", "x1", "x2", "y1", "y2", "rx",
    "id", "for", "maxlength", "rows", "spellcheck", "disabled", "aria-describedby", "open", "preserveAspectRatio",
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

  const code = (c) => "U+" + c.codePointAt(0).toString(16).toUpperCase().padStart(4, "0");
  /** `[text, hidden character, text, ...]` of a text, a CR of a CRLF being part of the break. */
  function pieces(text) {
    const out = [""];
    let carried = false; // the run of combining marks has a letter to stand on
    let marks = false;
    let before = "";
    for (const ch of text.replace(/\r\n/g, "\n")) {
      const combining = /\p{M}/u.test(ch);
      if (combining && !marks) carried = /\p{L}/u.test(before);
      marks = combining;
      const emoji = ch === "\ufe0f" && before >= "\u2600" && /\p{So}/u.test(before);
      const hidden = !emoji && ch !== "\t" && ch !== "\n" && ch !== " " && (UNSEEN.test(ch) || (combining && !carried));
      if (hidden) out.push(ch, "");
      else out[out.length - 1] += ch;
      before = ch;
    }
    return out;
  }
  const mark_ = (ch) => el("span", "hid", "[" + code(ch) + "]");
  /** A text as nodes, every hidden character of it drawn as its code. */
  const inked = (text) => pieces(text).map((part, n) => (n % 2 ? mark_(part) : document.createTextNode(part)));
  /** A value or a name: in a text of one line a tab is marked too. */
  const oneLine = (text) => (text.includes("\n") ? text
    : text.split("\t").flatMap((part, n) => (n ? [mark_("\t"), part] : [part])));

  function add(node, kids) {
    for (const kid of kids.flat(Infinity)) {
      if (kid === null || kid === undefined || kid === false || kid === "") continue;
      if (kid instanceof Node) node.append(kid);
      else node.append(...inked(String(kid)));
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
  const KEPT = new Set(["PRE", "CODE", "STRONG", "EM", "B", "A", "SPAN"]);
  const SPANS = new Set(["hid", "mk"]); // a hidden character's mark, and a quiet mark of Markdown

  function copy(from, to) {
    for (const node of from.childNodes) {
      if (node.nodeType === Node.TEXT_NODE) to.append(...inked(node.data));
      else if (node.nodeType === Node.ELEMENT_NODE) {
        let into = to;
        if (KEPT.has(node.nodeName)) {
          const cls = node.getAttribute("class");
          into = node.nodeName === "A" ? out(node.getAttribute("href"), "")
            : el(node.nodeName, node.nodeName === "SPAN" && SPANS.has(cls) ? cls : "");
          to.append(into);
        }
        copy(node, into);
      }
    }
  }

  /** HTML of the hub read into a document of its own, where nothing of it runs or loads. */
  const parsed = (html) => new DOMParser().parseFromString(String(html || ""), "text/html").body;

  /** The one place where HTML becomes nodes: `name` is a field of `from` that the hub rendered. */
  function rendered(from, name) {
    if (!name.endsWith("_html")) throw new Error("this field is text");
    const box = el("div", "md");
    copy(parsed(from[name]), box);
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
        if (name !== "open" && same.getAttribute(name) !== value) set(same, { [name]: value });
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
  const VERDICTS = { ok: "good", caveat: "cav", warn: "dup", bad: "bad", sky: "sky", stale: "amber" };
  // the grounding check: green only when all was found, plain with nothing to check, else amber
  const GROUNDINGS = { grounded: "good", "no-claims": "" };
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
    "/app/projects": "M4 6l2 2 3-4M13 6h7M4 17l2 2 3-4M13 17h7",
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
    if (PARTS.includes(name) && !has(name)) return { name: "lost" }; // an old link to a part this hub lacks
    if (name === "requests" && query.has("request")) return { name: "request", id: one("request") };
    if (name === "projects" && query.has("project")) return { name: "project", id: one("project") };
    if (name === "projects" && query.has("decision")) return { name: "decision", id: one("decision") };
    if (name === "projects" && query.has("question")) return { name: "question", id: one("question") };
    if (name === "reading") return { name, source: one("source"), item: one("item") };
    if (name === "group") return { name, id: one("card") };
    return { name };
  }

  const readingData = (source, item) => address("/app/reading.json", { source, item });
  const requestData = (id) => address("/app/request.json", { request: id });

  /** The data a view is drawn from, its own first.  A request's text is asked for once (each opening
   *  is a line in the access log); the list then tells whether anything about it changed. */
  function needs(here) {
    if (here.name === "requests") return has("projects") && !noQuestions ? [REQUESTS, PROJECTS] : [REQUESTS];
    if (here.name === "request") return held.has(requestData(here.id)) ? [REQUESTS] : [REQUESTS, requestData(here.id)];
    if (here.name === "reading") return [readingData(here.source, here.item), HOME];
    if (here.name === "lab") return [HOME, ...pins.map((p) => readingData(...p))];
    if (here.name === "more") return has("requests") ? [HOME, REQUESTS] : [HOME];
    if (here.name === "brief") return [BRIEF, HOME];
    if (["projects", "project", "decision", "question"].includes(here.name)) return [PROJECTS, HOME];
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
  let turnsStale = 0;
  let noQuestions = false; // the hub gave this person no board: the list of requests stands alone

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
   *  the next time.  A text this person may decide is read again once it is a minute old, and after
   *  the app was out of sight.  Any other request that waits is not asked for again. */
  function outdated({ doc, read, stale }) {
    const r = doc.request;
    return Boolean(stale) || ((!r || Boolean(r.approval) || r.can_decide) && ageOf({ at: read }) >= FRESH_MS);
  }

  /** A decision on this request is on its way: its copy is read by what follows the press. */
  const inFlight = (id) => ["sending", "checking"].includes((sends.get(id) || {}).phase);

  /** The round under way asked before a press: its answers do not count. */
  function discard() {
    round += 1;
    if (cancel) cancel.abort();
    asking = false;
    plan();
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
    const sending = here.name === "request" && inFlight(here.id);
    const wanted = sending ? [REQUESTS] : needs(here);
    const got = await Promise.all(wanted.map((url) => read(url, mineOnly.signal)));
    // who may approve need not be allowed to see the board: its questions are then left out
    const spare = here.name === "requests" ? wanted.indexOf(PROJECTS) : -1;
    if (spare >= 0 && ["denied", "gone"].includes(got[spare].stop) && mine === round) {
      noQuestions = true;
      held.delete(PROJECTS);
      wanted.splice(spare, 1);
      got.splice(spare, 1);
    }
    if (here.name === "request" && !sending && wanted.length === 1 && !got[0].stop && mine === round) {
      const url = requestData(here.id);
      const before = held.get(url);
      const same = standing(before, here.id) === standing(got[0], here.id) && !outdated(before);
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
    if (!why && wanted.includes(HOME)) learn(got[wanted.indexOf(HOME)].doc.user);
    show();
    plan();
  }

  function plan() {
    clearTimeout(nextRound);
    clearTimeout(turnsOld);
    clearTimeout(turnsStale);
    if (document.hidden) return;
    nextRound = setTimeout(ask, POLL_MS);
    turnsOld = setTimeout(show, OLD_MS);
    const here = place();
    const entry = here.name === "request" ? held.get(requestData(here.id)) : null;
    const left = entry && entry.doc.request && entry.doc.request.can_decide ? FRESH_MS - ageOf({ at: entry.read }) : 0;
    if (left > 0) turnsStale = setTimeout(ask, left); // read again before its Approve goes stale
  }

  /** A figure of the newest answer that has it: a number, null for "not known" (also when that
   *  answer is old), undefined where no answer has it. */
  function figure(places) {
    const counts = places.filter(([url]) => held.has(url))
      .map(([url, read]) => [ageOf(held.get(url)), read(held.get(url).doc)])
      .filter(([, n]) => n !== undefined).sort((a, b) => a[0] - b[0]);
    if (!counts.length) return undefined;
    return counts[0][0] >= OLD_MS ? null : counts[0][1];
  }

  /** How many requests and questions wait, for the tab: a number, null for "not known", undefined
   *  before any answer about requests.  A hub without questions has the requests only. */
  function waiting() {
    const requests = figure([[HOME, (doc) => doc.requests], [REQUESTS, (doc) => doc.waiting]]);
    const open = figure([[HOME, (doc) => doc.questions], [PROJECTS, (doc) => (
      doc.questions_why || doc.questions_unread ? null : doc.question_counts ? doc.question_counts.open : undefined)]]);
    if (requests === undefined || open === undefined) return requests;
    return requests === null || open === null ? null : requests + open;
  }

  // ---------------------------------------------------------------- deciding
  // the request on the screen: { id, digest, mode, seen, read, changed, wait, before }
  let form = null; // `seen`: the end was on the screen; `read`: the ends of which exact texts were
  // `since`: when which button that files a denial appeared
  let hold = null; // a finger on Approve: { node, key, op, pointer, timer }
  let armed = null; // a first press of a keyboard: { key, timer }
  let toTop = false; // the view is to be read from its start
  // the cards of the list that can be decided: id -> the same as `form`, with `list` and the place
  const cards = new Map();
  // what a card last stood for, kept when the list is left: id -> { digest, changed }
  const cardWas = new Map();
  const formOf = (id) => (form && form.id === id ? form : cards.get(id) || null);
  const forms = () => [form, ...cards.values()].filter(Boolean);
  const sends = new Map(); // request id -> { op, digest, phase, answer, since, said, cls, decided }
  const drafts = new Map(); // id and digest -> { mode, note, edit }: what the person typed
  let me = ""; // who is signed in, as home.json says it
  let asksWho = false;
  let doubts = 0; // how often the person at the phone may have changed
  let doubted = false; // and home.json has not named them since
  let claims = 0; // kept drafts taken back: a box drawn before is another box
  let kept = false; // all that was typed is in the tab's store, under a name
  const notices = new Map(); // request id -> { title, said, nameless, since }: what became of typing or a press

  // An approval needs the present text to have stood before this person, in this view, for READ_MS
  // when it changed under them.  `form.wait` is what still has to stand there: { since }, the
  // monotonic time from which it did without a break, or null while it is out of sight.
  // `changes`: request id -> { digest, lines, lost, since }, the waits for another text.  They
  // outlive the view: who left too early and comes back is told, and waits, again.
  const changes = new Map();
  let wakes = null; // the timer that opens Approve
  const stood = (w) => w.since !== null && performance.now() - w.since >= READ_MS;
  /** The text goes off the screen, or stands in another view: a wait that is over is over, any other starts anew. */
  function startAnew() {
    for (const f of forms()) if (f.wait && stood(f.wait)) f.wait = null;
    for (const [id, w] of changes) if (stood(w)) changes.delete(id);
    for (const was of cardWas.values()) if (was.changed && stood(was.changed)) was.changed = null;
    const waits = [...changes.values(), ...[...cardWas.values()].map((c) => c.changed), ...forms().map((f) => f.wait)];
    for (const w of waits) if (w) w.since = null;
  }
  /** After each drawing: whether a person has the text of the request before them now. */
  function watch(there) {
    clearTimeout(wakes);
    if (document.hidden || !(there || cards.size)) {
      startAnew();
      return;
    }
    const left = [];
    for (const { wait, list, before } of there ? [form] : cards.values()) {
      if (!wait || stood(wait)) continue;
      if (list && risk !== "all" && before.risk !== risk) {
        wait.since = null; // the filter hides its card: nobody can be reading it
        continue;
      }
      if (wait.since === null) wait.since = performance.now();
      left.push(READ_MS - (performance.now() - wait.since));
    }
    if (left.length) wakes = setTimeout(show, Math.min(...left));
  }

  const draftKey = (id, digest) => id + " " + digest;
  function draftOf(id, digest) {
    const key = draftKey(id, digest);
    if (!drafts.has(key)) drafts.set(key, { mode: "", note: "", edit: null });
    return drafts.get(key);
  }
  const typed = (d) => Boolean(d.note) || d.edit !== null;
  /** Forget what was typed about a request, but for one digest, in memory and in the tab's store.
   *  True when something was. */
  function forget(id, but) {
    let lost = false;
    changes.delete(id);
    for (const [key, d] of drafts) {
      if (!key.startsWith(id + " ") || key === draftKey(id, but)) continue;
      lost = lost || typed(d);
      drafts.delete(key);
    }
    for (const key of stored()) {
      if (!key.startsWith(DRAFT + id + " ") || key === DRAFT + draftKey(id, but)) continue;
      lost = true; // only what was typed is stored
      try {
        sessionStorage.removeItem(key);
      } catch (err) {
        /* blocked: claim() will not read it either */
      }
    }
    return lost;
  }

  /** The keys of the drafts in the tab's store, which holds nothing else of this app. */
  function stored() {
    try {
      return keys();
    } catch (err) {
      return [];
    }
  }
  function keys() {
    return Array.from({ length: sessionStorage.length }, (_, n) => sessionStorage.key(n)).filter((k) => k.startsWith(DRAFT));
  }
  function stash() {
    kept = false;
    if (!me) return; // under no name nobody could take it back
    try {
      for (const [key, d] of drafts) {
        if (typed(d)) sessionStorage.setItem(DRAFT + key, JSON.stringify({ user: me, ...d }));
      }
      kept = true;
    } catch (err) {
      /* storage is blocked: what was typed does not survive the trip */
    }
  }
  /** Back from the sign-in: what this person typed returns to memory, and the store is emptied.
   *  What somebody else typed in this tab is dropped unread. */
  function claim() {
    try {
      for (const key of stored()) {
        const text = sessionStorage.getItem(key);
        sessionStorage.removeItem(key);
        const d = JSON.parse(text);
        const at = key.slice(DRAFT.length);
        if (d.user !== me || (drafts.has(at) && typed(drafts.get(at)))) continue;
        drafts.set(at, {
          mode: ["deny", "edit"].includes(d.mode) ? d.mode : "",
          note: typeof d.note === "string" ? d.note.replace(/[\r\n]/g, "").slice(0, MAX_REASON) : "",
          edit: typeof d.edit === "string" ? d.edit : null,
        });
        claims += 1;
        release(); // what a finger is on is not what it was
        disarm();
        for (const f of forms()) {
          if (at !== draftKey(f.id, f.digest)) continue; // what was opened meanwhile stays open
          startAnew();
          f.mode = f.mode || drafts.get(at).mode;
          drafts.get(at).mode = f.mode;
        }
      }
    } catch (err) {
      /* blocked, or not ours */
    }
  }
  function learn(user) {
    if (typeof user !== "string" || !user) return;
    // nobody can say whose it is when it was typed before anyone was named and the person may be new
    const unsaid = !me && doubted ? [...drafts].filter(([, d]) => typed(d)) : [];
    for (const [key] of unsaid) {
      const id = key.split(" ")[0];
      notices.set(id, { title: titleOf(id), said: "What you had typed was not kept: the lab had not said who was signed in when you typed it." });
    }
    if (me && me !== user) { // what the other one had before them counts for nobody else
      asks.clear();
      changes.clear();
      cardWas.clear();
      release();
      disarm();
      if (form) {
        Object.assign(form, { seen: false, read: new Set(), changed: null, wait: { since: null } });
        toTop = true;
      }
      for (const f of cards.values()) Object.assign(f, { changed: null, wait: { since: null } });
    }
    if (me ? me !== user : unsaid.length) {
      drafts.clear();
      for (const f of forms()) f.mode = "";
    }
    me = user;
    doubted = false;
    claim();
  }
  function doubt() {
    doubts += 1;
    doubted = true;
  }
  /** Whether a box for typing has to wait: until home.json says who is here, nothing typed before
   *  is shown, and nothing is typed that a kept draft would then replace. */
  function unnamed() {
    if (!doubted && (me || !stored().length)) return false;
    who();
    return true;
  }
  /** The one place that asks who is signed in now: `{ name }`, or `{ stop, status }` when nobody is
   *  named.  An answer asked for before the person may have changed names nobody. */
  async function askName() {
    const before = doubts;
    let got;
    try {
      got = await patient((signal) => read(HOME, signal));
    } catch (err) {
      got = { stop: "away", status: 0 };
    }
    if (got.stop) return got;
    if (before !== doubts) return { stop: "stale" };
    const name = got.doc.user;
    if (typeof name !== "string" || !name) return { stop: "unnamed" };
    learn(name);
    return { name };
  }
  /** A view of a request reads no home.json of its own: ask for it when a name is needed. */
  async function who() {
    if (asksWho) return;
    asksWho = true;
    const got = await askName();
    asksWho = false;
    // not when it named nobody: drawing would only ask again, for ever
    if (got.name || got.stop === "stale") show();
  }

  function disarm() {
    if (armed) clearTimeout(armed.timer);
    armed = null;
  }
  /** The finger is gone, or must not count: nothing is sent. */
  function release() {
    if (!hold) return;
    clearTimeout(hold.timer);
    hold.node.classList.remove("on");
    const words = hold.node.querySelector("span");
    const more = { answer: "send", close: "close" }[hold.key.split(" ")[0]] || "approve";
    if (words) words.textContent = "Keep holding to " + more;
    hold = null;
  }

  function leave() {
    disarm();
    release();
    const sent = form && sends.get(form.id);
    if (sent && sent.phase === "done" && !sent.decided) sends.delete(form.id);
    form = null;
  }

  // ---- the exact text beside the rendered one
  /** Is the rendering anything but the text, character for character?  The hub draws every
   *  character in its place and a hidden one as a mark of its own, so there is no allowance. */
  function incomplete(text, html) {
    const body = parsed(html);
    for (const mark of body.querySelectorAll("span.hid")) {
      const at = /^\[U\+([0-9A-F]{4,6})\]$/.exec(mark.textContent);
      if (at) mark.textContent = String.fromCodePoint(parseInt(at[1], 16));
    }
    return body.textContent !== text.replace(/\r\n/g, "\n");
  }
  const judged = new WeakMap(); // a request as the hub gave it -> its exact texts
  /** `{ label, text, lost }` for the proposal and for every further text. */
  function exactTexts(r) {
    if (!judged.has(r)) {
      const one = (label, text, html) => ({ label, text, lost: incomplete(text, html) });
      judged.set(r, [
        typeof r.proposal_text === "string" && r.proposal_html ? one("Exact text", r.proposal_text, r.proposal_html) : null,
        ...r.others.map((o) => one("Exact text: " + o.name, o.text, o.text_html)),
      ].filter(Boolean));
    }
    return judged.get(r);
  }
  /** Texts the rendering does not give whole, and whose end was not on the screen. */
  const unread = (r) => exactTexts(r).filter((x) => x.lost && !form.read.has(x.label));

  /** Folded; open by itself when the rendering above does not give it whole. */
  function exactFold({ label, text, lost }) {
    const node = el("details", "fold exact",
      el("summary", "", label + (lost ? " (parts of it are not shown above)" : "")),
      el("pre", "", text), lost ? keyed("to " + label, el("div", "exactend")) : null);
    return keyed("exact " + draftKey(form.id, form.digest) + " " + label, lost ? set(node, { open: "" }) : node);
  }

  const plain = (html) => parsed(html).textContent;

  // ---- every parameter, and what stands in the way of an approval
  const ODD_NAME = /[\n\r:\t"'`]|\s\s/;
  /** A name as the hub writes it: quoted where it could pose as words or hide where it ends. */
  const nameOf = (name) => (!name || name !== name.trim() || ODD_NAME.test(name) ? JSON.stringify(name) : name);
  const named = (name) => ["parameter ", el("code", "nm", oneLine(nameOf(name)))];
  /** A text that would be read as something else stands in quotes, as on the page. */
  function quoted(text) {
    if (text.includes("\n")) return text;
    if (text && text === text.trim() && !/^-?(NaN|Infinity)$/.test(text)) {
      try {
        JSON.parse(text);
      } catch (err) {
        return text;
      }
    }
    return JSON.stringify(text);
  }
  function alsoEntry(e) {
    const value = e.is_json || e.header_lines ? e.value : quoted(e.value);
    const hidden = !e.is_json && KEYED.test(e.value) ? el("em", "", "hidden by the lab: ", named(e.name), " ") : null;
    return el("div", "xp", e.header_lines ? "header lines of " : "", named(e.name), ": ", hidden,
      el("code", "", oneLine(value)));
  }
  const alsoPart = (r) => ((r.also || []).length ? [el("h3", "", "Also part of this request"), r.also.map(alsoEntry)] : null);
  const noteLines = (r) => (r.notes || []).map((said) => el("p", "m", said));
  const otherTexts = (r) => r.others.map((o) => [el("h3", "", named(o.name)), rendered(o, "text_html")]);
  /** The page refuses an approval of this request: so does the app.  No list: not known, refused. */
  const lacking = (r) => !Array.isArray(r.not_shown) || r.not_shown.length > 0;
  function whyNot(r) {
    const why = r.not_shown_why || "part of this request is not shown here";
    return why[0].toUpperCase() + why.slice(1) + ". It cannot be approved here; denying it stays possible.";
  }

  /** The words of a request as lines, to tell what changed between two copies. */
  const wordsOf = (r) => [r.title, r.summary, "risk: " + r.risk, "kind: " + r.kind, r.action && "action: " + r.action,
    r.target && "target: " + r.target, plain(r.review_html), r.proposal_text,
    ...(r.also || []).map((e) => (e.header_lines ? "header lines of " : "") + "parameter " + e.name + ": " + e.value),
    ...(r.not_shown || []).map((name) => "not shown: parameter " + name), ...(r.notes || []),
    ...r.others.map((o) => o.name + ":\n" + o.text), r.params_text,
  ].filter(Boolean).join("\n").split(/\r\n|\n/).filter((l) => l.trim());

  /** `["del" | "ins", line]` for what is only in one of the two, in the order of the text. */
  function difference(before, after) {
    let start = 0, a = before.length, b = after.length;
    while (start < a && start < b && before[start] === after[start]) start += 1;
    while (a > start && b > start && before[a - 1] === after[b - 1]) {
      a -= 1;
      b -= 1;
    }
    const x = before.slice(start, a), y = after.slice(start, b);
    const gone = (l) => ["del", l], come = (l) => ["ins", l];
    if (x.length * y.length > 250000) return [...x.map(gone), ...y.map(come)];
    const same = Array.from({ length: x.length + 1 }, () => new Array(y.length + 1).fill(0));
    for (let i = x.length - 1; i >= 0; i -= 1) {
      for (let j = y.length - 1; j >= 0; j -= 1) {
        same[i][j] = x[i] === y[j] ? same[i + 1][j + 1] + 1 : Math.max(same[i + 1][j], same[i][j + 1]);
      }
    }
    const lines = [];
    let i = 0, j = 0;
    while (i < x.length || j < y.length) {
      if (i < x.length && j < y.length && x[i] === y[j]) {
        i += 1;
        j += 1;
      } else if (i < x.length && (j >= y.length || same[i + 1][j] >= same[i][j + 1])) lines.push(gone(x[i++]));
      else lines.push(come(y[j++]));
    }
    return lines;
  }

  /** A press whose end is not known yet: its card stays, wherever the person goes. */
  const open_ = (id) => sends.has(id) && sends.get(id).phase !== "done";

  /** Decided here: it stays so, on every view, until a list read after it says otherwise. */
  const decidedHere = (sent) => Boolean(sent && sent.phase === "done" && sent.decided);

  /** The list's counterpart of `follow`: one form per card that waits, kept in step with the newest
   *  answer.  Another text under an id is said, and its Approve waits. */
  function followList(here) {
    const entry = held.get(REQUESTS);
    const list = entry && entry.doc.requests;
    for (const r of list || []) { // a list read after the decision that still has it waiting
      const sent = sends.get(r.id);
      if (r.approval_state !== "valid" && decidedHere(sent) && entry.read[1] > sent.since) sends.delete(r.id);
    }
    if (here.name !== "requests") {
      for (const id of cards.keys()) {
        if (open_(id)) continue;
        if (!decidedHere(sends.get(id))) sends.delete(id);
        cards.delete(id);
      }
      return;
    }
    if (!list) return;
    const waiting_ = list.filter((r) => r.approval_state !== "valid");
    for (const [id, f] of cards) {
      if (waiting_.some((r) => r.id === id) || open_(id)) continue;
      // what was recorded stands until a list asked for after it no longer has the request
      const sent = sends.get(id);
      if (sent && entry.read[1] <= sent.since) continue;
      sends.delete(id);
      cards.delete(f.id);
    }
    for (const r of waiting_) {
      let f = cards.get(r.id);
      if (!r.can_decide && !open_(r.id) && !sends.has(r.id)) {
        cards.delete(r.id);
        continue;
      }
      const was = f ? null : cardWas.get(r.id);
      const moved = f ? f.digest !== r.digest : Boolean(was) && was.digest !== r.digest;
      let changed = null;
      if (moved) { // said on the card, and its Approve waits, however often the list is left
        const old = drafts.get(draftKey(r.id, f ? f.digest : was.digest));
        changed = { digest: r.digest, lines: null, lost: Boolean(old && typed(old)), since: null };
      } else if (!f) {
        // a change seen on a card or on its own view that was not there long enough waits here too;
        // the card has a wait of its own, so that seeing it does not stand for having seen the text
        const left = changes.get(r.id);
        changed = (was && was.changed) || (left && left.digest === r.digest ? { ...left, lines: null } : null);
        if (changed) changed.since = null;
      }
      if (!f) {
        f = {
          id: r.id, list: true, digest: r.digest, mode: (drafts.get(draftKey(r.id, r.digest)) || {}).mode || "",
          changed, wait: changed, before: r, since: null,
        };
        cards.set(r.id, f);
      } else if (moved) {
        Object.assign(f, { digest: r.digest, mode: "", changed, wait: changed });
        disarm();
        release();
      }
      if (moved && (sends.get(r.id) || {}).phase === "done") sends.delete(r.id);
      cardWas.set(r.id, { digest: r.digest, changed: f.changed });
      f.before = r;
    }
    if (!me && stored().length) who();
  }

  /** Before a view is drawn: keep the form in step with the newest copy of its request. */
  function follow(here) {
    followList(here);
    if (form && (here.name !== "request" || form.id !== here.id)) leave();
    if (here.name !== "request") return;
    const entry = held.get(requestData(here.id));
    if (!entry) return;
    const r = entry.doc.request;
    let sent = sends.get(here.id);
    // a later round may tell what the read after the press could not
    if (sent && sent.phase === "unknown" && entry.read[1] > sent.since && (r || entry.doc.became)) {
      conclude(here.id, sent, entry);
      sent = sends.get(here.id);
    }
    if (!r) {
      if (form) form.before = null;
      if (entry.status === 404) forget(here.id);
      return;
    }
    let differs = null; // the lines that changed, when this copy is another text than the last one
    let left = null; // a change of this very text that was on the screen too shortly to be seen
    if (!form) {
      left = changes.get(here.id);
      if (left && left.digest !== r.digest) left = null;
      form = {
        id: here.id, digest: r.digest, mode: (drafts.get(draftKey(here.id, r.digest)) || {}).mode || "",
        seen: false, read: new Set(), changed: null, wait: null, before: null,
        since: null,
      };
    } else if (form.digest !== r.digest) {
      differs = { lines: form.before ? difference(wordsOf(form.before), wordsOf(r)) : null };
      form.digest = r.digest;
    }
    // another text of this request was on this screen before, however the person left it
    const earlier = [...drafts.keys()].some((k) => k.startsWith(here.id + " ") && k !== draftKey(here.id, r.digest));
    if (differs || earlier || left) {
      const lost = forget(here.id, r.digest);
      form.changed = left || { digest: r.digest, lines: differs && differs.lines, lost: false, since: null };
      form.changed.lost = form.changed.lost || lost;
      changes.set(here.id, form.changed);
      Object.assign(form, { mode: "", seen: false, read: new Set(), wait: form.changed });
      disarm();
      release();
      if (sent && sent.phase === "done") sends.delete(here.id);
      toTop = true;
    }
    draftOf(here.id, r.digest); // remembers which text this was
    form.before = r;
    if (r.approval_state === "valid") forget(here.id);
    if (!me && stored().length) who(); // whose are they?
    // what was said after a press is over: an approval ended unused, or somebody else decided
    if (sent && sent.phase === "done") {
      const kind = r.approval && r.approval.kind;
      if (sent.decided ? kind === "lapsed" : kind === "approved") sends.delete(here.id);
    }
  }

  const isFresh = (entry) => !entry.stale && ageOf({ at: entry.read }) < FRESH_MS;
  const swapped = (f) => Boolean(f.wait) && !stood(f.wait);
  // one box on a request's own view; in the list one per card
  const boxId = (f, mode) => (mode === "deny" ? (f.list ? "note-" + f.id : "note") : "edit");
  const sameText = (a, b) => a.replace(/\r\n?/g, "\n") === b.replace(/\r\n?/g, "\n");
  const canEdit = (r) => !lacking(r) && typeof r.modified_param === "string" && typeof r.proposal_text === "string";

  /** The end of the text, or of an exact text, has been on the screen. */
  function readEnd() {
    if (!form || form.mode === "edit" || document.hidden || stopped) return;
    const view = viewBox.getBoundingClientRect();
    const onScreen = (end) => {
      const at = end.getBoundingClientRect();
      return view.height > 0 && at.top >= view.top && at.top <= view.bottom;
    };
    let more = false;
    for (const fold of viewBox.querySelectorAll("details.exact")) {
      const end = fold.open && fold.querySelector(".exactend"); // what is folded away was not read
      const label = end && KEYS.get(end).slice("to ".length);
      if (label && !form.read.has(label) && onScreen(end)) {
        form.read.add(label);
        more = true;
      }
    }
    const end = viewBox.querySelector(".end");
    if (!form.seen && end && onScreen(end)) {
      form.seen = true;
      more = true;
    }
    if (more) show();
  }

  function turn(f, mode) {
    if (mode && !me) who(); // what is typed now is kept for this person only
    disarm();
    release();
    notices.delete(f.id);
    startAnew();
    f.mode = mode;
    draftOf(f.id, f.digest).mode = mode;
    if (!f.list) toTop = mode === "edit";
    show();
    const field = mode ? byId(boxId(f, mode)) : null;
    if (field) field.focus();
    else headBox.querySelector("h1").focus({ preventScroll: true }); // "Go back" is gone
  }

  /** The decision as the website's form sends it.  Only from the opened request or its card in the
   *  list, only the digest and token shown there, and for an approval only a fresh copy of which
   *  nothing is left out; on the request's own view also nothing unread. */
  function submit(id, op, bare) { // bare: a denial without the box for a reason
    const here = place();
    const f = formOf(id);
    const entry = f && held.get(f.list ? REQUESTS : requestData(id));
    const r = entry && (f.list ? (entry.doc.requests || []).find((x) => x.id === id) : entry.doc.request);
    if (!r || stopped || here.name !== (f.list ? "requests" : "request") || (!f.list && here.id !== r.id)
      || r.digest !== f.digest || !r.can_decide || !r.token
      || !["", "done"].includes((sends.get(r.id) || {}).phase || "") || decidedHere(sends.get(r.id))) return;
    if (op !== "deny" && (lacking(r) || swapped(f))) return;
    if (op !== "deny" && (!isFresh(entry) || (!f.list && unread(r).length))) {
      show();
      ask();
      return;
    }
    const d = draftOf(r.id, r.digest);
    const fields = { request_id: r.id, digest: r.digest, decision: op, token: r.token };
    if (op === "deny" && d.note && !bare) fields.note = d.note.slice(0, MAX_REASON);
    if (op === "modify") {
      if (!canEdit(r) || d.edit === null || sameText(d.edit, r.proposal_text)) return;
      fields.modified_text = d.edit;
      fields.modified_param = r.modified_param;
    }
    if (op !== "approve" && !bare) { // what is sent is what the box shows, or nothing
      const box = byId(boxId(f, op === "deny" ? "deny" : "edit"));
      if (!box) return;
      if (op === "deny" ? box.value !== d.note : !sameText(box.value, d.edit)) {
        claims += 1; // drawn again, from what would be sent
        if (op === "modify") f.wait = { since: null };
        nothingSent(r.id, titleOf(r.id), "the box did not show what would have been sent. It is drawn again: read it, then send.");
        return;
      }
    }
    notices.delete(r.id);
    send(fields);
  }

  /** The title of a request, as the hub last gave it. */
  function titleOf(id) {
    const own = ((held.get(requestData(id)) || {}).doc || {}).request;
    const list = ((held.get(REQUESTS) || {}).doc || {}).requests || [];
    return (own || list.find((r) => r.id === id) || {}).title || "";
  }

  function nothingSent(id, title, why, nameless) {
    notices.set(id, { title, said: "Nothing was sent: " + why, nameless });
    const f = formOf(id);
    if (f) f.since = null;
    show();
  }

  /** The notice of a request as a node.  `elsewhere`: not on that request's view, so with a link to
   *  it; `inView`: in the part that scrolls, which goes to its top when the notice is new there. */
  function noticed(id, elsewhere, inView) {
    const n = notices.get(id);
    if (!n.since) {
      n.since = clocks();
      if (inView) toTop = true;
    }
    return keyed("notice " + id, set(el("div", "say", el("b", "", oneLine(n.title || titleOf(id) || "A request")), ": ", n.said, " ",
      elsewhere ? way(address("/app/requests", { request: id }), "lnk", "Open the request") : null), { role: "status" }));
  }

  /** A request with an end: after PATIENCE_MS it is no answer, also if it never says so. */
  function patient(run) {
    const giveUp = new AbortController();
    let late = 0;
    const never = new Promise((_, no) => {
      late = setTimeout(() => {
        giveUp.abort();
        no(new Error("no answer"));
      }, PATIENCE_MS);
    });
    return Promise.race([run(giveUp.signal), never]).finally(() => clearTimeout(late));
  }

  // how the hub's "already approved" begins, and its word of a button the app does not show then
  const ALREADY_APPROVED = "this request is already approved ";
  const DENY_THERE = / Denying it with the Deny button on this card stops it only if it has not run yet\.$/;

  // the one place the app writes from: the hub's closed list of addresses (the decision, Send an
  // agent, Dismiss and Undo, an answer), a form, this origin
  const write = (address, fields, signal) => fetch(address, {
    method: "POST", cache: "no-store", credentials: "same-origin", redirect: "manual", signal,
    headers: { Accept: "application/json", "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(fields).toString(),
  });

  /** `{ out }`, `{ ok, status, said }`, `{ refused, status }`, or `{ status }`: nothing is known. */
  async function post(fields) {
    try {
      return await patient(async (signal) => {
        const answer = await write(DECIDE, fields, signal);
        const status = answer.status;
        if (answer.type === "opaqueredirect" || status === 401) return { out: true };
        const text = await answer.text();
        let doc = null;
        try {
          doc = JSON.parse(text);
        } catch (err) {
          /* a refusal is plain text */
        }
        if (status === 200 && doc && doc.ok === true && doc.request_id === fields.request_id) {
          return { ok: true, status, said: String(doc.outcome).startsWith("already") ? String(doc.message) : "" };
        }
        if (doc && doc.ok === false && doc.outcome === "refused") return { refused: String(doc.message), status };
        if (text.startsWith("refused: ")) return { refused: text.slice("refused: ".length).trim(), status };
        // any other 4xx is an answer too: nothing was filed
        if (status >= 400 && status < 500 && !doc) {
          const line = text.trim().split("\n")[0].slice(0, 200);
          return { refused: line && !line.startsWith("<") ? line : "no reason was given", status };
        }
        return { status };
      });
    } catch (err) {
      return { status: 0 };
    }
  }

  function barred(why, status) {
    held.clear();
    stopped = why;
    stoppedBy = status;
    show();
    plan();
  }

  async function send(fields) {
    const id = fields.request_id;
    const text = fields.modified_text === undefined ? fields.note : fields.modified_text; // what was typed
    const title = titleOf(id);
    const sent = { op: fields.decision, digest: fields.digest, phase: "sending", text };
    sends.set(id, sent); // one in flight for a request
    discard();
    show();
    if (text !== undefined) { // what was typed goes under a name
      const was = me;
      const got = await askName();
      if (got.stop === "out" || got.stop === "denied") {
        sends.delete(id);
        barred(got.stop, got.status);
        return;
      }
      const shown = [...viewBox.querySelectorAll("pre.sending")].find((n) => KEYS.get(n) === "sending " + id);
      const why = got.stop ? "the lab did not say who is signed in. Try again."
        : !was ? "the lab had not said who you are when you pressed. Read it, then send again."
          : got.name !== was ? "somebody else is signed in now."
            : shown && shown.textContent !== el("pre", "", text).textContent
              ? "the screen did not show what would have been sent. Read it, then send again." : "";
      if (why) {
        sends.delete(id);
        nothingSent(id, title, why, Boolean(got.stop));
        plan();
        return;
      }
    }
    const answer = await post(fields);
    if (answer.out) {
      sends.delete(id);
      barred("out", 401);
      return;
    }
    sent.answer = answer;
    if (answer.ok) forget(id);
    await check(id);
  }

  /** Read what is recorded, and only then say it. */
  async function check(id) {
    const sent = sends.get(id);
    if (!sent || sent.phase === "checking" || sent.phase === "done") return;
    sent.phase = "checking";
    discard();
    show();
    let got;
    try {
      got = await patient((signal) => read(requestData(id), signal));
    } catch (err) {
      got = { stop: "away" };
    }
    if (got.stop === "out" || got.stop === "denied") {
      Object.assign(sent, { phase: "unknown", since: performance.now() }); // the screen says so
      barred(got.stop, got.status);
      return;
    }
    const told = !got.stop && (got.doc.request || got.status === 404);
    if (told) held.set(requestData(id), got);
    if (told && (got.doc.request || got.doc.became || sent.answer.ok)) conclude(id, sent, got);
    else Object.assign(sent, { phase: "unknown", since: performance.now() });
    show();
    refocus(id);
    // with nothing known, the next round asks: its answer may be a whole screen of its own.  A card of
    // the list stays where it is until then, unless its request is another text now.
    const now = told && got.doc.request;
    if (sent.phase !== "unknown" && !(cards.has(id) && (sent.decided || (now && now.digest === sent.digest)))) ask();
  }

  /** The button that had the focus is gone: what is said of the press gets it. */
  function refocus(id) {
    const here = place();
    if (stopped) return;
    if (here.name === "requests") {
      const said = [...viewBox.querySelectorAll(".told")].find((n) => KEYS.get(n) === "told " + id);
      if (said) said.focus({ preventScroll: true });
      return;
    }
    if (here.name !== "request" || here.id !== id) return;
    const at = viewBox.querySelector(".told") || headBox.querySelector("h1");
    at.focus({ preventScroll: true });
    if (at.classList.contains("told")) viewBox.scrollTop = 0; // it stands at the top
  }

  function conclude(id, sent, { doc }) {
    const { answer, op } = sent;
    const r = doc.request;
    const record = r ? r.approval : doc.became; // whatever its kind: an ended approval is one too
    const made = !r || (record && record.kind === "approved") ? record : null;
    const nothing = op === "deny" ? "Nothing was denied" : "Nothing was approved";
    const hub = answer.refused
      ? "The hub refused it (HTTP " + answer.status + "): " + answer.refused.replace(DENY_THERE, "").replace(/\.$/, "") + "."
      : "";
    Object.assign(sent, { phase: "done", cls: "say", decided: Boolean(answer.ok || made), record, since: performance.now() });
    if (answer.ok) {
      sent.cls = op === "deny" ? "say r" : "say g";
      sent.said = answer.said || (op === "deny" ? "Your denial is recorded. It will not be applied."
        : op === "modify" ? "Your approval with changes is recorded." : "Your approval is recorded.");
    } else if (record) {
      // Never what this press did: the browser may have repeated it, and a repeat is refused.  Only
      // "approved otherwise than you pressed" cannot be the echo of this press, and matters.
      const other = answer.refused && answer.refused.startsWith(ALREADY_APPROVED);
      sent.said = (other ? hub + " " : "") + "This is what is recorded:";
    } else if (r && r.digest !== sent.digest) {
      sent.said = ""; // the changed text says it
    } else if (hub && op !== "deny" && r && lacking(r)) {
      sent.said = nothing + ". " + hub; // no "again": the reason stands where Approve was
    } else if (hub) {
      sent.said = nothing + ". " + hub + " The request was read again: you can give your decision again.";
    } else {
      sent.said = "No answer came back. The lab was asked again: no decision on this request is recorded, "
        + "and it still waits. You can give your decision again.";
    }
    if (answer.status === 409 && !sent.decided && r && r.digest === sent.digest && form && form.id === id) {
      Object.assign(form, { seen: false, read: new Set(), mode: "" });
      toTop = true;
    }
    if (made) forget(id);
  }

  const told = (sent, key = "told") => (sent && sent.phase === "done" && sent.said
    ? keyed(key, set(el("div", sent.cls + " told", sent.said), { role: "status", tabindex: "-1" })) : null);

  function unsureBar(id) {
    const { answer } = sends.get(id);
    return [set(el("p", "hint", answer.ok ? "Your decision is recorded. The lab could not be read to show it."
      : "We don't know if it arrived. Check again."), { role: "status" }),
    button("btn pri", () => check(id), "Check again")];
  }

  function holdButton(f, op, label, ready) {
    const key = draftKey(f.id, f.digest) + " " + op;
    const described = { "aria-describedby": (f.list ? "t-" + f.id : "about") + " holdhow" };
    const again = armed && armed.key === key;
    const node = button("btn hold" + (hold && hold.key === key ? " on" : ""), (e) => {
      if (e.detail !== 0 || hold) return; // a tap or a click does nothing: the finger has to stay
      if (armed && armed.key === key) {
        disarm();
        submit(f.id, op);
        return;
      }
      disarm();
      armed = { key, timer: setTimeout(() => { armed = null; show(); }, ARM_MS) };
      show();
    }, mute(el("i", "")), el("span", "", again ? "Press again to approve" : label));
    set(node, ready ? described : { ...described, disabled: "" });
    return keyed("hold " + key, node);
  }

  function holdHow() {
    return [set(el("p", "vh", "With a keyboard or a screen reader, press twice within 5 seconds."), { id: "holdhow" }),
      keyed("armed", set(el("p", "vh", armed ? "Press again within 5 seconds to approve." : ""), { role: "status" }))];
  }

  function field(f, tag, id, value, attrs) {
    const node = set(el(tag, ""), { id, ...attrs });
    node.value = value;
    return keyed(id + " " + claims + " " + draftKey(f.id, f.digest), node);
  }

  const hint = (text) => (text ? keyed("hint", el("p", "hint", text)) : null);

  /** What is about to be approved, in one line above the buttons.  It locks nothing.  A risk that
   *  sounds harmless and is only the filer's word is said to be that, as on its tag.  Under a box to
   *  edit in stands only what is approved beside it. */
  function about(r) {
    const below = form.mode !== "edit" || r.others.length + (r.also || []).length + (r.notes || []).length;
    const known = RISKS.includes(r.risk);
    const claimed = ["medium", "low", "info"].includes(r.risk) && !byBroker(r);
    return keyed("about", set(el("p", "hint", known ? r.risk[0].toUpperCase() + r.risk.slice(1) + " risk" : "Risk not rated",
      claimed ? ", the filer's own word." : ".", below && !form.seen ? " There is more text below." : ""), { id: "about" }));
  }

  /** Where a card's buttons or reason box stood: nothing below it moves up under a finger. */
  const room = (f) => keyed("room", mute(el("div", f.mode === "deny" ? "btns room tall" : "btns room",
    el("span", "btn", "\u00a0"))));

  /** The buttons under a request or on its card: none for one who may not decide.  `f` is `form`,
   *  or the card's own. */
  function decideBar(f, r, entry) {
    const since = f.since;
    f.since = null; // kept only while the denial's button stays
    if (r.id !== f.id) return null; // not the request that was opened: nothing to decide
    const sent = sends.get(r.id);
    if (sent && sent.phase === "unknown") return unsureBar(r.id);
    if (sent && sent.phase !== "done") {
      const busy = set(el("p", "hint busy", "Checking with the lab\u2026"), { role: "status" });
      return f.list ? [busy, room(f)] : busy;
    }
    if (sent && sent.decided) {
      if (f.list) return room(f); // the card says what was recorded, and stays
      const list = held.get(REQUESTS);
      const next = ((list && list.doc.requests) || []).find((x) => x.id !== r.id && x.approval_state !== "valid");
      return el("div", "btns", way("/app/requests", "btn", "All requests"),
        next ? way(address("/app/requests", { request: next.id }), "btn pri", "Next request") : null);
    }
    if (!r.can_decide || !r.token) return null;
    const d = draftOf(r.id, r.digest);
    const wait = f.mode && unnamed() ? hint("Checking who is signed in\u2026") : null;
    const said = !f.list && notices.has(r.id) ? noticed(r.id) : null; // the list has it at its top
    const as = me ? keyed("as", el("p", "hint", "You are signed in as ", oneLine(me))) : null;
    const why = !isFresh(entry) ? "Reading the newest text from the lab\u2026"
      : !f.list && unread(r).length ? "Parts of this text are not shown above. "
        + (f.mode === "edit" ? "Cancel, then read" : "Read") + " the exact text to approve."
        : swapped(f) ? (f.changed ? "The text has just changed. " : "") + "Approve opens in a moment." : "";
    if (f.mode === "deny") {
      // a button that files stands where a press was: a second quick one must not file, also not
      // after it changed its meaning.  Without a name there is no box for a reason, and a denial
      // needs none; with a box open and no name to be had, both are offered
      const bare = Boolean(wait);
      const both = !bare && Boolean((notices.get(r.id) || {}).nameless);
      const kind = bare ? "bare" : both ? "both" : "file";
      const shown = since && since.kind === kind ? since : { kind, at: clocks() };
      f.since = shown;
      if (shown !== since) setTimeout(show, TAP_MS);
      const filing = (id, without, label) => {
        const node = keyed(id, button("btn no", () => submit(f.id, "deny", without), label));
        return ageOf(shown) < TAP_MS ? set(node, { disabled: "" }) : node;
      };
      const unsent = (bare || both) && d.note ? " Deny without a reason leaves out what you typed." : "";
      const buttons = el("div", "btns", button("btn", () => turn(f, ""), "Go back"),
        bare ? null : filing("file", false, "Deny this request"),
        bare || both ? filing("bare", true, "Deny without a reason") : null);
      if (bare) return [said, wait, hint("The box for a reason opens once the lab has said it." + unsent), buttons];
      const box = boxId(f, "deny");
      return [said, set(el("label", "", "Why? The agent reads this. You can leave it empty."), { for: box }),
        field(f, "input", box, d.note, { type: "text", maxlength: String(MAX_REASON) }), as, hint(unsent.trim()), buttons];
    }
    if (f.mode === "edit" && canEdit(r)) {
      const changed = d.edit !== null && !sameText(d.edit, r.proposal_text);
      return [said, about(r), wait || hint(why || (changed ? "" : "Change the text first.")), wait ? null : as, holdHow(),
        el("div", "btns", button("btn small", () => turn(f, ""), "Cancel"),
          holdButton(f, "modify", "Hold to approve with changes", !wait && !why && changed))];
    }
    if (lacking(r)) {
      return [said, keyed("why not", set(el("div", "say", whyNot(r)), { role: "status" })),
        el("div", "btns", button("btn no", () => turn(f, "deny"), "Deny"))];
    }
    // a card says its risk in its tags, and the list holds the words for the keyboard once
    return [said, f.list ? null : about(r), hint(why), f.list ? null : holdHow(),
      el("div", "btns", button("btn no", () => turn(f, "deny"), "Deny"),
        canEdit(r) ? button("btn small", () => turn(f, "edit"), "Edit") : null,
        holdButton(f, "approve", "Hold to approve", !why))];
  }

  function changedNote(r, f = form) {
    if (!f || !f.changed) return null;
    const { lines, lost } = f.changed;
    return [set(el("div", "say", el("b", "", r.approval_state === "valid" ? "" : "Nothing was approved or denied. "),
      "This request changed since you read it. Read it again.",
      lost ? " What you had typed about the earlier text was not kept." : ""), { role: "status" }),
    f.list ? null : lines === null ? el("p", "m gap", "The earlier text is not kept here, so the change cannot be marked.")
      : !lines.length ? el("p", "m gap", "None of the words shown here differ: what the request covers did.")
        : el("div", "card", el("h3", "", "What changed"),
          lines.map(([kind, text]) => el("p", "", el("span", "m", kind === "ins" ? "New: " : "Gone: "),
            el(kind, "", oneLine(/[ \t]$/.test(text) ? JSON.stringify(text) : text)))))];
  }

  // ---------------------------------------------------------------- parts of the views
  /** A box to type in draws hidden characters as nothing: say which it holds. */
  function unseen(text) {
    const found = [...new Set(pieces(text).filter((_, n) => n % 2))];
    return found.length ? keyed("unseen", el("p", "say", "The box holds hidden characters it does not show: "
      + found.map(code).join(", ") + ". Cancel: the exact text marks where they stand.")) : null;
  }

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

  /** The page of the app a card of the home page has: its reading, or what it stands for. */
  const inApp = (item) => (item.reading ? address("/app/reading", item.reading)
    : item.members ? address("/app/group", { card: item.id }) : null);

  /** Where a card or row of the home page leads: its page in the app, else the website. */
  function onward(item) {
    const to = inApp(item);
    if (to) return way(to);
    return item.links.length ? out(item.links[0].href) : null;
  }

  // ---------------------------------------------------------------- answering a question
  // question id -> what the person picked and typed, in memory only
  const asks = new Map();
  const IN_CHAT = "This choice is hard to undo. Give it to the lab in the chat.";
  const CHANGED = "This question or its answers changed while you were on it. Read it again before you send.";

  /** What the person has picked and typed for a question.  Another digest means another question
   *  or another answer on record: the picks go, the words stay, and sending waits a moment. */
  function answerTo(q) {
    const digest = q.reply.digest;
    let a = asks.get(q.id);
    if (a && a.digest === digest) return a;
    const touched = Boolean(a) && Boolean(a.picked.length || a.text);
    const told_ = a && a.phase === "done" ? a.said : "";
    a = { digest, picked: [], text: a ? a.text : "", phase: told_ ? "done" : "", again: false,
      said: told_ || (touched ? CHANGED : ""), cls: told_ ? a.cls : "say", since: touched ? performance.now() : null };
    asks.set(q.id, a);
    if (touched) {
      release();
      disarm();
      setTimeout(show, READ_MS);
    }
    return a;
  }

  /** One POST, never sent again by itself; what is recorded is then read from the hub. */
  async function sendAnswer(id, mode) {
    const here = place();
    const entry = held.get(PROJECTS);
    const q = entry && questionOf(entry.doc, id);
    const a = asks.get(id);
    if (stopped || here.name !== "question" || here.id !== id || !q || !q.reply || !a
      || a.digest !== q.reply.digest || a.phase === "sending") return;
    const options = mode === "answer" && !q.reply.text_only ? a.picked.join(",") : "";
    const fields = { token: q.reply.token, question: id, digest: a.digest, options, text: a.text, mode };
    Object.assign(a, { phase: "sending", said: "" });
    release();
    disarm();
    discard();
    show();
    let status = 0, said = "", ok = false;
    try {
      await patient(async (signal) => {
        const answer = await write(ANSWER, fields, signal);
        status = answer.type === "opaqueredirect" ? 401 : answer.status;
        if (status === 401) return;
        const text = await answer.text();
        let doc = null;
        try {
          doc = JSON.parse(text);
        } catch (err) {
          /* a refusal is plain text */
        }
        if (status === 200 && doc && doc.ok === true) {
          ok = true;
          said = String(doc.said);
        } else if (status >= 400 && status < 500) {
          const line = text.trim().split("\n")[0].replace(/^refused: /, "").slice(0, 200).replace(/\.$/, "");
          said = "Nothing was recorded: " + (line && !line.startsWith("<") ? line : "no reason was given") + ".";
        }
      });
    } catch (err) {
      /* no answer: nothing is known */
    }
    if (status === 401) {
      barred("out", 401);
      return;
    }
    if (ok) Object.assign(a, { picked: [], text: "", again: false, since: null });
    Object.assign(a, { phase: "done", cls: ok ? "say g" : "say r",
      said: said || "We don't know if it arrived. What the lab has recorded is shown here." });
    discard();
    held.delete(PROJECTS); // what is recorded is read anew before anything is said of it
    held.delete(HOME);
    show();
    ask();
  }

  /** Press and hold, as Approve: for an answer that is hard to undo. */
  function holdAnswer(q, a, ready) {
    const key = "answer " + q.id + " " + a.digest;
    const again = armed && armed.key === key;
    const node = button("btn hold wide" + (hold && hold.key === key ? " on" : ""), (e) => {
      if (e.detail !== 0 || hold) return; // a tap or a click does nothing: the finger has to stay
      if (armed && armed.key === key) {
        disarm();
        sendAnswer(q.id, "answer");
        return;
      }
      disarm();
      armed = { key, timer: setTimeout(() => { armed = null; show(); }, ARM_MS) };
      show();
    }, mute(el("i", "")), el("span", "", again ? "Press again to send" : "Hold to send this answer"));
    const described = { "aria-describedby": "holdhow" };
    return keyed("hold " + key, set(node, ready ? described : { ...described, disabled: "" }));
  }

  const optionParts = (q, o) => [el("div", "t", oneLine(o.label)),
    o.hard_to_undo ? el("div", "tags", el("span", "tag high", "Hard to undo")) : null,
    o.then ? el("p", "", o.then) : null,
    q.hard_in_chat && o.hard_to_undo ? el("p", "m", IN_CHAT) : null,
    q.pick && q.pick.option === o.label ? el("p", "", el("b", "", "The lab would pick this: "), q.pick.because) : null];
  const optionCards = (q) => (q.options.length ? [keyed("options", heading("Options", q.options.length)),
    q.options.map((o) => keyed(o.label, el("div", "card", optionParts(q, o))))] : null);

  function answerForm(q) {
    const a = answerTo(q);
    const only = q.reply.text_only;
    const many = q.kind === "tell";
    const wait = a.since !== null && performance.now() - a.since < READ_MS;
    const busy = a.phase === "sending";
    const picked = only ? [] : a.picked;
    const hard = picked.some((n) => q.options[n - 1].hard_to_undo);
    const mode = q.kind === "do" && !only ? "done" : "answer";
    const words_ = a.text.trim();
    const fits = only ? Boolean(words_) : q.kind === "do" ? true
      : many ? Boolean(picked.length || words_) : picked.length === 1;
    const ready = fits && !busy && !wait;
    const off = (node, on) => (on ? node : set(node, { disabled: "" }));
    const choose = (n) => () => {
      a.picked = a.picked.includes(n) ? a.picked.filter((x) => x !== n)
        : many ? [...a.picked, n].sort((x, y) => x - y) : [n];
      release();
      disarm();
      show();
    };
    const choices = q.options.map((o, i) => {
      const attrs = { role: many ? "checkbox" : "radio", "aria-checked": String(picked.includes(i + 1)) };
      if (q.hard_in_chat && o.hard_to_undo) attrs.disabled = "";
      return keyed("choice " + o.label, set(
        button("card opt" + (picked.includes(i + 1) ? " on" : ""), choose(i + 1), optionParts(q, o)), attrs));
    });
    const box = set(el("textarea", "answer"), { id: "answertext", maxlength: String(MAX_ANSWER), rows: "4" });
    box.value = a.text;
    const label = only ? "A message to the lab" : mode === "done" ? "A note for the lab. Never write a password here."
      : many ? "In your own words" : "A note to the one you picked";
    return [
      only || !q.options.length ? optionCards(q) : [keyed("pick", heading(many ? "Pick all that apply" : "Pick an answer")), choices],
      keyed("label", set(el("label", "m", label), { for: "answertext" })),
      keyed("text " + q.id, box),
      keyed("yours", el("p", "m", "Your words answer this question. They allow nothing beyond it.")),
      hard ? [holdAnswer(q, a, ready), keyed("holdhow", set(el("p", "m", "Press and hold: this is hard to undo."), { id: "holdhow" }))]
        : keyed("send", off(button("btn pri wide", () => sendAnswer(q.id, mode),
          only ? "Send the message" : mode === "done" ? "I have done it" : "Send my answer"), ready)),
      only ? null : keyed("explain", off(button("btn wide", () => sendAnswer(q.id, "explain"), "I can't answer this yet"), !busy && !wait)),
    ];
  }

  function recordedBox(q, now) {
    const r = q.recorded;
    if (!r) return null;
    const steps = [["recorded", "Recorded"], ["picked_up", "Picked up"], ["finished", "Finished"]];
    const at = steps.findIndex(([key]) => key === r.state);
    const what = r.options.join(", ") || (r.mode === "explain" ? "You asked for a better question"
      : r.mode === "done" ? "You said it is done" : "In your own words");
    return keyed("recorded", el("div", "card", el("div", "t", oneLine(what)), r.text ? el("pre", "", r.text) : null,
      el("p", "m", joined(r.by, stamp(r.at, now))),
      el("ol", "steps", steps.map(([key, name], n) => keyed(key, el("li", n <= at ? "dn" : "", el("span", "", name),
        n === at ? el("span", "m", "now") : null)))),
      r.note ? el("p", "m", r.note) : null));
  }

  /** What stands below a question on a hub that takes answers. */
  function answerPart(q, now) {
    const a = asks.get(q.id);
    const answered = q.recorded && q.recorded.stands && q.recorded.state === "recorded";
    const form_ = q.reply && !(answered && !(a && a.again));
    const parts = [
      recordedBox(q, now),
      q.messages.map((m, n) => keyed("message " + n, el("div", "card", el("p", "m", "Your message, " + stamp(m.at, now)), el("pre", "", m.text)))),
      form_ ? answerForm(q) : optionCards(q),
    ];
    if (q.reply && !form_) {
      parts.push(keyed("again", button("btn wide", () => {
        answerTo(q).again = true;
        show();
      }, "Change my answer")));
    }
    const noForm = q.hard_in_chat && q.state === "open" && q.kind === "decide"
      && q.options.length && q.options.every((o) => o.hard_to_undo); // each option says it
    if (!q.reply && q.state === "open" && !noForm) {
      parts.push(keyed("noreply", el("div", "say", q.partly_unread ? "This question cannot be answered here." : "Only an approver can answer here.")));
    }
    const told_ = asks.get(q.id);
    if (told_ && told_.said) parts.push(keyed("told", set(el("div", told_.cls, told_.said), { role: "status" })));
    return parts;
  }

  // ---------------------------------------------------------------- close one alert
  const closes = new Map(); // the alert's reading -> what is picked, typed and what became of a press
  const AGAIN = "This alert changed while you were on it. Read it again before you close it.";

  /** As answerTo: another digest means another alert, so the pick goes and the words stay. */
  function closeOf(form_) {
    let c = closes.get(form_.item);
    if (c && c.digest === form_.occurrence) return c;
    const touched = Boolean(c) && c.phase !== "done" && Boolean(c.reason || c.note);
    c = { digest: form_.occurrence, reason: "", note: c ? c.note : "", phase: "", ok: false,
      said: touched ? AGAIN : "", cls: "say", since: touched ? performance.now() : null };
    closes.set(form_.item, c);
    if (touched) {
      release();
      disarm();
      setTimeout(show, READ_MS);
    }
    return c;
  }

  /** One POST, never sent again by itself; what became of the alert is then read from the hub. */
  async function sendClose(item) {
    const here = place();
    const url = here.name === "reading" ? readingData(here.source, here.item) : null;
    const entry = url && held.get(url);
    const one = entry && (entry.doc.readings || []).find((r) => r.close && r.close.item === item);
    const c = closes.get(item);
    if (stopped || !one || !c || !c.reason || c.digest !== one.close.occurrence || c.phase === "sending") return;
    const fields = { token: one.close.token, item, occurrence: c.digest, reason: c.reason, note: c.note };
    Object.assign(c, { phase: "sending", said: "" });
    release();
    disarm();
    discard();
    show();
    let status = 0, said = "", ok = false;
    try {
      await patient(async (signal) => {
        const answer = await write(CLOSE, fields, signal);
        status = answer.type === "opaqueredirect" ? 401 : answer.status;
        if (status === 401) return;
        const text = await answer.text();
        let doc = null;
        try {
          doc = JSON.parse(text);
        } catch (err) {
          /* a refusal is plain text */
        }
        if (status === 200 && doc && typeof doc.said === "string") {
          ok = doc.ok === true;
          said = doc.said;
        } else if (status === 405) {
          said = "The service that closes alerts cannot be reached, nothing was closed.";
        } else if (status >= 400 && status < 500) {
          const line = text.trim().split("\n")[0].replace(/^refused: /, "").slice(0, 200).replace(/\.$/, "");
          said = "Nothing was closed: " + (line && !line.startsWith("<") ? line : "no reason was given") + ".";
        }
      });
    } catch (err) {
      /* no answer: nothing is known */
    }
    if (status === 401) {
      barred("out", 401);
      return;
    }
    Object.assign(c, { phase: "done", ok, cls: ok ? "say g" : "say r",
      said: said || "We don't know whether it was closed. What the lab has recorded is shown here." });
    discard();
    held.delete(url); // what is recorded is read anew before anything is said of it
    held.delete(HOME);
    show();
    ask();
  }

  /** Press and hold, as Approve. */
  function holdClose(form_, c, ready) {
    const key = "close " + form_.item + " " + c.digest;
    const again = armed && armed.key === key;
    const node = button("btn hold wide" + (hold && hold.key === key ? " on" : ""), (e) => {
      if (e.detail !== 0 || hold) return; // a tap or a click does nothing: the finger has to stay
      if (armed && armed.key === key) {
        disarm();
        sendClose(form_.item);
        return;
      }
      disarm();
      armed = { key, timer: setTimeout(() => { armed = null; show(); }, ARM_MS) };
      show();
    }, mute(el("i", "")), el("span", "", again ? "Press again to close" : "Hold to close this alert"));
    const described = { "aria-describedby": "closehow" };
    return keyed("hold " + key, set(node, ready ? described : { ...described, disabled: "" }));
  }

  /** What stands below the reading of an open alert, for a person who may close it. */
  function closePart(one) {
    const form_ = one.close;
    if (!form_) {
      // closed or changed since: what was said of the press stays on the page of its alert
      const c = closes.get(one.id);
      return c && c.said ? keyed("closed " + one.id, set(el("div", c.cls, c.said), { role: "status" })) : null;
    }
    const c = closeOf(form_);
    const told_ = c.said ? keyed("closed " + one.id, set(el("div", c.cls, c.said), { role: "status" })) : null;
    if (c.phase === "done" && c.ok) return told_; // the list is read again soon: no second press
    const wait = c.since !== null && performance.now() - c.since < READ_MS;
    const choices = form_.reasons.map((r) => keyed("reason " + r.value, set(
      button("card opt" + (c.reason === r.value ? " on" : ""), () => {
        c.reason = r.value;
        release();
        disarm();
        show();
      }, el("div", "t", r.said)), { role: "radio", "aria-checked": String(c.reason === r.value) })));
    const box = set(el("textarea", "answer"), { id: "closenote", maxlength: String(form_.note_max), rows: "3" });
    box.value = c.note;
    return keyed("close " + one.id, el("div", "",
      keyed("pick", heading(CLOSE_WORDS)), keyed("what", el("p", "m", form_.what)), choices,
      keyed("label", set(el("label", "m", "A note, if you want one. Never write a password here."), { for: "closenote" })),
      keyed("note " + one.id, box),
      holdClose(form_, c, Boolean(c.reason) && c.phase !== "sending" && !wait),
      keyed("closehow", set(el("p", "m", "Press and hold. With a keyboard or a screen reader, press twice within 5 seconds."), { id: "closehow" })),
      told_));
  }

  /** The way from a list to the alert's own page, where it is closed. */
  const closeLink = (reading_) => way(address("/app/reading", reading_), "btn", CLOSE_WORDS);

  // ---------------------------------------------------------------- send an agent
  const DISPATCH = "/item/dispatch";
  const MAX_NOTE = 500;
  let asked = null; // the confirm step: { url, note, fresh, shown }; a GET never opens it, only a press
  const dispatched = new Map(); // address of a reading's data -> { phase, said, lost }: one press

  /** The name of one press on a card: what its form names, a card or a source. */
  const cardKey = (ask) => "card " + ask;

  /** Open the confirm step, from a card or a page.  `key`: the address of a reading's data, or
   *  cardKey() of what the form names. */
  function askAgent(key) {
    asked = { url: key, note: "", fresh: false };
  }

  /** What the button to the confirm step says. */
  const sendWords = (send) => (send.ask.after ? "Send an agent again" : "Send an agent");

  /** The button of a card: the confirm step opens on the card's own page. */
  function askButton(item) {
    const key = item.reading ? readingData(item.reading.source, item.reading.item) : cardKey(item.send.ask.item);
    return button("btn", () => {
      askAgent(key);
      asked.fresh = true;
      go(inApp(item));
    }, sendWords(item.send));
  }

  const whyNone = (why) => (why ? el("p", "m", why) : null);

  const readRequest = (send, cls) => (send.request
    ? way(address("/app/requests", { request: send.request }), cls, "Read its request") : null);

  /** One POST, never a second one: what became of it is read from the hub afterwards. */
  async function sendAgent(url, send) {
    const step = send.ask;
    const note = asked.note.slice(0, MAX_NOTE);
    const sent = { phase: "sending", said: "", lost: false, after: step.after };
    dispatched.set(url, sent);
    asked = null;
    discard();
    show();
    let status = 0;
    try {
      await patient(async (signal) => {
        const fields = { token: step.token, item: step.item, occurrence: step.occurrence };
        if (step.after) fields.after = step.after; // a second send: the run it follows
        const answer = await write(DISPATCH, { ...fields, note }, signal);
        status = answer.type === "opaqueredirect" ? 401 : answer.status;
        if (status === 401) return;
        const text = await answer.text();
        let doc = null;
        try {
          doc = JSON.parse(text);
        } catch (err) {
          /* a refusal is plain text */
        }
        if (status === 200 && doc && typeof doc.said === "string") {
          sent.said = doc.ok === true ? "" : doc.said; // a send that worked is said by the reading
          // who is on it makes another card of it: stay with what was sent
          const here = place();
          if (doc.card && here.name === "group" && doc.card !== here.id) {
            history.replaceState(history.state, "", address("/app/group", { card: doc.card }));
          }
        } else if (status === 405) { // the sender is gone, or the hub sends no agent any more
          sent.said = "The service that sends agents did not answer, nothing was sent.";
        } else if (status >= 400 && status < 500) {
          const line = text.trim().split("\n")[0].replace(/^refused: /, "").slice(0, 200).replace(/\.$/, "");
          sent.said = "Nothing was sent: " + (line && !line.startsWith("<") ? line : "no reason was given") + ".";
        } else sent.lost = true;
      });
    } catch (err) {
      sent.lost = true;
    }
    if (status === 401) {
      dispatched.delete(url);
      barred("out", 401);
      return;
    }
    sent.phase = "done";
    discard();
    held.delete(url); // what is recorded is read anew before anything is said of it
    held.delete(HOME);
    show();
    ask();
  }

  /** What became of a press.  After a lost answer: what the lab has recorded, read since. */
  function pressed(url, send) {
    const sent = dispatched.get(url);
    if (!sent || sent.phase !== "done") return null;
    // after a second send, the end of the first one that still stands there is nothing new
    const recorded = send && send.state !== "offer"
      && !(sent.after && send.state !== "unsure" && send.ask && send.ask.after === sent.after);
    const said = sent.lost ? "The answer was lost. " + (recorded ? "What the lab has recorded is below."
      : "The lab has nothing recorded for this. Asking again does not make a second job.") : sent.said;
    return said ? keyed("pressed", set(el("div", "say", said), { role: "status" })) : null;
  }

  const sentBox = (send) => (send && send.said
    ? el("div", send.state === "working" || send.state === "solved" ? "say g" : "say", el("b", "", send.said)) : null);

  /** What the sent agent found: the hub's words, then the agent's own, which are text and nothing else. */
  function foundBox(found, now) {
    if (!found) return null;
    const head = el("b", "", "What it found");
    if (!found.title) return el("div", "card", head, el("p", "m", found.said));
    return keyed("found " + found.run, el("div", "card", head, el("p", "", found.title),
      el("p", "m", "Written " + stamp(found.written, now) + ". " + found.said),
      el("details", "fold", el("summary", "", "The whole answer"), found.text ? el("pre", "own", found.text) : null,
        el("p", "m", "From the run that this send started: ", el("code", "", found.run)))));
  }

  /** The confirm step as a page of its own. */
  function confirmPage(back, url, one) {
    if (!asked.shown) {
      asked.shown = clocks();
      setTimeout(show, TAP_MS);
    }
    const early = ageOf({ at: asked.shown }) < TAP_MS; // the button stands where the last one stood
    const note = set(el("input", ""), { id: "agentnote", type: "text", maxlength: String(MAX_NOTE) });
    note.value = asked.note;
    note.addEventListener("input", () => {
      if (asked) asked.note = note.value;
    });
    const sendIt = button("btn pri", () => sendAgent(url, one.send), "Send " + one.send.agent);
    return {
      title: sendWords(one.send), tab: back, back,
      main: [el("h2", "t top", one.name), whyNone(one.all),
        one.send.ask.after ? el("p", "", one.send.said) : null, el("h2", "", "Who goes"),
        el("div", "card", el("b", "", one.send.agent), el("p", "m", "The hub picks the agent that knows this part.")),
        el("h2", "", "What it may do"), el("p", "", one.send.ask.confirm),
        set(el("label", "", "Anything it should know? You can leave it empty."), { for: "agentnote" }),
        keyed("agentnote " + url, note)],
      bar: el("div", "btns", button("btn", () => {
        asked = null;
        show();
      }, "Cancel"), early ? set(sendIt, { disabled: "" }) : sendIt),
    };
  }

  function card(item, now) {
    const send = item.send;
    const kids = [
      tag(item.tag, item.state), el("div", "t", item.title), el("p", "", item.sentence),
      item.do && el("p", "do", el("b", "", "What to do: "), item.do),
      item.who && el("p", "do", el("b", "", "Who: "), item.who),
      send && send.said && el("p", "do", el("b", "", oneLine(send.said))),
      whyNone(item.send_why),
      item.trend_said && el("p", "m", "Trend: ", item.trend_said, "."),
      el("p", "m", joined(item.when, lastRead(item.last_read, now))),
    ];
    const acts = [
      item.dismiss && tapButton("btn", "Dismiss",
        () => press(DISMISS, { ...item.dismiss, how: "worse", back: "home" }, HOME, goneFrom(item.id))),
      send && send.ask && askButton(item),
      send && readRequest(send, "btn"),
      item.closable && closeLink(item.reading),
    ].filter(Boolean);
    const buttons = acts.length ? el("div", "btns", acts) : null; // a link holds no button: they stand beside it
    const to = inApp(item);
    if (!to) return keyed(item.id, el("div", "card", kids, item.links.map((l) => out(l.href, "lnk", l.said)), buttons));
    if (!buttons) return keyed(item.id, add(way(to, "card"), kids));
    return keyed(item.id, el("div", "card", add(way(to, "tap"), kids), buttons));
  }

  // ---------------------------------------------------------------- dismiss and undo
  let marking = false; // one press at a time
  let choosing = ""; // the reading whose three choices are open
  let chosen = "worse";
  let justGone = ""; // the card this person dismissed last: Undo stands where it was
  let heard = null; // { at, said } what became of a press that did not simply work

  const tapButton = (cls, words, act) => set(button(cls, act, words), marking ? { disabled: "" } : {});

  /** Whether the home page's answer lists this card as dismissed. */
  const goneFrom = (id) => (doc) => (doc.dismissed || []).some((d) => d.id === id);

  async function postMark(url, fields) {
    try {
      return await patient(async (signal) => {
        const answer = await (url === UNDO ? write(UNDO, fields, signal) : write(DISMISS, fields, signal));
        const status = answer.status;
        if (answer.type === "opaqueredirect" || status === 401) return { out: true };
        const text = await answer.text();
        if (status === 200) {
          try {
            if (JSON.parse(text).ok === true) return { ok: true };
          } catch (err) {
            return { status }; // not the hub's answer: nothing is known
          }
        }
        if (text.startsWith("refused: ")) return { refused: text.slice("refused: ".length).trim(), status };
        return { status };
      });
    } catch (err) {
      return { status: 0 };
    }
  }

  /** One press, then what the hub records: the answer of the press alone is never believed, and it
   *  is never sent again by itself.  `data`: the answer that shows it; `dismissed`: whether that
   *  answer lists the thing as dismissed. */
  async function press(url, fields, data, dismissed) {
    if (marking) return;
    marking = true;
    heard = null;
    const at = spot();
    show();
    const answer = await postMark(url, fields);
    if (answer.out) {
      marking = false;
      barred("out", 401);
      return;
    }
    discard();
    let got;
    try {
      got = await patient((signal) => read(data, signal));
    } catch (err) {
      got = { stop: "away" };
    }
    marking = false;
    if (got.stop === "out" || got.stop === "denied") {
      barred(got.stop, got.status);
      return;
    }
    if (!got.stop) held.set(data, got);
    const gone = got.stop ? null : dismissed(got.doc);
    const recorded = gone === null ? "Whether it is recorded could not be read. Look again later."
      : gone ? "It is recorded as dismissed." : "No dismissal is recorded: it is on your list.";
    choosing = "";
    justGone = url === DISMISS && gone ? fields.item : "";
    if (answer.refused) {
      heard = { at, said: "The hub refused it (HTTP " + answer.status + "): " + answer.refused.replace(/\.$/, "") + ". " + recorded };
    } else if (!answer.ok) heard = { at, said: "The lab did not answer. " + recorded };
    show();
    ask();
  }

  const undoButton = (undo, data, dismissed) => tapButton("btn small", "Undo",
    () => press(UNDO, { ...undo, back: data === HOME ? "home" : "reading" }, data, dismissed));

  /** The line where a card was: what was done, and Undo. */
  function goneLine(doc) {
    const gone = (doc.dismissed || []).find((d) => d.id === justGone);
    return gone ? keyed("gone " + gone.id, set(el("div", "gone", el("span", "", el("b", "", gone.title + ": "), gone.said),
      undoButton(gone.undo, HOME, goneFrom(gone.id))), { role: "status" })) : null;
  }

  function dismissedList(doc) {
    const list = doc.dismissed || [];
    if (!list.length) return null;
    return [heading("Dismissed", list.length), list.map((d) => keyed("dismissed " + d.id, el("div", "card", tag(d.tag, d.state),
      d.reading ? way(address("/app/reading", d.reading), "lnk", d.title) : el("div", "t", d.title),
      el("p", "m", "Still " + d.colour + ". " + d.said), undoButton(d.undo, HOME, goneFrom(d.id)))))];
  }

  /** Dismiss on the page of one reading: the two choices, or what is dismissed and Undo. */
  function dismissPart(one, data) {
    const there = (doc) => (doc.readings || []).some((r) => r.id === one.id && r.dismissed);
    if (one.dismissed) {
      return set(el("div", "gone", el("span", "", one.dismissed.said), undoButton(one.dismissed.undo, data, there)), { role: "status" });
    }
    if (!one.dismiss) return null;
    if (choosing !== one.id) {
      return tapButton("btn wide", "Dismiss", () => {
        choosing = one.id;
        chosen = "worse";
        show();
      });
    }
    const colour = { fail: "red", stale: "red", warn: "yellow" }[one.state] || "grey";
    return el("div", "card", el("div", "t", "Dismiss"),
      el("p", "m", "It stays " + colour + " everywhere else. This takes it off your list and, unless somebody else still wants them, stops its messages."),
      set(el("div", "pick", CHOICES.map(([how, words]) => set(button("btn wide", () => {
        chosen = how;
        show();
      }, words), { "aria-pressed": String(chosen === how) }))), { role: "group", "aria-label": "For how long" }),
      el("div", "btns", tapButton("btn", "Cancel", () => {
        choosing = "";
        show();
      }), tapButton("btn pri", "Dismiss", () => press(DISMISS, { ...one.dismiss, how: chosen, back: "reading" }, data, there))));
  }

  function lane({ id, title, count, calm, items }, now) {
    if (!count && !calm) return null;
    const more = count - items.length;
    const list = id === "now" ? items.map((i) => card(i, now)) : rows(items.map((i) => {
      const send = i.send;
      const line = row(onward(i), i.title, joined(send && send.said ? send.said : i.who ? "Who: " + i.who : i.sentence, i.when),
        tag(i.tag, i.state));
      // a link holds no button: it stands below the line, and so does why there is none
      const ask_ = send && send.ask ? askButton(i) : null;
      const close_ = i.closable ? closeLink(i.reading) : null;
      const below = ask_ || close_ ? el("div", "btns", ask_, close_) : whyNone(i.send_why);
      return keyed(i.id, below ? el("div", "rowed", line, below) : line);
    }));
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

  /** A card of the daily brief.  One that has alerts opens in place, and stays open over a new answer. */
  function briefCard(c) {
    const head = [c.tag ? tag(c.tag, c.look) : null, el("div", "t", c.title), c.also ? el("p", "m", c.also) : null,
      c.said ? el("p", "", c.said) : null, c.meta ? el("p", "m", c.meta) : null];
    const o = c.opens;
    if (!o) return el("div", "card", head);
    return keyed("brief " + o.id, el("details", "card bc", el("summary", "", head),
      el("div", "als", o.alerts.map((a) => el("div", "al", el("p", "m", a.where), a.title ? el("p", "", a.title) : null)),
        o.more ? el("p", "m", o.more) : null, el("p", "m", o.rule))));
  }

  const RISK_CLASS = Object.fromEntries(RISKS.map((r) => [r, r]));
  // a hub that was put back to an older version sends no `broker`
  const byBroker = (r) => Boolean(r.broker) && r.broker.risk_by === "broker"; // else the filer's own word, or nobody's
  // the requester wrote the kind, and it stands among the hub's own tags
  const kindWords = (kind) => (/^[\w.-]+$/.test(kind) ? kind : "type: " + kind);
  const requestTags = (r) => el("div", "tags",
    el("span", "tag " + from(RISK_CLASS, r.risk === "low" && !byBroker(r) ? "" : r.risk, ""), // the filer's own low is no green
      r.risk === "unrated" ? "risk unrated" : r.risk + " risk, " + (byBroker(r) ? "by the broker" : "the filer's own word")),
    el("span", "tag " + from(VERDICTS, r.verdict.look, ""), r.verdict.said),
    r.grounding && r.grounding.outcome !== "none"
      ? el("span", "tag " + from(GROUNDINGS, r.grounding.outcome, "amber"), r.grounding.said) : null,
    el("span", "tag", oneLine(kindWords(r.kind))));

  /** What the broker recorded when the request was filed: a box of its own, outside the request's text. */
  const brokerSays = (b) => (!b || b.state === "not_judged" ? null : el("div", "card", el("p", "", b.said),
    b.reasons.length ? el("p", "m", "Why: " + b.reasons.map(oneLine).join("; ") + ".") : null,
    b.risk_by !== "request" && b.claimed_risk ? el("p", "m", "The request calls itself: " + b.claimed_risk) : null));

  /** One line of the proposal form: small label, value below, highlighted when left out or unknown. */
  const formLine = (row) => el("div", "afrow",
    el("span", "m afl", oneLine(String(row.label || ""))),
    el("div", row.missing ? "afv afnf" : "afv", oneLine(String(row.value || ""))));

  /** The proposal form above the proposal's text: what the agent said about what it asks.
   *  Only shows: touches nothing of what is sent or when Approve opens. */
  function formBox(f) {
    if (!f || typeof f !== "object") return null;
    if (typeof f.note === "string") return el("p", "m afnote", f.note);
    const lines = Array.isArray(f.lines) ? f.lines : [];
    const touch = Array.isArray(f.touch) ? f.touch : [];
    const more = Array.isArray(f.more) ? f.more : [];
    const missing = typeof f.missing === "string" && f.missing ? el("p", "afnf afmiss", f.missing) : null;
    const moreMissing = typeof f.more_missing === "string" && f.more_missing ? f.more_missing : "";
    const chips = touch.length ? el("div", "aftouch", touch.map((c) => el("span",
      c.yes ? "aftc yes" : "aftc", oneLine(String(c.label || "")), ": ",
      el("b", c.missing ? "afnf" : "", oneLine(String(c.value || "")))))) : null;
    const rest = more.length || moreMissing ? keyed("form-more", el("details", "fold afmore",
      el("summary", "", "more", moreMissing ? [" \u00b7 ", el("span", "afnf", moreMissing)] : null),
      more.map(formLine))) : null;
    if (!lines.length && !chips && !missing && !rest) return null;
    return el("section", "card apform", lines.map(formLine), chips, missing, rest);
  }

  // how the hub's sentence of a standing approval ends; the view's own line says it on the phone
  const TO_APPLY = / - waiting for the bridge to apply it\.$/;

  /** What was decided about a request: the hub's sentence, and why a part of it is not known. */
  const decision = (made) => (made
    ? el("div", from(DECIDED, made.kind, "say"),
      [made.kind === "approved" ? made.said.replace(TO_APPLY, ".") : made.said, made.why].filter(Boolean).join(" ")) : null);

  /** What the home page says when it says nothing else: why, in the hub's words. */
  const homeWhy = (entry) => (entry.doc.why ? unmeasured(entry.doc.why) : null);

  /** The notes that wait are decided on the website: one line says how many, and leads there. */
  const notesLine = (doc) => (doc.notes_said ? el("div", "say", out("/approvals", "lnk", doc.notes_said)) : null);

  // ---------------------------------------------------------------- the views
  /** One waiting request of the list.  Its words lead to the request; a person who may decide it
   *  has the buttons of its own view below them. */
  function requestCard(r, entry, now) {
    const f = cards.get(r.id);
    const sent = f && sends.get(r.id);
    const at = address("/app/requests", { request: r.id });
    // what is asked, in the hub's own line: never left to the filer's title
    const does = (r.action || "no action") + " \u00b7 " + (r.target || "no target");
    const words = way(at, "tap",
      el("span", "m", oneLine(joined(r.agent, r.created && "asked " + stamp(r.created, now)))),
      set(el("div", "t", oneLine(r.title)), { id: "t-" + r.id }),
      r.summary ? el("p", "m", r.summary) : null, el("p", "m", el("code", "", oneLine(does))), requestTags(r));
    const sending = sent && inFlight(r.id) && sent.text !== undefined && !doubted;
    const record = sent && sent.phase === "done" ? sent.record : null;
    return keyed(r.id, el("div", "card req", words, r.more ? way(at, "lnk", "Read all of it") : null,
      f ? [changedNote(r, f), told(sent, "told " + r.id), record ? decision(record) : null,
        sending ? keyed("sending " + r.id, el("pre", "sending", sent.text)) : null,
        decideBar(f, r, entry)] : null));
  }

  // Each gives { title, main, wait?, age?, back?, tab?, bar?, there? }.  `wait`: there is no answer
  // yet; `there`: a request's text, whole, as it would be approved.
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
      // with questions, the hub's sum and its words for both
      const both = "decide" in doc;
      const sum = both ? doc.decide : n;
      const lines = !both ? words : [doc.decide_said, doc.decide_parts ? el("em", "", doc.decide_parts) : null,
        read ? el("em", "", read) : null];
      const hero = !has("requests") ? null : way("/app/requests", "hero" + (sum === null ? " dead" : sum || doc.notes ? "" : " calm"),
        el("strong", "", sum === null ? "?" : sum), " ", el("span", "", lines), chevron());
      return { ...page, age: newest(doc.sources, now), main: [hero, notesLine(doc),
        doc.dismissed_why ? el("div", "say", doc.dismissed_why) : null, goneLine(doc),
        doc.lanes.map((l) => lane(l, now)), dismissedList(doc)] };
    },

    requests() {
      const page = { title: "Decide", tab: "/app/requests" };
      const entry = held.get(REQUESTS);
      if (!entry) return { ...page, wait: true, main: waitForIt() };
      const { doc, now } = entry;
      const asks = questionList();
      // where there are questions, the requests stand under a heading of their own
      const titled = (count) => (asks ? keyed("requests", heading("Requests", count)) : null);
      if (!doc.requests) {
        return { ...page, main: [asks, titled("?"), unmeasured(doc.why, doc.last_read && "The approvals service last answered at " + stamp(doc.last_read, now) + ".")] };
      }
      const open = doc.requests.filter((r) => r.approval_state !== "valid");
      const armed = doc.requests.filter((r) => r.approval_state === "valid");
      const count = (k) => open.filter((r) => r.risk === k).length;
      const kinds = [...RISKS, "unrated"].filter(count);
      if (!kinds.includes(risk)) risk = "all";
      const chip = (k, label, n) => keyed(k, set(button("", () => { risk = k; show(); }, label + " " + n), { "aria-pressed": String(risk === k) }));
      const chips = set(el("div", "chips", chip("all", "All", open.length), kinds.map((k) => chip(k, k, count(k)))), { role: "group", "aria-label": "Filter by risk" });
      // a card whose press has no known end, or has just been recorded, stays where it stood
      const stand = [...open];
      for (const f of cards.values()) {
        if (!stand.some((r) => r.id === f.id)) stand.splice(f.at || 0, 0, f.before);
      }
      stand.forEach((r, n) => { if (cards.has(r.id)) cards.get(r.id).at = n; });
      const list = stand.filter((r) => risk === "all" || r.risk === risk).map((r) => requestCard(r, entry, now));
      const waits = (r) => keyed(r.id, row(way(address("/app/requests", { request: r.id })), oneLine(r.title), oneLine(r.agent)));
      const unread = doc.unread ? el("div", "say", doc.unread === 1 ? "One request" : doc.unread + " requests",
        " could not be read; look at the hub's page. ", out("/approvals", "lnk", "The hub's page")) : null;
      return {
        ...page, age: lastRead(doc.last_read, now), main: [
          asks, titled(open.length), notesLine(doc), unread, open.length > 1 ? chips : null,
          list.length ? list : unread ? null : el("div", "card", el("div", "t", doc.notes || asks ? "No request waits for a decision" : "Nothing waits for a decision"), el("p", "m", "New requests show up here.")),
          cards.size ? holdHow() : null,
          armed.length ? [heading("Approved, waiting to run", armed.length), rows(armed.map(waits))] : null],
      };
    },

    request(here) {
      const page = { title: "Request", tab: "/app/requests", back: "/app/requests" };
      const entry = held.get(requestData(here.id));
      if (!entry) return { ...page, wait: true, main: waitForIt() };
      const { doc, status, now } = entry;
      const r = doc.request;
      const sent = sends.get(here.id);
      const unsure = sent && sent.phase === "unknown" ? unsureBar(here.id) : null;
      if (!r && status !== 404) return { ...page, main: unmeasured(doc.why), bar: unsure };
      if (!r) {
        const became = doc.became;
        return {
          ...page, main: [decision(became), el("div", "card", el("p", "", doc.why)),
            way("/app/requests", "btn wide", "All requests")], bar: unsure,
        };
      }
      const bar = decideBar(form, r, entry);
      if (inFlight(here.id) && sent.text !== undefined && !doubted) { // no box while it goes out
        return { ...page, bar, main: [el("h2", "t top", "Sending this text"), keyed("sending " + r.id, el("pre", "sending", sent.text))] };
      }
      if (form.mode === "edit" && r.can_decide && canEdit(r)) {
        const d = draftOf(r.id, r.digest);
        // every other text goes out with the change: it stands here as on the request's own view
        const further = [noteLines(r), alsoPart(r), otherTexts(r),
          exactTexts(r).filter((x) => x.label !== "Exact text").map(exactFold)];
        const boxless = unnamed();
        return {
          ...page, title: "Edit, then approve", bar, there: !boxless, main: boxless ? further : [
            changedNote(r), el("p", "m gap", "You approve exactly the text in this box. The agent sees that you changed it."),
            set(el("label", "", "Proposal text"), { for: "edit" }),
            field(form, "textarea", "edit", d.edit === null ? r.proposal_text : d.edit, { rows: "14", spellcheck: "false" }),
            unseen(d.edit === null ? r.proposal_text : d.edit), further],
        };
      }
      const list = held.get(REQUESTS);
      const checked = (list && list.doc.last_read) || doc.last_read;
      const approved = r.approval && r.approval.kind === "approved";
      const verdict = from(VERDICTS, r.verdict.look, "none");
      // a value of the request, as the page writes it: a tab marked, the blanks standing
      const fact = (word, text) => (text ? [el("dt", "", word), el("dd", "", el("code", "", oneLine(text)))] : null);
      // what a program asks for; of a proposal it says only how the hub files it
      const does = [fact("Action", r.action), fact("Target", r.target)];
      const filed = r.files_a_text;
      const title = el("h2", "t top", oneLine(r.title));
      return {
        ...page, bar, there: true,
        main: [
          changedNote(r),
          approved ? el("p", "st waits", "Waiting for the lab to apply it") : null,
          el("p", "m", oneLine(joined(r.agent, r.created && "asked " + stamp(r.created, now)))), title,
          r.summary ? el("p", "", r.summary) : null, requestTags(r), noteLines(r),
          // for one who gets no button the reason stands here
          lacking(r) && !bar ? el("div", "say", whyNot(r)) : null,
          decision(r.approval),
          r.note ? el("div", "say", r.note) : null,
          el("section", "rev " + verdict,
            r.review_html ? [el("h3", "", `The ${r.reviewer} says: `, r.verdict.said), rendered(r, "review_html")]
              : el("h3", "up", r.grounding.said)),
          formBox(r.form),
          r.text_param ? el("p", "m", "the proposal is the ", named(r.text_param)) : null,
          r.proposal_html ? rendered(r, "proposal_html") : null,
          alsoPart(r),
          otherTexts(r),
          r.params_text ? el("pre", "", r.params_text) : null,
          exactTexts(r).map(exactFold),
          brokerSays(r.broker),
          el("div", "card", el("dl", "", fact("Asked by", r.agent), r.actor !== r.agent && fact("Sent by", r.actor),
            filed ? null : does, checked && fact("Last read", stamp(checked, now)))),
          keyed("end", el("div", "end")),
          el("details", "fold", el("summary", "", "Technical text"),
            el("dl", "", filed ? does : null, r.file ? [el("dt", "", "File"), el("dd", "", el("code", "", r.file))] : null,
              el("dt", "", "Text id"), el("dd", "", el("code", "", r.digest)))),
          out(address("/approvals", { request: r.id }), "lnk", "Full page"),
        ],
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

    projects() {
      const page = { title: "Projects", tab: "/app/projects" };
      const entry = held.get(PROJECTS);
      if (!entry) return { ...page, wait: true, main: waitForIt() };
      const { doc, now } = entry;
      const late = doc.stale ? el("div", "say r", doc.stale) : null;
      if (!doc.projects) return { ...page, main: [late, unmeasured(doc.why)] };
      const undecided = (doc.decisions || []).filter((d) => d.open);
      const all = [...doc.projects, ...doc.tasks, ...undecided];
      const keeps = {
        all: () => true, turn: (x) => ((x.waits_on === "operator" || x.questions) && x.held !== "parked") || x.status === "proposed",
        rest: (x) => Boolean(x.not_moving), decisions: (x) => undecided.includes(x),
      };
      const labels = { all: "All", turn: TURNS.operator(doc)[0].slice(2), rest: "Not moving", decisions: "Decisions" };
      if (!doc.decisions && !doc.decisions_why) delete labels.decisions; // this hub is given no list of them
      if (!Object.hasOwn(labels, work)) work = "all";
      // where decisions count and could not be read, what was counted is the least there is
      const short = (k) => doc.decisions_why && k !== "rest";
      const count = (k) => (k === "decisions" && short(k) ? "?" : all.filter(keeps[k]).length + (short(k) ? "+" : ""));
      const chip = (k) => keyed(k, set(button("", () => { work = k; show(); }, labels[k] + " " + count(k)), { "aria-pressed": String(work === k) }));
      const projects = doc.projects.filter(keeps[work]);
      const tasks = doc.tasks.filter(keeps[work]);
      const decisions = undecided.filter(keeps[work]);
      const unread = short(work);
      const unsaid = work === "turn" ? [...doc.projects, ...doc.tasks].filter((x) => x.held !== "parked" && x.next !== null && !x.waits_on && !x.questions).length : 0;
      const past = doc.decisions && work === "decisions" ? doc.decisions.length - undecided.length : 0;
      return {
        ...page, age: doc.last_read && "copied " + stamp(doc.last_read, now), main: [
          late, set(el("div", "chips", Object.keys(labels).map(chip)), { role: "group", "aria-label": "Filter the work" }),
          unread ? el("div", "say r", el("b", "", "The decisions could not be read: "), doc.decisions_why) : null,
          questionsLost(doc),
          unsaid ? el("div", "say", unsaid + (unsaid === 1 ? " other card does" : " other cards do") + " not say whose turn it is. They are under All.") : null,
          projects.length ? [heading("Projects", projects.length), projects.map((p) => keyed(p.id, way(address("/app/projects", { project: p.id }), "card",
            el("div", "two", whose(p, doc), el("span", "m", joined(p.held === "blocked" && "blocked", moved(p)))), el("div", "t", oneLine(p.short)), ...progress(p.done, p.total, "steps done"),
            p.questions ? el("p", "", el("b", "", "Question: "), oneLine(questionOf(doc, p.questions[0]).ask))
              : p.next ? el("p", "", el("b", "", "Next: "), oneLine(p.steps[p.next - 1].short)) : null,
            p.no_question && !p.questions ? el("p", "m", NO_QUESTION) : null)))] : null,
          tasks.length ? [heading("Single tasks", tasks.length), rows(tasks.map((t) => keyed(t.id, row(t.questions ? way(questionAt(t.questions[0]), "") : out(t.href), oneLine(t.short),
            joined(whoseWords(t, doc), t.questions && "Question: " + oneLine(questionOf(doc, t.questions[0]).ask), t.no_question && NO_QUESTION,
              t.waits_for, t.held === "blocked" && "blocked", t.priority && t.priority + " priority")))))] : null,
          decisions.length ? [heading("Decisions", decisions.length), decisionRows(decisions, doc)] : null,
          past ? el("p", "m gap", past + (past === 1 ? " other is" : " others are") + " built, need nothing built, or were replaced or turned down.") : null,
          projects.length || tasks.length || decisions.length || unread ? null : el("div", "card", el("div", "t", all.length ? "Nothing here" : "No unfinished work on the board")),
          el("p", "m gap", "A copy of the lab's list; this app changes nothing in it."),
          out("/kanban?status=done", "lnk", "Finished work, on the website")],
      };
    },

    project(here) {
      const page = { title: "Project", tab: "/app/projects", back: "/app/projects" };
      const entry = held.get(PROJECTS);
      if (!entry) return { ...page, wait: true, main: waitForIt() };
      const { doc, now } = entry;
      const late = doc.stale ? el("div", "say r", doc.stale) : null;
      if (!doc.projects) return { ...page, main: [late, unmeasured(doc.why)] };
      const p = doc.projects.find((x) => x.id === here.id);
      if (!p) {
        return { ...page, main: [late, el("div", "card", el("div", "t", "Not on the list of unfinished projects"),
          el("p", "m", "It may be finished, or have another id now.")), way("/app/projects", "btn wide", "All projects")] };
      }
      const done = p.steps.filter((s) => s.done);
      const open = p.steps.filter((s) => !s.done);
      const rests = (doc.decisions || []).filter((d) => p.decisions.includes(d.number));
      const step = (s) => keyed(s.n, el("li", s.done ? "dn" : s.n === p.next ? "nx" : "", el("span", "", oneLine(s.short)),
        el("span", "m", s.done ? "Done" + (s.date ? " " + s.date : "") : s.question ? "A question waits"
          : joined(s.n === p.next ? "Next" : "Later", s.no_question && NO_QUESTION))));
      return {
        ...page, age: doc.last_read && "copied " + stamp(doc.last_read, now), main: [
          late, whose(p, doc), el("h2", "t top", oneLine(p.short)), p.title ? el("p", "m", oneLine(p.title)) : null,
          el("div", "card", progress(p.done, p.total, "steps done"), el("p", "m", joined(p.held === "blocked" && "blocked", moved(p)))),
          p.waits_for ? el("div", "say", el("b", "", "Waits for: "), oneLine(p.waits_for)) : null,
          (p.questions || []).map((id) => questionCard(questionOf(doc, id))), questionsLost(doc),
          open.length ? [heading("Still to do", open.length), el("ol", "steps", open.map(step))] : null,
          done.length ? el("details", "fold", el("summary", "", "Done (" + done.length + ")"), el("ol", "steps", done.map(step))) : null,
          rests.length ? [heading("Decisions it names", rests.length), decisionRows(rests, doc)] : null,
          p.decisions.length && doc.decisions_why ? [heading("Decisions it names", p.decisions.length), unmeasured(doc.decisions_why)] : null,
          rows(row(out(p.href), "The full card", "Notes and results of every step, on the website"))],
      };
    },

    question(here) {
      const at = has("requests") ? "/app/requests" : "/app/projects";
      const page = { title: "Question", tab: at, back: at };
      const entry = held.get(PROJECTS);
      if (!entry) return { ...page, wait: true, main: waitForIt() };
      const { doc, now } = entry;
      const late = doc.stale ? el("div", "say r", doc.stale) : null;
      if (!doc.questions) return { ...page, main: [late, unmeasured(doc.questions_why || doc.why || "This hub is given no questions.")] };
      const q = questionOf(doc, here.id);
      if (!q.ask) {
        const told_ = asks.get(here.id); // what became of this person's press is still to be said
        return { ...page, main: [late,
          told_ && told_.said ? keyed("told", set(el("div", told_.cls, told_.said), { role: "status" })) : null,
          el("div", "card", el("div", "t", "Not on the list of open questions"),
          el("p", "m", "It may be answered or withdrawn.")), way(at, "btn wide", "Back to the list")] };
      }
      const answering = doc.answering === true;
      return {
        ...page, age: doc.last_read && "copied " + stamp(doc.last_read, now), main: [
          late, el("p", "m", joined(aboutWords(q), sinceWords(q), q.kind_said)), el("h2", "t top", oneLine(q.ask)),
          q.partly_unread ? el("div", "say r", "Part of this question could not be read.") : null,
          q.why ? el("p", "", q.why) : null,
          q.facts.length ? el("div", "card", el("dl", "", q.facts.map(([name, value]) => [el("dt", "", oneLine(name)), el("dd", "", el("code", "", oneLine(value)))]))) : null,
          q.holds ? el("p", "gap", el("b", "", "Waits for it: "), q.holds) : null,
          q.how.length ? [heading("How to do it"), el("ol", "steps", q.how.map((said, n) => keyed(n, el("li", "", el("span", "", said)))))] : null,
          answering ? answerPart(q, now) : [optionCards(q), el("div", "say", doc.answering === false
            ? "The answers cannot be read just now." : "Answering here comes later. For now, answer in the chat.")]],
      };
    },

    decision(here) {
      const page = { title: "Decision", tab: "/app/projects", back: "/app/projects" };
      const entry = held.get(PROJECTS);
      if (!entry) return { ...page, wait: true, main: waitForIt() };
      const { doc, now } = entry;
      const late = doc.stale ? el("div", "say r", doc.stale) : null;
      if (!doc.decisions) return { ...page, main: [late, unmeasured(doc.decisions_why || doc.why || "This hub is given no list of decisions.")] };
      const d = doc.decisions.find((x) => x.id === here.id);
      if (!d) {
        return { ...page, main: [late, el("div", "card", el("div", "t", "Not on the list of decisions"),
          el("p", "m", "It may have another number now, or its review may have ended.")), way("/app/projects", "btn wide", "All projects")] };
      }
      const named = (doc.projects || []).filter((p) => p.decisions.includes(d.number));
      return {
        ...page, age: doc.last_read && "copied " + stamp(doc.last_read, now), main: [
          late, tag(...buildOf(d, doc)), el("h2", "t top", oneLine(d.title)),
          el("p", "m", joined("Decision " + d.number, d.status && d.status + (d.date ? " " + d.date : ""), d.pull_request && "in review, not in the lab's files yet")),
          d.summary ? el("p", "gap", oneLine(d.summary)) : null,
          d.build_total ? el("div", "card", progress(d.build_done, d.build_total, "parts built"), d.build_as_of ? el("p", "m", "counted " + d.build_as_of) : null) : null,
          d.status_text ? el("p", "m gap", "Its page says: " + oneLine(d.status_text)) : null,
          named.length ? [heading("Projects that name it", named.length), rows(named.map((p) => keyed(p.id, row(way(address("/app/projects", { project: p.id })), oneLine(p.short), whoseWords(p, doc)))))] : null,
          doc.projects ? null : [heading("Projects that name it"), unmeasured(doc.why)],
          d.href ? rows(row(out(d.href), "The whole decision", "Its page on the web")) : null],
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
          rows(has("brief") ? row(way("/app/brief"), "Daily brief", "What the lab did, and what waits") : null,
            row(way("/app/hubs"), "Hubs", oneLine(HUB) + ", the one you are looking at")),
          heading("Better on the website"), el("p", "m gap", "Wide or long pages. You are already signed in there."),
          rows(row(out("/"), "The website's home page", "Everything the hub shows"),
            (doc.website || []).map((p) => row(out(p.href), p.title))),
          doc.user ? [heading("Signed in"), el("div", "card", el("dl", "", el("dt", "", "As"), el("dd", "", doc.user),
            may ? [el("dt", "", "May"), el("dd", "", may)] : null))] : null,
        ],
      };
    },

    hubs() {
      const page = { title: "Hubs", tab: "/app/more", back: "/app/more" };
      const entry = held.get(HOME);
      const user = entry && entry.doc.user;
      const named = squares(CODE + "#" + new URLSearchParams({ v: 1, name: HUB }));
      const lines = named || squares(CODE); // a name that does not fit stays out of it
      return {
        ...page, main: [
          el("div", "card", el("div", "t", oneLine(HUB)), el("dl", "", el("dt", "", "Address"), el("dd", "", location.host),
            user ? [el("dt", "", "Signed in"), el("dd", "", user)] : null)),
          el("p", "m gap", "This page comes from this hub, so there is nothing to connect here. Another hub has its own address."),
          heading("Another phone"),
          lines ? el("details", "fold", el("summary", "", "Show the code"), el("div", "card code", codePicture(lines)),
            el("p", "", "Point the other phone's camera at it. It opens this hub, where that person signs in."),
            el("p", "m", "The code holds this hub's address" + (named ? " and name" : "") + ". It holds no password, and a photo of it lets nobody in."))
            : el("p", "", "The address is too long for a code. Type it on the other phone.")],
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
            s.cards.map(briefCard)]),
          el("p", "m", said.written_by)],
      };
    },

    /** A card that stands for several readings, or for sources that cannot be read. */
    group(here) {
      const from = (history.state && history.state.from) || "";
      const back = from === "/app/lab" ? "/app/lab" : "/app";
      const page = { title: "Card", tab: back, back };
      const entry = held.get(HOME);
      if (!entry) return { ...page, wait: true, main: waitForIt() };
      const { doc, now } = entry;
      if (!doc.lanes) return { ...page, main: unmeasured(doc.why) };
      const found = doc.lanes.flatMap((l) => l.items).find((i) => i.id === here.id);
      // one reading was left of what was sent to: its own card, which leads to its page
      if (found && !found.members) return { ...page, main: [pressed(cardKey(here.id), found.send), card(found, now)] };
      if (!found) {
        const sent = dispatched.get(cardKey(here.id));
        const said = sent && sent.phase === "done" && (sent.lost ? "The answer was lost. What the lab has recorded is under Now." : sent.said);
        return { ...page, main: [said ? set(el("div", "say", said), { role: "status" }) : null,
          el("div", "card", el("p", "", "This card is not on the list any more.")), way("/app", "btn", "Go to Now")] };
      }
      const busy = (key) => (dispatched.get(key) || {}).phase === "sending";
      const choices = [{ name: found.title, send: found.send, all: found.kind === "group" ? "One agent for all " + found.stands_for + " readings." : "" },
        ...found.members.filter((m) => m.send).map((m) => ({ name: m.name, send: m.send }))];
      const picked = asked && choices.find((c) => c.send && c.send.ask && cardKey(c.send.ask.item) === asked.url);
      if (picked && !busy(asked.url)) return confirmPage(back, asked.url, picked);
      const open = (send) => () => {
        askAgent(cardKey(send.ask.item));
        show();
      };
      const asking = () => set(el("p", "hint busy", "Asking the lab\u2026"), { role: "status" });
      const send = found.send;
      const key = send && send.ask ? cardKey(send.ask.item) : cardKey(found.id);
      const bar = busy(key) ? asking() : send && send.ask ? button("btn pri wide", open(send), sendWords(send)) : null;
      const members = found.members.map((m) => {
        if (m.reading) {
          const line = row(way(address("/app/reading", m.reading)), m.name, m.sentence, tag(m.tag, m.state));
          return keyed(m.reading.source + " " + m.reading.item,
            m.closable ? el("div", "rowed", line, el("div", "btns", closeLink(m.reading))) : line);
        }
        const own = m.send && m.send.ask ? cardKey(m.send.ask.item) : null;
        return found.members.length < 2 ? null : keyed("source " + m.name, el("div", "card", tag(m.tag, m.state),
          el("div", "t", m.name), el("p", "", m.sentence), own ? pressed(own, m.send) : null, sentBox(m.send), foundBox(m.found, now), whyNone(m.send_why),
          own ? el("div", "btns", busy(own) ? asking() : button("btn", open(m.send), sendWords(m.send))) : null));
      });
      const listed = found.members.filter((m) => m.reading);
      const more = found.kind === "group" ? found.stands_for - found.members.length : 0;
      return { ...page, bar, main: [pressed(key, send), tag(found.tag, found.state), el("h2", "t top", found.title),
        el("p", "", found.sentence), el("p", "m", joined(found.when, lastRead(found.last_read, now))),
        found.do && el("p", "do", el("b", "", "What to do: "), found.do), found.who && el("p", "do", el("b", "", "Who: "), found.who),
        sentBox(send), send ? readRequest(send, "btn wide") : null, foundBox(found.found, now), whyNone(found.send_why),
        listed.length ? rows(members.filter(Boolean)) : members,
        more > 0 ? el("p", "m", more + " more on the website") : null] };
    },

    reading(here) {
      const back = (history.state && history.state.from) === "/app/lab" ? "/app/lab" : "/app";
      const page = { title: "Reading", tab: back, back };
      const entry = held.get(readingData(here.source, here.item));
      if (!entry) return { ...page, wait: true, main: waitForIt() };
      const { doc, status, now } = entry;
      if (!doc.readings && status !== 404) return { ...page, main: unmeasured(doc.why) };
      const list = doc.readings || [];
      const url = readingData(here.source, here.item);
      const one = list.find((r) => r.send);
      const send = one && one.send;
      const busy = (dispatched.get(url) || {}).phase === "sending";
      if (asked && asked.url === url && send && send.ask && !busy) return confirmPage(back, url, one);
      const home = held.get(HOME);
      const hubs = home && (home.doc.pins || []).some((p) => p.source === here.source && p.item === here.item);
      const mine = pinned(here.source, here.item);
      const label = mine ? "Unpin from Lab" : "Pin to Lab";
      const pinning = hubs && !mine ? el("p", "m", "Pinned for everybody on this hub.")
        : !mine && (!list.length || pins.length >= MAX_PINS) ? (list.length ? el("p", "m", "You have " + MAX_PINS + " pins. Unpin one to pin this.") : null)
          : button("btn wide", () => pin(here.source, here.item), label);
      const bar = busy ? set(el("p", "hint busy", "Asking the lab\u2026"), { role: "status" })
        : send && send.ask ? button("btn pri wide", () => {
          askAgent(url);
          show();
        }, sendWords(send)) : null;
      const data = readingData(here.source, here.item);
      return { ...page, bar, main: [doc.why ? el("div", "card", el("p", "", doc.why)) : null, pressed(url, send),
        sentBox(send), send ? readRequest(send, "btn wide") : null, list.map((r) => whyNone(r.send_why)),
        foundBox(one && one.found, now),
        doc.sent_said ? el("div", "say g", el("b", "", doc.sent_said)) : null,
        doc.dismissed_why ? el("div", "say", doc.dismissed_why) : null,
        list.map((one) => [reading(one, now), closePart(one), dismissPart(one, data)]), pinning] };
    },

    lost: () => ({
      title: "No such page", tab: "",
      main: full(question(), "There is no such page in the app", "The address may be old or cut short.", way("/app", "btn pri", "Go to Now")),
    }),
  };

  // Whose turn it is.  Who may decide requests here is the one the register calls the operator; and
  // what nobody wrote down is said so: it is not the lab's turn.
  const TURNS = {
    operator: (doc) => (doc.can_decide ? ["\u25b2 With you", "warn"] : ["\u25b2 With the operator", "warn"]),
    lab: () => ["\u25cf With the lab", "ok"],
    other: () => ["\u25cb Waiting", "unknown"],
    none: () => ["? Nobody wrote down whose turn it is", "unknown"],
    parked: () => ["\u25cb Parked", "unknown"],
    ended: () => ["\u25cb Every step is done; the card is still open", "unknown"],
  };
  const turnOf = (x, doc) => (x.held === "parked" ? TURNS.parked : x.questions ? TURNS.operator
    : x.next === null ? TURNS.ended : from(TURNS, x.waits_on, TURNS.none))(doc);
  const whose = (x, doc) => tag(...turnOf(x, doc));
  const whoseWords = (x, doc) => turnOf(x, doc)[0].slice(2);
  // the questions to the owner: words of the hub
  const NO_QUESTION = "No question is written yet";
  const questionAt = (id) => address("/app/projects", { question: id });
  const questionOf = (doc, id) => [...(doc.questions || []), ...(doc.answered || [])].find((q) => q.id === id) || { id };
  const aboutWords = (q) => joined("About: " + oneLine(q.about), q.about_in && "part of " + oneLine(q.about_in));
  const sinceWords = (q) => (!q.since ? "not known since when" : "asked " + q.since + (q.age_days === null ? ""
    : q.age_days === 0 ? " (today)" : q.age_days === 1 ? " (yesterday)" : " (" + q.age_days + " days ago)"));
  const questionCard = (q) => keyed(q.id, way(questionAt(q.id), "card", el("span", "m", joined(q.kind_said, sinceWords(q))),
    el("div", "t", oneLine(q.ask)), el("p", "m", joined(aboutWords(q), q.recorded && q.recorded.stands && "Your answer: " + q.recorded.said))));
  const questionsLost = (doc) => [doc.questions_why ? keyed("lost", el("div", "say r", el("b", "", "The questions could not be read: "), doc.questions_why)) : null,
    doc.questions_unread ? keyed("unread", el("div", "say r", "Questions that could not be read: " + doc.questions_unread + ".")) : null];

  /** The questions on the list of what waits, or null on a hub that is given none. */
  function questionList() {
    const entry = held.get(PROJECTS);
    if (!entry || (!entry.doc.questions && !entry.doc.questions_why)) return null;
    const { doc } = entry;
    const owed = doc.no_question || [];
    const all = doc.questions || [];
    const done = (q) => Boolean(q.recorded && q.recorded.stands);
    const list = all.filter((q) => !done(q));
    const answered = [...all.filter(done), ...(doc.answered || [])];
    return [doc.stale ? keyed("late", el("div", "say r", doc.stale)) : null,
      keyed("questions", heading("Questions", doc.questions ? list.length : "?")), questionsLost(doc),
      list.map(questionCard),
      doc.questions && !list.length && !doc.questions_unread ? keyed("none", el("div", "card", el("div", "t", "No open question"))) : null,
      owed.length ? [keyed("owed", heading(NO_QUESTION, owed.length)), keyed("owedrows", rows(owed.map((u, n) => keyed(n, row(
        u.project ? way(address("/app/projects", { project: u.project }), "") : out("/kanban", ""),
        oneLine(u.short), joined(u.in && "part of " + oneLine(u.in), u.parked && "parked"))))))] : null,
      answered.length ? [keyed("answered", heading("Answered", answered.length)), answered.map(questionCard)] : null];
  }

  const moved = (p) => (!p.done ? "no step done yet" : p.idle_days === null ? "not known when it last moved"
    : p.idle_days === 0 ? "moved today" : p.idle_days === 1 ? "moved yesterday" : "last moved " + p.idle_days + " days ago");
  const progress = (done, total, what) => [picture({ viewBox: "0 0 100 1", preserveAspectRatio: "none", class: "prog" },
    draw("rect", { x: 0, y: 0, width: (100 * Math.min(done, total)) / total, height: 1 })),
  el("p", "m", done + " of " + total + " " + what)];

  // A code for another phone's camera (ISO/IEC 18004): bytes, correction level M, sizes 1 to 6.
  // It holds what anybody may read, the address and (if it fits) the hub's name, and never anything of a sign-in.
  const CODE = location.origin + "/app";
  const SIZES = [[16, 10, 1], [28, 16, 1], [44, 26, 1], [32, 18, 2], [43, 24, 2], [27, 16, 4]]; // per block data and check bytes; blocks
  const MASKS = [(y, x) => (y + x) % 2, (y) => y % 2, (y, x) => x % 3, (y, x) => (y + x) % 3, (y, x) => ((y >> 1) + Math.floor(x / 3)) % 2,
    (y, x) => ((y * x) % 2) + ((y * x) % 3), (y, x) => (((y * x) % 2) + ((y * x) % 3)) % 2, (y, x) => (((y + x) % 2) + ((y * x) % 3)) % 2];

  /** The bytes of the text with their check bytes, in the order in which the code holds them. */
  function checked(said, [data, checks, blocks]) {
    const power = [1]; // of 2, in the field of 256 elements that the standard uses
    while (power.length < 255) power.push((power.at(-1) << 1) ^ (power.at(-1) > 127 ? 0x11d : 0));
    const log = new Map(power.map((v, n) => [v, n]));
    const times = (a, b) => (a && b ? power[(log.get(a) + log.get(b)) % 255] : 0);
    let by = [1];
    for (let n = 0; n < checks; n += 1) by = [...by, 0].map((v, k) => v ^ (k ? times(by[k - 1], power[n]) : 0));
    const halves = [4, said.length >> 4, said.length & 15, ...said.flatMap((b) => [b >> 4, b & 15]), 0];
    const bytes = Array.from({ length: halves.length / 2 }, (_, n) => (halves[2 * n] << 4) | halves[2 * n + 1]);
    for (let n = 0; bytes.length < data * blocks; n += 1) bytes.push(n % 2 ? 17 : 236);
    const parts = Array.from({ length: blocks }, (_, n) => bytes.slice(n * data, (n + 1) * data));
    const rests = parts.map((part) => {
      const left = [...part, ...Array(checks).fill(0)];
      for (let n = 0; n < data; n += 1) { const lead = left[n]; by.forEach((v, k) => { left[n + k] ^= times(v, lead); }); }
      return left.slice(data);
    });
    const woven = (lists) => lists[0].flatMap((_, k) => lists.map((list) => list[k]));
    return [...woven(parts), ...woven(rests)];
  }

  /** How hard a camera finds these squares, by the standard's four rules. */
  function burden(lines) {
    const wide = lines.length;
    let sum = 0;
    for (const list of [...lines, ...lines.map((_, x) => lines.map((line) => line[x]))]) {
      const text = list.map(Number).join("");
      for (const run of text.match(/0{5,}|1{5,}/g) || []) sum += run.length - 2;
      sum += 40 * (text.match(/(?=00001011101|10111010000)/g) || []).length;
    }
    for (let y = 1; y < wide; y += 1) for (let x = 1; x < wide; x += 1) {
      if (lines[y][x] === lines[y - 1][x] && lines[y][x] === lines[y][x - 1] && lines[y][x] === lines[y - 1][x - 1]) sum += 3;
    }
    const dark = lines.flat().filter(Boolean).length / (wide * wide);
    return sum + 10 * Math.floor(Math.abs(dark * 20 - 10));
  }

  /** The lines of squares (true: dark) of a code that says `text`, or null when it does not fit. */
  function squares(text) {
    const said = [...new TextEncoder().encode(text)];
    const size = 1 + SIZES.findIndex(([data, , blocks]) => said.length + 2 <= data * blocks);
    if (!size) return null;
    const wide = 17 + 4 * size;
    const frame = Array.from({ length: wide }, () => Array(wide).fill(null)); // null: free for the text
    const put = (y, x, dark) => { if (y >= 0 && x >= 0 && y < wide && x < wide) frame[y][x] = Boolean(dark); };
    for (let n = 8; n < wide - 8; n += 1) { put(6, n, n % 2 === 0); put(n, 6, n % 2 === 0); }
    const ring = (y0, x0, reach, light) => {
      for (let y = -reach; y <= reach; y += 1) for (let x = -reach; x <= reach; x += 1) put(y0 + y, x0 + x, !light.includes(Math.max(Math.abs(y), Math.abs(x))));
    };
    for (const [y, x] of [[3, 3], [3, wide - 4], [wide - 4, 3]]) ring(y, x, 4, [2, 4]);
    if (size > 1) ring(wide - 7, wide - 7, 2, [1]);
    const label = (mask) => { // correction level and mask, twice, with check bits of their own
      let rest = mask << 10;
      for (let n = 14; n > 9; n -= 1) if (rest >> n & 1) rest ^= 0x537 << (n - 10);
      const bits = ((mask << 10) | rest) ^ 0x5412;
      for (let n = 0; n < 15; n += 1) {
        const dark = bits >> n & 1;
        put(n < 6 ? n : n < 8 ? n + 1 : 8, n < 8 ? 8 : n === 8 ? 7 : 14 - n, dark);
        put(n < 8 ? 8 : wide - 15 + n, n < 8 ? wide - 1 - n : 8, dark);
      }
      put(wide - 8, 8, true);
    };
    label(0);
    const free = [];
    for (let x = wide - 1, up = true; x > 0; x -= 2, up = !up) {
      if (x === 6) x -= 1;
      for (let n = 0; n < wide; n += 1) for (const at of [x, x - 1]) if (frame[up ? wide - 1 - n : n][at] === null) free.push([up ? wide - 1 - n : n, at]);
    }
    const bytes = checked(said, SIZES[size - 1]);
    const bits = free.map((_, n) => (bytes[n >> 3] || 0) >> (7 - (n % 8)) & 1);
    const all = MASKS.map((flips, mask) => {
      free.forEach(([y, x], n) => put(y, x, bits[n] ^ (flips(y, x) === 0)));
      label(mask);
      return frame.map((line) => [...line]);
    });
    const sums = all.map(burden);
    return all[sums.indexOf(Math.min(...sums))];
  }

  function codePicture(lines) {
    const edge = 4; // the light margin a camera needs
    const wide = lines.length + 2 * edge;
    const dark = lines.flatMap((line, y) => line.map((on, x) => (on ? "M" + (x + edge) + " " + (y + edge) + "h1v1h-1z" : ""))).join("");
    return set(picture({ viewBox: "0 0 " + wide + " " + wide }, draw("path", { d: dark })), { "aria-hidden": "false", role: "img", "aria-label": "Code with the address of this hub" });
  }

  /** Where a decision stands.  Accepted does not say built, and what nobody wrote down is said so. */
  const BUILT = {
    none: ["\u25cb Accepted, nothing built yet", "unknown"], partly: ["\u25b2 Accepted, built in part", "warn"],
    built: ["\u25cf Built", "ok"], not_needed: ["\u25cf Accepted, nothing to build", "ok"],
    unsaid: ["? Accepted; nobody wrote down if it is built", "unknown"],
  };
  const ENDED = { superseded: ["\u25cb Replaced by a later one", "unknown"], rejected: ["\u25cb Turned down", "unknown"] };
  const buildOf = (d, doc) => (d.status === "proposed" ? [doc.can_decide ? "\u25b2 Waits for your yes" : "\u25b2 Waits for the operator's yes", "warn"]
    : d.status === "accepted" ? from(BUILT, d.build, BUILT.unsaid) : from(ENDED, d.status, ["? Its status cannot be read", "unknown"]));
  const decisionRows = (list, doc) => rows(list.map((d) => keyed(d.id, row(way(address("/app/projects", { decision: d.id })), oneLine(d.title),
    joined(buildOf(d, doc)[0].slice(2), d.build_total && d.build_done + " of " + d.build_total + " parts", d.pull_request && "in review")))));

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
  /** What is known of a press whose outcome the screens have not said yet. */
  function unknown() {
    const open = [...sends.values()].filter((s) => s.phase !== "done");
    if (!open.length) return "";
    return (open.some((s) => s.answer && s.answer.ok) ? " Your decision is recorded."
      : " We don't know if your decision arrived.") + " The request says what is recorded once it can be read.";
  }
  const STOPS = {
    away: () => stopScreen(crossed("M14 40a50 50 0 0 1 68 0M28 55a30 30 0 0 1 40 0M48 72h.01", "M18 14l60 68"), "The phone can't reach the lab",
      ofHub("hub-reach-hint"), el("p", "", "The app shows no old figures, because they could look fine when they aren't." + unknown()), again()),
    out: () => stopScreen(mark(84), "Your sign-in has ended", "Sign in. You come back to the page you were on."
      + (![...drafts.values()].some(typed) ? "" : kept ? " What you typed is kept."
        : " What you typed will be gone after the sign-in: it could not be kept under your name.") + unknown(), signIn()),
    denied: () => stopScreen(crossed("M28 44v-8a20 20 0 0 1 40 0v8M22 44h52v36H22z", "M48 56v12"), "This account may not read the hub",
      "You are signed in and the lab can be reached, but the hub refused this account (HTTP 403). Whoever runs the lab can add it to the group that may read the hub."
      + unknown(), again(),
      out("/", "lnk", "The public status page")),
    down: () => stopScreen(question(), "The hub gives no answer", "The phone reached the lab, but what came back was not the hub's answer (HTTP " + stoppedBy + "). The app shows no old figures." + unknown(), again()),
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
  let work = "all"; // and on Projects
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
      if (why) {
        // nothing of a request stays behind a screen that gives no answer: only what was typed
        release();
        disarm();
        const anew = why === "out" || why === "denied"; // somebody else may come back
        for (const [id, sent] of sends) if (sent.phase === "done" && (anew || !sent.decided)) sends.delete(id);
        if (form) {
          Object.assign(form, { before: null, seen: false, read: new Set(), since: null });
          if (form.changed) form.changed.lines = null;
        }
        for (const change of changes.values()) change.lines = null;
        if (why === "out") stash();
        if (why === "out" || why === "denied") {
          doubt(); // another may sign in
          asked = null;
          dispatched.clear(); // else a press and what was typed outlive a lost network
        }
      } else follow(here);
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
    if (leaves) {
      // of a request only the reader's place is kept, never its text
      aside = { at: spot(), nodes: here.name === "request" ? [] : [...viewBox.childNodes], top: viewBox.scrollTop, focus: document.activeElement };
    }
    const back = !blank && aside && aside.at === spot() ? aside : null;
    if (!blank) aside = null;
    const anew = arrived || leaves || Boolean(back) || screen !== drawn;
    if (anew) viewBox.replaceChildren(...(back ? back.nodes : []));
    document.title = (page.stop ? STOP_TITLES[page.stop] : page.title) + " \u00b7 " + HUB;
    headBox.hidden = Boolean(page.stop);
    fill(headBox, page.stop ? [] : [
      page.back ? keyed("back", way(page.back, "ico", icon("back"), el("span", "vh", "Back"))) : mark(34),
      set(el("h1", "", page.title), { tabindex: "-1" }),
      page.age ? el("span", "age", page.age) : null]);
    // every open notice, the one of the request on the screen first and, with a bar, down there
    const own = here.name === "request" ? here.id : null;
    const open = page.stop || page.wait ? [] : [...notices.keys()].filter((id) => !(id === own && page.bar))
      .sort((a, b) => (b === own) - (a === own));
    // what became of a press: drawn here, so that no view of a request can leave it out
    const said = page.stop || page.wait || own === null ? null : told(sends.get(own));
    const pressed = page.stop || !heard || heard.at !== spot() ? null : set(el("div", "say", heard.said), { role: "status" });
    fill(viewBox, [old, open.map((id) => noticed(id, id !== own, true)), said, pressed, page.main]);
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
    if (toTop && !blank) {
      viewBox.scrollTop = 0;
      toTop = false;
    }
    watch(Boolean(page.there));
    readEnd();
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
    for (const [id, n] of notices) { // the view is left: what stood on it long enough was seen
      if (n.since && ageOf({ at: n.since }) >= READ_MS) notices.delete(id);
      else n.since = null;
    }
    startAnew();
    disarm();
    release();
    if (asked && !asked.fresh) asked = null; // the step is left
    if (asked) asked.fresh = false;
    for (const [url, sent] of dispatched) if (sent.phase === "done") dispatched.delete(url);
    for (const a of asks.values()) Object.assign(a, { again: false, said: "", phase: a.phase === "sending" ? "sending" : "" });
    choosing = "";
    justGone = "";
    heard = null;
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
      ACTS.get(hit)(e);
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
  /** Out of sight, or back: a finger no longer counts and no copy of a text is fresh. */
  function interrupted() {
    for (const n of notices.values()) n.since = null; // out of sight is not read
    startAnew();
    doubt();
    release();
    disarm();
    for (const entry of held.values()) if (entry.doc.request || entry.doc.requests) entry.stale = true;
  }
  document.addEventListener("visibilitychange", () => {
    interrupted();
    if (document.hidden) plan();
    else ask();
  });
  window.addEventListener("pageshow", (e) => {
    if (!e.persisted) return;
    interrupted();
    who(); // another person may have signed in meanwhile
    ask();
  });
  window.addEventListener("blur", () => {
    release();
    disarm();
    show();
  });

  // ---------------------------------------------------------------- press and hold
  document.addEventListener("pointerdown", (e) => {
    if (hold) {
      release(); // a second finger
      return;
    }
    const node = e.target instanceof Element ? e.target.closest("button.hold") : null;
    if (!node || node.disabled || e.button || e.isPrimary === false) return;
    disarm();
    const key = KEYS.get(node);
    const [, id, second, op] = key.split(" "); // "hold answer <question> <digest>" or "hold <request> <digest> <op>"
    const top = node.getBoundingClientRect().top;
    hold = {
      node, key: key.slice("hold ".length), pointer: e.pointerId, x: e.clientX, y: e.clientY,
      scrolls: viewBox.contains(node), // a card of the list: the finger may be scrolling
      timer: setTimeout(() => {
        hold = null;
        node.classList.remove("on");
        // a button that moved under the finger is not the one that was aimed at
        if (node.isConnected && !node.disabled && !document.hidden
          && Math.abs(node.getBoundingClientRect().top - top) <= SLIP_PX) {
          if (id === "answer") sendAnswer(second, "answer");
          else if (id === "close") sendClose(second);
          else submit(id, op);
        }
      }, HOLD_MS),
    };
    node.classList.add("on");
  });
  document.addEventListener("pointermove", (e) => {
    if (!hold || e.pointerId !== hold.pointer) return;
    const box = hold.node.getBoundingClientRect(); // a finger stays captured: ask where it is
    if (e.clientX < box.left || e.clientX > box.right || e.clientY < box.top || e.clientY > box.bottom
      || (hold.scrolls && Math.hypot(e.clientX - hold.x, e.clientY - hold.y) > SLIP_PX)) release();
  });
  for (const end of ["pointerup", "pointercancel"]) document.addEventListener(end, release);
  document.addEventListener("contextmenu", (e) => {
    if (e.target instanceof Element && e.target.closest("button.hold")) e.preventDefault();
  });
  document.addEventListener("keydown", (e) => {
    // a key held down must not count as the second press
    if (e.repeat && e.target instanceof Element && e.target.closest("button.hold")) e.preventDefault();
  });
  document.addEventListener("input", (e) => {
    if (e.target.id === "closenote") {
      const here = place();
      const entry = held.get(readingData(here.source, here.item));
      for (const r of (entry && entry.doc.readings) || []) {
        if (r.close && closes.has(r.close.item)) closes.get(r.close.item).note = e.target.value;
      }
      return;
    }
    if (e.target.id === "answertext") {
      const a = asks.get(place().id);
      if (a) {
        a.text = e.target.value;
        show();
      }
      return;
    }
    const card = e.target.id.startsWith("note-") ? cards.get(e.target.id.slice("note-".length)) : null;
    if (card) {
      Object.assign(draftOf(card.id, card.digest), { mode: card.mode, note: e.target.value });
      return;
    }
    if (!form || !["note", "edit"].includes(e.target.id)) return;
    const d = draftOf(form.id, form.digest);
    d.mode = form.mode;
    if (e.target.id === "note") d.note = e.target.value;
    else {
      d.edit = sameText(e.target.value, form.before.proposal_text) ? null : e.target.value;
      show();
    }
  });
  viewBox.addEventListener("scroll", () => {
    if (hold && hold.scrolls) release(); // a scroll that starts on a button approves nothing
    readEnd();
  }, { passive: true });
  viewBox.addEventListener("toggle", readEnd, true); // an exact text was opened
  window.addEventListener("resize", readEnd);

  history.scrollRestoration = "manual";
  ask();
  if (navigator.serviceWorker) {
    // the app works without it: it only starts slower, and says less when the lab is out of reach
    navigator.serviceWorker.register("/app/sw.js", { scope: "/app", updateViaCache: "none" }).catch(() => {});
  }
})();
