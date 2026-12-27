// SPDX-License-Identifier: Apache-2.0
// Drives the phone app's script in jsdom for tests/status/test_app_script.py.  The clock, the timers
// and the hub's answers are this file's; the test gives the steps and judges what each "look" saw.
// One scenario: {shell, script, url, answers: {address: answer}, steps: [[name, argument], ...]}
// in, {seen, errors} out.  Without an argument stdin is one scenario.  With --serve every line of
// stdin is one and every line of stdout its answer (tests/status/app_driver.py): a scenario has its
// window, clocks, timers, storage, answers and errors inside scenario(), so none sees another's.
// A scenario that cannot be run answers {broke} and ends the process.
// An answer: {doc | text, status, date} | {redirect: true} | {fail: n | true} | {hang: true}, or with
// {late: ms} one that comes then even if nobody waits for it any more, and {deaf: true}, a request
// that ends neither by itself nor when it is given up.  A POST is answered by the answer of its
// address, and {then: answers} is what the hub says from the moment the POST reached it.  jsdom draws
// nothing: the view is 600 px high, the end of a request's text `endAt` px below its start, and a
// button to hold is 200 by 50 px.  The phone has two clocks of its own, which
// "jump" moves apart ({wall, mono}); `skew` is how wrong its date is.  The hub's is the third.
"use strict";
const { JSDOM, VirtualConsole } = require("jsdom");

const box = (left, top, width, height) => ({ left, top, width, height, right: left + width, bottom: top + height });

const settle = async () => { for (let n = 0; n < 40; n += 1) await new Promise((done) => setImmediate(done)); };

/** Lets jsdom's own timers of 0 ms run (a moved selection, a stored value): they may not be due yet. One that waits longer stays. */
const dueTimers = async (left) => {
  for (const end = performance.now() + 250; left() && performance.now() < end;) await new Promise((done) => setImmediate(done));
};

const words = (node) => node.textContent.replace(/\s+/g, " ").trim();

async function scenario(input) {
const START = Date.parse(input.now);
const seen = [];
const errors = [];
let answers = input.answers;
let clock = 0, wall = input.skew || 0, mono = 0, dom, win, asked, timers, serial = 0, hidden = false, stored = input.stored || {};
let slid = 0; // how far the buttons to hold moved since the app started
let session = input.session || {}, endAt = input.endAt === undefined ? 400 : input.endAt;
const exactAt = input.exactAt === undefined ? 300 : input.exactAt; // the end of an exact text
const posted = [];

function answerFor(url, signal) {
  const a = Object.hasOwn(answers, url) ? answers[url] : { status: 404, text: "not found" };
  if (a.fail) {
    if (a.fail !== true) a.fail -= 1;
    return Promise.reject(new TypeError("Failed to fetch"));
  }
  if (a.deaf) return new Promise(() => {});
  if (a.hang) return new Promise((_, no) => signal.addEventListener("abort", () => no(new Error("aborted"))));
  if (a.redirect) return Promise.resolve({ type: "opaqueredirect", status: 0, headers: new Map(), text: async () => "" });
  const text = a.doc ? JSON.stringify(a.doc) : a.text;
  const date = a.date === undefined ? new Date(START + clock).toUTCString() : a.date;
  const answer = { type: "basic", status: a.status || 200, headers: { get: (n) => (n === "Date" ? date : null) }, text: async () => text };
  return a.late ? new Promise((ok) => timers.set(++serial, [clock + a.late, () => ok(answer)])) : Promise.resolve(answer);
}

function start(url) {
  asked = [];
  timers = new Map();
  const virtualConsole = new VirtualConsole();
  virtualConsole.on("error", (...a) => errors.push(String(a[0] && a[0].stack ? a[0].stack : a[0])));
  virtualConsole.on("jsdomError", (e) => errors.push("jsdom: " + e.message));
  dom = new JSDOM(input.shell, {
    url, runScripts: "outside-only", pretendToBeVisual: false, virtualConsole,
    beforeParse(w) {
      w.Date.now = () => START + clock + wall;
      Object.defineProperty(w.performance, "now", { value: () => clock + mono });
      w.setTimeout = (act, ms) => { timers.set(++serial, [clock + (ms || 0), act]); return serial; };
      w.clearTimeout = (id) => timers.delete(id);
      Object.defineProperty(w.document, "hidden", { get: () => hidden });
      w.fetch = (address, how) => {
        asked.push([address, how]);
        const answer = answerFor(address, how.signal);
        if (how.method === "POST") {
          posted.push({ to: address, how: { ...how, signal: undefined }, fields: Object.fromEntries(new URLSearchParams(how.body)) });
          if (answers[address] && answers[address].then) answers = { ...answers, ...answers[address].then };
        }
        return answer;
      };
      w.Element.prototype.getBoundingClientRect = function () {
        if (this.id === "view") return box(0, 0, 400, 600);
        if (this.classList.contains("end")) return box(0, endAt - this.closest("#view").scrollTop, 400, 1);
        if (this.classList.contains("exactend")) return box(0, exactAt - this.closest("#view").scrollTop, 400, 1);
        if (this.classList.contains("hold")) return box(0, slid, 200, 50);
        return box(0, 0, 0, 0);
      };
      for (const [k, v] of Object.entries(session)) w.sessionStorage.setItem(k, v);
      w.registered = [];
      w.dropped = [];
      w.caches = { keys: async () => ["hubapp-shell-0123456789abcdef", "another"], delete: async (n) => { w.dropped.push(n); } };
      if (input.worker !== false) {
        w.navigator.serviceWorker = { register: async (...a) => { w.registered.push(a); },
          getRegistration: async () => ({ unregister: async () => { w.unregistered = true; } }) };
      }
      for (const [k, v] of Object.entries(stored)) w.localStorage.setItem(k, v);
      if (input.noStorage) Object.defineProperty(w, "localStorage", { get() { throw new Error("denied"); } });
    },
  });
  win = dom.window;
  win.eval(input.script);
}

async function tick(ms) {
  const end = clock + ms;
  for (;;) {
    const due = [...timers].filter(([, [at]]) => at <= end).sort((a, b) => a[1][0] - b[1][0])[0];
    if (!due) break;
    timers.delete(due[0]);
    clock = Math.max(clock, due[1][0]);
    due[1][1]();
    await settle();
  }
  clock = end;
  await settle();
}

// what a person sees: no text of a hidden part
const visible = (id) => { const n = win.document.getElementById(id); return n.hidden ? null : words(n); };

function look() {
  const d = win.document;
  const all = [...d.getElementById("app").querySelectorAll("*")];
  const active = d.activeElement;
  const badge = d.querySelector(".badge");
  const kept = {};
  if (!input.noStorage) for (let n = 0; n < win.localStorage.length; n += 1) kept[win.localStorage.key(n)] = win.localStorage.getItem(win.localStorage.key(n));
  const session_ = {};
  for (let n = 0; n < win.sessionStorage.length; n += 1) session_[win.sessionStorage.key(n)] = win.sessionStorage.getItem(win.sessionStorage.key(n));
  const hold = d.querySelector("button.hold");
  const about = hold && (hold.getAttribute("aria-describedby") || "").split(" ").map((id) => d.getElementById(id));
  return {
    // the line above the buttons, and all that a screen reader says with the button
    about: hold && d.querySelector("#bar #about") && words(d.querySelector("#bar #about")), described: about && about.map((n) => n && words(n)),
    posted: [...posted], session: session_,
    opens: [...d.querySelectorAll("#view details.exact")].map((n) => [words(n.querySelector("summary")), n.open]),
    exacts: Object.fromEntries([...d.querySelectorAll("#view details.exact")].map((n) => [words(n.querySelector("summary")), words(n)])),
    // on the request's own view every exact text stands before the end of the text; the edit view has no such end
    endLast: [...d.querySelectorAll("#view details.exact")].every((n) => (d.getElementById("edit") && !d.querySelector("#view .end")
      ? true : n.compareDocumentPosition(d.querySelector("#view .end")) & 4)),
    marks: [...d.querySelectorAll("#app .hid")].map(words),
    also: [...d.querySelectorAll("#view .xp")].map((n) => n.textContent),
    badges: [...d.querySelectorAll("#view .tags .tag")].map((n) => [n.className.replace(/^tag ?/, ""), words(n)]),
    order: [...d.querySelectorAll("#view .md, #view .xp, #view details")].map((n) => (n.matches(".xp") ? "also"
      : n.matches("details") ? "fold" : "text")),
    hold: hold && { said: words(hold), off: hold.disabled, on: hold.classList.contains("on") },
    fields: Object.fromEntries([...d.querySelectorAll("#app input, #app textarea")].map((n) => [n.id, n.value])),
    outside: d.getElementById("app").textContent,
    path: win.location.pathname + win.location.search, title: d.title, history: win.history.length,
    head: visible("head"), view: visible("view"), bar: visible("bar"), tabs: visible("tabs"),
    h1: [...d.querySelectorAll("h1")].map(words), headings: [...d.querySelectorAll("#view h2")].map(words),
    badge: badge && words(badge), current: [...d.querySelectorAll("[aria-current]")].map((n) => words(n.querySelector("span"))),
    focus: active === d.body ? "" : active.nodeName + " " + words(active),
    links: [...d.querySelectorAll("#app a")].map((n) => [n.getAttribute("href"), words(n)]),
    buttons: [...d.querySelectorAll("#app button")].map(words),
    tags: [...new Set(all.map((n) => n.nodeName.toLowerCase()))].sort(),
    names: [...new Set(all.flatMap((n) => n.getAttributeNames()))].sort(),
    classes: [...new Set(all.flatMap((n) => [...n.classList]))].sort(),
    cards: [...d.querySelectorAll("#view .card")].map(words), rows: [...d.querySelectorAll("#view .row")].map(words),
    status: [...d.querySelectorAll("[role=status]")].map(words), open: d.querySelectorAll("#view details[open]").length,
    svg: d.querySelectorAll("#view svg.spark polyline").length, pwned: win.pwned === undefined ? null : win.pwned,
    asked: asked.map((a) => a[0]), how: asked.map((a) => ({ ...a[1], signal: undefined })),
    code: [...d.querySelectorAll("#view .code path")].map((n) => [n.getAttribute("d"), n.ownerSVGElement.getAttribute("viewBox"), n.ownerSVGElement.getAttribute("role")]),
    timers: timers.size, kept, registered: win.registered, unregistered: Boolean(win.unregistered), dropped: [...win.dropped],
    folds: [...d.querySelectorAll("#view details:not(.exact)")].map((n) => [words(n.querySelector("summary")), words(n)]),
    lines: [...d.querySelectorAll("#view table tr")].map((n) => [...n.cells].map(words)),
    tables: [...d.querySelectorAll("#view table")].map((n) => n.parentNode.className), scroll: d.getElementById("view").scrollTop,
  };
}

// "@2 words" is the second that has them
function find(said) {
  const d = win.document;
  const [, nth, what] = /^(?:@(\d+) )?([\s\S]*)$/.exec(said);
  const hit = [...d.querySelectorAll("#app a, #app button, #app summary")].filter((n) => (what.startsWith("=")
    ? words(n) === what.slice(1) : words(n).includes(what)))[(nth || 1) - 1];
  if (!hit) throw new Error("nothing to press: " + what + " in " + words(d.getElementById("app")));
  return hit;
}

const pointer = (type, target, more) => {
  const e = new win.MouseEvent(type, { bubbles: true, cancelable: true, clientX: 10, clientY: 10, ...more });
  Object.defineProperty(e, "pointerId", { value: (more && more.id) || 1 });
  Object.defineProperty(e, "isPrimary", { value: !(more && more.id > 1) });
  target.dispatchEvent(e);
};

const DO = {
  down: async (what) => { pointer("pointerdown", find(what)); await settle(); },
  second: async () => { pointer("pointerdown", win.document.getElementById("view"), { id: 2 }); await settle(); },
  other: async (what) => { pointer("pointerdown", find(what), { id: 2 }); await settle(); },
  up: async () => { pointer("pointerup", win.document.body); await settle(); },
  cancel: async () => { pointer("pointercancel", win.document.body); await settle(); },
  move: async (to) => { pointer("pointermove", win.document.body, { clientX: to[0], clientY: to[1] }); await settle(); },
  blur: async () => { win.dispatchEvent(new win.Event("blur")); await settle(); },
  // a finger that touches and leaves at once, and the click the browser makes of it
  tap: async (what) => {
    const n = find(what);
    pointer("pointerdown", n);
    pointer("pointerup", n);
    n.dispatchEvent(new win.MouseEvent("click", { bubbles: true, cancelable: true, detail: 1 }));
    await tick(0);
  },
  repeat: async (what) => {
    const e = new win.KeyboardEvent("keydown", { key: "Enter", repeat: true, bubbles: true, cancelable: true });
    find(what).dispatchEvent(e);
    seen.push({ prevented: e.defaultPrevented });
  },
  type: async ([id, value]) => {
    const n = win.document.getElementById(id);
    n.value = value;
    n.dispatchEvent(new win.Event("input", { bubbles: true }));
    await settle();
  },
  // a box that holds something without having said so
  poke: async ([id, value]) => { win.document.getElementById(id).value = value; await settle(); },
  pageshow: async () => { win.dispatchEvent(Object.assign(new win.Event("pageshow"), { persisted: true })); await settle(); },
  // the screen made to say something else than what the app drew
  scrawl: async ([selector, text]) => { win.document.querySelector(selector).textContent = text; await settle(); },
  // the tab's store takes no more
  full: () => { win.Storage.prototype.setItem = () => { throw new Error("quota"); }; },
  endAt: (px) => { endAt = px; },
  slide: (px) => { slid = px; }, // what stands above a button grew or went
  look: () => seen.push(look()),
  answers: (more) => { answers = { ...answers, ...more }; },
  click: async (what) => { find(what).click(); await tick(0); },
  // with a key held the browser opens another tab: the app must leave the click alone
  modified: async (what) => {
    const e = new win.MouseEvent("click", { bubbles: true, cancelable: true, ctrlKey: true });
    win.addEventListener("click", (x) => { seen.push({ prevented: x.defaultPrevented }); x.preventDefault(); }, { once: true });
    find(what).dispatchEvent(e);
    await settle();
  },
  // is this click the app's own, or the browser's (a page of the website)?
  leaves: async (what) => {
    win.addEventListener("click", (x) => { seen.push({ prevented: x.defaultPrevented, href: x.target.closest("a").href }); x.preventDefault(); }, { once: true });
    find(what).click();
    await settle();
  },
  focus: (what) => find(what).focus(),
  open: (what) => { const n = find(what).closest("details"); n.open = !n.open; },
  mark: () => { win.document.querySelectorAll("#view *").forEach((n) => { n.marked = true; }); },
  marked: () => seen.push([...win.document.querySelectorAll("#view *")].filter((n) => !n.marked).map((n) => n.nodeName + " " + words(n))),
  scroll: async (to) => {
    const view = win.document.getElementById("view");
    view.scrollTop = to;
    view.dispatchEvent(new win.Event("scroll"));
    await settle();
  },
  tick,
  hide: async () => { hidden = true; win.document.dispatchEvent(new win.Event("visibilitychange")); await settle(); },
  show: async () => { hidden = false; win.document.dispatchEvent(new win.Event("visibilitychange")); await settle(); },
  sleep: (ms) => { clock += ms; }, // the phone slept: time passed, no timer ran
  jump: (by) => { wall += by.wall || 0; mono += by.mono || 0; },
  back: async () => { win.history.back(); await tick(0); }, // jsdom moves in a timer of the window
  forward: async () => { win.history.forward(); await tick(0); },
  reload: async () => {
    const url = win.location.href;
    ({ kept: stored, session } = look());
    dom.window.close();
    start(url);
    await settle();
  },
  // the app started anew at another address, on a phone that keeps nothing
  at: async (path) => { dom.window.close(); stored = {}; session = {}; start(new URL(path, input.url).href); await settle(); },
  forget: () => { asked = []; },
  linger: () => { setTimeout(() => {}, 30000); }, // for the driver's own test: a timer of node
  soon: () => { setTimeout(() => {}, 40); }, // and one that is about to run
};

start(input.url);
await settle();
for (const [name, argument] of input.steps) await DO[name](argument);
const said = JSON.stringify({ seen, errors });
dom.window.close();
timers.clear();
return said;
}

/** One line of the answer to a scenario that did not run to its end; the process is not used again. */
function broke(err, then) {
  process.stdout.write(JSON.stringify({ broke: String((err && err.stack) || err) }) + "\n", then);
}

async function serve() {
  const die = (err) => broke(err, () => process.exit(1));
  process.on("uncaughtException", die);
  process.on("unhandledRejection", die);
  const timersOfNode = () => process.getActiveResourcesInfo().filter((kind) => kind === "Timeout").length;
  for await (const line of require("readline").createInterface({ input: process.stdin, crlfDelay: Infinity })) {
    try {
      const said = await scenario(JSON.parse(line));
      await settle(); // what comes late comes now, and is this scenario's
      await dueTimers(timersOfNode);
      if (timersOfNode()) throw new Error("the scenario left a timer of node running");
      process.stdout.write(said + "\n");
    } catch (err) {
      die(err);
      return;
    }
  }
}

if (process.argv[2] === "--serve") serve();
else {
  scenario(JSON.parse(require("fs").readFileSync(0, "utf8")))
    .then((said) => process.stdout.write(said, () => process.exit(0)))
    .catch((err) => process.stderr.write(String(err.stack) + "\n", () => process.exit(1)));
}
