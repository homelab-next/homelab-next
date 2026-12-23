// SPDX-License-Identifier: Apache-2.0
// Drives the phone app's script in jsdom for tests/status/test_app_script.py.  The clock, the timers
// and the hub's answers are this file's; the test gives the steps and judges what each "look" saw.
// Input (stdin): {shell, script, url, answers: {address: answer}, steps: [[name, argument], ...]}
// An answer: {doc | text, status, date} | {redirect: true} | {fail: n | true} | {hang: true}, or with
// {late: ms} one that comes then even if nobody waits for it any more, and {deaf: true}, a request
// that ends neither by itself nor when it is given up.  The phone has two clocks of its own, which
// "jump" moves apart ({wall, mono}); `skew` is how wrong its date is.  The hub's is the third.
"use strict";
const { JSDOM, VirtualConsole } = require("jsdom");

const input = JSON.parse(require("fs").readFileSync(0, "utf8"));
const START = Date.parse(input.now);
const seen = [];
const errors = [];
let answers = input.answers;
let clock = 0, wall = input.skew || 0, mono = 0, dom, win, asked, timers, serial = 0, hidden = false, stored = input.stored || {};

const settle = async () => { for (let n = 0; n < 40; n += 1) await new Promise((done) => setImmediate(done)); };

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
      w.fetch = (address, how) => { asked.push([address, how]); return answerFor(address, how.signal); };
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

const words = (node) => node.textContent.replace(/\s+/g, " ").trim();
// what a person sees: no text of a hidden part
const visible = (id) => { const n = win.document.getElementById(id); return n.hidden ? null : words(n); };

function look() {
  const d = win.document;
  const all = [...d.getElementById("app").querySelectorAll("*")];
  const active = d.activeElement;
  const badge = d.querySelector(".badge");
  const kept = {};
  if (!input.noStorage) for (let n = 0; n < win.localStorage.length; n += 1) kept[win.localStorage.key(n)] = win.localStorage.getItem(win.localStorage.key(n));
  return {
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
    timers: timers.size, kept, registered: win.registered, unregistered: Boolean(win.unregistered), dropped: [...win.dropped],
    folds: [...d.querySelectorAll("#view details")].map((n) => [words(n.querySelector("summary")), words(n)]),
    lines: [...d.querySelectorAll("#view table tr")].map((n) => [...n.cells].map(words)),
    tables: [...d.querySelectorAll("#view table")].map((n) => n.parentNode.className), scroll: d.getElementById("view").scrollTop,
  };
}

function find(what) {
  const d = win.document;
  const hit = [...d.querySelectorAll("#app a, #app button, #app summary")].find((n) => (what.startsWith("=")
    ? words(n) === what.slice(1) : words(n).includes(what)));
  if (!hit) throw new Error("nothing to press: " + what + " in " + words(d.getElementById("app")));
  return hit;
}

const DO = {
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
  scroll: (to) => { win.document.getElementById("view").scrollTop = to; },
  tick,
  hide: async () => { hidden = true; win.document.dispatchEvent(new win.Event("visibilitychange")); await settle(); },
  show: async () => { hidden = false; win.document.dispatchEvent(new win.Event("visibilitychange")); await settle(); },
  sleep: (ms) => { clock += ms; }, // the phone slept: time passed, no timer ran
  jump: (by) => { wall += by.wall || 0; mono += by.mono || 0; },
  back: async () => { win.history.back(); await tick(0); }, // jsdom moves in a timer of the window
  forward: async () => { win.history.forward(); await tick(0); },
  reload: async () => {
    const url = win.location.href;
    stored = look().kept;
    dom.window.close();
    start(url);
    await settle();
  },
  // the app started anew at another address, on a phone that keeps nothing
  at: async (path) => { dom.window.close(); stored = {}; start(new URL(path, input.url).href); await settle(); },
  forget: () => { asked = []; },
};

(async () => {
  start(input.url);
  await settle();
  for (const [name, argument] of input.steps) await DO[name](argument);
  process.stdout.write(JSON.stringify({ seen, errors }), () => process.exit(0));
})().catch((err) => {
  process.stderr.write(String(err.stack) + "\n" + errors.join("\n"), () => process.exit(1));
});
