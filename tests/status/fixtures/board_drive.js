// SPDX-License-Identifier: Apache-2.0
// Runs the agent board's page (homelabnext/status/agents/static/board) in jsdom for tests/status/test_agents_board_page.py,
// against a served hub: the page and every script come from its routes.  jsdom draws nothing, so the canvas is a stand-in
// that keeps the texts drawn on it; the page's timers and frames run only when a step says so.
// In: {base, headers, replace: {marker: text}, events: [answer, ...] (given in turn in place of events.json's, the last
// one again and again), steps: [["eval", js] | ["frames", n] | ["timers", ms] | ["hidden", bool]]}.
"use strict";
const vm = require("node:vm");
const fs = require("node:fs");
const { JSDOM, VirtualConsole } = require("jsdom");

const given = JSON.parse(fs.readFileSync(0, "utf8"));
const errors = [], asked = [], drawn = new Set(), pending = new Set();

const get = async (path) => {
  const url = new URL(path, given.base);
  if (url.origin !== new URL(given.base).origin) throw new Error("another origin: " + url);
  if (given.events && url.pathname === "/board/events.json") {
    const doc = given.events.length > 1 ? given.events.shift() : given.events[0];
    return { status: 200, ok: true, text: async () => JSON.stringify(doc), json: async () => structuredClone(doc) };
  }
  const r = await fetch(url, { headers: given.headers });
  let body = await r.text();
  if (/\.json$/.test(url.pathname)) {
    for (const [marker, text] of Object.entries(given.replace || {})) body = body.split(marker).join(JSON.stringify(text).slice(1, -1));
  }
  return { status: r.status, ok: r.ok, text: async () => body, json: async () => JSON.parse(body) };
};

// A canvas context that takes every call; the texts are kept.
const context = () => {
  const own = {
    fillText: (s) => drawn.add(String(s)),
    measureText: (s) => ({ width: String(s).length * 6, actualBoundingBoxAscent: 8, actualBoundingBoxDescent: 2 }),
  };
  const any = () => new Proxy(function () {}, { get: (_, k) => (k === Symbol.toPrimitive ? () => 0 : any()), apply: () => any() });
  return new Proxy(own, {
    get: (o, k) => (k in o ? o[k] : any()),
    set: (o, k, v) => { o[k] = v; return true; },
  });
};

async function main() {
  const virtualConsole = new VirtualConsole();
  virtualConsole.on("jsdomError", (e) => errors.push("jsdom: " + e.message));
  virtualConsole.on("error", (e) => errors.push("console: " + e));
  const page = await get("/board");
  if (!page.ok) throw new Error("the page was not served: " + page.status);
  const dom = new JSDOM(await page.text(), { url: given.base + "/board", runScripts: "outside-only", virtualConsole });
  const win = dom.window, doc = win.document;

  let clock = 0, ids = 0, hidden = false, frameAt = 1000;
  const timers = new Map(), frames = [];
  win.setTimeout = (fn, ms) => { timers.set(++ids, { fn, at: clock + (ms || 0) }); return ids; };
  win.clearTimeout = (id) => timers.delete(id);
  win.requestAnimationFrame = (fn) => frames.push(fn);
  win.fetch = (url, opts) => {
    asked.push({ url: String(url), method: (opts && opts.method) || "GET" });
    const p = get(String(url));
    pending.add(p);
    p.finally(() => pending.delete(p)).catch(() => {});
    return p;
  };
  win.ResizeObserver = class { observe() {} disconnect() {} };
  const contexts = new WeakMap();
  win.HTMLCanvasElement.prototype.getContext = function () {
    if (!contexts.has(this)) contexts.set(this, context());
    return contexts.get(this);
  };
  for (const [name, value] of [["clientWidth", 1600], ["clientHeight", 900], ["offsetWidth", 1600], ["offsetHeight", 900]]) {
    Object.defineProperty(win.HTMLElement.prototype, name, { configurable: true, get: () => value });
  }
  win.HTMLDialogElement.prototype.showModal = win.HTMLDialogElement.prototype.show = function () { this.open = true; };
  win.HTMLDialogElement.prototype.close = function () { this.open = false; };
  Object.defineProperty(doc, "hidden", { configurable: true, get: () => hidden });

  // Every answer asked for has arrived and been taken in.
  const settle = async () => {
    for (let quiet = 0; quiet < 5; ) {
      if (pending.size) { quiet = 0; await Promise.allSettled([...pending]); } else quiet++;
      await new Promise((done) => setImmediate(done));
    }
  };
  const advance = async (ms) => {
    const end = clock + ms;
    for (;;) {
      await settle();
      const due = [...timers].filter(([, t]) => t.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
      if (!due) break;
      timers.delete(due[0]);
      clock = Math.max(clock, due[1].at);
      due[1].fn();
    }
    clock = end;
  };

  const inside = dom.getInternalVMContext();
  const scripts = [...doc.querySelectorAll("script")];
  for (const s of scripts) {
    const src = s.getAttribute("src");
    if (!src || s.textContent) throw new Error("an inline script");
    const code = await get(src);
    if (!code.ok) throw new Error(src + " was not served");
    new vm.Script(await code.text(), { filename: src }).runInContext(inside);
  }
  await advance(0);

  const results = [];
  for (const [step, value] of given.steps) {
    if (step === "frames") {
      for (let i = 0; i < value; i++) {
        frameAt += 500;
        for (const fn of frames.splice(0)) fn(frameAt);
        await settle();
      }
    } else if (step === "timers") await advance(value);
    else if (step === "hidden") {
      hidden = value;
      doc.dispatchEvent(new win.Event("visibilitychange"));
      await settle();
    } else if (step === "eval") {
      results.push(await new vm.Script(value).runInContext(inside));
      await settle();
    }
  }
  process.stdout.write(JSON.stringify({ results, errors, asked, drawn: [...drawn] }), () => process.exit(0));
}

main().catch((e) => {
  process.stderr.write(String((e && e.stack) || e) + "\n" + errors.join("\n") + "\n");
  process.exit(1);
});
