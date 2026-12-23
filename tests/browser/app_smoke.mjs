// SPDX-License-Identifier: Apache-2.0
// The phone app in headless Chromium (driven by tests/browser/test_app_browser.py), at the address
// of a stand-in for the edge that signs every request in.  `/__edge?set=` tells it what the lab is
// like: a day, or a way of not answering.  Prints one JSON object for the Python test to judge.
// Each part is a named step: a step that breaks is told in `failed`, and the others still run.
// Usage: node app_smoke.mjs <base url> <request id> [screenshot dir]
import { createRequire } from "module";

const require = createRequire(import.meta.url);
let chromium;
try {
  ({ chromium } = require("playwright"));
} catch (err) {
  console.log(JSON.stringify({ skip: "playwright for node not installed" }));
  process.exit(0);
}
let browser;
try {
  browser = await chromium.launch();
} catch (err) {
  console.log(JSON.stringify({ skip: "chromium not installed: " + String(err.message).split("\n")[0] }));
  process.exit(0);
}

const [, , base, request, shots] = process.argv;
const READING = "/app/reading?source=dataflow-status&item=flow-a";
const REQUEST = "/app/requests?request=" + request;
const VIEWS = {
  now: "/app", approvals: "/app/requests", request: REQUEST, lab: "/app/lab", reading: READING, more: "/app/more",
  brief: "/app/brief", "no-such-page": "/app/nothing",
};
const LARGE = ["now", "approvals", "request", "lab"]; // pictured with text of twice the size too
const out = { views: {}, states: {}, tags: [], errors: [], pictures: [], failed: {} };
let where = "";

async function step(name, act) {
  where = name;
  process.stderr.write("step: " + name + "\n");
  let context;
  try {
    // `opened` is the way a step gets its page, so that a broken one leaves none behind
    await act(async (width, how) => {
      if (context) await context.close();
      const got = await open(width, how);
      context = got.context;
      return got.page;
    });
  } catch (err) {
    out.failed[name] = String(err && err.stack ? err.stack : err).slice(0, 1500);
  }
  if (context) await context.close().catch(() => {});
}

async function open(width, how = {}) {
  const context = await browser.newContext({ viewport: { width, height: 860 }, colorScheme: "dark", deviceScaleFactor: 2, ...how });
  const page = await context.newPage();
  await page.addInitScript(() => {
    window.csp = [];
    document.addEventListener("securitypolicyviolation", (e) => window.csp.push(e.violatedDirective + " " + e.blockedURI));
  });
  // an answer that is not 200 is a line of the browser's own: only a script's or the policy's counts
  page.on("console", (m) => {
    if (m.type() === "error" && !m.text().startsWith("Failed to load resource")) out.errors.push([where, m.text()]);
  });
  page.on("pageerror", (e) => out.errors.push([where, "pageerror: " + e.message]));
  return { context, page };
}
const edge = async (page, set) => (await page.request.get(base + "/__edge" + (set ? "?set=" + set : ""))).json();
const drawn = (page) => page.waitForFunction(() => {
  const view = document.getElementById("view");
  return document.querySelector("h1") && view.textContent && !view.textContent.startsWith("Asking");
});
const go = async (page, path) => { await page.goto(base + path); await drawn(page); };
const title = (page) => page.locator("h1").first().textContent();

/** What does not fit: a part of a view that reaches past the window, and a target under 44 px. */
const fit = () => {
  const name = (n) => n.nodeName.toLowerCase() + "." + n.getAttribute("class") + " " + n.textContent.trim().slice(0, 30);
  const seen = [...document.querySelectorAll("#app *")].filter((n) => !n.closest("table, .vh, svg") && n.getClientRects().length);
  const wide = seen.filter((n) => { const r = n.getBoundingClientRect(); return r.right > innerWidth + 1 || r.left < -1; });
  const small = seen.filter((n) => n.matches("a, button, summary") && !n.closest(".md"))
    .filter((n) => { const r = n.getBoundingClientRect(); return r.height < 43.5 || r.width < 43.5; });
  // a time that ends in dots, or a word of the title that is broken in two
  const cut = [...document.querySelectorAll(".age")].filter((n) => n.scrollHeight > n.clientHeight + 1 || n.scrollWidth > n.clientWidth + 1).map(name);
  const heading = document.querySelector("#head h1")?.firstChild;
  for (const word of heading ? heading.data.matchAll(/\S+/g) : []) {
    const range = document.createRange();
    range.setStart(heading, word.index);
    range.setEnd(heading, word.index + word[0].length);
    if (new Set([...range.getClientRects()].map((r) => Math.round(r.top))).size > 1) cut.push("h1 " + word[0]);
  }
  return { cut, page: document.documentElement.scrollWidth, wide: wide.map(name), small: small.map(name), csp: window.csp, pwned: window.pwned ?? null };
};

async function picture(page, name) {
  if (!shots) return;
  await page.screenshot({ path: `${shots}/${name}.png` });
  out.pictures.push(name + ".png");
  // the rest of a long view, which scrolls inside the frame
  const tall = await page.evaluate(() => { const v = document.getElementById("view"); return v ? v.scrollHeight - v.clientHeight : 0; });
  if (tall < 40) return;
  const size = page.viewportSize();
  await page.setViewportSize({ width: size.width, height: size.height + tall });
  await page.screenshot({ path: `${shots}/${name}-whole.png` });
  out.pictures.push(name + "-whole.png");
  await page.setViewportSize(size);
}

/** How far the middle of the capital letters is from the middle of each small tag of one line, in px. */
const tagsOff = () => [...document.querySelectorAll(".tag")].filter((n) => {
  const range = document.createRange();
  range.selectNodeContents(n);
  return new Set([...range.getClientRects()].map((r) => Math.round(r.bottom))).size === 1;
}).map((n) => {
  const foot = document.createElement("span"); // an empty box stands on the line of the letters
  foot.style.cssText = "display:inline-block;width:0;height:0";
  n.append(foot);
  const line = foot.getBoundingClientRect().bottom;
  foot.remove();
  const font = getComputedStyle(n);
  const pen = document.createElement("canvas").getContext("2d");
  pen.font = `${font.fontWeight} ${font.fontSize} ${font.fontFamily}`;
  const box = n.getBoundingClientRect();
  return line - pen.measureText("H").actualBoundingBoxAscent / 2 - (box.top + box.height / 2);
});

/** What the browser has of the app: how many workers, and the names of the stores. */
const left = async () => ({
  workers: (await navigator.serviceWorker.getRegistrations()).length, stores: await caches.keys(),
});

/** Ask again and again from here (waitForFunction does not wait for a promise); the last answer. */
async function until(page, ask, good) {
  let got;
  for (let n = 0; n < 150; n += 1) {
    got = await page.evaluate(ask);
    if (good(got)) break;
    await page.waitForTimeout(100);
  }
  return got;
}

/** A phone that has the app: its worker answers for the page. */
async function installed(page) {
  await edge(page, "busy");
  await go(page, "/app");
  await page.evaluate(async () => { await navigator.serviceWorker.ready; });
  await until(page, () => Boolean(navigator.serviceWorker.controller), Boolean);
  await go(page, "/app");
}

const hide = (page, hidden) => page.evaluate((h) => {
  Object.defineProperty(document, "hidden", { configurable: true, get: () => h });
  document.dispatchEvent(new Event("visibilitychange"));
}, hidden);
const heading = (page, words) => page.waitForFunction((w) => document.querySelector("h1")?.textContent.includes(w), words, { timeout: 15000 });
const links = (page) => page.evaluate(() => [...document.querySelectorAll("#view a")].map((n) => [n.getAttribute("href"), n.textContent.trim()]));

// ── every view: at two widths, with text of twice the size, a day later, and with hostile, long words ──
for (const day of ["busy", "next-day", "hostile"]) {
  for (const width of [360, 400]) {
    await step(`${day} ${width}`, async (opened) => {
      const page = await opened(width);
      await edge(page, day);
      for (const [name, path] of Object.entries(VIEWS)) {
        where = `${day} ${width} ${name}`;
        await go(page, path);
        const got = { title: await title(page), ...await page.evaluate(fit) };
        const shown = day === "busy" && width === 400;
        if (shown) await picture(page, name);
        if (shown && ["approvals", "request"].includes(name)) out.tags.push(...await page.evaluate(tagsOff));
        if (shown && name === "request") {
          out.table = await page.evaluate(() => {
            const table = document.querySelector("#view .md table");
            return [table.getBoundingClientRect().width, table.closest(".md").getBoundingClientRect().width];
          });
        }
        await page.evaluate(() => { document.documentElement.style.fontSize = "200%"; });
        if (shown && LARGE.includes(name)) await picture(page, name + "-large-text");
        await page.evaluate(() => document.querySelectorAll("details").forEach((d) => { d.open = true; }));
        const large = await page.evaluate(fit);
        out.views[where] = { ...got, wide: [...got.wide, ...large.wide], cut: [...got.cut, ...large.cut], pageLarge: large.page };
      }
    });
  }
}

// ── the days and the ways of not answering ──
await step("states", async (opened) => {
  const page = await opened(400);
  const state = async (set, name, path, wait) => {
    where = "states " + name;
    await edge(page, set);
    await page.goto(base + path);
    await page.waitForFunction((w) => document.getElementById("view").textContent.includes(w), wait);
    out.states[name] = { title: await title(page), text: await page.locator("#view").innerText(), ...await page.evaluate(fit) };
    await picture(page, name);
  };
  await state("quiet", "nothing-waiting-now", "/app", "last read");
  await state("quiet", "nothing-waiting", "/app/requests", "Nothing waits");
  await state("silent", "could-not-measure-now", "/app", "Could not measure");
  await state("silent", "could-not-measure", "/app/requests", "Could not measure");
  await state("approved", "approved-waiting-to-run", REQUEST, "waiting to run");
  await state("approved", "approved-waiting-to-run-list", "/app/requests", "waiting to run");
  await state("unread-work", "running-work-not-measured", "/app/lab", "Running work could not be measured");
  await state("401", "signed-out", REQUEST, "sign-in has ended");
  await state("redirect", "signed-out-by-redirect", REQUEST, "sign-in has ended");
  await state("403", "no-access", "/app", "may not read the hub");
});

// ── the service worker: what it keeps, the lab out of reach, a new release ──
await step("service-worker", async (opened) => {
  const page = await opened(400);
  await installed(page);
  for (const path of Object.values(VIEWS)) await go(page, path);
  await go(page, READING);
  out.controlled = await page.evaluate(() => Boolean(navigator.serviceWorker.controller));
  const kept = () => page.evaluate(async () => {
    const stores = {};
    for (const name of await caches.keys()) {
      const store = await caches.open(name);
      stores[name] = {};
      for (const r of await store.keys()) stores[name][new URL(r.url).pathname] = await (await store.match(r)).text();
    }
    return { stores, local: { ...localStorage }, session: { ...sessionStorage }, databases: (await indexedDB.databases()).map((d) => d.name) };
  });
  out.kept = await kept();
  await edge(page, "gone"); // the edge ends every connection without a word
  out.away = {};
  for (const [name, path] of Object.entries(VIEWS)) {
    if (name === "no-such-page") continue;
    await page.goto(base + path);
    await heading(page, "can't reach");
    out.away[name] = await page.locator("#app").innerText();
  }
  await picture(page, "out-of-reach");
  await edge(page, "busy");
  await page.getByRole("button", { name: "Try again" }).click();
  await heading(page, "Daily brief");
  const before = Object.keys((await kept()).stores);
  await edge(page, "release");
  await go(page, "/app");
  await until(page, () => caches.keys(), (names) => names.length === 1 && names[0] !== before[0]);
  await go(page, "/app"); // the next start
  out.release = { before, after: Object.keys((await kept()).stores), started: await page.evaluate(() => window.released === true) };
});

// ── the app opens although the phone's cache storage fails ──
await step("cache-storage-fails", async (opened) => {
  const page = await opened(400);
  await installed(page);
  const worker = page.context().serviceWorkers().find((w) => w.url().endsWith("/app/sw.js"));
  await worker.evaluate(() => {
    self.failed = 0;
    self.caches.open = () => { self.failed += 1; return Promise.reject(new Error("storage failed")); };
  });
  await go(page, "/app/lab");
  const titles = [await title(page)];
  await page.reload();
  await drawn(page);
  titles.push(await title(page));
  out[where] = {
    titles, failed: await worker.evaluate(() => self.failed), controlled: await page.evaluate(() => Boolean(navigator.serviceWorker.controller)),
  };
  await picture(page, where);
});

// ── the app is taken off the hub: the phone gives the old version up by itself ──
await step("app-taken-off", async (opened) => {
  const page = await opened(400);
  await installed(page);
  // about a second after a visit the browser looks for a new worker: let that be over
  await page.waitForTimeout(2000);
  const got = { before: await page.evaluate(left) };
  await edge(page, where);
  await page.goto(base + "/app"); // still the old worker's
  await heading(page, "no phone app");
  Object.assign(got, { title: await title(page), screen: await page.locator("#view").innerText(), links: await links(page) });
  await picture(page, where);
  await until(page, left, (now) => !now.stores.length);
  const next = await page.goto(base + "/app");
  got.next = [next.status(), await title(page), await page.evaluate(() => document.querySelector("a")?.getAttribute("href") ?? null)];
  await picture(page, where + "-next-start");
  got.after = await until(page, left, (now) => !now.workers && !now.stores.length);
  out[where] = got;
});

// ── the same with a hub from before the app: the button of that screen does it ──
await step("older-hub", async (opened) => {
  const page = await opened(400);
  await installed(page);
  const got = { before: await page.evaluate(left) };
  await edge(page, where);
  await page.goto(base + "/app");
  await heading(page, "no phone app");
  got.links = await links(page);
  await page.getByRole("button", { name: "Load the new app" }).click();
  await page.waitForFunction(() => !document.getElementById("app") && document.body?.textContent, null, { timeout: 15000 });
  got.next = await page.evaluate(() => document.body.textContent);
  got.after = await until(page, left, (now) => !now.workers && !now.stores.length);
  out[where] = got;
});

// ── one lost round: the view comes back where its reader was ──
await step("lost-round", async (opened) => {
  const page = await opened(400);
  await installed(page);
  await go(page, "/app/lab");
  const fold = page.locator("#view details.fold summary");
  await fold.click();
  await fold.focus();
  await page.evaluate(() => { document.getElementById("view").scrollTop = 300; });
  const spot = () => page.evaluate(() => [
    Math.round(document.getElementById("view").scrollTop), document.activeElement.textContent, document.querySelectorAll("#view details[open]").length]);
  const before = await spot();
  await edge(page, "gone");
  await hide(page, true);
  await hide(page, false); // the return asks at once
  await heading(page, "can't reach");
  const lost = await page.locator("#app").innerText();
  await edge(page, "busy");
  await page.getByRole("button", { name: "Try again" }).click();
  await heading(page, "Lab");
  out[where] = { before, lost, after: await spot() };
});

// ── back, forward, reload; the keyboard; the focus ──
await step("moving-about", async (opened) => {
  const page = await opened(400);
  await edge(page, "busy");
  const at = async () => [new URL(page.url()).pathname, await title(page), await page.evaluate(() => document.activeElement.nodeName)];
  out.moves = [];
  await go(page, "/app");
  await page.getByRole("link", { name: "Lab", exact: true }).click();
  await drawn(page);
  out.moves.push(await at());
  await page.locator("#view a.pin").first().focus();
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => document.querySelector("h1").textContent === "Reading");
  await drawn(page);
  out.moves.push(await at());
  await page.reload();
  await drawn(page);
  out.moves.push(await at());
  await page.goBack();
  await drawn(page);
  out.moves.push(await at());
  await page.goForward();
  await drawn(page);
  out.moves.push(await at());
  await go(page, "/app/lab");
  await page.evaluate(() => document.getElementById("view").focus());
  await page.keyboard.press("PageDown");
  out.scrolled = await until(page, () => document.getElementById("view").scrollTop, (top) => top > 0);
  await go(page, "/app");
  out.stops = [];
  for (let n = 0; n < 60; n += 1) {
    await page.keyboard.press("Tab");
    const stop = await page.evaluate(() => {
      const n = document.activeElement;
      return n === document.body ? ["", "", true] : [n.id, n.textContent.trim(), getComputedStyle(n).outlineStyle !== "none"];
    });
    out.stops.push(stop);
    if (stop[1] === "More") break;
  }
});

// ── asking: every 30 seconds, not while hidden, at once on return ──
await step("asking", async (opened) => {
  const page = await opened(400, { serviceWorkers: "block" });
  await edge(page, "busy");
  await page.clock.install();
  await go(page, "/app");
  const count = async () => (await edge(page)).asked;
  // an answer has arrived and the app has planned its next round
  const asks = async (act) => {
    const answer = page.waitForResponse((r) => r.url().includes(".json") && !r.url().includes("__edge"));
    await act();
    await (await answer).finished();
    await page.waitForTimeout(200);
  };
  const steps = [await count()];
  for (let n = 0; n < 2; n += 1) {
    await asks(() => page.clock.runFor(30000));
    steps.push(await count());
  }
  await hide(page, true);
  await page.clock.runFor(300000);
  await page.waitForTimeout(200);
  steps.push(await count());
  await asks(() => hide(page, false));
  steps.push(await count());
  out.asked = steps.map((n) => n - steps[0]);
});

await browser.close();
console.log(JSON.stringify(out));
