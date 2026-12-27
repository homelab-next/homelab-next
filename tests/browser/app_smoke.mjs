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
  projects: "/app/projects", project: "/app/projects?project=PRJ-001", decision: "/app/projects?decision=1", hubs: "/app/hubs", brief: "/app/brief", "no-such-page": "/app/nothing",
};
const LARGE = ["now", "approvals", "request", "lab", "projects"]; // pictured with text of twice the size too
const out = { views: {}, states: {}, top: {}, short: {}, pressedAtTop: {}, website: {}, tags: [], errors: [], pictures: [], failed: {} };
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
  // the words of two tabs that touch (a request has its own bar and no tabs)
  const words = seen.filter((n) => n.matches("#tabs .tab > span:not(.badge)")).map((n) => { const r = document.createRange(); r.selectNodeContents(n); return r.getBoundingClientRect(); });
  words.slice(1).forEach((r, n) => { if (r.left < words[n].right + 2) cut.push("tab " + (n + 2)); });
  // what a hostile text (EVIL_HTML in test_app_script.py) would bring along: its nodes, its handlers
  // and styles, or a style of it at work
  const texts = [...document.querySelectorAll("#app .md, #app .md *")];
  const styled = (n) => { const s = getComputedStyle(n); return s.display === "none" || s.position === "fixed"; };
  const foreign = [...document.querySelectorAll("#app *")].filter((n) => n.matches("style, script, iframe, img, object, embed")
    || n.getAttributeNames().some((a) => a === "style" || a.startsWith("on"))).concat(texts.filter(styled)).map(name);
  return { foreign, texts: texts.length, cut, page: document.documentElement.scrollWidth, wide: wide.map(name), small: small.map(name), csp: window.csp, pwned: window.pwned ?? null };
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
        if (name === "hubs") await page.locator("#view summary").click(); // the code is behind a fold
        if (shown) await picture(page, name);
        if (shown && ["approvals", "request"].includes(name)) out.tags.push(...await page.evaluate(tagsOff));
        if (shown && name === "request") {
          out.text = await page.evaluate(() => {
            const text = document.querySelector("#view .md pre");
            return [text.scrollWidth, text.closest(".md").getBoundingClientRect().width];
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
  await state("approved", "approved-waiting-to-run", REQUEST, "lab to apply it");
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

// ── deciding: a real press, mouse, finger and keys, against the stand-in's broker ──
const HOLD = "#bar button.hold";
// what the page sends is counted in the page; the edge also sees what Chromium repeats by itself
const posted = async (page) => (await edge(page)).posted;
const viewText = (page) => page.locator("#app").innerText();
const post = (page, how) => page.request.get(base + "/__edge?post=" + how);
const says = (page, words) => page.waitForFunction((w) => document.getElementById("app").textContent.includes(w), words, { timeout: 30000 });
const ready = (page) => page.waitForFunction((s) => document.querySelector(s) && !document.querySelector(s).disabled, HOLD);
/** Of a request that was just opened: where its buttons are, and the line above them. */
const atTheTop = () => {
  const main = document.getElementById("view");
  const about = document.getElementById("about");
  const boxes = {};
  for (const b of document.querySelectorAll("#bar button")) {
    const r = b.getBoundingClientRect();
    const hit = document.elementFromPoint((r.left + r.right) / 2, (r.top + r.bottom) / 2);
    boxes[b.textContent.trim()] = { left: r.left, right: r.right, off: b.disabled, on: r.top >= 0 && r.bottom <= window.innerHeight && b.contains(hit) };
  }
  return { scrolled: main.scrollTop, below: main.scrollHeight - main.clientHeight, boxes, about: about.innerText.trim(),
    aboutLines: Math.round(about.getBoundingClientRect().height / parseFloat(getComputedStyle(about).lineHeight)) };
};
const middle = async (page, selector) => {
  const box = await page.locator(selector).boundingBox();
  return { x: box.x + box.width / 2, y: box.y + box.height / 2, box };
};
async function press(page, ms, away) {
  const at = await middle(page, HOLD);
  await page.mouse.move(at.x, at.y);
  await page.mouse.down();
  if (away) await page.mouse.move(at.x, at.box.y - 40);
  await page.waitForTimeout(ms);
  await page.mouse.up();
  await page.waitForTimeout(300);
}
/** The request opened anew, on a day of its own and a broker that has recorded nothing. */
async function opened_(page, day) {
  await edge(page, day);
  await post(page, "");
  await go(page, REQUEST);
}
/** What the app says and draws, at this width; a picture of it at 400. */
async function view(page, width, name) {
  out.views[`decide ${width} ${name}`] = { title: await title(page), ...await page.evaluate(fit) };
  if (width === 400) await picture(page, name);
  return viewText(page);
}

for (const width of [360, 400]) {
  await step(`decide views ${width}`, async (opened) => {
    const page = await opened(width, { serviceWorkers: "block" });
    await opened_(page, "low");
    await ready(page);
    await view(page, width, "request-low-risk");
    await page.getByRole("button", { name: "Deny", exact: true }).click();
    await view(page, width, "deny");
    await page.getByRole("button", { name: "Go back" }).click();
    await page.getByRole("button", { name: "Edit", exact: true }).click();
    await view(page, width, "edit");
    const height = { 360: 640, 400: 850 }[width];
    await page.setViewportSize({ width, height });
    for (const day of ["high", "unrated"]) {
      await opened_(page, day);
      await ready(page);
      out.top[`${width} ${height} ${day}`] = await page.evaluate(atTheTop);
      await view(page, width, `request-${day}-risk`);
    }
    await page.setViewportSize({ width, height: 1400 }); // a text that fits whole: nothing is below
    await opened_(page, "short");
    await ready(page);
    out.short[width] = await page.locator("#about").innerText();
    await page.setViewportSize({ width, height: 860 });
    await edge(page, "viewer");
    await go(page, REQUEST);
    out[`viewer ${width}`] = { buttons: await page.locator("#app button").count(), text: await view(page, width, "viewer") };
    await edge(page, "lapsed");
    await go(page, REQUEST);
    out[`lapsed ${width}`] = await view(page, width, "ended-unused");
  });
}

await step("from the top", async (opened) => {
  const page = await opened(360, { serviceWorkers: "block" });
  await page.setViewportSize({ width: 360, height: 640 });
  for (const day of ["high", "unrated"]) {
    await opened_(page, day);
    await ready(page);
    const before = (await edge(page)).posted;
    await press(page, 1200);
    await says(page, "Your approval is recorded.");
    const now = await edge(page);
    out.pressedAtTop[day] = [now.posted - before, now.filed];
  }
});

await step("website", async (opened) => {
  for (const width of [360, 1200]) {
    const page = await opened(width, { serviceWorkers: "block" });
    await opened_(page, "high");
    await page.goto(base + "/approvals");
    const shown = () => page.locator(".pane .aptext").first().isVisible();
    const shut = await shown();
    await page.locator(".pane summary .t").first().click();
    out.website[width] = { shut, open: await shown(), ...await page.evaluate(() => {
      const card = document.querySelector(".pane");
      const top = (s) => Math.round(card.querySelector(s).getBoundingClientRect().top + window.scrollY);
      return { title: top("summary"), approve: top("form.act button.approve"), text: top(".aptext"),
        height: card.querySelector(".aptext").offsetHeight, sets: card.querySelectorAll("form.act button.approve").length,
        wide: document.documentElement.scrollWidth > window.innerWidth };
    }) };
  }
});

await step("deciding", async (opened) => {
  const page = await opened(400, { serviceWorkers: "block", hasTouch: true });
  const got = {};
  let sent = 0;
  page.on("request", (r) => { if (r.method() === "POST") sent += 1; });
  const count = async (act) => {
    sent = 0;
    await act();
    return sent;
  };
  await opened_(page, "low");
  await ready(page);
  got.tap = await count(async () => { await page.locator(HOLD).tap(); await page.waitForTimeout(1500); });
  got.click = await count(async () => { await page.locator(HOLD).click(); await page.waitForTimeout(1500); });
  got.short = await count(() => press(page, 800));
  got.left = await count(() => press(page, 1200, true));
  const finger = await page.context().newCDPSession(page);
  const touch = (type, ...points) => finger.send("Input.dispatchTouchEvent", { type, touchPoints: points.map(([x, y], id) => ({ x, y, id })) });
  const fingers = async (act) => {
    await opened_(page, "low");
    await ready(page);
    const at = await middle(page, HOLD);
    return count(async () => {
      await touch("touchStart", [at.x, at.y]);
      await page.waitForTimeout(300);
      await act(at);
      await page.waitForTimeout(1000);
      await touch("touchEnd");
      await page.waitForTimeout(300);
    });
  };
  got.fingerStays = await fingers(async () => {});
  got.fingerSlips = await fingers((at) => touch("touchMove", [at.x, at.box.y - 60]));
  got.secondFinger = await fingers((at) => touch("touchStart", [at.x, at.y], [20, 200]));
  got.pageHidden = await fingers(() => hide(page, true));
  await hide(page, false);

  const keys = async (wait) => {
    await opened_(page, "low");
    await ready(page);
    await page.locator(HOLD).focus();
    return count(async () => {
      await page.keyboard.press("Enter");
      await page.waitForTimeout(wait);
      await page.keyboard.press("Enter");
      await page.waitForTimeout(500);
    });
  };
  got.keysTwice = await keys(4000);
  got.keysTooLate = await keys(5500);

  // another text while it is read: the hub answers 409, and the new one is shown
  await opened_(page, "low");
  await ready(page);
  await edge(page, "changed");
  got.changedPosts = await count(() => press(page, 1200));
  await says(page, "What changed");
  got.changed = await view(page, 400, "changed-text");
  got.filedOnChanged = (await edge(page)).filed;

  for (const how of ["lost-before", "lost-after"]) {
    await opened_(page, "low");
    await ready(page);
    await post(page, how);
    const before = await posted(page);
    got[how + " posts"] = await count(() => press(page, 1200));
    await says(page, how === "lost-before" ? "No answer came back" : "This is what is recorded");
    got[how + " at the edge"] = (await posted(page)) - before;
    got[how] = await view(page, 400, how === "lost-before" ? "lost-answer" : "lost-answer-recorded");
    got[how + " filed"] = (await edge(page)).filed;
  }

  await opened_(page, "low");
  await ready(page);
  await post(page, "slow");
  got.double = await count(async () => { await press(page, 1000); await press(page, 1000).catch(() => {}); });
  await says(page, "Your approval is recorded");
  got.doubleFiled = (await edge(page)).filed;
  got.waiting = await view(page, 400, "approved-and-waiting");

  // the form token ends after 30 minutes: read anew, never sent twice
  await opened_(page, "low");
  await ready(page);
  await edge(page, "half-an-hour-later");
  got.expired = await count(() => press(page, 1200));
  await says(page, "bad or expired form token");
  await ready(page);
  got.renewed = await count(() => press(page, 1200));
  await says(page, "Your approval is recorded");

  // approve with changes: an answer lost on the way says so under the box, the next press files it
  const changes = "Rotate the keys on sensor-2.example.com instead.";
  await opened_(page, "low");
  await ready(page);
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await page.locator("#edit").fill(changes);
  await ready(page);
  await post(page, "502");
  got["changes refused posts"] = await count(() => press(page, 1200));
  await says(page, "No answer came back");
  got["changes refused"] = await view(page, 400, "changes-not-filed");
  got["changes kept"] = await page.locator("#edit").inputValue();
  got["changes refused filed"] = (await edge(page)).filed;
  await post(page, "");
  await ready(page);
  got["changes posts"] = await count(() => press(page, 1200));
  await says(page, "Your approval with changes is recorded");
  got["changes filed"] = (await edge(page)).filed;

  // signed out on the press: a real trip to the sign-in and back to the same request
  await opened_(page, "low");
  await ready(page);
  await page.getByRole("button", { name: "Deny", exact: true }).click();
  await page.locator("#note").fill("not tonight");
  await post(page, "401");
  await page.getByRole("button", { name: "Deny this request" }).click();
  await heading(page, "sign-in has ended");
  got.signedOut = await viewText(page);
  await post(page, "");
  await page.getByRole("link", { name: "Sign in" }).click();
  await page.locator("#note").waitFor();
  got.back = [new URL(page.url()).search, await page.locator("#note").inputValue(), await page.evaluate(() => sessionStorage.length)];

  got.kept = await page.evaluate(async () => ({
    local: { ...localStorage }, session: { ...sessionStorage }, stores: await caches.keys(),
    databases: (await indexedDB.databases()).map((d) => d.name),
  }));
  out.deciding = got;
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

// ── a card of the daily brief: opened by the keyboard, it stays open over a new answer ──
out.cards = {};
await step("brief-card", async (opened) => {
  for (const [width, colorScheme] of [[360, "dark"], [400, "light"]]) {
    const page = await opened(width, { serviceWorkers: "block", colorScheme });
    await edge(page, "busy");
    await page.clock.install();
    await go(page, "/app/brief");
    const card = page.locator("#view details.bc").nth(1);
    await card.locator("summary").focus();
    await page.keyboard.press("Enter");
    const answer = page.waitForResponse((r) => r.url().includes("brief.json"));
    await page.clock.runFor(30000);
    await (await answer).finished();
    await page.waitForTimeout(200);
    const open = await card.evaluate((n) => n.open);
    const text = await card.innerText();
    const fits = await page.evaluate(fit);
    await picture(page, "brief-card-" + width);
    out.cards[width] = { open, text, fits };
  }
});

// ── the cards of the list, under a finger: a scroll approves nothing, a hold approves one ──
await step("list-cards", async (opened) => {
  const page = await opened(390, { serviceWorkers: "block", hasTouch: true, isMobile: true });
  await edge(page, "busy");
  await post(page, "");
  await go(page, "/app/requests");
  const holds = page.locator("#view .card .hold");
  await page.waitForFunction(() => document.querySelector("#view .card .hold:not([disabled])"));
  const finger = await page.context().newCDPSession(page);
  const middle = async (node) => {
    await node.scrollIntoViewIfNeeded();
    const box = await node.boundingBox();
    return { x: box.x + box.width / 2, y: box.y + box.height / 2 };
  };
  const tops = () => page.evaluate(() => [...document.querySelectorAll("#view .card.req")].map((n) => Math.round(n.offsetTop)));
  const got = { cards: await page.locator("#view .card.req").count(), buttons: await holds.count() };
  await page.locator("#view .card.req").last().getByRole("button", { name: "Deny", exact: true }).tap();
  await picture(page, "list-cards-390");
  let before = await posted(page);
  await page.setViewportSize({ width: 390, height: 520 }); // the list is longer than the screen
  await page.evaluate(() => { document.getElementById("view").scrollTop = 0; });
  const at = await middle(holds.first());
  const top = await page.evaluate(() => document.getElementById("view").scrollTop);
  // the finger lands on the button, rests, and then pulls the list up
  await finger.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [at] });
  await page.waitForTimeout(200);
  for (let n = 1; n <= 10; n += 1) await finger.send("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ x: at.x, y: at.y - 16 * n }] });
  await page.waitForTimeout(1200);
  await finger.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
  got.scrolled = (await page.evaluate(() => document.getElementById("view").scrollTop)) - top;
  got.byScroll = (await posted(page)) - before;
  before = await posted(page);
  const spot = await middle(holds.first());
  const standing = await tops();
  await finger.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [spot] });
  await page.waitForTimeout(1200);
  await finger.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
  await page.locator("#view .card.req .told").first().waitFor();
  got.byHold = (await posted(page)) - before;
  got.moved = (await tops()).map((y, n) => y - standing[n]);
  got.fits = await page.evaluate(fit);
  await picture(page, "list-cards-decided-390");
  out.listCards = got;
});

await browser.close();
console.log(JSON.stringify(out));
