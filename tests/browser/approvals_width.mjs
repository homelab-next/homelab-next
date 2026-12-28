// SPDX-License-Identifier: Apache-2.0
// The Approvals page with records in a phone's and a computer's window (driven by
// tests/browser/test_approvals_width.py): at each width, how wide the page is folded and
// unfolded, and which of the records' targets are under 44 px.  With SHOTS=<dir>, one picture a
// width.  Usage: node approvals_width.mjs <page.html> <width>...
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

const TARGETS = "a[data-all], button, input:not([type=hidden]):not([type=checkbox]), select, summary, label.drill";
const [file, ...widths] = process.argv.slice(2);
const out = {};
for (const w of widths.map(Number)) {
  const page = await browser.newPage({ viewport: { width: w, height: 860 } });
  await page.goto("file://" + file);
  const measure = () => document.documentElement.scrollWidth;
  const folded = await page.evaluate(measure);
  if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/approvals-${w}.png`, fullPage: true });
  await page.evaluate(() => document.querySelectorAll("details").forEach((d) => (d.open = true)));
  const small = await page.evaluate(
    (sel) =>
      [...document.querySelectorAll("#records " + sel.split(", ").join(", #records "))]
        .filter((e) => e.getBoundingClientRect().height < 43.5)
        .map((e) => `${e.tagName} ${e.getAttribute("name") || e.textContent.trim().slice(0, 40)}`),
    TARGETS,
  );
  const panels = await page.evaluate(() => [...document.querySelectorAll("#records .aps-h b")].map((b) => b.textContent));
  out[w] = { folded, unfolded: await page.evaluate(measure), small, panels };
  await page.close();
}
// a hold is placed while another note arrives: the form it was pressed on stays where it is
if (process.env.LATER) {
  const fs = require("fs");
  const page = await browser.newPage({ viewport: { width: 390, height: 700 } });
  let loads = 0;
  await page.route("http://hub.test/**", async (route) => {
    const req = route.request();
    if (req.method() === "POST") {
      const said = { ok: true, request_id: "hold", outcome: "held", message: "On hold.", state_html: "", recent_html: "" };
      return route.fulfill({ contentType: "application/json", body: JSON.stringify(said) });
    }
    loads += 1;
    return route.fulfill({ contentType: "text/html", body: fs.readFileSync(loads > 1 ? process.env.LATER : file, "utf8") });
  });
  await page.goto("http://hub.test/approvals");
  const top = () => page.evaluate(() => document.getElementById("new-hold").getBoundingClientRect().top);
  await page.locator("#new-hold select[name=target]").selectOption({ index: 1 });
  await page.locator("#new-hold input[name=reason]").fill("backup");
  await page.locator("#new-hold button[value=hold]").scrollIntoViewIfNeeded();
  const before = await top();
  await page.locator("#new-hold button[value=hold]").click();
  await page.waitForSelector("#new-hold .fb");
  const arrived = await page.evaluate(() => document.body.textContent.includes("Arrived while you read"));
  out.moved = [before, await top(), arrived];
  await page.close();
}
// a cut card: Approve is dead until all of its text is on the page
if (process.env.CUT) {
  const fs = require("fs");
  out.cut = {};
  for (const width of [390, 1280]) {
    const open = async (note) => {
      const page = await browser.newPage({ viewport: { width, height: 860 } });
      await page.route("http://hub.test/**", async (route) => {
        const req = route.request();
        if (req.method() === "POST") {
          const id = new URLSearchParams(req.postData()).get("request_id");
          const said = { ok: false, outcome: "refused", request_id: id, message: "refused: not today" };
          return route.fulfill({ status: 403, contentType: "application/json", body: JSON.stringify(said) });
        }
        const file = req.url().includes("?note=") ? process.env[note] : process.env.CUT;
        return route.fulfill({ contentType: "text/html", body: fs.readFileSync(file, "utf8") });
      });
      await page.goto("http://hub.test/approvals");
      return page;
    };
    const state = (page) => page.evaluate(() => {
      const card = document.querySelector("#records .pane[data-sha]");
      return {
        open: card.querySelector("details").open,
        approve: card.querySelector("button[value=approve]").disabled,
        deny: card.querySelector("button[value=deny]").disabled,
        end: card.textContent.includes("THE-END"),
      };
    });
    const got = {};
    let page = await open("WHOLE");
    got.before = await state(page);
    if (process.env.SHOTS) await page.locator("#records .pane[data-sha]").screenshot({ path: `${process.env.SHOTS}/approvals-cut-${width}.png` });
    await page.locator("#records button[value=deny]").click();
    await page.waitForSelector("#records .pane[data-sha] .fb");
    const s = await state(page);
    got.refused_deny = { approve: s.approve, deny: s.deny };
    await page.locator("#records a[data-all]").click();
    await page.waitForFunction(() => !document.querySelector("#records button[value=approve]").disabled);
    got.after = await state(page);
    await page.close();
    page = await open("CHANGED");
    await page.locator("#records a[data-all]").click();
    await page.waitForSelector("#records .pane[data-sha] .fb");
    got.changed = { ...(await state(page)), said: await page.locator("#records .pane[data-sha] .fb").textContent() };
    await page.close();
    out.cut[width] = got;
  }
}
await browser.close();
console.log(JSON.stringify(out));
