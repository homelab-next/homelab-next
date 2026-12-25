// SPDX-License-Identifier: Apache-2.0
// Sending an agent in headless Chromium (driven by tests/browser/test_hub_send_browser.py), behind a
// stand-in for the edge that signs every request in: in the app from the card of one item, and on the
// website's page of another with scripts off, and what the agent found on both.  Prints one JSON object for the Python test to judge.
// Usage: node send_smoke.mjs <base url> <agent>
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

const [, , base, agent] = process.argv;
const out = { errors: [] };

async function open(how = {}) {
  const context = await browser.newContext({ viewport: { width: 400, height: 860 }, colorScheme: "dark", ...how });
  const page = await context.newPage();
  page.on("pageerror", (e) => out.errors.push(String(e)));
  page.on("console", (m) => m.type() === "error" && out.errors.push(m.text()));
  return { context, page };
}
const seen = async (page) => ({
  text: await page.evaluate(() => document.body.innerText),
  wide: await page.evaluate(() => document.documentElement.scrollWidth),
  path: new URL(page.url()).pathname,
});

/** What the agent found: folded first, then all of it, and whether anything in it became more than words. */
async function unfold(page, part) {
  const rest = part.locator("details", { hasText: "The whole answer" });
  const folded = !(await rest.locator("pre").isVisible());
  await rest.locator("summary").click();
  await rest.locator("pre").waitFor();
  return { folded, made: await rest.locator("a, img, script").count(), ...(await seen(page)) };
}

{
  const { context, page } = await open();
  await page.goto(base + "/app");
  await page.getByRole("button", { name: "Send an agent" }).first().click();
  const send = page.getByRole("button", { name: "Send " + agent });
  await page.locator("#agentnote").fill("look at the cable");
  out.step = await seen(page);
  await send.click(); // waits until the button takes a press
  await page.getByText(agent + " is on it").waitFor();
  out.app = await seen(page);
  out.found = await unfold(page, page.locator("#view"));
  await context.close();
}
{
  const { context, page } = await open({ javaScriptEnabled: false });
  await page.goto(base + "/hud/list?source=invariants&item=INV-002");
  await page.getByRole("link", { name: "Send an agent" }).click();
  out.form = await seen(page);
  await page.getByRole("button", { name: "Send " + agent }).click();
  await page.waitForURL(/said=/);
  out.page = await seen(page);
  out.website = await unfold(page, page.locator(".found"));
  await context.close();
}
await browser.close();
console.log(JSON.stringify(out));
