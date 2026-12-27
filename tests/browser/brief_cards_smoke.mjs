// SPDX-License-Identifier: Apache-2.0
// The daily brief's page in headless Chromium, without script (test_brief_cards_browser.py).
// Usage: node brief_cards_smoke.mjs <page url> [screenshot dir]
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

const [, , url, shots] = process.argv;
const out = [];
for (const width of [360, 390, 1280]) {
  for (const colorScheme of ["light", "dark"]) {
    const context = await browser.newContext({ viewport: { width, height: 860 }, colorScheme, javaScriptEnabled: false, deviceScaleFactor: 2 });
    const page = await context.newPage();
    await page.goto(url);
    const cards = page.locator("details.bc");
    const sign = () => cards.first().locator("summary").evaluate((n) => getComputedStyle(n, "::after").content);
    const closed = await sign();
    // Tab reaches the first card, Enter opens it
    let stops = 0;
    while (stops < 60 && !(await page.evaluate(() => document.activeElement.matches("details.bc > summary")))) {
      await page.keyboard.press("Tab");
      stops += 1;
    }
    await page.keyboard.press("Enter");
    const got = await page.evaluate(() => {
      const card = document.querySelector("details.bc");
      const text = card.querySelector(".al");
      const range = document.createRange();
      range.selectNodeContents(text);
      getSelection().removeAllRanges();
      getSelection().addRange(range);
      return {
        open: card.open, others: document.querySelectorAll("details.bc[open]").length, selected: String(getSelection()),
        page: document.documentElement.scrollWidth,
        small: [...document.querySelectorAll("details.bc > summary")].filter((n) => n.getBoundingClientRect().height < 44).length,
      };
    });
    await page.evaluate(() => getSelection().removeAllRanges());
    if (shots && width === 390) {
      const from = await page.evaluate(() => document.querySelector("details.bc").getBoundingClientRect().top + scrollY);
      await page.screenshot({ path: `${shots}/brief-page-390-${colorScheme}.png`, fullPage: true, clip: { x: 0, y: Math.max(from - 70, 0), width, height: 980 } });
    }
    out.push({ width, colorScheme, closed, opened: await sign(), ...got });
    await context.close();
  }
}
await browser.close();
console.log(JSON.stringify({ views: out }));
