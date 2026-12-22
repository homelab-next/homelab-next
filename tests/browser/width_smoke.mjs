// SPDX-License-Identifier: Apache-2.0
// How wide the hub's pages are in a phone's window (driven by tests/browser/test_phone_width.py):
// opens each file at 400 px in headless Chromium, measures it folded and with every <details>
// unfolded, and finds station names that are drawn over each other.  Prints one JSON object:
// {"<file>": {"folded": px, "unfolded": px, "over": ["name / name", ...]}}.
// Usage: node width_smoke.mjs <page.html>...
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

const width = () => document.documentElement.scrollWidth;
const over = () => {
  const names = [...document.querySelectorAll(".stn b")].map((el) => {
    const text = document.createRange();
    text.selectNodeContents(el);
    return { name: el.textContent, lines: [...text.getClientRects()] };
  });
  const hit = (a, b) =>
    a.left < b.right - 1 && b.left < a.right - 1 && a.top < b.bottom - 1 && b.top < a.bottom - 1;
  const out = [];
  names.forEach((a, i) =>
    names.slice(i + 1).forEach((b) => {
      if (a.lines.some((x) => b.lines.some((y) => hit(x, y)))) out.push(a.name + " / " + b.name);
    }),
  );
  return out;
};

const out = {};
for (const path of process.argv.slice(2)) {
  const page = await browser.newPage({ viewport: { width: 400, height: 860 } });
  await page.goto("file://" + path);
  const folded = await page.evaluate(width);
  await page.evaluate(() => document.querySelectorAll("details").forEach((d) => (d.open = true)));
  out[path] = { folded, unfolded: await page.evaluate(width), over: await page.evaluate(over) };
  await page.close();
}
await browser.close();
console.log(JSON.stringify(out));
