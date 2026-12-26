// SPDX-License-Identifier: Apache-2.0
// Drives the Approvals page's one script in jsdom against a live hub (argv: base URL, JSON headers).
// Prints one JSON object of observations; the pytest wrapper asserts them.
const { JSDOM } = require("jsdom");
const base = process.argv[2];
const headers = JSON.parse(process.argv[3]);

async function main() {
  const res = await fetch(base + "/approvals", { headers });
  const html = await res.text();
  const log = { navigations: [], fetches: [] };
  const dom = new JSDOM(html, {
    url: base + "/approvals",
    runScripts: "dangerously",
    pretendToBeVisual: true,
    beforeParse(window) {
      window.fetch = (u, o = {}) => {
        const url = new URL(u, base);
        log.fetches.push([o.method || "GET", url.pathname + url.search]);
        return fetch(url, { ...o, headers: { ...headers, ...(o.headers || {}), Origin: base } });
      };
    },
  });
  const w = dom.window;
  const d = w.document;
  const out = {};
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  // until the page shows it, at most 20 s: a fixed wait was too short on a busy machine
  const until = async (seen) => { for (let i = 0; i < 400 && !seen(); i++) await wait(50); };
  out.cnt_before = d.querySelector(".cnt").textContent;
  out.cards_before = d.querySelectorAll(".pane").length;
  out.history_before = w.history.length;

  // 1. a chip swaps the board in place and replaces (not pushes) the history entry
  const chip = [...d.querySelectorAll(".chips a")].find((a) => /sort=oldest/.test(a.href));
  chip.dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true, button: 0 }));
  await until(() => /sort=oldest/.test(w.location.search));
  await wait(400);
  out.after_chip_url = w.location.pathname + w.location.search;
  out.history_after_chip = w.history.length;

  // 2. Approve in place
  const card = d.querySelector(".pane");
  const approve = card.querySelector("form.act button.approve");
  const form = approve.closest("form");
  // the text stands below the buttons, and the page's style alone shows it while the title is open
  const text = card.querySelector(".aptext"), title = card.querySelector("details");
  const shown = () => w.getComputedStyle(text).display !== "none";
  const above = (n) => Boolean(n.compareDocumentPosition(text) & 4);
  out.text = { above: above(form), shut: [title.open, shown()] };
  title.open = true;
  out.text.open = shown();
  form.querySelector("input[name=note]").value = "from jsdom";
  form.dispatchEvent(new w.Event("submit", { bubbles: true, cancelable: true }));
  // jsdom gives no submitter on a synthetic event: use the real path
  approve.click();
  await until(() => card.querySelector(".state") && !card.querySelector("form"));
  await wait(600);
  out.card_text = card.querySelector(".state") ? card.querySelector(".state").textContent : null;
  out.text.after = [above(card.querySelector(".state")), title.open, shown()];
  out.card_buttons_after = card.querySelectorAll("button").length;
  out.card_forms_after = card.querySelectorAll("form").length;
  out.card_needs = card.getAttribute("data-needs");
  out.cnt_after = d.querySelector(".cnt").textContent;
  out.recent_rows = d.querySelectorAll("#recent tbody tr").length;
  out.history_end = w.history.length;
  out.location_end = w.location.pathname + w.location.search;
  out.posts = log.fetches.filter((f) => f[0] === "POST").length;
  console.log(JSON.stringify(out));
  w.close();
}
main().catch((e) => { console.error(e); process.exit(1); });
