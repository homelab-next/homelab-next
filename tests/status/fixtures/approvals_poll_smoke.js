// SPDX-License-Identifier: Apache-2.0
// Drives the Approvals page's background poll in jsdom against a live hub (argv: base URL, JSON
// headers).  Types into one card, prints "READY", waits for a line on stdin (the pytest wrapper
// changes the broker's rows meanwhile), lets the page poll, and prints one JSON object.
const { JSDOM } = require("jsdom");
const base = process.argv[2];
const headers = JSON.parse(process.argv[3]);

async function main() {
  const res = await fetch(base + "/approvals?refresh=30", { headers });
  const html = await res.text();
  const log = { fetches: [], scrolls: 0 };
  const dom = new JSDOM(html, {
    url: base + "/approvals?refresh=30",
    runScripts: "dangerously",
    pretendToBeVisual: true,
    beforeParse(window) {
      const st = window.setTimeout.bind(window);
      window.setTimeout = (f, ms, ...a) => st(f, Math.min(ms || 0, 120), ...a); // 30 s -> 120 ms
      window.scrollBy = () => { log.scrolls += 1; };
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
  const card = (n) => d.getElementById("req-" + n.toString(16).padStart(16, "0"));
  out.noscript_meta = !!d.querySelector("head noscript");
  out.meta_refresh_live = !!d.querySelector("head > meta[http-equiv=refresh]");
  out.poll_attr = d.querySelector(".aps").getAttribute("data-poll");
  out.cards_before = d.querySelectorAll(".pane").length;

  // card 1: a note being typed, the caret in the middle of it, the field focused
  const c1 = card(1);
  const note = c1.querySelector("form.act input[name=note]");
  note.focus();
  note.value = "half a thought, still typing";
  note.setSelectionRange(6, 6);
  const stamp = () => c1.querySelector("input[name=token]").value;
  const before = stamp();
  const meta1 = c1.querySelector(".meta");
  // card 2: its edit box open with an edit under way, not focused
  const c2 = card(2);
  c2.querySelector(".editbox").open = true;
  const area = c2.querySelector("textarea[name=modified_text]");
  area.value = area.value + "\nan unsaved edit";
  // card 3: merely expanded; card 4: untouched
  const c3 = card(3);
  c3.querySelector("details").open = true;
  const c4 = card(4);
  // card 6: expanded and being read, nothing about it changes
  const c6 = card(6);
  c6.querySelector("details").open = true;

  await new Promise((r) => { console.log("READY"); process.stdin.once("data", r); });
  await wait(900); // several polls

  out.polls = log.fetches.filter((f) => f[0] === "GET" && /refresh=30/.test(f[1])).length;
  out.posts = log.fetches.filter((f) => f[0] === "POST").length;
  out.location = w.location.pathname + w.location.search;
  // the typed note: same node, same text, same caret, still focused
  out.note_same_node = card(1) === c1 && c1.querySelector("form.act input[name=note]") === note;
  out.note_value = note.value;
  out.note_caret = [note.selectionStart, note.selectionEnd];
  out.note_focused = d.activeElement === note;
  out.token_refreshed = stamp() !== before;
  out.meta_replaced = c1.querySelector(".meta") !== meta1;
  out.badge1 = c1.querySelector(".meta").textContent;
  // the open edit box: same node, the edit kept, still open
  out.edit_same_node = card(2) === c2;
  out.edit_value_kept = area.value.endsWith("an unsaved edit");
  out.edit_open = c2.querySelector(".editbox").open;
  out.edit_gone_notice = c2.querySelector(".fb") ? c2.querySelector(".fb").textContent : null;
  out.edit_buttons_disabled = [...c2.querySelectorAll("button")].every((b) => b.disabled);
  // the expanded card was re-rendered (its request was approved elsewhere) and stayed expanded
  out.c3_replaced = card(3) !== c3;
  out.c3_open = card(3).querySelector("details").open;
  out.c3_needs = card(3).getAttribute("data-needs");
  out.c3_forms = card(3).querySelectorAll("form").length;
  // the decided one left, a new one arrived, the count follows
  out.c4_gone = card(4) === null && !d.contains(c4);
  out.c6_same_node = card(6) === c6 && c6.querySelector("details").open;
  out.c5_arrived = card(5) !== null;
  out.cards_after = d.querySelectorAll(".pane").length;
  out.cnt_after = d.querySelector(".cnt").textContent;
  out.order = [...d.querySelectorAll(".pane")].map((p) => parseInt(p.id.slice(4), 16));
  out.grounding = d.querySelector("#grounding").textContent;
  console.log(JSON.stringify(out));
  w.close();
  process.exit(0);
}
main().catch((e) => { console.error(e); process.exit(1); });
