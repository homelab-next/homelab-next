// SPDX-License-Identifier: Apache-2.0
// The search of the memory page, typed into in jsdom against a live hub (argv: base URL, JSON
// headers).  Prints one JSON object of observations; the pytest wrapper asserts them.
const { JSDOM } = require("jsdom");
const base = process.argv[2];
const headers = JSON.parse(process.argv[3]);

async function main() {
  const res = await fetch(base + "/memory?tab=all", { headers });
  const html = await res.text();
  let asked = 0;
  const dom = new JSDOM(html, {
    url: base + "/memory?tab=all",
    runScripts: "dangerously",
    beforeParse(window) {
      window.fetch = () => { asked += 1; return Promise.reject(new Error("no")); };
    },
  });
  const w = dom.window;
  const d = w.document;
  const shown = () => [...d.querySelectorAll(".mrow")].filter((r) => !r.hidden).length;
  const put = (id, value, event) => {
    d.getElementById(id).value = value;
    d.getElementById(id).dispatchEvent(new w.Event(event));
    return [shown(), d.getElementById("mem-n").textContent];
  };
  const out = { bar_hidden: d.getElementById("mem-find").hidden, start: shown() };
  out.word = put("mem-q", "KETTLE", "input");
  out.file = put("mem-q", "jobs.md", "input");
  out.none = put("mem-q", "no such words", "input");
  out.cleared = put("mem-q", "", "input");
  out.source = put("mem-src", "agents", "change");
  put("mem-src", "", "change");
  out.always = put("mem-load", "1", "change");
  out.needed = put("mem-load", "0", "change");
  out.asked = asked;
  out.scripts = d.querySelectorAll("script").length;
  console.log(JSON.stringify(out));
  w.close();
}
main().catch((e) => { console.error(e); process.exit(1); });
