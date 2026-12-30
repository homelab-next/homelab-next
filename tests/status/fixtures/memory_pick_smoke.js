// SPDX-License-Identifier: Apache-2.0
// The picking of the memory page, ticked in jsdom against a live hub (argv: base URL, JSON
// headers).  The form is not sent: its fields are read at submit.  Prints one JSON object.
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
  const id = (x) => d.getElementById(x);
  const sent = [];
  const form = id("mem-pick");
  form.addEventListener("submit", (e) => {
    if (!e.defaultPrevented) {
      sent.push(Object.fromEntries([...new w.FormData(form)].filter(([k]) => k !== "token")));
    }
    e.preventDefault();  // jsdom cannot navigate
  });
  const boxes = [...d.querySelectorAll(".mpick")];
  const tick = (...n) => n.forEach((i) => boxes[i].click());
  const offered = () => [...d.querySelectorAll("[data-to]")]
    .filter((b) => !b.hidden).map((b) => b.getAttribute("data-to"));
  const state = () => [!id("mem-bar").hidden, id("mem-picked").textContent, offered()];
  const out = { boxes: boxes.length, start: id("mem-bar").hidden };
  tick(1);  // the photo agent's
  out.one = state();
  tick(2);  // and one of the office
  out.two = state();
  out.none_said = !id("mem-none").hidden;
  id("mem-q").value = "printer";
  id("mem-q").dispatchEvent(new w.Event("input", { bubbles: true }));
  out.searched = state();
  id("mem-send").click();
  out.open = !id("mem-menu").hidden;
  id("mem-clear").click();
  out.cleared = [id("mem-bar").hidden, boxes.filter((b) => b.checked).length];
  id("mem-q").value = "";
  id("mem-q").dispatchEvent(new w.Event("input", { bubbles: true }));
  tick(1);
  id("mem-send").click();
  d.querySelector('[data-to="office"]').click();
  d.querySelector('[data-to="office"]').click();  // a second press sends nothing
  out.send = sent.splice(0);
  w.dispatchEvent(new w.Event("pageshow"));
  tick(2);
  id("mem-out").click();
  out.take = sent.splice(0);
  out.asked = asked;
  const kept = w.sessionStorage.getItem("mem-picked");
  out.after = {};
  for (const said of ["busy", "made", ""]) {  // the page a press leads back to
    const url = base + "/memory?tab=all" + (said ? "&said=" + said + "&n=2" : "");
    const next = new JSDOM(await (await fetch(url, { headers })).text(), {
      url,
      runScripts: "dangerously",
      beforeParse(window) { window.sessionStorage.setItem("mem-picked", kept); },
    });
    out.after[said] = [...next.window.document.querySelectorAll(".mpick")]
      .filter((b) => b.checked).map((b) => b.getAttribute("data-id"));
    next.window.close();
  }
  console.log(JSON.stringify(out));
  w.close();
}
main().catch((e) => { console.error(e); process.exit(1); });
