// SPDX-License-Identifier: Apache-2.0
// The records' forms of the Approvals page, pressed in jsdom against a live hub (argv: base URL,
// JSON headers).  Prints one JSON object of observations; the pytest wrapper asserts them.
const { JSDOM } = require("jsdom");
const base = process.argv[2];
const headers = JSON.parse(process.argv[3]);

async function main() {
  const res = await fetch(base + "/approvals", { headers });
  const html = await res.text();
  const log = { loads: 1 };
  const dom = new JSDOM(html, {
    url: base + "/approvals",
    runScripts: "dangerously",
    pretendToBeVisual: true,
    beforeParse(window) {
      window.fetch = (u, o = {}) =>
        fetch(new URL(u, base), { ...o, headers: { ...headers, ...(o.headers || {}), Origin: base } });
    },
  });
  const w = dom.window;
  const d = w.document;
  w.addEventListener("beforeunload", () => { log.loads += 1; });
  const out = {};
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  const until = async (seen) => { for (let i = 0; i < 400 && !seen(); i++) await wait(50); };
  const panel = (title) => [...d.querySelectorAll(".aps")].find((a) => a.querySelector(".aps-h b").textContent === title);
  const count = (title) => panel(title).querySelector(".cnt").textContent;

  const fs = require("fs");
  const [inbox, first, typed, changes] = process.argv.slice(4);
  const byId = (id) => d.getElementById(id);
  const notes = () => panel("Notes waiting for your decision");

  const card = byId(first);
  card.querySelector("button[value=approve]").click();
  await until(() => card.querySelector(".state") && !card.querySelector("form"));
  out.note_state = card.querySelector(".state").textContent;
  out.note_count = count("Notes waiting for your decision");

  // the person is typing into one note; meanwhile another changes and a new one arrives
  const note = () => byId(typed).querySelector("input[name=note]");
  note().value = "keep me";
  const digest = () => byId(changes).querySelector("input[name=digest]").value;
  const before = digest();
  out.new = changes.replace("c-changes", "0-new");
  fs.writeFileSync(inbox + "/" + out.new, fs.readFileSync(inbox + "/" + typed, "utf8").replace("b-typed", "0-new"));
  fs.appendFileSync(inbox + "/" + changes, "and also this\n");

  const hold = byId("new-hold").querySelector("form.act");
  hold.querySelector("select[name=target]").value = "service.restart";
  hold.querySelector("input[name=reason]").value = "backup";
  hold.querySelector("button[value=hold]").focus();
  hold.querySelector("button[value=hold]").click();
  await until(() => byId(out.new) && byId("new-hold").querySelector(".fb"));
  out.held_said = byId("new-hold").querySelector(".fb").textContent;
  out.held_count = count("On hold");
  out.typed_after_hold = note().value;
  out.focus_after_hold = d.activeElement.tagName;
  out.form_after_hold = ["select[name=target]", "input[name=reason]"].map((s) => byId("new-hold").querySelector(s).value);
  out.changed_said = byId(changes).querySelector(".fb").textContent;
  out.changed_dead = [...byId(changes).querySelectorAll("button")].every((b) => b.disabled);
  out.changed_digest_kept = digest() === before;
  out.order = [...notes().querySelectorAll(".pane")].map((p) => p.id);

  const form = byId("new-call").querySelector("form.act");
  form.querySelector("input[name=title]").value = "Real";
  form.querySelector("input[name=drill]").click();
  const card2 = byId("new-call");
  form.querySelector("button[value=call]").click();
  await until(() => card2.querySelector("input[name=sure]"));
  await wait(100);
  out.confirm = card2.querySelector(".fb").textContent;
  const yes = card2.querySelectorAll("button[value=call]");
  out.first_button_gone = yes.length === 1;
  out.confirm_button = yes[0].textContent;
  out.confirm_dead = yes[0].disabled;
  yes[0].click();
  await wait(300);
  out.calls_before_yes = Number(count("Call everyone in"));
  await wait(900);
  yes[0].click();
  await until(() => count("Call everyone in") === "1");
  out.calls_after_yes = count("Call everyone in");
  out.typed_after_call = note().value;
  out.navigations = log.loads;
  console.log(JSON.stringify(out));
  w.close();
}
main().catch((e) => { console.error(e); process.exit(1); });
