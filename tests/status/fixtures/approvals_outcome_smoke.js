// SPDX-License-Identifier: Apache-2.0
// Drives the Approvals page's one script in jsdom against a live hub, losing or replacing the answers
// to its decisions (argv: base URL, JSON headers, scenario, JSON argument).  The background poll's
// 30 s is 100 ms here.  Prints one JSON object; the pytest wrapper asserts it.
// With --serve (tests/status/app_driver.py) every line of stdin is one scenario, {base, headers,
// scenario, arg}, and every line of stdout its answer, {out, stdout, stderr}: what run() makes has
// its window, timers, storage, fetch and console inside it, so no scenario sees another's.  One that
// cannot be run answers {broke} and ends the process.  A scenario that waits for a line of its test
// in the middle needs a process of its own.
"use strict";
const { Console } = require("console");
const { Writable } = require("stream");
const { JSDOM, VirtualConsole } = require("jsdom");
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
// resolves when the page first shows what is asked for; fails loudly if it never does
function shows(window, what, name) {
  return new Promise((done, fail) => {
    if (what()) { done(); return; }
    const late = setTimeout(() => fail(new Error("never shown: " + name)), 20000);
    const seen = new window.MutationObserver(() => {
      if (what()) { seen.disconnect(); clearTimeout(late); done(); }
    });
    seen.observe(window.document, { subtree: true, childList: true, attributes: true, characterData: true });
  });
}

// io: the scenario's fetch and console, and pause(word), which says a word and waits for a line
async function run({ base, headers, scenario, arg }, io) {
  const post = (url, o) =>
    io.fetch(url, { ...o, headers: { ...headers, ...(o.headers || {}), Origin: base } });
  const res = await io.fetch(base + "/approvals?refresh=30", { headers });
  // what the next decision meets; and a gate that holds back the next poll's answer
  const net = { post: (url, o) => post(url, o), gate: null };
  // polls(): a board asked for from now on has been merged (the next one is only asked for after)
  let asked = 0;
  const waiting = [];
  const polls = (n = 2) => new Promise((done) => waiting.push({ at: asked + n, done }));
  const counted = () => {
    asked += 1;
    waiting.filter((w) => asked >= w.at).forEach((w) => { waiting.splice(waiting.indexOf(w), 1); w.done(); });
  };
  // arrives(): the hub's answer to such a board request is here (asked is not enough: a decision
  // sent after the request may still reach the hub before it)
  const due = [];
  const arrives = (match) => new Promise((done) => due.push({ match, done }));
  const arrived = (url, held) => {
    due.filter((w) => w.match(url, held)).forEach((w) => { due.splice(due.indexOf(w), 1); w.done(); });
  };
  const heldBoard = () => arrives((url, held) => held);
  const dom = new JSDOM(await res.text(), {
    url: base + "/approvals?refresh=30",
    runScripts: "dangerously",
    pretendToBeVisual: true,
    virtualConsole: new VirtualConsole().forwardTo(io.console),
    beforeParse(window) {
      const st = window.setTimeout.bind(window);
      window.setTimeout = (f, ms, ...a) => st(f, Math.min(ms || 0, 100), ...a);
      window.scrollBy = () => {};
      window.fetch = async (u, o = {}) => {
        const url = new URL(u, base);
        if ((o.method || "GET") === "POST") { return net.post(url, o); }
        const gate = net.gate;
        counted();
        const got = await post(url, o);
        arrived(url, !!gate);
        if (gate) { await gate; }
        return got;
      };
    },
  });
  const d = dom.window.document;
  const card = () => d.querySelector(".pane");
  const first = card();
  const look = () => ({
    there: d.contains(first),
    said: first.querySelector(".fb") ? first.querySelector(".fb").textContent : null,
    above: first.querySelector(".fb") ? Boolean(first.querySelector(".fb").compareDocumentPosition(first.querySelector(".aptext")) & 4) : null,
    html: first.querySelector(".fb") ? first.querySelector(".fb").children.length : 0,
    buttons: first.querySelectorAll("button:not([disabled])").length,
    marked: first.hasAttribute("data-lost"),
    state: first.querySelector(".state") ? first.querySelector(".state").textContent : null,
  });
  const press = (name) => first.querySelector("form.act button." + name).click();
  const says = (start) => shows(dom.window, () => (look().said || "").startsWith(start), start);
  const stated = () => shows(dom.window, () => first.querySelector(".state"), "a state line");
  const drop = () => { throw new TypeError("the connection dropped"); };
  const lostAfter = async (url, o) => { await post(url, o); drop(); };
  // press with the answer lost this way; resolves once the page has been told so
  const lose = async (name, way) => {
    let done;
    const told = new Promise((r) => { done = r; });
    net.post = async (url, o) => {
      try { return await way(url, o); } finally { setTimeout(done, 10); }
    };
    press(name);
    await told;
  };
  // somebody else's tab: the same form, sent past this page's script
  const elsewhere = (decision) => {
    const body = new dom.window.URLSearchParams(new dom.window.FormData(first.querySelector("form.act")));
    body.set("decision", decision);
    return post(base + "/approvals/decide", {
      method: "POST", body: body.toString(),
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
    });
  };
  const out = {};

  if (scenario === "lost") {  // arg: [decision, did it arrive]
    let open;
    net.gate = new Promise((r) => { open = r; });  // no poll is merged before the first look
    await lose(arg[0], arg[1] ? lostAfter : drop);
    out.at_once = look();
    net.gate = null;
    open();
    // decided: the card says so; never arrived: it says it still waits
    await says(arg[1] ? "This request no longer" : "This request is still");
    out.after_polls = look();
  } else if (scenario === "again") {  // lost before it arrived, then given again
    await lose("approve", drop);
    await says("This request is still");
    out.marked_before = look().marked;
    net.post = post;
    press("approve");
    await stated();
    out.after = look();
  } else if (scenario === "again-refused") {  // lost after it arrived; the second press is refused
    net.gate = new Promise(() => {});  // no poll comes back before the second press
    await lose("approve", lostAfter);
    net.post = async () => new Response("refused: not awaiting approval\n", { status: 409 });
    press("approve");
    await says("refused");
    out.refused = look();
  } else if (scenario === "again-refused-then-polled") {
    let open;
    net.gate = new Promise((r) => { open = r; });
    await lose("approve", lostAfter);
    net.post = async () => new Response("refused: not awaiting approval\n", { status: 409 });
    press("approve");
    await says("refused");
    net.gate = null;
    open();
    await says("This request no longer");
    out.after_polls = look();
  } else if (scenario === "stale-poll") {  // a poll asked for before the loss says nothing
    let open;
    net.gate = new Promise((r) => { open = r; });
    await heldBoard();  // the hub's answer is in hand, from before the decision
    await lose("approve", lostAfter);
    net.gate = new Promise(() => {});  // and no later poll comes back
    const next = polls(1);  // asked for only once the stale one has been merged
    open();
    await next;
    out.after_stale = look();
  } else if (scenario === "in-flight") {  // a poll sees the decision before its answer is here
    let answer;
    const held = new Promise((r) => { answer = r; });
    let decided;
    const made = new Promise((r) => { decided = r; });
    net.post = async (url, o) => { const got = await post(url, o); decided(); await held; return got; };
    press(arg);
    await made;  // only a board asked for now shows the decision
    await polls();
    out.during = look();
    answer();
    await stated();
    out.after = look();
  } else if (scenario === "nothing-lost") {  // decided elsewhere while a note is being typed
    first.querySelector("form.act input[name=note]").value = "half a thought";
    await elsewhere("deny");
    await says("This request is no longer");
    out.after_polls = look();
  } else if (scenario === "answer") {  // arg: [status, body]; nothing reaches the hub
    net.gate = new Promise(() => {});
    net.post = async () => new Response(arg[1], { status: arg[0] });
    press("approve");
    await shows(dom.window, () => look().said !== null || look().state !== null, "an answer");
    out.after = look();
  } else if (scenario === "waits-again") {
    const note = () => card().querySelector("form.act input[name=note]");
    note().value = "half a thought";
    await lose("approve", lostAfter);
    await says("This request no longer");
    out.dead = { said: look().said, buttons: look().buttons };
    await io.pause("DEAD");
    const live = "form.act button:not([disabled])";
    await shows(dom.window, () => card().querySelector(live), "the live card");
    out.back = {
      said: card().querySelector(".fb") ? card().querySelector(".fb").textContent : null,
      buttons: card().querySelectorAll("button:not([disabled])").length,
      note: note().value,
    };
  } else if (scenario === "lost-then") {  // arg: [status, body] of the second press
    net.gate = new Promise(() => {});  // no board is merged between the two presses
    await lose("approve", drop);
    net.post = async () => new Response(arg[1], { status: arg[0] });
    press("approve");
    await shows(dom.window, () => look().said !== null && !look().said.startsWith("No answer"), "the second answer");
    out.after = look();
  } else if (scenario === "stale-after") {  // arg: "poll" or "chip": a board from before the answer
    let open, answer;
    const gate = new Promise((r) => { open = r; });
    const held = new Promise((r) => { answer = r; });
    net.gate = gate;
    const board = arg === "chip" ? arrives((url) => url.search.includes("sort=")) : heldBoard();
    if (arg === "chip") { d.querySelector(".aps .chips a[href*='sort=']").click(); }
    await board;  // the hub's answer is in hand, from before the decision
    net.post = async (url, o) => { const got = await post(url, o); await held; return got; };
    press("approve");
    answer();
    await stated();
    net.gate = new Promise(() => {});  // no later board comes back
    const next = polls(1);
    open();
    await next;
    out.after = { ...look(), address: dom.window.location.search };
  } else if (scenario === "on-file-lapses") {
    let open;
    net.gate = new Promise((r) => { open = r; });
    await heldBoard();
    await elsewhere("approve");
    first.querySelector("details.editbox").open = true;
    first.querySelector("textarea").value = "my edit\n";
    first.querySelector("form.edit button").click();
    await says("refused");
    net.gate = null;
    open();
    const step = async (word) => {
      await io.pause(word);
      await polls();
    };
    await step("REFUSED");
    out.no_approval = look().said;  // a token again, but nothing says an approval ran out
    await step("WAITS");
    out.lapsed = look().said;
    process.stdin.destroy();
  } else if (scenario === "settle-throws") {
    first.querySelector(".ap").insertAdjacentHTML = () => { throw new Error("settle broke"); };
    press("approve");
    await shows(dom.window, () => (look().said || "").includes("Your decision was recorded"), "recorded");
    await polls();
    out.after = look();
  } else if (scenario === "chip") {
    let answer;
    const held = new Promise((r) => { answer = r; });
    net.post = async (url, o) => { const got = await post(url, o); await held; return got; };
    press("approve");
    const chip = d.querySelector(".aps .chips a[href*='sort=']");
    if (!chip) { throw new Error("no sort chip"); }
    const board = arrives((url) => url.search.includes("sort="));
    chip.click();
    // no board is asked for while a decision is on its way: three polls go by instead
    await Promise.race([board, polls(3)]);
    await polls();
    out.during = { there: d.contains(first), address: dom.window.location.search };
    answer();
    await stated();
    out.after = look();
  } else if (scenario === "rights-gone") {
    headers["X-Auth-Request-Groups"] = arg;  // the viewer group only
    first.querySelector("form.act input[name=note]").value = "half a thought";
    await polls();
    out.after = look();
  } else if (scenario === "fault") {  // for the driver's own tests; arg: what goes wrong
    const w = dom.window;
    if (arg === "throws") { throw new Error("a fault that throws"); }
    if (arg === "hangs") { await new Promise(() => {}); }
    if (arg === "lingers") { setTimeout(() => {}, 30000); }  // a timer of node
    if (arg === "soon") { setTimeout(() => {}, 40); }  // one that is about to run
    if (arg === "rejects") { w.eval("Promise.reject(new Error('a fault nobody catches'))"); await wait(10); }
    if (arg === "leaves") {  // says what it found, then leaves something of every kind
      out.found = w.localStorage.length + w.sessionStorage.length;
      w.localStorage.setItem("left", "1");
      w.sessionStorage.setItem("left", "1");
      headers["X-Auth-Request-Groups"] = "nobody";
      w.eval("console.error('left by ' + 'the page'); setTimeout(() => { throw new Error('uncaught in a timer'); }, 1)");
      await wait(300);
      w.eval("setTimeout(() => console.error('a timer of the page ran on'), 100)");
    }
  } else if (scenario === "on-file") {
    let open;
    net.gate = new Promise((r) => { open = r; });  // no poll is merged until the answer is here
    await heldBoard();  // so any poll asked for earlier has been merged
    await elsewhere("approve");
    first.querySelector("details.editbox").open = true;
    first.querySelector("textarea").value = "my edit\n";
    first.querySelector("form.edit button").click();
    await says("refused");
    net.gate = null;
    open();
    await polls();
    out.after = {
      said: look().said,
      text: first.querySelector("textarea").value,
      deny: !first.querySelector("button.deny").disabled,
    };
  }
  return { out, window: dom.window };
}

async function once() {
  const [base, headers, scenario, arg] = process.argv.slice(2);
  const pause = async (word) => {
    console.log(word);
    await new Promise((r) => process.stdin.once("data", r));
  };
  const given = { base, headers: JSON.parse(headers), scenario, arg: JSON.parse(arg || "null") };
  const { out, window } = await run(given, { fetch, console, pause });
  console.log(JSON.stringify(out));
  window.close();
  process.exit(0);
}

// A scenario's own fetch.  Once it is over, no answer reaches its page and nothing more is sent, as
// when a process of its own had exited; rest() waits for the requests that are still under way.
function ownFetch() {
  const never = new Promise(() => {});
  const underWay = [];
  let over = false;
  return {
    fetch: (url, o) => {
      if (over) return never;
      // with its body already here, so that reading it needs nothing from the hub later (a new
      // Response rather than a clone: node 20 can cancel the body of a clone's source)
      const got = fetch(url, o).then(async (r) => new Response(r.body && await r.arrayBuffer(), r));
      underWay.push(got);
      return got.then((r) => (over ? never : r), (e) => (over ? never : Promise.reject(e)));
    },
    rest: async () => { over = true; await Promise.allSettled(underWay); },
  };
}

function ownConsole() {
  const said = { stdout: "", stderr: "" };
  const into = (name) => new Writable({ write(part, _, done) { said[name] += part; done(); } });
  return { said, console: new Console({ stdout: into("stdout"), stderr: into("stderr") }) };
}

const settle = async () => { for (let n = 0; n < 40; n += 1) await new Promise((done) => setImmediate(done)); };

/** Lets jsdom's own timers of 0 ms run (a moved selection, a stored value): they may not be due yet. One that waits longer stays. */
const dueTimers = async (left) => {
  for (const end = performance.now() + 250; left() && performance.now() < end;) await new Promise((done) => setImmediate(done));
};

async function serve() {
  let own = ownConsole();
  const die = (err) => {
    const why = String((err && err.stack) || err) + "\n" + own.said.stderr.slice(-4000);
    process.stdout.write(JSON.stringify({ broke: why }) + "\n", () => process.exit(1));
  };
  process.on("uncaughtException", die);
  process.on("unhandledRejection", die);
  const pause = async (word) => { throw new Error("needs a process of its own, to say " + word); };
  const timersOfNode = () => process.getActiveResourcesInfo().filter((kind) => kind === "Timeout").length;
  for await (const line of require("readline").createInterface({ input: process.stdin, crlfDelay: Infinity })) {
    try {
      own = ownConsole();
      const net = ownFetch();
      const { out, window } = await run(JSON.parse(line), { fetch: net.fetch, console: own.console, pause });
      await net.rest();
      window.close();
      await settle(); // what comes late comes now, and is this scenario's
      await dueTimers(timersOfNode);
      if (timersOfNode()) throw new Error("the scenario left a timer of node running");
      process.stdout.write(JSON.stringify({ out, ...own.said }) + "\n");
    } catch (err) {
      die(err);
      return;
    }
  }
}

if (process.argv[2] === "--serve") serve();
else once().catch((e) => { console.error(e); process.exit(1); });
