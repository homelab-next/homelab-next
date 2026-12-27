// Live mode: the server's event stream feeds the board.
'use strict';

// Balls run only for what just happened, not for what was read from before the page opened.
const FRESH = 45000;

function connect() {
  if (A.stream) A.stream.close();
  const es = new WV.Stream('/api/live');
  A.stream = es;
  const on = (name, act) => es.addEventListener(name, (m) => { if (A.mode === 'live') act(JSON.parse(m.data)); });
  const again = (ms) => setTimeout(() => { if (A.mode === 'live' && A.stream === es) connect(); }, ms);
  es.onopen = () => { A.connected = true; };
  // The browser tries again by itself, unless it takes a server that is gone for a refusal. Then it has closed.
  es.onerror = () => {
    A.connected = false;
    if (es.readyState === 2) again(3000);
  };
  on('snapshot', (s) => {
    listRun(s.run);
    // The stream can begin anew under an open board: its cards stay until the project was asked for.
    const same = !!A.board && !!A.live.run && !!s.run && A.live.run.id === s.run.id;
    const noticed = same ? stillNoticed(s.noticed || []) : s.noticed || [];
    A.live = { run: s.run, agents: s.agents, events: s.events, locks: s.locks, noticed };
    noteMachine(s.machine);
    setNotes(s.skipped, s.notes);
    buildLive();
    openWanted();
    askProject();
  });
  on('info', setProject);
  on('noticed', setNoticed);
  on('machine', setMachine);
  on('events', liveEvents);
  on('agents', liveAgents);
  on('run', (run) => {
    const same = layoutKey(run) === layoutKey(A.live.run);
    listRun(run);
    A.live.run = run;
    if (same && A.board) A.board.run = run;
    else buildLive();
  });
  on('locks', setLocks);
  on('skipped', (n) => setNotes(n, A.notes));
  on('notes', (notes) => setNotes(A.skipped, notes));
  on('reload', () => again(300));
}

// The demo is a replay, but its computer and what is saved in its settings are told live, as they would be of a real wave:
// those parts of the stream alone.
function connectDemo() {
  const es = new WV.Stream('/api/live');
  const on = (name, act) => es.addEventListener(name, (m) => act(JSON.parse(m.data)));
  on('snapshot', (s) => setMachine(s.machine));
  on('info', setProject);
  on('machine', setMachine);
}

function setLocks(locks) {
  A.live.locks = locks;
  if (A.board) A.board.heldLocks = locks;
}

// The stream tells of wave-factory.toml only when it changes while the stream is open. An answer that something newer has
// overtaken counts no more.
async function askProject() {
  const told = ++A.told;
  const info = await getJson('/api/info');
  if (info && told === A.told && A.mode === 'live') setProject(info);
}

// Takes what the server says of the project, for the header, the notes and the next board.
function takeProject(info) {
  A.told++;
  A.info = info;
  showProject();
  showNotes();
}

function setProject(info) {
  takeProject(info);
  A.live.noticed = A.live.noticed.filter((n) => !n.leaves);
  hallChanged();
}

// A new list of the noticed programs, with those that left it: they stand in the config now, and when the page has not heard
// that yet, their cards wait for it.
function stillNoticed(list) {
  const all = [...list, ...(A.info.programs || [])].map((p) => WV.programKey(p.name));
  const leaving = A.live.noticed.filter((n) => !all.includes(WV.programKey(n.name)));
  return [...list, ...leaving.map((n) => ({ ...n, leaves: true }))];
}

function setNoticed(list) {
  A.live.noticed = stillNoticed(list);
  hallChanged();
}

// What the board is laid out of: the project, and each program that gets a card. A replay knows from its start what was
// noticed later: a hall that moves while one watches is worse.
function projectNow() {
  const live = A.mode === 'live', { noticed, events } = live ? A.live : A.replay.data;
  return WV.withPrograms(A.info, noticed, events, live ? A.order : []);
}

// The board is laid out anew only when a card or a station comes or goes: that ends the balls and the glows, and in a full
// hall it chooses anew which programs share a card. Else the cards take their new words where they are.
function hallChanged() {
  if (!A.board) return;
  const { L } = A.board, info = projectNow();
  // Everything but the words, so that whatever the layout comes to read of the project is not forgotten here.
  const parts = (i) => JSON.stringify({ ...i, project: '', notes: [], devices: i.devices.map((d) => d.name), programs: i.programs.map((p) => p.key) });
  if (parts(info) !== parts(L.info)) {
    // The balls run on the traces of the old board.
    A.balls.clear();
    return layAnew();
  }
  L.info = info;
  const holds = [...L.parts.values()].flatMap((p) => p.holds || []);
  for (const m of WV.machines(info).filter((x) => x.name)) {
    Object.assign(L.parts.get('m:' + m.key) || holds.find((p) => p.key === m.key), WV.cardWords(m));
  }
  showCrumbs();
}

// The computer as it is now. A replay of a real wave shows the past, of which nobody knows it.
const machineNow = () => (A.mode === 'live' || A.info.demo ? A.machine : null);

function noteMachine(m) {
  if (m && A.machine && m.killed > A.machine.killed) A.killedAt = Date.now();
  A.machine = m || null;
}

// The part of the board is there only while the computer can be read.
function setMachine(m) {
  const was = !!A.machine;
  noteMachine(m);
  if (A.board && was !== !!A.machine) layAnew();
}

// The board with another set of parts; a replay stays at its moment, and plays on or stands still as before.
function layAnew() {
  if (A.mode === 'live') return buildLive();
  rebuildReplay();
  applyUntil(A.replay.t);
}

// A run that began or ended since the list of runs was read brings a new list.
function listRun(run) {
  const known = run && A.runs.find((r) => r.id === run.id);
  if (run && (!known || known.status !== run.status)) loadRuns();
}

// What of a run the layout depends on.
const layoutKey = (run) => run && JSON.stringify([run.id, run.lanes, run.integrator, run.lenses, run.size, run.live, run.phases]);

function liveEvents(events) {
  if (!A.board) return;
  const fresh = Date.now() - FRESH;
  let n = 0;
  for (const e of events) {
    A.live.events.push(e);
    const balls = A.board.apply(e, e.t > fresh && n < 60);
    balls.forEach((b, i) => A.balls.spawn(b, (n + i) * 40));
    n += balls.length;
  }
  // A page left open keeps the newest only.
  if (A.live.events.length > 20000) A.live.events.splice(0, A.live.events.length - 20000);
}

function liveAgents(list) {
  // Who is there, and all that places an agent or names it: a change of any of it lays the board out anew.
  const DRAWN = ['phase', 'role', 'lens', 'label', 'engine', 'lane', 'runtime', 'host'];
  const same = A.board && list.length === A.board.agents.size && list.every((a) => {
    const drawn = A.board.agents.get(a.id);
    return !!drawn && DRAWN.every((k) => drawn[k] === a[k]);
  });
  A.live.agents = list;
  if (!same) return buildLive();
  for (const { id, state, outcome, start, end, tools, model, context, context_at, compacted } of list) {
    Object.assign(A.board.agents.get(id), { state, outcome, start, end, tools, model, context, context_at, compacted });
  }
  A.board.phases = WV.phaseTimes(list);
}

function buildLive() {
  const old = A.board, info = projectNow();
  A.order = info.programs.map((p) => p.key);
  A.board = new WV.Board(A.live.agents, A.live.run, info, !!machineNow());
  A.board.heldLocks = A.live.locks;
  for (const e of A.live.events) A.board.apply(e, false);
  A.board.t = Date.now();
  keepFocus(old);
  showEmpty();
}

// What a board without a wave says.
function showEmpty() {
  const empty = A.mode === 'live' && !A.live.run;
  $('empty').classList.toggle('hidden', !empty);
  if (!empty) return;
  const past = A.runs.length > 0;
  const cmd = (text, key) => WV.el('div', { class: 'cmd' }, WV.el('code', {}, text), WV.el('span', {}, WV.t(key)));
  $('empty').replaceChildren(
    WV.el('h2', {}, WV.t(past ? 'empty.idle' : 'empty.first')),
    WV.el('p', {}, WV.t(past ? 'empty.idle.text' : 'empty.first.text')),
    ...(past ? [WV.el('button', { onclick: () => setMode('replay') }, WV.t('empty.replay'))] : []),
    cmd('/wave-factory:plan', 'empty.plan'),
    cmd('wave-viewer --demo', 'empty.demo'),
  );
}
