// The board's layout: every part's rectangle. Its height and its regions follow the wave: a small one needs no room
// for an integrator, a large one puts its lanes in two rows.
'use strict';

WV.W = 2200;

// The project's knowledge: [key, file]. What each is for is in the language files.
WV.BANKS = [
  ['agents', 'AGENTS.md'], ['spec', 'factory/SPEC.md'], ['decisions', 'factory/DECISIONS.md'],
  ['contracts', 'factory/CONTRACTS.md'], ['waves', 'factory/waves/'], ['open', 'factory/OPEN.md'],
  ['reds', 'factory/KNOWN-REDS.md'], ['rules', 'factory/BUILD-RULES.md'], ['upkeep', 'factory/UPKEEP.md'],
];

// A program is the same however its name is written: the config may say FFmpeg where the commands say ffmpeg.
WV.programKey = (name) => 'app-' + name.toLowerCase();
// What an event is aimed at, as the parts and the machines are called.
WV.targetKey = (target) => (target.startsWith('m:app-') ? target.toLowerCase() : target);

// The project with every program that gets a card: those its config names, in its order, then those `noticed` in this wave.
// Where both know one, the config's words count. `uses` is how often each ran by then. A page that is already open hands in
// the `order` of its cards, which stays.
WV.withPrograms = function (info, noticed, events, order = []) {
  const all = new Map(), uses = new Map();
  const add = (p, fresh) => {
    const key = WV.programKey(p.name);
    if (!all.has(key)) all.set(key, { key, name: p.name, note: p.note || '', fresh });
  };
  for (const p of info.programs || []) add(p, false);
  for (const p of noticed || []) add(p, true);
  for (const e of events) {
    if (e.kind !== 'app' || e.dir !== 'out') continue;
    const key = WV.targetKey(e.target).slice(2);
    uses.set(key, (uses.get(key) || 0) + 1);
  }
  const place = (p) => (order.includes(p.key) ? order.indexOf(p.key) : order.length);
  const programs = [...all.values()].sort((a, b) => place(a) - place(b));
  return { ...info, programs: programs.map((p) => ({ ...p, uses: uses.get(p.key) || 0 })) };
};

// The machines and their heights at rest; the project's devices and programs come after the quick checks.
WV.machines = (info) => [
  { key: 'compiler', h: 150 }, { key: 'tests', h: 120 }, { key: 'precheck', h: 84 },
  ...info.devices.map((d) => ({ key: 'dev-' + d.name, h: 72, name: d.name, note: d.note })),
  ...(info.programs || []).map((p) => ({ ...p, h: 72, program: true })),
  { key: 'web', h: 70 }, { key: 'files', h: 84 }, { key: 'git', h: 92 },
];

// What a card says of its device or program. A changed config can bring other words to a card that stays.
WV.cardWords = (m) => ({ name: m.name, note: m.note, ...(m.program ? { fresh: m.fresh } : {}) });

// A machine drawn smaller than this cannot be read.
const SMALLEST = 0.5;
const RACKS_X = 300, RACKS_W = 1400, RACKS_Y = 330, GAP = 16;

WV.layout = function (agents, run, info, computer) {
  const L = { parts: new Map(), racks: [], slotOf: new Map(), skeleton: [], routes: new Map(), info };
  const add = (p) => { p.cx = p.x + p.w / 2; p.cy = p.y + p.h / 2; L.parts.set(p.id, p); return p; };
  lanesOf(L, agents, run);
  heights(L);
  add({ id: 'owner', type: 'person', word: 'part.owner', x: 560, y: 36, w: 140, h: 128 });
  add({ id: 'quest', type: 'chip', word: 'part.quest', x: 730, y: 70, w: 230, h: 62 });
  add({ id: 'desk', type: 'desk', word: 'part.desk', x: 990, y: 36, w: 340, h: 130 });
  add({ id: 'helper', type: 'chip', word: 'part.helper', x: 1370, y: 70, w: 190, h: 62 });
  add({ id: 'locks', type: 'locks', word: 'part.locks', x: 1600, y: 36, w: 170, h: 130 });
  if (computer) add({ id: 'computer', type: 'computer', word: 'part.computer', x: 1790, y: 36, w: 380, h: 130 });
  add({ id: 'script', type: 'script', word: 'part.script', x: RACKS_X, y: 200, w: RACKS_W, h: 86 });
  const pitch = WV.clamp(L.y.gate / WV.BANKS.length, 100, 124);
  WV.BANKS.forEach(([k, file], idx) => add({
    id: 'b:' + k, type: 'bank', key: k, word: 'bank.' + k, note: file, idx, x: 30, y: 60 + idx * pitch, w: 214, h: pitch - 14,
  }));
  machineHall(L, add);
  WV.addStations(L, add);
  laneRacks(L, add, agents, run);
  if (L.integrator) {
    const rack = add({
      id: 'rack:' + WV.INTEGRATOR, type: 'rack', lane: WV.INTEGRATOR, integ: true, flat: true, idx: 0, row: 0,
      x: RACKS_X, y: L.y.int, w: RACKS_W, h: 195, slots: [],
    });
    L.racks.push(rack);
    WV.fillFlat(L, add, rack, agents.filter((a) => a.lane === WV.INTEGRATOR), run);
  }
  WV.skeleton(L);
  return L;
};

function lanesOf(L, agents, run) {
  const known = run ? run.lanes : [];
  L.lanes = known.map((l) => l.id);
  for (const a of agents) if (a.lane !== WV.INTEGRATOR && !L.lanes.includes(a.lane)) L.lanes.push(a.lane);
  // The page hears of agents and of the run one after the other: an agent may be there before its lane.
  L.about = new Map(known.map((l) => [l.id, l]));
  L.integrator = !!(run && run.integrator) || agents.some((a) => a.lane === WV.INTEGRATOR);
  L.rows = L.lanes.length > 6 ? 2 : 1;
}

// Where each band of the board begins.
function heights(L) {
  const racks = L.lanes.length > 1 || L.integrator ? 530 : 400;
  const end = RACKS_Y + racks;
  const y = { racks: RACKS_Y, racksEnd: end, bus: end + 6, rail: end + 42, int: end + 130 };
  y.gate = L.integrator ? y.int + 237 : end + 110;
  L.y = y;
}

function machineHall(L, add) {
  const all = WV.machines(L.info);
  const gap = 12, x = 1790, top = RACKS_Y, bottom = L.y.gate + (L.integrator ? 242 : 330);
  const scale = (list) => (bottom - top - gap * (list.length - 1)) / list.reduce((sum, m) => sum + m.h, 0);
  const list = gatherPrograms(all, (cards) => scale(cards) >= SMALLEST);
  const k = WV.clamp(scale(list), SMALLEST, 1.15);
  let y = top;
  // Every machine is counted for itself, also a program that has no card of its own.
  L.machines = all.map((m) => m.key);
  L.cards = list.length;
  L.gathered = new Set();
  list.forEach((m, idx) => {
    const own = m.name ? WV.cardWords(m) : { word: 'machine.' + m.key };
    if (m.program) own.program = true;
    if (m.holds) own.holds = m.holds;
    for (const p of m.holds || []) L.gathered.add(p.key);
    add({ id: 'm:' + m.key, type: 'machine', key: m.key, idx, x, y, w: 380, h: m.h * k, k, ...own });
    y += m.h * k + gap;
  });
  L.y.hallEnd = y - gap;
}

// Where even half their height is too much for all machines, the programs that ran least share one card, as few of them as
// it takes.
function gatherPrograms(all, fits) {
  const programs = all.filter((m) => m.program);
  if (fits(all) || programs.length < 2) return all;
  const byUse = programs.slice().sort((a, b) => b.uses - a.uses), last = programs[programs.length - 1];
  const cards = (own) => {
    const holds = programs.filter((p) => byUse.indexOf(p) >= own);
    return all.flatMap((m) => [...(holds.includes(m) ? [] : [m]), ...(m === last ? [{ key: 'apps', h: 72, program: true, holds }] : [])]);
  };
  let own = programs.length - 2;
  while (own > 0 && !fits(cards(own))) own--;
  return cards(own);
}

function laneRacks(L, add, agents, run) {
  const perRow = Math.max(1, Math.ceil(L.lanes.length / L.rows));
  const h = (L.y.racksEnd - RACKS_Y - (L.rows - 1) * GAP) / L.rows;
  const w = (RACKS_W - (perRow - 1) * GAP) / perRow;
  L.lanes.forEach((lane, i) => {
    const col = i % perRow, row = Math.floor(i / perRow);
    const about = L.about.get(lane) || { title: '', after: '' };
    const rack = add({
      id: 'rack:' + lane, type: 'rack', lane, title: about.title, after: about.after, idx: i, row, flat: L.lanes.length === 1,
      x: RACKS_X + col * (w + GAP), y: RACKS_Y + row * (h + GAP), w, h, slots: [],
    });
    L.racks.push(rack);
    const mine = agents.filter((a) => a.lane === lane);
    if (rack.flat) WV.fillFlat(L, add, rack, mine, run);
    else WV.fillTall(L, add, rack, mine, run);
  });
}
