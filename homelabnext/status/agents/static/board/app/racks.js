// The slots of a rack, one per agent of its lane: those that exist, and while the wave runs also those its size
// certainly starts. A fixer or a second look appears when there is one.
'use strict';

WV.slotKey = function (a) {
  const lens = a.role === 'check' || a.role === 'second' ? ':' + a.lens : '';
  return (a.post ? 'post:' : '') + a.role + lens;
};

function plannedKeys(rack, run) {
  if (!run || !run.live) return [];
  const checks = (lenses) => lenses.map((l) => 'check:' + l);
  const full = run.size === 'full';
  if (rack.integ) {
    return full ? ['scope', 'scout', 'integrate', ...checks(WV.LENSES), 'branch', 'post:check:wiring', 'post:check:integration']
      : ['scope', 'integrate', 'branch', 'post:check:post'];
  }
  return [...(full ? ['scout'] : []), 'build', ...checks(run.lenses)];
}

// The steps of a lane or of the integrator, in order; each is a list of slots that work side by side.
function steps(rack, agents, run) {
  const have = [...new Set([...plannedKeys(rack, run), ...agents.map(WV.slotKey)])];
  const one = (...keys) => keys.filter((k) => have.includes(k));
  const all = (prefix) => have.filter((k) => k.startsWith(prefix));
  const list = rack.integ
    ? [one('scope', 'scout'), one('integrate'), all('check:'), one('fix'), all('second:'), one('branch'), all('post:check:'),
      one('post:fix'), all('post:second:')]
    : [one('scout'), one('build'), all('check:'), one('fix'), all('second:')];
  return list.filter((keys) => keys.length);
}

function slot(L, add, rack, key, box, agents, short) {
  const id = 'slot:' + rack.lane + ':' + key;
  const mine = agents.filter((a) => WV.slotKey(a) === key);
  const [role, lens] = key.replace('post:', '').split(':');
  for (const a of mine) L.slotOf.set(a.id, id);
  rack.slots.push(id);
  add({
    id, type: 'slot', rack: rack.id, key, role, lens: lens || '', post: key.startsWith('post:'), short, ...box,
    agents: mine.map((a) => a.id),
  });
}

// Lays slots into a box as a grid with `cols` columns; a last row that is not full spreads out.
function grid(L, add, rack, keys, box, cols, gap, agents) {
  const rows = Math.ceil(keys.length / cols);
  const h = (box.h - gap * (rows - 1)) / rows;
  keys.forEach((k, i) => {
    const row = Math.floor(i / cols);
    const n = Math.min(cols, keys.length - row * cols);
    const w = (box.w - gap * (n - 1)) / n;
    slot(L, add, rack, k, { x: box.x + (i % cols) * (w + gap), y: box.y + row * (h + gap), w, h }, agents, keys.length > 1);
  });
}

const HEAD = 30, PAD = 7;

// A narrow rack: its steps from top to bottom.
WV.fillTall = function (L, add, rack, agents, run) {
  const list = steps(rack, agents, run);
  const gap = L.rows > 1 ? 4 : 7;
  const second = (keys) => keys[0].startsWith('second:');
  const cols = (keys) => (keys.length < 5 ? (second(keys) ? 4 : 2) : second(keys) ? 4 : 3);
  const weight = (keys) => (keys[0] === 'build' ? 1.4 : Math.ceil(keys.length / cols(keys)));
  const total = list.reduce((sum, keys) => sum + weight(keys), 0);
  const unit = (rack.h - HEAD - PAD - gap * (list.length - 1)) / Math.max(1, total);
  let y = rack.y + HEAD;
  for (const keys of list) {
    const h = unit * weight(keys);
    grid(L, add, rack, keys, { x: rack.x + PAD, y, w: rack.w - 2 * PAD, h }, Math.min(cols(keys), keys.length), gap, agents);
    y += h + gap;
  }
};

// A wide rack: its steps from left to right.
WV.fillFlat = function (L, add, rack, agents, run) {
  const list = steps(rack, agents, run);
  const gap = 8;
  const pairs = (keys) => (keys[0].includes(':') ? keys.length > 2 : false);
  const weight = (keys) => (pairs(keys) ? 1.5 + 0.2 * Math.max(0, keys.length - 4) : keys[0] === 'scope' ? 0.9 : 1.15);
  const total = list.reduce((sum, keys) => sum + weight(keys), 0);
  const unit = (rack.w - 2 * PAD - gap * (list.length - 1)) / Math.max(1, total);
  let x = rack.x + PAD;
  for (const keys of list) {
    const w = unit * weight(keys);
    const box = { x, y: rack.y + HEAD, w, h: rack.h - HEAD - PAD };
    grid(L, add, rack, keys, box, pairs(keys) ? 2 : 1, 5, agents);
    x += w + gap;
  }
};
