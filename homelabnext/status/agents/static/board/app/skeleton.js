// The fixed wiring, drawn dim even before anything runs: from the owner through the desk, the wave script, the lanes
// and the gate into main, and the long ways back.
'use strict';

WV.skeleton = function (L) {
  const P = (id) => L.parts.get(id);
  const add = (pts, kind) => pts && L.skeleton.push({ pts, kind: kind || 'base' });
  const across = (a, b) => add([[P(a).x + P(a).w, 100], [P(b).x, 100]]);
  across('owner', 'quest');
  across('quest', 'desk');
  across('desk', 'helper');
  add([[P('desk').cx, P('desk').y + P('desk').h], [P('desk').cx, P('script').y]]);
  for (const r of L.racks) rackWiring(L, r, add);
  for (const { ids, y, h } of L.rowsOf) {
    for (let i = 0; i + 1 < ids.length; i++) add([[P(ids[i]).x + P(ids[i]).w, y + h / 2], [P(ids[i + 1]).x, y + h / 2]], 'flow');
  }
  // The end of one row leads to the start of the next, except into the second loop.
  for (let i = 0; i + 1 < L.rowsOf.length; i++) {
    const a = L.rowsOf[i], b = L.rowsOf[i + 1];
    if (b.name === 'loop') continue;
    const from = P(a.ids[a.ids.length - 1]), to = P(b.ids[0]);
    add([[from.cx, a.y + a.h], [from.cx, b.y - 25], [to.cx, b.y - 25], [to.cx, b.y]], 'flow');
  }
  wayBack(L, P, add);
};

function rackWiring(L, r, add) {
  const P = (id) => L.parts.get(id);
  if (r.integ) add(WV.rail(L, 'rail:' + r.lane).concat([[P('g:A').cx, P('g:A').y]]), 'rail');
  else {
    if (r.row === 0) add([[r.cx, 286], [r.cx, r.y]]);
    else add([[r.x - 8, 286], [r.x - 8, r.y - 8], [r.cx, r.y - 8], [r.cx, r.y]]);
    add(WV.railPoints(L, r.lane), 'rail');
    add(afterTrace(L, r), 'after');
  }
  // One pipe from each step to the next.
  const slots = r.slots.map(P);
  for (let i = 0; i + 1 < slots.length; i++) {
    const a = slots[i], b = slots[i + 1];
    if (r.flat ? b.x > a.x + a.w : b.y > a.y + a.h) add(WV.inner(a, b, r), 'pipe');
  }
}

// From the lane it starts from to a lane that comes after it.
function afterTrace(L, r) {
  const from = r.after && L.parts.get('rack:' + r.after);
  if (!from) return null;
  const x0 = from.x + from.w * 0.8, x1 = r.x + r.w * 0.2;
  if (from.row === r.row) {
    const y = r.y - 6;
    return [[x0, from.y], [x0, y], [x1, y], [x1, r.y]];
  }
  const down = r.row > from.row;
  const y0 = down ? from.y + from.h : from.y, y1 = down ? r.y : r.y + r.h, my = (y0 + y1) / 2;
  return [[x0, y0], [x0, my], [x1, my], [x1, y1]];
}

// The long returns: open points and red tests into the knowledge, a confirmed rule into the rules, the next wave to
// the owner's questions, the report to the desk.
function wayBack(L, P, add) {
  const bottom = L.H - 14, loop = L.rowsOf[L.rowsOf.length - 1];
  const nx = P('x:next'), q = P('quest'), y = loop.y - 16;
  add([[nx.cx, nx.y + nx.h], [nx.cx, y], [14, y], [14, 20], [q.cx, 20], [q.cx, q.y]], 'return');
  const op = P('x:open'), open = P('b:open');
  add([[op.cx, op.y + op.h], [op.cx, y - 8], [22, y - 8], [22, open.cy], [open.x, open.cy]], 'return');
  const cf = P('x:confirm'), rules = P('b:rules');
  add([[cf.cx, cf.y + cf.h], [cf.cx, bottom], [8, bottom], [8, rules.cy], [rules.x, rules.cy]], 'return');
  const gr = P('g:reds'), reds = P('b:reds'), ry = gr.y + gr.h + 12;
  add([[gr.cx, gr.y + gr.h], [gr.cx, ry], [282, ry], [282, reds.cy + 20], [reds.x + reds.w, reds.cy + 20]], 'return');
  const rep = P('r:report'), desk = P('desk'), up = rep.y - 19;
  add([[rep.cx, rep.y], [rep.cx, up], [1714, up], [1714, 184], [desk.x + desk.w - 30, 184], [desk.x + desk.w - 30, desk.y + desk.h]], 'return');
}
