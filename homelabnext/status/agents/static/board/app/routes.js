// Traces between parts, laid out like PCB tracks: right angles through gutters and buses, never straight across a
// rack. A route is a list of points; the drawing rounds its corners.
'use strict';

const jitter = (s, n) => ((WV.hash(s) % (2 * n + 1)) - n) * 3;

// The part that an event's target stands for. A program without a card of its own lies in the one that holds several; a
// target without any part, as a program that ran once, keeps its name and has no trace.
WV.partFor = function (L, target) {
  const id = WV.targetKey(target);
  return L.gathered.has(id.slice(2)) ? 'm:apps' : id;
};

WV.route = function (L, a, b) {
  const key = a + '|' + b;
  let r = L.routes.get(key);
  if (r === undefined) {
    r = compute(L, a, b);
    L.routes.set(key, r);
  }
  return r;
};

function compute(L, aId, bId) {
  if (aId.startsWith('rail:') || aId.startsWith('join:')) return rail(L, aId);
  const A = L.parts.get(aId), B = L.parts.get(bId);
  if (!A || !B) return null;
  if (A.type === 'slot') return fromSlot(L, A, B);
  if (A.id === 'desk') return fromDesk(L, A, B);
  return straight(A, B);
}

function straight(A, B) {
  if (Math.abs(A.cy - B.cy) < 4) return [[A.x + A.w, A.cy], [B.x, B.cy]];
  const down = B.cy > A.cy;
  const y1 = down ? A.y + A.h : A.y, y2 = down ? B.y : B.y + B.h;
  const my = (y1 + y2) / 2;
  return [[A.cx, y1], [A.cx, my], [B.cx, my], [B.cx, y2]];
}

// How far a machine's trace lies from the first one's: `step` for each machine, closer together when there are more than fit
// into the `room` of that channel.
const beside = (L, idx, step, room) => idx * Math.min(step, room / Math.max(1, L.cards - 1));
// The channel left of the machine hall.
const hallTrack = (L, idx) => 1720 + beside(L, idx, 7, 42);

// Out of a slot to the gutter beside its rack: sideways, or over the top where slots sit side by side.
function toGutter(A, rack, x, si) {
  if (!rack.flat) return [[x > A.cx ? A.x + A.w : A.x, A.cy], [x, A.cy]];
  const top = rack.y + 23 + (si % 4) * 1.2;
  return [[A.cx, A.y], [A.cx, top], [x, top]];
}

function fromSlot(L, A, B) {
  const rack = L.parts.get(A.rack);
  const si = Math.max(0, rack.slots.indexOf(A.id));
  const right = rack.x + rack.w + 3 + (si % 5) * 2, left = rack.x - 3 - (si % 5) * 2;
  if (B.type === 'machine') {
    const bus = L.y.bus + beside(L, B.idx, 3, 33), track = hallTrack(L, B.idx), y = B.cy + jitter(A.id, 3);
    return [...toGutter(A, rack, right, si), [right, bus], [track, bus], [track, y], [B.x, y]];
  }
  if (B.type === 'bank') {
    const bus = rack.integ ? rack.y - 4 - B.idx : 298 + B.idx * 2.8;
    const track = 252 + B.idx * 4, y = B.cy + jitter(A.id, 3);
    return [...toGutter(A, rack, left, si), [left, bus], [track, bus], [track, y], [B.x + B.w, y]];
  }
  if (B.type === 'slot') return WV.inner(A, B, rack);
  if (B.type === 'rack') {
    const r = rail(L, 'join:' + rack.lane);
    return r ? [[A.cx, A.y + A.h], [A.cx, rack.y + rack.h - 2], ...r] : straight(A, B);
  }
  if (B.type === 'station') {
    const y = rack.y + rack.h + 6 + (si % 4) * 2;
    return [[A.cx, A.y + A.h], [A.cx, y], [B.cx, y], [B.cx, B.y]];
  }
  // Up: to the wave script, and past it to the desk.
  const sx = rack.integ ? 296 : rack.cx + jitter(A.id, 6);
  const up = [...toGutter(A, rack, left, si), [left, 293], [sx, 293]];
  if (B.id === 'script') return [...up, [sx, 286]];
  return [...up, [sx, 192], [B.cx, 192], [B.cx, B.y + B.h]];
}

// Within a rack: down its steps, or across them in a wide one.
WV.inner = function (A, B, rack) {
  if (rack.flat) {
    const mx = (A.x + A.w + B.x) / 2;
    return [[A.x + A.w, A.cy], [mx, A.cy], [mx, B.cy], [B.x, B.cy]];
  }
  if (B.y <= A.y + 2) return [[A.x + A.w, A.cy], [A.x + A.w + 3, A.cy], [A.x + A.w + 3, B.cy], [B.x + B.w, B.cy]];
  const y1 = A.y + A.h, y2 = B.y, my = (y1 + y2) / 2;
  return [[A.cx, y1], [A.cx, my], [B.cx, my], [B.cx, y2]];
};

// A lane's branch: from its rack into the integrator, or straight to the gate when there is none.
WV.railPoints = function (L, lane) {
  const rack = L.parts.get('rack:' + lane);
  if (!rack) return null;
  const i = L.lanes.indexOf(lane);
  const into = L.integrator ? L.parts.get('rack:' + WV.INTEGRATOR) : L.parts.get('g:A');
  const x = L.integrator ? into.x + 40 + i * Math.min(28, (into.w - 80) / 12) : into.cx;
  const y = L.y.rail + (i % 14) * 5;
  const out = [[rack.cx, rack.y + rack.h]];
  let cx = rack.cx;
  if (rack.row === 0 && L.rows > 1) {
    // The second row is in the way: around it through the gutter.
    const gap = rack.y + rack.h + 4 + (i % 5) * 2;
    cx = rack.x + rack.w + 8;
    out.push([rack.cx, gap], [cx, gap]);
  }
  return [...out, [cx, y], [x, y], [x, into.y]];
};

function rail(L, id) {
  const lane = id.slice(id.indexOf(':') + 1).split('>')[0];
  if (lane === WV.INTEGRATOR) {
    const I = L.parts.get('rack:' + lane), G = L.parts.get('g:A');
    if (!I) return null;
    const y = G.y - 15;
    return [[I.cx, I.y + I.h], [I.cx, y], [G.cx, y], [G.cx, G.y]];
  }
  const pts = WV.railPoints(L, lane);
  if (!pts) return null;
  return id.startsWith('rail:') ? pts.slice(0, -1) : pts;
}
WV.rail = rail;

function fromDesk(L, A, B) {
  if (B.type === 'machine') {
    const track = 2192 - beside(L, B.idx, 2, 18), y = B.cy - 12, y0 = A.y + 16 + beside(L, B.idx, 6, 84);
    const bus = 172 + beside(L, B.idx, 2, 18);
    return [[A.x + A.w, y0], [1578, y0], [1578, bus], [track, bus], [track, y], [B.x + B.w, y]];
  }
  if (B.type === 'bank') {
    const track = 254 + B.idx * 4, y = 174 + B.idx * 2, x0 = A.x + 20 + B.idx * 8;
    return [[x0, A.y + A.h], [x0, y], [track, y], [track, B.cy - 12], [B.x + B.w, B.cy - 12]];
  }
  if (B.id === 'script') return [[A.cx, A.y + A.h], [A.cx, B.y]];
  if (B.id === 'owner' || B.id === 'quest') return [[A.x, A.cy], [B.x + B.w, A.cy]];
  if (B.id === 'helper') return [[A.x + A.w, B.cy], [B.x, B.cy]];
  if (B.type === 'station') {
    const track = 1768 + B.row * 2, y = B.y - 12 - B.row, y0 = A.y + A.h - 18 + B.row * 3;
    return [[A.x + A.w, y0], [1584, y0], [1584, 192], [track, 192], [track, y], [B.cx, y], [B.cx, B.y]];
  }
  if (B.type === 'slot') return WV.route(L, B.id, 'desk').slice().reverse();
  return straight(A, B);
}
