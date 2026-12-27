// The still layer. The board, its regions and the copper of every trace used so far change seldom, but drawing them
// takes longer than a frame has. They are painted into bitmaps: a board-wide one, scaled while the view moves, and a
// sharp one for exactly the view at rest.
'use strict';

const BIG = 1.5;
const still = { content: '', painted: 0, big: null, sharp: null, sharpKey: '', view: '', rest: 0, boards: 0 };
const patterns = new WeakMap();

function patternFor(g) {
  if (!patterns.has(g)) patterns.set(g, WV.makePattern(g));
  return patterns.get(g);
}

// The rectangle around a used trace.
function box(u) {
  if (!u.box) {
    const xs = u.pts.map((p) => p[0]), ys = u.pts.map((p) => p[1]);
    const x = Math.min(...xs), y = Math.min(...ys);
    u.box = [x, y, Math.max(...xs) - x, Math.max(...ys) - y];
  }
  return u.box;
}

const TRACE = { rail: ['#4a4520', 4], return: ['#24493c', 2.6], after: ['#5a4a2a', 3] };

function paintStill(g, b, rect, scale) {
  g.fillStyle = '#050b09';
  g.fillRect(-1e5, -1e5, 2e5, 2e5);
  if (b) WV.within(rect, scale, () => {
    g.fillStyle = patternFor(g);
    WV.rrect(g, 0, 0, WV.W, b.L.H, 18);
    g.fill();
    g.strokeStyle = '#1f3d31';
    g.lineWidth = 3;
    g.stroke();
    const regions = WV.regions(b.L);
    for (const r of regions) WV.region(g, r);
    for (const tr of b.L.skeleton) {
      const [color, width] = TRACE[tr.kind] || [WV.COPPER_DIM, 2.6];
      WV.trace(g, tr.pts, color, width, 1);
      if (['return', 'flow', 'after'].includes(tr.kind)) WV.via(g, ...tr.pts[tr.pts.length - 1], 2.6);
    }
    for (const u of b.used.values()) if (!rect || WV.inView(...box(u))) WV.trace(g, u.pts, WV.COPPER, 1.8, 0.9);
    for (const r of regions) WV.regionTitle(g, r);
  });
}

function sized(canvas, w, h) {
  const c = canvas || document.createElement('canvas');
  if (c.width !== w || c.height !== h) { c.width = w; c.height = h; }
  return c;
}

function drawStill(now) {
  const b = A.board, v = WV.view;
  if (b && !b.stillId) b.stillId = ++still.boards;
  const board = b ? WV.lang + b.stillId : '-';
  const content = b ? board + ':' + b.used.size : '-';
  // A new board at once; new traces at most once a second: a fast replay adds them all the time.
  const due = !still.big || still.content.split(':')[0] !== board || now - still.painted > 1000;
  if (content !== still.content && due) {
    still.big = sized(still.big, Math.ceil(WV.W * BIG), Math.ceil((b ? b.L.H : 100) * BIG));
    const g = still.big.getContext('2d');
    g.setTransform(BIG, 0, 0, BIG, 0, 0);
    paintStill(g, b, null, BIG);
    still.content = content;
    still.painted = now;
  }
  const view = `${cv.width}x${cv.height}|${v.scale.toFixed(5)}|${(v.ox * v.scale).toFixed(1)}|${(v.oy * v.scale).toFixed(1)}`;
  if (view !== still.view) { still.view = view; still.rest = now; }
  const key = view + '|' + still.content;
  if (still.sharpKey !== key && now - still.rest > 150) {
    still.sharp = sized(still.sharp, cv.width, cv.height);
    const g = still.sharp.getContext('2d');
    const s = v.scale * dpr;
    g.setTransform(s, 0, 0, s, -v.ox * s, -v.oy * s);
    paintStill(g, b, WV.viewRect, v.scale);
    still.sharpKey = key;
  }
  ctx.setTransform(1, 0, 0, 1, 0, 0);
  if (still.sharpKey === key) return ctx.drawImage(still.sharp, 0, 0);
  ctx.fillStyle = '#050b09';
  ctx.fillRect(0, 0, cv.width, cv.height);
  if (!still.big) return;
  const s = (v.scale * dpr) / BIG;
  ctx.setTransform(s, 0, 0, s, -v.ox * v.scale * dpr, -v.oy * v.scale * dpr);
  ctx.drawImage(still.big, 0, 0);
}
